//! Minimal Vaultwarden / Bitwarden REST client: login, sync, create cipher.

use std::time::{Duration, Instant};

use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::crypto::{self, EncString, Result, SymKey};

const CLIENT_VERSION: &str = "2024.1.0";

#[derive(Clone, Debug)]
pub struct Creds {
    pub base: String,
    pub email: String,
    pub password: String,
    /// Personal API key (`user.<uuid>` + secret): bypasses 2FA, still needs the
    /// master password to decrypt `Key`.
    pub client_id: String,
    pub client_secret: String,
}

pub struct Session {
    pub token: String,
    pub user_key: SymKey,
    pub private_key: Option<RsaPrivateKey>,
    pub kdf: u32,
    pub iterations: u32,
    expires_at: Instant,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("kdf", &self.kdf)
            .field("iterations", &self.iterations)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Item {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub totp: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub notes: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Collection {
    pub id: String,
    pub name: String,
    pub organization_id: String,
}

pub struct Client {
    pub creds: Creds,
    agent: ureq::Agent,
    pub session: Option<Session>,
    pub org_keys: Vec<(String, SymKey)>,
    pub collections: Vec<Collection>,
    /// Cached account uuid; `encryptedFor` on new items must match it.
    pub user_id: String,
}

impl Client {
    pub fn new(creds: Creds) -> Self {
        let insecure = std::env::var("GATE_TLS_INSECURE")
            .map(|v| v == "1" || v == "true")
            .unwrap_or(false);
        let tls = native_tls::TlsConnector::builder()
            .danger_accept_invalid_certs(insecure)
            .build()
            .expect("tls connector");
        let agent = ureq::AgentBuilder::new()
            .tls_connector(std::sync::Arc::new(tls))
            .timeout_connect(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .build();
        Self {
            creds,
            agent,
            session: None,
            org_keys: Vec::new(),
            collections: Vec::new(),
            user_id: String::new(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.creds.base.trim_end_matches('/'), path)
    }

    /// Log in and derive the user key + private key.
    pub fn login(&mut self) -> Result<()> {
        let client_id = format!("web-{}", nanoid());
        let device_id = nanoid();

        // A first, costless probe tells us nothing; we need the KDF params up front.
        // Vaultwarden exposes them from the prelogin endpoint.
        let pre = self.prelogin(&self.creds.email)?;
        eprintln!("prelogin: kdf={} iterations={}", pre.0, pre.1);
        let kdf = pre.0;
        let iterations = pre.1;
        let memory = pre.2;
        let parallelism = pre.3;

        let master = crypto::derive_master_key(
            &self.creds.password,
            &self.creds.email,
            kdf,
            iterations,
            memory,
            parallelism,
        )?;
        let stretched = crypto::stretch_master_key(&master)?;
        let hash = crypto::master_password_hash(&master, &self.creds.password);

        let body = if !self.creds.client_id.is_empty() && !self.creds.client_secret.is_empty() {
            format!(
                "grant_type=client_credentials&client_id={}&client_secret={}&scope=api&deviceType=10&deviceIdentifier={}&deviceName=warden-gate",
                urlencode(&self.creds.client_id),
                urlencode(&self.creds.client_secret),
                urlencode(&device_id),
            )
        } else {
            format!(
                "grant_type=password&username={}&password={}&scope=api%20offline_access&client_id={}&deviceType=10&deviceIdentifier={}&deviceName=warden-gate",
                urlencode(&self.creds.email),
                urlencode(&hash),
                urlencode(&client_id),
                urlencode(&device_id),
            )
        };
        let resp: Value = match self
            .agent
            .post(&self.url("/identity/connect/token"))
            .set("Content-Type", "application/x-www-form-urlencoded")
            .set("Accept", "application/json")
            .send_string(&body)
        {
            Ok(r) => r
                .into_json()
                .map_err(|e| crypto::GateError(format!("login json: {e}")))?,
            Err(ureq::Error::Status(code, r)) => {
                let text = r.into_string().unwrap_or_default();
                return crypto::err(format!("login -> {code}: {text}"));
            }
            Err(e) => return crypto::err(format!("login: {e}")),
        };

        let token = resp
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| crypto::GateError("login: no access_token".into()))?
            .to_string();
        let expires_in = resp
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600);

        let key_enc = resp
            .get("Key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| crypto::GateError("login: no Key (not a password login?)".into()))?;
        let user_key_bytes = EncString::parse(key_enc)?.decrypt_sym(&stretched)?;
        let user_key = SymKey::from_bytes(&user_key_bytes)?;

        let private_key = match resp.get("PrivateKey").and_then(|v| v.as_str()) {
            Some(pk) if !pk.is_empty() => {
                Some(crypto::load_private_key(&EncString::parse(pk)?, &user_key)?)
            }
            _ => None,
        };

        self.session = Some(Session {
            token,
            user_key,
            private_key,
            kdf,
            iterations,
            expires_at: Instant::now() + Duration::from_secs(expires_in.saturating_sub(60)),
        });
        Ok(())
    }

    /// Vaultwarden prelogin: KDF type, iterations, (memory, parallelism) for argon2.
    fn prelogin(&self, email: &str) -> Result<(u32, u32, Option<u32>, Option<u32>)> {
        let body = json!({ "email": email }).to_string();
        let resp: Value = self
            .agent
            .post(&self.url("/identity/accounts/prelogin"))
            .set("Content-Type", "application/json")
            .send_string(&body)
            .map_err(|e| crypto::GateError(format!("prelogin: {e}")))?
            .into_json()
            .map_err(|e| crypto::GateError(format!("prelogin json: {e}")))?;
        let kdf = resp
            .get("Kdf")
            .or_else(|| resp.get("kdf"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let iters = resp
            .get("KdfIterations")
            .or_else(|| resp.get("kdfIterations"))
            .and_then(|v| v.as_u64())
            .unwrap_or(600_000) as u32;
        let memory = resp
            .get("KdfMemory")
            .or_else(|| resp.get("kdfMemory"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);
        let parallelism = resp
            .get("KdfParallelism")
            .or_else(|| resp.get("kdfParallelism"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);
        Ok((kdf, iters, memory, parallelism))
    }

    fn ensure_session(&mut self) -> Result<&Session> {
        let stale = match &self.session {
            None => true,
            Some(s) => Instant::now() >= s.expires_at,
        };
        if stale {
            self.login()?;
        }
        Ok(self.session.as_ref().expect("session just set"))
    }

    fn get_json(&mut self, path: &str) -> Result<Value> {
        let token = self.ensure_session()?.token.clone();
        let resp = self
            .agent
            .get(&self.url(path))
            .set("Authorization", &format!("Bearer {token}"))
            .set("Accept", "application/json")
            .set("Bitwarden-Client-Version", CLIENT_VERSION)
            .call()
            .map_err(|e| crypto::GateError(format!("GET {path}: {e}")))?;
        resp.into_json()
            .map_err(|e| crypto::GateError(format!("GET {path} json: {e}")))
    }

    fn post_json(&mut self, path: &str, body: &Value) -> Result<Value> {
        let token = self.ensure_session()?.token.clone();
        let resp = self
            .agent
            .post(&self.url(path))
            .set("Authorization", &format!("Bearer {token}"))
            .set("Content-Type", "application/json")
            .set("Accept", "application/json")
            .set("Bitwarden-Client-Version", CLIENT_VERSION)
            .send_string(&body.to_string());
        match resp {
            Ok(r) => r
                .into_json()
                .map_err(|e| crypto::GateError(format!("POST {path} json: {e}"))),
            Err(ureq::Error::Status(code, r)) => {
                let text = r.into_string().unwrap_or_default();
                eprintln!("POST {path} body={}", body);
                crypto::err(format!("POST {path} -> {code}: {text}"))
            }
            Err(e) => crypto::err(format!("POST {path}: {e}")),
        }
    }

    /// Refresh organisation keys and the collection list.
    pub fn sync(&mut self) -> Result<Value> {
        let data = self.get_json("/api/sync")?;
        let user_key = self.ensure_session()?.user_key.clone();
        let priv_key = self.session.as_ref().and_then(|s| s.private_key.clone());

        if let Some(id) = data
            .get("profile")
            .and_then(|p| p.get("id"))
            .and_then(|v| v.as_str())
        {
            self.user_id = id.to_string();
        }
        self.org_keys.clear();
        self.collections.clear();

        if let Some(orgs) = data
            .get("profile")
            .and_then(|p| p.get("organizations"))
            .and_then(|v| v.as_array())
        {
            for org in orgs {
                let id = org
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let key = org.get("key").and_then(|v| v.as_str()).unwrap_or_default();
                if id.is_empty() || key.is_empty() {
                    continue;
                }
                let parsed = EncString::parse(key)?;
                let sym = match &parsed {
                    EncString::RsaOaepSha1(_) | EncString::RsaOaepSha256(_) => {
                        let pk = priv_key.as_ref().ok_or_else(|| {
                            crypto::GateError("org key: no rsa private key".into())
                        })?;
                        crypto::unwrap_org_key(&parsed, pk)?
                    }
                    _ => SymKey::from_bytes(&parsed.decrypt_sym(&user_key)?)?,
                };
                self.org_keys.push((id, sym));
            }
        }

        if let Some(cols) = data.get("collections").and_then(|v| v.as_array()) {
            for c in cols {
                let id = c
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let org = c
                    .get("organizationId")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let name_raw = c.get("name").and_then(|v| v.as_str()).unwrap_or_default();
                let name = match self.org_key(&org) {
                    Some(k) => {
                        crypto::decrypt_field(&Some(name_raw.to_string()), k).unwrap_or_default()
                    }
                    None => String::new(),
                };
                if !id.is_empty() {
                    self.collections.push(Collection {
                        id,
                        name,
                        organization_id: org,
                    });
                }
            }
        }
        Ok(data)
    }

    pub fn org_key(&self, org_id: &str) -> Option<&SymKey> {
        self.org_keys
            .iter()
            .find(|(id, _)| id == org_id)
            .map(|(_, k)| k)
    }

    /// Decrypt every cipher that belongs to the given collection.
    pub fn items_in_collection(&mut self, collection_id: &str, org_id: &str) -> Result<Vec<Item>> {
        let data = self.sync()?;
        let key = self
            .org_key(org_id)
            .cloned()
            .ok_or_else(|| crypto::GateError(format!("no org key for {org_id}")))?;
        let ciphers = data
            .get("ciphers")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::new();
        let mut matched = 0usize;
        let sample_org = ciphers
            .iter()
            .find_map(|c| {
                c.get("organizationId")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_default();
        let sample_cols = ciphers
            .iter()
            .find_map(|c| {
                c.get("collectionIds")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_default();
        eprintln!(
            "items_in_collection: total_ciphers={} sample_org={sample_org:?} sample_col={sample_cols:?} want_org={org_id:?} want_col={collection_id:?}",
            ciphers.len()
        );
        for c in ciphers {
            if c.get("collectionIds")
                .and_then(|v| v.as_array())
                .map(|ids| !ids.is_empty())
                .unwrap_or(false)
            {
                eprintln!(
                    "cand id={:?} deleted={:?} belongs={:?}",
                    c.get("id").and_then(|v| v.as_str()),
                    c.get("deletedDate"),
                    c.get("collectionIds")
                );
            }
            let belongs = c
                .get("collectionIds")
                .and_then(|v| v.as_array())
                .map(|ids| ids.iter().any(|i| i.as_str() == Some(collection_id)))
                .unwrap_or(false);
            let in_org = c.get("organizationId").and_then(|v| v.as_str()) == Some(org_id);
            if !(belongs || (in_org && c.get("collectionIds").is_none())) {
                continue;
            }
            if c.get("deletedDate").map(|v| !v.is_null()).unwrap_or(false) {
                continue;
            }
            matched += 1;
            match decrypt_cipher(&c, &key) {
                Ok(item) => out.push(item),
                Err(e) => eprintln!(
                    "skip cipher {}: {e}",
                    c.get("id").and_then(|v| v.as_str()).unwrap_or("?")
                ),
            }
        }
        eprintln!(
            "items_in_collection: collection={} org={} matched={} decrypted={}",
            collection_id,
            org_id,
            matched,
            out.len()
        );
        Ok(out)
    }

    /// Search the owner's personal vault (no approval gate; used only for lookups).
    pub fn personal_matches(&mut self, term: &str, user_id: &str) -> Result<Vec<Item>> {
        let data = self.sync()?;
        let user_key = self.ensure_session()?.user_key.clone();
        let ciphers = data
            .get("ciphers")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let needle = term.to_lowercase();
        let mut out = Vec::new();
        for c in ciphers {
            let org = c.get("organizationId");
            if org.map(|v| !v.is_null()).unwrap_or(false) {
                continue;
            }
            if let Some(owner) = c.get("userId").and_then(|v| v.as_str()) {
                if owner != user_id {
                    continue;
                }
            }
            if c.get("deletedDate").map(|v| !v.is_null()).unwrap_or(false) {
                continue;
            }
            if let Ok(item) = decrypt_cipher(&c, &user_key) {
                if item.name.to_lowercase().contains(&needle) {
                    out.push(item);
                }
            }
        }
        Ok(out)
    }

    pub fn user_id(&mut self) -> Result<String> {
        let data = self.get_json("/api/sync")?;
        Ok(data
            .get("profile")
            .and_then(|p| p.get("id"))
            .and_then(|v| v.as_str())
            .or_else(|| {
                data.get("profile")
                    .and_then(|p| p.get("userId"))
                    .and_then(|v| v.as_str())
            })
            .unwrap_or_default()
            .to_string())
    }

    /// Create a login item inside the configured organisation collection.
    /// Hard-delete a cipher (used by maintenance tooling only).
    #[allow(dead_code)]
    pub fn delete(&mut self, id: &str) -> Result<()> {
        let token = self.ensure_session()?.token.clone();
        let resp = self
            .agent
            .delete(&format!("{}/api/ciphers/{id}", self.creds.base))
            .set("Authorization", &format!("Bearer {token}"))
            .set("Accept", "application/json")
            .set("Bitwarden-Client-Version", CLIENT_VERSION)
            .call();
        match resp {
            Ok(_) => Ok(()),
            Err(ureq::Error::Status(code, r)) => crypto::err(format!(
                "DELETE /api/ciphers/{id} -> {code}: {}",
                r.into_string().unwrap_or_default()
            )),
            Err(e) => crypto::err(format!("DELETE /api/ciphers/{id} -> {e}")),
        }
    }

    pub fn create_in_collection(
        &mut self,
        item: &Item,
        collection_id: &str,
        org_id: &str,
    ) -> Result<String> {
        if self.org_keys.is_empty() {
            self.sync()?;
        }
        let key = self
            .org_key(org_id)
            .cloned()
            .ok_or_else(|| crypto::GateError(format!("no org key for {org_id}")))?;
        let mut login = json!({
            "username": crypto::encrypt_str(&item.username, &key)?,
            "password": crypto::encrypt_str(&item.password, &key)?,
        });
        if let Some(uri) = item.uri.as_ref().filter(|u| !u.is_empty()) {
            login["uris"] = json!([{ "uri": crypto::encrypt_str(uri, &key)? }]);
        }
        if !item.totp.is_empty() {
            login["totp"] = json!(crypto::encrypt_str(&item.totp, &key)?);
        }
        let mut fields = Vec::new();
        for (n, v) in &item.fields {
            fields.push(json!({
                "name": crypto::encrypt_str(n, &key)?,
                "value": crypto::encrypt_str(v, &key)?,
                "type": 0,
            }));
        }
        let notes = if item.notes.is_empty() {
            Value::Null
        } else {
            json!(crypto::encrypt_str(&item.notes, &key)?)
        };
        let body = json!({
            "type": 1,
            "name": crypto::encrypt_str(&item.name, &key)?,
            "notes": notes,
            "favorite": false,
            "reprompt": 0,
            "login": login,
            "fields": if fields.is_empty() { Value::Null } else { json!(fields) },
            "organizationId": org_id,
            "collectionIds": [collection_id],
            "lastKnownRevisionDate": Value::Null,
            "encryptedFor": self.user_id.clone(),
        });
        let created = self.post_json("/api/ciphers", &body)?;
        let id = created
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if id.is_empty() {
            return crypto::err("create: no cipher id returned");
        }
        // Vaultwarden ignores `collectionIds` on create for org ciphers, so the
        // membership has to be attached explicitly.
        let link = json!({ "collectionIds": [collection_id] });
        if let Err(e) = self.post_json(&format!("/api/ciphers/{id}/collections_v2"), &link) {
            eprintln!("warn: could not attach {id} to {collection_id}: {e}");
        }
        Ok(id)
    }
}

#[derive(Debug, Clone, Deserialize)]
struct RawField {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

fn decrypt_cipher(c: &Value, key: &SymKey) -> Result<Item> {
    let str_of = |v: Option<&Value>| v.and_then(|x| x.as_str()).map(|s| s.to_string());
    let login = c.get("login");
    let uris = login
        .and_then(|l| l.get("uris"))
        .and_then(|u| u.as_array())
        .and_then(|arr| arr.first())
        .and_then(|u| u.get("uri"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let uri = match uris {
        Some(u) => Some(crypto::decrypt_field(&Some(u), key)?),
        None => None,
    };
    let mut fields = Vec::new();
    if let Some(arr) = c.get("fields").and_then(|v| v.as_array()) {
        for f in arr {
            if let Ok(raw) = serde_json::from_value::<RawField>(f.clone()) {
                let name = crypto::decrypt_field(&raw.name, key).unwrap_or_default();
                let value = crypto::decrypt_field(&raw.value, key).unwrap_or_default();
                if !name.is_empty() {
                    fields.push((name, value));
                }
            }
        }
    }
    Ok(Item {
        id: str_of(c.get("id")).unwrap_or_default(),
        name: crypto::decrypt_field(&str_of(c.get("name")), key)?,
        username: crypto::decrypt_field(
            &login
                .and_then(|l| l.get("username"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            key,
        )?,
        password: crypto::decrypt_field(
            &login
                .and_then(|l| l.get("password"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            key,
        )?,
        totp: crypto::decrypt_field(
            &login
                .and_then(|l| l.get("totp"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            key,
        )
        .unwrap_or_default(),
        notes: crypto::decrypt_field(&str_of(c.get("notes")), key).unwrap_or_default(),
        uri,
        fields,
    })
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            b' ' => out.push_str("%20"),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn nanoid() -> String {
    use rand::Rng;
    const CH: &[u8] = b"0123456789abcdef";
    let mut rng = rand::thread_rng();
    (0..16).map(|_| CH[rng.gen_range(0..16)] as char).collect()
}
