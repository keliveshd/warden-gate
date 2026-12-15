//! Minimal Vaultwarden / Bitwarden REST client: login, sync, create cipher.

use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::crypto::{self, EncString, Result, SymKey};

const CLIENT_VERSION: &str = "2024.1.0";

/// Optional upstream features gate may want but must never assume.
///
/// Both come from unmerged Bitwarden PRs: #7034 (trusted-device
/// verification: an already-unlocked device approves a new one) and #7534
/// (SSO trusted-device encryption: the server stores the userKey encrypted to
/// the device public key). Until those land in the release we run against, the
/// routes simply do not exist, and every caller has to degrade to the password
/// / stored-key / manual modes instead of dying on a mystery 404.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    /// #7034: `GET /api/trusted-devices/verification/status`.
    TrustedDeviceVerification,
    /// #7534: `GET /api/devices/trusted-encryption-status`.
    TrustedDeviceEncryption,
}

impl Capability {
    /// Stable wire/log name; also what `/healthz` reports.
    pub fn as_str(&self) -> &'static str {
        match self {
            Capability::TrustedDeviceVerification => "trusted-device-verification",
            Capability::TrustedDeviceEncryption => "trusted-device-encryption",
        }
    }
}

impl std::fmt::Display for Capability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Probe target for #7034. PR-only: the path may be renamed before merge, which
/// is why the probe treats any 4xx as "absent" rather than matching one path.
const TRUSTED_DEVICE_VERIFICATION_PATH: &str = "/api/trusted-devices/verification/status";
/// Probe target for #7534. Same caveat as above.
const TRUSTED_DEVICE_ENCRYPTION_PATH: &str = "/api/devices/trusted-encryption-status";

/// Every route worth probing, with the capability it would prove.
const CANDIDATES: &[(&str, Capability)] = &[
    (
        TRUSTED_DEVICE_VERIFICATION_PATH,
        Capability::TrustedDeviceVerification,
    ),
    (
        TRUSTED_DEVICE_ENCRYPTION_PATH,
        Capability::TrustedDeviceEncryption,
    ),
];

/// Per-probe timeout. These routes are expected to 404 on every current server,
/// so the probe must fail fast instead of inheriting the 60s agent budget.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Which identity grant the current login used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fetch {
    Password,
    ApiKey,
}

#[derive(Clone, Debug)]
pub struct Creds {
    pub base: String,
    pub email: String,
    pub password: String,
    /// Personal API key (`user.<uuid>` + secret): bypasses 2FA, still needs the
    /// master password to decrypt `Key`.
    pub client_id: String,
    pub client_secret: String,
    /// Optional 6-digit TOTP (or email code) so accounts with 2FA can still use
    /// the password grant instead of being forced onto an API key.
    pub two_factor: String,
    /// 0 = authenticator app, 1 = email, 3 = yubikey… Bitwarden's provider ids.
    pub two_factor_provider: u32,
}

pub struct Session {
    pub token: String,
    pub user_key: SymKey,
    /// The upstream token was minted from the account's API key, so it can be
    /// re-minted without the master password. Runtime state, never written to
    /// `setup.json`.
    pub key_only: bool,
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

    /// Which optional upstream features this server actually has.
    ///
    /// One GET per candidate. The answer is deliberately coarse:
    /// - 2xx            -> supported, keep it;
    /// - 401/403/404/405 -> the route is not there (Vaultwarden's router 404s
    ///   unknown paths; a PR route behind auth answers 401/403 on a token
    ///   without the right scope), so "not supported" and no error;
    /// - anything else  -> timeout, TLS, DNS, 5xx: a real problem, surfaced as
    ///   an error rather than silently downgrading the capability list.
    ///
    /// No session yet means we cannot send a bearer token, so there is nothing
    /// to probe: an empty list is the honest answer, not a failure.
    pub fn capabilities(&self) -> Result<Vec<Capability>> {
        let Some(session) = self.session.as_ref() else {
            return Ok(Vec::new());
        };
        let auth = format!("Bearer {}", session.token);
        let mut supported = Vec::new();
        for (path, capability) in CANDIDATES.iter() {
            let url = self.url(path);
            // `.timeout()` consumes and returns the request, so it has to stay
            // in the builder chain (ureq 2.x).
            let attempt = self
                .agent
                .get(&url)
                .timeout(PROBE_TIMEOUT)
                .set("Authorization", &auth)
                .set("Accept", "application/json")
                .set("Bitwarden-Client-Version", CLIENT_VERSION)
                .call();
            match attempt {
                Ok(resp) => {
                    let code = resp.status();
                    if (200..300).contains(&code) {
                        supported.push(*capability);
                    } else {
                        // ureq only turns >=400 into Error::Status, so a 3xx
                        // that survived redirect handling proves nothing.
                        eprintln!(
                            "capability probe {path}: unexpected status {code}, assuming absent"
                        );
                    }
                }
                Err(ureq::Error::Status(code, _)) if matches!(code, 401 | 403 | 404 | 405) => {
                    eprintln!("capability probe {path}: not supported ({code})");
                }
                Err(ureq::Error::Status(code, _)) => {
                    return Err(crypto::GateError(format!(
                        "capability probe failed: GET {path} -> {code}"
                    )));
                }
                Err(e) => return crypto::err(format!("capability probe failed: {e}")),
            }
        }
        Ok(supported)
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
        // Bitwarden cloud hashes with HKDF-Expand(masterKey, "auth") first; older
        // accounts and Vaultwarden still accept the raw master key. Ask with the
        // modern form, fall back to the legacy one when the server says the
        // password is wrong — guessing wrong here is exactly what made the API
        // key look mandatory.
        let auth_key = crypto::stretch_auth_key(&master)?;
        let candidates = [
            (
                "auth",
                crypto::master_password_hash(&auth_key, &self.creds.password),
            ),
            (
                "master",
                crypto::master_password_hash(&master, &self.creds.password),
            ),
        ];

        let fetch_mode = if !self.creds.client_id.is_empty() && !self.creds.client_secret.is_empty()
        {
            Fetch::ApiKey
        } else {
            Fetch::Password
        };
        let tf = if self.creds.two_factor.trim().is_empty() {
            String::new()
        } else {
            format!(
                "&twoFactorToken={}&twoFactorProvider={}",
                urlencode(self.creds.two_factor.trim()),
                self.creds.two_factor_provider
            )
        };

        let mut resp: Option<Value> = None;
        let mut last_error = String::new();
        for (scheme, hash) in candidates {
            if fetch_mode == Fetch::ApiKey && scheme == "master" {
                break; // no password grant, so no hash to fall back on
            }
            let body = if fetch_mode == Fetch::ApiKey {
                format!(
                    "grant_type=client_credentials&client_id={}&client_secret={}&scope=api&deviceType=10&deviceIdentifier={}&deviceName=warden-gate",
                    urlencode(&self.creds.client_id),
                    urlencode(&self.creds.client_secret),
                    urlencode(&device_id),
                )
            } else {
                format!(
                    "grant_type=password&username={}&password={}&scope=api%20offline_access&client_id={}&deviceType=10&deviceIdentifier={}&deviceName=warden-gate{}",
                    urlencode(&self.creds.email),
                    urlencode(&hash),
                    urlencode(&client_id),
                    urlencode(&device_id),
                    tf,
                )
            };
            match self
                .agent
                .post(&self.url("/identity/connect/token"))
                .set("Content-Type", "application/x-www-form-urlencoded")
                .set("Accept", "application/json")
                .send_string(&body)
            {
                Ok(r) => {
                    let v: Value = r
                        .into_json()
                        .map_err(|e| crypto::GateError(format!("login json: {e}")))?;
                    eprintln!("login ok (hash scheme: {scheme})");
                    resp = Some(v);
                    break;
                }
                Err(ureq::Error::Status(code, r)) => {
                    let text = r.into_string().unwrap_or_default();
                    last_error = text.clone();
                    if text.contains("Two factor required") {
                        return crypto::err(format!(
                            "2fa: 这个账号开启了两步验证。两种走法：① 在「两步验证码」里填 6 位动态码再测（一次性，只对测试有效）；\
                             ② 填个人 API key（client_id / client_secret）——API key 跳过两步验证，\
                             保存配置后运行时不需人工输入，这是推荐路径；主口令仍然必须填，它只负责解密。服务端原文：{text}"
                        ));
                    }
                    let wrong_password = text.contains("Username or password is incorrect")
                        || text.contains("invalid_grant")
                        || code == 401;
                    if fetch_mode == Fetch::Password && wrong_password && scheme == "auth" {
                        continue; // try the legacy scheme
                    }
                    if fetch_mode == Fetch::ApiKey {
                        return crypto::err(format!(
                            "login -> {code}: {text}\nAPI key 被拒：client_id 必须是 user.<uuid> 形式，\
                             secret 是那串 64 位；两者都要填，缺一个就会退回主口令登录。"
                        ));
                    }
                    let hint = if self.creds.client_id.is_empty() {
                        "邮箱或主口令不对（主口令区分大小写，是解锁 vault 的那个密码）。\
                         两种登录方式都试过了。"
                    } else {
                        "主口令登录被拒；只想用 API key 的话 client_id / client_secret 要都填。"
                    };
                    return crypto::err(format!("login -> {code}: {text}\n{hint}"));
                }
                Err(e) => return crypto::err(format!("login: {e}")),
            }
        }
        let resp = resp.ok_or_else(|| {
            crypto::GateError(format!("login: 所有登录方式都被拒绝：{last_error}"))
        })?;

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
        let user_key_bytes = EncString::parse(key_enc)
            .and_then(|e| e.decrypt_sym(&stretched))
            .map_err(|_| {
                crypto::GateError(format!(
                    "主口令不对：用 {} 派生出的密钥解不开账号密钥（mac mismatch）。                    主口令是解锁 Bitwarden 的那个密码，不是 API key 的 secret；                    邮箱要与账号完全一致（当前 email={}，kdf={}，iterations={}）。",
                    if self.creds.client_id.is_empty() { "主口令" } else { "主口令（API key 只用于登录，解密仍靠主口令）" },
                    self.creds.email,
                    kdf,
                    iterations
                ))
            })?;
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
            key_only: false,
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

    /// This session was minted from the API key, so it must be re-minted the
    /// same way after it expires — falling back to `login()` would look for a
    /// master password this mode never stored.
    pub fn token_is_key_minted(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.key_only)
    }

    fn ensure_session(&mut self) -> Result<&Session> {
        let stale = match &self.session {
            None => true,
            Some(s) => Instant::now() >= s.expires_at,
        };
        if stale {
            match self.session.as_ref().map(|s| s.user_key.clone()) {
                Some(key) if self.token_is_key_minted() => {
                    let b64 = B64.encode([key.enc.as_slice(), key.mac.as_slice()].concat());
                    self.login_with_key(&b64)?;
                }
                _ => {
                    self.login()?;
                }
            }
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

    /// Whether a live session exists (used by the console banner).
    /// Forget the minted token and decrypted keys (the `/ui/lock` button).
    /// The caller is responsible for dropping any separately held vault key.
    pub fn lock(&mut self) {
        self.session = None;
    }

    pub fn has_session(&self) -> bool {
        self.session.is_some()
    }

    /// Base64 of the stored 64-byte user key. Keeping this instead of the
    /// master password means a restart can decrypt the vault without ever
    /// holding the operator's password (the API key mints the token).
    pub fn user_key_b64(&self) -> Option<String> {
        let s = self.session.as_ref()?;
        let mut raw = s.user_key.enc.clone();
        raw.extend_from_slice(&s.user_key.mac);
        Some(B64.encode(raw))
    }

    /// Password-free login: the account's API key mints the token and the
    /// stored user key unwraps the account key (and with it every org key).
    pub fn login_with_key(&mut self, key_b64: &str) -> Result<()> {
        if self.creds.client_id.trim().is_empty() || self.creds.client_secret.trim().is_empty() {
            return crypto::err(
                "只保存密钥的模式还需要这个账号的 API key（client_id + client_secret）来换 token",
            );
        }
        let raw = match B64.decode(key_b64.trim()) {
            Ok(v) => v,
            Err(e) => return crypto::err(format!("保存的 user key 不是合法 base64：{e}")),
        };
        let user_key = SymKey::from_bytes(&raw)?;

        let device_id = nanoid();
        let body = format!(
            "grant_type=client_credentials&client_id={}&client_secret={}&scope=api&deviceType=10&deviceIdentifier={}&deviceName=warden-gate",
            urlencode(self.creds.client_id.trim()),
            urlencode(self.creds.client_secret.trim()),
            urlencode(&device_id),
        );
        let resp = self
            .agent
            .post(&self.url("/identity/connect/token"))
            .set("Content-Type", "application/x-www-form-urlencoded")
            .set("Accept", "application/json")
            .send_string(&body);
        let v: Value = match resp {
            Ok(r) => match serde_json::from_str(&r.into_string().unwrap_or_default()) {
                Ok(v) => v,
                Err(e) => return crypto::err(format!("token 响应不是 JSON：{e}")),
            },
            Err(ureq::Error::Status(code, r)) => {
                let text = r.into_string().unwrap_or_default();
                return crypto::err(format!(
                    "key-only 登录 -> {code}: {text}（API key 无效，或这个账号没有 API key）"
                ));
            }
            Err(e) => return crypto::err(format!("key-only 登录失败：{e}")),
        };
        let token = match v.get("access_token").and_then(Value::as_str) {
            Some(t) => t.to_string(),
            None => return crypto::err("token 响应里没有 access_token"),
        };
        let private_key = match v.get("PrivateKey").and_then(Value::as_str) {
            Some(pk) if !pk.is_empty() => {
                Some(crypto::load_private_key(&EncString::parse(pk)?, &user_key)?)
            }
            _ => None,
        };
        eprintln!("login ok (key-only: api key + stored user key)");
        self.session = Some(Session {
            token,
            user_key,
            private_key,
            key_only: true,
            kdf: 0,
            iterations: 0,
            expires_at: Instant::now() + Duration::from_secs(3600),
        });
        self.sync().map(|_| ())
    }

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

#[cfg(test)]
mod key_only_tests {
    use super::*;

    fn stub(client_id: &str, client_secret: &str) -> Client {
        Client::new(Creds {
            base: "http://127.0.0.1:1".to_string(),
            email: "gate@example.com".to_string(),
            password: String::new(),
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            two_factor: String::new(),
            two_factor_provider: 0,
        })
    }

    #[test]
    fn key_only_login_needs_an_api_key_before_touching_the_network() {
        let mut c = stub("", "");
        let e = c.login_with_key("AAAA").unwrap_err();
        assert!(e.0.contains("API key"), "{e}");
    }

    #[test]
    fn key_only_login_rejects_a_bad_base64_key() {
        let mut c = stub("user.abc", "secret");
        let e = c.login_with_key("!!! not base64 !!!").unwrap_err();
        assert!(e.0.contains("base64"), "{e}");
    }

    #[test]
    fn key_only_login_rejects_a_key_of_the_wrong_length() {
        let mut c = stub("user.abc", "secret");
        let e = c.login_with_key("AAAA").unwrap_err();
        assert!(e.0.contains("expected 64"), "{e}");
    }

    #[test]
    fn the_stored_key_roundtrips_into_a_usable_sym_key() {
        let mut c = stub("user.abc", "secret");
        let raw: Vec<u8> = (0u8..64).collect();
        c.session = Some(Session {
            token: "t".to_string(),
            user_key: SymKey::from_bytes(&raw).unwrap(),
            private_key: None,
            key_only: true,
            kdf: 0,
            iterations: 0,
            expires_at: Instant::now(),
        });
        let b64 = c.user_key_b64().expect("session key");
        assert_eq!(b64.len(), 88);
        let back = SymKey::from_bytes(&B64.decode(&b64).unwrap()).unwrap();
        assert_eq!(back.enc, raw[..32]);
        assert_eq!(back.mac, raw[32..64]);
    }
}

#[cfg(test)]
mod capability_tests {
    use super::*;

    /// No session, unreachable base: every assertion here stays off the wire.
    fn probe_client() -> Client {
        Client::new(Creds {
            base: "http://127.0.0.1:1".to_string(),
            email: "gate@example.com".to_string(),
            password: String::new(),
            client_id: "user.abc".to_string(),
            client_secret: "secret".to_string(),
            two_factor: String::new(),
            two_factor_provider: 0,
        })
    }

    #[test]
    fn capabilities_without_session_returns_empty() {
        let c = probe_client();
        assert!(!c.has_session());
        let caps = c.capabilities().expect("missing session is not an error");
        assert!(caps.is_empty(), "expected no capabilities, got {caps:?}");
    }

    #[test]
    fn capability_names_roundtrip() {
        assert_eq!(
            Capability::TrustedDeviceVerification.as_str(),
            "trusted-device-verification"
        );
        assert_eq!(
            Capability::TrustedDeviceEncryption.as_str(),
            "trusted-device-encryption"
        );
        // Each name must map back to exactly one variant, otherwise /healthz
        // and the probe loop could disagree about what was detected.
        for (path, capability) in CANDIDATES.iter() {
            let named: Vec<Capability> = CANDIDATES
                .iter()
                .filter(|(_, other)| other.as_str() == capability.as_str())
                .map(|(_, other)| *other)
                .collect();
            assert_eq!(named, vec![*capability], "duplicate name via {path}");
        }
    }

    #[test]
    fn capability_variants_are_distinct() {
        assert_ne!(
            Capability::TrustedDeviceVerification,
            Capability::TrustedDeviceEncryption
        );
        assert_eq!(
            Capability::TrustedDeviceVerification,
            Capability::TrustedDeviceVerification
        );
    }

    #[test]
    fn candidates_cover_both_pr_routes() {
        assert_eq!(CANDIDATES.len(), 2);
        assert!(CANDIDATES.iter().any(|(path, capability)| {
            *path == "/api/trusted-devices/verification/status"
                && *capability == Capability::TrustedDeviceVerification
        }));
        assert!(CANDIDATES.iter().any(|(path, capability)| {
            *path == "/api/devices/trusted-encryption-status"
                && *capability == Capability::TrustedDeviceEncryption
        }));
        for (path, _) in CANDIDATES.iter() {
            assert!(path.starts_with("/api/"), "not an API path: {path}");
            assert!(!path.ends_with('/'), "path should not end in '/': {path}");
        }
    }
}
