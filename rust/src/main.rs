//! warden-gate: single-binary MCP gate for Vaultwarden.

mod audit;
mod backup;
mod bw;
mod console;
mod crypto;
mod deny;
mod devices;
mod mcp;
mod ntfy;
mod oauth;
mod policy;
mod push;
mod store;
mod templates;
mod ttl;
mod unlock;

use std::net::SocketAddr;
use std::sync::Mutex;

use axum::extract::{Query, Request as HttpRequest, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use std::sync::Arc;

use bw::{Client, Creds, Item};
use console::console_ok;
use crypto::Result as CResult;
use store::{now, Request, Store};

/// One collection the gate may read: the id that Vaultwarden knows, and the
/// label humans and agents type. The first entry of `Config::collections` is the
/// default for read-only tools.
#[derive(Clone, Debug, PartialEq)]
pub struct Coll {
    pub id: String,
    pub label: String,
}

/// Parse `COLLECTIONS="<id>:<label>,<id2>:<label2>"`, falling back to the
/// single-collection shorthand (`COLLECTION_ID` + `COLLECTION_LABEL`).
///
/// Labels are the addressing key, so they must be unique and must not contain
/// the delimiters. Ids must be unique too. An empty id is always an error; an
/// empty input with an empty shorthand means "not configured yet", which the
/// wizard fixes, not a parse error.
pub fn parse_collections(
    raw: &str,
    shorthand_id: &str,
    shorthand_label: &str,
) -> std::result::Result<Vec<Coll>, String> {
    const MAX: usize = 8;
    let mut out: Vec<Coll> = Vec::new();
    let raw = raw.trim();
    if raw.is_empty() {
        let id = shorthand_id.trim();
        if id.is_empty() {
            return Ok(out);
        }
        let label = match shorthand_label.trim() {
            "" => "AgentSecrets".to_string(),
            l => l.to_string(),
        };
        return Ok(vec![Coll {
            id: id.to_string(),
            label,
        }]);
    }
    for (n, entry) in raw.split(',').enumerate() {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(format!("COLLECTIONS: entry {} is empty", n + 1));
        }
        let (id, label) = match entry.split_once(':') {
            Some((id, label)) => (id.trim(), label.trim()),
            None => (entry, ""),
        };
        if id.is_empty() {
            return Err(format!(
                "COLLECTIONS: entry {} has no id ({entry:?})",
                n + 1
            ));
        }
        let label = if label.is_empty() {
            id.chars().take(8).collect::<String>()
        } else {
            label.to_string()
        };
        if label.contains(',') || label.contains(':') {
            return Err(format!(
                "COLLECTIONS: label {label:?} must not contain ':' or ','"
            ));
        }
        if out.iter().any(|c| c.id == id) {
            return Err(format!("COLLECTIONS: duplicate id {id}"));
        }
        if out.iter().any(|c| c.label.eq_ignore_ascii_case(&label)) {
            return Err(format!("COLLECTIONS: duplicate label {label:?}"));
        }
        out.push(Coll {
            id: id.to_string(),
            label,
        });
    }
    if out.len() > MAX {
        return Err(format!(
            "COLLECTIONS: at most {MAX} entries (got {})",
            out.len()
        ));
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct Config {
    pub debug: bool,
    pub base_url: String,
    pub email: String,
    pub password: String,
    pub org_id: String,
    /// Never empty once configuration succeeds; `collections[0]` is the default.
    pub collections: Vec<Coll>,
    pub upstream_note: String,
    pub db_path: String,
    pub gate_token: String,
    pub ui_user: String,
    pub ui_pass: String,
    pub approve_secret: String,
    /// Signs console session cookies. Empty means "derive from
    /// `approve_secret`", which is what pre-rotation installs have; a rotation
    /// mints one so later rotations stop logging the operator out.
    pub session_secret: String,
    pub retired_approve: Vec<String>,
    pub public_base: String,
    pub client_id: String,
    pub client_secret: String,
    /// 64-byte vault user key (base64). When set, the runtime mints the token
    /// with the API key and decrypts with this key instead of the password.
    pub user_key: String,
    /// "account" (口令落盘), "key" (只存 user key), "manual" (每次临时授权).
    pub auth_mode: String,
    /// How long an unlocked vault key stays in memory (minutes).
    pub unlock_minutes: u64,
    pub once_ttl: u64,
    pub request_ttl: u64,
    pub port: u16,
    /// Second listener for the LAN-only routes (`/token`, `/ui`, `/healthz`).
    /// `0` disables it and everything stays on `port`.
    pub internal_port: u16,
    /// OIDC issuer; when set, the token and introspection endpoints are
    /// discovered from `<issuer>/.well-known/openid-configuration`.
    pub oidc_issuer: String,
    /// Explicit endpoints, for providers without discovery or for pinning.
    pub oidc_token_url: String,
    pub oidc_introspect_url: String,
    pub oidc_client_id: String,
    pub oidc_client_secret: String,
    pub auth_cache_secs: u64,
    /// Optional shared secret required on `/token` (in addition to the network).
    pub internal_token: String,
    /// base64url P-256 scalar used to sign VAPID JWTs; empty disables push.
    pub vapid_private: String,
    pub vapid_subject: String,
    pub push_ttl: u32,
    pub push_path: String,
    /// Per-device registry (append-only JSONL).
    pub devices_path: String,
    /// Topic prefix for bound devices: `wg-<name>-<8 hex>`.
    pub device_prefix: String,
    /// Names the agent may never even ask for. Read once at startup, so the
    /// console can show exactly what is in force.
    pub deny: deny::Deny,
    /// What shape a grant may take, per name. Read once at startup for the
    /// same reason as the deny-list: the console must show what is in force.
    pub policy: policy::Policy,
    /// Per-kind TTL overrides (`GATE_TTL_FILE`), read once at startup.
    pub ttl: ttl::Ttl,
    /// Public base of the ntfy server, used for the app deep link and QR.
    pub ntfy_public: String,
    /// ntfy channel; empty `NTFY_TOPIC` disables it.
    pub ntfy: ntfy::Ntfy,
    /// Where the first-run wizard stores what it collected. Values here win
    /// over the environment so a wizard run does not need the file edited by
    /// hand afterwards.
    pub setup_path: String,
    /// `host:port` that must be reachable before a console login is accepted
    /// (`GATE_LOGIN_PROBE`, else the host of `OIDC_ISSUER`). `None` disables
    /// the gate.
    pub login_probe: Option<(String, u16)>,
    /// `GATE_LOGIN_REQUIRE_INTERNAL=0` turns the login gate off.
    pub login_require_internal: bool,
    /// Console session lifetime in hours (default 12).
    pub session_hours: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct SfColl {
    #[serde(default)]
    id: String,
    #[serde(default)]
    label: String,
}

/// What `/setup` writes. Every field is optional: an empty string means "keep
/// whatever the environment said", which is what lets the wizard collect only
/// the handful of values a first run actually needs.
#[derive(Debug, Default, Deserialize)]
struct SetupFile {
    #[serde(default)]
    bw_host: String,
    #[serde(default)]
    bw_email: String,
    #[serde(default)]
    bw_password: String,
    #[serde(default)]
    bw_client_id: String,
    #[serde(default)]
    bw_client_secret: String,
    #[serde(default)]
    user_key_b64: String,
    #[serde(default)]
    auth_mode: String,
    #[serde(default)]
    org_id: String,
    /// Single-collection shorthand written by installs before 0.5. Kept so an
    /// existing `setup.json` keeps working.
    #[serde(default)]
    collection_id: String,
    #[serde(default)]
    collection_label: String,
    /// What 0.5 writes: the full list, first entry is the default.
    #[serde(default)]
    collections: Vec<SfColl>,
    #[serde(default)]
    ui_user: String,
    #[serde(default)]
    ui_pass: String,
    #[serde(default)]
    public_base: String,
    #[serde(default)]
    approve_secret: String,
    #[serde(default)]
    session_secret: String,
    /// Present once `/ui/rotate` has minted one; empty means "no bearer
    /// enforcement" (the edge owns auth), which is the default.
    #[serde(default)]
    gate_token: String,
    /// Set by `/ui/reset`: forget the console account even when the
    /// environment still supplies `UI_USER`/`UI_PASS`.
    #[serde(default)]
    console_reset: bool,
    /// Set by `/ui/reset`: forget the vault wiring and go back to `/setup`.
    #[serde(default)]
    vault_reset: bool,
    /// Signatures produced with a secret that has since been rotated away.
    /// Without this, a restart would turn "your link is stale, rotate again"
    /// back into a plain "invalid link" — the 410 would be a lie after any
    /// container bounce, which is exactly when operators go looking.
    #[serde(default)]
    retired_approve: Vec<String>,
}

/// `GATE_LOGIN_PROBE` wins (`host:port` or a URL); otherwise the OIDC issuer
/// host is used, since that surface is the one that only exists on the internal
/// network. Returns `None` when neither is usable, which disables the gate
/// rather than locking everyone out.
fn login_probe(explicit: &str, issuer: &str) -> Option<(String, u16)> {
    fn split(raw: &str) -> Option<(String, u16)> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        let default_port = if raw.starts_with("https://") { 443 } else { 80 };
        let rest = raw
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() {
            return None;
        }
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                let port: u16 = port.parse().ok()?;
                (!host.is_empty()).then(|| (host.to_string(), port))
            }
            None => Some((authority.to_string(), default_port)),
        }
    }
    split(explicit).or_else(|| split(issuer))
}

impl Config {
    pub fn default_coll(&self) -> Option<&Coll> {
        self.collections.first()
    }

    /// Resolve an MCP argument: exact id first, then label (trimmed,
    /// case-insensitive). Ids are accepted because an operator may paste one
    /// from `setup.json`, but everything user-facing speaks labels.
    pub fn find_coll(&self, key: &str) -> Option<&Coll> {
        let key = key.trim();
        if key.is_empty() {
            return None;
        }
        self.collections.iter().find(|c| c.id == key).or_else(|| {
            self.collections
                .iter()
                .find(|c| c.label.eq_ignore_ascii_case(key))
        })
    }

    /// `"team, db"` — used in tool descriptions and error messages.
    pub fn coll_labels(&self) -> String {
        self.collections
            .iter()
            .map(|c| c.label.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// True while the console cannot work yet: the wizard is offered, the vault
    /// session is deferred and `/mcp` answers 503 instead of pretending.
    pub fn needs_setup(&self) -> bool {
        // manual mode never logs in on its own: it is authorized from the
        // console, so it needs neither an email nor a secret to be "set up".
        let vault_ok = self.auth_mode == "manual"
            || self.auth_mode == "pwa"
            || (!self.email.trim().is_empty()
                && (!self.password.trim().is_empty() || !self.user_key.trim().is_empty()));
        !vault_ok
            || self.org_id.trim().is_empty()
            || self.collections.is_empty()
            || (self.session_secret.is_empty() && self.approve_secret == "change-me-too")
        // The placeholder only blocks when nothing was ever minted: a box
        // that rotated (or whose wizard run minted a secret) is configured,
        // even though the env still carries the default. Without this, the
        // first rotation reopened /setup and blanked ui_pass on every
        // deployment that authenticates at the edge.
    }

    fn with_setup_file(mut self) -> Self {
        let raw = match std::fs::read_to_string(&self.setup_path) {
            Ok(r) => r,
            Err(_) => return self,
        };
        let f: SetupFile = match serde_json::from_str(&raw) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("setup file {} is not valid JSON: {e}", self.setup_path);
                return self;
            }
        };
        fn take(dst: &mut String, v: &str) {
            let v = v.trim();
            if !v.is_empty() {
                *dst = v.to_string();
            }
        }
        take(&mut self.base_url, &f.bw_host);
        take(&mut self.email, &f.bw_email);
        take(&mut self.password, &f.bw_password);
        take(&mut self.client_id, &f.bw_client_id);
        take(&mut self.client_secret, &f.bw_client_secret);
        take(&mut self.user_key, &f.user_key_b64);
        take(&mut self.auth_mode, &f.auth_mode);
        take(&mut self.org_id, &f.org_id);
        if !f.collections.is_empty() {
            let mut list: Vec<Coll> = Vec::new();
            for c in &f.collections {
                let id = c.id.trim();
                if id.is_empty() {
                    continue;
                }
                let label = match c.label.trim() {
                    "" => id.chars().take(8).collect::<String>(),
                    l => l.to_string(),
                };
                list.push(Coll {
                    id: id.to_string(),
                    label,
                });
            }
            if !list.is_empty() {
                self.collections = list;
            }
        } else if !f.collection_id.trim().is_empty() {
            let label = match f.collection_label.trim() {
                "" => "AgentSecrets".to_string(),
                l => l.to_string(),
            };
            self.collections = vec![Coll {
                id: f.collection_id.trim().to_string(),
                label,
            }];
        }
        take(&mut self.ui_user, &f.ui_user);
        take(&mut self.ui_pass, &f.ui_pass);
        take(&mut self.public_base, &f.public_base);
        take(&mut self.approve_secret, &f.approve_secret);
        take(&mut self.session_secret, &f.session_secret);
        if !f.retired_approve.is_empty() {
            self.retired_approve = f.retired_approve;
        }
        take(&mut self.gate_token, &f.gate_token);
        if f.console_reset {
            self.ui_user.clear();
            self.ui_pass.clear();
        }
        if f.vault_reset {
            self.email.clear();
            self.password.clear();
            self.client_id.clear();
            self.client_secret.clear();
            self.org_id.clear();
            self.collections.clear();
        }
        self
    }

    fn from_env() -> Self {
        let env = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
        let cfg = Self {
            base_url: env("BW_HOST", "http://vaultwarden:80"),
            email: env("BW_EMAIL", ""),
            password: env("BW_PASSWORD", ""),
            client_id: env("BW_CLIENTID", ""),
            client_secret: env("BW_CLIENTSECRET", ""),
            user_key: env("GATE_USER_KEY", ""),
            auth_mode: env("GATE_AUTH_MODE", ""),
            unlock_minutes: env("GATE_UNLOCK_MINUTES", "15")
                .trim()
                .parse()
                .unwrap_or(15),
            org_id: env("ORG_ID", ""),
            collections: parse_collections(
                &env("COLLECTIONS", ""),
                &env("COLLECTION_ID", ""),
                &env("COLLECTION_LABEL", "AgentSecrets"),
            )
            .unwrap_or_else(|e| {
                eprintln!("config error: {e}");
                std::process::exit(2);
            }),
            upstream_note: env("UPSTREAM_NOTE", ""),
            db_path: env("GATE_DB", "/data/requests.jsonl"),
            gate_token: env("GATE_TOKEN", ""),
            ui_user: env("UI_USER", "owner"),
            // Empty by default: the console account is claimed from /ui/init
            // on first use instead of shipping a password everyone knows.
            ui_pass: env("UI_PASS", ""),
            approve_secret: env("APPROVE_SECRET", "change-me-too"),
            session_secret: env("GATE_SESSION_SECRET", ""),
            retired_approve: Vec::new(),
            public_base: env("PUBLIC_BASE", "http://localhost:3200"),
            once_ttl: env("ONCE_TTL_SECONDS", "600").parse().unwrap_or(600),
            request_ttl: env("REQUEST_TTL_SECONDS", "3600").parse().unwrap_or(3600),
            port: env("PORT", "3200").parse().unwrap_or(3200),
            internal_port: env("GATE_INTERNAL_PORT", "0").parse().unwrap_or(0),
            // OIDC_* is the documented name; RAUTHY_* is still honoured so an
            // existing .env keeps working after the generic rename.
            oidc_issuer: env("OIDC_ISSUER", &env("RAUTHY_ISSUER", "")),
            oidc_token_url: env("OIDC_TOKEN_URL", &env("RAUTHY_TOKEN_URL", "")),
            oidc_introspect_url: env("OIDC_INTROSPECT_URL", &env("RAUTHY_INTROSPECT_URL", "")),
            oidc_client_id: env("OIDC_CLIENT_ID", &env("RAUTHY_CLIENT_ID", "")),
            oidc_client_secret: env("OIDC_CLIENT_SECRET", &env("RAUTHY_CLIENT_SECRET", "")),
            auth_cache_secs: env("AUTH_CACHE_SECONDS", "60").parse().unwrap_or(60),
            internal_token: env("GATE_INTERNAL_TOKEN", ""),
            vapid_private: env("VAPID_PRIVATE_KEY", ""),
            vapid_subject: env("VAPID_SUBJECT", "mailto:admin@example.com"),
            push_ttl: env("PUSH_TTL_SECONDS", "300").parse().unwrap_or(300),
            push_path: env("PUSH_SUBS_FILE", "/data/push_subs.jsonl"),
            devices_path: env("GATE_DEVICES_FILE", "/data/devices.jsonl"),
            device_prefix: env("GATE_DEVICE_PREFIX", "wg"),
            deny: deny::Deny::load(&env("GATE_DENY_FILE", "/data/deny.txt")),
            policy: policy::Policy::load(&env("GATE_POLICY_FILE", "/data/policy.txt")),
            ttl: ttl::Ttl::load(&env("GATE_TTL_FILE", "/data/ttl.txt")),
            ntfy_public: env("NTFY_PUBLIC_URL", ""),
            ntfy: ntfy::Ntfy::new(
                env("NTFY_URL", "https://ntfy.sh"),
                env("NTFY_TOPIC", ""),
                env("NTFY_TOKEN", ""),
                env("GATE_TLS_INSECURE", "") == "1",
            ),
            debug: env("GATE_DEBUG", "") == "1",
            setup_path: env("SETUP_FILE", "/data/setup.json"),
            login_probe: login_probe(
                &env("GATE_LOGIN_PROBE", ""),
                &env("OIDC_ISSUER", &env("RAUTHY_ISSUER", "")),
            ),
            login_require_internal: !matches!(
                env("GATE_LOGIN_REQUIRE_INTERNAL", "1").as_str(),
                "0" | "false" | "off" | "no"
            ),
            session_hours: env("GATE_SESSION_HOURS", "12").parse().unwrap_or(12),
        };
        cfg.with_setup_file()
    }
}

#[derive(Debug, Clone)]
pub struct Secrets {
    pub approve: String,
    pub token: String,
    /// True once `/ui/rotate` replaced the approve secret; from then on the
    /// in-memory value wins over anything on disk.
    pub rotated: bool,
    /// Empty until a rotation mints one (see `session_secret`).
    pub session: String,
    /// Newest first, at most three. Only used to tell "forged" from "signed
    /// with a secret we rotated away".
    pub retired: Vec<String>,
}

pub struct AppState {
    pub cfg: Config,
    pub client: Mutex<Client>,
    pub store: Store,
    pub oauth: Option<oauth::Oauth>,
    /// Set when an IdP was configured but could not be prepared. The public
    /// surface then answers 503 instead of falling back to "no auth".
    pub auth_error: Option<String>,
    pub push: push::Pusher,
    pub ntfy: ntfy::Ntfy,
    pub devices: std::sync::Arc<devices::Devices>,
    /// One-time token for `/setup`; printed at boot, empty once configured.
    pub setup_token: String,
    /// Key handed over by the PWA, held in memory only (see `unlock`).
    pub unlock: unlock::Unlocker,
    /// Console account claimed from `/ui/init` (or reset to empty by
    /// `/ui/reset`). `None` means "whatever the configuration says".
    pub admin: Mutex<Option<(String, String)>>,
    /// Capabilities probed once at startup (see `bw::Client::capabilities`);
    /// reported by /healthz so operators can tell "not merged upstream" from
    /// "merged but misconfigured".
    pub caps: Mutex<Vec<String>>,
    /// Live copies of the two bearer-style secrets. They are read from
    /// `cfg` at boot and can be replaced at runtime by `/ui/rotate`; retired
    /// approval secrets are kept so an old link can answer 410 instead of a
    /// bare 403.
    pub secrets: Mutex<Secrets>,
    user_id: Mutex<String>,
}

impl AppState {
    fn secrets_guard(&self) -> std::sync::MutexGuard<'_, Secrets> {
        self.secrets.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Current approval/link signing secret (may differ from `cfg` after a
    /// rotation).
    ///
    /// When nothing was rotated yet it is re-read from the live config, which
    /// `main` swaps for the merged `setup.json` *after* `/healthz` already
    /// answers — so a box seeded with a file must sign links with what the
    /// file says, not with the env default captured at boot.
    pub fn approve_secret(&self) -> String {
        let cfg = self.cfg.approve_secret.clone();
        let mut s = self.secrets_guard();
        if !s.rotated && cfg != s.approve {
            s.approve = cfg.clone();
            return cfg;
        }
        s.approve.clone()
    }

    /// Current shared bearer token; empty means "no token enforcement".
    pub fn gate_token(&self) -> String {
        self.secrets_guard().token.clone()
    }

    /// Secret that signs console session cookies, read live: the first
    /// rotation mints one, and every session issued after it must use it
    /// without waiting for a restart.
    pub fn session_secret(&self) -> String {
        let live = self.secrets_guard().session.clone();
        if live.is_empty() {
            self.approve_secret()
        } else {
            live
        }
    }

    /// The minted session secret, or empty when sessions still ride on the
    /// approval secret. Used by writers that must not bake in the fallback.
    pub fn session_secret_if_minted(&self) -> String {
        self.secrets_guard().session.clone()
    }

    /// True while sessions are still signed with the approval secret.
    pub fn session_inherits_approve(&self) -> bool {
        self.secrets_guard().session.is_empty()
    }

    /// Mint the session secret once, on the first rotation. Returns true when
    /// this call is the one that set it.
    pub fn mint_session_secret(&self, value: &str) -> bool {
        let mut s = self.secrets_guard();
        if s.session.is_empty() {
            s.session = value.to_string();
            true
        } else {
            false
        }
    }

    /// Retired approval secrets, newest first, capped at three.
    pub fn retired_secrets(&self) -> Vec<String> {
        self.secrets_guard().retired.clone()
    }

    /// Install the live approve secret (used when the plaintext wizard mints
    /// one because the box only had the placeholder).
    pub fn set_approve_secret(&self, value: &str) {
        let mut s = self.secrets_guard();
        s.approve = value.to_string();
        s.rotated = true;
    }

    /// Replace one secret. Returns the new value; the caller persists it.
    pub fn rotate_secret(&self, what: &str) -> String {
        let fresh = if what == "token" {
            devices::rand_hex(24)
        } else {
            devices::rand_hex(32)
        };
        let mut s = self.secrets_guard();
        if what == "token" {
            s.token = fresh.clone();
        } else {
            s.rotated = true;
            let old = std::mem::replace(&mut s.approve, fresh.clone());
            if !old.is_empty() {
                s.retired.insert(0, old);
                s.retired.truncate(3);
            }
        }
        fresh
    }

    fn new(cfg: Config) -> Self {
        let setup_token = if cfg.needs_setup() {
            use rand::RngCore;
            let mut b = [0u8; 4];
            rand::thread_rng().fill_bytes(&mut b);
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        } else {
            String::new()
        };
        let client = Client::new(Creds {
            base: cfg.base_url.clone(),
            email: cfg.email.clone(),
            password: cfg.password.clone(),
            client_id: cfg.client_id.clone(),
            client_secret: cfg.client_secret.clone(),
            // Runtime logins must work unattended, so no one-time code here: an
            // account with 2FA needs an API key at runtime.
            two_factor: String::new(),
            two_factor_provider: 0,
        });
        let store = Store::open(&cfg.db_path);
        // Authentication by bearer token is only enforced when an IdP is
        // configured; otherwise the edge is expected to do it (and the gate
        // says so in /healthz).
        let insecure_idp =
            cfg.oidc_issuer.starts_with("https") && std::env::var("GATE_TLS_INSECURE").is_ok();
        let (oauth, auth_error) = if !cfg.oidc_issuer.is_empty() {
            match oauth::Oauth::discover(
                &cfg.oidc_issuer,
                cfg.oidc_client_id.clone(),
                cfg.oidc_client_secret.clone(),
                insecure_idp,
                cfg.auth_cache_secs,
            ) {
                Ok(o) => {
                    eprintln!(
                        "oidc: discovered {} (token {} / introspect {})",
                        o.issuer, o.token_url, o.introspect_url
                    );
                    (Some(o), None)
                }
                Err(e) => {
                    // Fail closed: a configured-but-broken IdP must not turn the
                    // gate into an open relay.
                    eprintln!("oidc: discovery failed: {e}");
                    (None, Some(e))
                }
            }
        } else if !cfg.oidc_token_url.is_empty() && !cfg.oidc_introspect_url.is_empty() {
            (
                Some(oauth::Oauth::new(
                    cfg.oidc_token_url.clone(),
                    cfg.oidc_introspect_url.clone(),
                    cfg.oidc_client_id.clone(),
                    cfg.oidc_client_secret.clone(),
                    cfg.base_url.starts_with("https") && std::env::var("GATE_TLS_INSECURE").is_ok(),
                    cfg.auth_cache_secs,
                )),
                None,
            )
        } else {
            (None, None)
        };
        let vapid = if cfg.vapid_private.is_empty() {
            None
        } else {
            match push::Vapid::from_b64(&cfg.vapid_private, &cfg.vapid_subject) {
                Ok(v) => Some(v),
                Err(e) => {
                    eprintln!("VAPID_PRIVATE_KEY rejected: {e}; push disabled");
                    None
                }
            }
        };
        let pusher = push::Pusher::open(&cfg.push_path, vapid, cfg.push_ttl);
        let ntfy_channel = cfg.ntfy.clone();
        let devices = std::sync::Arc::new(devices::Devices::open(&cfg.devices_path));
        let unlocker = unlock::Unlocker::new(cfg.unlock_minutes);
        let secrets = Secrets {
            approve: cfg.approve_secret.clone(),
            token: cfg.gate_token.clone(),
            rotated: false,
            session: cfg.session_secret.clone(),
            retired: cfg.retired_approve.iter().rev().take(3).cloned().collect(),
        };
        Self {
            cfg,
            client: Mutex::new(client),
            push: pusher,
            ntfy: ntfy_channel,
            devices,
            store,
            oauth,
            auth_error,
            setup_token,
            unlock: unlocker,
            admin: Mutex::new(None),
            caps: Mutex::new(Vec::new()),
            secrets: Mutex::new(secrets),
            user_id: Mutex::new(String::new()),
        }
    }

    /// (user, password) currently valid for the console. The `/ui/init` and
    /// `/ui/reset` flows write straight into the mutex so the change is live
    /// while the on-disk copy is what survives a restart.
    pub(crate) fn admin_creds(&self) -> (String, String) {
        if let Some((u, p)) = self.admin.lock().expect("admin lock").clone() {
            return (u, p);
        }
        (self.cfg.ui_user.clone(), self.cfg.ui_pass.clone())
    }

    fn user_id(&self) -> CResult<String> {
        let cached = self.user_id.lock().expect("user lock").clone();
        if !cached.is_empty() {
            return Ok(cached);
        }
        let id = self.client.lock().expect("client lock").user_id()?;
        *self.user_id.lock().expect("user lock") = id.clone();
        Ok(id)
    }

    pub fn collection_items(&self, coll: &Coll) -> std::result::Result<Vec<Item>, String> {
        let mut c = self.client.lock().expect("client lock");
        c.items_in_collection(&coll.id, &self.cfg.org_id)
            .map_err(|e| e.to_string())
    }

    pub fn personal_items(&self, term: &str) -> std::result::Result<Vec<Item>, String> {
        let uid = self.user_id().map_err(|e| e.to_string())?;
        let mut c = self.client.lock().expect("client lock");
        c.personal_matches(term, &uid).map_err(|e| e.to_string())
    }

    pub fn create_item(&self, coll: &Coll, item: &Item) -> std::result::Result<String, String> {
        let mut c = self.client.lock().expect("client lock");
        c.create_in_collection(item, &coll.id, &self.cfg.org_id)
            .map_err(|e| e.to_string())
    }

    /// The collection a request was filed against: the one the ledger recorded,
    /// or the default for rows written before 0.5.
    fn request_coll(&self, req: &Request) -> Option<Coll> {
        if req.collection_id.trim().is_empty() {
            return self.cfg.default_coll().cloned();
        }
        self.cfg
            .collections
            .iter()
            .find(|c| c.id == req.collection_id)
            .cloned()
    }

    pub fn open_request(
        &self,
        term: &str,
        args: &Value,
        item: &Item,
        coll: &Coll,
    ) -> std::result::Result<Request, String> {
        if let Some(existing) = self.store.pending().into_iter().find(|r| r.term == term) {
            // Re-asking for something already pending should not spam every
            // device, but a request that has been sitting for a while deserves
            // one more nudge — a phone bound after it was created would
            // otherwise never hear about it.
            if now().saturating_sub(existing.created_at) >= 30 {
                self.notify(&existing);
            }
            return Ok(existing);
        }
        let ttl = self.cfg.ttl.request_seconds(self.cfg.request_ttl);
        let req = mcp::make_request(term, args, item, coll, ttl);
        let saved = self.store.add(req);
        self.notify(&saved);
        Ok(saved)
    }

    /// Fan a new pending request out to every bound device. Each device has
    /// its own topic, so a revoked phone stops receiving without a rotation.
    /// Every send runs on a detached thread: a slow push service never delays
    /// an MCP call.
    fn notify(&self, req: &Request) {
        let who = if req.agent.is_empty() {
            "an agent".to_string()
        } else {
            req.agent.clone()
        };
        let base = self.cfg.public_base.clone();

        // Web Push: delivered by the browser's push service, so a phone keeps
        // receiving these long after it dropped off the VPN.
        if self.push.enabled() {
            let payload = json!({
                "title": "warden-gate",
                "body": push_body(&who, &req.item_name, &req.reason),
                "request_id": req.id,
                "url": format!("{base}/approve?id={}&mode=ask", req.id),
            });
            let pusher = self.push.clone();
            let devices = self.devices.clone();
            std::thread::spawn(move || {
                let report = pusher.broadcast_detailed(&payload);
                let mut sent = 0usize;
                let mut problems: Vec<String> = Vec::new();
                for (endpoint, ok, err) in &report {
                    if *ok {
                        sent += 1;
                    } else if !err.is_empty() {
                        problems.push(err.clone());
                    }
                    if !endpoint.is_empty() {
                        if let Some(dev) = devices.get_by_endpoint(endpoint) {
                            devices.touch(&dev.id, *ok, err);
                        }
                    }
                }
                eprintln!(
                    "push: sent={sent} devices={} problems={}",
                    report.len(),
                    problems.join("; ")
                );
            });
        }

        // ntfy: one topic per device. Targeting a specific device embeds its id
        // in the signature, so the audit trail can say who clicked.
        let mut targets: Vec<(String, String)> = self
            .devices
            .active()
            .into_iter()
            .map(|d| (d.id, d.topic))
            .collect();
        if targets.is_empty() && self.ntfy.enabled() {
            targets.push((String::new(), self.cfg.ntfy.topic.clone()));
        }
        if targets.is_empty() {
            return;
        }
        let channel = self.ntfy.clone();
        let devices = std::sync::Arc::clone(&self.devices);
        let id = req.id.clone();
        let body = ntfy_body(&who, &req.item_name, &req.reason);
        let links: Vec<(String, String, String, String, String, String)> = targets
            .into_iter()
            .map(|(dev, topic)| {
                (
                    dev.clone(),
                    topic,
                    approval_link(self, &id, "ask", &dev, &base),
                    approval_link(self, &id, "once", &dev, &base),
                    approval_link(self, &id, "clone", &dev, &base),
                    approval_link(self, &id, "deny", &dev, &base),
                )
            })
            .collect();
        std::thread::spawn(move || {
            for (dev, topic, ask, once, clone, deny) in links {
                let ok = channel.send_to(
                    &topic,
                    "warden-gate",
                    &body,
                    &ask,
                    "Use once",
                    "Clone",
                    "Deny",
                    &once,
                    &clone,
                    &deny,
                );
                if !dev.is_empty() {
                    devices.touch(&dev, ok, if ok { "" } else { "publish failed" });
                }
            }
        });
    }

    /// Follow-up message after a decision, so the notification shade stops
    /// offering buttons that would only answer `409`.
    fn settle_notice(&self, req: &Request, mode: &str, outcome: &str, dev: &str) {
        let body = match mode {
            "once" => "已批准·一次".to_string(),
            "clone" => format!("已克隆进集合：{outcome}"),
            "deny" => "已拒绝".to_string(),
            other => format!("{other}：{outcome}"),
        };
        let mut targets: Vec<String> = self.devices.active().into_iter().map(|d| d.topic).collect();
        if !dev.is_empty() {
            if let Some(d) = self.devices.get(dev) {
                targets = vec![d.topic];
            }
        }
        if targets.is_empty() && self.ntfy.enabled() {
            targets.push(self.cfg.ntfy.topic.clone());
        }
        if targets.is_empty() {
            return;
        }
        let channel = self.ntfy.clone();
        let item = req.item_name.clone();
        std::thread::spawn(move || {
            for topic in targets {
                channel.resolve_to(&topic, "warden-gate", &format!("{item}: {body}"));
            }
        });
    }

    pub fn expire_if_needed(&self, id: &str) -> Option<Request> {
        let req = self.store.get(id)?;
        // A pending request whose window closed, or an approved one-time grant
        // whose redemption window closed: both are dead once `expires_at` has
        // passed.
        let timed_out =
            now() > req.expires_at && matches!(req.status.as_str(), "pending" | "approved_once");
        if timed_out {
            return self.store.update(id, |r| r.status = "expired".into());
        }
        Some(req)
    }

    /// Decide a request: `once`, `clone` or `deny`. `source` is recorded in
    /// the audit trail (`web`, `ntfy:<device>`); `dev` is the device id whose
    /// link was used, if any.
    pub fn decide(&self, id: &str, mode: &str) -> std::result::Result<String, DecideError> {
        self.decide_as(id, mode, "web", "")
    }

    pub fn decide_as(
        &self,
        id: &str,
        mode: &str,
        source: &str,
        dev: &str,
    ) -> std::result::Result<String, DecideError> {
        let req = self.expire_if_needed(id).ok_or(DecideError::Missing)?;
        if req.status != "pending" {
            return Err(DecideError::Already(req.status.clone()));
        }
        // The policy decides what shape an approval may take. It is checked here
        // rather than only when rendering the page: a link minted before the
        // policy was tightened must not survive it.
        if let Some(why) = self
            .cfg
            .policy
            .mode_refusal_either(&req.term, &req.item_name, mode)
        {
            return Err(DecideError::Forbidden(why));
        }
        let by = source.to_string();
        let result = match mode {
            "once" => {
                let until = now() + self.cfg.ttl.redeem_seconds(self.cfg.once_ttl);
                self.store.update(id, |r| {
                    r.status = "approved_once".into();
                    r.decided_at = now();
                    r.decided_by = by.clone();
                    r.expires_at = until;
                });
                Ok("已批准·一次".into())
            }
            "clone" => {
                let items = self
                    .personal_items(&req.term)
                    .map_err(DecideError::Failed)?;
                let hit = items
                    .iter()
                    .find(|i| i.id == req.item_id)
                    .or_else(|| items.first())
                    .ok_or(DecideError::Vanished)?;
                let target = self.request_coll(&req).ok_or_else(|| {
                    DecideError::Failed(format!(
                        "集合 {} 已不在配置里，克隆取消",
                        req.collection_label
                    ))
                })?;
                match self.create_item(&target, hit) {
                    Ok(new_id) => {
                        self.store.update(id, |r| {
                            r.status = "approved_clone".into();
                            r.decided_at = now();
                            r.decided_by = by.clone();
                        });
                        Ok(format!("已克隆进 {}（{new_id}）", target.label))
                    }
                    Err(e) => {
                        self.store.update(id, |r| {
                            r.status = "clone_failed".into();
                            r.decided_at = now();
                            r.decided_by = by.clone();
                        });
                        Err(DecideError::Failed(format!("克隆失败：{e}")))
                    }
                }
            }
            "deny" => {
                self.store.update(id, |r| {
                    r.status = "denied".into();
                    r.decided_at = now();
                    r.decided_by = by.clone();
                });
                Ok("已拒绝".into())
            }
            other => Err(DecideError::Failed(format!("未知操作：{other}"))),
        };
        if let Ok(msg) = &result {
            self.settle_notice(&req, mode, msg, dev);
        }
        result
    }
}

/// Why a decision could not be applied. The console turns each variant into a
/// page a human can act on instead of the raw English string the store used to
/// leak (`request is already expired`).
#[derive(Debug, Clone)]
pub enum DecideError {
    /// No such request id (typo, pruned, or a link from a wiped store).
    Missing,
    /// The request is no longer `pending`; carries the state it moved to.
    Already(String),
    /// Approving a clone needs the item, and the vault no longer has it.
    Vanished,
    /// The vault said no.
    Failed(String),
    /// The policy said this shape is not allowed for this name. Separate from
    /// `Failed`, which speaks for the vault: a 403 says "you may not", a 409
    /// says "not now".
    Forbidden(String),
}

impl DecideError {
    pub fn state(&self) -> &str {
        match self {
            DecideError::Missing => "missing",
            DecideError::Already(s) => s.as_str(),
            DecideError::Vanished => "vanished",
            DecideError::Failed(_) => "failed",
            DecideError::Forbidden(_) => "forbidden",
        }
    }

    pub(crate) fn detail(&self) -> String {
        match self {
            DecideError::Missing => String::new(),
            DecideError::Already(_) => String::new(),
            DecideError::Vanished => "保险库里已经找不到这一条了。".to_string(),
            DecideError::Forbidden(why) => why.clone(),
            DecideError::Failed(e) => e.clone(),
        }
    }
}

/// Human-friendly age for the console tables; the screenshot in the README is
/// the only place a raw epoch would look out of place, and it reads better
/// everywhere else too.
fn ago(ts: u64) -> String {
    let now = now();
    if ts == 0 || ts > now {
        return "-".to_string();
    }
    let d = now - ts;
    match d {
        0..=59 => "刚刚".to_string(),
        60..=3599 => format!("{} 分钟前", d / 60),
        3600..=86399 => format!("{} 小时前", d / 3600),
        _ => format!("{} 天前", d / 86400),
    }
}

/// Request states are stable identifiers; the console shows them in Chinese.
fn status_label(s: &str) -> &'static str {
    match s {
        "pending" => "待审批",
        "approved_once" => "已批准·一次",
        "approved_clone" => "已批准·克隆",
        "used" => "已使用",
        "cloned" => "已克隆",
        "denied" => "已拒绝",
        "expired" => "已过期",
        "clone_failed" => "克隆失败",
        _ => "未知",
    }
}

fn hmac_hex(secret: &str, msg: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(msg.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Fully-qualified, signed approval URL for one device's notification.
fn approval_link(st: &AppState, id: &str, mode: &str, dev: &str, base: &str) -> String {
    format!(
        "{base}/approve?id={id}&mode={mode}&dev={dev}&{}",
        sign_for(st, id, mode, dev)
    )
}

/// Collapse whitespace and cut a free-text field down to something that fits
/// in a notification body. Agents write reasons in one sentence; phones render
/// about two lines before truncating on their own.
/// One-line body for a Web Push notification: `{who} wants {item} — {why}`.
fn push_body(who: &str, item: &str, reason: &str) -> String {
    let why = one_line(reason, 60);
    let mut line = format!("{who} wants {item}");
    if !why.is_empty() {
        line.push_str(" — ");
        line.push_str(&why);
    }
    line
}

/// ntfy gets the reason on its own line: the first line stays short enough to
/// read in the notification shade, the second explains the ask.
fn ntfy_body(who: &str, item: &str, reason: &str) -> String {
    let why = one_line(reason, 90);
    let mut line = format!("{who} wants {item}");
    if !why.is_empty() {
        line.push('\n');
        line.push_str(&why);
    }
    line
}

pub(crate) fn one_line(s: &str, max: usize) -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        return flat;
    }
    let cut: String = flat.chars().take(max.saturating_sub(1)).collect();
    format!("{cut}…")
}

fn sign(st: &AppState, id: &str, mode: &str) -> String {
    sign_for(st, id, mode, "")
}

/// Signature over `id|mode|exp`, extended with the device id when the link is
/// bound to one device. Longer payload = the click can be attributed later.
fn sign_for(st: &AppState, id: &str, mode: &str, dev: &str) -> String {
    let exp = now() + 900;
    let msg = if dev.is_empty() {
        format!("{id}|{mode}|{exp}")
    } else {
        format!("{id}|{mode}|{exp}|{dev}")
    };
    let sig = hmac_hex(&st.approve_secret(), &msg);
    format!("exp={exp}&sig={sig}")
}

/// Why a signature check failed matters: "signed with a secret we rotated
/// away" is a 410 with an explanation, everything else is a plain 403.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Sig {
    Ok,
    Rotated,
    Bad,
}

fn verify(st: &AppState, id: &str, mode: &str, exp: u64, sig: &str, dev: &str) -> Sig {
    if exp < now() {
        return Sig::Bad;
    }
    let mut candidates = vec![format!("{id}|{mode}|{exp}")];
    if !dev.is_empty() {
        candidates.insert(0, format!("{id}|{mode}|{exp}|{dev}"));
    }
    let matches = |secret: &str| {
        candidates
            .iter()
            .any(|msg| ct_eq(&hmac_hex(secret, msg), sig))
    };
    // Read the live secret through the accessor: it follows `cfg` until the
    // first rotation, and `cfg` is swapped for the merged setup.json after
    // the process is already serving.
    let live = st.approve_secret();
    let retired = st.retired_secrets();
    let mut order: Vec<String> = std::iter::once(live.clone())
        .chain(retired.iter().cloned())
        .collect();
    // Shortest first: a retired secret may itself be reused as the live one
    // after a re-seed, and a link signed with the *other* value of the same
    // bytes would then be reported as "rotated" instead of "ok".
    order.sort_by_key(|s| s.len());
    for (i, cand) in order.iter().enumerate() {
        if matches(cand) {
            return if i == 0 || cand == &live {
                Sig::Ok
            } else {
                Sig::Rotated
            };
        }
    }
    Sig::Bad
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

async fn healthz(State(st): State<std::sync::Arc<AppState>>) -> Json<Value> {
    healthz_json(&st, true)
}

/// Same report without the cached service token: the public listener may be
/// reachable by every agent host, and that token is a full credential.
async fn healthz_public(State(st): State<std::sync::Arc<AppState>>) -> Json<Value> {
    healthz_json(&st, false)
}

// ---------------------------------------------------------------- PWA unlock
//
// The browser holds the vault key; this process holds it only for a while after
// a signed, encrypted hand-over. See `rust/src/unlock.rs` for the protocol.

#[derive(Deserialize)]
struct PwaRegBody {
    name: Option<String>,
    owner: Option<String>,
    public_key: String,
}

#[derive(Deserialize)]
struct UnlockBody {
    device: String,
    nonce: String,
    ts: u64,
    sig: String,
    eph: String,
    iv: String,
    #[serde(rename = "box")]
    boxed: String,
}

fn api_error(code: StatusCode, msg: impl Into<String>) -> Response {
    (
        code,
        [("content-type", "application/json; charset=utf-8")],
        json!({ "error": msg.into() }).to_string(),
    )
        .into_response()
}

fn see_other(location: &str) -> Response {
    ([("location", location.to_string())], StatusCode::SEE_OTHER).into_response()
}

async fn register_pwa(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if !console_ok(&st, &headers) {
        return api_error(StatusCode::UNAUTHORIZED, "先登录控制台，再登记这台设备");
    }
    let b: PwaRegBody = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, format!("请求格式不对：{e}")),
    };
    let raw = match base64::engine::general_purpose::STANDARD.decode(b.public_key.trim()) {
        Ok(v) => v,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, format!("公钥不是合法 base64：{e}")),
    };
    // An uncompressed P-256 point is 65 bytes and starts with 0x04.
    if raw.len() != 65 || raw[0] != 0x04 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "公钥必须是未压缩的 P-256 点（65 字节，0x04 开头）",
        );
    }
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown")
        .chars()
        .take(120)
        .collect::<String>();
    let name = b.name.unwrap_or_else(|| "PWA 设备".to_string());
    let owner = b.owner.unwrap_or(ua);
    let dev = st.devices.add_pwa(&name, &owner, b.public_key.trim());
    eprintln!("unlock: registered pwa device {} ({})", dev.id, dev.name);
    Json(json!({ "id": dev.id, "name": dev.name })).into_response()
}

async fn unlock_page(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !console_ok(&st, &headers) {
        return console::login_redirect(&headers, "/ui/unlock");
    }
    let (unlocked, remaining) = st.unlock.state();
    let pwa = st
        .devices
        .all()
        .iter()
        .filter(|d| d.is_pwa() && !d.revoked)
        .count();
    let page = templates::UnlockPage {
        unlocked,
        remaining,
        ttl_minutes: st.unlock.ttl_minutes(),
        pwa_devices: pwa,
        mode: st.cfg.auth_mode.clone(),
        has_server_key: !st.cfg.user_key.trim().is_empty(),
        err: String::new(),
        show_err: false,
    };
    Html(templates::render(&page)).into_response()
}

/// key mode keeps the vault user key in `setup.json`. Once the wizard is gone,
/// "copy it from /setup" is a dead end: the console session that renders the
/// unlock page may read it back. pwa mode stores nothing, so the key is empty
/// there and the page keeps asking for a paste.
async fn unlock_key(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !console_ok(&st, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "先登录控制台" })),
        )
            .into_response();
    }
    no_store(Json(json!({ "key": st.cfg.user_key })).into_response())
}

async fn unlock_challenge(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    if !console_ok(&st, &headers) {
        return api_error(StatusCode::UNAUTHORIZED, "先登录控制台");
    }
    let id = q.get("device").cloned().unwrap_or_default();
    let dev = match st.devices.get(&id) {
        Some(d) if d.is_pwa() && !d.revoked && !d.public_key.is_empty() => d,
        _ => {
            return api_error(
                StatusCode::NOT_FOUND,
                "这台设备没有解锁权限（先在 /ui/unlock 登记）",
            )
        }
    };
    let (nonce, server_key) = st.unlock.challenge(&dev.id);
    Json(json!({ "device": dev.id, "nonce": nonce, "server_key": server_key, "ttl": 60 }))
        .into_response()
}

/// `/ui/unlock` in `pwa` mode: the page worker cannot log in to the console
/// (it serves an anonymous HTML shell on purpose), but it may hand the key over
/// once per click. The endpoint is same-origin only and refuses cross-site
/// posts, because a foreign page must not be able to open the vault.
#[derive(Deserialize)]
struct LendBody {
    #[serde(default)]
    key: String,
}

async fn unlock_lend(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let ct = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct.starts_with("application/json") {
        return api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "必须是 application/json",
        );
    }
    if headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "cross-site")
    {
        return api_error(StatusCode::FORBIDDEN, "拒绝跨站请求");
    }
    let b: LendBody = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, format!("请求格式不对：{e}")),
    };
    let raw = match B64URL
        .decode(b.key.trim())
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(b.key.trim()))
    {
        Ok(v) => v,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, format!("key 不是合法 base64：{e}")),
    };
    let key = match crypto::SymKey::from_bytes(&raw) {
        Ok(k) => k,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, format!("key 长度不对：{e}")),
    };
    st.unlock.lend(key);
    eprintln!("unlock: key lent by a pwa page (one-shot, {}s)", 120);
    no_store(Json(json!({ "status": "lent", "ttl": 120 })).into_response())
}

fn no_store(mut res: Response) -> Response {
    res.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    res
}

async fn unlock_submit(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if !console_ok(&st, &headers) {
        return api_error(StatusCode::UNAUTHORIZED, "先登录控制台");
    }
    let b: UnlockBody = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, format!("请求格式不对：{e}")),
    };
    let dev = match st.devices.get(&b.device) {
        Some(d) if d.is_pwa() && !d.revoked => d,
        _ => return api_error(StatusCode::NOT_FOUND, "这台设备没有解锁权限"),
    };
    if let Err(e) = st.unlock.open(
        &dev.id,
        &b.nonce,
        b.ts,
        &b.sig,
        &b.eph,
        &b.iv,
        &b.boxed,
        &dev.public_key,
    ) {
        eprintln!("unlock: refused for {}: {e}", dev.id);
        return api_error(StatusCode::BAD_REQUEST, e);
    }
    // The key is enough to decrypt; the token still has to be minted upstream.
    let note = match st.unlock.key_b64() {
        None => "密钥已收到".to_string(),
        Some(key) => {
            let st2 = Arc::clone(&st);
            match tokio::task::spawn_blocking(move || {
                let mut c = st2.client.lock().expect("client lock");
                c.login_with_key(&key)
            })
            .await
            {
                Ok(Ok(())) => "已解锁，保险库可用".to_string(),
                Ok(Err(e)) => format!("密钥已收到，但换 token 失败：{e}"),
                Err(e) => format!("密钥已收到，但登录线程失败：{e}"),
            }
        }
    };
    eprintln!("unlock: {} unlocked device {}", note, dev.id);
    see_other(&format!("/ui?m={}", console::pct(&note)))
}

async fn lock_submit(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !console_ok(&st, &headers) {
        return console::login_redirect(&headers, "/ui");
    }
    st.unlock.lock();
    st.client.lock().expect("client lock").lock();
    eprintln!("unlock: locked by operator");
    see_other("/ui?m=%E5%B7%B2%E9%94%81%E5%AE%9A")
}

fn healthz_json(st: &AppState, include_token: bool) -> Json<Value> {
    let setup_needed = st.cfg.needs_setup();
    let session = {
        let c = st.client.lock().expect("client lock");
        c.session.is_some()
    };
    let auth = match st.oauth.as_ref() {
        Some(o) => json!({
            "mode": "idp",
            "issuer": o.issuer,
            "token_url": o.token_url,
            "introspect_url": o.introspect_url,
            "service_token": o
                .service_token()
                .ok()
                .map(|t| if include_token { t.json() } else { json!({ "cached": true }) }),
        }),
        None if st.auth_error.is_some() => json!({
            "mode": "broken",
            "error": st.auth_error,
            "note": "an identity provider is configured but could not be prepared; /mcp answers 503",
        }),
        None if !st.gate_token().is_empty() => json!({
            "mode": "token",
            "token_url": "/token",
            "note": "shared secret; no identity provider involved",
        }),
        None => json!({ "mode": "open", "note": "no bearer enforcement: the edge owns auth" }),
    };
    Json(json!({
        "status": "ok",
        "setup": { "needed": setup_needed },
        "upstream": st.cfg.base_url,
        "collections": st
            .cfg
            .collections
            .iter()
            .enumerate()
            .map(|(i, c)| json!({ "label": c.label, "default": i == 0 }))
            .collect::<Vec<_>>(),
        "session": session,
        "pending": st.store.pending().len(),
        "requests": st.store.rows.lock().map(|r| r.len()).unwrap_or(0),
        "listeners": { "public": st.cfg.port, "internal": st.cfg.internal_port },
        "auth": auth,
        "push": { "enabled": st.push.enabled(), "subs": st.push.count() },
        "ntfy": { "enabled": st.ntfy.enabled(), "topic": st.ntfy.topic },
        "passwordless": {
            "supported": st.caps.lock().map(|c| c.clone()).unwrap_or_default(),
        },
        "vault": {
            "mode": st.cfg.auth_mode,
            "unlocked": st.unlock.state().0,
            "remaining_secs": st.unlock.state().1,
        },
        "devices": {
            "active": st.devices.active().len(),
            "total": st.devices.all().len(),
            "source": "GATE_DEVICES_FILE",
        },
    }))
}

async fn mcp_endpoint(State(st): State<std::sync::Arc<AppState>>, body: String) -> Response {
    // Half-configured is worse than down: an unconfigured gate would answer
    // every call with an opaque vault error, so say what is actually wrong.
    if st.cfg.needs_setup() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [("content-type", "application/json")],
            mcp::err_json(
                -32603,
                "warden-gate is not configured yet: open /setup on the internal listener",
            )
            .to_string(),
        )
            .into_response();
    }
    let req: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => return Json(mcp::err_json(-32700, &format!("parse error: {e}"))).into_response(),
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

    // notifications have no id and expect 202 with empty body
    if id.is_null() {
        return StatusCode::ACCEPTED.into_response();
    }

    let reply = match method {
        "initialize" => mcp::ok_json(
            id,
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "warden-gate", "version": env!("CARGO_PKG_VERSION") },
            }),
        ),
        "ping" => mcp::ok_json(id, json!({})),
        "tools/list" => mcp::ok_json(id, mcp::tool_list(&st.cfg.collections)),
        "tools/call" => {
            let name = req
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = req
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or(json!({}));
            match mcp::call(&st, name, &args) {
                Ok(v) => mcp::ok_json(id, v),
                Err(e) => mcp::err_json(-32603, &e),
            }
        }
        other => mcp::err_json(-32601, &format!("method not found: {other}")),
    }
    .to_string();
    (
        StatusCode::OK,
        [("content-type", "application/json")],
        reply,
    )
        .into_response()
}

async fn debug_delete(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<IdQuery>,
) -> Response {
    if !console_ok(&st, &headers) {
        return unauthorized();
    }
    let mut client = st.client.lock().unwrap_or_else(|e| e.into_inner());
    match client.delete(&q.id) {
        Ok(()) => (StatusCode::OK, format!("deleted {}", q.id)).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
    }
}

#[derive(serde::Deserialize)]
struct IdQuery {
    id: String,
}

async fn debug_sync(State(st): State<std::sync::Arc<AppState>>) -> Json<Value> {
    let sync_result = {
        let mut c = st.client.lock().expect("client lock");
        let res = c.sync();
        let collections = c.collections.clone();
        let org_keys = c.org_keys.len();
        (res, collections, org_keys)
    };
    let (res, collections, org_keys) = sync_result;
    match res {
        Ok(data) => {
            let ciphers = data
                .get("ciphers")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let org_ciphers = ciphers
                .iter()
                .filter(|x| {
                    x.get("organizationId")
                        .map(|v| !v.is_null())
                        .unwrap_or(false)
                })
                .count();
            let sample: Vec<Value> = ciphers
                .iter()
                .filter(|x| {
                    x.get("organizationId")
                        .map(|v| !v.is_null())
                        .unwrap_or(false)
                })
                .take(3)
                .map(|x| {
                    json!({
                        "id": x.get("id"),
                        "org": x.get("organizationId"),
                        "collectionIds": x.get("collectionIds"),
                        "keys": x.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()),
                    })
                })
                .collect();
            Json(json!({
                "top_level_keys": data.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()),
                "ciphers": ciphers.len(),
                "org_ciphers": org_ciphers,
                "collections": collections,
                "org_keys": org_keys,
                "sample": sample,
            }))
        }
        Err(e) => Json(json!({ "error": e.to_string() })),
    }
}

/// Public listener guard: a valid bearer token, verified by introspection.
async fn require_bearer(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    req: HttpRequest,
    next: Next,
) -> Response {
    if let Some(e) = st.auth_error.as_deref() {
        eprintln!("auth refused: {e}");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "identity provider misconfigured or unreachable",
        )
            .into_response();
    }
    let Some(oauth) = st.oauth.as_ref() else {
        let token = st.gate_token();
        if token.is_empty() {
            return next.run(req).await; // no provider, no secret: the edge owns auth
        }
        let ok = oauth_shared_ok(&headers, &token);
        if !ok {
            return (
                StatusCode::UNAUTHORIZED,
                [("www-authenticate", "Bearer realm=\"warden-gate\"")],
                "bearer token required",
            )
                .into_response();
        }
        return next.run(req).await;
    };
    let Some(token) = oauth::bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            [("www-authenticate", "Bearer realm=\"warden-gate\"")],
            "bearer token required",
        )
            .into_response();
    };
    match oauth.introspect(&token) {
        Ok(true) => next.run(req).await,
        Ok(false) => (
            StatusCode::UNAUTHORIZED,
            [("www-authenticate", "Bearer error=\"invalid_token\"")],
            "token is not active",
        )
            .into_response(),
        Err(e) => {
            eprintln!("introspection error: {e}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "identity provider unavailable",
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
struct TokenQuery {
    #[serde(default)]
    refresh: Option<String>,
}

/// LAN-only: hand out a client-credentials token so agents can refresh without
/// touching the IdP directly (and without the IdP being reachable from outside).
async fn token(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !st.cfg.internal_token.is_empty() {
        let ok = headers
            .get("x-gate-token")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == st.cfg.internal_token);
        if !ok {
            return (StatusCode::FORBIDDEN, "x-gate-token required").into_response();
        }
    }
    if let Some(e) = st.auth_error.as_deref() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": format!("identity provider unavailable: {e}") })),
        )
            .into_response();
    }
    let Some(oauth) = st.oauth.as_ref() else {
        let token = st.gate_token();
        if token.is_empty() {
            return (
                StatusCode::NOT_IMPLEMENTED,
                Json(json!({ "error": "no identity provider and no GATE_TOKEN configured" })),
            )
                .into_response();
        }
        // Simple mode: the shared secret is the token. Nothing to mint, so the
        // same value comes back every time and agents can cache it forever.
        return Json(json!({
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": 0,
            "source": "gate_token",
        }))
        .into_response();
    };
    if matches!(q.refresh.as_deref(), Some("1") | Some("true")) {
        oauth.forget_service_token();
    }
    match oauth.service_token() {
        Ok(t) => Json(t.json()).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct DecideQuery {
    id: String,
    mode: String,
    #[serde(default)]
    exp: u64,
    #[serde(default)]
    sig: String,
    /// Device whose signed link was used; empty for console/web approval.
    #[serde(default)]
    dev: String,
}

async fn approve(
    State(st): State<std::sync::Arc<AppState>>,
    Query(q): Query<DecideQuery>,
) -> Response {
    if q.mode == "ask" {
        let Some(req) = st.store.get(&q.id) else {
            return console::notice_page(
                StatusCode::NOT_FOUND,
                "warn",
                "没有这条审批",
                &format!(
                    "这个 ID 不存在，可能已被清理，或者链接没复制完整。请求 ID：{}",
                    q.id
                ),
                &[("回到审批台", "/ui")],
            );
        };
        let link = |mode: &str| {
            format!(
                "/approve?id={}&mode={}&dev={}&{}",
                q.id,
                mode,
                q.dev,
                sign_for(&st, &q.id, mode, &q.dev)
            )
        };
        // Only the shapes the policy allows are offered. A hidden button that
        // would be refused on click is worse than no button: it reads as a
        // server fault. `deny` is always offered — refusing is never blocked.
        let allowed = st.cfg.policy.action_for_either(&req.term, &req.item_name);
        let offers = |mode: &str| match allowed {
            Some(a) => a.allows(mode),
            None => true,
        };
        let once_btn = if offers("once") {
            format!(
                r#"<a class="btn block" href="{}">用一次（10 分钟内可取）</a>"#,
                link("once")
            )
        } else {
            String::new()
        };
        let clone_btn = if offers("clone") {
            format!(
                r#"<a class="btn ghost block" href="{}">克隆进集合</a>"#,
                link("clone")
            )
        } else {
            String::new()
        };
        let policy_note = match allowed {
            Some(a) => {
                let rule = st
                    .cfg
                    .policy
                    .rule_for_either(&req.term, &req.item_name)
                    .map(|r| r.pattern.clone())
                    .unwrap_or_default();
                format!(
                    r#"<p class="footer-note">策略：<code>{}</code> 命中 <code>{}</code> → {}，只允许{}</p>"#,
                    html_escape(&req.term),
                    html_escape(&rule),
                    a.as_str(),
                    match a {
                        policy::Action::Once => "一次性批准",
                        policy::Action::Clone => "克隆进集合",
                        policy::Action::Deny => "任何批准（应被拒绝）",
                    }
                )
            }
            None => String::new(),
        };
        let page = format!(
            r##"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>warden-gate · 审批</title>
<meta name="theme-color" content="#0e1116">
<link rel="stylesheet" href="/ui/app.css">
<script src="/ui/theme.js"></script></head>
<body><main class="auth"><div class="card">
<div class="brandline"><span class="brandmark">W</span><b>warden-gate</b></div>
<span class="badge brand">{status}</span>
<h1 style="margin:var(--s3) 0 0">{name}</h1>
<p class="sub mono">{term}</p>
<p class="sub">理由：{reason}</p>
<div style="display:grid;gap:var(--s2);margin-top:var(--s4)">
{once_btn}{clone_btn}<a class="btn danger block" href="{deny}">拒绝</a>
</div>
{policy_note}
<p class="footer-note">链接带签名，15 分钟内有效，用过即废。</p>
</div></main></body></html>"##,
            name = html_escape(&req.item_name),
            term = html_escape(&req.term),
            status = html_escape(&req.status),
            reason = if req.reason.is_empty() {
                "（未填写）".to_string()
            } else {
                html_escape(&req.reason)
            },
            once_btn = once_btn,
            clone_btn = clone_btn,
            policy_note = policy_note,
            deny = link("deny"),
        );
        return Html(page).into_response();
    }
    match verify(&st, &q.id, &q.mode, q.exp, &q.sig, &q.dev) {
        Sig::Ok => {}
        Sig::Rotated => {
            // A retired secret is only retirable if it was ever signing here
            // *and* the request is still pending: an id that was never real
            // must not turn into a "your secret rotated" hint for a stranger.
            let pending = st.store.get(&q.id).is_some_and(|r| r.status == "pending");
            if !pending {
                return console::notice_page(
                    StatusCode::FORBIDDEN,
                    "warn",
                    "这个链接无效或已过期",
                    "审批链接自带签名，15 分钟内有效，用过一次就废。请在控制台重新发起。",
                    &[("回到审批台", "/ui")],
                );
            }
            return console::notice_page(
                StatusCode::GONE,
                "warn",
                "这个链接的签发密钥已经轮换",
                "旧的审批密钥被换掉了，这条链接连同其中的请求一起作废。\
                 请求本身还在，回控制台用新的密钥重新发起一次即可。",
                &[("回到审批台", "/ui")],
            );
        }
        Sig::Bad => {
            return console::notice_page(
                StatusCode::FORBIDDEN,
                "warn",
                "这个链接无效或已过期",
                "审批链接自带签名，15 分钟内有效，用过一次就废。请在控制台重新发起。",
                &[("回到审批台", "/ui")],
            );
        }
    }
    let source = match st.devices.get(&q.dev) {
        Some(d) if !d.name.is_empty() => format!("ntfy:{}", d.name),
        _ if q.dev.is_empty() => "web".to_string(),
        _ => format!("ntfy:{}", q.dev),
    };
    match st.decide_as(&q.id, &q.mode, &source, &q.dev) {
        Ok(msg) => console::notice_page(
            StatusCode::OK,
            "ok",
            &msg,
            &format!("请求 {id} 已处理，可以关闭这个页面。", id = q.id),
            &[("回到审批台", "/ui"), ("看最近记录", "/ui#recent")],
        ),
        Err(e) => console::decide_error_page(e.state(), &e.detail(), &q.id),
    }
}

#[derive(Deserialize)]
pub(crate) struct UiMsg {
    #[serde(default)]
    m: Option<String>,
}

/// "剩 12 分" / "剩 40 秒" — an approval is only good for a short while, so the
/// console says how long instead of leaving people to guess.
fn left_label(expires_at: u64) -> String {
    let left = expires_at.saturating_sub(now());
    if left == 0 {
        "已到期".to_string()
    } else if left >= 60 {
        format!("剩 {} 分", left / 60)
    } else {
        format!("剩 {left} 秒")
    }
}

/// Small monochrome glyph per request type so a card is scannable at a glance
/// on a phone. Text, not emoji: it inherits the brand colour and the webfont.
fn term_icon(term: &str) -> &'static str {
    let t = term.trim();
    if t.contains("登录") || t.eq_ignore_ascii_case("login") {
        "钥"
    } else if t.contains("笔记") || t.eq_ignore_ascii_case("note") {
        "记"
    } else if t.contains("卡") || t.eq_ignore_ascii_case("card") {
        "卡"
    } else if t.contains("身份") || t.eq_ignore_ascii_case("identity") {
        "身"
    } else {
        "秘"
    }
}

/// `GET /` used to answer 404: the console lives at `/ui` and nothing pointed
/// there, so a bare host name looked broken. Same guard chain, one redirect.
async fn root(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if console::needs_console(&st) {
        return console::redirect_to("/ui/init");
    }
    if st.cfg.needs_setup() {
        return console::redirect_to("/setup");
    }
    if !console_ok(&st, &headers) {
        return console::login_redirect(&headers, "/ui");
    }
    console::redirect_to("/ui")
}

async fn ui(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<UiMsg>,
) -> Response {
    if console::needs_console(&st) {
        return console::redirect_to("/ui/init");
    }
    if st.cfg.needs_setup() {
        return console::setup_hint(&st);
    }
    if !console_ok(&st, &headers) {
        return console::login_redirect(&headers, "/ui");
    }
    // Settle rows whose window has closed: leaving them in "待审批" offers
    // buttons that can only answer 409.
    let pending: Vec<Request> = st
        .store
        .pending()
        .into_iter()
        .filter(|r| {
            if now() > r.expires_at {
                let _ = st.store.update(&r.id, |x| x.status = "expired".into());
                false
            } else {
                true
            }
        })
        .collect();
    let recent = st.store.recent(20);
    let cards: Vec<templates::Card> = pending
        .iter()
        .map(|r| templates::Card {
            id: r.id.clone(),
            icon: term_icon(&r.term),
            name: r.item_name.clone(),
            term: r.term.clone(),
            exp: r.expires_at,
            left: left_label(r.expires_at),
            reason: r.reason.clone(),
            once: sign(&st, &r.id, "once"),
            clone: sign(&st, &r.id, "clone"),
            deny: sign(&st, &r.id, "deny"),
        })
        .collect();
    let hist: Vec<templates::HistRow> = recent
        .iter()
        .map(|r| templates::HistRow {
            name: r.item_name.clone(),
            status: status_label(&r.status),
            by: if r.decided_by.is_empty() {
                "-".to_string()
            } else {
                r.decided_by.clone()
            },
            at: ago(r.decided_at.max(r.created_at)),
        })
        .collect();
    let vault_ready = st.client.lock().map(|c| c.has_session()).unwrap_or(false);
    let toast = match q.m.as_deref() {
        Some(m) if !m.trim().is_empty() => m.trim().to_string(),
        _ => String::new(),
    };
    let page = templates::render(&templates::ConsolePage {
        mode: st.cfg.auth_mode.clone(),
        label: st.cfg.coll_labels(),
        devices: st.devices.active().len(),
        toast,
        vault_ready,
        n: pending.len(),
        cards,
        hist,
        deny_rules: st
            .cfg
            .deny
            .rules
            .iter()
            .map(|r| r.pattern.clone())
            .collect(),
        deny_path: st.cfg.deny.path.clone(),
        deny_error: st.cfg.deny.error.clone().unwrap_or_default(),
        policy_rules: st
            .cfg
            .policy
            .rules
            .iter()
            .map(|r| format!("{} → {}", r.pattern, r.action.as_str()))
            .collect(),
        policy_path: st.cfg.policy.path.clone(),
        policy_error: st.cfg.policy.error.clone().unwrap_or_default(),
        ttl_rules: st.cfg.ttl.lines(),
        ttl_path: st.cfg.ttl.path.clone(),
        ttl_error: st.cfg.ttl.error.clone().unwrap_or_default(),
    });
    Html(page).into_response()
}

async fn ui_approve(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<DecideQuery>,
) -> Response {
    if !console_ok(&st, &headers) {
        return unauthorized();
    }
    let source = match st.devices.get(&q.dev) {
        Some(d) if !d.name.is_empty() => format!("ntfy:{}", d.name),
        _ => "web".to_string(),
    };
    match st.decide_as(&q.id, &q.mode, &source, &q.dev) {
        Ok(msg) => (
            StatusCode::SEE_OTHER,
            [("location", format!("/ui?m={}", console::pct(&msg)))],
        )
            .into_response(),
        Err(e) => console::decide_error_page(e.state(), &e.detail(), &q.id),
    }
}

fn oauth_shared_ok(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| t == token)
}

pub(crate) fn basic_ok(st: &AppState, headers: &HeaderMap) -> bool {
    let Some(h) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(b64) = h.strip_prefix("Basic ") else {
        return false;
    };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64) else {
        return false;
    };
    let Ok(pair) = String::from_utf8(raw) else {
        return false;
    };
    let Some((u, p)) = pair.split_once(':') else {
        return false;
    };
    let (cu, cp) = st.admin_creds();
    !cp.is_empty() && u == cu && p == cp
}

pub(crate) fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [("www-authenticate", "Basic realm=\"warden-gate\"")],
        "auth required",
    )
        .into_response()
}

pub(crate) fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

// ---- Web Push + PWA -------------------------------------------------------

#[derive(Deserialize)]
struct PushKeys {
    p256dh: String,
    auth: String,
}

#[derive(Deserialize)]
struct PushSubBody {
    endpoint: String,
    keys: PushKeys,
}

#[derive(Deserialize)]
struct EndpointBody {
    endpoint: String,
}

async fn push_vapid(State(st): State<Arc<AppState>>) -> Response {
    match st.push.public_key() {
        Some(k) => Json(json!({ "key": k })).into_response(),
        None => (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "push is not configured (set VAPID_PRIVATE_KEY)" })),
        )
            .into_response(),
    }
}

async fn push_subscribe(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<PushSubBody>,
) -> Response {
    if !console_ok(&st, &headers) {
        return unauthorized();
    }
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let sub =
        push::Subscription::from_web_push(&body.endpoint, &body.keys.p256dh, &body.keys.auth, &ua);
    st.push.upsert(sub.clone());
    // The console shows one row per channel; a PWA install is a device too.
    let dev = st.devices.upsert_push(&sub);
    Json(json!({
        "status": "subscribed",
        "subscriptions": st.push.count(),
        "device": dev.id,
    }))
    .into_response()
}

async fn push_unsubscribe(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<EndpointBody>,
) -> Response {
    if !console_ok(&st, &headers) {
        return unauthorized();
    }
    let removed = st.push.remove(&body.endpoint);
    st.devices.remove_by_endpoint(&body.endpoint);
    Json(json!({ "status": if removed { "removed" } else { "unknown" }, "subscriptions": st.push.count() }))
        .into_response()
}

async fn push_test(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !console_ok(&st, &headers) {
        return unauthorized();
    }
    let payload = json!({
        "title": "warden-gate",
        "body": "push channel works",
        "url": st.cfg.public_base,
    });
    let (sent, dropped, errors) = st.push.broadcast(&payload);
    Json(json!({ "sent": sent, "dropped": dropped, "errors": errors, "subscriptions": st.push.count() }))
        .into_response()
}

const SW_JS: &str = r#"// warden-gate service worker: show approval pushes, open the ask page.
// Same protocol for Android Chrome and iOS 16.4+ (which rides on APNs).
self.addEventListener('install', (e) => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('push', (event) => {
  let data = { title: 'warden-gate', body: 'approval needed' };
  try { data = event.data.json(); } catch (e) {}
  const opts = {
    body: data.body || '',
    data: { url: data.url || '/ui' },
    tag: data.request_id || 'wg',
    renotify: true,
    requireInteraction: true,
    badge: '/icon-192.png',
    icon: '/icon-192.png',
    lang: 'zh-CN',
  };
  event.waitUntil((async () => {
    await self.registration.showNotification(data.title || 'warden-gate', opts);
    if (self.navigator.setAppBadge) { try { await self.navigator.setAppBadge(1); } catch (e) {} }
  })());
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const url = (event.notification.data && event.notification.data.url) || '/ui';
  event.waitUntil((async () => {
    if (self.navigator.clearAppBadge) { try { await self.navigator.clearAppBadge(); } catch (e) {} }
    const list = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of list) {
      if (c.url.startsWith(self.registration.scope) && 'focus' in c) return c.focus();
    }
    return self.clients.openWindow(url);
  })());
});

// iOS rotates the endpoint when the PWA is reinstalled; re-register silently so
// a phone holding the stale endpoint keeps receiving.
self.addEventListener('pushsubscriptionchange', (event) => {
  event.waitUntil((async () => {
    const sub = event.newSubscription || await self.registration.pushManager.getSubscription();
    if (!sub) return;
    const json = sub.toJSON();
    await fetch('/push/subscribe', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ endpoint: json.endpoint, keys: json.keys }),
    });
  })());
});
"#;

const ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<rect width="64" height="64" rx="14" fill="#0f1115"/>
<path d="M20 30v-6a12 12 0 0 1 24 0v6" fill="none" stroke="#7d8cff" stroke-width="4" stroke-linecap="round"/>
<rect x="16" y="30" width="32" height="22" rx="5" fill="#7d8cff"/>
<circle cx="32" cy="41" r="3.4" fill="#0f1115"/>
</svg>
"##;

async fn sw_js() -> Response {
    (
        [
            ("content-type", "text/javascript"),
            ("cache-control", "no-store"),
        ],
        SW_JS,
    )
        .into_response()
}

async fn icon(State(_st): State<Arc<AppState>>) -> Response {
    (
        [
            ("content-type", "image/svg+xml"),
            ("cache-control", "max-age=86400"),
        ],
        ICON_SVG,
    )
        .into_response()
}

const ICON_PNG_192: &[u8] = include_bytes!("../static/icon-192.png");
const ICON_PNG_512: &[u8] = include_bytes!("../static/icon-512.png");
const ICON_TOUCH: &[u8] = include_bytes!("../static/apple-touch-icon.png");

fn png_response(body: &'static [u8]) -> Response {
    (
        [
            ("content-type", "image/png"),
            ("cache-control", "max-age=86400"),
        ],
        body,
    )
        .into_response()
}

async fn icon_192() -> Response {
    png_response(ICON_PNG_192)
}

async fn icon_512() -> Response {
    png_response(ICON_PNG_512)
}

async fn icon_touch() -> Response {
    png_response(ICON_TOUCH)
}

async fn manifest(State(st): State<Arc<AppState>>) -> Response {
    let body = json!({
        "id": "/ui",
        "name": "warden-gate 审批台",
        "short_name": "审批台",
        "description": "手机端取用请求的第二步验证",
        "lang": "zh-CN",
        "dir": "ltr",
        "start_url": "/ui",
        "scope": "/",
        "display": "standalone",
        "display_override": ["standalone", "minimal-ui"],
        "orientation": "portrait",
        "background_color": "#0f1115",
        "theme_color": "#0f1115",
        "categories": ["productivity", "utilities"],
        // iOS ignores SVG here: home-screen icons have to be PNG.
        "icons": [
            { "src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any" },
            { "src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any" },
            { "src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable" }
        ],
        "shortcuts": [
            { "name": "审批台", "url": "/ui" },
            { "name": "设备", "url": "/ui/devices" }
        ],
        "gate": st.cfg.coll_labels(),
    });
    (
        [
            ("content-type", "application/manifest+json"),
            ("cache-control", "max-age=300"),
        ],
        body.to_string(),
    )
        .into_response()
}

const PUSH_JS: &str = r#"// /ui push panel. iOS only allows Web Push from an installed PWA and the
// subscribe() call must sit inside a tap, so nothing auto-subscribes here.
(async () => {
  const box = document.getElementById('pushbox');
  if (!box) return;
  const dot = document.getElementById('pushdot');
  const state = document.getElementById('pushstate');
  const hint = document.getElementById('pushhint');
  const acts = document.getElementById('pushacts');

  const ua = navigator.userAgent;
  const isIOS = /iPad|iPhone|iPod/.test(ua)
    || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  const standalone = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;

  const set = (text, cls) => {
    state.textContent = text;
    dot.className = 'dot' + (cls ? ' ' + cls : '');
  };
  const say = (t) => { hint.textContent = t; };
  const raw = (key) => Uint8Array.from(
    atob(key.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
  const post = (path, body) => fetch(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body || {}),
  });

  const steps = (items) => {
    const old = box.querySelector('ol');
    if (old) old.remove();
    const ol = document.createElement('ol');
    ol.innerHTML = items.map((t) => '<li>' + t + '</li>').join('');
    box.appendChild(ol);
  };

  // A self-signed certificate that was clicked through is not a secure
  // context: no service worker, no PushManager. Say so before the browser
  // merely looks "old".
  if (!window.isSecureContext) {
    set('需要 HTTPS 且证书受信任', 'off');
    say('推送依赖安全上下文：自签证书要先在浏览器里信任（地址栏证书 → 继续访问），或者换成可信证书后重开本页。');
    return;
  }

  if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
    if (isIOS && !standalone) {
      set('iOS 需先安装为应用', 'off');
      steps(['用 Safari 打开本页', '点底部「分享」→「添加到主屏幕」',
        '从主屏幕图标重新打开本页', '回到这里点「开启推送」']);
      say('iOS 的 Web Push 只在「从主屏幕启动」的 PWA 里可用：浏览器标签页里永远订阅不上。');
      return;
    }
    if (isIOS) {
      set('系统版本不支持 Web Push', 'off');
      say('iOS 16.4 起才支持推送；升级系统后从主屏幕图标重新打开本页。');
      return;
    }
    set('此浏览器不支持 Web Push', 'off');
    say('用 Chrome / Edge / Firefox（桌面或 Android）打开本页。推送只是可选提醒：没有它审批按钮照常可用。');
    return;
  }

  let reg = null;
  try { reg = await navigator.serviceWorker.register('/sw.js'); } catch (e) {}
  if (!reg) { set('Service Worker 注册失败', 'off'); say('检查 /sw.js 是否返回 200。'); return; }

  let vapid = null;
  try {
    const r = await fetch('/push/vapid');
    if (r.ok) vapid = (await r.json()).key;
  } catch (e) {}
  if (!vapid) {
    set('服务器未配置推送', 'off');
    say('缺少 VAPID 私钥：在 .env 设 VAPID_PRIVATE_KEY / VAPID_PUBLIC_KEY 后重启容器。');
    return;
  }

  const btn = (label, cls, fn) => {
    const el = document.createElement('button');
    el.className = 'btn' + (cls ? ' ' + cls : '');
    el.type = 'button';
    el.textContent = label;
    el.addEventListener('click', async () => {
      el.disabled = true;
      try { await fn(); } catch (e) { say('操作失败：' + e); }
      el.disabled = false;
    });
    acts.appendChild(el);
    return el;
  };

  const enable = async () => {
    const p = await Notification.requestPermission();
    if (p !== 'granted') { set('通知权限被拒绝', 'off'); say('去系统设置允许通知后再试。'); return; }
    let sub = await reg.pushManager.getSubscription();
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: raw(vapid) });
    const j = sub.toJSON();
    const r = await post('/push/subscribe', { endpoint: j.endpoint, keys: j.keys });
    if (r.ok) { set('已开启推送', 'on'); say('这台设备会收到审批通知。'); render(); }
    else { set('订阅被拒绝 (' + r.status + ')', 'off'); }
  };

  const disable = async () => {
    const sub = await reg.pushManager.getSubscription();
    if (sub) { await post('/push/unsubscribe', { endpoint: sub.endpoint }); await sub.unsubscribe(); }
    set('推送已关闭', 'off');
    say('这台设备不再接收通知。');
    render();
  };

  const render = async () => {
    acts.replaceChildren();
    const sub = await reg.pushManager.getSubscription();
    const perm = Notification.permission;
    if (sub && perm === 'granted') {
      set('已开启推送', 'on');
      btn('发送测试通知', 'ghost', async () => {
        const r = await post('/push/test');
        if (!r.ok) { say('发送失败 (' + r.status + ')'); return; }
        const j = await r.json().catch(() => ({}));
        const sent = j.sent || 0;
        if (!sent) {
          // 0 recipients is not a success: say so instead of faking delivery.
          set('没有可投递的设备', 'off');
          say('服务器没有存下任何订阅：先点「开启推送」并允许通知。'
            + (j.errors && j.errors.length ? ' 错误：' + j.errors[0] : ''));
          return;
        }
        say('已投递到 ' + sent + ' 台设备，看通知栏。');
        if (j.errors && j.errors.length) say('部分失败：' + j.errors[0]);
      });
      btn('关闭推送', 'ghost', disable);
      return;
    }
    if (isIOS && !standalone) {
      set('iOS 需先安装为应用', 'off');
      steps(['用 Safari 打开本页', '点底部「分享」→「添加到主屏幕」',
        '从主屏幕图标重新打开本页', '回到这里点「开启推送」']);
      say('iOS 的 Web Push 走 APNs，只有从主屏幕启动的 PWA 才能订阅。');
      return;
    }
    set(perm === 'denied' ? '通知权限被拒绝' : '推送未开启', perm === 'denied' ? 'off' : '');
    say(perm === 'denied'
      ? '在系统设置里允许通知，再从主屏幕打开本应用。'
      : '开启后审批请求会像系统通知一样弹出，点一下直达审批台。');
    btn('开启推送', '', enable);
  };

  await render();
})();
"#;

async fn ui_push_js() -> Response {
    (
        [
            ("content-type", "text/javascript"),
            ("cache-control", "no-store"),
        ],
        PUSH_JS,
    )
        .into_response()
}

/// The console stylesheet and behaviour live as real files under `static/` so
/// they can be edited and linted. `include_str!` keeps the image single-binary:
/// there is no runtime file lookup and no volume to mount.
const APP_CSS: &str = include_str!("../static/app.css");
const APP_JS: &str = include_str!("../static/app.js");
const THEME_JS_SRC: &str = include_str!("../static/theme.js");
const SETUP_JS: &str = include_str!("../static/setup.js");
const UNLOCK_JS: &str = include_str!("../static/unlock.js");

async fn ui_app_css() -> Response {
    (
        [
            ("content-type", "text/css; charset=utf-8"),
            ("cache-control", "public, max-age=300"),
        ],
        APP_CSS,
    )
        .into_response()
}

async fn ui_app_js() -> Response {
    (
        [
            ("content-type", "text/javascript"),
            ("cache-control", "public, max-age=300"),
        ],
        APP_JS,
    )
        .into_response()
}

async fn ui_unlock_js() -> Response {
    (
        [
            ("content-type", "text/javascript"),
            ("cache-control", "no-store"),
        ],
        UNLOCK_JS,
    )
        .into_response()
}

async fn ui_setup_js() -> Response {
    (
        [
            ("content-type", "text/javascript"),
            ("cache-control", "public, max-age=300"),
        ],
        SETUP_JS,
    )
        .into_response()
}

async fn ui_theme_js() -> Response {
    (
        [
            ("content-type", "text/javascript"),
            ("cache-control", "public, max-age=300"),
        ],
        THEME_JS_SRC,
    )
        .into_response()
}

/// Back the gate's own memory up as one file.
///
/// Console session required: the file carries device rows (ntfy topics, push
/// endpoints) and the whole approval ledger, which is operator-only material.
/// `GET /ui/audit.csv` — one row per approval decision, no secrets.
///
/// Deliberately not behind `/ui/backup`: an audit file is what you hand to
/// someone else, and the state export is what you keep. Same console guard,
/// different blast radius.
async fn audit_export(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !console::console_ok(&st, &headers) {
        return console::login_redirect(&headers, "/ui");
    }
    let rows = st.store.rows.lock().map(|r| r.clone()).unwrap_or_default();
    let body = audit::csv(&rows);
    let disposition = format!("attachment; filename=\"audit-{}.csv\"", now());
    let mut res = body.into_response();
    let h = res.headers_mut();
    h.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    h.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    if let Ok(v) = axum::http::header::HeaderValue::from_str(&disposition) {
        h.insert(axum::http::header::CONTENT_DISPOSITION, v);
    }
    res
}

async fn backup_export(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !console::console_ok(&st, &headers) {
        return console::login_redirect(&headers, "/ui");
    }
    let body = match serde_json::to_vec_pretty(&backup::export(&st)) {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("导出失败：{e}")),
    };
    let disposition = format!("attachment; filename=\"warden-gate-backup-{}.json\"", now());
    let mut res = body.into_response();
    let h = res.headers_mut();
    h.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json; charset=utf-8"),
    );
    h.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    if let Ok(v) = axum::http::HeaderValue::from_str(&disposition) {
        h.insert(axum::http::header::CONTENT_DISPOSITION, v);
    }
    res
}

#[derive(Deserialize)]
struct RestoreBody {
    /// The operator has to type 恢复 before anything is written.
    #[serde(default)]
    confirm: String,
    data: Value,
}

async fn backup_import(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if !console::console_ok(&st, &headers) {
        return api_error(StatusCode::UNAUTHORIZED, "先登录控制台");
    }
    let b: RestoreBody = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, format!("请求格式不对：{e}")),
    };
    if b.confirm.trim() != "恢复" {
        return api_error(StatusCode::BAD_REQUEST, "确认框里要打「恢复」两个字");
    }
    match backup::import(&st, &b.data) {
        Ok(r) => Json(json!({ "status": "restored", "report": r.to_json() })).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e),
    }
}

/// Component gallery: every class the console uses, on one page. Contributors
/// change `static/app.css` against this page instead of guessing.
async fn kit_page(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !console::console_ok(&st, &headers) {
        return console::login_redirect(&headers, "/ui/kit");
    }
    Html(templates::render(&templates::KitPage)).into_response()
}

/// Public surface: the MCP endpoint (bearer-guarded when an IdP or shared token
/// is configured), the signed approval link, and the PWA files the approval
/// page needs.
#[derive(serde::Deserialize)]
struct DeviceForm {
    name: String,
    #[serde(default)]
    owner: String,
}

#[derive(serde::Deserialize)]
struct DeviceIdForm {
    id: String,
}

#[derive(serde::Deserialize)]
struct QrQuery {
    #[serde(default)]
    dev: String,
    /// Raw text override, so the page can also offer an `https://` link.
    #[serde(default)]
    t: String,
}

/// `ntfy://<host>/<topic>` deep link: the ntfy Android app registers this
/// scheme, so a bound phone is one tap away from subscribing.
fn ntfy_host(cfg: &Config) -> String {
    let raw = if cfg.ntfy_public.is_empty() {
        &cfg.ntfy.url
    } else {
        &cfg.ntfy_public
    };
    raw.trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_string()
}

fn qr_svg(text: &str) -> Response {
    match qrcode::QrCode::new(text.as_bytes()) {
        Ok(code) => {
            let svg = code
                .render::<qrcode::render::svg::Color>()
                .min_dimensions(240, 240)
                // Always dark-on-light: inverted QR codes are rejected by a
                // number of phone scanners (and print badly). The page keeps
                // its dark theme by putting this on a white tile instead.
                .dark_color(qrcode::render::svg::Color("#000000"))
                .light_color(qrcode::render::svg::Color("#ffffff"))
                .build();
            (
                StatusCode::OK,
                [("content-type", "image/svg+xml; charset=utf-8")],
                svg,
            )
                .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, format!("bad payload: {e}")).into_response(),
    }
}

async fn device_qr(
    State(st): State<std::sync::Arc<AppState>>,
    Query(q): Query<QrQuery>,
) -> Response {
    // Deliberately unauthenticated: `<img>` tags do not carry Basic auth
    // reliably, and the route lives only on the LAN-only internal listener.
    let payload = if !q.t.is_empty() {
        q.t
    } else if let Some(dev) = st.devices.get(&q.dev) {
        format!("ntfy://{}/{}", ntfy_host(&st.cfg), dev.topic)
    } else {
        return (StatusCode::NOT_FOUND, "unknown device").into_response();
    };
    qr_svg(&payload)
}

async fn devices_page(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    if console::needs_console(&st) {
        return console::redirect_to("/ui/init");
    }
    if st.cfg.needs_setup() {
        return console::setup_hint(&st);
    }
    if !console_ok(&st, &headers) {
        return console::login_redirect(&headers, "/ui/devices");
    }
    let host = ntfy_host(&st.cfg);
    let rows: Vec<templates::DevRow> = st
        .devices
        .all()
        .into_iter()
        .map(|d| {
            let push = d.is_push();
            let ep = d.topic.trim_start_matches("https://");
            templates::DevRow {
                id: d.id.clone(),
                name: d.name.clone(),
                channel: if push { "Web Push" } else { "ntfy" },
                push,
                revoked: d.revoked,
                owner: if d.owner.is_empty() {
                    "-".to_string()
                } else if push {
                    "来自浏览器 UA".to_string()
                } else {
                    d.owner.clone()
                },
                sends: d.sends.to_string(),
                err: if d.last_error.is_empty() {
                    String::new()
                } else {
                    format!(
                        "{} 失败：{}",
                        if push { "推送" } else { "投递" },
                        d.last_error
                    )
                },
                host_only: ep.split('/').next().unwrap_or(ep).to_string(),
                topic: d.topic.clone(),
                ntfy_url: format!("ntfy://{host}"),
                host: host.clone(),
            }
        })
        .collect();
    let toast = match q.get("m") {
        Some(m) if !m.is_empty() => m.trim().to_string(),
        _ => String::new(),
    };
    let page = templates::render(&templates::DevicesPage { toast, rows });
    Html(page).into_response()
}

async fn device_add(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<DeviceForm>,
) -> Response {
    if !console_ok(&st, &headers) {
        return unauthorized();
    }
    if form.name.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "name required").into_response();
    }
    let dev = st
        .devices
        .add(&form.name, &form.owner, &st.cfg.device_prefix);
    (
        StatusCode::SEE_OTHER,
        [
            ("location", "/ui/devices"),
            ("x-device-id", dev.id.as_str()),
        ],
    )
        .into_response()
}

async fn device_revoke(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<DeviceIdForm>,
) -> Response {
    if !console_ok(&st, &headers) {
        return unauthorized();
    }
    if let Some(dev) = st.devices.get(&form.id) {
        if dev.is_push() {
            // A revoked Web Push device must stop receiving, and the browser
            // only re-registers on an explicit "开启推送" tap.
            st.push.remove(&dev.topic);
        }
    }
    let _ = st.devices.revoke(&form.id);
    (StatusCode::SEE_OTHER, [("location", "/ui/devices")]).into_response()
}

/// Per-device smoke test: the row button should prove *that* channel works,
/// not broadcast to everything the way /push/test does.
async fn device_test(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<DeviceIdForm>,
) -> Response {
    if !console_ok(&st, &headers) {
        return unauthorized();
    }
    let dev = match st.devices.get(&form.id) {
        Some(d) => d,
        None => return (StatusCode::NOT_FOUND, "unknown device").into_response(),
    };
    if dev.revoked {
        return (StatusCode::CONFLICT, "device revoked").into_response();
    }
    let payload = json!({
        "title": "warden-gate",
        "body": "channel test",
        "url": st.cfg.public_base,
    });
    let (ok, err) = if dev.is_push() {
        match st.push.send_to(&dev.topic, &payload) {
            Ok(()) => (true, String::new()),
            Err(e) => (false, e),
        }
    } else {
        let ok = st
            .ntfy
            .resolve_to(&dev.topic, "warden-gate", "channel test");
        (
            ok,
            if ok {
                String::new()
            } else {
                "ntfy publish failed".to_string()
            },
        )
    };
    st.devices.touch(&dev.id, ok, &err);
    let where_to = if dev.is_push() {
        format!(
            "/ui/devices?m={}",
            console::pct(if ok {
                "已推送到这台设备"
            } else {
                "推送失败"
            })
        )
    } else {
        format!(
            "/ui/devices?m={}",
            console::pct(if ok {
                "已向 topic 发出一条"
            } else {
                "投递失败"
            })
        )
    };
    (StatusCode::SEE_OTHER, [("location", where_to.as_str())]).into_response()
}

async fn device_restore(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<DeviceIdForm>,
) -> Response {
    if !console_ok(&st, &headers) {
        return unauthorized();
    }
    let _ = st.devices.restore(&form.id);
    (StatusCode::SEE_OTHER, [("location", "/ui/devices")]).into_response()
}

async fn device_rotate(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<DeviceIdForm>,
) -> Response {
    if !console_ok(&st, &headers) {
        return unauthorized();
    }
    let _ = st.devices.rotate(&form.id, &st.cfg.device_prefix);
    (StatusCode::SEE_OTHER, [("location", "/ui/devices")]).into_response()
}

fn public_router(st: Arc<AppState>) -> Router {
    Router::new()
        .route("/mcp", post(mcp_endpoint))
        .route("/sse", post(mcp_endpoint))
        .route_layer(middleware::from_fn_with_state(st.clone(), require_bearer))
        .route("/approve", get(approve))
        .route("/healthz", get(healthz_public))
        .route("/sw.js", get(sw_js))
        .route("/manifest.webmanifest", get(manifest))
        .route("/icon.svg", get(icon))
        .route("/icon-192.png", get(icon_192))
        .route("/icon-512.png", get(icon_512))
        .route("/apple-touch-icon.png", get(icon_touch))
        .with_state(st)
}

/// Internal surface: console, token minting, push registration, debug.
///
/// `standalone` is false when this router is merged into the public one; the
/// paths both surfaces share (/healthz, /approve, the PWA files) are then left
/// to the public router, because axum panics on an overlapping method route.
fn internal_router(st: Arc<AppState>, standalone: bool) -> Router {
    let mut r = Router::new()
        .route("/", get(root))
        .route("/ui", get(ui))
        .route(
            "/ui/login",
            get(console::login_page).post(console::login_submit),
        )
        .route(
            "/ui/init",
            get(console::init_page).post(console::init_submit),
        )
        .route(
            "/ui/reset",
            get(console::reset_page).post(console::reset_submit),
        )
        .route(
            "/ui/authorize",
            get(console::authorize_page).post(console::authorize_submit),
        )
        .route("/ui/logout", get(console::logout).post(console::logout))
        .route("/setup", get(console::setup_page))
        .route("/setup/probe", post(console::setup_probe))
        .route("/setup/save", post(console::setup_save))
        .route("/ui/approve", get(ui_approve).post(ui_approve))
        .route("/token", get(token))
        .route("/push/vapid", get(push_vapid))
        .route("/push/subscribe", post(push_subscribe))
        .route("/push/unsubscribe", post(push_unsubscribe))
        .route("/push/test", post(push_test))
        .route("/ui/push.js", get(ui_push_js))
        .route("/ui/app.css", get(ui_app_css))
        .route("/ui/app.js", get(ui_app_js))
        .route("/ui/setup.js", get(ui_setup_js))
        .route("/ui/unlock.js", get(ui_unlock_js))
        .route("/ui/theme.js", get(ui_theme_js))
        .route("/ui/kit", get(kit_page))
        .route("/ui/devices", get(devices_page))
        .route("/ui/devices/add", post(device_add))
        .route("/ui/devices/revoke", post(device_revoke))
        .route("/ui/devices/test", post(device_test))
        .route("/ui/devices/register-pwa", post(register_pwa))
        .route("/ui/unlock", get(unlock_page).post(unlock_submit))
        .route("/ui/unlock/challenge", get(unlock_challenge))
        .route("/ui/unlock/key", get(unlock_key))
        .route("/ui/unlock/lend", post(unlock_lend))
        .route("/ui/lock", post(lock_submit))
        .route("/ui/devices/restore", post(device_restore))
        .route("/ui/devices/rotate", post(device_rotate))
        .route("/ui/qr", get(device_qr))
        .route("/ui/backup", get(backup_export))
        .route("/ui/audit.csv", get(audit_export))
        .route("/ui/backup/import", post(backup_import))
        .route("/ui/rotate", post(console::rotate_submit));
    if standalone {
        r = r
            .route("/healthz", get(healthz))
            .route("/approve", get(approve))
            .route("/sw.js", get(sw_js))
            .route("/manifest.webmanifest", get(manifest))
            .route("/icon.svg", get(icon))
            .route("/icon-192.png", get(icon_192))
            .route("/icon-512.png", get(icon_512))
            .route("/apple-touch-icon.png", get(icon_touch))
    }
    if st.cfg.debug {
        r = r
            .route("/debug/sync", get(debug_sync))
            .route("/debug/delete", get(debug_delete));
    }
    r.with_state(st)
}

#[tokio::main]
async fn main() {
    if std::env::args().any(|a| a == "--gen-vapid") {
        let (private, public) = push::Vapid::generate();
        println!("VAPID_PRIVATE_KEY={private}");
        println!("VAPID_PUBLIC_KEY={public}");
        return;
    }
    let cfg = Config::from_env();
    let first_run = cfg.needs_setup();
    let st = std::sync::Arc::new(AppState::new(cfg));
    // Subscriptions outlive restarts (they live in push_subs.jsonl); the device
    // registry is what the console lists, so re-link any that predate the row.
    for sub in st.push.subs() {
        st.devices.upsert_push(&sub);
    }
    if first_run {
        // No vault credentials yet: stay up so the wizard can collect them,
        // but keep the MCP surface closed until it has.
        eprintln!("setup required — /mcp answers 503 until the wizard has run");
        if !st.setup_token.is_empty() {
            // The token goes to a file as well: reading it in the fnOS file
            // manager beats `docker compose logs | grep` for the operator, and
            // a LAN browser never needs it at all.
            let token_path =
                std::path::Path::new(&st.cfg.setup_path).with_file_name("setup-token.txt");
            let wrote = std::fs::write(&token_path, format!("{}\n", st.setup_token)).is_ok();
            eprintln!("setup token: {}", st.setup_token);
            eprintln!(
                "open http://<this-host>:{}/setup (LAN needs no token)",
                st.cfg.internal_port.max(st.cfg.port)
            );
            if wrote {
                eprintln!("setup token also written to {}", token_path.display());
            }
        }
    } else {
        let mut c = st.client.lock().expect("client lock");
        let logged = if st.cfg.auth_mode == "manual" {
            eprintln!(
                "manual authorization mode — open /ui/authorize to lend credentials for this run"
            );
            Ok(())
        } else if st.cfg.auth_mode == "pwa" {
            eprintln!(
                "pwa unlock mode — open /ui/unlock to hand over the vault key from a browser ({} min)",
                st.cfg.unlock_minutes
            );
            Ok(())
        } else if st.cfg.user_key.trim().is_empty() {
            c.login()
        } else {
            // Either a `key`-mode install (key on disk) or a previous pwa
            // hand-over in this process (key lent by the browser).
            let key = if st.cfg.user_key.trim().is_empty() {
                st.unlock.key_b64().unwrap_or_default()
            } else {
                st.cfg.user_key.clone()
            };
            c.login_with_key(&key)
        };
        match logged {
            Ok(()) => {
                eprintln!("login ok");
                // One shot per boot: the device endpoints only exist after the
                // upstream PRs merge, so this is cheap and tells the operator
                // (via /healthz) whether auth_mode="device" is even possible.
                match c.capabilities() {
                    Ok(list) => {
                        let names: Vec<String> =
                            list.iter().map(|x| x.as_str().to_string()).collect();
                        if names.is_empty() {
                            eprintln!("passwordless: no device endpoints upstream (PRs unmerged)");
                        } else {
                            eprintln!("passwordless: upstream supports {}", names.join(", "));
                        }
                        *st.caps.lock().expect("caps lock") = names;
                    }
                    Err(e) => eprintln!("passwordless: probe failed: {e}"),
                }
            }
            Err(e) => eprintln!("login failed (will retry on first call): {e}"),
        }
    }

    // Two listeners is the default posture: the internal one keeps the console
    // and token minting off the public port. A single listener is also
    // supported (GATE_INTERNAL_PORT=0) for setups where the edge already
    // isolates the port; then the routers are merged into one, so a path may
    // only be registered once.
    let split = st.cfg.internal_port != 0;
    let public = public_router(st.clone());
    let internal = internal_router(st.clone(), split);

    let public_addr = SocketAddr::from(([0, 0, 0, 0], st.cfg.port));
    let mode = if st.oauth.is_some() {
        "idp"
    } else if st.gate_token().is_empty() {
        "open (edge must authenticate)"
    } else {
        "shared token"
    };
    eprintln!("warden-gate public listener on {public_addr} (auth: {mode})");

    if !split {
        // Single listener: everything on one port, edge must lock it down.
        let merged = public.merge(internal);
        let listener = tokio::net::TcpListener::bind(public_addr)
            .await
            .expect("bind");
        axum::serve(
            listener,
            merged.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("serve");
    } else {
        let internal_addr = SocketAddr::from(([0, 0, 0, 0], st.cfg.internal_port));
        eprintln!("warden-gate internal listener on {internal_addr} (/token /ui /healthz)");
        let (pub_res, int_res) = tokio::join!(
            async move {
                let l = tokio::net::TcpListener::bind(public_addr)
                    .await
                    .expect("bind public");
                axum::serve(
                    l,
                    public.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
            },
            async move {
                let l = tokio::net::TcpListener::bind(internal_addr)
                    .await
                    .expect("bind internal");
                axum::serve(
                    l,
                    internal.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
            }
        );
        pub_res.expect("serve public");
        int_res.expect("serve internal");
    }
    let _ = B64URL.encode(""); // keep the import honest
}

#[cfg(test)]
mod reason_tests {
    use super::{ntfy_body, one_line, push_body};

    #[test]
    fn keeps_short_reasons_intact() {
        assert_eq!(one_line("部署脚本要连生产库", 60), "部署脚本要连生产库");
    }

    #[test]
    fn flattens_newlines_and_runs_of_spaces() {
        assert_eq!(
            one_line("  align  the\n\nschema  first ", 60),
            "align the schema first"
        );
    }

    #[test]
    fn truncates_on_char_boundaries_with_an_ellipsis() {
        let long = "一二三四五六七八九十".repeat(3); // 30 chars
        let got = one_line(&long, 10);
        assert_eq!(got.chars().count(), 10);
        assert!(got.ends_with('…'));
        assert_eq!(got, "一二三四五六七八九…");
    }

    #[test]
    fn empty_stays_empty() {
        assert_eq!(one_line("   ", 60), "");
    }

    #[test]
    fn push_body_puts_the_reason_on_the_same_line() {
        assert_eq!(
            push_body("mcp", "prod-db", "迁移前校验"),
            "mcp wants prod-db — 迁移前校验"
        );
        assert_eq!(
            push_body("an agent", "prod-db", "  "),
            "an agent wants prod-db"
        );
    }

    #[test]
    fn ntfy_body_puts_the_reason_on_its_own_line() {
        assert_eq!(
            ntfy_body("mcp", "prod-db", "迁移前校验"),
            "mcp wants prod-db\n迁移前校验"
        );
        assert_eq!(ntfy_body("mcp", "prod-db", ""), "mcp wants prod-db");
    }
}

#[cfg(test)]
mod login_probe_tests {
    use super::login_probe;

    #[test]
    fn explicit_host_port_wins() {
        assert_eq!(
            login_probe("10.0.1.11:22444", "https://auth.nas:22444/auth/v1"),
            Some(("10.0.1.11".to_string(), 22444))
        );
    }

    #[test]
    fn https_issuer_uses_443_and_strips_path() {
        assert_eq!(
            login_probe("", "https://auth.example.com/auth/v1"),
            Some(("auth.example.com".to_string(), 443))
        );
        assert_eq!(
            login_probe("", "http://10.0.1.11:22444/auth/v1"),
            Some(("10.0.1.11".to_string(), 22444))
        );
    }

    #[test]
    fn junk_disables_the_gate() {
        assert_eq!(login_probe("", ""), None);
        assert_eq!(login_probe("   ", ""), None);
        // No scheme, no port: this is a host name, and the gate will simply
        // fail to resolve it, which keeps the refusal (rather than no gate).
        assert_eq!(
            login_probe("", "not a url"),
            Some(("not a url".to_string(), 80))
        );
    }
}

#[cfg(test)]
mod collections_tests {
    use super::*;

    #[test]
    fn empty_everything_means_not_configured() {
        assert!(parse_collections("", "", "").unwrap().is_empty());
    }

    #[test]
    fn shorthand_keeps_working() {
        let one = parse_collections("", "id-1", "AgentSecrets").unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].label, "AgentSecrets");
        let named = parse_collections("", "id-1", "team").unwrap();
        assert_eq!(named[0].label, "team");
    }

    #[test]
    fn list_keeps_order_and_names() {
        let v = parse_collections(" id-a : team , id-b:db ", "", "").unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].id.as_str(), v[0].label.as_str()), ("id-a", "team"));
        assert_eq!((v[1].id.as_str(), v[1].label.as_str()), ("id-b", "db"));
    }

    #[test]
    fn a_bare_id_gets_a_short_label() {
        let v = parse_collections("0123456789abcdef", "", "").unwrap();
        assert_eq!(v[0].label, "01234567");
    }

    #[test]
    fn duplicates_and_delimiters_are_refused() {
        assert!(parse_collections("a:team,a:db", "", "").is_err());
        assert!(parse_collections("a:team,b:team", "", "").is_err());
        assert!(parse_collections("a:team,b:TEAM", "", "").is_err());
        assert!(parse_collections("a:te:am", "", "").is_err());
        // A comma always starts a new entry, so it can never be part of a
        // label: "a:te,am" is a label plus a bare id, not an error.
        assert!(parse_collections("a:te,am", "", "").is_ok());
        assert!(parse_collections(":team", "", "").is_err());
        assert!(parse_collections("a,", "", "").is_err());
    }

    #[test]
    fn at_most_eight() {
        let raw = (0..9)
            .map(|i| format!("id{i}:c{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_collections(&raw, "", "").is_err());
    }

    #[test]
    fn lookup_prefers_id_then_label_ignoring_case() {
        let cfg = Config {
            collections: vec![
                Coll {
                    id: "aaaaaaaa-1".into(),
                    label: "team".into(),
                },
                Coll {
                    id: "bbbbbbbb-2".into(),
                    label: "DB".into(),
                },
            ],
            ..base_cfg()
        };
        assert_eq!(cfg.default_coll().unwrap().label, "team");
        assert_eq!(cfg.find_coll("aaaaaaaa-1").unwrap().label, "team");
        assert_eq!(cfg.find_coll("db").unwrap().id, "bbbbbbbb-2");
        assert_eq!(cfg.find_coll(" DB ").unwrap().id, "bbbbbbbb-2");
        assert!(cfg.find_coll("nope").is_none());
        assert_eq!(cfg.coll_labels(), "team, DB");
    }

    fn base_cfg() -> Config {
        super::setup_state_tests::base()
    }
}

#[cfg(test)]
mod setup_state_tests {
    use super::*;

    pub(super) fn base() -> Config {
        Config {
            debug: false,
            base_url: "http://127.0.0.1:9".into(),
            email: String::new(),
            password: String::new(),
            org_id: "org".into(),
            collections: vec![Coll {
                id: "col".into(),
                label: "x".into(),
            }],
            upstream_note: String::new(),
            db_path: "/tmp/r.jsonl".into(),
            gate_token: String::new(),
            ui_user: "owner".into(),
            ui_pass: "password1".into(),
            approve_secret: "s3cret".into(),
            public_base: "http://127.0.0.1:3200".into(),
            client_id: String::new(),
            client_secret: String::new(),
            user_key: String::new(),
            auth_mode: "manual".into(),
            unlock_minutes: 15,
            once_ttl: 300,
            request_ttl: 900,
            port: 3200,
            internal_port: 3201,
            oidc_issuer: String::new(),
            oidc_token_url: String::new(),
            oidc_introspect_url: String::new(),
            oidc_client_id: String::new(),
            oidc_client_secret: String::new(),
            auth_cache_secs: 60,
            internal_token: String::new(),
            vapid_private: String::new(),
            vapid_subject: "mailto:a@b.c".into(),
            push_ttl: 60,
            push_path: "/tmp/p.jsonl".into(),
            devices_path: "/tmp/d.jsonl".into(),
            device_prefix: "wg".into(),
            ntfy_public: "https://ntfy.sh".into(),
            ntfy: ntfy::Ntfy::new(
                "https://ntfy.sh".into(),
                String::new(),
                String::new(),
                false,
            ),
            setup_path: "/tmp/setup.json".into(),
            login_probe: None,
            login_require_internal: false,
            session_hours: 24,
            session_secret: String::new(),
            retired_approve: Vec::new(),
            deny: deny::Deny::default(),
            policy: policy::Policy::default(),
            ttl: ttl::Ttl::default(),
        }
    }

    #[test]
    fn manual_mode_needs_no_vault_account() {
        assert!(!base().needs_setup());
    }

    #[test]
    fn account_mode_needs_an_email_and_a_secret() {
        let mut c = base();
        c.auth_mode = "account".into();
        assert!(c.needs_setup());

        c.email = "a@b.c".into();
        assert!(c.needs_setup());

        c.password = "pw".into();
        assert!(!c.needs_setup());

        c.password.clear();
        c.user_key = "AAAA".into();
        assert!(!c.needs_setup(), "a stored user key is enough to run");
    }

    #[test]
    fn missing_org_or_placeholder_secret_still_blocks() {
        let mut c = base();
        c.org_id = String::new();
        assert!(c.needs_setup());

        let mut c = base();
        c.approve_secret = "change-me-too".into();
        assert!(c.needs_setup());
    }
}
