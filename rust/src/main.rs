//! warden-gate: single-binary MCP gate for Vaultwarden.

mod bw;
mod crypto;
mod devices;
mod mcp;
mod ntfy;
mod oauth;
mod push;
mod store;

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
use crypto::Result as CResult;
use store::{now, Request, Store};

#[derive(Clone, Debug)]
pub struct Config {
    pub debug: bool,
    pub base_url: String,
    pub email: String,
    pub password: String,
    pub org_id: String,
    pub collection_id: String,
    pub collection_label: String,
    pub upstream_note: String,
    pub db_path: String,
    pub gate_token: String,
    pub ui_user: String,
    pub ui_pass: String,
    pub approve_secret: String,
    pub public_base: String,
    pub client_id: String,
    pub client_secret: String,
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
    /// Public base of the ntfy server, used for the app deep link and QR.
    pub ntfy_public: String,
    /// ntfy channel; empty `NTFY_TOPIC` disables it.
    pub ntfy: ntfy::Ntfy,
}

impl Config {
    fn from_env() -> Self {
        let env = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
        Self {
            base_url: env("BW_HOST", "http://vaultwarden:80"),
            email: env("BW_EMAIL", ""),
            password: env("BW_PASSWORD", ""),
            client_id: env("BW_CLIENTID", ""),
            client_secret: env("BW_CLIENTSECRET", ""),
            org_id: env("ORG_ID", ""),
            collection_id: env("COLLECTION_ID", ""),
            collection_label: env("COLLECTION_LABEL", "AgentSecrets"),
            upstream_note: env("UPSTREAM_NOTE", ""),
            db_path: env("GATE_DB", "/data/requests.jsonl"),
            gate_token: env("GATE_TOKEN", ""),
            ui_user: env("UI_USER", "owner"),
            ui_pass: env("UI_PASS", "change-me"),
            approve_secret: env("APPROVE_SECRET", "change-me-too"),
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
            ntfy_public: env("NTFY_PUBLIC_URL", ""),
            ntfy: ntfy::Ntfy::new(
                env("NTFY_URL", "https://ntfy.sh"),
                env("NTFY_TOPIC", ""),
                env("NTFY_TOKEN", ""),
                env("GATE_TLS_INSECURE", "") == "1",
            ),
            debug: env("GATE_DEBUG", "") == "1",
        }
    }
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
    user_id: Mutex<String>,
}

impl AppState {
    fn new(cfg: Config) -> Self {
        let client = Client::new(Creds {
            base: cfg.base_url.clone(),
            email: cfg.email.clone(),
            password: cfg.password.clone(),
            client_id: cfg.client_id.clone(),
            client_secret: cfg.client_secret.clone(),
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
        Self {
            cfg,
            client: Mutex::new(client),
            push: pusher,
            ntfy: ntfy_channel,
            devices,
            store,
            oauth,
            auth_error,
            user_id: Mutex::new(String::new()),
        }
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

    pub fn collection_items(&self) -> std::result::Result<Vec<Item>, String> {
        let mut c = self.client.lock().expect("client lock");
        c.items_in_collection(&self.cfg.collection_id, &self.cfg.org_id)
            .map_err(|e| e.to_string())
    }

    pub fn personal_items(&self, term: &str) -> std::result::Result<Vec<Item>, String> {
        let uid = self.user_id().map_err(|e| e.to_string())?;
        let mut c = self.client.lock().expect("client lock");
        c.personal_matches(term, &uid).map_err(|e| e.to_string())
    }

    pub fn create_item(&self, item: &Item) -> std::result::Result<String, String> {
        let mut c = self.client.lock().expect("client lock");
        c.create_in_collection(item, &self.cfg.collection_id, &self.cfg.org_id)
            .map_err(|e| e.to_string())
    }

    pub fn open_request(
        &self,
        term: &str,
        args: &Value,
        item: &Item,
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
        let req = mcp::make_request(term, args, item, self.cfg.request_ttl);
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
            std::thread::spawn(move || {
                let (sent, dropped, errors) = pusher.broadcast(&payload);
                eprintln!(
                    "push: sent={sent} dropped={dropped} errors={}",
                    errors.join("; ")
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
            "once" => "approved for a single use".to_string(),
            "clone" => format!("cloned into the collection: {outcome}"),
            "deny" => "denied".to_string(),
            other => format!("{other}: {outcome}"),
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
        if req.status == "pending" && now() > req.expires_at {
            return self.store.update(id, |r| r.status = "expired".into());
        }
        Some(req)
    }

    /// Decide a request: `once`, `clone` or `deny`. `source` is recorded in
    /// the audit trail (`web`, `ntfy:<device>`); `dev` is the device id whose
    /// link was used, if any.
    pub fn decide(&self, id: &str, mode: &str) -> std::result::Result<String, String> {
        self.decide_as(id, mode, "web", "")
    }

    pub fn decide_as(
        &self,
        id: &str,
        mode: &str,
        source: &str,
        dev: &str,
    ) -> std::result::Result<String, String> {
        let req = self
            .expire_if_needed(id)
            .ok_or_else(|| format!("unknown request {id}"))?;
        if req.status != "pending" {
            return Err(format!("request is already {}", req.status));
        }
        let by = source.to_string();
        let result = match mode {
            "once" => {
                let until = now() + self.cfg.once_ttl;
                self.store.update(id, |r| {
                    r.status = "approved_once".into();
                    r.decided_at = now();
                    r.decided_by = by.clone();
                    r.expires_at = until;
                });
                Ok("approved for a single use".into())
            }
            "clone" => {
                let items = self.personal_items(&req.term)?;
                let hit = items
                    .iter()
                    .find(|i| i.id == req.item_id)
                    .or_else(|| items.first())
                    .ok_or_else(|| "the approved item vanished".to_string())?;
                match self.create_item(hit) {
                    Ok(new_id) => {
                        self.store.update(id, |r| {
                            r.status = "approved_clone".into();
                            r.decided_at = now();
                            r.decided_by = by.clone();
                        });
                        Ok(format!(
                            "cloned into {} as {new_id}",
                            self.cfg.collection_label
                        ))
                    }
                    Err(e) => {
                        self.store.update(id, |r| {
                            r.status = "clone_failed".into();
                            r.decided_at = now();
                            r.decided_by = by.clone();
                        });
                        Err(format!("clone failed: {e}"))
                    }
                }
            }
            "deny" => {
                self.store.update(id, |r| {
                    r.status = "denied".into();
                    r.decided_at = now();
                    r.decided_by = by.clone();
                });
                Ok("denied".into())
            }
            other => Err(format!("unknown mode {other}")),
        };
        if let Ok(msg) = &result {
            self.settle_notice(&req, mode, msg, dev);
        }
        result
    }
}

const PICO_CSS: &str = include_str!("../static/pico.min.css");
const ALPINE_JS: &str = include_str!("../static/alpine.min.js");
const APP_CSS: &str = r#":root { --pico-font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .82rem; word-break: break-all; }
table td { vertical-align: top; }
td form { margin: 0; }
td .row { display: flex; gap: .4rem; flex-wrap: wrap; }
.qr { width: 104px; height: 104px; image-rendering: pixelated; background: #fff; padding: 4px; border-radius: 6px; }
td:nth-child(1) { min-width: 6.5rem; }
td:nth-child(2) { min-width: 10.5rem; }
td:nth-child(3) { min-width: 11rem; }
.topic { white-space: nowrap; }
.deep { word-break: break-all; font-size: .74rem; }
/* Phones: the three decision buttons stack instead of squeezing into one row. */
@media (max-width: 520px) {
  .stack { display: grid; gap: .5rem; }
  .stack > * { width: 100%; margin: 0; }
}
"#;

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

fn one_line(s: &str, max: usize) -> String {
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
    let sig = hmac_hex(&st.cfg.approve_secret, &msg);
    format!("exp={exp}&sig={sig}")
}

fn verify(st: &AppState, id: &str, mode: &str, exp: u64, sig: &str, dev: &str) -> bool {
    if exp < now() {
        return false;
    }
    let mut candidates = vec![format!("{id}|{mode}|{exp}")];
    if !dev.is_empty() {
        candidates.insert(0, format!("{id}|{mode}|{exp}|{dev}"));
    }
    candidates
        .iter()
        .any(|msg| ct_eq(&hmac_hex(&st.cfg.approve_secret, msg), sig))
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

fn healthz_json(st: &AppState, include_token: bool) -> Json<Value> {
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
        None if !st.cfg.gate_token.is_empty() => json!({
            "mode": "token",
            "token_url": "/token",
            "note": "shared secret; no identity provider involved",
        }),
        None => json!({ "mode": "open", "note": "no bearer enforcement: the edge owns auth" }),
    };
    Json(json!({
        "status": "ok",
        "upstream": st.cfg.base_url,
        "collection": st.cfg.collection_label,
        "collection_id": st.cfg.collection_id,
        "session": session,
        "pending": st.store.pending().len(),
        "requests": st.store.rows.lock().map(|r| r.len()).unwrap_or(0),
        "listeners": { "public": st.cfg.port, "internal": st.cfg.internal_port },
        "auth": auth,
        "push": { "enabled": st.push.enabled(), "subs": st.push.count() },
        "ntfy": { "enabled": st.ntfy.enabled(), "topic": st.ntfy.topic },
        "devices": {
            "active": st.devices.active().len(),
            "total": st.devices.all().len(),
            "source": "GATE_DEVICES_FILE",
        },
    }))
}

async fn mcp_endpoint(State(st): State<std::sync::Arc<AppState>>, body: String) -> Response {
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
        "tools/list" => mcp::ok_json(id, mcp::tool_list()),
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
    if !basic_ok(&st, &headers) {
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
        if st.cfg.gate_token.is_empty() {
            return next.run(req).await; // no provider, no secret: the edge owns auth
        }
        let ok = oauth_shared_ok(&headers, &st.cfg.gate_token);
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
        if st.cfg.gate_token.is_empty() {
            return (
                StatusCode::NOT_IMPLEMENTED,
                Json(json!({ "error": "no identity provider and no GATE_TOKEN configured" })),
            )
                .into_response();
        }
        // Simple mode: the shared secret is the token. Nothing to mint, so the
        // same value comes back every time and agents can cache it forever.
        return Json(json!({
            "access_token": st.cfg.gate_token,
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
            return (StatusCode::NOT_FOUND, "unknown request").into_response();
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
        let page = format!(
            "<!doctype html><html lang=zh data-theme=dark><head><meta charset=utf-8>\
             <meta name=viewport content=\"width=device-width,initial-scale=1\">\
             <title>warden-gate · 审批</title>\
             <link rel=stylesheet href=/assets/pico.css>\
             <link rel=stylesheet href=/assets/app.css></head><body><main class=container>\
             <article><header><h2>{name}</h2><p class=mono>{term}</p></header>\
             <p>状态 <kbd>{status}</kbd></p>\
             <p>理由 <small>{reason}</small></p>\
             <div role=group class=stack>\
             <a role=button href=\"{once}\">用一次（10 分钟内可取）</a>\
             <a role=button class=secondary href=\"{clone}\">克隆进集合</a>\
             <a role=button class=contrast href=\"{deny}\">拒绝</a></div>\
             <footer><small>链接带签名，15 分钟内有效，用过即废。</small></footer>\
             </article></main></body></html>",
            name = html_escape(&req.item_name),
            term = html_escape(&req.term),
            status = html_escape(&req.status),
            reason = if req.reason.is_empty() {
                "（未填写）".to_string()
            } else {
                html_escape(&req.reason)
            },
            once = link("once"),
            clone = link("clone"),
            deny = link("deny"),
        );
        return Html(page).into_response();
    }
    if !verify(&st, &q.id, &q.mode, q.exp, &q.sig, &q.dev) {
        return (StatusCode::FORBIDDEN, "bad or expired link").into_response();
    }
    let source = match st.devices.get(&q.dev) {
        Some(d) if !d.name.is_empty() => format!("ntfy:{}", d.name),
        _ if q.dev.is_empty() => "web".to_string(),
        _ => format!("ntfy:{}", q.dev),
    };
    match st.decide_as(&q.id, &q.mode, &source, &q.dev) {
        Ok(msg) => Html(format!(
            "<!doctype html><html lang=zh data-theme=dark><head><meta charset=utf-8>\
             <meta name=viewport content=\"width=device-width,initial-scale=1\">\
             <title>warden-gate · 已处理</title>\
             <link rel=stylesheet href=/assets/pico.css>\
             <link rel=stylesheet href=/assets/app.css></head><body><main class=container>\
             <article><h2>{msg}</h2><p class=mono>request {}</p>\
             <footer><small>可以回到审批台查看后续。</small></footer></article>\
             </main></body></html>",
            q.id
        ))
        .into_response(),
        Err(e) => (StatusCode::CONFLICT, e).into_response(),
    }
}

async fn ui(State(st): State<std::sync::Arc<AppState>>, headers: HeaderMap) -> Response {
    if !basic_ok(&st, &headers) {
        return unauthorized();
    }
    let pending = st.store.pending();
    let recent = st.store.recent(20);
    let mut rows = String::new();
    for r in &pending {
        rows.push_str(&format!(
            "<tr><td><strong>{name}</strong><br><small class=mono>{term}</small></td>\
             <td><small>{reason}</small></td>\
             <td><div role=group>\
             <a role=button href=\"/approve?id={id}&mode=once&{once}\">用一次</a>\
             <a role=button class=secondary href=\"/approve?id={id}&mode=clone&{clone}\">克隆</a>\
             <a role=button class=contrast href=\"/approve?id={id}&mode=deny&{deny}\">拒绝</a>\
             </div></td></tr>",
            name = html_escape(&r.item_name),
            term = html_escape(&r.term),
            reason = if r.reason.is_empty() {
                "-".to_string()
            } else {
                html_escape(&r.reason)
            },
            id = r.id,
            once = sign(&st, &r.id, "once"),
            clone = sign(&st, &r.id, "clone"),
            deny = sign(&st, &r.id, "deny"),
        ));
    }
    if rows.is_empty() {
        rows = "<tr><td colspan=3><small>没有待审批的请求</small></td></tr>".into();
    }
    let mut hist = String::new();
    for r in &recent {
        hist.push_str(&format!(
            "<tr><td>{name}</td><td><kbd>{status}</kbd></td><td><small>{by}</small></td>\
             <td><small>{at}</small></td></tr>",
            name = html_escape(&r.item_name),
            status = status_label(&r.status),
            by = if r.decided_by.is_empty() {
                "-".to_string()
            } else {
                html_escape(&r.decided_by)
            },
            at = ago(r.decided_at.max(r.created_at)),
        ));
    }
    let page = format!(
        "<!doctype html><html lang=zh data-theme=dark><head><meta charset=utf-8>\
         <meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <title>warden-gate · 审批台</title>\
         <link rel=stylesheet href=/assets/pico.css><link rel=stylesheet href=/assets/app.css>\
         <script defer src=/assets/alpine.js></script></head><body x-data>\
         <main class=container>\
         <header><hgroup><h1>warden-gate</h1>\
         <p>{label} · <a href=/ui/devices>设备管理</a> · {devices} 台设备在线</p></hgroup></header>\
         <section><h2>待审批</h2>\
         <table><thead><tr><th>条目</th><th>理由</th><th>操作</th></tr></thead>\
         <tbody>{rows}</tbody></table></section>\
         <section><h2>最近</h2>\
         <table><thead><tr><th>条目</th><th>状态</th><th>来源</th><th>时间</th></tr></thead>\
         <tbody>{hist}</tbody></table></section>\
         <footer><small id=pushstate>推送未启用</small></footer>\
         <script src=/ui/push.js></script>\
         </main></body></html>",
        label = html_escape(&st.cfg.collection_label),
        devices = st.devices.active().len(),
    );
    Html(page).into_response()
}

async fn ui_approve(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<DecideQuery>,
) -> Response {
    if !basic_ok(&st, &headers) {
        return unauthorized();
    }
    let source = match st.devices.get(&q.dev) {
        Some(d) if !d.name.is_empty() => format!("ntfy:{}", d.name),
        _ => "web".to_string(),
    };
    match st.decide_as(&q.id, &q.mode, &source, &q.dev) {
        Ok(msg) => (
            StatusCode::SEE_OTHER,
            [("location", "/ui"), ("x-msg", msg.as_str())],
        )
            .into_response(),
        Err(e) => (StatusCode::CONFLICT, e).into_response(),
    }
}

fn oauth_shared_ok(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| t == token)
}

fn basic_ok(st: &AppState, headers: &HeaderMap) -> bool {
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
    u == st.cfg.ui_user && p == st.cfg.ui_pass
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [("www-authenticate", "Basic realm=\"warden-gate\"")],
        "auth required",
    )
        .into_response()
}

fn html_escape(s: &str) -> String {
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
    if !basic_ok(&st, &headers) {
        return unauthorized();
    }
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    st.push.upsert(push::Subscription::from_web_push(
        &body.endpoint,
        &body.keys.p256dh,
        &body.keys.auth,
        &ua,
    ));
    Json(json!({ "status": "subscribed", "subscriptions": st.push.count() })).into_response()
}

async fn push_unsubscribe(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<EndpointBody>,
) -> Response {
    if !basic_ok(&st, &headers) {
        return unauthorized();
    }
    let removed = st.push.remove(&body.endpoint);
    Json(json!({ "status": if removed { "removed" } else { "unknown" }, "subscriptions": st.push.count() }))
        .into_response()
}

async fn push_test(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !basic_ok(&st, &headers) {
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
self.addEventListener('install', (e) => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('push', (event) => {
  let data = { title: 'warden-gate', body: 'approval needed' };
  try { data = event.data.json(); } catch (e) {}
  event.waitUntil(self.registration.showNotification(data.title || 'warden-gate', {
    body: data.body || '',
    data: { url: data.url || '/' },
    tag: data.request_id || undefined,
    requireInteraction: true,
  }));
});
self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const url = (event.notification.data && event.notification.data.url) || '/ui';
  event.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
    for (const c of list) { if (c.url === url && 'focus' in c) return c.focus(); }
    return self.clients.openWindow(url);
  }));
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

async fn manifest(State(st): State<Arc<AppState>>) -> Response {
    Json(json!({
        "name": "warden-gate approvals",
        "short_name": "approvals",
        "start_url": "/ui",
        "scope": "/",
        "display": "standalone",
        "background_color": "#0f1115",
        "theme_color": "#0f1115",
        "icons": [{ "src": "/icon.svg", "sizes": "any", "type": "image/svg+xml" }],
        "gate": st.cfg.collection_label,
    }))
    .into_response()
}

const PUSH_JS: &str = r#"// Registered by /ui: turn this device into an approval receiver.
(async () => {
  const out = document.getElementById('pushstate');
  const say = (t) => { if (out) out.textContent = t; };
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
    say('this browser cannot receive push'); return;
  }
  if (Notification.permission === 'denied') { say('notifications are blocked in settings'); return; }
  try {
    const reg = await navigator.serviceWorker.register('/sw.js');
    const r = await fetch('/push/vapid');
    if (!r.ok) { say('服务器未配置推送（VAPID）'); return; }
    const { key } = await r.json();
    const raw = Uint8Array.from(atob(key.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
    let sub = await reg.pushManager.getSubscription();
    if (!sub) {
      sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: raw });
    }
    const body = { endpoint: sub.endpoint, keys: sub.toJSON().keys };
    const res = await fetch('/push/subscribe', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    say(res.ok ? 'push enabled on this device' : 'subscription rejected (' + res.status + ')');
  } catch (e) {
    say('push setup failed: ' + e);
  }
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

async fn devices_page(State(st): State<std::sync::Arc<AppState>>, headers: HeaderMap) -> Response {
    if !basic_ok(&st, &headers) {
        return unauthorized();
    }
    let host = ntfy_host(&st.cfg);
    let mut rows = String::new();
    for d in st.devices.all() {
        let actions = if d.revoked {
            format!(
                "<form method=post action=/ui/devices/restore>\
                 <input type=hidden name=id value={id}><button class=secondary>恢复</button></form>",
                id = d.id
            )
        } else {
            format!(
                "<form method=post action=/ui/devices/revoke>\
                 <input type=hidden name=id value={id}><button class=contrast>吊销</button></form>\
                 <form method=post action=/ui/devices/rotate>\
                 <input type=hidden name=id value={id}><button class=secondary>换 topic</button></form>",
                id = d.id
            )
        };
        let state = if d.revoked {
            "<mark>已吊销</mark>".to_string()
        } else {
            "<ins>在线</ins>".to_string()
        };
        rows.push_str(&format!(
            "<tr><td><strong>{name}</strong><br><small>{owner}</small></td>\
             <td><span class=\"mono topic\">{topic}</span><br>{state} <small>已发送 {sends}</small></td>\
             <td><img class=qr src=\"/ui/qr?dev={id}\" alt=绑定二维码><br>\
             <small class=\"mono deep\">ntfy://{host}</small><br>\
             <small class=\"mono deep\">{topic}</small></td>\
             <td><div class=row>{actions}</div></td></tr>",
            name = html_escape(&d.name),
            owner = if d.owner.is_empty() {
                "-".to_string()
            } else {
                html_escape(&d.owner)
            },
            topic = html_escape(&d.topic),
            state = state,
            sends = d.sends,
            id = d.id,
            host = html_escape(&host),
            actions = actions,
        ));
    }
    if rows.is_empty() {
        rows = "<tr><td colspan=4><small>还没有绑定设备</small></td></tr>".into();
    }
    let page = format!(
        "<!doctype html><html lang=zh data-theme=dark><head><meta charset=utf-8>\
         <meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <title>warden-gate · 设备</title>\
         <link rel=stylesheet href=/assets/pico.css><link rel=stylesheet href=/assets/app.css>\
         <script defer src=/assets/alpine.js></script></head><body x-data>\
         <main class=container>\
         <header><hgroup><h1>绑定设备</h1><p>每台设备一个独立 topic；吊销立即停发，换 topic 让旧链接失效。</p></hgroup>\
         <p><a role=button class=secondary href=/ui>返回审批台</a></p></header>\
         <table><thead><tr><th>设备</th><th>topic</th><th>绑定</th><th>操作</th></tr></thead>\
         <tbody>{rows}</tbody></table>\
         <section><h2>绑定新设备</h2>\
         <form method=post action=/ui/devices/add>\
           <div class=grid>\
             <label>名称<input name=name placeholder=\"Pixel 9\" required></label>\
             <label>主人<input name=owner placeholder=\"可留空\"></label>\
           </div>\
           <button type=submit>生成 topic 与二维码</button></form>\
         <p><small>用手机 ntfy 应用扫描二维码，或在应用内添加订阅并填入上面的 topic。</small></p>\
         </section></main></body></html>"
    );
    Html(page).into_response()
}

async fn device_add(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<DeviceForm>,
) -> Response {
    if !basic_ok(&st, &headers) {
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
    if !basic_ok(&st, &headers) {
        return unauthorized();
    }
    let _ = st.devices.revoke(&form.id);
    (StatusCode::SEE_OTHER, [("location", "/ui/devices")]).into_response()
}

async fn device_restore(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<DeviceIdForm>,
) -> Response {
    if !basic_ok(&st, &headers) {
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
    if !basic_ok(&st, &headers) {
        return unauthorized();
    }
    let _ = st.devices.rotate(&form.id, &st.cfg.device_prefix);
    (StatusCode::SEE_OTHER, [("location", "/ui/devices")]).into_response()
}

async fn pico_css() -> Response {
    (
        StatusCode::OK,
        [
            ("content-type", "text/css; charset=utf-8"),
            ("cache-control", "public, max-age=86400"),
        ],
        PICO_CSS,
    )
        .into_response()
}

async fn app_css() -> Response {
    (
        StatusCode::OK,
        [
            ("content-type", "text/css; charset=utf-8"),
            ("cache-control", "public, max-age=86400"),
        ],
        APP_CSS,
    )
        .into_response()
}

async fn alpine_js() -> Response {
    (
        StatusCode::OK,
        [
            ("content-type", "text/javascript; charset=utf-8"),
            ("cache-control", "public, max-age=86400"),
        ],
        ALPINE_JS,
    )
        .into_response()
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
        .route("/assets/pico.css", get(pico_css))
        .route("/assets/app.css", get(app_css))
        .route("/assets/alpine.js", get(alpine_js))
        .with_state(st)
}

/// Internal surface: console, token minting, push registration, debug.
///
/// `standalone` is false when this router is merged into the public one; the
/// paths both surfaces share (/healthz, /approve, the PWA files) are then left
/// to the public router, because axum panics on an overlapping method route.
fn internal_router(st: Arc<AppState>, standalone: bool) -> Router {
    let mut r = Router::new()
        .route("/ui", get(ui))
        .route("/ui/approve", get(ui_approve).post(ui_approve))
        .route("/token", get(token))
        .route("/push/vapid", get(push_vapid))
        .route("/push/subscribe", post(push_subscribe))
        .route("/push/unsubscribe", post(push_unsubscribe))
        .route("/push/test", post(push_test))
        .route("/ui/push.js", get(ui_push_js))
        .route("/ui/devices", get(devices_page))
        .route("/ui/devices/add", post(device_add))
        .route("/ui/devices/revoke", post(device_revoke))
        .route("/ui/devices/restore", post(device_restore))
        .route("/ui/devices/rotate", post(device_rotate))
        .route("/ui/qr", get(device_qr));
    if standalone {
        r = r
            .route("/healthz", get(healthz))
            .route("/approve", get(approve))
            .route("/sw.js", get(sw_js))
            .route("/manifest.webmanifest", get(manifest))
            .route("/icon.svg", get(icon))
            .route("/assets/pico.css", get(pico_css))
            .route("/assets/app.css", get(app_css))
            .route("/assets/alpine.js", get(alpine_js));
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
    if cfg.email.is_empty() || cfg.password.is_empty() {
        eprintln!("BW_EMAIL / BW_PASSWORD are required");
        std::process::exit(1);
    }
    let st = std::sync::Arc::new(AppState::new(cfg));
    {
        let mut c = st.client.lock().expect("client lock");
        match c.login() {
            Ok(()) => eprintln!("login ok"),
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
    } else if st.cfg.gate_token.is_empty() {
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
        axum::serve(listener, merged).await.expect("serve");
    } else {
        let internal_addr = SocketAddr::from(([0, 0, 0, 0], st.cfg.internal_port));
        eprintln!("warden-gate internal listener on {internal_addr} (/token /ui /healthz)");
        let (pub_res, int_res) = tokio::join!(
            async move {
                let l = tokio::net::TcpListener::bind(public_addr)
                    .await
                    .expect("bind public");
                axum::serve(l, public).await
            },
            async move {
                let l = tokio::net::TcpListener::bind(internal_addr)
                    .await
                    .expect("bind internal");
                axum::serve(l, internal).await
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
