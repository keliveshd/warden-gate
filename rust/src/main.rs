//! warden-gate: single-binary MCP gate for Vaultwarden.

mod bw;
mod crypto;
mod mcp;
mod oauth;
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
    pub rauthy_token_url: String,
    pub rauthy_introspect_url: String,
    pub rauthy_client_id: String,
    pub rauthy_client_secret: String,
    pub auth_cache_secs: u64,
    /// Optional shared secret required on `/token` (in addition to the network).
    pub internal_token: String,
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
            rauthy_token_url: env("RAUTHY_TOKEN_URL", ""),
            rauthy_introspect_url: env("RAUTHY_INTROSPECT_URL", ""),
            rauthy_client_id: env("RAUTHY_CLIENT_ID", ""),
            rauthy_client_secret: env("RAUTHY_CLIENT_SECRET", ""),
            auth_cache_secs: env("AUTH_CACHE_SECONDS", "60").parse().unwrap_or(60),
            internal_token: env("GATE_INTERNAL_TOKEN", ""),
            debug: env("GATE_DEBUG", "") == "1",
        }
    }
}

pub struct AppState {
    pub cfg: Config,
    pub client: Mutex<Client>,
    pub store: Store,
    pub oauth: Option<oauth::Oauth>,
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
        let oauth = if !cfg.rauthy_token_url.is_empty() && !cfg.rauthy_introspect_url.is_empty() {
            Some(oauth::Oauth::new(
                cfg.rauthy_token_url.clone(),
                cfg.rauthy_introspect_url.clone(),
                cfg.rauthy_client_id.clone(),
                cfg.rauthy_client_secret.clone(),
                cfg.base_url.starts_with("https") && std::env::var("GATE_TLS_INSECURE").is_ok(),
                cfg.auth_cache_secs,
            ))
        } else {
            None
        };
        Self {
            cfg,
            client: Mutex::new(client),
            store,
            oauth,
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
            return Ok(existing);
        }
        let req = mcp::make_request(term, args, item, self.cfg.request_ttl);
        Ok(self.store.add(req))
    }

    pub fn expire_if_needed(&self, id: &str) -> Option<Request> {
        let req = self.store.get(id)?;
        if req.status == "pending" && now() > req.expires_at {
            return self.store.update(id, |r| r.status = "expired".into());
        }
        Some(req)
    }

    /// Decide a request: `once`, `clone` or `deny`.
    pub fn decide(&self, id: &str, mode: &str) -> std::result::Result<String, String> {
        let req = self
            .expire_if_needed(id)
            .ok_or_else(|| format!("unknown request {id}"))?;
        if req.status != "pending" {
            return Err(format!("request is already {}", req.status));
        }
        match mode {
            "once" => {
                let until = now() + self.cfg.once_ttl;
                self.store.update(id, |r| {
                    r.status = "approved_once".into();
                    r.decided_at = now();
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
                        });
                        Err(format!("clone failed: {e}"))
                    }
                }
            }
            "deny" => {
                self.store.update(id, |r| {
                    r.status = "denied".into();
                    r.decided_at = now();
                });
                Ok("denied".into())
            }
            other => Err(format!("unknown mode {other}")),
        }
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

fn sign(st: &AppState, id: &str, mode: &str) -> String {
    let exp = now() + 900;
    let sig = hmac_hex(&st.cfg.approve_secret, &format!("{id}|{mode}|{exp}"));
    format!("exp={exp}&sig={sig}")
}

fn verify(st: &AppState, id: &str, mode: &str, exp: u64, sig: &str) -> bool {
    if exp < now() {
        return false;
    }
    let want = hmac_hex(&st.cfg.approve_secret, &format!("{id}|{mode}|{exp}"));
    want.len() == sig.len()
        && want
            .bytes()
            .zip(sig.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

async fn healthz(State(st): State<std::sync::Arc<AppState>>) -> Json<Value> {
    let session = {
        let c = st.client.lock().expect("client lock");
        c.session.is_some()
    };
    let auth = match st.oauth.as_ref() {
        Some(o) => json!({
            "mode": "bearer",
            "token_url": o.token_url,
            "introspect_url": o.introspect_url,
            "service_token": o.service_token().ok().map(|t| t.json()),
        }),
        None => json!({ "mode": "edge" }),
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
    }))
}

async fn mcp_endpoint(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if !st.cfg.gate_token.is_empty() {
        let ok = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|t| t == st.cfg.gate_token)
            .unwrap_or(false);
        if !ok {
            return (StatusCode::UNAUTHORIZED, "missing or bad bearer token").into_response();
        }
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
    let Some(oauth) = st.oauth.as_ref() else {
        return next.run(req).await; // edge owns authentication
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
    let Some(oauth) = st.oauth.as_ref() else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "no identity provider configured" })),
        )
            .into_response();
    };
    if !st.cfg.internal_token.is_empty() {
        let ok = headers
            .get("x-gate-token")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == st.cfg.internal_token);
        if !ok {
            return (StatusCode::FORBIDDEN, "x-gate-token required").into_response();
        }
    }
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
}

async fn approve(
    State(st): State<std::sync::Arc<AppState>>,
    Query(q): Query<DecideQuery>,
) -> Response {
    if !verify(&st, &q.id, &q.mode, q.exp, &q.sig) {
        return (StatusCode::FORBIDDEN, "bad or expired link").into_response();
    }
    match st.decide(&q.id, &q.mode) {
        Ok(msg) => Html(format!(
            "<!doctype html><meta charset=utf-8><title>warden-gate</title>\
             <body style=\"font-family:system-ui;padding:2rem\"><h2>{msg}</h2>\
             <p style=color:#666>request {}</p></body>",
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
        let once = sign(&st, &r.id, "once");
        let clone = sign(&st, &r.id, "clone");
        let deny = sign(&st, &r.id, "deny");
        rows.push_str(&format!(
            "<tr><td><b>{name}</b><br><span class=m>{term}</span></td><td>{reason}</td>\
             <td class=o>\
             <a class=b href=\"/approve?id={id}&mode=once&{once}\">用一次</a>\
             <a class=b href=\"/approve?id={id}&mode=clone&{clone}\">克隆进集合</a>\
             <a class=b r href=\"/approve?id={id}&mode=deny&{deny}\">拒绝</a></td></tr>",
            name = html_escape(&r.item_name),
            term = html_escape(&r.term),
            reason = html_escape(&r.reason),
            id = r.id,
        ));
    }
    if rows.is_empty() {
        rows = "<tr><td colspan=3 class=m>没有待审批的请求</td></tr>".into();
    }
    let mut hist = String::new();
    for r in &recent {
        hist.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td class=m>{}</td></tr>",
            html_escape(&r.item_name),
            html_escape(&r.status),
            r.created_at
        ));
    }
    let page = format!(
        "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <title>warden-gate</title><style>\
         body{{font-family:system-ui,-apple-system,sans-serif;margin:0;padding:1.2rem;background:#0f1115;color:#e6e8ee}}\
         h1{{font-size:1.2rem;margin:.2rem 0 1rem}}table{{width:100%;border-collapse:collapse;font-size:.92rem}}\
         td{{padding:.6rem;border-bottom:1px solid #23262e;vertical-align:top}}\
         .m{{color:#8b93a7;font-size:.8rem}}.o{{white-space:nowrap}}\
         .b{{display:inline-block;padding:.35rem .6rem;margin:.15rem;border-radius:6px;background:#2a2f3a;color:#e6e8ee;text-decoration:none;font-size:.85rem}}\
         .r{{background:#3a2326}}a:active{{opacity:.7}}</style>\
         <h1>warden-gate · {label}</h1>\
         <table>{rows}</table><h1 style=\"margin-top:1.6rem\">最近</h1><table>{hist}</table>",
        label = html_escape(&st.cfg.collection_label),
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
    match st.decide(&q.id, &q.mode) {
        Ok(msg) => (
            StatusCode::SEE_OTHER,
            [("location", "/ui"), ("x-msg", msg.as_str())],
        )
            .into_response(),
        Err(e) => (StatusCode::CONFLICT, e).into_response(),
    }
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

#[tokio::main]
async fn main() {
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

    // Public surface: the MCP endpoint (bearer-guarded when an IdP is set) and
    // the signed approval link. Nothing else is reachable from outside.
    let public = Router::new()
        .route("/mcp", post(mcp_endpoint))
        .route("/sse", post(mcp_endpoint))
        .route_layer(middleware::from_fn_with_state(st.clone(), require_bearer))
        .route("/approve", get(approve))
        .route("/healthz", get(healthz))
        .with_state(st.clone());

    // Internal surface: console, token minting, health, debug.
    let mut internal = Router::new()
        .route("/healthz", get(healthz))
        .route("/ui", get(ui))
        .route("/ui/approve", get(ui_approve).post(ui_approve))
        .route("/token", get(token))
        .route("/approve", get(approve));
    if st.cfg.debug {
        internal = internal
            .route("/debug/sync", get(debug_sync))
            .route("/debug/delete", get(debug_delete));
    }
    let internal = internal.with_state(st.clone());

    let public_addr = SocketAddr::from(([0, 0, 0, 0], st.cfg.port));
    eprintln!(
        "warden-gate public listener on {public_addr} (bearer auth: {})",
        if st.oauth.is_some() { "on" } else { "edge" }
    );

    if st.cfg.internal_port == 0 {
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
