//! Browser sign-in and the first-run setup wizard.
//!
//! The console used to rely on the browser's Basic prompt: no logout, no
//! styling, and the password was re-sent to every asset request. Here it gets
//! an HMAC-signed cookie (12 h, `HttpOnly`, `SameSite=Lax`) while Basic keeps
//! working for scripts that already use `curl -u`.
//!
//! The wizard exists because the first deploy otherwise needs a shell and a
//! text editor before the console is reachable at all. It only answers while
//! the configuration is incomplete and only on the LAN listener; every write
//! needs the one-time token printed to the container log, so a stranger who
//! races to `/setup` first cannot point `BW_HOST` at a host of their choosing
//! and harvest the master password.

use std::sync::Arc;

use crate::Coll;

use axum::extract::{ConnectInfo, Form, Query, State};
use axum::http::header::{COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::bw::{Client, Creds};
use crate::{basic_ok, html_escape, now, AppState};

pub(crate) const SESSION_COOKIE: &str = "wg_session";
#[cfg(test)]
const SESSION_TTL: u64 = 12 * 3600;

/// `session|v1|<exp>|<user>` signed with `APPROVE_SECRET`. The prefix keeps the
/// cookie from being usable as an approval signature (same key, different
/// protocol).
fn mac(secret: &str, msg: &str) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).expect("hmac key");
    m.update(msg.as_bytes());
    m
}

#[cfg(test)]
fn session_mint(secret: &str, user: &str) -> String {
    session_mint_at(secret, user, now() + SESSION_TTL)
}

/// Session length actually used by the cookie (`GATE_SESSION_HOURS`).
fn session_ttl(st: &AppState) -> u64 {
    st.cfg.session_hours.max(1) * 3600
}

fn session_mint_at(secret: &str, user: &str, exp: u64) -> String {
    let payload = format!("session|v1|{exp}|{user}");
    let sig: String = mac(secret, &payload)
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
    format!("{body}.{sig}")
}

fn session_valid(secret: &str, user: &str, value: &str) -> bool {
    let Some((body, sig)) = value.rsplit_once('.') else {
        return false;
    };
    let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body) else {
        return false;
    };
    let Ok(payload) = String::from_utf8(raw) else {
        return false;
    };
    let parts: Vec<&str> = payload.split('|').collect();
    if parts.len() != 4 || parts[0] != "session" || parts[1] != "v1" {
        return false;
    }
    let Ok(exp) = parts[2].parse::<u64>() else {
        return false;
    };
    if exp <= now() || parts[3] != user {
        return false;
    }
    let Some(sig_bytes) = from_hex(sig) else {
        return false;
    };
    mac(secret, &payload).verify_slice(&sig_bytes).is_ok()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim().trim_matches('"').to_string())
}

/// Basic auth (scripts) or a valid session cookie (browser).
pub(crate) fn console_ok(st: &AppState, headers: &HeaderMap) -> bool {
    let (user, pass) = st.admin_creds();
    if pass.is_empty() {
        return false;
    }
    if basic_ok(st, headers) {
        return true;
    }
    cookie(headers, SESSION_COOKIE).is_some_and(|v| session_valid(&st.session_secret(), &user, &v))
}

/// True while nobody has claimed the console yet: a fresh install, or after a
/// deliberate reset. The console then offers `/ui/init` instead of a login
/// form nobody could pass.
pub(crate) fn needs_console(st: &AppState) -> bool {
    let (user, pass) = st.admin_creds();
    user.trim().is_empty() || pass_problem(&pass).is_some() || is_placeholder(&pass)
}

/// Values that came from a README rather than a human. Treating them as "set"
/// is how a fresh install ends up with a console nobody can safely log into.
fn is_placeholder(pass: &str) -> bool {
    matches!(
        pass.trim(),
        "" | "change-me" | "changeme" | "change-me-too" | "password" | "12345678"
    )
}

fn secure_cookie(st: &AppState) -> bool {
    st.cfg.public_base.starts_with("https://")
}

fn set_session_cookie(st: &AppState) -> String {
    format!(
        "{SESSION_COOKIE}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}",
        session_mint_at(
            &st.session_secret(),
            &st.admin_creds().0,
            now() + session_ttl(st)
        ),
        session_ttl(st),
        if secure_cookie(st) { "; Secure" } else { "" }
    )
}

fn clear_session_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
}

/// Constant-time-ish compare: hashing first hides both the length and the
/// position of the first differing byte.
fn secret_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    ha.iter()
        .zip(hb.iter())
        .fold(true, |acc, (x, y)| acc & (x == y))
}

pub(crate) fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Only ever redirect inside this origin: `//evil.com` and `https://…` are
/// downgraded to the console root.
pub(crate) fn clean_next(next: Option<&str>) -> String {
    let raw = next.unwrap_or("").trim();
    if !raw.starts_with('/') || raw.starts_with("//") || raw.contains(['\r', '\n']) {
        return "/ui".to_string();
    }
    raw.chars().take(200).collect()
}

pub(crate) fn redirect_to(next: &str) -> Response {
    (StatusCode::SEE_OTHER, [(LOCATION, next.to_string())]).into_response()
}

pub(crate) fn login_redirect(headers: &HeaderMap, next: &str) -> Response {
    // API callers get a plain 401; only a browser navigation is worth a detour.
    let wants_html = headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"));
    if !wants_html {
        return (StatusCode::UNAUTHORIZED, "login required").into_response();
    }
    redirect_to(&format!("/ui/login?next={}", pct(&clean_next(Some(next)))))
}

/// The whole console design system: tokens, primitives, and the components the
/// approval board, the device page and the auth cards share. `main.rs`
/// interpolates this same constant, so the three surfaces cannot drift again.
/// The whole design system lives in `static/app.css` so it can be opened in an
/// editor, diffed and reused by the kit page. Served at `/ui/app.css`.
fn shell(title: &str, body: &str) -> String {
    format!(
        r##"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>{title}</title>
<link rel="manifest" href="/manifest.webmanifest">
<meta name="theme-color" content="#0e1116">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="审批台">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<script src="/ui/theme.js"></script>
<link rel="stylesheet" href="/ui/app.css"></head>
<body><main class="auth">{body}</main>
</body></html>"##,
    )
}

/// Login gate: the console account is only worth something if the login itself
/// happens from a network that can reach the internal surface (the OIDC host on
/// 22444). Once the signed cookie exists the console works from anywhere, which
/// is what makes the public 22443 entry usable while travelling.
fn probe_label(st: &AppState) -> String {
    match &st.cfg.login_probe {
        Some((host, port)) => format!("{host}:{port}"),
        None => String::new(),
    }
}

fn internal_reachable(st: &AppState) -> bool {
    let Some((host, port)) = st.cfg.login_probe.clone() else {
        return true;
    };
    let addrs = match std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port)) {
        Ok(a) => a,
        Err(_) => return false,
    };
    let timeout = std::time::Duration::from_millis(1500);
    addrs
        .into_iter()
        .any(|addr| std::net::TcpStream::connect_timeout(&addr, timeout).is_ok())
}

fn gate_hint(st: &AppState) -> String {
    if !st.cfg.login_require_internal || st.cfg.login_probe.is_none() {
        return String::new();
    }
    format!(
        r#"<p class="hint">登录前会探测 <span class="mono">{}</span>；连不上就不放行。</p>"#,
        html_escape(&probe_label(st))
    )
}

/// `Some(response)` means "refuse the login".
fn login_gate(st: &AppState) -> Option<Response> {
    if !st.cfg.login_require_internal || internal_reachable(st) {
        return None;
    }
    let label = html_escape(&probe_label(st));
    eprintln!("console: login refused, {label} unreachable (unsafe network)");
    let body = format!(
        r#"<div class="card">
<div class="result-icon" style="background:var(--warn-bg);border:1px solid var(--warn-line);color:{accent}">!</div>
<span class="badge warn">需要安全网络</span>
<h1 style="margin:var(--s3) 0 0">换个网络再登录</h1>
<p class="sub">控制台登录只在能连通 <span class="mono">{label}</span> 的网络里放行。</p>
<p class="hint">现在这个网络连不上它，说明你不在内网（或 WireGuard 没连上）。
先在局域网里登录一次，之后 {hours} 小时内带着 Cookie 从任何网络都能用。</p>
<div class="actions"><a class="btn" href="/ui/login">重试登录</a></div>
</div>"#,
        accent = accent("warn"),
        hours = st.cfg.session_hours.max(1),
    );
    Some(
        (
            StatusCode::FORBIDDEN,
            Html(shell("需要安全网络 · warden-gate", &body)),
        )
            .into_response(),
    )
}

fn login_html(next: &str, err: &str, gate_hint: &str, hours: u64) -> String {
    crate::templates::render(&crate::templates::LoginPage {
        next,
        err,
        show_err: !err.is_empty(),
        gate_hint,
        hours,
    })
}

// ── login / logout ──────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct NextQuery {
    #[serde(default)]
    next: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct LoginForm {
    #[serde(default)]
    user: String,
    #[serde(default)]
    pass: String,
    #[serde(default)]
    next: String,
}

pub(crate) async fn login_page(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<NextQuery>,
) -> Response {
    if needs_console(&st) {
        return redirect_to("/ui/init");
    }
    if st.cfg.needs_setup() {
        return setup_hint(&st);
    }
    let next = clean_next(q.next.as_deref());
    if console_ok(&st, &headers) {
        return redirect_to(&next);
    }
    Html(login_html(
        &next,
        "",
        &gate_hint(&st),
        st.cfg.session_hours.max(1),
    ))
    .into_response()
}

pub(crate) async fn login_submit(
    State(st): State<Arc<AppState>>,
    Form(f): Form<LoginForm>,
) -> Response {
    if needs_console(&st) {
        return redirect_to("/ui/init");
    }
    if st.cfg.needs_setup() {
        return setup_hint(&st);
    }
    if let Some(refused) = login_gate(&st) {
        return refused;
    }
    let next = clean_next(Some(&f.next));
    let (user, pass) = st.admin_creds();
    let ok = secret_eq(f.user.trim(), &user) && secret_eq(&f.pass, &pass);
    if !ok {
        eprintln!(
            "console: rejected login for {:?}",
            crate::one_line(&f.user, 40)
        );
        return (
            StatusCode::UNAUTHORIZED,
            Html(login_html(
                &next,
                "用户名或口令不对",
                &gate_hint(&st),
                st.cfg.session_hours.max(1),
            )),
        )
            .into_response();
    }
    (
        StatusCode::SEE_OTHER,
        [(SET_COOKIE, set_session_cookie(&st)), (LOCATION, next)],
    )
        .into_response()
}

pub(crate) async fn logout() -> Response {
    (
        StatusCode::SEE_OTHER,
        [
            (SET_COOKIE, clear_session_cookie()),
            (LOCATION, "/ui/login".to_string()),
        ],
    )
        .into_response()
}

pub(crate) fn setup_hint(st: &AppState) -> Response {
    let (user, pass) = st.admin_creds();
    let claimed = !user.trim().is_empty() && pass.len() >= 8;
    let (lead, action) = if claimed {
        (
            "控制台账号已经创建好了，现在还差 Vault 绑定。",
            r#"<div class="actions"><a class="btn" href="/setup">去完成 Vault 绑定</a></div>"#,
        )
    } else {
        (
            "配置不完整，控制台暂时不可用。",
            r#"<div class="actions"><a class="btn" href="/ui/init">先创建控制台账号</a></div>"#,
        )
    };
    let body = format!(
        r#"<div class="card">
<span class="badge warn">待初始化</span>
<h1 style="margin:var(--s3) 0 0">还差一步</h1>
<p class="sub">{lead}</p>
{action}
<p class="hint">首启向导：<span class="mono">/setup</span>（内网直接打开；外网访问才需要 token，
token 在 <span class="mono">/data/setup-token.txt</span>）。</p>
<p class="footer-note">向导会写入 SETUP_FILE 并让进程重启，之后控制台自动可用。</p>
</div>"#
    );
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Html(shell("待初始化 · warden-gate", &body)),
    )
        .into_response()
}

// ── setup wizard ────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct TokenQuery {
    #[serde(default)]
    t: Option<String>,
}

/// First hop of `X-Forwarded-For`, else `X-Real-IP`. Behind nginx the socket
/// peer is the docker gateway (private), so the header is what tells a LAN
/// browser apart from an internet one.
fn forwarded_ip(headers: &HeaderMap) -> Option<std::net::IpAddr> {
    for name in ["x-real-ip", "x-forwarded-for"] {
        if let Some(v) = headers.get(name).and_then(|v| v.to_str().ok()) {
            let first = v.split(',').next().unwrap_or("").trim();
            let first = first.trim_matches(|c| c == '[' || c == ']');
            if let Ok(ip) = first.parse::<std::net::IpAddr>() {
                return Some(ip);
            }
        }
    }
    None
}

fn ip_is_lan(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| ip_is_lan(std::net::IpAddr::V4(v4)))
                    .unwrap_or(false)
        }
    }
}

/// The address the browser actually came from, as far as the edge tells us.
pub(crate) fn client_ip(headers: &HeaderMap, peer: std::net::IpAddr) -> std::net::IpAddr {
    forwarded_ip(headers).unwrap_or(peer)
}

/// First boot from the LAN needs no token: the machine is already inside the
/// trust boundary, and making the operator `docker logs | grep` for a secret is
/// friction with no attacker to stop. Everything else still needs the token,
/// which is written to `<setup dir>/setup-token.txt` as well as the log.
pub(crate) fn setup_allowed(st: &AppState, given: &str, ip: std::net::IpAddr) -> bool {
    if st.setup_token.is_empty() {
        return false;
    }
    if !given.is_empty() && secret_eq(given, &st.setup_token) {
        return true;
    }
    ip_is_lan(ip)
}

fn forbidden_token(ip_lan: bool) -> Response {
    let why = if ip_lan {
        "这一台不在内网白名单里，所以需要向导 token。"
    } else {
        "外网访问需要向导 token（内网访问免 token）。"
    };
    let body = format!(
        r#"<div class="card">
<h1>需要向导 token</h1>
<p class="sub">{why}</p>
<form method="get" action="/setup">
  <label>向导 token<input name="t" placeholder="8 位十六进制" autocomplete="off" required></label>
  <button type="submit">继续</button>
</form>
<p class="hint">token 在 <span class="mono">/data/setup-token.txt</span>（fnOS 文件管理里可直接打开），
也会打印在容器日志里。</p>
</div>"#
    );
    (
        StatusCode::FORBIDDEN,
        Html(shell("setup · warden-gate", &body)),
    )
        .into_response()
}

pub(crate) async fn setup_page(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !st.cfg.needs_setup() {
        return (StatusCode::NOT_FOUND, "setup already complete").into_response();
    }
    let ip = client_ip(&headers, peer.ip());
    let given = q.t.as_deref().unwrap_or("");
    if !setup_allowed(&st, given, ip) {
        return forbidden_token(false);
    }
    Html(setup_html(&st)).into_response()
}

fn setup_html(st: &AppState) -> String {
    let first = st.cfg.collections.first();
    let has_pass = !st.cfg.password.is_empty();
    crate::templates::render(&crate::templates::SetupPage {
        token: &st.setup_token,
        coll: first.map(|c| c.id.as_str()).unwrap_or(""),
        label: first.map(|c| c.label.as_str()).unwrap_or("AgentSecrets"),
        org: &st.cfg.org_id,
        host: &st.cfg.base_url,
        email: &st.cfg.email,
        public_base: &st.cfg.public_base,
        setup_path: &st.cfg.setup_path,
        pass_placeholder: if has_pass {
            "已配置，留空保持不变"
        } else {
            "主口令"
        },
        has_pass,
        access_note: "内网免 token，或 token 校验通过",
    })
}

#[derive(Deserialize)]
pub(crate) struct ProbeBody {
    #[serde(default)]
    token: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: String,
    #[serde(default)]
    two_factor: String,
}

fn pick(given: &str, fallback: &str) -> String {
    let v = given.trim();
    if v.is_empty() {
        fallback.trim().to_string()
    } else {
        v.to_string()
    }
}

/// Same as [`pick`] but never trims: a master password may legitimately start or
/// end with a space, and trimming it silently produces "mac mismatch".
fn pick_raw(given: &str, fallback: &str) -> String {
    if given.is_empty() {
        fallback.to_string()
    } else {
        given.to_string()
    }
}

fn json_err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

pub(crate) async fn setup_probe(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Json(b): Json<ProbeBody>,
) -> Response {
    if !st.cfg.needs_setup() {
        return json_err(StatusCode::NOT_FOUND, "setup already complete");
    }
    if !setup_allowed(&st, &b.token, client_ip(&headers, peer.ip())) {
        return json_err(StatusCode::FORBIDDEN, "setup token 不对");
    }
    let creds = Creds {
        base: pick(&b.host, &st.cfg.base_url),
        email: pick(&b.email, &st.cfg.email),
        password: pick_raw(&b.password, &st.cfg.password),
        client_id: pick(&b.client_id, &st.cfg.client_id),
        client_secret: pick_raw(&b.client_secret, &st.cfg.client_secret),
        two_factor: b.two_factor.trim().to_string(),
        two_factor_provider: 0,
    };
    if creds.email.is_empty() || creds.password.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "邮箱和主口令都要填");
    }
    // PBKDF2 at the default 600k iterations blocks for a second or two; keep it
    // off the runtime threads.
    let out = tokio::task::spawn_blocking(move || -> Result<Value, String> {
        let mut c = Client::new(creds);
        c.login().map_err(|e| format!("登录失败：{e}"))?;
        let data = c.sync().map_err(|e| format!("sync 失败：{e}"))?;
        let orgs: Vec<Value> = data
            .pointer("/profile/organizations")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|o| {
                        json!({
                            "id": o.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                            "name": o.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let colls: Vec<Value> = c
            .collections
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "name": c.name,
                    "organization_id": c.organization_id,
                })
            })
            .collect();
        Ok(json!({ "orgs": orgs, "collections": colls }))
    })
    .await;
    match out {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => json_err(StatusCode::BAD_GATEWAY, e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("probe 中断：{e}"),
        ),
    }
}

#[derive(Deserialize)]
pub(crate) struct SaveBody {
    #[serde(default)]
    token: String,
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
    org_id: String,
    /// 0.5 form: the full list, first entry is the default. The two scalars
    /// below stay for a wizard page opened before the upgrade.
    #[serde(default)]
    collections: Vec<CollIn>,
    #[serde(default)]
    collection_id: String,
    #[serde(default)]
    collection_label: String,
    #[serde(default)]
    public_base: String,
    #[serde(default)]
    user_key_b64: String,
    /// 勾选后不落盘主口令，只保存派生出的 user key（需要 API key 换 token）。
    #[serde(default)]
    auth_mode: String,
}

#[derive(Deserialize, Clone)]
pub(crate) struct CollIn {
    #[serde(default)]
    id: String,
    #[serde(default)]
    label: String,
}

#[derive(Deserialize)]
pub(crate) struct AuthForm {
    #[serde(default)]
    host: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: String,
    #[serde(default)]
    two_factor: String,
}

/// One-off authorization for the "manual" scheme: the credentials arrive here,
/// unlock the session, and stay in memory only.
pub(crate) async fn authorize_page(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !console_ok(&st, &headers) {
        return login_redirect(&headers, "/ui/authorize");
    }
    let body = format!(
        r##"<div class="card">
<span class="badge brand">临时授权</span>
<h1 style="margin:var(--s3) 0 0">临时授权一次</h1>
<p class="sub">凭据只用于本次运行：解锁后存在内存里，容器重启即失效，不会写入 SETUP_FILE。</p>
<div class="notice warn" style="margin:var(--s4) 0 0">
这等价于把主口令交给网关进程本身。用完可以在 Vault 侧改口令，或重启容器把内存里的凭据清掉。
</div>
<form method="post" action="/ui/authorize" style="margin-top:var(--s4)">
  <label class="field" for="email"><span>邮箱</span>
    <input id="email" name="email" value="{email}" autocapitalize="off" autocomplete="username"></label>
  <label class="field" for="password"><span>主口令</span>
    <input id="password" name="password" type="password" autocomplete="off" placeholder="留空则用 API key"></label>
  <details class="adv">
    <summary>用 API key（跳过两步验证）</summary>
    <label class="field" for="client_id"><span>client_id</span>
      <input id="client_id" name="client_id" placeholder="user.xxxxxxxx" autocapitalize="off"></label>
    <label class="field" for="client_secret"><span>client_secret</span>
      <input id="client_secret" name="client_secret" type="password"></label>
    <label class="field" for="two_factor"><span>两步验证码（可选，仅本次）</span>
      <input id="two_factor" name="two_factor" inputmode="numeric" autocomplete="one-time-code"></label>
  </details>
  <input type="hidden" name="host" value="{host}">
  <button type="submit" class="btn block">授权并解锁</button>
</form>
<div class="actions"><a class="btn ghost" href="/ui">返回审批台</a></div>
</div>"##,
        email = html_escape(&st.cfg.email),
        host = html_escape(&st.cfg.base_url),
    );
    Html(shell("临时授权 · warden-gate", &body)).into_response()
}

pub(crate) async fn authorize_submit(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(f): Form<AuthForm>,
) -> Response {
    if !console_ok(&st, &headers) {
        return login_redirect(&headers, "/ui/authorize");
    }
    let creds = crate::bw::Creds {
        base: pick(&f.host, &st.cfg.base_url),
        email: pick(&f.email, &st.cfg.email),
        password: pick_raw(&f.password, &st.cfg.password),
        client_id: pick(&f.client_id, &st.cfg.client_id),
        client_secret: pick(&f.client_secret, &st.cfg.client_secret),
        two_factor: f.two_factor.trim().to_string(),
        two_factor_provider: 0,
    };
    if creds.password.is_empty() && (creds.client_id.is_empty() || creds.client_secret.is_empty()) {
        return notice_page(
            StatusCode::BAD_REQUEST,
            "err",
            "还缺凭据",
            "临时授权至少要给主口令，或者给 API key（client_id + client_secret）。",
            &[("回到临时授权", "/ui/authorize"), ("返回审批台", "/ui")],
        );
    }
    let res = tokio::task::spawn_blocking(move || {
        let mut c = crate::bw::Client::new(creds);
        c.login().map(|_| c).map_err(|e| e.to_string())
    })
    .await;
    match res {
        Ok(Ok(c)) => {
            if let Ok(mut guard) = st.client.lock() {
                *guard = c;
            }
            redirect_to("/ui?m=%E5%B7%B2%E4%B8%B4%E6%97%B6%E6%8E%88%E6%9D%83%EF%BC%8C%E6%9C%AC%E6%AC%A1%E8%BF%90%E8%A1%8C%E6%9C%89%E6%95%88")
        }
        Ok(Err(e)) => notice_page(
            StatusCode::BAD_REQUEST,
            "err",
            "临时授权失败",
            &format!("{e}\n凭据没有被保存，可以重试；账号开了两步验证时请填动态码或改用 API key。"),
            &[("重试", "/ui/authorize"), ("返回审批台", "/ui")],
        ),
        Err(e) => notice_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "err",
            "授权中断",
            &e.to_string(),
            &[("重试", "/ui/authorize")],
        ),
    }
}

/// 32 hex chars from the system CSPRNG; used for `APPROVE_SECRET` when the
/// operator never generated one.
fn random_secret() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    to_hex(&b)
}

pub(crate) async fn setup_save(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Json(b): Json<SaveBody>,
) -> Response {
    if !st.cfg.needs_setup() {
        return json_err(StatusCode::NOT_FOUND, "setup already complete");
    }
    if !setup_allowed(&st, &b.token, client_ip(&headers, peer.ip())) {
        return json_err(StatusCode::FORBIDDEN, "setup token 不对");
    }

    let host = pick(&b.bw_host, &st.cfg.base_url);
    let email = pick(&b.bw_email, &st.cfg.email);
    let password = pick_raw(&b.bw_password, &st.cfg.password);
    let org_id = pick(&b.org_id, &st.cfg.org_id);

    let public_base = pick(&b.public_base, &st.cfg.public_base);
    let mut colls: Vec<Coll> = Vec::new();
    for c in &b.collections {
        let id = c.id.trim();
        if id.is_empty() {
            continue;
        }
        let label = match c.label.trim() {
            "" => id.chars().take(8).collect::<String>(),
            l => l.to_string(),
        };
        if colls.iter().any(|x| x.id == id) {
            return json_err(StatusCode::BAD_REQUEST, format!("集合 ID 重复：{id}"));
        }
        if colls.iter().any(|x| x.label.eq_ignore_ascii_case(&label)) {
            return json_err(StatusCode::BAD_REQUEST, format!("集合显示名重复：{label}"));
        }
        colls.push(Coll {
            id: id.to_string(),
            label,
        });
    }
    if colls.is_empty() {
        // Old page, or an operator filling in by hand: fall back to the scalar.
        let id = pick(&b.collection_id, "");
        let id = if id.is_empty() {
            st.cfg
                .collections
                .first()
                .map(|c| c.id.clone())
                .unwrap_or_default()
        } else {
            id
        };
        if !id.is_empty() {
            let label = if b.collection_label.trim().is_empty() {
                st.cfg
                    .collections
                    .first()
                    .map(|c| c.label.clone())
                    .unwrap_or_else(|| "AgentSecrets".to_string())
            } else {
                b.collection_label.trim().to_string()
            };
            colls.push(Coll { id, label });
        }
    }
    if colls.len() > 8 {
        return json_err(StatusCode::BAD_REQUEST, "最多 8 个集合");
    }

    let mode = match b.auth_mode.trim() {
        "" | "account" => "account",
        "key" => "key",
        "manual" => "manual",
        other => {
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("未知接入方案：{other}（account / key / manual）"),
            )
        }
    };
    let store_key = mode == "key";
    let given_key = b.user_key_b64.trim().to_string();
    let mut bad = Vec::new();
    if email.is_empty() {
        bad.push("主账号邮箱");
    }
    if mode != "manual" && password.is_empty() && given_key.is_empty() {
        bad.push("主口令");
    }
    if org_id.is_empty() {
        bad.push("组织 ID");
    }
    if colls.is_empty() {
        bad.push("至少一个集合");
    }
    if !(public_base.starts_with("http://") || public_base.starts_with("https://")) {
        bad.push("对外地址（http(s):// 开头）");
    }
    if !bad.is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("还需要：{}", bad.join("、")),
        );
    }

    let mut stored_key = String::new();
    if store_key && (b.bw_client_id.trim().is_empty() || b.bw_client_secret.trim().is_empty()) {
        return json_err(
            StatusCode::BAD_REQUEST,
            "「只保存派生密钥」需要这个账号的 API key：client_id 和 client_secret 都必填",
        );
    }

    // Saving credentials that only work while a human supplies a one-time code
    // would break every later approval, so prove the unattended login first.
    let rt = Creds {
        base: host.clone(),
        email: email.clone(),
        password: password.clone(),
        client_id: b.bw_client_id.trim().to_string(),
        client_secret: b.bw_client_secret.trim().to_string(),
        two_factor: String::new(),
        two_factor_provider: 0,
    };
    let key_in = given_key.clone();
    let check = if mode == "manual" && password.is_empty() && given_key.is_empty() {
        // Nothing was handed over in this scheme: the console collects a
        // one-off authorization per run instead, so there is nothing to test.
        Ok::<std::result::Result<Option<String>, String>, tokio::task::JoinError>(Ok(None))
    } else {
        tokio::task::spawn_blocking(move || -> std::result::Result<Option<String>, String> {
            let mut c = Client::new(rt);
            if key_in.is_empty() {
                c.login().map_err(|e| e.to_string())?;
                if store_key {
                    return c
                        .user_key_b64()
                        .map(Some)
                        .ok_or_else(|| "登录成功但没取到 user key".to_string());
                }
                Ok(None)
            } else {
                c.login_with_key(&key_in).map_err(|e| e.to_string())?;
                Ok(Some(key_in))
            }
        })
        .await
    };
    match check {
        Ok(Err(e)) => {
            let extra = if e.contains("2fa") {
                "\n这个账号开启了两步验证：运行时无法输入动态码，必须填 API key（client_id + client_secret），主口令照填。"
            } else if e.contains("mac mismatch") || e.contains("主口令不对") {
                "\n主口令不对：它必须是解锁 Bitwarden 的那个密码（区分大小写），不是 API key 的 secret。"
            } else {
                ""
            };
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("保存前自检失败（运行时要能自动登录）：{e}{extra}"),
            );
        }
        Err(e) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("保存前自检中断：{e}"),
            )
        }
        Ok(Ok(derived)) => {
            if let Some(k) = derived {
                stored_key = k;
            }
        }
    }

    // A placeholder secret is worse than a fresh random one: it is in every
    // copy of the README.
    // A rotation done from the console must survive a wizard re-run, so the
    // live value wins over whatever the environment still says.
    // A wizard run on a box that only had the placeholder mints a real
    // secret; otherwise the live one carries over untouched.
    let mut live_approve = st.approve_secret();
    if live_approve.is_empty() || live_approve == "change-me-too" {
        live_approve = random_secret();
        st.set_approve_secret(&live_approve);
    }

    // The console account is claimed separately (/ui/init); a re-run of this
    // wizard must carry it over instead of truncating the file.
    let existing: Value = std::fs::read_to_string(&st.cfg.setup_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_else(|| json!({}));
    let str_of = |v: &Value, k: &str| -> String {
        v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
    };
    let keep_ui_user = {
        let stored = str_of(&existing, "ui_user");
        if stored.is_empty() {
            st.admin_creds().0
        } else {
            stored
        }
    };
    let keep_ui_pass = {
        let stored = str_of(&existing, "ui_pass");
        if stored.is_empty() {
            st.admin_creds().1
        } else {
            stored
        }
    };

    let doc = json!({
        "setup_version": 1,
        "bw_host": host,
        "bw_email": email,
        "auth_mode": mode,
        "bw_password": if mode == "account" { password.clone() } else { String::new() },
        "user_key_b64": stored_key,
        "bw_client_id": b.bw_client_id.trim(),
        "bw_client_secret": b.bw_client_secret.trim(),
        "org_id": org_id,
        "collections": colls
            .iter()
            .map(|c| json!({ "id": c.id, "label": c.label }))
            .collect::<Vec<_>>(),
        "collection_id": colls.first().map(|c| c.id.clone()).unwrap_or_default(),
        "collection_label": colls.first().map(|c| c.label.clone()).unwrap_or_default(),
        "ui_user": keep_ui_user,
        "ui_pass": keep_ui_pass,
        "public_base": public_base,
        "approve_secret": live_approve,
        "session_secret": st.session_secret_if_minted(),
        "gate_token": st.gate_token(),
        "written_at": now(),
    });

    let path = st.cfg.setup_path.clone();
    let body = serde_json::to_vec_pretty(&doc).expect("serialize setup");
    let write = move || -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if let Some(dir) = std::path::Path::new(&path).parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(&body)?;
        f.sync_all()
    };
    match tokio::task::spawn_blocking(write).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("写 {} 失败：{e}", st.cfg.setup_path),
            )
        }
        Err(e) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("写配置中断：{e}"),
            )
        }
    }
    let _ = std::fs::remove_file(
        std::path::Path::new(&st.cfg.setup_path).with_file_name("setup-token.txt"),
    );
    eprintln!("setup: wrote {} — restarting", st.cfg.setup_path);
    // Give the response time to leave the socket before the process goes away.
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(1200));
        std::process::exit(0);
    });
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "restarting": true, "path": st.cfg.setup_path })),
    )
        .into_response()
}

// ── friendly result pages ───────────────────────────────────────────────────

fn accent(kind: &str) -> &'static str {
    match kind {
        "ok" => "#3ddc97",
        "warn" => "#ffcf5c",
        _ => "#ff8b8b",
    }
}

/// One page for every non-pending outcome. The approval link used to answer
/// with bare `request is already expired`; a human arriving from a
/// notification deserves a sentence, the reason, and a way forward.
pub(crate) fn notice_page(
    code: StatusCode,
    kind: &str,
    title: &str,
    detail: &str,
    actions: &[(&str, &str)],
) -> Response {
    // `badge_cls` matches `.badge.ok/.warn/.err`; the CSS token suffixes differ
    // for the error case (`--danger-*`), so keep both names.
    let (badge_cls, tone, glyph, kind_label) = match kind {
        "ok" => ("ok", "ok", "✓", "完成"),
        "warn" => ("warn", "warn", "!", "需要注意"),
        _ => ("err", "danger", "✕", "没法继续"),
    };
    let page = crate::templates::NoticePage {
        title: title.to_string(),
        detail: detail.to_string(),
        badge_cls,
        kind_label,
        tone,
        glyph,
        accent: accent(kind),
        actions: crate::templates::Action::list(actions),
    };
    (code, Html(crate::templates::render(&page))).into_response()
}

/// Map a `DecideError` to the page a human can act on.
pub(crate) fn decide_error_page(state: &str, detail: &str, id: &str) -> Response {
    let id_line = format!("请求 ID：{id}");
    let (code, kind, title, body) = match state {
        "missing" => (
            StatusCode::NOT_FOUND,
            "warn",
            "没有这条审批",
            format!("这个 ID 不存在，可能已被清理，或者链接没复制完整。{id_line}"),
        ),
        "expired" => (
            StatusCode::CONFLICT,
            "warn",
            "这条审批已经过期",
            format!("请求超过了有效期，不能再批准或拒绝。需要的话在控制台重新发起一次。{id_line}"),
        ),
        "approved_once" | "approved_clone" | "used" | "used_once" => (
            StatusCode::CONFLICT,
            "warn",
            "已经处理过了",
            format!("这条请求先前已被批准，链接不能重复使用。{id_line}"),
        ),
        "denied" => (
            StatusCode::CONFLICT,
            "warn",
            "这条请求已被拒绝",
            format!("拒绝是终态，不会因为再点一次而改变。{id_line}"),
        ),
        "vanished" => (
            StatusCode::GONE,
            "warn",
            "原件已经不在保险库",
            format!("审批记录还在，但保险库里对应条目被删除了。{id_line}"),
        ),
        "forbidden" => (
            StatusCode::FORBIDDEN,
            "warn",
            "策略不允许这次操作",
            format!("{detail}（{id_line}）"),
        ),
        "clone_failed" | "failed" => (
            StatusCode::CONFLICT,
            "err",
            "保险库拒绝了这次操作",
            format!("{detail}（{id_line}）"),
        ),
        other => (
            StatusCode::CONFLICT,
            "warn",
            "当前状态不能处理",
            format!("请求状态是 {other}。{id_line}"),
        ),
    };
    notice_page(
        code,
        kind,
        title,
        &body,
        &[("回到审批台", "/ui"), ("看最近记录", "/ui#recent")],
    )
}

// ── console account: claim it on first run, reset it on purpose ─────────────

/// Merge `patch` into the setup file, keeping a timestamped copy of whatever
/// was there first, so a mis-clicked reset is recoverable by hand.
fn persist_merge(path: &str, patch: Value) -> std::io::Result<String> {
    let mut doc: Value = std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_else(|| json!({}));
    if !doc.is_object() {
        doc = json!({});
    }
    if let (Some(dst), Some(src)) = (doc.as_object_mut(), patch.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    doc["written_at"] = json!(now());

    let mut backup = String::new();
    if std::path::Path::new(path).exists() {
        let stamp = now();
        backup = format!("{path}.bak-{stamp}");
        std::fs::copy(path, &backup)?;
    }

    let bytes = serde_json::to_vec_pretty(&doc).map_err(std::io::Error::other)?;
    if let Some(dir) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(dir)?;
    }
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    Ok(backup)
}

fn init_html(err: &str) -> String {
    crate::templates::render(&crate::templates::InitPage {
        err,
        show_err: !err.is_empty(),
    })
}

pub(crate) async fn init_page(State(st): State<Arc<AppState>>) -> Response {
    if !needs_console(&st) {
        return redirect_to("/ui");
    }
    Html(init_html("")).into_response()
}

#[derive(Deserialize)]
pub(crate) struct InitForm {
    #[serde(default)]
    user: String,
    #[serde(default)]
    pass: String,
    #[serde(default)]
    pass2: String,
    #[serde(default)]
    next: String,
}

/// Password policy shared by init and reset: long enough to matter, and no
/// whitespace-only values that would silently break the login form.
fn pass_problem(pass: &str) -> Option<&'static str> {
    if pass.chars().count() < 8 {
        return Some("口令至少 8 位");
    }
    if pass.trim().is_empty() {
        return Some("口令不能只有空格");
    }
    None
}

fn user_problem(user: &str) -> Option<&'static str> {
    if user.is_empty() {
        return Some("用户名不能为空");
    }
    if user.chars().count() > 64 {
        return Some("用户名最长 64 个字符");
    }
    if user.chars().any(char::is_whitespace) {
        return Some("用户名里不能有空格");
    }
    None
}

pub(crate) async fn init_submit(
    State(st): State<Arc<AppState>>,
    Form(f): Form<InitForm>,
) -> Response {
    if !needs_console(&st) {
        return redirect_to("/ui");
    }
    if let Some(refused) = login_gate(&st) {
        return refused;
    }
    let user = f.user.trim().to_string();
    if let Some(e) = user_problem(&user) {
        return (StatusCode::BAD_REQUEST, Html(init_html(e))).into_response();
    }
    if let Some(e) = pass_problem(&f.pass) {
        return (StatusCode::BAD_REQUEST, Html(init_html(e))).into_response();
    }
    if f.pass != f.pass2 {
        return (
            StatusCode::BAD_REQUEST,
            Html(init_html("两次输入的口令不一致")),
        )
            .into_response();
    }

    let patch = json!({
        "ui_user": user,
        "ui_pass": f.pass,
        "console_reset": false,
    });
    let path = st.cfg.setup_path.clone();
    let backup = match tokio::task::spawn_blocking(move || persist_merge(&path, patch)).await {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html(init_html(&format!("写入失败：{e}"))),
            )
                .into_response()
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html(init_html(&format!("写入中断：{e}"))),
            )
                .into_response()
        }
    };
    eprintln!(
        "console: account claimed by {:?} (backup {})",
        crate::one_line(&user, 64),
        if backup.is_empty() { "-" } else { &backup }
    );
    *st.admin.lock().expect("admin lock") = Some((user.clone(), f.pass.clone()));
    let next = clean_next(Some(&f.next));
    (
        StatusCode::SEE_OTHER,
        [(SET_COOKIE, set_session_cookie(&st)), (LOCATION, next)],
    )
        .into_response()
}

fn reset_html(user: &str, err: &str) -> String {
    crate::templates::render(&crate::templates::ResetPage {
        user,
        err,
        show_err: !err.is_empty(),
    })
}

pub(crate) async fn reset_page(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if needs_console(&st) {
        return redirect_to("/ui/init");
    }
    if !console_ok(&st, &headers) {
        return login_redirect(&headers, "/ui/reset");
    }
    Html(reset_html(&st.admin_creds().0, "")).into_response()
}

#[derive(Deserialize)]
pub(crate) struct ResetForm {
    #[serde(default)]
    scope: String,
    #[serde(default)]
    pass: String,
    #[serde(default)]
    word: String,
}

pub(crate) async fn reset_submit(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(f): Form<ResetForm>,
) -> Response {
    if needs_console(&st) {
        return redirect_to("/ui/init");
    }
    if !console_ok(&st, &headers) {
        return login_redirect(&headers, "/ui/reset");
    }
    let (user, pass) = st.admin_creds();
    if !secret_eq(&f.pass, &pass) {
        return (
            StatusCode::UNAUTHORIZED,
            Html(reset_html(&user, "当前口令不对")),
        )
            .into_response();
    }
    if f.word.trim() != "重置" {
        return (
            StatusCode::BAD_REQUEST,
            Html(reset_html(&user, "确认词要输入「重置」两个字")),
        )
            .into_response();
    }

    let (scope, patch, restart) = match f.scope.as_str() {
        "console" => (
            "console",
            json!({"console_reset": true, "ui_user": "", "ui_pass": ""}),
            false,
        ),
        "vault" => ("vault", json!({"vault_reset": true}), true),
        "all" => (
            "all",
            json!({"console_reset": true, "vault_reset": true, "ui_user": "", "ui_pass": ""}),
            true,
        ),
        other => {
            return (
                StatusCode::BAD_REQUEST,
                Html(reset_html(&user, &format!("未知范围：{other}"))),
            )
                .into_response()
        }
    };

    let path = st.cfg.setup_path.clone();
    let backup = match tokio::task::spawn_blocking(move || persist_merge(&path, patch)).await {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html(reset_html(&user, &format!("写入失败：{e}"))),
            )
                .into_response()
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html(reset_html(&user, &format!("写入中断：{e}"))),
            )
                .into_response()
        }
    };
    eprintln!(
        "console: reset scope={scope} user={:?} backup={}",
        crate::one_line(&user, 64),
        if backup.is_empty() { "-" } else { &backup }
    );

    if scope != "vault" {
        // Live lockout: no signed cookie can survive an empty account.
        *st.admin.lock().expect("admin lock") = Some((String::new(), String::new()));
    }

    if restart {
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(1200));
            std::process::exit(0);
        });
        let body = r##"<div class="card">
<div class="result-icon" style="background:var(--warn-bg);border:1px solid var(--warn-line);color:#ffcf5c">↻</div>
<span class="badge warn">正在重启</span>
<h1 style="margin:var(--s3) 0 0">配置已清空</h1>
<p class="sub">进程会在 1 秒内退出，容器按 restart 策略拉起。之后打开 /setup 重新完成 Vault 绑定。</p>
<div class="actions"><a class="btn" href="/setup">已经重启好了，去 /setup</a></div>
<p class="footer-note">页面刷不出来的这十几秒是正常的，等容器起来再点。</p>
</div>"##;
        return Html(shell("复位中 · warden-gate", body)).into_response();
    }

    (
        StatusCode::SEE_OTHER,
        [
            (SET_COOKIE, clear_session_cookie()),
            (LOCATION, "/ui/init".to_string()),
        ],
    )
        .into_response()
}

#[cfg(test)]
mod lan_tests {
    use super::{client_ip, forwarded_ip, ip_is_lan};
    use axum::http::{HeaderMap, HeaderValue};
    use std::net::IpAddr;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).expect("name"),
                HeaderValue::from_str(v).expect("value"),
            );
        }
        h
    }

    #[test]
    fn private_ranges_are_lan() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.18.0.5",
            "192.168.31.9",
            "::1",
            "fd00::1",
        ] {
            assert!(ip_is_lan(ip.parse().expect("ip")), "{ip} should be LAN");
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"] {
            assert!(!ip_is_lan(ip.parse().expect("ip")), "{ip} should be public");
        }
    }

    #[test]
    fn forwarded_headers_win_over_the_socket_peer() {
        let h = headers(&[("x-forwarded-for", "203.0.113.7, 172.18.0.2")]);
        assert_eq!(
            forwarded_ip(&h),
            Some("203.0.113.7".parse::<IpAddr>().expect("ip"))
        );
        let peer: IpAddr = "172.18.0.2".parse().expect("peer");
        assert!(!ip_is_lan(client_ip(&h, peer)));
        let h = headers(&[("x-real-ip", "192.168.31.50")]);
        assert!(ip_is_lan(client_ip(&h, peer)));
    }

    #[test]
    fn no_headers_falls_back_to_peer() {
        let peer: IpAddr = "10.0.1.11".parse().expect("peer");
        assert_eq!(client_ip(&HeaderMap::new(), peer), peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_roundtrip() {
        let v = session_mint("s3cret", "owner");
        assert!(session_valid("s3cret", "owner", &v));
    }

    #[test]
    fn session_rejects_tampering_and_aliens() {
        let v = session_mint("s3cret", "owner");
        assert!(!session_valid("other", "owner", &v));
        assert!(!session_valid("s3cret", "someone", &v));
        let mut flipped = v.clone();
        let last = flipped.pop().unwrap();
        flipped.push(if last == 'a' { 'b' } else { 'a' });
        assert!(!session_valid("s3cret", "owner", &flipped));
        assert!(!session_valid("s3cret", "owner", "garbage"));
        assert!(!session_valid("s3cret", "owner", ""));
    }

    #[test]
    fn session_rejects_expiry() {
        let v = session_mint_at("s3cret", "owner", now() - 1);
        assert!(!session_valid("s3cret", "owner", &v));
    }

    #[test]
    fn cookie_is_read_from_the_header() {
        let mut h = HeaderMap::new();
        h.insert(COOKIE, "a=1; wg_session=abc.def; b=2".parse().unwrap());
        assert_eq!(cookie(&h, SESSION_COOKIE).as_deref(), Some("abc.def"));
        assert_eq!(cookie(&h, "nope"), None);
    }

    #[test]
    fn next_only_stays_on_this_origin() {
        assert_eq!(clean_next(Some("/ui/devices")), "/ui/devices");
        assert_eq!(clean_next(Some("//evil.com/x")), "/ui");
        assert_eq!(clean_next(Some("https://evil.com")), "/ui");
        assert_eq!(clean_next(Some("/ui\r\nX: y")), "/ui");
        assert_eq!(clean_next(None), "/ui");
    }

    #[test]
    fn percent_encoding_keeps_paths_readable() {
        assert_eq!(pct("/ui/login?next=/ui"), "/ui/login%3Fnext%3D/ui");
    }

    #[test]
    fn hex_roundtrip() {
        let bytes = vec![0u8, 1, 15, 16, 255];
        assert_eq!(from_hex(&to_hex(&bytes)).unwrap(), bytes);
        assert!(from_hex("abc").is_none());
    }
}

/// Same body shape as restore: JSON, so a form post can never fire it.
#[derive(Deserialize)]
pub(crate) struct RotateForm {
    #[serde(default)]
    what: String,
    #[serde(default)]
    confirm: String,
}

/// JSON error shaped like every other console/AJAX endpoint: `{"error": ...}`.
fn ui_err(code: StatusCode, msg: impl Into<String>) -> Response {
    (
        code,
        [("content-type", "application/json; charset=utf-8")],
        json!({ "error": msg.into() }).to_string(),
    )
        .into_response()
}

/// `/ui/rotate` — replace the approval signing secret or the shared bearer
/// token. Both are "the string that has been sitting in a config file since
/// install day", so the point is not cryptographic (both are already strong)
/// but blast-radius control: the page says what breaks before it breaks.
///
/// What actually breaks:
///   * approve_secret: every outstanding `/approve` link (15 min window) now
///     answers 410, and — on the first rotation of a deployment that never set
///     GATE_SESSION_SECRET — the console session is re-signed with a fresh
///     secret, so the operator has to log in again. Later rotations keep the
///     same session secret and do not log anyone out.
///   * gate_token: agents holding the old token get 401 on their next call.
pub(crate) async fn rotate_submit(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let f: RotateForm = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => return ui_err(StatusCode::BAD_REQUEST, format!("请求格式不对：{e}")),
    };
    if needs_console(&st) {
        return redirect_to("/ui/init");
    }
    if !console_ok(&st, &headers) {
        return login_redirect(&headers, "/ui/rotate");
    }
    match f.what.as_str() {
        "approve" | "token" => {}
        other => {
            return ui_err(
                StatusCode::BAD_REQUEST,
                format!("要轮换什么？approve 或 token，收到「{other}」"),
            )
        }
    }
    if f.confirm.trim() != "轮换" {
        return ui_err(
            StatusCode::BAD_REQUEST,
            "确认框里要打「轮换」两个字".to_string(),
        );
    }

    let value = st.rotate_secret(&f.what);
    // The first rotation mints a session secret so that *later* rotations no
    // longer invalidate the login. That first one does, hence `relogin`.
    // The new value has to be installed in memory too, or it only takes effect
    // after a restart — and the second rotation would then log the operator
    // out again for no reason.
    let relogin = f.what == "approve" && st.session_inherits_approve();
    let session_secret = if relogin {
        let fresh = random_secret();
        st.mint_session_secret(&fresh);
        fresh
    } else {
        st.session_secret()
    };

    let mut patch = serde_json::Map::new();
    let field = if f.what == "token" {
        "gate_token"
    } else {
        "approve_secret"
    };
    patch.insert(field.to_string(), json!(value));
    if f.what == "approve" {
        patch.insert("session_secret".to_string(), json!(session_secret));
        patch.insert("retired_approve".to_string(), json!(st.retired_secrets()));
    }

    let path = st.cfg.setup_path.clone();
    let written = tokio::task::spawn_blocking(move || persist_merge(&path, Value::Object(patch)))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)));
    if let Err(e) = written {
        return ui_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "新密钥已经生效，但写 {} 失败：{e}（重启后会退回旧值）",
                st.cfg.setup_path
            ),
        );
    }

    Json(json!({
        "ok": true,
        "what": f.what,
        // The token must be copied into the MCP client config, so it is shown
        // exactly once here; the approval secret never leaves the server.
        "value": if f.what == "token" { json!(value) } else { Value::Null },
        "fingerprint": fingerprint(&value),
        "relogin": relogin,
        "note": if relogin {
            "旧的审批链接已作废；这次轮换同时换掉了会话签名密钥，请重新登录一次。"
        } else if f.what == "token" {
            "旧 bearer token 立即失效，把新值填进 MCP 客户端配置。"
        } else {
            "旧的审批链接立即作废，新的审批链接用新密钥签发。"
        },
    }))
    .into_response()
}

/// Short, non-reversible label so the operator can tell two secrets apart in a
/// screenshot without exposing either.
fn fingerprint(secret: &str) -> String {
    let mut h = Sha256::new();
    h.update(secret.as_bytes());
    to_hex(&h.finalize())[..12].to_string()
}
