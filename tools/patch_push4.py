import pathlib

base = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust")
p = base / "src" / "main.rs"
s = p.read_text(encoding="utf-8")


def sub(old, new, count=1):
    global s
    assert s.count(old) == count, f"x{s.count(old)} {old[:70]!r}"
    s = s.replace(old, new)


# 1. healthz: report auth mode (idp/token/open) and push state
sub(
    """    let auth = match st.oauth.as_ref() {
        Some(o) => json!({
            "mode": "bearer",
            "token_url": o.token_url,
            "introspect_url": o.introspect_url,
            "service_token": o.service_token().ok().map(|t| t.json()),
        }),
        None => json!({ "mode": "edge" }),
    };""",
    """    let auth = match st.oauth.as_ref() {
        Some(o) => json!({
            "mode": "idp",
            "token_url": o.token_url,
            "introspect_url": o.introspect_url,
            "service_token": o.service_token().ok().map(|t| t.json()),
        }),
        None if !st.cfg.gate_token.is_empty() => json!({
            "mode": "token",
            "token_url": "/token",
            "note": "shared secret; no identity provider involved",
        }),
        None => json!({ "mode": "open", "note": "no bearer enforcement: the edge owns auth" }),
    };""",
)

sub(
    """        "listeners": { "public": st.cfg.port, "internal": st.cfg.internal_port },
        "auth": auth,""",
    """        "listeners": { "public": st.cfg.port, "internal": st.cfg.internal_port },
        "auth": auth,
        "push": { "enabled": st.push.enabled(), "subs": st.push.count() },""",
)

# 2. drop the duplicated inline check; the middleware owns both modes now
sub(
    """    if !st.cfg.gate_token.is_empty() {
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
""",
    "",
)
sub(
    """async fn mcp_endpoint(
    State(st): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {""",
    """async fn mcp_endpoint(State(st): State<std::sync::Arc<AppState>>, body: String) -> Response {""",
)

# 3. require_bearer: shared-secret mode when no IdP is configured
sub(
    """    let Some(oauth) = st.oauth.as_ref() else {
        return next.run(req).await; // edge owns authentication
    };""",
    """    let Some(oauth) = st.oauth.as_ref() else {
        if st.cfg.gate_token.is_empty() {
            return next.run(req).await; // no provider, no secret: the edge owns auth
        }
        let ok = oauth_shared_ok(&headers, &st.cfg.gate_token);
        if !ok {
            return (
                StatusCode::UNAUTHORIZED,
                [("www-authenticate", "Bearer realm=\\"warden-gate\\"")],
                "bearer token required",
            )
                .into_response();
        }
        return next.run(req).await;
    };""",
)

# 4. token(): static mode + keep the internal-token gate for both
sub(
    """    let Some(oauth) = st.oauth.as_ref() else {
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
    }""",
    """    if !st.cfg.internal_token.is_empty() {
        let ok = headers
            .get("x-gate-token")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == st.cfg.internal_token);
        if !ok {
            return (StatusCode::FORBIDDEN, "x-gate-token required").into_response();
        }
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
    };""",
)

# 5. /approve: mode=ask renders the three buttons instead of deciding
sub(
    """    if !verify(&st, &q.id, &q.mode, q.exp, &q.sig) {
        return (StatusCode::FORBIDDEN, "bad or expired link").into_response();
    }""",
    """    if q.mode == "ask" {
        let Some(req) = st.store.get(&q.id) else {
            return (StatusCode::NOT_FOUND, "unknown request").into_response();
        };
        let link = |mode: &str| format!("/approve?id={}&mode={}&{}", q.id, mode, sign(&st, &q.id, mode));
        let page = format!(
            "<!doctype html><meta charset=utf-8>\\
             <meta name=viewport content=\\"width=device-width,initial-scale=1\\">\\
             <title>warden-gate</title>\\
             <style>body{{font-family:system-ui,-apple-system,sans-serif;margin:0;padding:1.4rem;background:#0f1115;color:#e6e8ee}}\\
             h2{{font-size:1.15rem;margin:0 0 .4rem}}.m{{color:#8b93a7;font-size:.85rem}}\\
             a.b{{display:block;padding:.75rem;margin:.5rem 0;border-radius:8px;background:#2a2f3a;color:#e6e8ee;\\
             text-decoration:none;text-align:center;font-size:.95rem}}a.r{{background:#3a2326}}</style>\\
             <h2>{name}</h2><p class=m>{term} · 状态 {status}</p>\\
             <a class=b href=\\"{once}\\">用一次（10 分钟）</a>\\
             <a class=b href=\\"{clone}\\">克隆进集合</a>\\
             <a class=b r href=\\"{deny}\\">拒绝</a>",
            name = html_escape(&req.item_name),
            term = html_escape(&req.term),
            status = html_escape(&req.status),
            once = link("once"),
            clone = link("clone"),
            deny = link("deny"),
        );
        return Html(page).into_response();
    }
    if !verify(&st, &q.id, &q.mode, q.exp, &q.sig) {
        return (StatusCode::FORBIDDEN, "bad or expired link").into_response();
    }""",
)

# 6. /ui: push banner + loader
sub(
    """         <table>{rows}</table><h1 style=\\"margin-top:1.6rem\\">最近</h1><table>{hist}</table>",""",
    """         <table>{rows}</table><h1 style=\\"margin-top:1.6rem\\">最近</h1><table>{hist}</table>\\
         <p class=m id=pushstate style=\\"margin-top:1.2rem\\">推送未启用</p>\\
         <script src=\\"/ui/push.js\\"></script>",""",
)

# 7. shared-secret helper next to basic_ok
sub(
    """fn basic_ok(st: &AppState, headers: &HeaderMap) -> bool {""",
    """fn oauth_shared_ok(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| t == token)
}

fn basic_ok(st: &AppState, headers: &HeaderMap) -> bool {""",
)

p.write_text(s, encoding="utf-8")
print("auth modes + ask page + ui banner ok")
