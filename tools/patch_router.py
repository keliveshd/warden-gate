import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\main.rs")
s = p.read_text(encoding="utf-8")

old_block = """    // Public surface: the MCP endpoint (bearer-guarded when an IdP is set) and
    // the signed approval link. Nothing else is reachable from outside.
    let public = Router::new()
        .route("/mcp", post(mcp_endpoint))
        .route("/sse", post(mcp_endpoint))
        .route_layer(middleware::from_fn_with_state(st.clone(), require_bearer))
        .route("/approve", get(approve))
        .route("/healthz", get(healthz))
        .route("/sw.js", get(sw_js))
        .route("/manifest.webmanifest", get(manifest))
        .route("/icon.svg", get(icon))
        .with_state(st.clone());

    // Internal surface: console, token minting, health, debug.
    let mut internal = Router::new()
        .route("/healthz", get(healthz))
        .route("/ui", get(ui))
        .route("/ui/approve", get(ui_approve).post(ui_approve))
        .route("/token", get(token))
        .route("/approve", get(approve))
        .route("/push/vapid", get(push_vapid))
        .route("/push/subscribe", post(push_subscribe))
        .route("/push/unsubscribe", post(push_unsubscribe))
        .route("/push/test", post(push_test))
        .route("/ui/push.js", get(ui_push_js))
        .route("/sw.js", get(sw_js))
        .route("/manifest.webmanifest", get(manifest))
        .route("/icon.svg", get(icon));
    if st.cfg.debug {
        internal = internal
            .route("/debug/sync", get(debug_sync))
            .route("/debug/delete", get(debug_delete));
    }
    let internal = internal.with_state(st.clone());
"""
new_block = """    // Two listeners is the default posture: the internal one keeps the console
    // and token minting off the public port. A single listener is also
    // supported (GATE_INTERNAL_PORT=0) for setups where the edge already
    // isolates the port; then the routers are merged into one, so a path may
    // only be registered once.
    let split = st.cfg.internal_port != 0;
    let public = public_router(st.clone());
    let internal = internal_router(st.clone(), split);
"""
assert s.count(old_block) == 1, "block"
s = s.replace(old_block, new_block)

assert s.count("    if st.cfg.internal_port == 0 {") == 1
s = s.replace("    if st.cfg.internal_port == 0 {", "    if !split {")

anchor = "\nasync fn main() {"
assert s.count(anchor) == 1, "anchor"

builders = '''
/// Public surface: the MCP endpoint (bearer-guarded when an IdP or shared token
/// is configured), the signed approval link, and the PWA files the approval
/// page needs.
fn public_router(st: Arc<AppState>) -> Router {
    Router::new()
        .route("/mcp", post(mcp_endpoint))
        .route("/sse", post(mcp_endpoint))
        .route_layer(middleware::from_fn_with_state(st.clone(), require_bearer))
        .route("/approve", get(approve))
        .route("/healthz", get(healthz))
        .route("/sw.js", get(sw_js))
        .route("/manifest.webmanifest", get(manifest))
        .route("/icon.svg", get(icon))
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
        .route("/ui/push.js", get(ui_push_js));
    if standalone {
        r = r
            .route("/healthz", get(healthz))
            .route("/approve", get(approve))
            .route("/sw.js", get(sw_js))
            .route("/manifest.webmanifest", get(manifest))
            .route("/icon.svg", get(icon));
    }
    if st.cfg.debug {
        r = r
            .route("/debug/sync", get(debug_sync))
            .route("/debug/delete", get(debug_delete));
    }
    r.with_state(st)
}

async fn main() {'''
s = s.replace(anchor, builders, 1)
p.write_text(s, encoding="utf-8")
print("routers split; merged mode registers each shared path once")