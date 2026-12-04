import pathlib
import re

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\main.rs")
s = p.read_text(encoding="utf-8")

old_head = """async fn healthz(State(st): State<std::sync::Arc<AppState>>) -> Json<Value> {
    let session = {"""
new_head = """async fn healthz(State(st): State<std::sync::Arc<AppState>>) -> Json<Value> {
    healthz_json(&st, true)
}

/// Same report without the cached service token: the public listener may be
/// reachable by every agent host, and that token is a full credential.
async fn healthz_public(State(st): State<std::sync::Arc<AppState>>) -> Json<Value> {
    healthz_json(&st, false)
}

fn healthz_json(st: &AppState, include_token: bool) -> Json<Value> {
    let session = {"""
assert s.count(old_head) == 1
s = s.replace(old_head, new_head)

old_token = """            "service_token": o.service_token().ok().map(|t| t.json()),"""
new_token = """            "service_token": o
                .service_token()
                .ok()
                .map(|t| if include_token { t.json() } else { json!({ "cached": true }) }),"""
assert s.count(old_token) == 1
s = s.replace(old_token, new_token)

# the body referenced `st.` as a value; with `st: &AppState` field access still works.
old_pub = """        .route("/approve", get(approve))
        .route("/healthz", get(healthz))
        .route("/sw.js", get(sw_js))"""
new_pub = """        .route("/approve", get(approve))
        .route("/healthz", get(healthz_public))
        .route("/sw.js", get(sw_js))"""
assert s.count(old_pub) == 1
s = s.replace(old_pub, new_pub)

p.write_text(s, encoding="utf-8")
print("public healthz no longer reports the cached service token")