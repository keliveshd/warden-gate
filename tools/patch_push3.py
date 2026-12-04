import pathlib

base = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust")


def patch(path, pairs):
    src = path.read_text(encoding="utf-8")
    for old, new, count in pairs:
        assert src.count(old) == count, f"{path.name}: x{src.count(old)} {old[:60]!r}"
        src = src.replace(old, new)
    path.write_text(src, encoding="utf-8")
    print(path.name, "ok")


patch(
    base / "src" / "push.rs",
    [
        ("    public: Vec<u8>,\n", "", 1),
        ("        Ok(Self {\n            public_b64: b64(&public),\n            public,\n            secret,\n",
         "        Ok(Self {\n            public_b64: b64(&public),\n            secret,\n", 1),
    ],
)

HANDLERS = r'''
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

const ICON_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<rect width="64" height="64" rx="14" fill="#0f1115"/>
<path d="M20 30v-6a12 12 0 0 1 24 0v6" fill="none" stroke="#7d8cff" stroke-width="4" stroke-linecap="round"/>
<rect x="16" y="30" width="32" height="22" rx="5" fill="#7d8cff"/>
<circle cx="32" cy="41" r="3.4" fill="#0f1115"/>
</svg>
"#;

async fn sw_js() -> Response {
    ([("content-type", "text/javascript"), ("cache-control", "no-store")], SW_JS).into_response()
}

async fn icon(State(_st): State<Arc<AppState>>) -> Response {
    ([("content-type", "image/svg+xml"), ("cache-control", "max-age=86400")], ICON_SVG)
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
    if (!r.ok) { say('push is not configured on the server'); return; }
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
    ([("content-type", "text/javascript"), ("cache-control", "no-store")], PUSH_JS).into_response()
}
'''

p = base / "src" / "main.rs"
src = p.read_text(encoding="utf-8")

# insert handlers before main()
anchor = "#[tokio::main]\nasync fn main() {"
assert src.count(anchor) == 1
src = src.replace(anchor, HANDLERS + "\n" + anchor)

# routes: public
old_public = '''        .route("/approve", get(approve))
        .route("/healthz", get(healthz))
        .with_state(st.clone());'''
new_public = '''        .route("/approve", get(approve))
        .route("/healthz", get(healthz))
        .route("/sw.js", get(sw_js))
        .route("/manifest.webmanifest", get(manifest))
        .route("/icon.svg", get(icon))
        .with_state(st.clone());'''
assert src.count(old_public) == 1
src = src.replace(old_public, new_public)

# routes: internal
old_int = '''        .route("/token", get(token))
        .route("/approve", get(approve));'''
new_int = '''        .route("/token", get(token))
        .route("/approve", get(approve))
        .route("/push/vapid", get(push_vapid))
        .route("/push/subscribe", post(push_subscribe))
        .route("/push/unsubscribe", post(push_unsubscribe))
        .route("/push/test", post(push_test))
        .route("/ui/push.js", get(ui_push_js))
        .route("/sw.js", get(sw_js))
        .route("/manifest.webmanifest", get(manifest))
        .route("/icon.svg", get(icon));'''
assert src.count(old_int) == 1
src = src.replace(old_int, new_int)

# gen-vapid CLI
old_main = '''async fn main() {
    let cfg = Config::from_env();'''
new_main = '''async fn main() {
    if std::env::args().any(|a| a == "--gen-vapid") {
        let (private, public) = push::Vapid::generate();
        println!("VAPID_PRIVATE_KEY={private}");
        println!("VAPID_PUBLIC_KEY={public}");
        return;
    }
    let cfg = Config::from_env();'''
assert src.count(old_main) == 1
src = src.replace(old_main, new_main)

p.write_text(src, encoding="utf-8")
print("handlers + routes ok")
