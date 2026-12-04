import pathlib

base = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust")


def patch(path: pathlib.Path, pairs):
    src = path.read_text(encoding="utf-8")
    for old, new, count in pairs:
        assert src.count(old) == count, f"{path.name}: anchor x{src.count(old)}: {old[:60]!r}"
        src = src.replace(old, new)
    path.write_text(src, encoding="utf-8")
    print(f"{path.name} patched")


# ---------------------------------------------------------------- push.rs ----
patch(
    base / "src" / "push.rs",
    [
        (
            "use std::sync::Mutex;",
            "use std::sync::{Arc, Mutex};",
            1,
        ),
        (
            "/// Subscription registry persisted as JSONL next to the request ledger.\npub struct Pusher {\n    subs: Mutex<Vec<Subscription>>,\n    path: String,\n    vapid: Option<Vapid>,\n    ttl: u32,\n}",
            "/// Subscription registry persisted as JSONL next to the request ledger.\n"
            "/// Cheap to clone: every field is reference counted, so a background\n"
            "/// thread can hold its own handle while the handler keeps the original.\n"
            "#[derive(Clone)]\n"
            "pub struct Pusher {\n"
            "    subs: Arc<Mutex<Vec<Subscription>>>,\n"
            "    path: Arc<String>,\n"
            "    vapid: Option<Arc<Vapid>>,\n"
            "    ttl: u32,\n"
            "}",
            1,
        ),
        (
            "        Self {\n            subs: Mutex::new(subs),\n            path: path.to_string(),\n            vapid,\n            ttl,\n        }",
            "        Self {\n            subs: Arc::new(Mutex::new(subs)),\n            path: Arc::new(path.to_string()),\n            vapid: vapid.map(Arc::new),\n            ttl,\n        }",
            1,
        ),
        (
            "        let tmp = format!(\"{}.tmp\", self.path);\n        if let Some(dir) = std::path::Path::new(&self.path).parent() {",
            "        let tmp = format!(\"{}.tmp\", self.path);\n        if let Some(dir) = std::path::Path::new(self.path.as_str()).parent() {",
            1,
        ),
        ("        let _ = fs::rename(&tmp, &self.path);", "        let _ = fs::rename(&tmp, self.path.as_str());", 1),
    ],
)

# ---------------------------------------------------------------- main.rs ----
patch(
    base / "src" / "main.rs",
    [
        ("mod mcp;\n", "mod mcp;\nmod push;\n", 1),
        (
            "use axum::routing::{get, post};",
            "use axum::routing::{get, post};\nuse std::sync::Arc;",
            1,
        ),
        (
            "    /// Optional shared secret required on `/token` (in addition to the network).\n    pub internal_token: String,\n",
            "    /// Optional shared secret required on `/token` (in addition to the network).\n"
            "    pub internal_token: String,\n"
            "    /// base64url P-256 scalar used to sign VAPID JWTs; empty disables push.\n"
            "    pub vapid_private: String,\n"
            "    pub vapid_subject: String,\n"
            "    pub push_ttl: u32,\n"
            "    pub push_path: String,\n",
            1,
        ),
        (
            '            internal_token: env("GATE_INTERNAL_TOKEN", ""),\n',
            '            internal_token: env("GATE_INTERNAL_TOKEN", ""),\n'
            '            vapid_private: env("VAPID_PRIVATE_KEY", ""),\n'
            '            vapid_subject: env("VAPID_SUBJECT", "mailto:admin@example.com"),\n'
            '            push_ttl: env("PUSH_TTL_SECONDS", "300").parse().unwrap_or(300),\n'
            '            push_path: env("PUSH_SUBS_FILE", "/data/push_subs.jsonl"),\n',
            1,
        ),
        (
            "    pub oauth: Option<oauth::Oauth>,\n",
            "    pub oauth: Option<oauth::Oauth>,\n    pub push: push::Pusher,\n",
            1,
        ),
        (
            "        Self {\n            cfg,\n            client: Mutex::new(client),",
            "        let vapid = if cfg.vapid_private.is_empty() {\n"
            "            None\n"
            "        } else {\n"
            "            match push::Vapid::from_b64(&cfg.vapid_private, &cfg.vapid_subject) {\n"
            "                Ok(v) => Some(v),\n"
            "                Err(e) => {\n"
            '                    eprintln!("VAPID_PRIVATE_KEY rejected: {e}; push disabled");\n'
            "                    None\n"
            "                }\n"
            "            }\n"
            "        };\n"
            "        let pusher = push::Pusher::open(&cfg.push_path, vapid, cfg.push_ttl);\n"
            "        Self {\n            cfg,\n            client: Mutex::new(client),\n            push: pusher,",
            1,
        ),
        (
            "        let req = mcp::make_request(term, args, item, self.cfg.request_ttl);\n        Ok(self.store.add(req))",
            "        let req = mcp::make_request(term, args, item, self.cfg.request_ttl);\n"
            "        let saved = self.store.add(req);\n"
            "        self.notify(&saved);\n"
            "        Ok(saved)",
            1,
        ),
        (
            "    pub fn expire_if_needed(&self, id: &str) -> Option<Request> {",
            "    /// Fan a new pending request out to every registered device. The send\n"
            "    /// runs on a detached thread so a slow push service never delays MCP.\n"
            "    fn notify(&self, req: &Request) {\n"
            "        if !self.push.enabled() {\n"
            "            return;\n"
            "        }\n"
            "        let who = if req.agent.is_empty() {\n"
            '            "an agent".to_string()\n'
            "        } else {\n"
            "            req.agent.clone()\n"
            "        };\n"
            "        let payload = json!({\n"
            '            "title": "warden-gate",\n'
            '            "body": format!("{who} wants {}", req.item_name),\n'
            '            "request_id": req.id,\n'
            '            "url": format!("{}/approve?id={}&mode=ask", self.cfg.public_base, req.id),\n'
            "        });\n"
            "        let pusher = self.push.clone();\n"
            "        std::thread::spawn(move || {\n"
            "            let (sent, dropped, errors) = pusher.broadcast(&payload);\n"
            '            eprintln!("push: sent={sent} dropped={dropped} errors={}", errors.join("; "));\n'
            "        });\n"
            "    }\n\n"
            "    pub fn expire_if_needed(&self, id: &str) -> Option<Request> {",
            1,
        ),
    ],
)
