import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\main.rs")
s = p.read_text(encoding="utf-8")
orig = s


def sub(old, new, why):
    global s
    assert s.count(old) == 1, f"{why}: {s.count(old)} matches for {old[:70]!r}"
    s = s.replace(old, new)


sub("mod oauth;\nmod push;\nmod store;", "mod ntfy;\nmod oauth;\nmod push;\nmod store;", "mods")

sub(
    "    pub push_ttl: u32,\n    pub push_path: String,\n}",
    "    pub push_ttl: u32,\n    pub push_path: String,\n    /// ntfy channel; empty `NTFY_TOPIC` disables it.\n    pub ntfy: ntfy::Ntfy,\n}",
    "config fields",
)

sub(
    '            push_path: env("PUSH_SUBS_FILE", "/data/push_subs.jsonl"),',
    '            push_path: env("PUSH_SUBS_FILE", "/data/push_subs.jsonl"),\n'
    '            ntfy: ntfy::Ntfy::new(\n'
    '                env("NTFY_URL", "https://ntfy.sh"),\n'
    '                env("NTFY_TOPIC", ""),\n'
    '                env("NTFY_TOKEN", ""),\n'
    '                env("GATE_TLS_INSECURE", "") == "1",\n'
    '            ),',
    "from_env ntfy",
)

sub(
    "    pub push: push::Pusher,\n    user_id: Mutex<String>,",
    "    pub push: push::Pusher,\n    pub ntfy: ntfy::Ntfy,\n    user_id: Mutex<String>,",
    "state field",
)

sub(
    "        let pusher = push::Pusher::open(&cfg.push_path, vapid, cfg.push_ttl);\n        Self {\n            cfg,\n            client: Mutex::new(client),\n            push: pusher,",
    "        let pusher = push::Pusher::open(&cfg.push_path, vapid, cfg.push_ttl);\n        let ntfy_channel = cfg.ntfy.clone();\n        Self {\n            cfg,\n            client: Mutex::new(client),\n            push: pusher,\n            ntfy: ntfy_channel,",
    "state new",
)

sub(
    '''    fn notify(&self, req: &Request) {
        if !self.push.enabled() {
            return;
        }
        let who = if req.agent.is_empty() {
            "an agent".to_string()
        } else {
            req.agent.clone()
        };
        let payload = json!({
            "title": "warden-gate",
            "body": format!("{who} wants {}", req.item_name),
            "request_id": req.id,
            "url": format!("{}/approve?id={}&mode=ask", self.cfg.public_base, req.id),
        });
        let pusher = self.push.clone();
        std::thread::spawn(move || {
            let (sent, dropped, errors) = pusher.broadcast(&payload);
            eprintln!(
                "push: sent={sent} dropped={dropped} errors={}",
                errors.join("; ")
            );
        });
    }''',
    '''    fn notify(&self, req: &Request) {
        let who = if req.agent.is_empty() {
            "an agent".to_string()
        } else {
            req.agent.clone()
        };
        let base = self.cfg.public_base.clone();
        let link = |mode: &str| format!("{base}/approve?id={}&mode={mode}", req.id);
        // Web Push: delivered by the browser's push service, so a phone keeps
        // receiving these long after it dropped off the VPN.
        if self.push.enabled() {
            let payload = json!({
                "title": "warden-gate",
                "body": format!("{who} wants {}", req.item_name),
                "request_id": req.id,
                "url": link("ask"),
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
        // ntfy: works with no VPN at all — the phone talks to a public ntfy
        // server and approval opens the signed, single-use /approve link.
        if self.ntfy.enabled() {
            let channel = self.ntfy.clone();
            let item = req.item_name.clone();
            let (ask, once, clone, deny) = (link("ask"), link("once"), link("clone"), link("deny"));
            std::thread::spawn(move || {
                channel.send(
                    "warden-gate",
                    &format!("{who} wants {item}"),
                    &ask,
                    "Use once",
                    "Clone",
                    "Deny",
                );
            });
        }
    }''',
    "notify",
)

# healthz: report ntfy state
i = s.find('"/push": json!(')
if i < 0:
    i = s.find('"push": json!(')
print("healthz push json idx:", i)
if i >= 0:
    print(s[i - 200:i + 400])

p.write_text(s, encoding="utf-8")
print("main.rs patched, delta:", len(s) - len(orig))
