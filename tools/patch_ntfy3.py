import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\ntfy.rs")
s = p.read_text(encoding="utf-8")

# ureq::Agent is not Debug; hand-roll it so Config's #[derive(Debug)] compiles.
s = s.replace(
    "impl Clone for Ntfy {",
    "impl std::fmt::Debug for Ntfy {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        f.debug_struct(\"Ntfy\")\n            .field(\"url\", &self.url)\n            .field(\"topic\", &self.topic)\n            .field(\"token\", &if self.token.is_empty() { \"<none>\" } else { \"<set>\" })\n            .finish()\n    }\n}\n\nimpl Clone for Ntfy {",
    1,
)

# use the per-mode labels instead of hardcoded ones
s = s.replace(
    '''            "actions": [
                {"action": "view", "label": once, "url": click},
                {"action": "view", "label": clone, "url": clone},
                {"action": "view", "label": deny, "url": deny},
            ],''',
    '''            "actions": [
                {"action": "view", "label": once_label, "url": once},
                {"action": "view", "label": clone_label, "url": clone},
                {"action": "view", "label": deny_label, "url": deny},
            ],''',
    1,
)
s = s.replace(
    '    pub fn send(&self, title: &str, body: &str, click: &str, once: &str, clone: &str, deny: &str) {',
    '    #[allow(clippy::too_many_arguments)]\n    pub fn send(&self, title: &str, body: &str, click: &str, once_label: &str, clone_label: &str, deny_label: &str, once: &str, clone: &str, deny: &str) {',
    1,
)
p.write_text(s, encoding="utf-8")

m = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\main.rs")
t = m.read_text(encoding="utf-8")
t = t.replace(
    '''            let (ask, once, clone, deny) = (link("ask"), link("once"), link("clone"), link("deny"));
            std::thread::spawn(move || {
                channel.send(
                    "warden-gate",
                    &format!("{who} wants {item}"),
                    &ask,
                    "Use once",
                    "Clone",
                    "Deny",
                );
            });''',
    '''            let (ask, once, clone, deny) = (link("ask"), link("once"), link("clone"), link("deny"));
            std::thread::spawn(move || {
                channel.send(
                    "warden-gate",
                    &format!("{who} wants {item}"),
                    &ask,
                    "Use once",
                    "Clone",
                    "Deny",
                    &once,
                    &clone,
                    &deny,
                );
            });''',
    1,
)
m.write_text(t, encoding="utf-8")
print("ntfy labels wired")
