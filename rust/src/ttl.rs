//! Per-kind TTL overrides: how long each window in the request lifecycle
//! stays open.
//!
//! ## The file
//!
//! ```text
//! # <kind> <seconds>     — kind is request | redeem | store
//! request   600          # pending window for a new ask (REQUEST_TTL_SECONDS)
//! redeem    120          # how long an approved_once grant stays redeemable
//! store     300          # vault_store bypass window after a human approval
//! ```
//!
//! Read once at startup, like the deny-list and the policy file, so `/ui`
//! shows exactly what is in force.
//!
//! Kinds:
//! - `request`: overrides `REQUEST_TTL_SECONDS` for newly filed requests.
//! - `redeem`: overrides `ONCE_TTL_SECONDS` for a one-time grant approved now,
//!   and bounds how long an already-approved one-time grant stays redeemable.
//! - `store`: the `vault_store` bypass window. When set to a positive number,
//!   an agent may write into a collection only while a human approved a
//!   request for that collection within the last N seconds; otherwise the
//!   store is refused and the agent has to ask first. Absent or `0` keeps the
//!   old behaviour: writes need no approval.

const KINDS: [&str; 3] = ["request", "redeem", "store"];

#[derive(Clone, Debug, Default)]
pub struct Ttl {
    pub path: String,
    /// (kind, seconds) in file order, one entry per kind at most.
    pub rules: Vec<(String, u64)>,
    /// Lines that could not be used, joined for `/ui`. A TTL that half-applied
    /// silently is worse than no TTL, so the page says so.
    pub error: Option<String>,
}

impl Ttl {
    pub fn load(path: &str) -> Self {
        let mut me = Self {
            path: path.to_string(),
            ..Default::default()
        };
        if !std::path::Path::new(path).exists() {
            return me;
        }
        match std::fs::read_to_string(path) {
            Ok(text) => {
                for (i, raw) in text.lines().enumerate() {
                    let line = match raw.split_once('#') {
                        Some((before, _)) => before.trim(),
                        None => raw.trim(),
                    };
                    if line.is_empty() {
                        continue;
                    }
                    let mut why: Option<String> = None;
                    let mut parts = line.split_whitespace();
                    let kind = parts.next().unwrap_or("");
                    let secs_raw = parts.next();
                    let extra = parts.next();
                    let secs = secs_raw.and_then(|s| s.parse::<u64>().ok());
                    let (kind, secs) = match (KINDS.contains(&kind), secs, extra) {
                        (false, _, _) => (kind, 0),
                        (true, Some(s), None) => (kind, s),
                        (true, Some(_), Some(_)) => {
                            why = Some(format!(
                                "第 {} 行有多余的字段：要写成 `<request|redeem|store> <秒>`，但读到 {line:?}",
                                i + 1
                            ));
                            ("", 0)
                        }
                        (true, None, _) => {
                            why = Some(format!(
                                "第 {} 行秒数看不懂：要写成 `<request|redeem|store> <秒>`，但读到 {line:?}",
                                i + 1
                            ));
                            ("", 0)
                        }
                    };
                    let why = match (why, kind) {
                        (Some(w), _) => Some(w),
                        (None, "") => Some(format!(
                            "第 {} 行类型看不懂：{kind:?} 不是 request / redeem / store 之一",
                            i + 1
                        )),
                        (None, k) if me.rules.iter().any(|(x, _)| x == k) => Some(format!(
                            "第 {} 行重复定义了 {k}：同一类型只写一次",
                            i + 1
                        )),
                        (None, k) if k != "store" && secs == 0 => Some(format!(
                            "第 {} 行 {k} 不能是 0 秒（只有 store 允许写 0 表示关闭）",
                            i + 1
                        )),
                        (None, k) => {
                            me.rules.push((k.to_string(), secs));
                            None
                        }
                    };
                    if let Some(w) = why {
                        me.error = Some(match me.error.take() {
                            Some(prev) => format!("{prev}；{w}"),
                            None => w,
                        });
                    }
                }
                me
            }
            Err(e) => {
                me.error = Some(format!("读不了 {path}：{e}"));
                me
            }
        }
    }

    fn get(&self, kind: &str) -> Option<u64> {
        self.rules
            .iter()
            .find(|(k, _)| k == kind)
            .map(|(_, s)| *s)
    }

    /// Pending window for a newly filed request.
    pub fn request_seconds(&self, default: u64) -> u64 {
        self.get("request").unwrap_or(default)
    }

    /// Redemption window for a one-time grant approved now.
    pub fn redeem_seconds(&self, default: u64) -> u64 {
        self.get("redeem").unwrap_or(default)
    }

    /// `vault_store` bypass window in seconds; `0` means writes stay open.
    pub fn store_window(&self) -> u64 {
        self.get("store").unwrap_or(0)
    }

    /// Lines for `/ui`: `request → 600 秒` etc., in file order.
    pub fn lines(&self) -> Vec<String> {
        self.rules
            .iter()
            .map(|(k, s)| format!("{k} → {s} 秒"))
            .collect()
    }
}

#[cfg(test)]
mod ttl_tests {
    use super::*;

    fn write(name: &str, text: &str) -> String {
        let p = std::env::temp_dir().join(format!("wg-ttl-{name}-{}.txt", std::process::id()));
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().to_string()
    }

    #[test]
    fn missing_file_uses_defaults() {
        let t = Ttl::load("/nonexistent/wg-ttl-xyz.txt");
        assert!(t.rules.is_empty());
        assert!(t.error.is_none());
        assert_eq!(t.request_seconds(3600), 3600);
        assert_eq!(t.redeem_seconds(600), 600);
        assert_eq!(t.store_window(), 0);
    }

    #[test]
    fn overrides_each_kind() {
        let p = write(
            "ok",
            "# comment\nrequest 120\n redeem 30 # inline\nstore 0\n",
        );
        let t = Ttl::load(&p);
        assert!(t.error.is_none(), "{:?}", t.error);
        assert_eq!(t.request_seconds(3600), 120);
        assert_eq!(t.redeem_seconds(600), 30);
        assert_eq!(t.store_window(), 0);
        assert_eq!(t.lines(), vec!["request → 120 秒", "redeem → 30 秒", "store → 0 秒"]);
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn store_window_is_read() {
        let p = write("store", "store 45\n");
        let t = Ttl::load(&p);
        assert!(t.error.is_none());
        assert_eq!(t.store_window(), 45);
        assert_eq!(t.request_seconds(9), 9);
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn bad_lines_are_named_and_skipped() {
        let p = write(
            "bad",
            "request 10\nbogus 5\nredeem\nrequest 20\nredeem abc\nstore -1\nstore 5\n",
        );
        let t = Ttl::load(&p);
        assert_eq!(t.request_seconds(3600), 10, "first good line wins");
        assert_eq!(t.store_window(), 5, "later good line still loads");
        let e = t.error.clone().expect("error should be set");
        assert!(e.contains("bogus"));
        assert!(e.contains("重复定义了 request"));
        assert!(e.contains("redeem"));
        assert!(e.contains("store"));
        assert_eq!(t.rules.len(), 2);
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn zero_is_rejected_for_request_and_redeem() {
        let p = write("zero", "request 0\nredeem 0\n");
        let t = Ttl::load(&p);
        assert!(t.rules.is_empty());
        assert!(t.error.is_some());
        std::fs::remove_file(&p).unwrap();
    }
}
