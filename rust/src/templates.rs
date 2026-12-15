//! Typed page templates (askama).
//!
//! Why templates instead of `format!`: the markup now lives in `templates/*.html`
//! where anyone who knows HTML can edit it, missing fields are a compile error
//! instead of a runtime 500, and escaping is automatic — `{{ value }}` is always
//! HTML-escaped, and the one place that needs raw markup says `|safe` out loud.
//!
//! Adding a page: write `templates/<name>.html` with `{% extends "layout.html" %}`,
//! add a struct here, then call `templates::render(&YourPage { .. })`.

use askama::Template;

/// One button in a result page. `cls` is `btn` for the primary action and
/// `btn ghost` for the rest, so the caller decides the emphasis.
pub struct Action {
    pub label: String,
    pub href: String,
    pub cls: &'static str,
}

impl Action {
    /// First action is the primary one; everything after it is secondary.
    pub fn list(items: &[(&str, &str)]) -> Vec<Action> {
        items
            .iter()
            .enumerate()
            .map(|(i, (label, href))| Action {
                label: (*label).to_string(),
                href: (*href).to_string(),
                cls: if i == 0 { "btn" } else { "btn ghost" },
            })
            .collect()
    }
}

#[derive(Template)]
#[template(path = "unlock.html")]
pub struct UnlockPage {
    pub unlocked: bool,
    pub remaining: u64,
    pub ttl_minutes: u64,
    pub pwa_devices: usize,
    pub mode: String,
    /// key mode leaves the user key in `setup.json`; the page may then offer to
    /// read it back instead of asking the operator to retype it.
    pub has_server_key: bool,
    pub err: String,
    pub show_err: bool,
}

#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginPage<'a> {
    pub next: &'a str,
    pub err: &'a str,
    pub show_err: bool,
    /// Already-escaped HTML: the "connect to the internal port first" hint.
    pub gate_hint: &'a str,
    pub hours: u64,
}

#[derive(Template)]
#[template(path = "init.html")]
pub struct InitPage<'a> {
    pub err: &'a str,
    pub show_err: bool,
}

#[derive(Template)]
#[template(path = "reset.html")]
pub struct ResetPage<'a> {
    pub user: &'a str,
    pub err: &'a str,
    pub show_err: bool,
}

#[derive(Template)]
#[template(path = "notice.html")]
pub struct NoticePage {
    pub title: String,
    pub detail: String,
    pub badge_cls: &'static str,
    pub kind_label: &'static str,
    /// CSS token suffix: `ok`, `warn` or `danger`.
    pub tone: &'static str,
    pub glyph: &'static str,
    pub accent: &'static str,
    pub actions: Vec<Action>,
}

/// One pending approval, as the console card renders it.
pub struct Card {
    pub id: String,
    pub icon: &'static str,
    pub name: String,
    pub term: String,
    pub exp: u64,
    pub left: String,
    pub reason: String,
    pub once: String,
    pub clone: String,
    pub deny: String,
}

/// One row of the "最近" table.
pub struct HistRow {
    pub name: String,
    pub status: &'static str,
    pub by: String,
    pub at: String,
}

/// The approval board.
#[derive(Template)]
#[template(path = "console.html")]
pub struct ConsolePage {
    pub mode: String,
    pub label: String,
    pub devices: usize,
    pub toast: String,
    pub vault_ready: bool,
    pub cards: Vec<Card>,
    pub n: usize,
    pub hist: Vec<HistRow>,
    /// Deny-list patterns in force, in file order (empty = nothing denied).
    pub deny_rules: Vec<String>,
    /// Where the list is read from, shown even when it is empty so the operator
    /// knows which file to create.
    pub deny_path: String,
    /// Set when the file exists but could not be used: a policy that silently
    /// failed to load is worse than no policy, so the page says so.
    pub deny_error: String,
    /// `pattern → action` in file order, as displayed on `/ui`. First match
    /// wins, so the order on screen is the policy.
    pub policy_rules: Vec<String>,
    pub policy_path: String,
    pub policy_error: String,
    /// Per-kind TTL overrides in force (`request → 600 秒` …), in file order.
    pub ttl_rules: Vec<String>,
    pub ttl_path: String,
    pub ttl_error: String,
}

/// One bound device / channel, as `/ui/devices` renders it.
pub struct DevRow {
    pub id: String,
    pub name: String,
    pub channel: &'static str,
    pub push: bool,
    pub revoked: bool,
    pub owner: String,
    pub sends: String,
    pub err: String,
    pub host: String,
    pub host_only: String,
    pub topic: String,
    pub ntfy_url: String,
}

/// The device page.
#[derive(Template)]
#[template(path = "devices.html")]
pub struct DevicesPage {
    pub toast: String,
    pub rows: Vec<DevRow>,
}

/// First-run wizard. Everything its JavaScript needs rides on data-* attributes,
/// so the script stays a static asset with no server interpolation.
#[derive(Template)]
#[template(path = "setup.html")]
pub struct SetupPage<'a> {
    pub token: &'a str,
    pub coll: &'a str,
    pub label: &'a str,
    pub org: &'a str,
    pub host: &'a str,
    pub email: &'a str,
    pub public_base: &'a str,
    pub setup_path: &'a str,
    pub pass_placeholder: &'a str,
    pub has_pass: bool,
    pub access_note: &'a str,
}

#[derive(Template)]
#[template(path = "kit.html")]
pub struct KitPage;

/// Render a page. A template error is a bug in the page, not something a caller
/// can recover from, so it is logged once and turned into a plain 500 body.
pub fn render<T: Template>(page: &T) -> String {
    match page.render() {
        Ok(html) => html,
        Err(e) => {
            eprintln!("template render failed: {e}");
            "<!doctype html><html><body><h1>500</h1><p>页面模板渲染失败，见容器日志。</p></body></html>"
                .to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_page_escapes_values_and_links_the_stylesheet() {
        let html = render(&LoginPage {
            next: "/ui?x=<script>alert(1)</script>",
            err: "<b>bad</b>",
            show_err: true,
            gate_hint: "<p class=\"hint\">内网提示</p>",
            hours: 24,
        });
        assert!(html.starts_with("<!doctype html>"));
        assert!(html.contains("/ui/app.css"), "stylesheet link missing");
        assert!(html.contains("/ui/theme.js"), "theme bootstrap missing");
        // `{{ }}` escapes: a quote in the query string must not break out of the
        // hidden input, and the error text must not become markup.
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<b>bad</b>"));
        // `|safe` is reserved for HTML we generated ourselves.
        assert!(html.contains("<p class=\"hint\">内网提示</p>"));
        assert!(html.contains("24"));
    }

    #[test]
    fn notice_page_marks_the_first_action_primary() {
        let html = render(&NoticePage {
            title: "已经批准".to_string(),
            detail: "请求 r1 已处理".to_string(),
            badge_cls: "ok",
            kind_label: "完成",
            tone: "ok",
            glyph: "✓",
            accent: "#3ddc97",
            actions: Action::list(&[("回到审批台", "/ui"), ("看最近记录", "/ui#recent")]),
        });
        assert!(html.contains(r#"<a class="btn" href="/ui">回到审批台</a>"#));
        assert!(html.contains(r#"<a class="btn ghost" href="/ui#recent">看最近记录</a>"#));
        assert!(html.contains("--ok-bg"));
    }

    #[test]
    fn notice_page_without_detail_skips_the_paragraph() {
        let html = render(&NoticePage {
            title: "完成".to_string(),
            detail: String::new(),
            badge_cls: "ok",
            kind_label: "完成",
            tone: "ok",
            glyph: "✓",
            accent: "#3ddc97",
            actions: Vec::new(),
        });
        assert!(!html.contains("<p class=\"sub\"></p>"));
        assert!(html.contains("完成"));
    }

    #[test]
    fn every_page_renders_a_full_document() {
        let pages = [
            render(&InitPage {
                err: "",
                show_err: false,
            }),
            render(&ResetPage {
                user: "owner",
                err: "",
                show_err: false,
            }),
            render(&KitPage),
            render(&SetupPage {
                token: "t",
                coll: "c",
                label: "l",
                org: "o",
                host: "h",
                email: "e",
                public_base: "p",
                setup_path: "/data/setup.json",
                pass_placeholder: "主口令",
                has_pass: true,
                access_note: "内网免 token",
            }),
        ];
        for html in pages {
            assert!(html.contains("<!doctype html>"));
            assert!(html.contains("</html>"));
            assert!(html.contains("/ui/app.css"));
        }
    }
}

#[cfg(test)]
mod drift_tests {
    use super::*;

    /// Every class a template emits must exist in the stylesheet, otherwise a
    /// page silently loses its styling the next time the CSS is renamed.
    /// Classes that only JavaScript adds (`due`, `copied`) are allowed here.
    const JS_ONLY: &[&str] = &["due", "copied"];

    fn classes_in(html: &str) -> Vec<String> {
        let mut out = Vec::new();
        for part in html.split("class=\"").skip(1) {
            if let Some(end) = part.find('"') {
                for c in part[..end].split_whitespace() {
                    out.push(c.to_string());
                }
            }
        }
        out
    }

    #[test]
    fn every_class_used_by_a_template_exists_in_the_stylesheet() {
        let css = crate::APP_CSS;
        let pages = [
            render(&LoginPage {
                next: "/ui",
                err: "",
                show_err: false,
                gate_hint: "",
                hours: 1,
            }),
            render(&InitPage {
                err: "",
                show_err: false,
            }),
            render(&ResetPage {
                user: "owner",
                err: "",
                show_err: false,
            }),
            render(&KitPage),
            render(&SetupPage {
                token: "t",
                coll: "c",
                label: "l",
                org: "o",
                host: "h",
                email: "e",
                public_base: "p",
                setup_path: "/data/setup.json",
                pass_placeholder: "主口令",
                has_pass: true,
                access_note: "内网免 token",
            }),
            render(&ConsolePage {
                mode: "pwa".into(),
                label: "team".into(),
                devices: 1,
                toast: "已批准".into(),
                vault_ready: true,
                n: 1,
                cards: vec![Card {
                    id: "r1".into(),
                    icon: "▶",
                    name: "GitHub PAT".into(),
                    term: "staging-db".into(),
                    exp: 1,
                    left: "剩 1 分".into(),
                    reason: "why".into(),
                    once: "aa".into(),
                    clone: "bb".into(),
                    deny: "cc".into(),
                }],
                hist: vec![HistRow {
                    name: "Staging DB".into(),
                    status: "已批准",
                    by: "owner".into(),
                    at: "刚刚".into(),
                }],
                deny_rules: vec!["prod-db-root".into()],
                deny_path: "/data/deny.txt".into(),
                deny_error: String::new(),
                policy_rules: vec!["prod-* once".into()],
                policy_path: "/data/policy.txt".into(),
                policy_error: String::new(),
                ttl_rules: vec!["request → 600 秒".into()],
                ttl_path: "/data/ttl.txt".into(),
                ttl_error: String::new(),
            }),
            render(&DevicesPage {
                toast: String::new(),
                rows: vec![DevRow {
                    id: "d1".into(),
                    name: "Pixel".into(),
                    channel: "ntfy",
                    push: false,
                    revoked: false,
                    owner: "owner".into(),
                    sends: "3".into(),
                    err: String::new(),
                    host: "ntfy.sh".into(),
                    host_only: "ntfy.sh".into(),
                    topic: "wg-x-12345678".into(),
                    ntfy_url: "ntfy://ntfy.sh".into(),
                }],
            }),
            render(&UnlockPage {
                unlocked: true,
                remaining: 900,
                ttl_minutes: 15,
                pwa_devices: 1,
                mode: "pwa".into(),
                has_server_key: true,
                err: String::new(),
                show_err: false,
            }),
            render(&UnlockPage {
                unlocked: false,
                remaining: 0,
                ttl_minutes: 15,
                pwa_devices: 0,
                mode: "key".into(),
                has_server_key: true,
                err: String::new(),
                show_err: false,
            }),
            render(&NoticePage {
                title: "t".into(),
                detail: "d".into(),
                badge_cls: "ok",
                kind_label: "完成",
                tone: "ok",
                glyph: "✓",
                accent: "#3ddc97",
                actions: Action::list(&[("回到审批台", "/ui")]),
            }),
        ];
        let mut missing: Vec<String> = Vec::new();
        for html in pages {
            for c in classes_in(&html) {
                if JS_ONLY.contains(&c.as_str()) {
                    continue;
                }
                // `.mono`/`.hint` etc. are plain rules; match `.name{` or `.name ` boundaries.
                let needle_a = format!(".{c}{{");
                let needle_b = format!(".{c} ");
                let needle_c = format!(".{c},");
                let needle_d = format!(".{c}:");
                if !(css.contains(&needle_a)
                    || css.contains(&needle_b)
                    || css.contains(&needle_c)
                    || css.contains(&needle_d))
                {
                    missing.push(c);
                }
            }
        }
        missing.sort();
        missing.dedup();
        assert!(missing.is_empty(), "classes with no CSS rule: {missing:?}");
    }
}
