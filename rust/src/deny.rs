//! Names the agent may never ask for, in any mode.
//!
//! A deny-list is the only policy that fires *before* a human is bothered: the
//! approval flow exists so an operator can say no, but there are names that
//! should never reach that page at all — the vault's own bootstrap entry, a
//! production database root, whatever a team decides is off the table. Those go
//! in a file, one per line.
//!
//! ## The file
//!
//! ```text
//! # one pattern per line; `#` starts a comment unless quoted
//! prod-db-root
//! "prod-db-root"
//! vaultwarden-admin
//! *.corp.example/*
//! ```
//!
//! Patterns are case-insensitive globs over the **item name** the agent asked
//! for, which is the string shown on the approval page — not the item id, not
//! the collection. Matching is deliberately narrow:
//!
//! * `*` matches any run of characters, including none.
//! * `?` matches exactly one character.
//! * Everything else is literal, so `prod.db` does not match `prodXdb`.
//!
//! A name is refused when **every** character of it is consumed by a match; a
//! substring hit is not enough. `prod-db-root-backup` is therefore allowed by a
//! rule that says `prod-db-root` — if you want the family, say `prod-db-root*`.
//! Being explicit costs one character and prevents the surprise of a rule
//! firing on something it was never meant to cover.
//!
//! ## Why a file and not a setting
//!
//! It survives a `docker compose` edit, it diffs in git, and it is read once at
//! startup so `/ui` can show the exact list in force instead of a promise. A
//! missing file is not an error: a fresh box has no deny-list and says so.

use std::path::Path;

/// One entry from the file, kept in the operator's spelling so the console can
/// echo back what they wrote rather than an internal form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub pattern: String,
    /// Lowercased, unquoted form used for matching.
    needle: String,
}

#[derive(Clone, Debug, Default)]
pub struct Deny {
    pub path: String,
    /// Every pattern, in file order. Empty means "nothing is denied".
    pub rules: Vec<Rule>,
    /// Set when the file exists but could not be read, or a line looked wrong:
    /// the console shows it, because a policy that silently failed to load is
    /// worse than no policy.
    pub error: Option<String>,
}

impl Deny {
    /// Read the file at `path`. A missing file is normal and quiet; a file that
    /// exists but cannot be read becomes a visible error. Blank lines and
    /// comments are skipped, and a leading `+` is accepted so a pattern that
    /// really starts with `#` can still be written.
    pub fn load(path: &str) -> Self {
        let mut me = Self {
            path: path.to_string(),
            ..Default::default()
        };
        if !Path::new(path).exists() {
            return me;
        }
        match std::fs::read_to_string(path) {
            Ok(text) => {
                for (i, raw) in text.lines().enumerate() {
                    let line = raw.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let line = line.strip_prefix('+').unwrap_or(line);
                    let quoted = line.len() >= 2 && line.starts_with('"') && line.ends_with('"');
                    let pattern = if quoted {
                        line[1..line.len() - 1].to_string()
                    } else {
                        // An unquoted `#` starts a trailing comment; a quoted
                        // one is part of the name.
                        match line.find(" #") {
                            Some(at) => line[..at].trim().to_string(),
                            None => line.to_string(),
                        }
                    };
                    if pattern.is_empty() {
                        me.error = Some(format!("第 {} 行是空规则", i + 1));
                        continue;
                    }
                    me.rules.push(Rule {
                        needle: pattern.to_ascii_lowercase(),
                        pattern,
                    });
                }
                me
            }
            Err(e) => {
                me.error = Some(format!("读不了 {path}：{e}"));
                me
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The rule that refuses `name`, if any. Returns the operator's spelling so
    /// the refusal can say *which* rule fired — the difference between "denied
    /// by policy" and "denied by `prod-*`" is a support ticket either way, but
    /// only one of them is answerable.
    pub fn refusal(&self, name: &str) -> Option<&Rule> {
        let hay = name.trim().to_ascii_lowercase();
        self.rules.iter().find(|r| glob_match(&r.needle, &hay))
    }

    /// The text an agent sees. It names the rule and nothing else: the reason a
    /// name is on the list is the operator's business, and a refusal that leaks
    /// "this is the production root" would be worse than a blunt one.
    pub fn refusal_message(&self, name: &str) -> Option<String> {
        self.refusal(name).map(|r| {
            format!(
                "item {name:?} is on the deny list (rule {:?} in {}); it cannot be requested, approved or stored",
                r.pattern, self.path
            )
        })
    }
}

/// Whole-string glob: `*` is any run, `?` is one character, everything else is
/// literal and compared lowercase by the caller.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    // Iterative backtracking instead of recursion: a hostile pattern with many
    // stars must not be able to blow the stack.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if star != usize::MAX {
            // The last star also covers one more character.
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(patterns: &[&str]) -> Deny {
        Deny {
            path: "/tmp/deny.txt".to_string(),
            rules: patterns
                .iter()
                .map(|p| Rule {
                    pattern: p.to_string(),
                    needle: p.to_ascii_lowercase(),
                })
                .collect(),
            error: None,
        }
    }

    #[test]
    fn a_literal_pattern_matches_only_the_whole_name() {
        let d = rules(&["prod-db-root"]);
        assert!(d.refusal("prod-db-root").is_some());
        assert!(d.refusal("  Prod-DB-Root ").is_some(), "trim + case");
        assert!(
            d.refusal("prod-db-root-backup").is_none(),
            "a prefix hit is not the same name"
        );
        assert!(d.refusal("my-prod-db-root").is_none());
    }

    #[test]
    fn a_star_covers_a_family_but_nothing_else() {
        let d = rules(&["prod-*"]);
        assert!(d.refusal("prod-db-root").is_some());
        assert!(d.refusal("prod-").is_some(), "an empty run is a run");
        assert!(d.refusal("prodx").is_none());
        assert!(d.refusal("stage-prod").is_none());
    }

    #[test]
    fn a_question_mark_is_exactly_one_character() {
        let d = rules(&["db-?oot"]);
        assert!(d.refusal("db-root").is_some());
        assert!(d.refusal("db-oot").is_none());
        assert!(d.refusal("db-rroot").is_none());
    }

    #[test]
    fn many_stars_do_not_hang_or_overflow() {
        let d = rules(&["*a*a*a*a*a*a*a*a*a*a*a*b"]);
        assert!(d.refusal(&("a".repeat(200) + "b")).is_some());
        assert!(d.refusal(&"a".repeat(400)).is_none());
    }

    #[test]
    fn comments_and_quotes_are_read_the_way_the_docs_say() {
        let path = std::env::temp_dir().join(format!("wg-deny-{}.txt", std::process::id()));
        std::fs::write(
            &path,
            "# a comment\n\nprod-db-root\n\"#hashtag-item\"\n+plus-item\nplain-item # trailing note\n",
        )
        .expect("write");
        let d = Deny::load(path.to_str().expect("utf8"));
        let pats: Vec<&str> = d.rules.iter().map(|r| r.pattern.as_str()).collect();
        assert_eq!(
            pats,
            vec!["prod-db-root", "#hashtag-item", "plus-item", "plain-item"]
        );
        assert!(d.error.is_none());
        assert!(d.refusal("plain-item").is_some());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn a_missing_file_is_a_policy_of_nothing_not_an_error() {
        let d = Deny::load("/tmp/wg-deny-does-not-exist.txt");
        assert!(d.is_empty());
        assert!(d.error.is_none());
        assert!(d.refusal_message("anything").is_none());
    }
}
