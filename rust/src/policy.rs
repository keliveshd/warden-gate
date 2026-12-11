//! Per-term policy: how much of a grant a name is allowed to become.
//!
//! The deny-list answers "may this ever be handed over?"; this file answers
//! "in what shape?" — `once` for a production root that must never be cloned
//! into the collection, `clone` for a rotating staging credential that is
//! useless once, `deny` for a family that moves in and out of scope without
//! editing the deny-list.
//!
//! ## The file
//!
//! ```text
//! # <pattern> <action>   — action is once | clone | deny; first match wins
//! prod-*          once
//! infra-*         once
//! staging-*       clone
//! decommissioned-* deny
//! ```
//!
//! Patterns use the same matcher as the deny-list: case-insensitive, whole-name,
//! `*` and `?` the only metacharacters. **First matching rule wins**, so the file
//! reads top-down and a narrow rule above a broad one is the whole mechanism for
//! exceptions.
//!
//! Denying here and denying in `deny.txt` are deliberately the same outcome: the
//! agent is refused before a request row exists and no human is paged. The
//! difference is only bookkeeping — the deny-list is a list of names, a policy is
//! a map from patterns to shapes.

use crate::deny::glob_match;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Only a one-time grant is allowed; cloning is refused.
    Once,
    /// Only a clone into the collection is allowed; a one-time lend is refused.
    Clone,
    /// No grant of any shape; same outcome as the deny-list.
    Deny,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Once => "once",
            Action::Clone => "clone",
            Action::Deny => "deny",
        }
    }

    fn parse(word: &str) -> Option<Self> {
        match word.to_ascii_lowercase().as_str() {
            "once" => Some(Action::Once),
            "clone" => Some(Action::Clone),
            "deny" => Some(Action::Deny),
            _ => None,
        }
    }

    /// Whether `mode` survives this action. `deny` is always allowed: refusing
    /// a request must never be blocked by a rule that restricts approvals.
    pub fn allows(self, mode: &str) -> bool {
        match (self, mode) {
            (Action::Deny, _) => false,
            (_, "deny") => true,
            (Action::Once, "once") => true,
            (Action::Clone, "clone") => true,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The operator's spelling, shown on `/ui` and in refusals.
    pub pattern: String,
    pub action: Action,
    needle: String,
}

#[derive(Clone, Debug, Default)]
pub struct Policy {
    pub path: String,
    pub rules: Vec<Rule>,
    /// A file that exists but did not fully load. Shown on `/ui`: a policy that
    /// half-applied and said nothing is worse than no policy.
    pub error: Option<String>,
}

impl Policy {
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
                    let line = raw.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let mut parts = line.split_whitespace();
                    let pattern = parts.next().unwrap_or("");
                    let action = parts.next().map(Action::parse).unwrap_or(None);
                    let extra = parts.next();
                    let (pattern, action) = match (pattern, action, extra) {
                        ("", _, _) => continue,
                        (p, Some(a), None) => (p, a),
                        _ => {
                            // Every bad line is named: fixing the file is one
                            // restart, and a list that reports only the last
                            // mistake sends the operator round the loop again.
                            let why = format!(
                                "第 {} 行看不懂：要写成 `<模式> <once|clone|deny>`，但读到 {line:?}",
                                i + 1
                            );
                            me.error = Some(match me.error.take() {
                                Some(prev) => format!("{prev}；{why}"),
                                None => why,
                            });
                            continue;
                        }
                    };
                    me.rules.push(Rule {
                        needle: pattern.to_ascii_lowercase(),
                        pattern: pattern.to_string(),
                        action,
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

    /// The first rule that matches any of `names`, in file order.
    ///
    /// A request carries two spellings of the same thing: the `term` the agent
    /// asked for and the `item_name` the human sees. Either may be what the
    /// operator wrote the pattern against, so both are tested — and the search
    /// is still one pass over the file, so "first match wins" means first by
    /// rule order rather than by which spelling happened to match.
    fn first_match<'a>(&'a self, names: &[&str]) -> Option<&'a Rule> {
        let hay: Vec<String> = names
            .iter()
            .map(|n| n.trim().to_ascii_lowercase())
            .collect();
        self.rules
            .iter()
            .find(|r| hay.iter().any(|h| glob_match(&r.needle, h)))
    }

    /// The first rule that matches `name`, in file order.
    pub fn rule_for(&self, name: &str) -> Option<&Rule> {
        self.first_match(&[name])
    }

    /// The first rule that matches either the term or the display name.
    pub fn rule_for_either(&self, term: &str, name: &str) -> Option<&Rule> {
        self.first_match(&[term, name])
    }

    /// The shape this name is allowed to become, if a rule covers it.
    pub fn action_for(&self, name: &str) -> Option<Action> {
        self.rule_for(name).map(|r| r.action)
    }

    /// The shape a request is allowed to become, by term or display name.
    pub fn action_for_either(&self, term: &str, name: &str) -> Option<Action> {
        self.rule_for_either(term, name).map(|r| r.action)
    }

    /// Refusal text for a `deny` rule, or `None`. Mirrors the deny-list's
    /// wording so an agent sees one kind of answer for one kind of no.
    pub fn refusal_message(&self, name: &str) -> Option<String> {
        self.refusal_for(self.rule_for(name)?, name)
    }

    /// Refusal text for a `deny` rule matched by term or display name.
    pub fn refusal_message_either(&self, term: &str, name: &str) -> Option<String> {
        self.refusal_for(self.rule_for_either(term, name)?, term)
    }

    fn refusal_for(&self, r: &Rule, name: &str) -> Option<String> {
        if r.action != Action::Deny {
            return None;
        }
        Some(format!(
            "item {name:?} is on the deny list (rule {:?} in {}); it cannot be requested, approved or stored",
            r.pattern, self.path
        ))
    }

    /// Why `mode` is not allowed for this name, if it is not.
    pub fn mode_refusal(&self, name: &str, mode: &str) -> Option<String> {
        self.mode_refusal_for(self.rule_for(name)?, name, mode)
    }

    /// Why `mode` is not allowed for a request, by term or display name.
    pub fn mode_refusal_either(&self, term: &str, name: &str, mode: &str) -> Option<String> {
        self.mode_refusal_for(self.rule_for_either(term, name)?, term, mode)
    }

    fn mode_refusal_for(&self, r: &Rule, name: &str, mode: &str) -> Option<String> {
        if r.action.allows(mode) {
            return None;
        }

        let allowed = match r.action {
            Action::Once => "一次性批准",
            Action::Clone => "克隆进集合",
            Action::Deny => "任何批准",
        };
        Some(format!(
            "{name:?} 只允许{allowed}（规则 {:?} → {}，见 {}）；这次是 {mode:?}，已拒绝",
            r.pattern,
            r.action.as_str(),
            self.path
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(text: &str) -> String {
        let p = std::env::temp_dir().join(format!(
            "wg-policy-{}-{}.txt",
            std::process::id(),
            text.len()
        ));
        std::fs::write(&p, text).expect("write");
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn a_line_is_a_pattern_and_an_action() {
        let p = Policy::load(&write("prod-* once\nstaging-* clone\n"));
        assert!(p.error.is_none());
        assert_eq!(p.action_for("prod-db-root"), Some(Action::Once));
        assert_eq!(p.action_for("staging-db"), Some(Action::Clone));
        assert_eq!(p.action_for("other"), None);
    }

    #[test]
    fn the_first_match_wins_so_order_is_the_policy() {
        let p = Policy::load(&write("prod-db-root clone\nprod-* once\n"));
        assert_eq!(p.action_for("prod-db-root"), Some(Action::Clone));
        assert_eq!(p.action_for("prod-cache"), Some(Action::Once));
    }

    #[test]
    fn a_mode_is_allowed_by_the_action_that_covers_it() {
        assert!(Action::Once.allows("once"));
        assert!(!Action::Once.allows("clone"));
        assert!(Action::Clone.allows("clone"));
        assert!(!Action::Clone.allows("once"));
        // Refusing must never be blocked by a rule about approving.
        assert!(Action::Once.allows("deny"));
        assert!(Action::Clone.allows("deny"));
        assert!(!Action::Deny.allows("once"));
    }

    #[test]
    fn a_bad_line_is_reported_and_skipped_not_guessed() {
        let p = Policy::load(&write("prod-* once\nbroken-line\ninfra-* sometime\n"));
        assert!(p.error.as_deref().unwrap_or("").contains("第 2 行"));
        assert_eq!(p.action_for("prod-x"), Some(Action::Once));
        // The third line names an action that does not exist: it must not
        // silently become anything.
        assert_eq!(p.action_for("infra-x"), None);
    }

    #[test]
    fn a_missing_file_is_no_policy_not_an_error() {
        let p = Policy::load("/tmp/wg-policy-does-not-exist.txt");
        assert!(p.is_empty());
        assert!(p.error.is_none());
        assert!(p.mode_refusal("anything", "once").is_none());
    }

    #[test]
    fn a_term_and_a_display_name_are_one_name_space() {
        // A request carries both: the term the agent typed and the item name a
        // human reads. A pattern written against either must fire, in file
        // order, or `staging-*` would silently miss `Staging DB`.
        // Patterns cannot contain spaces (the line is whitespace-separated), so
        // a display name is matched by a pattern like `db-root*`.
        let p = Policy::load(&write("prod-db once\ndb-root* clone\n"));
        assert_eq!(p.action_for("prod-db"), Some(Action::Once));
        // The term matches, the display name need not.
        assert_eq!(
            p.action_for_either("staging-db", "Staging DB"),
            None,
            "staging-db is covered by neither rule"
        );
        // The display name alone is enough.
        assert_eq!(p.action_for_either("alias", "DB-Root"), Some(Action::Clone));
        assert_eq!(p.action_for_either("other", "Other"), None);
        // The message names the term, because that is what the agent asked for.
        let why = p
            .mode_refusal_either("alias", "DB-Root", "once")
            .expect("refusal");
        assert!(why.contains("alias"));
    }

    #[test]
    fn a_deny_rule_speaks_with_the_deny_list_wording() {
        let p = Policy::load(&write("gone-* deny\n"));
        let msg = p.refusal_message("gone-root").expect("refusal");
        assert!(msg.contains("deny list"));
        assert!(msg.contains("gone-*"));
        // And a clone of that name is refused too, with the policy's reason.
        let why = p.mode_refusal("gone-root", "clone").expect("mode refusal");
        assert!(why.contains("deny"));
    }
}
