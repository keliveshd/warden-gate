//! One JSON document that carries everything the gate remembers.
//!
//! What is in the file: the device registry, the request ledger and the Web
//! Push subscriptions, plus the *non-secret* half of the configuration (host,
//! account name, client id, org, collections, mode).
//!
//! What is never in the file: the vault password, the vault user key, the
//! Bitwarden client secret, `APPROVE_SECRET`, the gate token and the console
//! password. Those live in `.env` (and the wizard's `setup.json`); exporting
//! them would turn a backup file into a credential, which is exactly the thing
//! this project exists to avoid. Restoring them stays a manual step and the
//! operations section of the READMEs says so.
//!
//! Import is additive by id: a row that already exists is skipped, never
//! overwritten. Nothing here can silently re-point a live device or rewrite a
//! settled decision.

use serde_json::{json, Value};

/// Bumped only when the shape changes in a way old importers cannot read.
pub const FORMAT: &str = "warden-gate-backup/1";

#[derive(Debug, Default)]
pub struct Report {
    /// (added, skipped) per section.
    pub devices: (usize, usize),
    pub requests: (usize, usize),
    pub push: (usize, usize),
    /// Ledger ids that were not taken in. Not a failure: the store only keeps
    /// rows it could parse, so an id the live box has already dropped cannot be
    /// brought back — the next append would rewrite the file without it. The
    /// list exists so the report can say so instead of looking like loss.
    pub refused: Vec<String>,
}

impl Report {
    pub fn to_json(&self) -> Value {
        json!({
            "devices": { "added": self.devices.0, "skipped": self.devices.1 },
            "requests": { "added": self.requests.0, "skipped": self.requests.1 },
            "push_subs": { "added": self.push.0, "skipped": self.push.1 },
            "refused": self.refused,
        })
    }
}

pub fn export(st: &crate::AppState) -> Value {
    let cfg = &st.cfg;
    let colls: Vec<Value> = cfg
        .collections
        .iter()
        .map(|c| json!({ "id": c.id, "label": c.label }))
        .collect();
    let requests = st
        .store
        .rows
        .lock()
        .map(|r| r.clone())
        .unwrap_or_default();
    json!({
        "format": FORMAT,
        "written_at": crate::store::now(),
        "note": "secrets are never exported: vault password, user key, client secret, APPROVE_SECRET, gate token, console password",
        "setup": {
            "bw_host": cfg.base_url,
            "bw_email": cfg.email,
            "bw_client_id": cfg.client_id,
            "org_id": cfg.org_id,
            "auth_mode": cfg.auth_mode,
            "collections": colls,
            "public_base": cfg.public_base,
            "unlock_minutes": cfg.unlock_minutes,
            "upstream_note": cfg.upstream_note,
        },
        "devices": st.devices.all(),
        "requests": requests,
        "push_subs": st.push.subs(),
    })
}

pub fn import(st: &crate::AppState, bundle: &Value) -> Result<Report, String> {
    let fmt = bundle.get("format").and_then(Value::as_str).unwrap_or("");
    if fmt != FORMAT {
        return Err(format!("备份格式不对：要 {FORMAT}，拿到 {fmt:?}"));
    }
    let take = |k: &str| bundle.get(k).cloned().unwrap_or_else(|| json!([]));
    let devices: Vec<crate::devices::Device> =
        serde_json::from_value(take("devices")).map_err(|e| format!("devices 解析失败：{e}"))?;
    let requests: Vec<crate::store::Request> =
        serde_json::from_value(take("requests")).map_err(|e| format!("requests 解析失败：{e}"))?;
    let subs: Vec<crate::push::Subscription> =
        serde_json::from_value(take("push_subs")).map_err(|e| format!("push_subs 解析失败：{e}"))?;

    let mut report = Report::default();
    report.devices = st.devices.merge(devices);
    let (counts, refused) = st.store.merge_detailed(requests);
    report.requests = counts;
    report.refused = refused;
    report.push = st.push.merge(subs);
    eprintln!(
        "backup: import devices +{} / skip {}, requests +{} / skip {}, push +{} / skip {}",
        report.devices.0,
        report.devices.1,
        report.requests.0,
        report.requests.1,
        report.push.0,
        report.push.1
    );
    Ok(report)
}
