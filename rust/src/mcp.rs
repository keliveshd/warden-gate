//! MCP JSON-RPC surface: six tools, collection-scoped.

use serde_json::{json, Value};

use crate::bw::Item;
use crate::store::{new_id, now, Request};
use crate::{crypto, AppState, Coll};

pub const TOOLS: &[(&str, &str)] = &[
    ("vault_search", "Search the approved collection. Returns names only, never secrets."),
    ("vault_get", "Fetch credentials for a term. Collection hits return immediately; personal hits open an approval request."),
    ("vault_request", "File an approval request for a term that is not in the collection yet."),
    ("vault_request_status", "Poll an approval request."),
    ("vault_redeem", "Exchange an approved one-time grant for credentials (single use)."),
    ("vault_store", "Create a login item directly inside the approved collection."),
];

/// Tool descriptions carry the collection labels, so an agent learns the names
/// from `tools/list` instead of a seventh discovery tool.
pub fn tool_list(colls: &[Coll]) -> Value {
    let names = colls
        .iter()
        .enumerate()
        .map(|(i, c)| {
            if i == 0 {
                format!("{} (default)", c.label)
            } else {
                c.label.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let described = |d: &str| format!("{d} Collections: {names}. Pass `collection` to pick one.");
    let tools: Vec<Value> = TOOLS
        .iter()
        .map(|(name, desc)| {
            let desc = match *name {
                "vault_search" | "vault_get" | "vault_request" | "vault_store" => described(desc),
                _ => (*desc).to_string(),
            };
            let schema = match *name {
                "vault_search" => json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Substring filter; omit to list everything." },
                        "collection": { "type": "string", "description": "Collection label or id; defaults to the first one." }
                    }
                }),
                "vault_get" | "vault_request" => json!({
                    "type": "object",
                    "properties": {
                        "term": { "type": "string", "description": "Item name or substring." },
                        "collection": { "type": "string", "description": "Collection label or id; defaults to the first one." },
                        "reason": { "type": "string", "description": "Why the agent needs it (shown to the owner)." }
                    },
                    "required": ["term"]
                }),
                "vault_request_status" | "vault_redeem" => json!({
                    "type": "object",
                    "properties": { "request_id": { "type": "string" } },
                    "required": ["request_id"]
                }),
                _ => json!({
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "username": { "type": "string" },
                        "password": { "type": "string" },
                        "uri": { "type": "string" },
                        "notes": { "type": "string" },
                        "collection": {
                            "type": "string",
                            "description": "Required when more than one collection is configured: writing to the wrong one is silent."
                        }
                    },
                    "required": ["name", "password"]
                }),
            };
            json!({ "name": name, "description": desc, "inputSchema": schema })
        })
        .collect();
    json!({ "tools": tools })
}

fn text(payload: Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": payload.to_string() }],
        "structuredContent": payload,
    })
}

fn item_json(it: &Item, reveal: bool) -> Value {
    let mut v = json!({
        "id": it.id,
        "name": it.name,
        "username": it.username,
    });
    if reveal {
        v["password"] = json!(it.password);
        if !it.totp.is_empty() {
            v["totp"] = json!(it.totp);
        }
        if !it.notes.is_empty() {
            v["notes"] = json!(it.notes);
        }
        if let Some(u) = &it.uri {
            v["uri"] = json!(u);
        }
    }
    v
}

/// Resolve the `collection` argument: exact id, then label (case-insensitive),
/// else the default. `required` refuses to guess, which only applies to writes.
fn pick_collection<'a>(
    st: &'a AppState,
    args: &Value,
    required: bool,
) -> Result<(&'a Coll, bool), String> {
    let given = args
        .get("collection")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if given.is_empty() {
        if required {
            return Err(format!(
                "collection is required when more than one is configured (available: {})",
                st.cfg.coll_labels()
            ));
        }
        return st
            .cfg
            .default_coll()
            .map(|c| (c, true))
            .ok_or_else(|| "no collection is configured yet; open /setup".to_string());
    }
    match st.cfg.find_coll(given) {
        Some(c) => Ok((c, false)),
        None => Err(format!(
            "unknown collection {given:?}; available: {}",
            st.cfg.coll_labels()
        )),
    }
}

pub fn call(st: &AppState, name: &str, args: &Value) -> Result<Value, String> {
    let term = args
        .get("term")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    match name {
        "vault_search" => {
            let q = args
                .get("query")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_lowercase();
            let (coll, _) = pick_collection(st, args, false)?;
            let items = st.collection_items(coll)?;
            let hits: Vec<Value> = items
                .iter()
                .filter(|i| q.is_empty() || i.name.to_lowercase().contains(&q))
                .map(|i| item_json(i, false))
                .collect();
            Ok(text(json!({
                "collection": coll.label,
                "count": hits.len(),
                "results": hits,
            })))
        }
        "vault_get" => {
            if term.is_empty() {
                return Err("term is required".into());
            }
            // Same early refusal as vault_request. A term is a substring, so
            // this catches the exact-name case before any lookup; the item a
            // substring resolves to is checked again below.
            if let Some(why) = st.cfg.deny.refusal_message(&term) {
                return Err(why);
            }
            let (coll, _) = pick_collection(st, args, false)?;
            let items = st.collection_items(coll)?;
            if let Some(hit) = pick(&items, &term) {
                return Ok(text(json!({
                    "source": "collection",
                    "item": item_json(hit, true),
                })));
            }
            let personal = st.personal_items(&term)?;
            if personal.is_empty() {
                return Ok(text(json!({
                    "status": "not_found",
                    "message": format!("no item matching {term:?} in the collection or the personal vault"),
                })));
            }
            let first = personal
                .first()
                .ok_or_else(|| "nothing matches".to_string())?;
            // Same rule as vault_request: denied names do not reach a human.
            if let Some(why) = st.cfg.deny.refusal_message(first.name.as_str()) {
                return Err(why);
            }
            if let Some(why) = st.cfg.policy.refusal_message(first.name.as_str()) {
                return Err(why);
            }
            let (coll, _) = pick_collection(st, args, false)?;
            let req = st.open_request(&term, args, first, coll)?;
            Ok(text(json!({
                "status": "pending",
                "request_id": req.id,
                "expires_at": req.expires_at,
                "candidates": personal.len(),
                "message": "approval requested; poll vault_request_status",
            })))
        }
        "vault_request" => {
            if term.is_empty() {
                return Err("term is required".into());
            }
            // Before the vault is touched: a denied term must not even cost a
            // lookup, and must not fail with "vault not configured" instead of
            // the reason the operator actually cares about.
            if let Some(why) = st.cfg.deny.refusal_message(&term) {
                return Err(why);
            }
            // A policy may forbid the request outright; refusing here means no
            // request row and no page. `once`/`clone` still allow asking — the
            // shape is chosen later, and the policy is re-checked then.
            if let Some(why) = st.cfg.policy.refusal_message(&term) {
                return Err(why);
            }
            let personal = st.personal_items(&term)?;
            if personal.is_empty() {
                return Ok(text(
                    json!({ "status": "not_found", "message": "nothing matches" }),
                ));
            }
            let first = personal
                .first()
                .ok_or_else(|| "nothing matches".to_string())?;
            // A denied name never reaches the approval page: the whole point of
            // the list is that no human is bothered and no request is filed.
            if let Some(why) = st.cfg.deny.refusal_message(first.name.as_str()) {
                return Err(why);
            }
            if let Some(why) = st.cfg.policy.refusal_message(first.name.as_str()) {
                return Err(why);
            }
            let (coll, _) = pick_collection(st, args, false)?;
            let req = st.open_request(&term, args, first, coll)?;
            Ok(text(
                json!({ "status": "pending", "request_id": req.id, "expires_at": req.expires_at }),
            ))
        }
        "vault_request_status" => {
            let id = args
                .get("request_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let req = st
                .expire_if_needed(id)
                .ok_or_else(|| format!("unknown request {id}"))?;
            Ok(text(json!({
                "request_id": req.id,
                "status": req.status,
                "expires_at": req.expires_at,
            })))
        }
        "vault_redeem" => {
            let id = args
                .get("request_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let req = st
                .expire_if_needed(id)
                .ok_or_else(|| format!("unknown request {id}"))?;
            match req.status.as_str() {
                "approved_once" => {
                    let items = st.personal_items(&req.term)?;
                    let hit = items
                        .iter()
                        .find(|i| i.id == req.item_id)
                        .or_else(|| items.first())
                        .ok_or_else(|| "the approved item is no longer in the vault".to_string())?;
                    st.store.update(&req.id, |r| {
                        r.status = "used".into();
                        r.used_at = now();
                    });
                    Ok(text(json!({
                        "status": "used",
                        "item": item_json(hit, true),
                    })))
                }
                "approved_clone" => Ok(text(json!({
                    "status": "cloned",
                    "message": "already copied into the collection; call vault_get to read it",
                }))),
                "expired" => Ok(text(json!({
                    "status": "expired",
                    "message": "the redemption window has closed; call vault_request again",
                }))),
                other => Ok(text(json!({
                    "status": other,
                    "message": "not redeemable in this state",
                }))),
            }
        }
        "vault_store" => {
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let password = args
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if name.is_empty() || password.is_empty() {
                return Err("name and password are required".into());
            }
            let item = Item {
                id: String::new(),
                name: name.clone(),
                username: args
                    .get("username")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                password,
                totp: String::new(),
                notes: args
                    .get("notes")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                uri: args
                    .get("uri")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                fields: Vec::new(),
            };
            let (coll, _) = pick_collection(st, args, st.cfg.collections.len() > 1)?;
            // `store` in the TTL file turns the write path into a window: a
            // store is allowed only while a human approved a request for this
            // collection within the last N seconds. Absent/0 keeps writes open.
            let window = st.cfg.ttl.store_window();
            if window > 0 {
                let default_id = st
                    .cfg
                    .default_coll()
                    .map(|c| c.id.clone())
                    .unwrap_or_default();
                let fresh = {
                    let rows = st.store.rows.lock().expect("rows lock");
                    store_window_allows(&rows, &coll.id, &default_id, now(), window)
                };
                if !fresh {
                    return Err(format!(
                        "store window: collection {:?} has no human approval in the last {window}s — call vault_request first (vault_store writes only inside that window)",
                        coll.label
                    ));
                }
            }
            let id = st.create_item(coll, &item)?;
            Ok(text(json!({
                "status": "stored",
                "id": id,
                "name": name,
                "collection": coll.label,
            })))
        }
        other => Err(format!("unknown tool {other}")),
    }
}

/// Whether a human approval in `rows` opens the `vault_store` bypass window
/// for `coll_id`: an approved decision (not a deny, not a pending row) whose
/// `decided_at` is within the last `window` seconds. Rows written before 0.5
/// carry an empty `collection_id` and belong to the default collection.
fn store_window_allows(
    rows: &[Request],
    coll_id: &str,
    default_id: &str,
    t: u64,
    window: u64,
) -> bool {
    rows.iter().any(|r| {
        let same_coll =
            r.collection_id == coll_id || (r.collection_id.trim().is_empty() && coll_id == default_id);
        same_coll
            && matches!(
                r.status.as_str(),
                "approved_once" | "approved_clone" | "used"
            )
            && r.decided_at > 0
            && t >= r.decided_at
            && t - r.decided_at <= window
    })
}

fn pick<'a>(items: &'a [Item], term: &str) -> Option<&'a Item> {
    let needle = term.to_lowercase();
    items
        .iter()
        .find(|i| i.name.eq_ignore_ascii_case(term))
        .or_else(|| {
            items
                .iter()
                .find(|i| i.name.to_lowercase().contains(&needle))
        })
}

pub fn make_request(term: &str, args: &Value, item: &Item, coll: &Coll, ttl: u64) -> Request {
    let now_ts = now();
    Request {
        id: new_id(),
        term: term.to_string(),
        reason: args
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        item_id: item.id.clone(),
        item_name: item.name.clone(),
        status: "pending".into(),
        created_at: now_ts,
        expires_at: now_ts + ttl,
        decided_at: 0,
        used_at: 0,
        agent: args
            .get("_agent")
            .and_then(|v| v.as_str())
            .unwrap_or("mcp")
            .to_string(),
        decided_by: String::new(),
        collection_id: coll.id.clone(),
        collection_label: coll.label.clone(),
    }
}

pub fn err_json(code: i64, msg: &str) -> Value {
    json!({ "jsonrpc": "2.0", "error": { "code": code, "message": msg } })
}

pub fn ok_json(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

pub fn _unused(_: crypto::GateError) {}

#[cfg(test)]
mod store_window_tests {
    use super::*;

    fn row(id: &str, coll: &str, status: &str, decided_at: u64) -> Request {
        Request {
            id: id.to_string(),
            term: "t".into(),
            reason: String::new(),
            item_id: "i".into(),
            item_name: "Item".into(),
            status: status.into(),
            created_at: decided_at.saturating_sub(10),
            expires_at: decided_at + 600,
            decided_at,
            used_at: 0,
            agent: "mcp".into(),
            collection_id: coll.into(),
            collection_label: "team".into(),
            decided_by: "web".into(),
        }
    }

    #[test]
    fn fresh_approval_in_the_same_collection_opens_the_window() {
        let rows = vec![row("a", "team", "approved_once", 1000)];
        assert!(store_window_allows(&rows, "team", "team", 1010, 60));
        assert!(store_window_allows(&rows, "team", "team", 1060, 60));
        assert!(!store_window_allows(&rows, "team", "team", 1061, 60));
    }

    #[test]
    fn deny_pending_and_other_collections_do_not_count() {
        let rows = vec![
            row("a", "team", "denied", 1000),
            row("b", "team", "pending", 1000),
            row("c", "team", "expired", 1000),
            row("d", "db", "approved_clone", 1000),
        ];
        assert!(!store_window_allows(&rows, "team", "team", 1005, 60));
    }

    #[test]
    fn legacy_rows_belong_to_the_default_collection() {
        let rows = vec![row("a", "", "approved_clone", 1000)];
        assert!(store_window_allows(&rows, "team", "team", 1010, 60));
        assert!(!store_window_allows(&rows, "db", "team", 1010, 60));
    }
}
