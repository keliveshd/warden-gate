//! MCP JSON-RPC surface: six tools, collection-scoped.

use serde_json::{json, Value};

use crate::bw::Item;
use crate::store::{new_id, now, Request};
use crate::{crypto, AppState};

pub const TOOLS: &[(&str, &str)] = &[
    ("vault_search", "Search the approved collection. Returns names only, never secrets."),
    ("vault_get", "Fetch credentials for a term. Collection hits return immediately; personal hits open an approval request."),
    ("vault_request", "File an approval request for a term that is not in the collection yet."),
    ("vault_request_status", "Poll an approval request."),
    ("vault_redeem", "Exchange an approved one-time grant for credentials (single use)."),
    ("vault_store", "Create a login item directly inside the approved collection."),
];

pub fn tool_list() -> Value {
    let tools: Vec<Value> = TOOLS
        .iter()
        .map(|(name, desc)| {
            let schema = match *name {
                "vault_search" => json!({
                    "type": "object",
                    "properties": { "query": { "type": "string", "description": "Substring filter; omit to list everything." } }
                }),
                "vault_get" | "vault_request" => json!({
                    "type": "object",
                    "properties": {
                        "term": { "type": "string", "description": "Item name or substring." },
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
                        "notes": { "type": "string" }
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
            let items = st.collection_items()?;
            let hits: Vec<Value> = items
                .iter()
                .filter(|i| q.is_empty() || i.name.to_lowercase().contains(&q))
                .map(|i| item_json(i, false))
                .collect();
            Ok(text(json!({
                "collection": st.cfg.collection_label,
                "count": hits.len(),
                "results": hits,
            })))
        }
        "vault_get" => {
            if term.is_empty() {
                return Err("term is required".into());
            }
            let items = st.collection_items()?;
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
            let req = st.open_request(&term, args, first)?;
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
            let personal = st.personal_items(&term)?;
            if personal.is_empty() {
                return Ok(text(
                    json!({ "status": "not_found", "message": "nothing matches" }),
                ));
            }
            let first = personal
                .first()
                .ok_or_else(|| "nothing matches".to_string())?;
            let req = st.open_request(&term, args, first)?;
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
            let id = st.create_item(&item)?;
            Ok(text(json!({ "status": "stored", "id": id, "name": name })))
        }
        other => Err(format!("unknown tool {other}")),
    }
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

pub fn make_request(term: &str, args: &Value, item: &Item, ttl: u64) -> Request {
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
    }
}

pub fn err_json(code: i64, msg: &str) -> Value {
    json!({ "jsonrpc": "2.0", "error": { "code": code, "message": msg } })
}

pub fn ok_json(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

pub fn _unused(_: crypto::GateError) {}
