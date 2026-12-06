# Design — multi-collection (0.5, item 1)

Status: draft for review. Scope: one deployment may expose **N collections from a
single organisation**, each addressable by label from MCP, the ledger and the
console.

What this is *not*: a permission boundary between humans. Every collection is read
with the same Vaultwarden credential, so an operator who can read one can read
all. Real least privilege needs one credential per collection (separate gate
account per collection), which is a bigger change and stays out of scope here.
The honest reason to ship this anyway: an agent should not see HR secrets while
being asked about a database, and the console should say which collection a
request came from.

## 1. Model

```rust
// rust/src/main.rs (or a new config module)
#[derive(Debug, Clone)]
pub struct Coll {
    pub id: String,     // collection uuid
    pub label: String,  // what humans and agents type
}
```

`Config` replaces `collection_id: String` + `collection_label: String` with
`collections: Vec<Coll>` and keeps the old two fields only as the **parse input**
of the shorthand form — nothing downstream reads them again.

Parsing (`fn parse_collections(raw: &str, shorthand_id: &str, shorthand_label: &str) -> Result<Vec<Coll>, String>`):

| input | result |
| --- | --- |
| `COLLECTIONS="<id>:team,<id2>:db"` | two entries, first is default |
| `COLLECTIONS="<id>:team"` + `COLLECTION_ID` set | the explicit list wins; the shorthand is ignored |
| no `COLLECTIONS`, `COLLECTION_ID=<id>` | one entry, label = `COLLECTION_LABEL` (default `AgentSecrets`) |
| `COLLECTIONS="<id>"` (no colon) | label = first 8 chars of the id |
| duplicate id, duplicate label, empty id, `:label` without id, >8 entries | startup error naming the offending pair |

Labels are compared case-insensitively and with surrounding whitespace trimmed;
the stored label keeps its original spelling (it appears in the console). Labels
must not contain `:` or `,` (that is the delimiter); the parser rejects them
rather than guessing.

Max 8: past that the `/ui` card wall and the tool description both stop being
readable, and nobody has 8 collections in one Vaultwarden org.

## 2. Resolution

One helper, used by every tool that touches the vault:

```rust
fn pick_collection<'a>(st: &'a AppState, args: &Value, required: bool)
    -> Result<&'a Coll, ToolError>
```

- absent + `required == false` → the default (first) entry
- absent + `required == true` → `-32602` `collection is required when more than one is configured (available: team, db)`
- present: exact id → exact label (case-insensitive) → error `-32602` `unknown collection "x"; available: team, db`

`required` is `true` only for `vault_store` when `collections.len() > 1`: writing
a credential into the wrong collection is silent and expensive, so we refuse to
guess. Everything read-only defaults.

## 3. MCP surface

`vault_search`, `vault_get`, `vault_request`, `vault_store` gain an optional
`collection` argument (string, id or label). `vault_request_status` and
`vault_redeem` do **not** — they key off `request_id`, and the ledger already
knows the collection.

Discovery without a new tool: `tool_list()` becomes

```rust
pub fn tool_list(colls: &[Coll]) -> Value
```

and the four descriptions get the labels appended, e.g.

```
Search the approved collection (team, db). Returns names only, never secrets.
```

The first entry is marked `(default)`. This is how the agent learns the names
without an extra round trip or a seventh tool. `vault_search` also echoes
`"collection": "<label>"` on every response, and with `query` omitted it returns
the per-collection counts it already computes (`count` stays the total):

```json
{ "collection": "team", "count": 12, "results": [ … ] }
```

`vault_store` responses gain `"collection": "<label>"` so the agent can confirm
where the item landed.

## 4. Ledger

`Request` gains two `#[serde(default)]` fields:

```rust
pub collection_id: String,
pub collection_label: String,
```

Old rows deserialize with both empty, which means "the only collection that
existed then" — the console renders them with the default's label and cloning
falls back to the default id. No migration script, no rewrite of
`requests.jsonl`.

`open_request(term, args, item, coll)` stamps both fields. `decide()`'s clone
branch writes into `req.collection_id` (falling back to the default when empty)
and the success text uses `req.collection_label`, not `cfg`:

```
已克隆进 team（<new_id>）      — was: 已克隆进 AgentSecrets
```

`vault_redeem` is unaffected: it re-reads the personal vault by `item_id`.

## 5. Console

`/ui` card header becomes `term · <chip>label</chip>`, the chip uses the existing
`.tag` styling so no new CSS. The pending count, the empty state and the prompt
text (`/healthz`, `/ui` footer, MCP `initialize` instructions) all list every
label, default first:

```
warden-gate · team（默认）, db
```

Clone buttons read `克隆进 team` / `克隆进 db` — the button already carries
`data-href`, so this is a template change only.

The `/ui/devices` page is untouched.

## 6. Wizard

The probe already lists collections (`setup_probe` → `{"collections":[{"id","name"}]}`).
The wizard's single `<select>` becomes a checkbox list:

- every collection the credential can see, with the org's own name next to the id;
- the first ticked one is the default (drag-free: "上移" button is overkill — the
  server takes the ticked order, and the page shows a "默认" badge on the first);
- a free-text label per row, prefilled with the Vaultwarden name;
- unticking everything is a 400 (`至少选一个集合`).

`setup.json` gains `"collections": [{"id","label"}]`. `with_setup_file` prefers
that array when non-empty and keeps `collection_id`/`collection_label` for
installs that predate it.

## 7. healthz

```json
"collections": [{"label":"team","default":true},{"label":"db","default":false}]
```

Ids stay out: they are in `setup.json`, and `/healthz` is the unauthenticated
surface. Devices/counts are not included — counting items needs a vault call and
`/healthz` must stay cheap.

## 8. Failure modes to decide once

| situation | behaviour |
| --- | --- |
| collection removed from the org after config | `vault_search` for it returns `-32603` `collection "db" is no longer visible to this credential` (not an empty list — silence would read as "no secrets here") |
| label renamed in config | requests already in the ledger keep their old label (history is history); new requests use the new one |
| agent passes an id | accepted; error messages always use labels, never ids |
| two collections with the same Vaultwarden name | labels must differ; the parser rejects duplicates and the wizard appends `(2)` |

## 9. Test plan

Unit (`cargo test`, target 62+; shipped 61):

- `parse_collections`: shorthand, list, label-less entry, duplicate id, duplicate
  label, `:` in label, 9 entries, empty string with no shorthand.
- resolution: default, by label (case-insensitive), by id, unknown → message
  contains every label, `required` + absent → the "required" wording.
- ledger: old row without collection fields → default label in the console
  renderer; clone target falls back to default id.

Flows (`scripts/flows.sh`, +13 assertions → 98):

- seeded instance with two collections (`TEAM_COL`, `DB_COL` in behaviour the same
  — the suite never logs in, so this is config-level: the labels appear in
  `/healthz`, the MCP description list, and the card chip for a seeded request
  carrying `collection_label`);
- `vault_store` without `collection` when two are configured → tool error text
  contains `collection is required`;
- unknown label → `unknown collection` plus both labels in the message;
- seeded old ledger row (no collection fields) still renders, labelled default.

Manual: one real instance with two real collections; `vault_search` scoped,
`vault_store` into the non-default, clone from a request in the non-default.

## 10. Rollout

Four commits, each independently deployable:

1. **config** — `Coll`, parser, `Config.collections`, healthz field, unit tests.
   Nothing reads it yet.
2. **mcp** — resolution helper, dynamic `tool_list`, `collection` argument,
   `vault_store` required-when-multiple, search echo. Agent-visible change.
3. **ledger + console** — `Request` fields, `open_request`, clone target, card
   chip, clone wording. Old ledgers keep working.
4. **wizard + docs** — checkbox list, `setup.json` array, README/docs/roadmap
   status, flows assertions.

Deploy after 2 and after 4; run `make flows` on both.

## 11. Decisions (settled before commit 1)

1. **`vault_store` without `collection` when N > 1** → **refused** (`-32602`). One
   extra round trip beats a silent misplacement; the console shows the labels the
   agent may pass.
2. **Label vs id in MCP arguments** → **labels and ids**, case-insensitive. Labels
   are the primary form (they appear in `tools/list`); ids are accepted because
   the operator copying from `COLLECTIONS=` should never be punished for it.
3. **Wizard multi-select now** → yes, shipped together with the env form. Shipping
   env-only would repeat the `UI_PASS` asymmetry that made the first-run experience
   bad in the first place.
