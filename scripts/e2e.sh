#!/usr/bin/env bash
# End-to-end walk of the approval flow against a running broker.
#
#   BROKER=http://127.0.0.1:3200 ./scripts/e2e.sh
#   BROKER=https://broker.example.com TOKEN=$MCP_TOKEN ./scripts/e2e.sh
#
# Needs curl. Uses python3 for JSON pretty-printing (no jq dependency).
set -euo pipefail

BROKER="${BROKER:-http://127.0.0.1:3200}"
TOKEN="${TOKEN:-}"
TERM_QUERY="${TERM_QUERY:-zz-e2e-probe}"

say() { printf '\n\033[36m== %s\033[0m\n' "$*"; }
pp() { python3 -c 'import json,sys;print(json.dumps(json.load(sys.stdin),indent=2,ensure_ascii=False))'; }

auth=()
[[ -n "$TOKEN" ]] && auth=(-H "Authorization: Bearer $TOKEN")

mcp() { # mcp <tool> <json-args>
  curl -sS --fail-with-body "${BROKER}/mcp" \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    "${auth[@]}" \
    -d "$(python3 - "$1" "$2" <<'PY'
import json,sys
print(json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/call",
                  "params":{"name":sys.argv[1],"arguments":json.loads(sys.argv[2])}}))
PY
)"
}

say "healthz"
curl -sS "${BROKER}/healthz" | pp

say "search (collection only)"
mcp vault_search "{\"query\":\"${TERM_QUERY}\",\"limit\":5}" | pp

say "get -> expect needs_approval for a personal-only term"
OUT="$(mcp vault_get "{\"term\":\"${TERM_QUERY}\",\"reveal\":false}")"
echo "$OUT" | pp
RID="$(echo "$OUT" | python3 -c 'import json,sys;d=json.load(sys.stdin);print(json.loads(d["result"]["content"][0]["text"]).get("request_id",""))')"

if [[ -z "$RID" ]]; then
  echo "no request opened (item may already be in the collection) — stopping here"
  exit 0
fi

say "status before approval: $RID"
mcp vault_request_status "{\"request_id\":\"$RID\"}" | pp

say "redeem before approval (must fail)"
mcp vault_redeem "{\"request_id\":\"$RID\"}" | pp

cat <<EOF

Now approve the request as *use once*:
  - open ${BROKER}/ui (LAN + Basic auth), or
  - tap the button in the push/ntfy notification.

Press Enter when the request shows approved_once...
EOF
read -r _

say "redeem after approval"
mcp vault_redeem "{\"request_id\":\"$RID\"}" | pp

say "status after redeem (expect used)"
mcp vault_request_status "{\"request_id\":\"$RID\"}" | pp

say "second redeem must fail (single use)"
mcp vault_redeem "{\"request_id\":\"$RID\"}" | pp

say "done"
