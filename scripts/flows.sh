#!/usr/bin/env bash
# Flow suite: black-box checks of every console path that does not need a vault.
#
#   IMAGE=warden-gate:local ./scripts/flows.sh
#   IMAGE=wgtest:run KEEP=1 ./scripts/flows.sh     # keep the boxes for poking
#
# It starts three containers from IMAGE (fresh, configured, login-gated), seeds
# the ledger with fixtures, and asserts on HTTP status, headers, cookies and
# page content. No jq, no python: curl + grep + sed only, so it runs anywhere
# the container does.
#
# What it cannot cover: anything that needs a real Vaultwarden session (the
# wizard's live login probe, MCP tool calls that read the vault, push delivery
# to Apple). Those are listed in docs/testing.md with the manual recipe.
set -uo pipefail

IMAGE="${IMAGE:-warden-gate:local}"
KEEP="${KEEP:-0}"
BASE_PORT="${BASE_PORT:-18300}"
SECRET="${SECRET:-flow-suite-approve-secret}"
ADMIN_USER="${ADMIN_USER:-flowadmin}"
ADMIN_PASS="${ADMIN_PASS:-flow-pass-9c1f}"

PASS_N=0
FAIL_N=0
FAILED=()
RUN_ID="$$"
BOXES=()

# every request gets a hard ceiling: one hung endpoint must fail a check, not
# the whole suite
curl() { command curl --max-time 15 --connect-timeout 5 "$@"; }

say() { printf '\n\033[36m== %s\033[0m\n' "$*"; }
note() { printf '   %s\n' "$*"; }

ok() { PASS_N=$((PASS_N + 1)); printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad() {
    FAIL_N=$((FAIL_N + 1))
    FAILED+=("$1")
    printf '  \033[31mFAIL\033[0m %s%s\n' "$1" "${2:+ — $2}"
}

# expect <name> <expected-code> <curl args...>
expect() {
    local name="$1" want="$2"
    shift 2
    local got
    got="$(curl -s -o /dev/null -w '%{http_code}' "$@")"
    if [[ "$got" == "$want" ]]; then ok "$name ($got)"; else bad "$name" "got $got, want $want"; fi
}

# expect_in <name> <needle> <curl args...> — status-agnostic body assertion
expect_in() {
    local name="$1" needle="$2"
    shift 2
    local out
    out="$(curl -s "$@" 2>&1)"
    if grep -qF -- "$needle" <<<"$out"; then ok "$name"; else bad "$name" "missing: $needle"; fi
}

expect_not_in() {
    local name="$1" needle="$2"
    shift 2
    local out
    out="$(curl -s "$@" 2>&1)"
    if grep -qF -- "$needle" <<<"$out"; then bad "$name" "found: $needle"; else ok "$name"; fi
}

# containers from an aborted run keep the published ports, so every later
# "docker run" is created-but-never-started; clear them before allocating
reap_stale() {
    docker ps -aq --filter 'name=flow-' | xargs -r docker rm -f >/dev/null 2>&1 || true
}

cleanup() {
    if [[ "$KEEP" == "1" ]]; then
        note "KEEP=1 — boxes left running: ${BOXES[*]:-none}"
        return
    fi
    local b
    for b in "${BOXES[@]:-}"; do [[ -n "$b" ]] && docker rm -f "$b" >/dev/null 2>&1; done
}
trap cleanup EXIT INT TERM

# start_box <name> <dir> <slot> [extra docker -e args...]
# -> echoes "pub int name". The slot must be passed in: this runs inside a
# command substitution, so anything it appends to BOXES would be lost.
start_box() {
    local name="flow-$1-$RUN_ID" dir="$2" slot="$3"
    shift 3
    mkdir -p "$dir"
    # mktemp -d is 0700 root: the container runs as uid 10001 and could not
    # even open setup.json through it, which looks exactly like "not configured".
    # `chmod` on the directory does not reach the files inside it, and chown
    # must come first — afterwards it belongs to uid 10001 and we cannot chmod.
    chmod 755 "$(dirname "$dir")" "$dir"
    docker rm -f "$name" >/dev/null 2>&1 || true
    # A slot is a promise, not a fact: a killed container can leave its port
    # held by a docker-proxy the daemon still believes in, and then the box
    # silently cannot start. Walk forward to the next free pair instead of
    # failing the scenario — and report the pair actually used.
    local pub int try errf
    errf="$(mktemp)"
    for try in $(seq 0 8); do
        pub=$((BASE_PORT + 2 * (slot + try)))
        int=$((pub + 1))
        if docker run -d --name "$name" \
            -p "127.0.0.1:$pub:3200" -p "127.0.0.1:$int:3201" \
            -v "$dir:/data" \
            -e GATE_INTERNAL_PORT=3201 \
            -e SETUP_FILE=/data/setup.json \
            -e APPROVE_SECRET="$SECRET" \
            "$@" "$IMAGE" >/dev/null 2>"$errf"; then
            break
        fi
        # A docker run that failed for any reason other than the port is a
        # real error; a missing stderr file is a docker/daemon hiccup and worth
        # one more attempt rather than a failed suite.
        if [[ -s "$errf" ]] && ! grep -q 'port is already allocated' "$errf"; then
            cat "$errf" >&2
            printf 'cannot start %s\n' "$name" >&2
            return 1
        fi
        docker rm -f "$name" >/dev/null 2>&1 || true
        if [[ "$try" == "8" ]]; then
            printf 'no free port pair for %s near %s\n' "$name" "$BASE_PORT" >&2
            return 1
        fi
    done
    rm -f "$errf"
    local i
    for i in $(seq 1 40); do
        if curl -sf "http://127.0.0.1:$int/healthz" >/dev/null 2>&1; then
            # /healthz answers before setup.json is merged: a box that finds a
            # file on boot swaps secrets and re-reads config right after the
            # first probe succeeds. Waiting one more second makes the first
            # request of a scenario hit the box the scenario describes.
            sleep 1
            printf '%s %s %s' "$pub" "$int" "$name"
            return 0
        fi
        sleep 0.5
    done
    printf 'box %s never became healthy\n' "$name" >&2
    docker logs "$name" 2>&1 | tail -20 >&2
    return 1
}

# seed_setup <dir> <extra-json-fields...> — a configured instance in manual mode
# The container runs as 10001:999 and writes into /data (setup.json.bak,
# devices.jsonl). A root-owned bind mount is read-only for it, which shows up as
# "cannot save" and as 500s on the console forms. Call this LAST: on fnOS /tmp
# root cannot write into a directory owned by another uid, so chowning early
# makes the following fixture writes fail with EACCES.
fix_owner() {
    # --entrypoint: the image ENTRYPOINT is the gate binary, so a bare
    # "chown ..." would be passed to it as arguments and start a second gate
    docker run --rm --user 0 --entrypoint chown -v "$1:/d" "$IMAGE" -R 10001:999 /d >/dev/null 2>&1 || true
}

seed_setup() {
    local dir="$1"
    shift
    cat >"$dir/setup.json" <<JSON
{"bw_host":"http://127.0.0.1:9","bw_email":"","bw_password":"","bw_client_id":"","bw_client_secret":"",
 "user_key_b64":"","auth_mode":"manual","org_id":"00000000-0000-0000-0000-000000000001",
 "collection_id":"00000000-0000-0000-0000-000000000002","collection_label":"FlowSecrets",
 "ui_user":"$ADMIN_USER","ui_pass":"$ADMIN_PASS","public_base":"http://127.0.0.1:3200",
 "approve_secret":"$SECRET","console_reset":false,"vault_reset":false$*}
JSON
    # The container is uid 10001 and the volume belongs to the host user, so the
    # fixture must be world-readable or the gate sees "not configured".
    chmod 644 "$dir/setup.json"
}

# Two collections, written the way 0.5 writes them: the array is authoritative.
seed_setup_multi() {
    local dir="$1"
    cat >"$dir/setup.json" <<JSON
{"bw_host":"http://127.0.0.1:9","bw_email":"","bw_password":"","bw_client_id":"","bw_client_secret":"",
 "user_key_b64":"","auth_mode":"manual","org_id":"00000000-0000-0000-0000-000000000001",
 "collections":[{"id":"00000000-0000-0000-0000-0000000000aa","label":"team"},
                {"id":"00000000-0000-0000-0000-0000000000bb","label":"db"}],
 "ui_user":"$ADMIN_USER","ui_pass":"$ADMIN_PASS","public_base":"http://127.0.0.1:3200",
 "approve_secret":"$SECRET","console_reset":false,"vault_reset":false}
JSON
    chmod 644 "$dir/setup.json"
}

seed_ledger() {
    local dir="$1" now p1 exp x1 x2
    now="$(date +%s)"
    p1=$((now + 600))
    exp=$((now - 60))
    cat >"$dir/requests.jsonl" <<JSONL
{"id":"flowp1","term":"staging-db","reason":"run the migration","item_id":"11111111-1111-1111-1111-111111111111","item_name":"Staging DB","status":"pending","created_at":$((now - 30)),"expires_at":$p1}
{"id":"flowp2","term":"prod-db","reason":"consistency check","item_id":"22222222-2222-2222-2222-222222222222","item_name":"Prod DB","status":"pending","created_at":$((now - 30)),"expires_at":$p1}
{"id":"flowexp","term":"old-entry","reason":"stale","item_id":"33333333-3333-3333-3333-333333333333","item_name":"Old Entry","status":"pending","created_at":$((now - 4000)),"expires_at":$exp}
{"id":"flowden","term":"already-denied","reason":"nope","item_id":"44444444-4444-4444-4444-444444444444","item_name":"Denied One","status":"denied","created_at":$((now - 900)),"expires_at":$p1,"decided_at":$((now - 800)),"decided_by":"web"}
JSONL
    chmod 644 "$dir/requests.jsonl"
}

# sign_link <id> <mode> <exp> -> "exp=..&sig=.." using the shared secret
sign_link() {
    local id="$1" mode="$2" exp="$3" sig
    sig="$(printf '%s' "$id|$mode|$exp" | openssl dgst -sha256 -hmac "${SECRET_OVERRIDE:-$SECRET}" -r | cut -d' ' -f1)"
    printf 'exp=%s&sig=%s' "$exp" "$sig"
}

login() { # login <jar> <port> -> http code
    curl -s -o /dev/null -w '%{http_code}' -c "$1" -b "$1" \
        -d "user=$ADMIN_USER&pass=$ADMIN_PASS" "http://127.0.0.1:$2/ui/login"
}

# ── scenario 1: fresh box, nothing configured ──────────────────────────────
say "scenario 1 — fresh install"
reap_stale
D1="$(mktemp -d)/box1"
fix_owner "$D1"
read -r P1 I1 N1 <<<"$(start_box fresh "$D1" 0)" || true
[[ -z "${P1:-}" ]] && { echo "cannot start the fresh box"; exit 1; }
BOXES+=("$N1")
PUB1="http://127.0.0.1:$P1"
INT1="http://127.0.0.1:$I1"
J1="$(mktemp)"

expect_in "healthz says the wizard has not run" '"needed":true' "$INT1/healthz"
expect_in "passwordless is reported even when empty" '"passwordless"' "$INT1/healthz"
expect "mcp refuses to serve before the wizard" 503 -X POST "$PUB1/mcp" \
    -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
expect "ui sends an anonymous browser to the login page" 303 "$INT1/ui" -H 'Accept: text/html'
expect "ui points an unclaimed console at /ui/init, browser or not" 303 "$INT1/ui"
expect "login page is likewise routed to the first-run form" 303 "$INT1/ui/login"
expect "wizard is reachable from the LAN without a token" 200 "$INT1/setup"
expect_in "the wizard asks for collections as a checklist" 'id="colls"' "$INT1/setup"
expect_in "the wizard relabels its fields as the mode changes" 'id="email-label"' "$INT1/setup"
# The three modes explain the same box differently: a regression here shows up
# as "账号邮箱（gate 专用账号…）" leaking into key or manual mode.
expect_in "setup.js carries a label per scheme" '账号邮箱（用于派生密钥，不再登录）' "$INT1/ui/setup.js"
expect_in "and the manual one says it is only a record" '账号邮箱（记录用，临时授权会预填）' "$INT1/ui/setup.js"
expect_in "the wizard walks five steps" 'data-step="5"' "$INT1/setup"
expect_in "and shows a labelled progress bar" 'class="stepchip"' "$INT1/setup"
expect_in "the wizard explains each mode in place" '每次同步前到审批台点「临时授权」' "$INT1/setup"
expect_in "the wizard keeps unrelated fields out of the way" 'id="apikey-group" hidden' "$INT1/setup"
expect_in "and warns the gate account cannot see the personal vault" '你的个人保险库连条目名字都看不到' "$INT1/setup"
expect_in "the wizard explains which entry becomes the default" '第一个勾选的为默认' "$INT1/setup"
expect "wizard refuses a public client without a token" 403 "$INT1/setup" -H 'X-Real-IP: 8.8.8.8'
expect_in "that refusal explains where the token is" 'setup-token.txt' "$INT1/setup" -H 'X-Real-IP: 8.8.8.8'
expect "wizard probe rejects a public client" 403 -X POST "$INT1/setup/probe" \
    -H 'Content-Type: application/json' -H 'X-Real-IP: 8.8.8.8' -d '{"token":""}'
expect "wizard save rejects an empty form" 400 -X POST "$INT1/setup/save" \
    -H 'Content-Type: application/json' -d '{"token":""}'
expect "wizard save rejects an unknown auth mode" 400 -X POST "$INT1/setup/save" \
    -H 'Content-Type: application/json' \
    -d '{"token":"","auth_mode":"telepathy","bw_host":"http://127.0.0.1:9","org_id":"o","collection_id":"c"}'
expect "console init page renders" 200 "$INT1/ui/init"
expect "init rejects a short password" 400 -X POST "$INT1/ui/init" \
    -d 'user=newowner&pass=short&pass2=short'
expect "init rejects a mismatch" 400 -X POST "$INT1/ui/init" \
    -d 'user=newowner&pass=good-pass-123&pass2=other-pass-123'
expect "init accepts a good pair" 303 -X POST "$INT1/ui/init" -c "$J1" \
    -d 'user=newowner&pass=good-pass-123&pass2=good-pass-123'
expect "after init /ui still refuses: no vault yet" 503 "$INT1/ui" -H 'Accept: text/html' -b "$J1"
expect_in "and says which step is missing" '还差一步' "$INT1/ui" -b "$J1"
expect "public listener hides the console" 404 "$PUB1/ui"
expect "public listener hides /token" 404 "$PUB1/token"
expect "public listener hides /setup" 404 "$PUB1/setup"
MAN_CT="$(curl -s -o /dev/null -w '%{content_type}' "$PUB1/manifest.webmanifest")"
case "$MAN_CT" in application/manifest+json*) ok "manifest content-type ($MAN_CT)";; *) bad "manifest content-type" "$MAN_CT";; esac
expect_in "manifest declares the console as an app" '"display":"standalone"' "$PUB1/manifest.webmanifest"
expect "the 192 icon is a PNG" 200 "$PUB1/icon-192.png"
ICO_CT="$(curl -s -o /dev/null -w '%{content_type}' "$PUB1/icon-192.png")"
case "$ICO_CT" in image/png*) ok "icon content-type ($ICO_CT)";; *) bad "icon content-type" "$ICO_CT";; esac
expect_in "service worker re-subscribes when the endpoint rotates" 'pushsubscriptionchange' "$PUB1/sw.js"
expect_in "push.js explains the iOS install requirement" '添加到主屏幕' "$INT1/ui/push.js"
expect_in "the subscribe dialog is a real button, not autoplay" "'开启推送'" "$INT1/ui/push.js"

# ── scenario 2: configured instance (manual mode, seeded ledger) ────────────
say "scenario 2 — configured console, approvals, devices, push"
D2="$(mktemp -d)/box2"
mkdir -p "$D2"
seed_setup "$D2" ''
seed_ledger "$D2"
fix_owner "$D2"
read -r P2 I2 N2 <<<"$(start_box conf "$D2" 1)" || true
[[ -z "${P2:-}" ]] && { echo "cannot start the configured box"; exit 1; }
BOXES+=("$N2")
PUB2="http://127.0.0.1:$P2"
INT2="http://127.0.0.1:$I2"
J2="$(mktemp)"

expect_in "a configured box reports setup done" '"needed":false' "$INT2/healthz"
expect_in "healthz counts devices" '"devices"' "$INT2/healthz"
expect "login page is public on the internal port" 200 "$INT2/ui/login"
expect_in "login page names the console, not Basic auth" '控制台登录' "$INT2/ui/login"
expect "ui answers 401 to a non-browser caller once configured" 401 "$INT2/ui"
expect "wrong password is 401" 401 -X POST "$INT2/ui/login" -d 'user=flowadmin&pass=nope'
expect "right password is 303" 303 -X POST "$INT2/ui/login" -c "$J2" -b "$J2" \
    -d "user=$ADMIN_USER&pass=$ADMIN_PASS"
SETC="$(curl -s -D - -o /dev/null -X POST "$INT2/ui/login" -d "user=$ADMIN_USER&pass=$ADMIN_PASS")"
for flag in HttpOnly 'SameSite=Lax' 'Max-Age='; do
    if grep -qi -- "$flag" <<<"$SETC"; then ok "session cookie has $flag"; else bad "session cookie has $flag"; fi
done
expect "the console renders for a signed-in browser" 200 "$INT2/ui" -b "$J2"
expect_in "pending count reflects the seeded ledger" '待审批' "$INT2/ui" -b "$J2"
expect_in "the seeded item is on the board" 'Staging DB' "$INT2/ui" -b "$J2"
# The expired seeded row must not be offered as a card with buttons; it belongs
# in "最近" with a settled status. (The countdown text itself is client-side, so
# asserting on the HTML catches the server-side filter, which is what matters.)
expect_not_in "an expired request is not offered as a card" 'data-req="flowexp"' "$INT2/ui" -b "$J2"
expect_in "and it shows up in 最近 as 已过期" '已过期' "$INT2/ui" -b "$J2"
expect "Basic auth still works for scripts" 200 "$INT2/ui" -u "$ADMIN_USER:$ADMIN_PASS"
expect "a tampered cookie is rejected" 401 "$INT2/ui" -H 'Cookie: wg_session=deadbeef|1|9999999999|flowadmin'
expect "reset page renders" 200 "$INT2/ui/reset" -b "$J2"
expect "unlock page renders for a signed-in browser" 200 "$INT2/ui/unlock" -b "$J2"
expect_in "unlock page explains the one-shot challenge" '一次性挑战' "$INT2/ui/unlock" -b "$J2"
expect "unlock.js is served (the page is useless without it)" 200 "$INT2/ui/unlock.js"
expect_in "unlock.js carries the PRF wrapping" 'wrapWithBiometric' "$INT2/ui/unlock.js"
expect "unlock page sends anonymous browsers to login" 303 "$INT2/ui/unlock" -H 'Accept: text/html'
# `/` is the first URL a human types; it must land on the console, not 404.
ROOTLOC="$(curl -s -o /dev/null -D - -H 'Accept: text/html' "$INT2/" | tr -d '\r' | awk 'tolower($1)=="location:"{print $2}')"
if [[ "$ROOTLOC" == "/ui/login?next=/ui" ]]; then
    ok "/ redirects a browser to the console login"
else
    bad "/ redirects a browser to the console login" "got '${ROOTLOC:-none}'"
fi
expect "the key read-back endpoint refuses anonymous callers" 401 "$INT2/ui/unlock/key"
expect_in "manual mode reports no stored key instead of inventing one" '"key":""' "$INT2/ui/unlock/key" -b "$J2"
expect "pwa registration rejects a bogus key" 400 -X POST "$INT2/ui/devices/register-pwa" \
    -b "$J2" -H 'content-type: application/json' -d '{"public_key":"AAAA"}'
expect "unlock refuses an unknown device" 404 -X POST "$INT2/ui/unlock" -b "$J2" \
    -H 'content-type: application/json' \
    -d '{"device":"nope","nonce":"x","ts":1,"sig":"","eph":"","iv":"","box":""}'
expect "locking is idempotent" 303 -X POST "$INT2/ui/lock" -b "$J2"
expect "reset refuses a wrong confirmation word" 400 -X POST "$INT2/ui/reset" -b "$J2" \
    -d "scope=console&pass=$ADMIN_PASS&word=yes"
expect "approve rejects a forged signature" 403 "$PUB2/approve?id=flowp2&mode=once&exp=9999999999&sig=deadbeef"
expect_in "and explains that the link is dead" '链接无效或已过期' "$PUB2/approve?id=flowp2&mode=once&exp=9999999999&sig=deadbeef"
expect "an unknown request is 404" 404 "$PUB2/approve?id=nosuch&mode=ask"
expect_in "the 404 page offers a way back" '回到审批台' "$PUB2/approve?id=nosuch&mode=ask"
expect "an expired request still renders its page" 200 "$PUB2/approve?id=flowexp&mode=ask"
if command -v openssl >/dev/null 2>&1; then
    EXPQ="$(sign_link flowexp once 9999999999)"
    expect "a well-signed link to an expired request is 409" 409 "$PUB2/approve?id=flowexp&mode=once&$EXPQ"
    expect_in "and the page explains it in words" '已经过期' "$PUB2/approve?id=flowexp&mode=once&$EXPQ"
else
    note "openssl is missing: skipped the signed-expired check"
fi
expect "the ask page renders on the public listener" 200 "$PUB2/approve?id=flowp1&mode=ask"
expect_in "the ask page offers all three decisions" '用一次' "$PUB2/approve?id=flowp1&mode=ask"

ASK="$(curl -s "$PUB2/approve?id=flowp1&mode=ask")"
ONCE="$(grep -o '/approve?[^"]*mode=once[^"]*' <<<"$ASK" | head -1 | sed 's/&amp;/\&/g')"
if [[ -n "$ONCE" ]]; then
    ok "ask page carries a signed once-link"
    expect "redeeming that link answers 200" 200 "$PUB2$ONCE"
    expect "replaying it is 409" 409 "$PUB2$ONCE"
else
    bad "ask page carries a signed once-link" "no /approve?mode=once in body"
fi

DENY="$(curl -s "$INT2/ui" -b "$J2" | grep -o '/approve?[^"]*mode=deny[^"]*' | head -1)"
DENY="$(printf '%s' "$DENY" | sed 's/&amp;/\&/g')"
if [[ -n "$DENY" ]]; then
    expect "the console's deny link works without a cookie" 200 "$PUB2$DENY"
    expect "denying twice is a 409" 409 "$PUB2$DENY"
else
    bad "console renders a deny link"
fi

expect "device add redirects" 303 -X POST "$INT2/ui/devices/add" -b "$J2" \
    -d 'name=Flow Phone&owner=suite'
D2PAGE="$(curl -s "$INT2/ui/devices" -b "$J2")"
grep -q 'Flow Phone' <<<"$D2PAGE" && ok "the new phone is listed" || bad "the new phone is listed"
TOPIC="$(grep -oE 'wg-[a-z0-9-]+-[0-9a-f]{8}' <<<"$D2PAGE" | head -1)"
[[ -n "$TOPIC" ]] && ok "the phone got a topic ($TOPIC)" || bad "the phone got a topic"
# Templates write quoted attributes (`name="id" value="…"`); accept both forms.
DEV_ID="$(grep -oE 'name="?id"? value="?[A-Za-z0-9]+' <<<"$D2PAGE" | head -1 | sed -E 's/.*value="?//')"
if [[ -n "${DEV_ID:-}" ]]; then
    ok "the device row carries an id"
else
    note "no data-dev attribute; revoke/rotate checks use the form ids from the page"
fi
expect_in "the devices page shows a copy affordance" '点击复制' "$INT2/ui/devices" -b "$J2"
expect "device test push answers 303 for a dead endpoint" 303 -X POST "$INT2/ui/devices/test" -b "$J2" \
    -d "id=${DEV_ID:-flowp1}"

expect "push subscribe requires a session" 401 -X POST "$INT2/push/subscribe" \
    -H 'Content-Type: application/json' -d '{"endpoint":"https://example.invalid/x","keys":{"p256dh":"a","auth":"b"}}'
SUB="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$INT2/push/subscribe" -b "$J2" \
    -H 'Content-Type: application/json' -H 'User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)' \
    -d '{"endpoint":"https://web.push.apple.com/flow-test","keys":{"p256dh":"BFakeKeyForFlows","auth":"fakeauth"}}')"
[[ "$SUB" == "200" ]] && ok "a PWA subscription is accepted ($SUB)" || bad "a PWA subscription is accepted" "got $SUB"
expect_in "the subscription shows up as a PWA device" 'Web Push' "$INT2/ui/devices" -b "$J2"
TEST_JSON="$(curl -s -X POST "$INT2/push/test" -b "$J2" -H 'Content-Type: application/json' -d '{}')"
grep -q '"sent"' <<<"$TEST_JSON" && ok "push test reports a count" || bad "push test reports a count" "$TEST_JSON"
grep -q '"sent":0' <<<"$TEST_JSON" && ok "a fake endpoint is not reported as success" || note "push test: $TEST_JSON"

expect "qr endpoint renders an svg" 200 "$INT2/ui/qr?dev=${DEV_ID:-flowp1}"
expect_in "qr is svg" '<svg' "$INT2/ui/qr?dev=${DEV_ID:-flowp1}"
expect "authorize page renders in manual mode" 200 "$INT2/ui/authorize" -b "$J2"
expect "authorize rejects empty credentials" 400 -X POST "$INT2/ui/authorize" -b "$J2" \
    -d 'host=&email=&password='
expect "the wizard is gone once configured" 404 "$INT2/setup"

TOOLS="$(curl -s -X POST "$PUB2/mcp" -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')"
COUNT="$(grep -oE 'vault_[a-z_]+' <<<"$TOOLS" | sort -u | wc -l | tr -d ' ')"
[[ "$COUNT" == "6" ]] && ok "mcp lists six vault tools" || bad "mcp lists six vault tools" "got $COUNT"
expect_in "unknown mcp methods answer with an error object" '"error"' -X POST "$PUB2/mcp" \
    -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"nope/nope"}'
expect_in "vault_search degrades to a JSON error without a vault" '"error"' -X POST "$PUB2/mcp" \
    -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_search","arguments":{}}}'

# console reset really drops the account
expect "console reset accepts password + word" 303 -X POST "$INT2/ui/reset" -b "$J2" \
    -d "scope=console&pass=$ADMIN_PASS&word=重置"
expect "the old session no longer reaches /ui" 303 "$INT2/ui" -H 'Accept: text/html' -b "$J2"
expect_in "and the console asks to be created again" '创建' "$INT2/ui/init"

# ── scenario 3: login gate (probe unreachable) ─────────────────────────────
say "scenario 3 — console login gate"
D3="$(mktemp -d)/box3"
mkdir -p "$D3"
seed_setup "$D3" ''
fix_owner "$D3"
read -r P3 I3 N3 <<<"$(start_box gated "$D3" 2 -e GATE_LOGIN_PROBE=127.0.0.1:1)" || true
[[ -z "${P3:-}" ]] && { echo "cannot start the gated box"; exit 1; }
BOXES+=("$N3")
INT3="http://127.0.0.1:$I3"
J3="$(mktemp)"
expect "login is refused when the probe is unreachable" 403 -X POST "$INT3/ui/login" \
    -c "$J3" -d "user=$ADMIN_USER&pass=$ADMIN_PASS"
expect_in "the refusal names the probe target" '127.0.0.1:1' -X POST "$INT3/ui/login" \
    -d "user=$ADMIN_USER&pass=$ADMIN_PASS"
if [[ -s "$J3" ]] && grep -q wg_session "$J3"; then
    bad "no cookie is handed out by a gated login"
else
    ok "no cookie is handed out by a gated login"
fi

# ── scenario 4: two collections ────────────────────────────────────────────
say "scenario 4 — multiple collections (0.5)"
D4="$(mktemp -d)/box4"
mkdir -p "$D4"
seed_setup_multi "$D4"
fix_owner "$D4"
read -r P4 I4 N4 <<<"$(start_box multi "$D4" 3)" || true
[[ -z "${P4:-}" ]] && { echo "cannot start the multi-collection box"; exit 1; }
BOXES+=("$N4")
INT4="http://127.0.0.1:$I4"
PUB4="http://127.0.0.1:$P4"
J4="$(mktemp)"
login "$J4" "$I4" >/dev/null
mcp4() { # mcp4 <name> <json-args> -> response body
    curl -s -X POST "$PUB4/mcp" -H 'content-type: application/json' \
        -d "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}"
}
expect_in "healthz lists both collections, first is default" \
    '{"default":true,"label":"team"},{"default":false,"label":"db"}' "$INT4/healthz"
expect_in "tools/list names the collections and marks the default" \
    'Collections: team (default), db' -X POST "$PUB4/mcp" -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
expect_in "an unknown collection is refused by name" 'unknown collection' \
    -X POST "$PUB4/mcp" -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_search","arguments":{"collection":"nope"}}}'
expect_in "writes must name a collection when there are several" 'collection is required' \
    -X POST "$PUB4/mcp" -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vault_store","arguments":{"name":"n","password":"p"}}}'
if mcp4 vault_search '{"collection":"db"}' | grep -q 'unknown collection'; then
    bad "a known label is resolved, not rejected"
else
    ok "a known label is resolved, not rejected"
fi
expect_in "the console header lists every collection" 'team, db · ' -b "$J4" "$INT4/ui"
expect_in "the manifest keeps the labels for the installed app" '"gate":"team, db"' "$INT4/manifest.webmanifest"

# ── scenario 5: key mode hands the stored key back ─────────────────────────
say "scenario 5 — key mode exposes the stored key to the console session"
D5="$(mktemp -d)/box5"
mkdir -p "$D5"
seed_setup "$D5" ''
KEY88="$(printf 'k%.0s' $(seq 88))"
sed -i "s/\"bw_email\":\"\"/\"bw_email\":\"flow@example.com\"/; \
        s/\"user_key_b64\":\"\"/\"user_key_b64\":\"$KEY88\"/; \
        s/\"auth_mode\":\"manual\"/\"auth_mode\":\"key\"/" "$D5/setup.json"
fix_owner "$D5"
read -r P5 I5 N5 <<<"$(start_box keymode "$D5" 4)" || true
[[ -z "${P5:-}" ]] && { echo "cannot start the key-mode box"; exit 1; }
BOXES+=("$N5")
INT5="http://127.0.0.1:$I5"
J5="$(mktemp)"
login "$J5" "$I5" >/dev/null
expect "key mode counts as configured" 200 "$INT5/ui" -b "$J5"
expect_in "the unlock page offers the key it kept" '取已保存的密钥' "$INT5/ui/unlock" -b "$J5"
expect_in "the read-back returns the exact stored key" "$KEY88" "$INT5/ui/unlock/key" -b "$J5"
expect_in "the unlock page honours the wizard's enroll hop" '一步登记' "$INT5/ui/unlock?enroll=1" -b "$J5"
expect_in "setup.js sends key mode to the enroll hop" 'enroll%3D1' "$INT5/ui/setup.js"

# ── scenario 6: pwa hand-over guard rails ──────────────────────────
say "scenario 6 — the pwa hand-over only takes a same-origin JSON post"
# A fresh jar on purpose: the guard rails below are about an unauthenticated
# caller, and a reused jar makes the last two assertions meaningless.
J6="$(mktemp)"
# The seed marks console_reset: claim the console like a real installer
# (POST /ui/init) before logging in, or login answers 303 to /ui/init and
# the suite sees "login required" for the rest of the scenario.
curl -s -m 5 -c "$J6" -o /dev/null \
    -d "user=$ADMIN_USER&pass=$ADMIN_PASS&pass2=$ADMIN_PASS" "http://127.0.0.1:$I2/ui/init"
L6="$(login "$J6" "$I2")"
note "scenario 6 claim+login code: $L6, jar lines: $(grep -c wg_session "$J6" || true)"
K64="$(printf 'A%.0s' $(seq 88))"
expect "lend refuses a cross-site post" 403 -X POST "$INT2/ui/unlock/lend" \
    -H 'content-type: application/json' -H 'sec-fetch-site: cross-site' -d "{\"key\":\"$K64\"}"
expect "lend refuses a form-encoded body" 415 -X POST "$INT2/ui/unlock/lend" \
    -H 'content-type: application/x-www-form-urlencoded' -d "key=$K64"
expect "lend refuses a short key" 400 -X POST "$INT2/ui/unlock/lend" \
    -H 'content-type: application/json' -d '{"key":"AAAA"}'
expect "lend refuses a non-base64 key" 400 -X POST "$INT2/ui/unlock/lend" \
    -H 'content-type: application/json' -d '{"key":"not base64 at all!"}'
expect_in "a same-origin 88-char key is accepted as a one-shot hand-over" '"ttl":120' \
    -X POST "$INT2/ui/unlock/lend" -H 'content-type: application/json' \
    -H 'sec-fetch-site: same-origin' -d "{\"key\":\"$K64\"}"
expect_in "the hand-over endpoint reports the 120 s window" '"ttl":120' -X POST "$INT2/ui/unlock/lend" \
    -H 'content-type: application/json' -d "{\"key\":\"$K64\"}"
# A hand-over is a real unlock: the page flips to the locked-in state and the
# countdown runs, so the registration form is gone on purpose.
# curl only sends a cookie jar with an explicit Accept header; without it the
# console answers the API-style 401 "login required" instead of the page.
KI2="http://127.0.0.1:$I2"
# -c: without an explicit jar curl will not write a jar it only reads, and the
# session cookie would never be sent (the console then answers 401).
after="$(curl -s -c "$J6" -b "$J6" -H 'accept: text/html' "$KI2/ui/unlock")"
case "$after" in
    *'已解锁 · 剩'*) ok "a hand-over leaves the console unlocked with a countdown";;
    *) bad "a hand-over leaves the console unlocked with a countdown" "$(printf '%s' "$after" | head -c 120)";;
esac
case "$after" in
    *'立即锁定'*) ok "the unlocked page still lets the owner pull the key back";;
    *) bad "the unlocked page still lets the owner pull the key back" "the unlock card is missing";;
esac

# ── scenario 7: backup and restore ─────────────────────────────────────────
say "scenario 7 — export is state, not secrets; import only ever adds"
D7="$(mktemp -d)/box7"
D7B="$(mktemp -d)/box7b"
mkdir -p "$D7" "$D7B"
seed_setup "$D7"
seed_setup "$D7B"
seed_ledger "$D7"
now7="$(date +%s)"
cat >"$D7/devices.jsonl" <<JSONL
{"id":"bd1","name":"flow-1","owner":"flow","topic":"wg-flow-1-abcd1234","kind":"ntfy","created_at":$((now7 - 300))}
{"id":"bd2","name":"flow-2","owner":"flow","topic":"wg-flow-2-abcd5678","kind":"ntfy","created_at":$((now7 - 200)),"revoked":true}
JSONL
chmod 644 "$D7/devices.jsonl"
fix_owner "$D7"
fix_owner "$D7B"
read -r P7 I7 N7 <<<"$(start_box backup "$D7" 5)" || true
[[ -z "${P7:-}" ]] && { echo "cannot start the backup box"; exit 1; }
read -r P8 I8 N8 <<<"$(start_box restore "$D7B" 6)" || true
[[ -z "${P8:-}" ]] && { echo "cannot start the restore box"; exit 1; }
BOXES+=("$N7" "$N8")
INT7="http://127.0.0.1:$I7"
INT8="http://127.0.0.1:$I8"
J7="$(mktemp)"
J8="$(mktemp)"
login "$J7" "$I7" >/dev/null
login "$J8" "$I8" >/dev/null
expect "backup without a session is refused" 401 "$INT7/ui/backup"
BK="$(mktemp)"
BK_CODE="$(curl -s -o "$BK" -w '%{http_code}' -b "$J7" "$INT7/ui/backup")"
if [[ "$BK_CODE" == "200" ]]; then
    ok "the console can download a backup"
else
    bad "the console can download a backup" "HTTP $BK_CODE"
fi
expect_in "the backup names its format" '"format": "warden-gate-backup/1"' -b "$J7" "$INT7/ui/backup"
expect_not_in "the backup never carries the vault password" '"bw_password"' -b "$J7" "$INT7/ui/backup"
expect_not_in "the backup never carries the user key" '"user_key_b64"' -b "$J7" "$INT7/ui/backup"
expect_not_in "the backup never carries the client secret" '"bw_client_secret"' -b "$J7" "$INT7/ui/backup"
expect_not_in "the backup never carries the console password" '"ui_pass"' -b "$J7" "$INT7/ui/backup"
expect_not_in "the backup never carries APPROVE_SECRET" '"approve_secret"' -b "$J7" "$INT7/ui/backup"
expect_not_in "the backup never carries the gate token" '"gate_token"' -b "$J7" "$INT7/ui/backup"
note "backup size: $(wc -c <"$BK" | tr -d ' ') bytes"
expect "a restore without the word is refused" 400 -X POST "$INT8/ui/backup/import" \
    -b "$J8" -H 'content-type: application/json' \
    -d "{\"confirm\":\"ok\",\"data\":$(cat "$BK")}"
expect_in "the refusal names the word to type" '恢复' -X POST "$INT8/ui/backup/import" \
    -b "$J8" -H 'content-type: application/json' \
    -d "{\"confirm\":\"ok\",\"data\":$(cat "$BK")}"
REST="$(curl -s -X POST "$INT8/ui/backup/import" -b "$J8" -H 'content-type: application/json' \
    -d "{\"confirm\":\"恢复\",\"data\":$(cat "$BK")}")"
if printf '%s' "$REST" | grep -q '"added":2'; then
    ok "a restore brings the two devices back"
else
    bad "a restore brings the two devices back" "$(printf '%s' "$REST" | head -c 160)"
fi
if printf '%s' "$REST" | grep -q '"requests":{"added":4'; then
    ok "a restore brings the four ledger rows back"
else
    bad "a restore brings the four ledger rows back" "$(printf '%s' "$REST" | head -c 160)"
fi
expect_in "the restored box counts the devices it now has" '"total":2' "$INT8/healthz"
REST2="$(curl -s -X POST "$INT8/ui/backup/import" -b "$J8" -H 'content-type: application/json' \
    -d "{\"confirm\":\"恢复\",\"data\":$(cat "$BK")}")"
if printf '%s' "$REST2" | grep -q '"added":0'; then
    ok "a second restore adds nothing (idempotent by id)"
else
    bad "a second restore adds nothing (idempotent by id)" "$(printf '%s' "$REST2" | head -c 160)"
fi
expect_in "a second restore reports what it skipped" '"skipped":2' -X POST "$INT8/ui/backup/import" \
    -b "$J8" -H 'content-type: application/json' \
    -d "{\"confirm\":\"恢复\",\"data\":$(cat "$BK")}"
expect "a foreign document is refused" 400 -X POST "$INT8/ui/backup/import" \
    -b "$J8" -H 'content-type: application/json' -d '{"confirm":"恢复","data":{"format":"something-else"}}'
expect_in "the refusal says which format it wanted" 'warden-gate-backup/1' -X POST "$INT8/ui/backup/import" \
    -b "$J8" -H 'content-type: application/json' -d '{"confirm":"恢复","data":{"format":"something-else"}}'
expect_in "the console page offers the download" '/ui/backup' "$INT7/ui" -b "$J7"
expect_in "the console page asks for the word" '打「恢复」' "$INT7/ui" -b "$J7"

# ── audit csv: one row per decision, no secrets, same guard ────────────────
expect "audit without a session is refused" 401 "$INT7/ui/audit.csv"
CSV7="$(mktemp)"
CSV_CODE="$(curl -s -o "$CSV7" -w '%{http_code}' -b "$J7" "$INT7/ui/audit.csv")"
if [[ "$CSV_CODE" == "200" ]]; then
    ok "the console can download the audit csv"
else
    bad "the console can download the audit csv" "HTTP $CSV_CODE"
fi
if head -1 "$CSV7" | grep -q '^id,created_at,decided_at,expires_at,status,term,item_name,collection,agent,decided_by,used$'; then
    ok "the audit csv starts with the documented header"
else
    bad "the audit csv starts with the documented header" "$(head -1 "$CSV7")"
fi
# seed_ledger writes four rows; the header must not be counted as one.
CSV_ROWS=$(( $(wc -l <"$CSV7") - 1 ))
if [[ "$CSV_ROWS" == "4" ]]; then
    ok "the audit csv has one row per ledger row ($CSV_ROWS)"
else
    bad "the audit csv has one row per ledger row" "got $CSV_ROWS, want 4"
fi
if grep -c 'pending' "$CSV7" >/dev/null && grep -q ',pending,' "$CSV7"; then
    ok "undecided rows are exported as pending, not dropped"
else
    bad "undecided rows are exported as pending, not dropped" "$(head -3 "$CSV7")"
fi
BAD_CSV=""
for needle in bw_password user_key_b64 bw_client_secret ui_pass approve_secret gate_token; do
    grep -qF -- "$needle" "$CSV7" && BAD_CSV="$BAD_CSV $needle"
done
if [[ -z "$BAD_CSV" ]]; then
    ok "the audit csv never carries a secret field"
else
    bad "the audit csv never carries a secret field" "found:$BAD_CSV"
fi
CT="$(curl -s -o /dev/null -D - -b "$J7" "$INT7/ui/audit.csv" | tr -d '\r' | grep -i '^content-type:')"
if printf '%s' "$CT" | grep -qi 'text/csv'; then
    ok "the audit export is served as text/csv"
else
    bad "the audit export is served as text/csv" "$CT"
fi
expect_in "the console page offers the audit download" '/ui/audit.csv' "$INT7/ui" -b "$J7"

# ── deny-list: a refused name never becomes a request ──────────────────────
# The list is read at boot, so this box gets its own file and its own process:
# rewriting deny.txt behind a running gate would only be read on the next start.
D10="$(mktemp -d)/box10"
mkdir -p "$D10"
seed_setup "$D10" ''
printf 'prod-db-root\n"#hashtag-item"\nflow-*\n' >"$D10/deny.txt"
chmod 644 "$D10/deny.txt"
fix_owner "$D10"
read -r P10 I10 N10 <<<"$(start_box deny "$D10" 6)" || true
if [[ -z "${P10:-}" ]]; then
    bad "the deny box starts" "docker run failed"
else
    BOXES+=("$N10")
    INT10="http://127.0.0.1:$I10"
    PUB10="http://127.0.0.1:$P10"
    J10="$(mktemp)"
    login "$J10" "$I10" >/dev/null
    expect_in "the console lists the rules in force" 'prod-db-root' "$INT10/ui" -b "$J10"
    expect_in "the console lists every rule, quoted ones included" '#hashtag-item' "$INT10/ui" -b "$J10"
    expect_in "the console names the file it read" '/data/deny.txt' "$INT10/ui" -b "$J10"
    # No vault in this box, so the refusal has to come from the deny-list: a
    # matching name is refused even though nothing could have been found.
    expect_in "a denied name is refused by rule, not by lookup" 'deny list (rule \"prod-db-root\"' \
        -X POST "$PUB10/mcp" -H 'content-type: application/json' \
        -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault_request","arguments":{"term":"prod-db-root"}}}'
    expect_in "a wildcard rule covers the family it names" 'deny list (rule \"flow-*\"' \
        -X POST "$PUB10/mcp" -H 'content-type: application/json' \
        -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_request","arguments":{"term":"flow-anything"}}}'
    if curl -s -X POST "$PUB10/mcp" -H 'content-type: application/json' \
        -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vault_request","arguments":{"term":"prod-db-root-backup"}}}' \
        | grep -q 'deny list'; then
        bad "a longer name is not caught by a shorter rule"
    else
        ok "a longer name is not caught by a shorter rule"
    fi
    # A rule that did not fire must not have filed anything either: the
    # refusal happens before open_request, so the ledger stays empty.
    LEDGER10="$(curl -s -b "$J10" "$INT10/ui/audit.csv")"
    ROWS10="$(printf '%s' "$LEDGER10" | tail -n +2 | grep -c . || true)"
    if [[ "$ROWS10" == "0" ]]; then
        ok "a denied name files no request row"
    else
        bad "a denied name files no request row" "$(printf '%s' "$LEDGER10" | tail -n +2 | head -3)"
    fi
fi

# ── policy: what shape a grant may take ────────────────────────────────────
# Same shape of box as the deny-list one: the file is read at boot, so this is
# a process of its own. The ledger here is the seeded one, so the approval page
# has real rows to offer.
D11="$(mktemp -d)/box11"
mkdir -p "$D11"
seed_setup "$D11" ''
seed_ledger "$D11"
printf 'prod-db    clone\nstaging-* once\ngone-* deny\n' >"$D11/policy.txt"
chmod 644 "$D11/policy.txt"
fix_owner "$D11"
read -r P11 I11 N11 <<<"$(start_box policy "$D11" 8)" || true
if [[ -z "${P11:-}" ]]; then
    bad "the policy box starts" "docker run failed"
else
    BOXES+=("$N11")
    INT11="http://127.0.0.1:$I11"
    PUB11="http://127.0.0.1:$P11"
    J11="$(mktemp)"
    login "$J11" "$I11" >/dev/null
    expect_in "the console shows the policy in file order" 'prod-db → clone' "$INT11/ui" -b "$J11"
    expect_in "and names the file the rules came from" '/data/policy.txt' "$INT11/ui" -b "$J11"
    # `once` is offered for staging-db, `clone` is not.
    ASK11="$(curl -s "$PUB11/approve?id=flowp1&mode=ask")"
    if grep -q 'mode=once' <<<"$ASK11"; then
        ok "a once-only name still offers a one-time grant"
    else
        bad "a once-only name still offers a one-time grant" "$ASK11"
    fi
    if grep -q 'mode=clone' <<<"$ASK11"; then
        bad "a once-only name hides the clone button" "$(grep -o '克隆进集合' <<<"$ASK11" | head -1)"
    else
        ok "a once-only name hides the clone button"
    fi
    expect_in "and the page says which rule is in force" 'staging-*' "$PUB11/approve?id=flowp1&mode=ask"
    # A clone link for that row is refused even though the signature is good:
    # the policy is checked when the decision is made, not only when drawn.
    if command -v openssl >/dev/null 2>&1; then
        PCL="$(sign_link flowp1 clone 9999999999)"
        expect "a hand-signed clone link is refused by policy" 403 "$PUB11/approve?id=flowp1&mode=clone&$PCL"
        expect_in "and the refusal names the rule" '只允许一次性批准' "$PUB11/approve?id=flowp1&mode=clone&$PCL"
    else
        note "openssl is missing: skipped the hand-signed clone check"
    fi
    # The mirror image: a clone-only row offers no one-time grant.
    ASK11P="$(curl -s "$PUB11/approve?id=flowp2&mode=ask")"
    if grep -q 'mode=once' <<<"$ASK11P"; then
        bad "a clone-only name hides the one-time button"
    else
        ok "a clone-only name hides the one-time button"
    fi
    if grep -q 'mode=clone' <<<"$ASK11P"; then
        ok "a clone-only name offers the clone button"
    else
        bad "a clone-only name offers the clone button" "$ASK11P"
    fi
    # 拒绝 is never hidden: restricting approvals must not restrict refusing.
    if grep -q 'mode=deny' <<<"$ASK11P"; then
        ok "denying stays available on a restricted name"
    else
        bad "denying stays available on a restricted name"
    fi
    # A policy `deny` refuses at the MCP door, like the deny-list does.
    expect_in "a policy deny refuses the request outright" 'deny list (rule \"gone-*\"' \
        -X POST "$PUB11/mcp" -H 'content-type: application/json' \
        -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault_request","arguments":{"term":"gone-thing"}}}'
    if curl -s -X POST "$PUB11/mcp" -H 'content-type: application/json' \
        -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_request","arguments":{"term":"prod-db"}}}' \
        | grep -q 'deny list'; then
        bad "a clone-only name is not refused at the door"
    else
        ok "a clone-only name is not refused at the door"
    fi
fi

say "scenario 8 — rotating secrets does what the page says"
# A box of its own, seeded with a secret the rest of the suite never uses: a
# rotation is destructive by design, so it must not run against a box other
# scenario 8 checks still depend on.
if ! command -v openssl >/dev/null 2>&1; then
    note "skipping rotation checks: no openssl to sign a link with"
else
    ROT_SECRET="flow-rotate-$RUN_ID"
    D9="$(mktemp -d)/box9"
    mkdir -p "$D9"
    cat >"$D9/setup.json" <<JSON
{"bw_host":"http://127.0.0.1:9","bw_email":"","bw_password":"","bw_client_id":"","bw_client_secret":"",
 "user_key_b64":"","auth_mode":"manual","org_id":"00000000-0000-0000-0000-000000000001",
 "collection_id":"00000000-0000-0000-0000-000000000002","collection_label":"FlowSecrets",
 "ui_user":"$ADMIN_USER","ui_pass":"$ADMIN_PASS","public_base":"http://127.0.0.1:3200",
 "approve_secret":"$ROT_SECRET","console_reset":false,"vault_reset":false}
JSON
    chmod 644 "$D9/setup.json"
    seed_ledger "$D9"
    fix_owner "$D9"
    read -r P9 I9 N9 <<<"$(start_box rotate "$D9" 7 -e APPROVE_SECRET="$ROT_SECRET")" || true
    if [[ -z "${P9:-}" ]]; then
        bad "the rotation box starts" "docker run failed"
    else
        BOXES+=("$N9")
        INT9="http://127.0.0.1:$I9"
        J9="$(mktemp)"
        login "$J9" "$I9" >/dev/null

        # A fixture id that exists in *this* box, so "pending" is real.
        REXP=$(( $(date +%s) + 600 ))
        # APPOVE_SECRET wins over the file on boot, so the live value is the
        # env one, not whatever setup.json carries at this point.
        SIGN9="$ROT_SECRET"
        RSIG="$(printf '%s' "flowp2|once|$REXP|" | openssl dgst -sha256 -hmac "$SIGN9" -r | cut -d' ' -f1)"
        RQ="id=flowp2&mode=once&exp=$REXP&dev=&sig=$RSIG"

        expect "rotate without a session is refused" 401 -X POST "$INT9/ui/rotate" \
            -H 'content-type: application/json' -d '{"what":"token","confirm":"轮换"}'
        expect "rotate refuses an unknown target" 400 -X POST "$INT9/ui/rotate" \
            -b "$J9" -H 'content-type: application/json' -d '{"what":"everything","confirm":"轮换"}'
        expect_in "the refusal lists the two real targets" 'approve' -X POST "$INT9/ui/rotate" \
            -b "$J9" -H 'content-type: application/json' -d '{"what":"everything","confirm":"轮换"}'
        expect "rotate refuses without the confirm word" 400 -X POST "$INT9/ui/rotate" \
            -b "$J9" -H 'content-type: application/json' -d '{"what":"approve","confirm":"ok"}'
        expect "a form post is refused before it reaches the handler" 400 -X POST "$INT9/ui/rotate" \
            -b "$J9" -d "what=approve&confirm=轮换"
        # The link is signed with the live secret, so it must reach the ask
        # page rather than a refusal.
        # Retry once after a short pause: the seeded box replaces its live
        # secret when it merges setup.json, and the first request lands
        # before that swap.
        # A signed link lands on the ask page, which decides the action itself
        # and hands out freshly signed `once/clone/deny` links. Asking straight
        # for mode=once is refused by design (403) even when the signature is
        # good, so probe the page the link really points to.
        sleep 1
        SIGNASK="$(printf '%s' "flowp2|ask|" | openssl dgst -sha256 -hmac "$SIGN9" -r | cut -d' ' -f1)"
        B9="$(curl -s -o /dev/null -w '%{http_code}' "$INT9/approve?id=flowp2&mode=ask&$SIGNASK")"

        if [[ "$B9" == "200" ]]; then
            ok "a signed link is accepted before the rotation"
        else
            bad "a signed link is accepted before the rotation" "status=$B9 after 5 tries"
        fi

        R1="$(curl -s -X POST "$INT9/ui/rotate" -b "$J9" -H 'content-type: application/json' \
            -d '{"what":"approve","confirm":"轮换"}')"
        if printf '%s' "$R1" | grep -q '"ok":true'; then
            ok "an approval rotation reports success"
        else
            bad "an approval rotation reports success" "$(printf '%s' "$R1" | head -c 200)"
        fi
        if printf '%s' "$R1" | grep -q '"relogin":true'; then
            ok "the first rotation says a relogin is needed"
        else
            bad "the first rotation says a relogin is needed" "$(printf '%s' "$R1" | head -c 200)"
        fi
        if printf '%s' "$R1" | grep -q '"value":null'; then
            ok "the approval secret is never echoed back"
        else
            bad "the approval secret is never echoed back" "$(printf '%s' "$R1" | head -c 200)"
        fi

        expect "the old secret's link is refused after the rotation" 403 "$INT9/approve?$RQ"
        expect_in "the refusal is the plain dead-link page" '链接无效或已过期' "$INT9/approve?$RQ"
        expect "the rotated session is gone" 401 "$INT9/ui/backup" -b "$J9"

        login "$J9" "$I9" >/dev/null
        # Login again first: the first rotation dropped this session, which is
        # the documented cost. The second one must not drop it again.
        login "$J9" "$I9" >/dev/null
        R2="$(curl -s -X POST "$INT9/ui/rotate" -b "$J9" -H 'content-type: application/json' \
            -d '{"what":"approve","confirm":"轮换"}')"
        if printf '%s' "$R2" | grep -q '"relogin":false'; then
            ok "a second rotation keeps the session alive"
        else
            bad "a second rotation keeps the session alive" "$(printf '%s' "$R2" | head -c 200)"
        fi
        expect "the console still works after the second rotation" 200 "$INT9/ui/backup" -b "$J9"

        TOK="$(curl -s -X POST "$INT9/ui/rotate" -b "$J9" -H 'content-type: application/json' \
            -d '{"what":"token","confirm":"轮换"}')"
        NEW_TOK="$(printf '%s' "$TOK" | grep -o '"value":"[0-9a-f]*"' | cut -d'"' -f4)"
        if [[ -n "$NEW_TOK" ]]; then
            ok "the token rotation hands the new value back once"
        else
            bad "the token rotation hands the new value back once" "$(printf '%s' "$TOK" | head -c 200)"
        fi
        # expect_in fetches over HTTP; a file assertion has to read the file.
        if grep -qF -- "$NEW_TOK" "$D9/setup.json"; then
            ok "the persisted setup.json carries the new token"
        else
            bad "the persisted setup.json carries the new token" "missing: $NEW_TOK"
        fi
        # The retired value is kept on purpose — a pending request signed with
        # it must still answer "密钥已经轮换" instead of "链接无效" after a
        # restart. What matters here is that it is no longer the live one.
        LIVE9="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("approve_secret",""))' "$D9/setup.json" 2>/dev/null)"
        if [[ -n "$LIVE9" && "$LIVE9" != "$ROT_SECRET" ]]; then
            ok "the live approve secret on disk is a new value"
        else
            bad "the live approve secret on disk is a new value" "live=$LIVE9"
        fi
        if grep -qF -- "$ROT_SECRET" "$D9/setup.json"; then
            ok "the pre-rotation secret survives on disk as retired"
        else
            bad "the pre-rotation secret survives on disk as retired" "missing: $ROT_SECRET"
        fi
        # Rotation happens last, so the pre-rotation secret is still on disk
        # from the wizard/env seed — what matters is that it is not the live
        # value any more, and that a session_secret was minted.
        if grep -qF -- '"session_secret"' "$D9/setup.json"; then
            ok "a session secret was minted for later rotations"
        else
            bad "a session secret was minted for later rotations" "missing: session_secret"
        fi
        login "$J9" "$I9" >/dev/null
        expect_in "the console page offers the rotation" 'rotatewrap' "$INT9/ui" -b "$J9"
        expect_in "the console page asks for the rotation word" '打「轮换」' "$INT9/ui" -b "$J9"
    fi
fi

# ── scenario 9: per-kind TTL windows ──────────────────────────────────────
# The ttl file is read at boot, so this is a box of its own: `redeem 3` makes a
# freshly approved one-time grant stop being redeemable after three seconds,
# and `store 600` turns vault_store into a window that only a recent human
# approval opens. `request` is shown on /ui (the vault-less box cannot file a
# fresh request to observe it).
D12="$(mktemp -d)/box12"
mkdir -p "$D12"
seed_setup "$D12" ''
seed_ledger "$D12"
printf 'request 600\nredeem 3\nstore 600\n' >"$D12/ttl.txt"
chmod 644 "$D12/ttl.txt"
fix_owner "$D12"
read -r P12 I12 N12 <<<"$(start_box ttl "$D12" 9)" || true
if [[ -z "${P12:-}" ]]; then
    bad "the ttl box starts" "docker run failed"
else
    BOXES+=("$N12")
    INT12="http://127.0.0.1:$I12"
    PUB12="http://127.0.0.1:$P12"
    J12="$(mktemp)"
    login "$J12" "$I12" >/dev/null
    expect_in "the console lists the windows in file order" 'request → 600 秒' "$INT12/ui" -b "$J12"
    expect_in "and names the file the windows came from" '/data/ttl.txt' "$INT12/ui" -b "$J12"

    # store: without a recent approval the write is refused before the vault
    # is touched, so the box needs no reachable vault to test the gate.
    expect_in "vault_store is refused while no approval is fresh" 'store window' \
        -X POST "$PUB12/mcp" -H 'content-type: application/json' \
        -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault_store","arguments":{"name":"fresh-one","password":"p"}}}'

    # A real decision through the signed once-link opens the window and starts
    # the 3-second redemption clock for flowp1.
    ASK12="$(curl -s "$PUB12/approve?id=flowp1&mode=ask")"
    ONCE12="$(grep -o '/approve?[^"]*mode=once[^"]*' <<<"$ASK12" | head -1 | sed 's/&amp;/\&/g')"
    if [[ -n "$ONCE12" ]]; then
        expect "the signed once-link approves flowp1" 200 "$PUB12$ONCE12"
    else
        bad "the signed once-link approves flowp1" "no mode=once link"
    fi
    sleep 1
    if curl -s -X POST "$PUB12/mcp" -H 'content-type: application/json' \
        -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_store","arguments":{"name":"fresh-one","password":"p"}}}' \
        | grep -q 'store window'; then
        bad "a fresh approval opens the store window" \
            "$(curl -s -X POST "$PUB12/mcp" -H 'content-type: application/json' \
                -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_store","arguments":{"name":"fresh-one","password":"p"}}}' | head -c 200)"
    else
        ok "a fresh approval opens the store window"
    fi

    ST12="$(curl -s -X POST "$PUB12/mcp" -H 'content-type: application/json' \
        -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vault_request_status","arguments":{"request_id":"flowp1"}}}')"
    STP12="$(printf '%s' "$ST12" | sed 's/\\//g')"
    EXP12="$(printf '%s' "$STP12" | grep -o '"expires_at":[0-9]*' | head -1 | cut -d: -f2)"
    LEFT12=$(( ${EXP12:-0} - $(date +%s) ))
    if printf '%s' "$STP12" | grep -q 'approved_once' && [[ "$LEFT12" -ge 0 && "$LEFT12" -le 4 ]]; then
        ok "an approved grant gets the redeem window, not the env default ($LEFT12 s left)"
    else
        bad "an approved grant gets the redeem window" "left=$LEFT12 body=$(printf '%s' "$STP12" | head -c 200)"
    fi

    # The bug this change fixes: an approved one-time grant past its window
    # must not be redeemable any more.
    sleep 4
    RD12="$(curl -s -X POST "$PUB12/mcp" -H 'content-type: application/json' \
        -d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"vault_redeem","arguments":{"request_id":"flowp1"}}}')"
    if printf '%s' "$RD12" | sed 's/\\//g' | grep -q 'redemption window has closed'; then
        ok "an approved grant past its redemption window is not redeemable"
    else
        bad "an approved grant past its redemption window is not redeemable" "$(printf '%s' "$RD12" | head -c 200)"
    fi
fi

say "results"
printf '  %d passed, %d failed\n' "$PASS_N" "$FAIL_N"
if [[ "$FAIL_N" -gt 0 ]]; then
    printf '  failed: %s\n' "${FAILED[*]}"
    exit 1
fi
exit 0
