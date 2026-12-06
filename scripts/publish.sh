#!/usr/bin/env bash
# Publish an already-built image to a registry (Docker Hub by default).
#
#   REPO=yourname/warden-gate ./scripts/publish.sh --dry-run
#   REPO=yourname/warden-gate ./scripts/publish.sh            # tags + pushes
#
# The image must be built clean (the Dockerfile is multi-stage, so this is the
# normal path — `docker commit` of a running container is refused below because
# it bakes /data into the image).
#
# Env:
#   IMAGE  local image to publish           (default warden-gate:local)
#   REPO   target repository                (required, e.g. yourname/warden-gate)
#   TAG    tag for this build               (default: version from rust/Cargo.toml)
#   TAG_ALSO  extra tag to move as well     (default: latest)
set -euo pipefail

IMAGE=${IMAGE:-warden-gate:local}
REPO=${REPO:-}
TAG=${TAG:-}
TAG_ALSO=${TAG_ALSO:-latest}
DRY=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

say() { printf '\033[36m%s\033[0m\n' "$*"; }
fail() { printf '\033[31mrefusing to publish: %s\033[0m\n' "$*" >&2; exit 1; }

[ -n "$REPO" ] || fail "set REPO=<namespace>/<name>, e.g. REPO=you/warden-gate"
case "$REPO" in
  */*) ;;
  *) fail "REPO needs a namespace: '$REPO' → 'you/$REPO'" ;;
esac
case "$REPO" in
  *[A-Z]*) fail "repository names must be lowercase: '$REPO'" ;;
esac

docker image inspect "$IMAGE" >/dev/null 2>&1 || fail "no such local image: $IMAGE (run: docker compose build)"

if [ -z "$TAG" ]; then
  TAG=$(awk -F'"' '/^version/ {print $2; exit}' rust/Cargo.toml)
  [ -n "$TAG" ] || fail "cannot read version from rust/Cargo.toml; pass TAG=…"
fi
case "$TAG" in
  *[:\ ]*) fail "TAG may not contain ':' or space: $TAG" ;;
esac
say "source $IMAGE  →  $REPO:$TAG (+$TAG_ALSO)"

# --- the checks that matter before something becomes public -----------------
# 1. The runtime stage must not carry state. /data is the volume the gate writes
#    to; a `docker commit` of a live container would bake in setup.json (which
#    holds the master password in `account` mode) and the request ledger.
state=$(docker run --rm --entrypoint sh "$IMAGE" -c \
  'ls -A /data 2>/dev/null | head -20' 2>/dev/null || true)
if [ -n "$state" ]; then
  fail "/data is not empty inside the image:
$state
This is what a committed container looks like. Rebuild with: docker compose build"
fi

# 2. No secret-shaped keys in the image config. Dockerfile ENV is world-readable
#    from `docker inspect` and from every registry page.
leaks=$(docker image inspect "$IMAGE" --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -Ei '^(APPROVE_SECRET|BW_PASSWORD|BW_CLIENTSECRET|UI_PASS|GATE_USER_KEY)=' || true)
if [ -n "$leaks" ]; then
  fail "the image config carries credentials (visible to anyone who pulls it):
$leaks"
fi

# 3. No stray state files anywhere in the filesystem (cheap belt and braces).
stray=$(docker run --rm --entrypoint sh "$IMAGE" -c \
  'find / -xdev \( -name setup.json -o -name "*.jsonl" -o -name ".env" \) 2>/dev/null | head -5' || true)
if [ -n "$stray" ]; then
  fail "state files inside the image:
$stray"
fi

# 4. It must run as a non-root user; publishing a root container is a bad look
#    and requires the volume to be chowned anyway.
uid=$(docker image inspect "$IMAGE" --format '{{.Config.User}}')
[ -n "$uid" ] && [ "$uid" != "0" ] && [ "$uid" != "root" ] || fail "image runs as '${uid:-root}'; set USER in the Dockerfile"

say "checks passed (no /data, no credentials in ENV, no state files, user=$uid)"

for t in "$TAG" "$TAG_ALSO"; do
  if [ "$DRY" = "1" ]; then
    say "would run: docker tag $IMAGE $REPO:$t"
  else
    docker tag "$IMAGE" "$REPO:$t"
  fi
done

if [ "$DRY" = "1" ]; then
  for t in "$TAG" "$TAG_ALSO"; do
    say "would run: docker push $REPO:$t"
  done
  say "dry run: nothing was pushed"
  exit 0
fi

docker push "$REPO:$TAG"
docker push "$REPO:$TAG_ALSO"

digest=$(docker image inspect "$REPO:$TAG" --format '{{range .RepoDigests}}{{println .}}{{end}}' | head -1)
say "pushed $REPO:$TAG and $REPO:$TAG_ALSO"
[ -n "$digest" ] && say "digest: $digest"
say "verify from a clean host: docker run --rm $REPO:$TAG --help"
