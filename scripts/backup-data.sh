#!/usr/bin/env bash
# Snapshot the gate's state directory and prune old archives.
#
#   DATADIR=/vol1/1000/docker/warden-gate/data \
#   BACKUPDIR=/vol1/1000/docker/warden-gate/backups \
#   KEEP=14 ./scripts/backup-data.sh
#
# Why a script and not just tar: the interesting failure is not "no backup",
# it is a directory full of 350 MB source tarballs and no state snapshot at
# all. So this one keeps two families apart and gives each its own budget:
#
#   data-<stamp>.tar.gz   the five files that ARE the gate (devices, ledger,
#                         push subscriptions, setup.json, its .bak copies)
#   src-<stamp>.tar.gz    deploy.sh's source snapshots (large, rebuildable)
#
# Files are added in place, not moved: the gate appends to these JSONL files
# while tar reads them, so a row can be caught mid-write. tar's own warning
# ("file changed as we read it") is the signal; the archive is still usable
# because every JSONL line is independently parseable and the gate drops the
# bad line on open. Snapshot while nothing is being approved if you care.
set -euo pipefail

DATADIR=${DATADIR:-/vol1/1000/docker/warden-gate/data}
BACKUPDIR=${BACKUPDIR:-/vol1/1000/docker/warden-gate/backups}
KEEP=${KEEP:-14}
KEEP_SRC=${KEEP_SRC:-3}

[ -d "$DATADIR" ] || { echo "no such data dir: $DATADIR" >&2; exit 1; }
mkdir -p "$BACKUPDIR"

stamp=$(date +%Y%m%d-%H%M%S)
out="$BACKUPDIR/data-$stamp.tar.gz"
tar czf "$out" -C "$DATADIR" . 2>/dev/null || true
[ -s "$out" ] || { echo "tar wrote nothing: $out" >&2; exit 1; }

prune() { # prune <glob> <keep>
    local glob="$1" keep="$2" n
    n=$(ls -1t "$BACKUPDIR"/$glob 2>/dev/null | wc -l)
    if [ "$n" -gt "$keep" ]; then
        ls -1t "$BACKUPDIR"/$glob | tail -n +$((keep + 1)) | while read -r f; do
            rm -f "$f" && echo "pruned $(basename "$f")"
        done
    fi
}

prune 'data-*.tar.gz' "$KEEP"
prune 'src-*.tar.gz' "$KEEP_SRC"

echo "snapshot: $out ($(du -h "$out" | cut -f1))"
echo "kept: $(ls -1t "$BACKUPDIR"/data-*.tar.gz 2>/dev/null | wc -l) data, $(ls -1t "$BACKUPDIR"/src-*.tar.gz 2>/dev/null | wc -l) src"
echo "dir size: $(du -sh "$BACKUPDIR" | cut -f1)"
