"""Push the working tree to GitHub through the REST API.

`github.com:443` (the git data host) is unreachable from this machine while
`api.github.com` answers, so a commit is assembled from blobs/tree/commit and
the branch ref is fast-forwarded. The diff is computed against the *remote*
tree, not against local history, so API-pushed commits (whose shas differ from
the local objects) do not confuse it.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

API = "https://api.github.com"
REPO = os.environ["GH_REPO"]
TOKEN = os.environ["GH_TOKEN"]
BRANCH = os.environ.get("GH_BRANCH", "main")
ROOT = os.environ.get("GH_ROOT", os.getcwd())


def call(method: str, path: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        f"{API}/repos/{REPO}{path}",
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path} -> {e.code}: {e.read().decode()[:400]}")


def git(*args: str, binary: bool = False):
    out = subprocess.check_output(["git", *args], cwd=ROOT)
    return out if binary else out.decode().strip()


BINARY_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".zip", ".gz", ".woff", ".woff2", ".pdf",
)


def normalized(path: str, raw: bytes) -> bytes:
    """Match what git stores: text files are committed with LF endings."""
    if path.endswith(BINARY_SUFFIXES) or b"\x00" in raw:
        return raw
    return raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def blob_hash(data: bytes) -> str:
    out = subprocess.run(
        ["git", "hash-object", "--stdin"],
        cwd=ROOT,
        input=data,
        capture_output=True,
        check=True,
    )
    return out.stdout.decode().strip()


head = call("GET", f"/git/ref/heads/{BRANCH}")["object"]["sha"]
remote_tree = call("GET", f"/git/commits/{head}")["tree"]["sha"]
remote_files = {}
for entry in call("GET", f"/git/trees/{remote_tree}?recursive=1").get("tree", []):
    if entry["type"] == "blob":
        remote_files[entry["path"]] = entry

tracked = [p for p in git("ls-files").splitlines() if p.strip()]
local_files = set(tracked)

entries = []
for path in tracked:
    full = os.path.join(ROOT, path)
    if not os.path.exists(full):
        continue
    with open(full, "rb") as fh:
        raw = normalized(path, fh.read())
    sha = blob_hash(raw)
    remote = remote_files.get(path)
    if remote and remote["sha"] == sha:
        continue
    blob = call("POST", "/git/blobs", {"content": base64.b64encode(raw).decode(), "encoding": "base64"})
    mode = "100755" if os.access(full, os.X_OK) and not path.endswith((".md", ".yml", ".toml")) else "100644"
    entries.append({"path": path, "mode": mode, "type": "blob", "sha": blob["sha"]})
    print(f"  {'add' if remote is None else 'mod'} {path} ({len(raw)} bytes)")

for path in remote_files:
    if path not in local_files:
        entries.append({"path": path, "mode": "100644", "type": "blob", "sha": None})
        print(f"  del {path}")

if not entries:
    sys.exit("nothing to push: the working tree already matches the remote")

message = git("log", "-1", "--format=%B")
tree = call("POST", "/git/trees", {"base_tree": remote_tree, "tree": entries})
commit = call("POST", "/git/commits", {"message": message, "tree": tree["sha"], "parents": [head]})
call("PATCH", f"/git/refs/heads/{BRANCH}", {"sha": commit["sha"], "force": False})
print(f"pushed {commit['sha'][:7]} via api ({len(entries)} path(s))")
