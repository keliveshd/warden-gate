import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\tools\api_push.py")
s = p.read_text(encoding="utf-8")

old = '''remote = call("GET", f"/git/ref/heads/{BRANCH}")["object"]["sha"]
local = git("rev-parse", "HEAD")
if remote == local:
    sys.exit("remote already at HEAD")

base = git("merge-base", remote, local)
if base != remote:
    sys.exit(f"not a fast-forward: remote {remote[:7]} is not an ancestor of {local[:7]}")

changed = [l for l in git("diff", "--name-status", f"{remote}..{local}").splitlines() if l.strip()]
message = git("log", "-1", "--format=%B", local).strip()
print(f"remote {remote[:7]} -> local {local[:7]}, {len(changed)} path(s)")'''

new = '''remote = call("GET", f"/git/ref/heads/{BRANCH}")["object"]["sha"]
local = git("rev-parse", "HEAD")

# Commits pushed through the API get a different sha than the local object
# (GitHub stamps its own committer), so remember the base we last synced and
# diff the working tree against that instead of trusting the local ancestry.
marker = os.path.join(ROOT, ".git", "api_push_sha")
base = remote
if os.path.exists(marker):
    with open(marker, encoding="utf-8") as fh:
        stored = fh.read().strip()
    if len(stored) == 40:
        base = stored

if remote == local:
    sys.exit("remote already at HEAD")

changed = [l for l in git("diff", "--name-status", f"{base}..{local}").splitlines() if l.strip()]
if not changed:
    sys.exit(f"nothing to push: {base[:7]} and {local[:7]} have identical content")
message = git("log", "-1", "--format=%B", local).strip()
print(f"remote {remote[:7]} (base {base[:7]}) -> local {local[:7]}, {len(changed)} path(s)")'''

assert s.count(old) == 1
s = s.replace(old, new)

old_tail = '''call("PATCH", f"/git/refs/heads/{BRANCH}", {"sha": commit["sha"], "force": False})
print(f"pushed {commit['sha'][:7]} via api")'''
new_tail = '''call("PATCH", f"/git/refs/heads/{BRANCH}", {"sha": commit["sha"], "force": False})
with open(marker, "w", encoding="utf-8") as fh:
    fh.write(commit["sha"])
print(f"pushed {commit['sha'][:7]} via api")'''
assert s.count(old_tail) == 1
s = s.replace(old_tail, new_tail)
p.write_text(s, encoding="utf-8")
print("api_push uses a sync marker now")