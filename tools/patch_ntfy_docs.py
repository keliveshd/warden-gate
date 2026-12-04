import pathlib

root = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate")

env = root / ".env.example"
s = env.read_text(encoding="utf-8")
old = "VAPID_PRIVATE_KEY=\n"
assert s.count("PUSH_SUBS_FILE=/data/push_subs.jsonl") == 1
s = s.replace(
    "PUSH_SUBS_FILE=/data/push_subs.jsonl\n",
    "PUSH_SUBS_FILE=/data/push_subs.jsonl\n"
    "# ntfy approval channel - works with no VPN: the phone talks to a public ntfy\n"
    "# server (ntfy.sh or your own) and taps through to the signed /approve link.\n"
    "# Leave NTFY_TOPIC empty to disable.\n"
    "NTFY_URL=https://ntfy.sh\n"
    "NTFY_TOPIC=\n"
    "NTFY_TOKEN=\n",
    1,
)
env.write_text(s, encoding="utf-8")

doc = root / "docs/rust-server.md"
t = doc.read_text(encoding="utf-8")
anchor = "| `PUSH_SUBS_FILE` | `/data/push_subs.jsonl` | subscription store (append-only, prunes 404/410) |\n"
assert t.count(anchor) == 1
t = t.replace(
    anchor,
    anchor
    + "| `NTFY_URL` | `https://ntfy.sh` | ntfy server base; self-hosted works too |\n"
    "| `NTFY_TOPIC` | – | ntfy topic name; empty disables the channel |\n"
    "| `NTFY_TOKEN` | – | optional bearer token for `NTFY_TOKEN_AUTH` topics |\n",
    1,
)
doc.write_text(t, encoding="utf-8")
print("env + docs patched")
