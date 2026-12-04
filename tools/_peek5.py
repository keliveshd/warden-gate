import pathlib

root = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate")
for rel in [".env.example", "rust/.env.example", "docs/rust-server.md"]:
    p = root / rel
    if not p.exists():
        print("MISSING", rel)
        continue
    t = p.read_text(encoding="utf-8")
    print(f"===== {rel} ({len(t)}B) =====")
    for i, ln in enumerate(t.splitlines()):
        if any(k in ln for k in ("PUSH", "VAPID", "GATE_TLS", "INTERNAL")):
            print(i, repr(ln))
