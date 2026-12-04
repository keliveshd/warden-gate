import pathlib

root = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate")
for rel in ("README.md", "README.zh-CN.md"):
    t = (root / rel).read_text(encoding="utf-8")
    print(f"===== {rel} {len(t)}B =====")
    for i, ln in enumerate(t.splitlines()):
        if any(k in ln.lower() for k in ("push", "ntfy", "approve", "notification", "通知", "审批")):
            print(i, ln[:160])
