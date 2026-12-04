import pathlib

main = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\main.rs").read_text(encoding="utf-8")
i = main.find("fn from_env")
seg = main[i:i + 2200]
for ln in seg.splitlines():
    if any(k in ln for k in ("push", "vapid", "debug", "Self {")):
        print(repr(ln))
