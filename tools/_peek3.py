import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\main.rs")
s = p.read_text(encoding="utf-8")
i = s.find("fn healthz_internal")
if i < 0:
    i = s.find("fn healthz")
print(s[i:i + 1600])
