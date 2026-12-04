import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\CHANGELOG.md")
s = p.read_text(encoding="utf-8")
print(s[:1200])
