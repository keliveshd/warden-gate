import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\ntfy.rs")
s = p.read_text(encoding="utf-8")
old = '            "priority": "high",'
assert s.count(old) == 1
# ntfy's JSON endpoint only accepts an integer priority; the string form
# ("high", "urgent") is header-only and yields 40024 invalid JSON.
s = s.replace(old, '            "priority": 4,', 1)
p.write_text(s, encoding="utf-8")
print("priority fixed")
