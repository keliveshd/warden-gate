import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\main.rs")
s = p.read_text(encoding="utf-8")
old = '        "push": { "enabled": st.push.enabled(), "subs": st.push.count() },\n    }))'
new = ('        "push": { "enabled": st.push.enabled(), "subs": st.push.count() },\n'
       '        "ntfy": { "enabled": st.ntfy.enabled(), "topic": st.ntfy.topic },\n'
       '    }))')
assert s.count(old) == 1
s = s.replace(old, new)
p.write_text(s, encoding="utf-8")
print("healthz patched")
