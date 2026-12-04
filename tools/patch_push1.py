import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\Cargo.toml")
s = p.read_text(encoding="utf-8")
if "p256" not in s:
    add = 'p256 = { version = "0.13", features = ["ecdsa", "ecdh"] }\naes-gcm = "0.10"\n'
    s = s.replace('rand = "0.8"\n', 'rand = "0.8"\n' + add)
    p.write_text(s, encoding="utf-8")
    print("deps added")

q = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\push.rs")
t = q.read_text(encoding="utf-8")
start = t.index("/// Inverse of [`encrypt`]")
end = t.index("#[cfg(test)]\nfn decrypt_with_auth")
t = t[:start] + t[end:]
q.write_text(t, encoding="utf-8")
print("dead decrypt removed")
