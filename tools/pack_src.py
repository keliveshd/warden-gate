import pathlib
import tarfile

root = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate")
rust = root / "rust"
out = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\tmp\wg-src.tar.gz")
out.parent.mkdir(parents=True, exist_ok=True)

members = []
for rel in ["Cargo.toml", "Cargo.lock", "Dockerfile", ".dockerignore"]:
    members.append(rust / rel)
members += sorted((rust / "src").glob("*.rs"))
# The console assets are include_str!-ed, so they must ship with the source.
members += sorted((rust / "static").glob("*"))

with tarfile.open(out, "w:gz") as tar:
    for m in members:
        tar.add(m, arcname=f"rust/{m.relative_to(rust).as_posix()}")
print(out, out.stat().st_size, len(members))
