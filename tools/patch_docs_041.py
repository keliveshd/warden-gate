import pathlib

root = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate")

# 1. CHANGELOG: record the fix under a new 0.4.1 section.
ch = root / "CHANGELOG.md"
s = ch.read_text(encoding="utf-8")
anchor = "## [0.4.0] — 2026-12-03"
entry = """## [0.4.1] — 2026-12-04

### Fixed
- Single-listener mode (`GATE_INTERNAL_PORT=0`) panicked on startup with
  `Overlapping method route`: `/healthz`, `/approve` and the PWA files were
  registered on both the public and the internal router, and the two routers are
  merged when only one port is used. The shared paths are now registered once,
  and the split/merged choice is explicit in `public_router`/`internal_router`.

"""
assert s.count(anchor) == 1
ch.write_text(s.replace(anchor, entry + anchor), encoding="utf-8")

# 2. Docs: add the failure mode to troubleshooting.
tr = root / "docs" / "troubleshooting.md"
s = tr.read_text(encoding="utf-8")
section = """
## The container exits with code 139 right after start

`docker logs` ends with:

```
Overlapping method route. Handler for `GET /manifest.webmanifest` already exists
thread 'main' panicked at axum-0.7.9/src/routing/path_router.rs:70
```

With `GATE_INTERNAL_PORT=0` both surfaces are merged into one router, so every
path may only be registered once. Before 0.4.1 `/healthz`, `/approve` and the PWA
files were registered on both, which panicked at startup — and because the
release profile uses `panic = "abort"`, the container died with 139 instead of a
readable backtrace.

If you touch the routers, keep `internal_router(st, standalone)` with
`standalone = false` whenever the two are merged.
"""
if "Overlapping method route" not in s:
    tr.write_text(s.rstrip() + "\n" + section, encoding="utf-8")

# 3. Version bump.
car = root / "rust" / "Cargo.toml"
s = car.read_text(encoding="utf-8")
assert 'version = "0.4.0"' in s
car.write_text(s.replace('version = "0.4.0"', 'version = "0.4.1"', 1), encoding="utf-8")
print("changelog, troubleshooting and version updated")