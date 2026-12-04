import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\CHANGELOG.md")
s = p.read_text(encoding="utf-8")

anchor = "## [Unreleased]\n\n### Changed\n"
assert s.count(anchor) == 1
s = s.replace(
    anchor,
    "## [Unreleased]\n\n### Added\n"
    "- **ntfy approval channel** (`NTFY_URL` / `NTFY_TOPIC` / `NTFY_TOKEN`). The gate\n"
    "  publishes each pending request to an ntfy topic; the phone receives it over\n"
    "  cellular with no VPN, and the notification's three buttons (Use once / Clone /\n"
    "  Deny) are the usual signed, single-use `/approve` links. This is the first\n"
    "  notification path that needs neither an installed PWA nor inbound\n"
    "  reachability of the console.\n"
    "- `/healthz` reports `ntfy: {enabled, topic}` next to `push`.\n\n"
    "### Changed\n",
    1,
)
p.write_text(s, encoding="utf-8")
print("changelog updated")
