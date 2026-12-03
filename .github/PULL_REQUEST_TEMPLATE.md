## What changed

<!-- one paragraph, what and why -->

## Area

- [ ] broker core (MCP tools, state machine)
- [ ] approval links / signing
- [ ] owner console / PWA / push
- [ ] deployment (docker, nginx, env)
- [ ] docs

## Checklist

- [ ] `python -m unittest discover -s tests -v` passes
- [ ] `ruff check broker tests` passes
- [ ] New behaviour is documented in `docs/`
- [ ] No secrets, real hostnames or vault item names in the diff
- [ ] If the schema changed, `CHANGELOG.md` mentions the migration

## How it was tested

<!-- commands, and for UI/push work: which device and browser -->
