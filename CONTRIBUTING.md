# Contributing

Thanks for looking. This project is small on purpose: one file for the server, one
compose file, one nginx snippet. Keep it that way if you can.

## Setup

```bash
git clone https://github.com/keliveshd/warden-gate.git
cd warden-gate
python3 -m venv .venv && . .venv/bin/activate
pip install -r broker/requirements-dev.txt
python -m unittest discover -s tests -v
```

Docker path:

```bash
cp .env.example .env      # fill in the two uuids and a UI_PASS
docker compose build && docker compose up -d
curl -s localhost:3200/healthz | jq
```

## What a good change looks like

- **One concern per PR.** Bug fix, feature, docs — separate.
- **Tests for behaviour, not for coverage.** The valuable tests here are the state
  machine and the signature checks; both are pure functions in `broker/app.py`.
- **No new runtime dependencies** without a paragraph in the PR explaining why the
  stdlib is not enough. `pywebpush` is the only heavy one, and it is optional at
  runtime (push silently degrades).
- **No secrets in fixtures.** Use `00000000-0000-0000-0000-000000000001` style ids
  and `broker.example.com` style hosts. The CI greps for this.
- **Error messages in English**, UI copy may be any language but keep it in the
  templates rather than scattered through handlers.

## Coding rules

- Python 3.11+, `from __future__ import annotations`, type hints on new functions.
- `ruff check` and `ruff format` must pass (`broker/app.py` is excluded from lint
  because it is a single-file server with long HTML templates).
- Handlers stay thin: parse → call a helper → render.
- Anything that touches the upstream must be wrapped so that a network failure
  becomes a tool error, never a 500 without a body.

## Commit messages

Conventional-ish, imperative, scoped:

```
fix(approve): refuse decisions on non-pending requests
feat(push): prune subscriptions on 410
docs(deploy): document nginx njs import
```

## Reporting security issues

Do not open a public issue. See [SECURITY.md](../SECURITY.md).

## Adding a tool

1. Add the schema to the `tools/list` handler.
2. Add the branch in `run_tool`.
3. Add a test that covers the *refusal* path as well as the happy path.
4. Document it in [docs/api.md](../docs/api.md).

Tools that delete, move, or reveal the personal vault are out of scope by design —
see the README.
