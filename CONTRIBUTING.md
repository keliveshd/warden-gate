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
cp .env.example .env      # fill in BW_HOST and the two uuids; the wizard asks the rest
docker compose build && docker compose up -d
curl -s localhost:3200/healthz | jq
```

## What a good change looks like

- **One concern per PR.** Bug fix, feature, docs — separate.
- **Tests for behaviour, not for coverage.** The valuable tests are the crypto
  round-trips, the ledger state machine and the signature checks — all pure
  functions, all covered by `cargo test` without a network.
- **No new runtime dependencies** without a paragraph in the PR explaining why the
  existing set is not enough. The binary must keep building without a C toolchain
  (that is why the TLS stack is `native-tls`, not `rustls`).
- **No secrets in fixtures.** Use `00000000-0000-0000-0000-000000000001` style ids
  and `warden-gate.example.com` style hosts. The CI greps for this.
- **Error messages in English**, UI copy may be any language but keep it in the
  templates rather than scattered through handlers.

## Coding rules

- Rust 2021, `cargo fmt` and `cargo clippy --all-targets -- -D warnings` must pass.
- `cargo test` must pass offline; anything needing a vault belongs in a manual note,
  not in the suite.
- Handlers stay thin: parse → call a helper → render.
- Anything that touches the vault must be wrapped so that a network failure becomes
  a tool error, never a 500 without a body.
- `unsafe` is not used anywhere and PRs adding it will be asked to justify it.

The historical Python implementation lives in `legacy/python-broker/` and is still
linted and tested separately; behaviour changes belong in the Rust server.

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
