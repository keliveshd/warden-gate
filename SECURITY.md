# Security policy

## Reporting a vulnerability

Open a private security advisory on GitHub
(*Security → Advisories → Report a vulnerability*) or email the maintainer listed
in `pyproject.toml`. Please do not file a public issue.

Include: affected version/commit, a reproduction (curl commands are ideal), and the
impact you believe it has. Expect an acknowledgement within a few days.

## Supported versions

Pre-1.0: only the latest tag receives fixes.

## Scope

In scope:

- the approval signature scheme (`/approve`) and grant state machine;
- authentication/authorisation mistakes that let an agent read items outside the
  configured collection without an owner decision;
- secret leakage into logs, the SQLite database, or notification payloads;
- XSS/CSRF in `/ui` and the approval page.

Out of scope:

- misconfiguration of the reverse proxy or identity provider in front of `/mcp`;
- a compromised `warden-mcp` / Vaultwarden host (the secrets are readable there by
  definition);
- absence of rate limiting on `/approve` when the deployment adds none.

## Hardening expectations for operators

The broker assumes a trusted network edge. If you publish `/mcp` to the internet
without an authenticating proxy, you have removed the primary control. See
[docs/security-model.md](docs/security-model.md).
