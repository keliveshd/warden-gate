# Security policy

## Device topics are credentials

An ntfy topic name is all an attacker needs to read a notification, so treat
`wg-<name>-<8hex>` as a secret: it is shown once per device in `/ui/devices` and
only over the internal listener. Revoking a device stops the gate from
publishing to it; rotating issues a new topic and invalidates any link someone
may have copied. The QR code contains the same string, so do not screenshot it
into a shared chat.

`decided_by` is attribution, not authentication: it is derived from the device
id embedded in the signed link, so a leaked link still attributes to the device
it was minted for.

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
- secret leakage into logs, the `requests.jsonl` ledger, or notification payloads;
- XSS/CSRF in `/ui` and the approval page.

Out of scope:

- misconfiguration of the reverse proxy or identity provider in front of `/mcp`;
- a compromised Vaultwarden host (the secrets are readable there by definition);
- absence of rate limiting on `/approve` when the deployment adds none.

## Hardening expectations for operators

The gate assumes a trusted network edge. If you publish `/mcp` to the internet
without an authenticating proxy, you have removed the primary control. See
[docs/security-model.md](docs/security-model.md).
