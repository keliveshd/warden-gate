#!/usr/bin/env python3
"""Generate a VAPID key pair for Web Push and print .env lines.

Output:
    VAPID_PUBLIC_KEY=<base64url of the uncompressed P-256 point>
    VAPID_PRIVATE_KEY=<base64 of the PEM encoded private key>

Keep the output private: whoever holds the private key can push notifications
to every subscribed device (they still cannot read vault data).
"""
from __future__ import annotations

import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def main() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub = key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    print(f"VAPID_PUBLIC_KEY={b64u(pub)}")
    print(f"VAPID_PRIVATE_KEY={base64.b64encode(pem).decode()}")


if __name__ == "__main__":
    main()
