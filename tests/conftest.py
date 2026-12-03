"""Test bootstrap: the broker reads its configuration at import time.

`ORG_ID` and `COLLECTION_ID` are mandatory, so they are injected here before
`app` is imported by any test module. The database lives in a temporary
directory and never touches a real deployment.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BROKER = ROOT / "broker"

_TMP = Path(tempfile.mkdtemp(prefix="vault-broker-tests-"))

os.environ.setdefault("ORG_ID", "00000000-0000-0000-0000-000000000001")
os.environ.setdefault("COLLECTION_ID", "00000000-0000-0000-0000-000000000002")
os.environ.setdefault("BROKER_DB", str(_TMP / "broker.db"))
os.environ.setdefault("UI_PASS", "test-ui-pass")
os.environ.setdefault("APPROVE_SECRET", "test-approve-secret")
os.environ.setdefault("APPROVE_TTL_SECONDS", "600")
os.environ.setdefault("ONCE_TTL_SECONDS", "600")
os.environ.setdefault("PUBLIC_BASE", "https://broker.test")
os.environ.setdefault("UPSTREAM_URL", "http://127.0.0.1:59999/sse")
# keep push / ntfy inert
os.environ.pop("NTFY_URL", None)
os.environ.pop("NTFY_TOPIC", None)
os.environ.pop("VAPID_PRIVATE_KEY", None)

if str(BROKER) not in sys.path:
    sys.path.insert(0, str(BROKER))
