"""Unit tests for the approval state machine, link signing and HTTP surface.

Run with:  python -m unittest discover -s tests -v      (no third-party deps)
       or:  pytest -q
"""

from __future__ import annotations

import base64
import json
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs

import conftest  # noqa: F401  - sets the environment before app is imported
import app as broker


class SigningTests(unittest.TestCase):
    def test_roundtrip(self) -> None:
        signed = broker.sign_approve("abc123", "once")
        qs = parse_qs(signed["query"])
        self.assertTrue(
            broker.verify_approve("abc123", "once", qs["exp"][0], qs["sig"][0]),
            "freshly signed approval must verify",
        )
        self.assertTrue(signed["url"].startswith("https://broker.test/approve?"))

    def test_tampered_mode_is_rejected(self) -> None:
        signed = broker.sign_approve("abc123", "once")
        qs = parse_qs(signed["query"])
        # same signature, escalated mode
        self.assertFalse(broker.verify_approve("abc123", "clone", qs["exp"][0], qs["sig"][0]))

    def test_tampered_rid_is_rejected(self) -> None:
        signed = broker.sign_approve("abc123", "once")
        qs = parse_qs(signed["query"])
        self.assertFalse(broker.verify_approve("abc124", "once", qs["exp"][0], qs["sig"][0]))

    def test_expired_link_is_rejected(self) -> None:
        signed = broker.sign_approve("abc123", "once", ttl=-5)
        qs = parse_qs(signed["query"])
        self.assertFalse(broker.verify_approve("abc123", "once", qs["exp"][0], qs["sig"][0]))

    def test_garbage_signature_is_rejected(self) -> None:
        self.assertFalse(broker.verify_approve("abc123", "once", "not-a-number", "x"))
        self.assertFalse(broker.verify_approve("abc123", "once", str(time.time() + 60), ""))


class DecisionTests(unittest.TestCase):
    def setUp(self) -> None:
        broker.init_db()

    def _request(self, term: str = "test-item") -> dict:
        return broker.new_request(
            term=term, reason="unit test", item_id="item-1", item_name=term, agent="tests"
        )

    def test_approve_once_then_redeemable_state(self) -> None:
        req = self._request("db-root")
        ok, msg = broker.decide(req["id"], "once")
        self.assertTrue(ok, msg)
        after = broker.get_request(req["id"])
        self.assertEqual(after["status"], "approved_once")
        self.assertEqual(after["mode"], "once")
        self.assertGreater(after["expires_at"], int(time.time()))

    def test_second_decision_is_refused(self) -> None:
        req = self._request("db-root")
        self.assertTrue(broker.decide(req["id"], "once")[0])
        ok, msg = broker.decide(req["id"], "deny")
        self.assertFalse(ok)
        self.assertIn("approved_once", msg)
        self.assertEqual(broker.get_request(req["id"])["status"], "approved_once")

    def test_deny(self) -> None:
        req = self._request()
        ok, _ = broker.decide(req["id"], "deny")
        self.assertTrue(ok)
        self.assertEqual(broker.get_request(req["id"])["status"], "denied")

    def test_unknown_mode_and_unknown_request(self) -> None:
        req = self._request()
        ok, msg = broker.decide(req["id"], "sudo")
        self.assertFalse(ok)
        self.assertIn("未知", msg)
        ok, msg = broker.decide("does-not-exist", "once")
        self.assertFalse(ok)
        self.assertIn("不存在", msg)

    def test_once_grant_expires(self) -> None:
        req = self._request("expiring")
        broker.decide(req["id"], "once")
        # rewind the grant window
        with broker.db() as conn:
            conn.execute(
                "UPDATE requests SET expires_at=? WHERE id=?", (int(time.time()) - 1, req["id"])
            )
            conn.commit()
        self.assertEqual(broker.get_request(req["id"])["status"], "expired")

    def test_used_grant_cannot_be_redecided(self) -> None:
        req = self._request("used")
        broker.decide(req["id"], "once")
        broker.mark_used(req["id"])
        self.assertFalse(broker.decide(req["id"], "once")[0])
        self.assertEqual(broker.get_request(req["id"])["status"], "used")


class HttpSurfaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        broker.init_db()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), broker.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _get(self, path: str, headers: dict | None = None) -> tuple[int, bytes]:
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def test_healthz(self) -> None:
        code, body = self._get("/healthz")
        self.assertEqual(code, 200)
        payload = json.loads(body)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["org"], broker.ORG_ID)
        self.assertIn("push", payload)
        self.assertFalse(payload["ntfy"])

    def test_manifest_and_service_worker(self) -> None:
        code, body = self._get("/manifest.webmanifest")
        self.assertEqual(code, 200)
        manifest = json.loads(body)
        self.assertEqual(manifest["start_url"], "/ui")
        self.assertEqual(manifest["display"], "standalone")
        code, body = self._get("/sw.js")
        self.assertEqual(code, 200)
        self.assertIn(b"addEventListener", body)

    def test_ui_requires_basic_auth(self) -> None:
        code, _ = self._get("/ui")
        self.assertEqual(code, 401)
        token = base64.b64encode(b"owner:test-ui-pass").decode()
        code, body = self._get("/ui", {"Authorization": f"Basic {token}"})
        self.assertEqual(code, 200)
        self.assertIn("审批".encode(), body)

    def test_approve_link_flow(self) -> None:
        req = broker.new_request("link-flow", "unit", "item-9", "link-flow", "tests")
        signed = broker.sign_approve(req["id"], "once")
        code, _ = self._get("/approve?" + signed["query"])
        self.assertEqual(code, 200)
        self.assertEqual(broker.get_request(req["id"])["status"], "approved_once")
        # replay
        code, _ = self._get("/approve?" + signed["query"])
        self.assertEqual(code, 409)

    def test_approve_rejects_bad_signature(self) -> None:
        code, _ = self._get("/approve?rid=abc&mode=once&exp=99999999999&sig=deadbeef")
        self.assertEqual(code, 403)
