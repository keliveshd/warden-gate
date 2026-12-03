"""Minimal OIDC-ish fake for testing the gate's token cache and 80% refresh.

endpoints:
  POST /token       client_credentials -> {access_token, token_type, expires_in}
  POST /introspect  -> {active: true} for any token we issued (prefix tok-)
"""
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

TTL = int(os.environ.get("FAKE_TTL", "100"))
issued = set()
counter = {"n": 0}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _json(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(n).decode() if n else ""
        if self.path.startswith("/token"):
            counter["n"] += 1
            tok = f"tok-{counter['n']}-{int(time.time())}"
            issued.add(tok)
            print(f"token minted {tok}", flush=True)
            return self._json(200, {
                "access_token": tok,
                "token_type": "Bearer",
                "expires_in": TTL,
                "scope": "openid",
            })
        if self.path.startswith("/introspect"):
            tok = ""
            for part in raw.split("&"):
                if part.startswith("token="):
                    tok = part.split("=", 1)[1]
            active = tok in issued
            print(f"introspect {tok!r} -> {active}", flush=True)
            return self._json(200, {"active": active, "sub": "fake"})
        return self._json(404, {"error": "not found", "path": self.path})

    def do_GET(self):
        if self.path.startswith("/count"):
            return self._json(200, {"minted": counter["n"]})
        return self._json(404, {"error": "not found"})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9099
    print(f"fake idp on {port} ttl={TTL}", flush=True)
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
