"""A stand-in for Okta in tests: signs ID-JAGs with a local key and serves its JWKS over HTTP."""

from __future__ import annotations

import http.server
import json
import threading
import time
import uuid

import jwt

from common.keys import generate_rsa_key, key_id, public_jwk

FAKE_IDP_ISSUER = "https://fake-idp.example.com"


class FakeIdp:
    def __init__(self):
        self.key = generate_rsa_key()
        self.kid = key_id(self.key)
        body = json.dumps({"keys": [public_jwk(self.key, self.kid)]}).encode()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    @property
    def jwks_uri(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}/keys"

    def close(self) -> None:
        self._server.shutdown()

    def id_jag(self, *, aud: str, client_id: str, resource: str, scope: str, typ: str = "oauth-id-jag+jwt",
               iss: str = FAKE_IDP_ISSUER, ttl: int = 300, key=None, act: dict | None = None) -> str:
        now = int(time.time())
        claims = {
            "iss": iss,
            "sub": "00u-test-user",
            "aud": aud,
            "client_id": client_id,
            "resource": resource,
            "scope": scope,
            "email": "test.user@example.com",
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + ttl,
        }
        if act is not None:
            claims["act"] = act
        return jwt.encode(claims, key or self.key, algorithm="RS256", headers={"kid": self.kid, "typ": typ})
