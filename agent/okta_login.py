"""Step 1: the user signs in to the agent through Okta (OIDC Authorization Code + PKCE).

The result we care about is the user's ID token. It is the identity assertion the agent later
exchanges for an ID-JAG.
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import secrets
import threading
import urllib.parse
import webbrowser

import httpx
import jwt

from common.client_auth import client_assertion_params
from common.config import Settings
from common.tls import client_ssl_context


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _wait_for_callback(redirect_uri: str, timeout: float = 180) -> dict[str, str]:
    parsed = urllib.parse.urlparse(redirect_uri)
    result: dict[str, str] = {}
    done = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            url = urllib.parse.urlparse(self.path)
            if url.path != parsed.path:
                self.send_response(404)
                self.end_headers()
                return
            result.update({k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()})
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<h3>Signed in. You can close this tab and return to the terminal.</h3>")
            done.set()

        def log_message(self, *args):  # keep the console clean
            pass

    server = http.server.HTTPServer((parsed.hostname or "localhost", parsed.port or 80), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        if not done.wait(timeout):
            raise TimeoutError("Timed out waiting for the Okta sign-in callback")
    finally:
        server.shutdown()
    return result


def sign_in(settings: Settings) -> str:
    """Open the browser for Okta sign-in and return a verified ID token."""
    verifier, challenge = _pkce_pair()
    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)

    params = {
        "client_id": settings.okta_app_client_id,
        "response_type": "code",
        "scope": "openid profile email",
        "redirect_uri": settings.agent_redirect_uri,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    url = f"{settings.okta_authorize_endpoint}?{urllib.parse.urlencode(params)}"
    print("  Opening your browser for Okta sign-in...")
    webbrowser.open(url)

    callback = _wait_for_callback(settings.agent_redirect_uri)
    if "error" in callback:
        raise RuntimeError(f"Okta sign-in failed: {callback['error']}: {callback.get('error_description')}")
    if not secrets.compare_digest(callback.get("state", ""), state):
        raise RuntimeError("State mismatch: possible CSRF, aborting")

    data = {
        "grant_type": "authorization_code",
        "code": callback["code"],
        "redirect_uri": settings.agent_redirect_uri,
        "code_verifier": verifier,
    }
    if settings.okta_app_client_secret:
        data.update(client_id=settings.okta_app_client_id, client_secret=settings.okta_app_client_secret)
    else:
        # "JWT (JSON Web Token) assertion" in Okta = private_key_jwt
        data.update(
            client_assertion_params(
                settings.okta_app_client_id,
                settings.okta_token_endpoint,
                settings.okta_app_private_key_path,
                settings.okta_app_key_id,
            )
        )
    response = httpx.post(
        settings.okta_token_endpoint, data=data, timeout=30, verify=client_ssl_context(settings)
    )
    if response.status_code != 200:
        raise RuntimeError(f"Okta code exchange failed ({response.status_code}): {response.text}")
    id_token = response.json()["id_token"]

    # Verify the ID token before using it as an identity assertion.
    keys = jwt.PyJWKClient(f"{settings.okta_domain}/oauth2/v1/keys", ssl_context=client_ssl_context(settings))
    claims = jwt.decode(
        id_token,
        keys.get_signing_key_from_jwt(id_token).key,
        algorithms=["RS256"],
        audience=settings.okta_app_client_id,
        issuer=settings.okta_domain,
    )
    if claims.get("nonce") != nonce:
        raise RuntimeError("Nonce mismatch in ID token")
    return id_token
