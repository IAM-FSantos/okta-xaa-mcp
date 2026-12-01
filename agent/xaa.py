"""Cross App Access, client side.

Step 2: ID token -> ID-JAG          (RFC 8693 token exchange at Okta's org authorization server)
Step 3: ID-JAG   -> access token    (RFC 7523 JWT bearer grant at the resource's authorization server)
"""

from __future__ import annotations

import time
import uuid
from pathlib import Path

import httpx
import jwt

from common.config import PROJECT_ROOT, Settings
from common.keys import key_id, load_private_key

TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token"
ID_JAG_TYPE = "urn:ietf:params:oauth:token-type:id-jag"
CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class XaaError(RuntimeError):
    def __init__(self, step: str, response: httpx.Response):
        try:
            body = response.json()
            detail = f"{body.get('error')}: {body.get('error_description')}"
        except ValueError:
            detail = response.text
        super().__init__(f"{step} failed ({response.status_code}) {detail}")
        self.response = response


def _client_assertion(settings: Settings) -> str:
    """private_key_jwt: the agent proves its identity to Okta with a signed JWT, not a shared secret."""
    key_path = Path(settings.okta_agent_private_key_path)
    if not key_path.is_absolute():
        key_path = PROJECT_ROOT / key_path
    key = load_private_key(key_path)
    now = int(time.time())
    claims = {
        "iss": settings.okta_agent_client_id,
        "sub": settings.okta_agent_client_id,
        "aud": settings.okta_token_endpoint,
        "iat": now,
        "exp": now + 300,
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": settings.okta_agent_key_id or key_id(key)})


def request_id_jag(settings: Settings, id_token: str, *, audience: str, resource: str, scopes: list[str]) -> str:
    """Ask Okta for an ID-JAG. Okta checks the admin-defined resource connection before issuing it."""
    response = httpx.post(
        settings.okta_token_endpoint,
        data={
            "grant_type": TOKEN_EXCHANGE_GRANT,
            "requested_token_type": ID_JAG_TYPE,
            "subject_token": id_token,
            "subject_token_type": ID_TOKEN_TYPE,
            "audience": audience,  # the resource authorization server's issuer
            "resource": resource,  # the MCP server
            "scope": " ".join(scopes),
            "client_assertion_type": CLIENT_ASSERTION_TYPE,
            "client_assertion": _client_assertion(settings),
        },
        timeout=30,
    )
    if response.status_code != 200:
        raise XaaError("Token exchange at Okta (ID token -> ID-JAG)", response)
    body = response.json()
    if body.get("issued_token_type") != ID_JAG_TYPE:
        raise RuntimeError(f"Okta returned an unexpected token type: {body.get('issued_token_type')}")
    return body["access_token"]  # the ID-JAG travels in the access_token field, token_type N_A


def redeem_id_jag(settings: Settings, id_jag: str, *, token_endpoint: str) -> dict:
    """Present the ID-JAG to the resource authorization server and get an MCP access token."""
    response = httpx.post(
        token_endpoint,
        data={"grant_type": JWT_BEARER_GRANT, "assertion": id_jag},
        auth=(settings.resource_as_client_id, settings.resource_as_client_secret),
        timeout=30,
    )
    if response.status_code != 200:
        raise XaaError("JWT bearer grant at the resource AS (ID-JAG -> access token)", response)
    return response.json()
