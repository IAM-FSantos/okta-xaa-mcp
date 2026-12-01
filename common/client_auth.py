"""private_key_jwt client authentication (RFC 7523 section 2.2): the client proves its identity to
Okta with a short-lived JWT signed by its private key instead of a shared secret."""

from __future__ import annotations

import time
import uuid
from pathlib import Path

import jwt

from common.config import PROJECT_ROOT
from common.keys import key_id, load_private_key

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


def _resolve(path: str) -> Path:
    p = Path(path)
    return p if p.is_absolute() else PROJECT_ROOT / p


def client_assertion_params(client_id: str, token_endpoint: str, key_path: str, kid: str = "") -> dict[str, str]:
    """Form parameters that authenticate `client_id` at `token_endpoint`."""
    key = load_private_key(_resolve(key_path))
    now = int(time.time())
    claims = {
        "iss": client_id,
        "sub": client_id,
        "aud": token_endpoint,
        "iat": now,
        "exp": now + 300,
        "jti": str(uuid.uuid4()),
    }
    assertion = jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid or key_id(key)})
    return {
        "client_id": client_id,
        "client_assertion_type": CLIENT_ASSERTION_TYPE,
        "client_assertion": assertion,
    }
