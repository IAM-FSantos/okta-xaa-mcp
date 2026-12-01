"""Validation of an Identity Assertion JWT Authorization Grant (ID-JAG).

This is the heart of Cross App Access on the resource side. An ID-JAG is a short-lived JWT that
Okta (the enterprise IdP) issues to an AI agent after the admin-defined policy allowed it. The
resource authorization server must check ALL of the following before it issues an access token:

  1. typ header is "oauth-id-jag+jwt"         -> it is an ID-JAG, not an ID token or access token
  2. signature verifies against the IdP JWKS  -> it really came from our trusted Okta org
  3. iss is the trusted IdP issuer            -> not some other IdP
  4. aud is THIS authorization server         -> not a grant minted for another app
  5. exp / iat are valid                      -> short-lived, not replayed days later
  6. client_id equals the authenticated client -> the agent presenting it is the agent it was issued to
  7. resource (if present) is our MCP server  -> scoped to this resource
  8. scope is reduced to what we allow         -> the resource keeps the final say

Reference: draft-ietf-oauth-identity-assertion-authz-grant (IETF OAuth WG).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

import jwt

ID_JAG_TYP = "oauth-id-jag+jwt"
ALLOWED_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384"]


class IdJagError(Exception):
    """An OAuth error to return from the token endpoint."""

    def __init__(self, error: str, description: str, status_code: int = 400):
        super().__init__(description)
        self.error = error
        self.description = description
        self.status_code = status_code


class SigningKeySource(Protocol):
    def get_signing_key_from_jwt(self, token: str) -> Any: ...


@dataclass(frozen=True)
class ValidatedIdJag:
    claims: dict[str, Any]
    granted_scopes: list[str]

    @property
    def subject(self) -> str:
        return self.claims["sub"]


def validate_id_jag(
    assertion: str,
    *,
    authenticated_client_id: str,
    keys: SigningKeySource,
    trusted_issuer: str,
    our_issuer: str,
    expected_resource: str,
    allowed_scopes: tuple[str, ...],
    leeway_seconds: int = 30,
) -> ValidatedIdJag:
    # 1. typ header
    try:
        header = jwt.get_unverified_header(assertion)
    except jwt.PyJWTError as exc:
        raise IdJagError("invalid_grant", f"Assertion is not a valid JWT: {exc}") from exc
    if str(header.get("typ", "")).lower() != ID_JAG_TYP:
        raise IdJagError("invalid_grant", f"Assertion typ must be '{ID_JAG_TYP}'")
    if header.get("alg") not in ALLOWED_ALGORITHMS:
        raise IdJagError("invalid_grant", "Unsupported signing algorithm")

    # 2-5. signature, issuer, expiry (audience is checked by hand below)
    try:
        signing_key = keys.get_signing_key_from_jwt(assertion)
        claims: dict[str, Any] = jwt.decode(
            assertion,
            signing_key.key,
            algorithms=ALLOWED_ALGORITHMS,
            issuer=trusted_issuer,
            leeway=leeway_seconds,
            options={"require": ["iss", "sub", "aud", "exp", "client_id"], "verify_aud": False},
        )
    except jwt.ExpiredSignatureError as exc:
        raise IdJagError("invalid_grant", "ID-JAG has expired") from exc
    except jwt.InvalidIssuerError as exc:
        raise IdJagError("invalid_grant", "ID-JAG was not issued by the trusted IdP") from exc
    except jwt.PyJWTError as exc:
        raise IdJagError("invalid_grant", f"ID-JAG validation failed: {exc}") from exc

    # 4. audience: a string, or an array with exactly one element, equal to our issuer
    aud = claims["aud"]
    if isinstance(aud, list):
        if len(aud) != 1:
            raise IdJagError("invalid_grant", "ID-JAG aud must contain exactly one value")
        aud = aud[0]
    if aud != our_issuer:
        raise IdJagError("invalid_grant", "ID-JAG audience is not this authorization server")

    # 6. the grant is bound to the client it was issued for
    if claims["client_id"] != authenticated_client_id:
        raise IdJagError("invalid_grant", "ID-JAG client_id does not match the authenticated client")

    # 7. resource binding
    resource = claims.get("resource")
    if resource is not None:
        resources = resource if isinstance(resource, list) else [resource]
        if expected_resource not in resources:
            raise IdJagError("invalid_target", "ID-JAG is not valid for this resource")

    # 8. scope down to what this resource allows
    requested = str(claims.get("scope", "")).split()
    granted = [s for s in requested if s in allowed_scopes]
    if not granted:
        raise IdJagError("invalid_scope", "None of the requested scopes are allowed")

    return ValidatedIdJag(claims=claims, granted_scopes=granted)
