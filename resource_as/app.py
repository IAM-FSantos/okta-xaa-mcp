"""The MCP server's own authorization server.

With Cross App Access, Okta does NOT issue the access token for the MCP server. Okta issues an
ID-JAG (proof that the enterprise allowed this agent to reach this resource for this user), and
the resource's own authorization server exchanges it for an access token using the
RFC 7523 JWT bearer grant.

Endpoints:
  GET  /.well-known/oauth-authorization-server   RFC 8414 metadata
  GET  /jwks                                      public keys for the access tokens we sign
  POST /token                                     grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
"""

from __future__ import annotations

import base64
import hmac
import time
import uuid
from pathlib import Path

import jwt
from fastapi import FastAPI, Form, Header
from fastapi.responses import JSONResponse

from common.audit import audit
from common.config import PROJECT_ROOT, Settings, get_settings
from common.keys import key_id, load_or_create_private_key, public_jwk
from resource_as.id_jag import IdJagError, SigningKeySource, validate_id_jag

JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ID_JAG_PROFILE = "urn:ietf:params:oauth:grant-profile:id-jag"
SIGNING_KEY_PATH = PROJECT_ROOT / "keys" / "resource_as_private.pem"


def _oauth_error(error: IdJagError) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if error.status_code == 401:
        headers["WWW-Authenticate"] = 'Basic realm="resource-as"'
    return JSONResponse(
        {"error": error.error, "error_description": error.description},
        status_code=error.status_code,
        headers=headers,
    )


def _authenticate_client(authorization: str | None, settings: Settings) -> str:
    """client_secret_basic authentication for the agent at the resource AS."""
    if not authorization or not authorization.lower().startswith("basic "):
        raise IdJagError("invalid_client", "Client authentication required", 401)
    try:
        decoded = base64.b64decode(authorization[6:]).decode()
        client_id, _, client_secret = decoded.partition(":")
    except (ValueError, UnicodeDecodeError) as exc:
        raise IdJagError("invalid_client", "Malformed client credentials", 401) from exc

    expected_id = settings.resource_as_client_id
    expected_secret = settings.resource_as_client_secret
    if not (
        expected_id
        and hmac.compare_digest(client_id, expected_id)
        and hmac.compare_digest(client_secret, expected_secret)
    ):
        raise IdJagError("invalid_client", "Unknown client or bad secret", 401)
    return client_id


def create_app(
    settings: Settings | None = None,
    idp_keys: SigningKeySource | None = None,
    signing_key_path: Path = SIGNING_KEY_PATH,
) -> FastAPI:
    settings = settings or get_settings()
    idp_keys = idp_keys or jwt.PyJWKClient(settings.idp_jwks_uri, cache_keys=True, lifespan=3600)
    signing_key = load_or_create_private_key(signing_key_path)
    kid = key_id(signing_key)
    issuer = settings.resource_as_issuer

    app = FastAPI(title="Resource Authorization Server (XAA)", docs_url=None, redoc_url=None)

    @app.get("/.well-known/oauth-authorization-server")
    def metadata() -> dict:
        return {
            "issuer": issuer,
            "token_endpoint": f"{issuer}/token",
            "jwks_uri": f"{issuer}/jwks",
            "grant_types_supported": [JWT_BEARER_GRANT],
            "authorization_grant_profiles_supported": [ID_JAG_PROFILE],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "scopes_supported": list(settings.resource_allowed_scopes),
        }

    @app.get("/jwks")
    def jwks() -> dict:
        return {"keys": [public_jwk(signing_key, kid)]}

    @app.post("/token")
    def token(
        grant_type: str = Form(...),
        assertion: str = Form(""),
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        client_id = "unknown"
        try:
            client_id = _authenticate_client(authorization, settings)
            if grant_type != JWT_BEARER_GRANT:
                raise IdJagError("unsupported_grant_type", "Only the JWT bearer grant (ID-JAG) is supported")
            if not assertion:
                raise IdJagError("invalid_request", "Missing assertion")

            grant = validate_id_jag(
                assertion,
                authenticated_client_id=client_id,
                keys=idp_keys,
                trusted_issuer=settings.idp_issuer,
                our_issuer=issuer,
                expected_resource=settings.mcp_server_url,
                allowed_scopes=settings.resource_allowed_scopes,
            )
        except IdJagError as err:
            audit("resource_as", "token_request", "denied", client_id=client_id, error=err.error,
                  reason=err.description)
            return _oauth_error(err)

        now = int(time.time())
        claims = {
            "iss": issuer,
            "sub": grant.subject,
            "aud": settings.mcp_server_url,  # audience-bound to the MCP server (RFC 8707)
            "client_id": client_id,
            "scope": " ".join(grant.granted_scopes),
            "act": {"sub": client_id},  # the agent acting on behalf of the user (RFC 8693)
            "idp": grant.claims["iss"],
            "iat": now,
            "exp": now + settings.access_token_ttl,
            "jti": str(uuid.uuid4()),
        }
        if "email" in grant.claims:
            claims["email"] = grant.claims["email"]
        access_token = jwt.encode(claims, signing_key, algorithm="RS256", headers={"kid": kid, "typ": "at+jwt"})

        audit("resource_as", "token_request", "granted", sub=grant.subject, client_id=client_id,
              scope=claims["scope"], id_jag_jti=grant.claims.get("jti"), access_token_jti=claims["jti"])

        # No refresh token: the agent goes back to Okta for a fresh ID-JAG, so the enterprise
        # policy is re-evaluated every time and revocation in Okta takes effect quickly.
        return JSONResponse(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": settings.access_token_ttl,
                "scope": claims["scope"],
            },
            headers={"Cache-Control": "no-store"},
        )

    return app
