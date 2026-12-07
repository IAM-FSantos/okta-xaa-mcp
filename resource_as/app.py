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
from common.tls import client_ssl_context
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


def _actor_claim(id_jag_claims: dict, client_id: str) -> dict:
    """Build the access token's `act` claim (RFC 8693 section 4.1).

    Okta puts the AI agent's own identity in the ID-JAG's `act` claim, e.g.
    {"sub": "wlp1...", "sub_profile": "ai_agent web_app"}. Carrying it through means every
    downstream log names the agent exactly as the IdP does, so it can be matched to Okta's
    System Log. `iss` scopes the actor's `sub`, and `client_id` is the agent's ID at this
    resource. Any nested `act` (an earlier actor in a delegation chain) is kept as is.
    """
    idp_actor = id_jag_claims.get("act")
    if not isinstance(idp_actor, dict) or "sub" not in idp_actor:
        # The IdP did not name the actor: the authenticated client is the best we know.
        return {"sub": client_id, "client_id": client_id}
    return {"iss": id_jag_claims["iss"], **idp_actor, "client_id": client_id}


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
    idp_keys = idp_keys or jwt.PyJWKClient(
        settings.idp_jwks_uri, cache_keys=True, lifespan=3600, ssl_context=client_ssl_context(settings)
    )
    signing_key = load_or_create_private_key(signing_key_path)
    kid = key_id(signing_key)
    issuer = settings.resource_as_issuer

    app = FastAPI(title="Resource Authorization Server (XAA)", docs_url=None, redoc_url=None)

    @app.get("/.well-known/oauth-authorization-server")
    def metadata() -> dict:
        return {
            "issuer": issuer,
            # Required by Okta when registering an external authorization server. With XAA the
            # client must never send the user here, so the endpoint always refuses (see below).
            "authorization_endpoint": f"{issuer}/authorize",
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint": f"{issuer}/token",
            "jwks_uri": f"{issuer}/jwks",
            "grant_types_supported": [JWT_BEARER_GRANT],
            "authorization_grant_profiles_supported": [ID_JAG_PROFILE],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "scopes_supported": list(settings.resource_allowed_scopes),
        }

    @app.get("/authorize")
    def authorize() -> JSONResponse:
        # Enterprise-managed authorization: access is decided by the enterprise IdP (Okta) and
        # proven with an ID-JAG at /token. There is no interactive consent at this server.
        audit("resource_as", "authorize_request", "denied", reason="interactive authorization disabled")
        return JSONResponse(
            {
                "error": "access_denied",
                "error_description": "This server only accepts ID-JAGs (Cross App Access) at the token endpoint.",
            },
            status_code=400,
        )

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
            "act": _actor_claim(grant.claims, client_id),  # who is acting for the user (RFC 8693)
            "idp": grant.claims["iss"],
            "iat": now,
            "exp": now + settings.access_token_ttl,
            "jti": str(uuid.uuid4()),
        }
        if "email" in grant.claims:
            claims["email"] = grant.claims["email"]
        access_token = jwt.encode(claims, signing_key, algorithm="RS256", headers={"kid": kid, "typ": "at+jwt"})

        audit("resource_as", "token_request", "granted", sub=grant.subject, client_id=client_id,
              agent_id=claims["act"]["sub"], scope=claims["scope"], id_jag_jti=grant.claims.get("jti"),
              access_token_jti=claims["jti"])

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
