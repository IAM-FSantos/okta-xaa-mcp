"""Access-token validation and per-tool authorization for the MCP server."""

from __future__ import annotations

import asyncio
import logging

import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.mcpserver.exceptions import ToolError

from common.audit import audit
from common.tls import client_ssl_context

log = logging.getLogger(__name__)


class ResourceAsTokenVerifier:
    """Validates access tokens issued by our resource authorization server.

    The MCP Python SDK calls this for every request. Returning None makes the SDK answer
    401 with a WWW-Authenticate header that points to the Protected Resource Metadata.
    """

    def __init__(self, issuer: str, resource: str, jwks_uri: str | None = None):
        self.issuer = issuer
        self.resource = resource
        self._jwks = jwt.PyJWKClient(
            jwks_uri or f"{issuer}/jwks", cache_keys=True, lifespan=600, ssl_context=client_ssl_context()
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            signing_key = await asyncio.to_thread(self._jwks.get_signing_key_from_jwt, token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.resource,  # reject tokens minted for any other resource
                options={"require": ["iss", "sub", "aud", "exp", "client_id"]},
            )
        except (jwt.PyJWTError, jwt.PyJWKClientError) as exc:
            audit("mcp_server", "token_validation", "denied", reason=str(exc))
            return None

        return AccessToken(
            token=token,
            client_id=claims["client_id"],
            scopes=str(claims.get("scope", "")).split(),
            expires_at=claims["exp"],
            resource=self.resource,
            subject=claims["sub"],
            claims=claims,
        )


def authorize(tool: str, required_scope: str) -> AccessToken:
    """Check the caller's token for a tool's scope, and write an audit record either way.

    The model choosing to call a tool is NOT authorization. This check is.
    """
    token = get_access_token()
    if token is None:
        raise ToolError("Unauthenticated")

    actor = (token.claims or {}).get("act") or {}
    who = {
        "sub": token.subject,
        "client_id": token.client_id,
        "agent_id": actor.get("sub"),  # the AI agent as the IdP identifies it (e.g. Okta's wlp... ID)
        "agent_profile": actor.get("sub_profile"),
        "email": (token.claims or {}).get("email"),
        "tool": tool,
        "required_scope": required_scope,
        "token_scopes": token.scopes,
    }
    if required_scope not in token.scopes:
        audit("mcp_server", "tool_call", "denied", **who)
        raise ToolError(f"insufficient_scope: '{tool}' requires the '{required_scope}' scope")

    audit("mcp_server", "tool_call", "allowed", **who)
    return token
