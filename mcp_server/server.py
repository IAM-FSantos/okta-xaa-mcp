"""A demo "HR assistant" MCP server protected by tokens obtained through Cross App Access.

Each tool needs its own scope:
  whoami              profile:read   low risk
  create_ticket       tickets:write  medium risk
  update_salary_band  hr:write       high risk (leave it out of the Okta resource connection to see a denial)
"""

from __future__ import annotations

import uuid

from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer

from common.config import Settings, get_settings
from mcp_server.auth import ResourceAsTokenVerifier, authorize


def create_server(settings: Settings | None = None, verifier: ResourceAsTokenVerifier | None = None) -> MCPServer:
    settings = settings or get_settings()
    verifier = verifier or ResourceAsTokenVerifier(
        issuer=settings.resource_as_issuer, resource=settings.mcp_server_url
    )

    mcp = MCPServer(
        name="xaa-demo-hr",
        instructions="Demo HR tools protected by Okta Cross App Access (ID-JAG).",
        token_verifier=verifier,
        auth=AuthSettings(
            # Published in Protected Resource Metadata (RFC 9728) so clients can discover it.
            issuer_url=settings.resource_as_issuer,
            resource_server_url=settings.mcp_server_url,
            validate_token_resource=True,
        ),
    )

    @mcp.tool()
    def whoami() -> dict:
        """Return the identity the server sees: the user, and the agent acting for them."""
        token = authorize("whoami", "profile:read")
        claims = token.claims or {}
        return {
            "user": token.subject,
            "email": claims.get("email"),
            "agent_client_id": token.client_id,
            "acting_agent": claims.get("act"),
            "scopes": token.scopes,
            "identity_provider": claims.get("idp"),
        }

    @mcp.tool()
    def create_ticket(title: str, description: str) -> dict:
        """Open an IT support ticket on behalf of the signed-in user."""
        token = authorize("create_ticket", "tickets:write")
        actor = (token.claims or {}).get("act") or {}
        return {
            "ticket_id": f"TCK-{uuid.uuid4().hex[:6].upper()}",
            "title": title,
            "description": description,
            "requested_by": token.subject,
            "created_via_agent": token.client_id,
            # The agent as the IdP identifies it, so the record can be traced in Okta's System Log
            "created_via_agent_id": actor.get("sub"),
            "agent_id_issuer": actor.get("iss"),
        }

    @mcp.tool()
    def update_salary_band(employee_id: str, band: str) -> dict:
        """Change an employee's salary band. High risk: requires hr:write."""
        token = authorize("update_salary_band", "hr:write")
        return {"employee_id": employee_id, "new_band": band, "changed_by": token.subject}

    return mcp
