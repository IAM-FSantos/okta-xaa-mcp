"""Cross App Access, client side.

Step 2: ID token -> ID-JAG          (RFC 8693 token exchange at Okta's org authorization server)
Step 3: ID-JAG   -> access token    (RFC 7523 JWT bearer grant at the resource's authorization server)
"""

from __future__ import annotations

import httpx

from common.client_auth import client_assertion_params
from common.config import Settings
from common.tls import client_ssl_context

TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token"
ID_JAG_TYPE = "urn:ietf:params:oauth:token-type:id-jag"


class XaaError(RuntimeError):
    def __init__(self, step: str, response: httpx.Response):
        try:
            body = response.json()
            detail = f"{body.get('error')}: {body.get('error_description')}"
        except ValueError:
            detail = response.text
        super().__init__(f"{step} failed ({response.status_code}) {detail}")
        self.response = response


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
            # private_key_jwt: the agent proves its identity with a signed JWT, not a shared secret
            **client_assertion_params(
                settings.okta_agent_client_id,
                settings.okta_token_endpoint,
                settings.okta_agent_private_key_path,
                settings.okta_agent_key_id,
            ),
        },
        timeout=30,
        verify=client_ssl_context(settings),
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
        verify=client_ssl_context(settings),
    )
    if response.status_code != 200:
        raise XaaError("JWT bearer grant at the resource AS (ID-JAG -> access token)", response)
    return response.json()
