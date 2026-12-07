"""Discover where to get a token for an MCP server, starting from nothing but its URL.

  1. Call the MCP server without a token -> 401 + WWW-Authenticate: resource_metadata="..."
  2. Read the Protected Resource Metadata (RFC 9728) -> resource identifier + authorization server
  3. Read the Authorization Server Metadata (RFC 8414) -> issuer, token endpoint, ID-JAG support
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from common.tls import client_ssl_context

ID_JAG_PROFILE = "urn:ietf:params:oauth:grant-profile:id-jag"


@dataclass(frozen=True)
class Discovery:
    resource: str
    issuer: str
    token_endpoint: str
    supports_id_jag: bool
    www_authenticate: str
    resource_metadata_url: str


def _metadata_url(issuer: str) -> str:
    # RFC 8414: insert the well-known segment between host and path.
    url = urlparse(issuer)
    path = url.path.rstrip("/")
    return f"{url.scheme}://{url.netloc}/.well-known/oauth-authorization-server{path}"


def discover(mcp_url: str) -> Discovery:
    with httpx.Client(timeout=15, verify=client_ssl_context()) as http:
        probe = http.post(
            mcp_url,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"Accept": "application/json, text/event-stream"},
        )
        if probe.status_code != 401:
            raise RuntimeError(f"Expected 401 from an unauthenticated call, got {probe.status_code}")
        challenge = probe.headers.get("www-authenticate", "")
        match = re.search(r'resource_metadata="([^"]+)"', challenge)
        if not match:
            raise RuntimeError("401 response did not point to Protected Resource Metadata")
        prm_url = match.group(1)

        prm = http.get(prm_url).raise_for_status().json()
        issuer = str(prm["authorization_servers"][0]).rstrip("/")
        as_meta = http.get(_metadata_url(issuer)).raise_for_status().json()

    return Discovery(
        resource=str(prm["resource"]).rstrip("/"),
        issuer=as_meta["issuer"],
        token_endpoint=as_meta["token_endpoint"],
        supports_id_jag=ID_JAG_PROFILE in as_meta.get("authorization_grant_profiles_supported", []),
        www_authenticate=challenge,
        resource_metadata_url=prm_url,
    )
