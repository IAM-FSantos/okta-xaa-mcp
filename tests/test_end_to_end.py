"""End-to-end without Okta: real resource AS + real MCP server over HTTPS, with a fake IdP issuing the ID-JAG.

Covers everything after the Okta token exchange: discovery, ID-JAG redemption, per-tool scopes,
rejection of a token that was minted for a different resource, and TLS verification of both servers.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import time

import httpx
import pytest

from agent.discovery import discover
from agent.mcp_calls import run_demo_calls
from agent.xaa import XaaError, redeem_id_jag
from common.config import PROJECT_ROOT, Settings
from common.tls import client_ssl_context, generate_local_ca
from tests.fake_idp import FAKE_IDP_ISSUER, FakeIdp

AS_PORT, MCP_PORT = 19000, 18000
AS_ISSUER = f"https://localhost:{AS_PORT}"
MCP_URL = f"https://localhost:{MCP_PORT}/mcp"
CLIENT_ID, CLIENT_SECRET = "hr-agent", "e2e-secret"


def _wait_until_up(url: str, timeout: float = 30) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            httpx.get(url, timeout=1, verify=client_ssl_context())
            return
        except httpx.HTTPError:
            time.sleep(0.3)
    raise RuntimeError(f"{url} did not start")


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    tls = generate_local_ca(tmp_path_factory.mktemp("tls"))
    tls_env = {"TLS_CERT_FILE": str(tls.cert), "TLS_KEY_FILE": str(tls.key), "TLS_CA_FILE": str(tls.ca_cert)}
    patch = pytest.MonkeyPatch()
    for name, value in tls_env.items():
        patch.setenv(name, value)  # this test process trusts the temporary CA
    idp = FakeIdp()
    env = {
        **os.environ,
        "RESOURCE_AS_ISSUER": AS_ISSUER,
        "RESOURCE_AS_PORT": str(AS_PORT),
        "RESOURCE_AS_CLIENT_ID": CLIENT_ID,
        "RESOURCE_AS_CLIENT_SECRET": CLIENT_SECRET,
        # hr:write is deliberately NOT allowed by the resource in this test
        "RESOURCE_ALLOWED_SCOPES": "profile:read tickets:write",
        "IDP_ISSUER": FAKE_IDP_ISSUER,
        "IDP_JWKS_URI": idp.jwks_uri,
        "MCP_SERVER_URL": MCP_URL,
        "MCP_SERVER_PORT": str(MCP_PORT),
    }
    procs = [
        subprocess.Popen([sys.executable, "-m", "resource_as"], cwd=PROJECT_ROOT, env=env),
        subprocess.Popen([sys.executable, "-m", "mcp_server"], cwd=PROJECT_ROOT, env=env),
    ]
    try:
        _wait_until_up(f"{AS_ISSUER}/jwks")
        _wait_until_up(f"https://localhost:{MCP_PORT}/")
        settings = Settings(
            resource_as_client_id=CLIENT_ID,
            resource_as_client_secret=CLIENT_SECRET,
            mcp_server_url=MCP_URL,
        )
        yield idp, settings
    finally:
        for p in procs:
            p.terminate()
            p.wait(timeout=10)
        idp.close()
        patch.undo()


def test_discovery_from_401(stack):
    found = discover(MCP_URL)
    assert found.resource == MCP_URL
    assert found.issuer == AS_ISSUER
    assert found.supports_id_jag


def test_full_flow_with_per_tool_scopes(stack):
    idp, settings = stack
    found = discover(MCP_URL)
    id_jag = idp.id_jag(aud=found.issuer, client_id=CLIENT_ID, resource=found.resource,
                        scope="profile:read tickets:write hr:write",
                        act={"sub": "wlp-agent-123", "sub_profile": "ai_agent web_app"})
    token = redeem_id_jag(settings, id_jag, token_endpoint=found.token_endpoint)
    assert token["scope"] == "profile:read tickets:write"

    results = {tool: (ok, out) for tool, ok, out in asyncio.run(run_demo_calls(MCP_URL, token["access_token"]))}
    assert results["whoami"][0] and "00u-test-user" in results["whoami"][1]
    assert "wlp-agent-123" in results["whoami"][1]  # the IdP's agent identity reaches the tool
    assert results["create_ticket"][0] and "wlp-agent-123" in results["create_ticket"][1]
    assert not results["update_salary_band"][0]
    assert "insufficient_scope" in results["update_salary_band"][1]


def test_id_jag_for_another_agent_is_refused(stack):
    idp, settings = stack
    found = discover(MCP_URL)
    id_jag = idp.id_jag(aud=found.issuer, client_id="another-agent", resource=found.resource, scope="profile:read")
    with pytest.raises(XaaError, match="invalid_grant"):
        redeem_id_jag(settings, id_jag, token_endpoint=found.token_endpoint)


def test_mcp_server_rejects_garbage_token(stack):
    response = httpx.post(
        MCP_URL,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={"Authorization": "Bearer not-a-real-token", "Accept": "application/json, text/event-stream"},
        verify=client_ssl_context(),
    )
    assert response.status_code == 401


@pytest.mark.parametrize("url", [MCP_URL, f"{AS_ISSUER}/jwks"])
def test_servers_present_a_certificate_clients_verify(stack, url):
    # Without the local CA, the certificate is untrusted: verification is on, never skipped.
    with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
        httpx.get(url, timeout=5)
    # Plain HTTP is not served on the same port.
    with pytest.raises(httpx.HTTPError):
        httpx.get(url.replace("https://", "http://"), timeout=5)
