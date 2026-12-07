"""Step 4: call the MCP server's tools with the access token."""

from __future__ import annotations

import json

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from common.tls import client_ssl_context


def _result_text(result) -> str:
    parts = []
    for item in result.content:
        parts.append(getattr(item, "text", str(item)))
    return "\n".join(parts)


async def run_demo_calls(mcp_url: str, access_token: str) -> list[tuple[str, bool, str]]:
    """Call each demo tool and return (tool, succeeded, output)."""
    http_client = httpx2.AsyncClient(
        headers={"Authorization": f"Bearer {access_token}"}, timeout=30, verify=client_ssl_context()
    )
    calls = [
        ("whoami", {}),
        ("create_ticket", {"title": "Laptop won't boot", "description": "Opened by my AI assistant"}),
        ("update_salary_band", {"employee_id": "E-1001", "band": "L7"}),
    ]
    results = []
    async with http_client, Client(streamable_http_client(mcp_url, http_client=http_client)) as client:
        tools = await client.list_tools()
        print(f"  Tools offered by the server: {', '.join(t.name for t in tools.tools)}")
        for name, args in calls:
            result = await client.call_tool(name, args)
            output = _result_text(result)
            if result.structured_content and not result.is_error:
                output = json.dumps(result.structured_content, indent=2)
            results.append((name, not result.is_error, output))
    return results
