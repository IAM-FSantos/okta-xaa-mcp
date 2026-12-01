"""The demo AI agent (the "requesting app" in Cross App Access).

    python -m agent                    full flow: discover -> sign in -> ID-JAG -> access token -> MCP calls
    python -m agent --probe            only show the unauthenticated 401 + discovery
    python -m agent --show-tokens      also print the decoded ID-JAG and access token claims
    python -m agent --scopes "profile:read tickets:write hr:write"   (ask for more than the admin allowed)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

import jwt

from agent.discovery import discover
from agent.mcp_calls import run_demo_calls
from agent.okta_login import sign_in
from agent.xaa import XaaError, redeem_id_jag, request_id_jag
from common.config import get_settings

DEFAULT_SCOPES = "profile:read tickets:write"


def _step(n: int, text: str) -> None:
    print(f"\n[{n}] {text}")


def _show(label: str, token: str) -> None:
    header = jwt.get_unverified_header(token)
    claims = jwt.decode(token, options={"verify_signature": False})
    print(f"  --- {label} ---")
    print("  header: " + json.dumps(header))
    print("  claims: " + json.dumps(claims, indent=2).replace("\n", "\n  "))


def main() -> int:
    parser = argparse.ArgumentParser(description="Okta Cross App Access (XAA) demo agent for MCP")
    parser.add_argument("--probe", action="store_true", help="only run discovery against the MCP server")
    parser.add_argument("--show-tokens", action="store_true", help="print decoded token claims")
    parser.add_argument("--scopes", default=DEFAULT_SCOPES, help="scopes to request (space separated)")
    args = parser.parse_args()
    settings = get_settings()

    _step(1, f"Discovery: calling {settings.mcp_server_url} without a token")
    found = discover(settings.mcp_server_url)
    print("  401 WWW-Authenticate: " + found.www_authenticate)
    print(f"  Protected resource:   {found.resource}")
    print(f"  Authorization server: {found.issuer}")
    print(f"  Accepts ID-JAG:       {found.supports_id_jag}")
    if args.probe:
        return 0
    if not found.supports_id_jag:
        print("  The authorization server does not advertise the ID-JAG grant profile.")
        return 1

    _step(2, "User signs in to the agent with Okta (Authorization Code + PKCE)")
    id_token = sign_in(settings)
    print("  Got a verified ID token.")

    _step(3, "Token exchange at Okta: ID token -> ID-JAG (Okta checks the admin's resource connection)")
    try:
        id_jag = request_id_jag(
            settings, id_token, audience=found.issuer, resource=found.resource, scopes=args.scopes.split()
        )
    except XaaError as exc:
        print(f"  DENIED by Okta: {exc}")
        return 2
    print("  Got an ID-JAG.")
    if args.show_tokens:
        _show("ID-JAG (issued by Okta)", id_jag)

    _step(4, "JWT bearer grant at the resource AS: ID-JAG -> MCP access token")
    try:
        token = redeem_id_jag(settings, id_jag, token_endpoint=found.token_endpoint)
    except XaaError as exc:
        print(f"  DENIED by the resource authorization server: {exc}")
        return 3
    print(f"  Got an access token. scope='{token['scope']}' expires_in={token['expires_in']}s")
    if args.show_tokens:
        _show("Access token (issued by the resource AS)", token["access_token"])

    _step(5, "Calling MCP tools with the access token")
    for tool, ok, output in asyncio.run(run_demo_calls(settings.mcp_server_url, token["access_token"])):
        print(f"\n  {'ALLOWED' if ok else 'DENIED '}  {tool}")
        print("    " + output.replace("\n", "\n    "))
    return 0


if __name__ == "__main__":
    sys.exit(main())
