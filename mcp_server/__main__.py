"""Run the MCP server over Streamable HTTP:  python -m mcp_server"""

from urllib.parse import urlparse

from mcp.server.transport_security import TransportSecuritySettings

from common.config import get_settings
from mcp_server.server import create_server


def _transport_security(public_url: str) -> TransportSecuritySettings:
    """Keep DNS-rebinding protection on, but also accept the public host when the server sits
    behind an HTTPS tunnel (e.g. ngrok), as needed for Okta to discover it."""
    hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    origins = ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]
    url = urlparse(public_url)
    if url.hostname not in ("localhost", "127.0.0.1", "::1"):
        hosts.append(url.netloc)
        origins.append(f"{url.scheme}://{url.netloc}")
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins
    )


if __name__ == "__main__":
    settings = get_settings()
    path = urlparse(settings.mcp_server_url).path or "/mcp"
    create_server(settings).run(
        "streamable-http",
        host="localhost",
        port=settings.mcp_server_port,
        streamable_http_path=path,
        transport_security=_transport_security(settings.mcp_server_url),
    )
