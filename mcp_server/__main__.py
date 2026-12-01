"""Run the MCP server over Streamable HTTP:  python -m mcp_server"""

from urllib.parse import urlparse

from common.config import get_settings
from mcp_server.server import create_server

if __name__ == "__main__":
    settings = get_settings()
    path = urlparse(settings.mcp_server_url).path or "/mcp"
    create_server(settings).run(
        "streamable-http", host="localhost", port=settings.mcp_server_port, streamable_http_path=path
    )
