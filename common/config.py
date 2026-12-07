"""Shared configuration, loaded from environment variables (and a local .env file)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


def _env(name: str, default: str | None = None) -> str:
    value = os.getenv(name, default)
    if value is None or value == "":
        raise RuntimeError(f"Missing required setting {name}. Copy .env.example to .env and fill it in.")
    return value


def _optional(name: str, default: str = "") -> str:
    return os.getenv(name, default)


@dataclass(frozen=True)
class Settings:
    # --- Okta (the enterprise IdP that issues the ID-JAG) ---
    okta_domain: str = field(default_factory=lambda: _optional("OKTA_DOMAIN").rstrip("/"))

    # OIDC app linked to the AI agent: used only for the user's SSO login (Authorization Code + PKCE).
    okta_app_client_id: str = field(default_factory=lambda: _optional("OKTA_APP_CLIENT_ID"))
    # Client authentication for that app: a client secret if set, otherwise private_key_jwt.
    # The key defaults to the agent's key (add the same public JWK to the app in Okta).
    okta_app_client_secret: str = field(default_factory=lambda: _optional("OKTA_APP_CLIENT_SECRET"))
    okta_app_private_key_path: str = field(
        default_factory=lambda: _optional("OKTA_APP_PRIVATE_KEY_PATH")
        or _optional("OKTA_AGENT_PRIVATE_KEY_PATH", "keys/agent_private.pem")
    )
    okta_app_key_id: str = field(
        default_factory=lambda: _optional("OKTA_APP_KEY_ID") or _optional("OKTA_AGENT_KEY_ID")
    )
    agent_redirect_uri: str = field(
        default_factory=lambda: _optional("AGENT_REDIRECT_URI", "http://localhost:8080/callback")
    )

    # The AI agent's own credentials in Okta: used for the token exchange (private_key_jwt).
    okta_agent_client_id: str = field(default_factory=lambda: _optional("OKTA_AGENT_CLIENT_ID"))
    okta_agent_private_key_path: str = field(
        default_factory=lambda: _optional("OKTA_AGENT_PRIVATE_KEY_PATH", "keys/agent_private.pem")
    )
    okta_agent_key_id: str = field(default_factory=lambda: _optional("OKTA_AGENT_KEY_ID"))

    # --- Resource authorization server (accepts ID-JAGs, issues MCP access tokens) ---
    resource_as_issuer: str = field(
        default_factory=lambda: _optional("RESOURCE_AS_ISSUER", "https://localhost:9000").rstrip("/")
    )
    resource_as_port: int = field(default_factory=lambda: int(_optional("RESOURCE_AS_PORT", "9000")))
    # The client ID / secret the agent uses at the resource AS. In Okta, this client ID goes in
    # the resource connection field "<agent> client ID registered in <resource app>".
    resource_as_client_id: str = field(default_factory=lambda: _optional("RESOURCE_AS_CLIENT_ID"))
    resource_as_client_secret: str = field(default_factory=lambda: _optional("RESOURCE_AS_CLIENT_SECRET"))
    # What the resource is willing to grant, whatever Okta allows.
    resource_allowed_scopes: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            _optional("RESOURCE_ALLOWED_SCOPES", "profile:read tickets:write hr:write").split()
        )
    )
    access_token_ttl: int = field(default_factory=lambda: int(_optional("ACCESS_TOKEN_TTL", "600")))

    # IdP trust anchors. Default to the Okta org authorization server; tests override them.
    idp_issuer_override: str = field(default_factory=lambda: _optional("IDP_ISSUER"))
    idp_jwks_uri_override: str = field(default_factory=lambda: _optional("IDP_JWKS_URI"))

    # --- MCP server (the protected resource) ---
    mcp_server_url: str = field(
        default_factory=lambda: _optional("MCP_SERVER_URL", "https://localhost:8000/mcp").rstrip("/")
    )
    mcp_server_port: int = field(default_factory=lambda: int(_optional("MCP_SERVER_PORT", "8000")))

    # --- HTTPS for the two local servers (see common/tls.py) ---
    # Certificate and key both servers serve. Set both to empty to serve plain HTTP.
    tls_cert_file: str = field(default_factory=lambda: _optional("TLS_CERT_FILE", "keys/tls/localhost.pem"))
    tls_key_file: str = field(default_factory=lambda: _optional("TLS_KEY_FILE", "keys/tls/localhost-key.pem"))
    # Local CA the clients trust in addition to the public CAs (ignored if the file does not exist).
    tls_ca_file: str = field(default_factory=lambda: _optional("TLS_CA_FILE", "keys/tls/ca.pem"))

    @property
    def idp_issuer(self) -> str:
        return self.idp_issuer_override or _env("OKTA_DOMAIN").rstrip("/")

    @property
    def idp_jwks_uri(self) -> str:
        # ID-JAGs are signed by the Okta *org* authorization server, not a custom one.
        return self.idp_jwks_uri_override or f"{self.idp_issuer}/oauth2/v1/keys"

    @property
    def okta_token_endpoint(self) -> str:
        return f"{_env('OKTA_DOMAIN').rstrip('/')}/oauth2/v1/token"

    @property
    def okta_authorize_endpoint(self) -> str:
        return f"{_env('OKTA_DOMAIN').rstrip('/')}/oauth2/v1/authorize"


def get_settings() -> Settings:
    return Settings()
