"""Every ID-JAG check in the resource authorization server, one test each."""

from __future__ import annotations

import jwt
import pytest
from fastapi.testclient import TestClient

from common.config import Settings
from common.keys import generate_rsa_key
from resource_as.app import JWT_BEARER_GRANT, create_app
from tests.fake_idp import FAKE_IDP_ISSUER, FakeIdp

AS_ISSUER = "http://localhost:9000"
MCP_URL = "http://localhost:8000/mcp"
CLIENT = ("hr-agent", "s3cret")


@pytest.fixture()
def idp():
    fake = FakeIdp()
    yield fake
    fake.close()


@pytest.fixture()
def client(idp, tmp_path):
    settings = Settings(
        resource_as_issuer=AS_ISSUER,
        resource_as_client_id=CLIENT[0],
        resource_as_client_secret=CLIENT[1],
        resource_allowed_scopes=("profile:read", "tickets:write"),
        idp_issuer_override=FAKE_IDP_ISSUER,
        idp_jwks_uri_override=idp.jwks_uri,
        mcp_server_url=MCP_URL,
    )
    return TestClient(create_app(settings, signing_key_path=tmp_path / "as.pem"))


def _grant(idp, **overrides):
    params = {"aud": AS_ISSUER, "client_id": CLIENT[0], "resource": MCP_URL, "scope": "profile:read tickets:write"}
    params.update(overrides)
    return idp.id_jag(**params)


def _post(client, assertion, auth=CLIENT):
    return client.post("/token", data={"grant_type": JWT_BEARER_GRANT, "assertion": assertion}, auth=auth)


def test_metadata_advertises_id_jag(client):
    meta = client.get("/.well-known/oauth-authorization-server").json()
    assert meta["issuer"] == AS_ISSUER
    assert "urn:ietf:params:oauth:grant-profile:id-jag" in meta["authorization_grant_profiles_supported"]
    assert JWT_BEARER_GRANT in meta["grant_types_supported"]
    assert meta["authorization_endpoint"] == f"{AS_ISSUER}/authorize"


def test_interactive_authorization_is_refused(client):
    response = client.get("/authorize", params={"response_type": "code", "client_id": "x"})
    assert response.status_code == 400
    assert response.json()["error"] == "access_denied"


def test_valid_id_jag_returns_audience_bound_token(client, idp):
    response = _post(client, _grant(idp))
    assert response.status_code == 200, response.text
    body = response.json()
    assert "refresh_token" not in body
    claims = jwt.decode(body["access_token"], options={"verify_signature": False})
    assert claims["aud"] == MCP_URL
    assert claims["sub"] == "00u-test-user"
    assert claims["act"] == {"sub": CLIENT[0], "client_id": CLIENT[0]}  # no actor from the IdP


def test_idp_actor_is_carried_into_access_token(client, idp):
    okta_actor = {"sub": "wlp-agent-123", "sub_profile": "ai_agent web_app"}
    body = _post(client, _grant(idp, act=okta_actor)).json()
    claims = jwt.decode(body["access_token"], options={"verify_signature": False})
    assert claims["act"] == {
        "iss": FAKE_IDP_ISSUER,
        "sub": "wlp-agent-123",
        "sub_profile": "ai_agent web_app",
        "client_id": CLIENT[0],
    }


def test_scopes_are_reduced_to_what_the_resource_allows(client, idp):
    body = _post(client, _grant(idp, scope="profile:read hr:write")).json()
    assert body["scope"] == "profile:read"


@pytest.mark.parametrize(
    "overrides, error",
    [
        ({"typ": "JWT"}, "invalid_grant"),                       # an ID token is not an ID-JAG
        ({"aud": "https://other-app.example.com"}, "invalid_grant"),
        ({"client_id": "some-other-agent"}, "invalid_grant"),
        ({"iss": "https://evil-idp.example.com"}, "invalid_grant"),
        ({"ttl": -120}, "invalid_grant"),                        # expired
        ({"resource": "http://localhost:8000/other"}, "invalid_target"),
        ({"scope": "hr:write"}, "invalid_scope"),
    ],
)
def test_bad_id_jags_are_rejected(client, idp, overrides, error):
    response = _post(client, _grant(idp, **overrides))
    assert response.status_code == 400
    assert response.json()["error"] == error


def test_signature_from_unknown_key_is_rejected(client, idp):
    forged = _grant(idp, key=generate_rsa_key())
    assert _post(client, forged).json()["error"] == "invalid_grant"


def test_wrong_client_secret_is_rejected(client, idp):
    response = _post(client, _grant(idp), auth=(CLIENT[0], "wrong"))
    assert response.status_code == 401
    assert response.json()["error"] == "invalid_client"
