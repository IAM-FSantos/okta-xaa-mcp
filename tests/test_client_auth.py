"""private_key_jwt client assertions sent to Okta."""

import jwt

from common.client_auth import CLIENT_ASSERTION_TYPE, client_assertion_params
from common.keys import generate_rsa_key, key_id, save_private_key

TOKEN_ENDPOINT = "https://example.okta.com/oauth2/v1/token"


def test_client_assertion_is_signed_and_addressed_to_okta(tmp_path):
    key = generate_rsa_key()
    path = tmp_path / "k.pem"
    save_private_key(key, path)

    params = client_assertion_params("0oa-client", TOKEN_ENDPOINT, str(path), "my-kid")

    assert params["client_id"] == "0oa-client"
    assert params["client_assertion_type"] == CLIENT_ASSERTION_TYPE
    assert jwt.get_unverified_header(params["client_assertion"])["kid"] == "my-kid"
    claims = jwt.decode(params["client_assertion"], key.public_key(), algorithms=["RS256"], audience=TOKEN_ENDPOINT)
    assert claims["iss"] == claims["sub"] == "0oa-client"
    assert claims["exp"] - claims["iat"] <= 300


def test_kid_defaults_to_key_thumbprint(tmp_path):
    key = generate_rsa_key()
    path = tmp_path / "k.pem"
    save_private_key(key, path)
    params = client_assertion_params("c", TOKEN_ENDPOINT, str(path))
    assert jwt.get_unverified_header(params["client_assertion"])["kid"] == key_id(key)
