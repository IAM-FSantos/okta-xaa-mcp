"""RSA key helpers: create/load PEM keys and publish public keys as a JWKS."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm


def generate_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def save_private_key(key: rsa.RSAPrivateKey, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def load_private_key(path: Path) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError(f"{path} is not an RSA private key")
    return key


def load_or_create_private_key(path: Path) -> rsa.RSAPrivateKey:
    if path.exists():
        return load_private_key(path)
    key = generate_rsa_key()
    save_private_key(key, path)
    return key


def key_id(key: rsa.RSAPrivateKey) -> str:
    """A stable key ID: the RFC 7638 JWK thumbprint of the public key."""
    jwk = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
    canonical = json.dumps({"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def public_jwk(key: rsa.RSAPrivateKey, kid: str | None = None) -> dict:
    jwk = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
    # PyJWT adds "key_ops"; RFC 7517 says not to combine it with "use", and some IdPs reject it.
    jwk.pop("key_ops", None)
    jwk.update({"kid": kid or key_id(key), "use": "sig", "alg": "RS256"})
    return jwk
