"""HTTPS for the two local servers, and the trust store the clients use to reach them.

Server side: the resource authorization server and the MCP server serve HTTPS when TLS_CERT_FILE and
TLS_KEY_FILE are set (the default, see .env.example). Set both to empty to serve plain HTTP, for
example behind a tunnel that terminates TLS.

Client side: the agent, the MCP server (fetching the resource AS's JWKS) and the resource AS
(fetching Okta's JWKS) all use client_ssl_context(): the public CA bundle plus the local CA in
TLS_CA_FILE, so the local certificate is verified like any other, never skipped.

generate_local_ca() creates a private CA and a localhost certificate signed by it, the same pattern
as mkcert. Run it through scripts/gen_tls_cert.py.
"""

from __future__ import annotations

import datetime
import ipaddress
import ssl
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import certifi
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from common.config import PROJECT_ROOT, Settings, get_settings

DEFAULT_HOSTS = ("localhost", "127.0.0.1", "::1")


class TlsConfigError(RuntimeError):
    pass


def _resolve(path: str) -> Path:
    p = Path(path)
    return p if p.is_absolute() else PROJECT_ROOT / p


# --- Server side -------------------------------------------------------------------------------


def server_tls_options(settings: Settings, public_url: str) -> dict:
    """uvicorn keyword arguments for HTTPS, or {} for plain HTTP."""
    if not settings.tls_cert_file and not settings.tls_key_file:
        if public_url.startswith("https://localhost") or public_url.startswith("https://127.0.0.1"):
            raise TlsConfigError(
                f"{public_url} is https, but TLS_CERT_FILE and TLS_KEY_FILE are empty. "
                "Set them, or use an http:// URL."
            )
        return {}
    if not (settings.tls_cert_file and settings.tls_key_file):
        raise TlsConfigError("Set both TLS_CERT_FILE and TLS_KEY_FILE, or leave both empty for plain HTTP.")

    cert, key = _resolve(settings.tls_cert_file), _resolve(settings.tls_key_file)
    for p in (cert, key):
        if not p.exists():
            raise TlsConfigError(f"{p} not found. Run: uv run python scripts/gen_tls_cert.py")
    if public_url.startswith("http://"):
        print(f"WARNING: serving HTTPS, but the configured public URL is {public_url}. Use https:// in .env.")
    return {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}


# --- Client side -------------------------------------------------------------------------------


def client_ssl_context(settings: Settings | None = None) -> ssl.SSLContext:
    """Public CAs plus the local CA (TLS_CA_FILE), if that file exists."""
    settings = settings or get_settings()
    ca = _resolve(settings.tls_ca_file) if settings.tls_ca_file else None
    return _context(str(ca) if ca and ca.exists() else "")


@lru_cache(maxsize=8)
def _context(local_ca: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=certifi.where())
    if local_ca:
        ctx.load_verify_locations(cafile=local_ca)
    return ctx


# --- Certificate generation --------------------------------------------------------------------


@dataclass(frozen=True)
class LocalCa:
    ca_cert: Path
    cert: Path
    key: Path


def _write_key(key: ec.EllipticCurvePrivateKey, path: Path) -> None:
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )


def generate_local_ca(directory: Path, hosts: tuple[str, ...] = DEFAULT_HOSTS, days: int = 825) -> LocalCa:
    """Create ca.pem (+ ca-key.pem) and localhost.pem / localhost-key.pem signed by that CA.

    The extensions satisfy strict X.509 checks (Python 3.13+ VERIFY_X509_STRICT, browsers):
    a critical basicConstraints and keyUsage on the CA, SAN + serverAuth + key identifiers on the leaf.
    """
    directory.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "okta-xaa-mcp local CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    sans: list[x509.GeneralName] = []
    for host in hosts:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            sans.append(x509.DNSName(host))

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0])]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )

    result = LocalCa(directory / "ca.pem", directory / "localhost.pem", directory / "localhost-key.pem")
    result.ca_cert.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    _write_key(ca_key, directory / "ca-key.pem")
    result.cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    _write_key(leaf_key, result.key)
    return result
