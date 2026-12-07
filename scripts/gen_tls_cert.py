"""Create the local HTTPS certificate for the resource authorization server and the MCP server.

    python scripts/gen_tls_cert.py            create them (refuses to overwrite)
    python scripts/gen_tls_cert.py --force    replace them

Writes, in keys/tls/ (git-ignored):
  ca.pem                 a private CA, trusted by this project's clients through TLS_CA_FILE
  ca-key.pem             its key: only needed to sign a new certificate, never share it
  localhost.pem          the servers' certificate, for localhost, 127.0.0.1 and ::1
  localhost-key.pem      its key

Your browser and OS do not trust this CA. To open the servers in a browser without a warning, import
ca.pem into your OS trust store, or use mkcert and point TLS_CERT_FILE / TLS_KEY_FILE / TLS_CA_FILE at
its files instead.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from common.config import PROJECT_ROOT  # noqa: E402
from common.tls import generate_local_ca  # noqa: E402

if __name__ == "__main__":
    directory = PROJECT_ROOT / "keys" / "tls"
    if (directory / "localhost.pem").exists() and "--force" not in sys.argv:
        sys.exit(f"{directory / 'localhost.pem'} already exists. Use --force to replace it.")

    files = generate_local_ca(directory)
    print(f"Local CA:     {files.ca_cert}")
    print(f"Certificate:  {files.cert}")
    print(f"Private key:  {files.key}")
    print("\nThese match the defaults of TLS_CA_FILE, TLS_CERT_FILE and TLS_KEY_FILE. Restart the servers.")
