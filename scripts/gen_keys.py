"""Generate the AI agent's key pair for private_key_jwt client authentication at Okta.

    python scripts/gen_keys.py

Writes keys/agent_private.pem (keep it secret, it is git-ignored) and prints the public JWK to
paste into Okta: Directory > AI Agents > your agent > Client registration > Add public key.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from common.config import PROJECT_ROOT  # noqa: E402
from common.keys import generate_rsa_key, key_id, public_jwk, save_private_key  # noqa: E402

if __name__ == "__main__":
    path = PROJECT_ROOT / "keys" / "agent_private.pem"
    if path.exists() and "--force" not in sys.argv:
        sys.exit(f"{path} already exists. Use --force to replace it.")
    key = generate_rsa_key()
    save_private_key(key, path)
    kid = key_id(key)
    print(f"Private key written to {path}\n")
    print("Public JWK to paste into Okta:\n")
    print(json.dumps(public_jwk(key, kid), indent=2))
    print(f"\nSet OKTA_AGENT_KEY_ID={kid} in your .env")
