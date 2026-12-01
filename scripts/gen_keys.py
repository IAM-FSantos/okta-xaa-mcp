"""Generate the AI agent's key pair for private_key_jwt client authentication at Okta.

    python scripts/gen_keys.py            create keys (refuses to overwrite)
    python scripts/gen_keys.py --force    replace existing keys

Writes:
  keys/agent_private.pem        private key (keep it secret; git-ignored)
  keys/agent_public_jwk.json    public key as a single-line JWK, to paste into Okta:
                                Directory > AI Agents > your agent > Client registration > Add key
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from common.config import PROJECT_ROOT  # noqa: E402
from common.keys import generate_rsa_key, key_id, public_jwk, save_private_key  # noqa: E402

if __name__ == "__main__":
    private_path = PROJECT_ROOT / "keys" / "agent_private.pem"
    jwk_path = PROJECT_ROOT / "keys" / "agent_public_jwk.json"
    if private_path.exists() and "--force" not in sys.argv:
        sys.exit(f"{private_path} already exists. Use --force to replace it.")

    key = generate_rsa_key()
    save_private_key(key, private_path)
    kid = key_id(key)

    # Okta requires "use": "sig" and rejects "key_ops" (which public_jwk already drops).
    jwk = public_jwk(key, kid)
    jwk_path.write_text(json.dumps(jwk, separators=(",", ":")), encoding="utf-8")

    print(f"Private key: {private_path}")
    print(f"Public JWK:  {jwk_path}   <- open this file and copy its single line into Okta")
    print(f"\nSet OKTA_AGENT_KEY_ID={kid} in your .env")
