# Setup guide: PyCharm + Okta Cross App Access

A step-by-step guide to running this project against your own Okta org. Okta's Admin Console changes often, so
a button label may differ slightly from the one written here.

**You need:** Python 3.11+, [uv](https://docs.astral.sh/uv/), PyCharm 2024.3 or later (optional), and an Okta org
where **Directory → AI Agents** is visible, plus a super admin account.

- [Part A: PyCharm](#part-a-pycharm)
- [Part B: Local values](#part-b-local-values)
- [Part C: Okta, part 1 (user, agent, sign-in app)](#part-c-okta-part-1-user-agent-sign-in-app)
- [Part D: Make the servers reachable from Okta](#part-d-make-the-servers-reachable-from-okta)
- [Part E: Okta, part 2 (MCP server and policy)](#part-e-okta-part-2-mcp-server-and-policy)
- [Part F: Run the demo](#part-f-run-the-demo)
- [Troubleshooting](#troubleshooting)

---

## Part A: PyCharm

1. Clone the repo and run `uv sync` in it.
2. **File → Open…** → the project folder → **Trust Project** (this loads the shared run configurations in `.run/`).
3. Check the interpreter (bottom-right corner). If needed: **Settings → Project → Python Interpreter → Add
   Interpreter → Add Local Interpreter → Select existing** → `.venv\Scripts\python.exe`.
4. **Settings → Tools → Python Integrated Tools → Default test runner: pytest.**
5. Run **All tests**: 22 should pass, without Okta.

Run configurations: `1. Resource AS`, `2. MCP Server`, `Start servers` (both), `3. Agent (full XAA flow)`,
`Agent (discovery only)`, `Generate agent keys`, `Generate TLS certificate`, `All tests`.

## Part B: Local values

**B1.** Copy `.env.example` to `.env`. Generate a secret for the resource authorization server:

```powershell
uv run python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Put it in `.env` as `RESOURCE_AS_CLIENT_SECRET`.

**B2.** Run **Generate agent keys** (or `uv run python scripts/gen_keys.py`). It writes:

- `keys/agent_private.pem`: the private key (git-ignored, never share it)
- `keys/agent_public_jwk.json`: the public key for Okta, one line, with `"use":"sig"`

Copy the printed `OKTA_AGENT_KEY_ID=...` into `.env`.

**B3.** Whenever Okta asks for the public key, open `keys/agent_public_jwk.json` and copy the whole line.
Do not copy it from the console.

**B4.** Run **Generate TLS certificate** (or `uv run python scripts/gen_tls_cert.py`). It writes a private local CA
and a `localhost` certificate to `keys/tls/`. Both servers serve HTTPS with it, and the agent and servers trust the
CA through `TLS_CA_FILE`. The defaults in `.env.example` already point at these files.

## Part C: Okta, part 1 (user, agent, sign-in app)

Sign in to the Admin Console as a super admin.

**C1. Test user.** **Directory → People → Add person.** Set a password (*Set by admin*) and untick *User must
change password on first login*. Use this user for the demo, not your admin account.

**C2. Register the AI agent.** **Directory → AI Agents → Register AI agent.**

- Profile: name `HR Assistant Agent`, a description.
- User access and authentication: **Create a new OIDC app linked to this AI agent**.

**C3. The agent's credentials.** On the agent, open **Client registration**:

1. **Okta-generated client ID**, client authentication **Public/private key**.
2. **Add key** → paste `keys/agent_public_jwk.json` → **Save**.
3. Copy the client ID into `.env` as `OKTA_AGENT_CLIENT_ID`.
4. **Actions → Activate.**

**C4. The linked sign-in app.** **Applications and Resources → Applications** → the app linked to the agent.

1. **General → Edit:** grant type **Authorization Code**, sign-in redirect URI `http://localhost:8080/callback`.
2. **Client Credentials:** client authentication **JWT (JSON Web Token) assertion**. Tick **Require PKCE** if shown.
   Under **Public keys**, if the agent's key is not already listed, **Add key** → paste the same JWK.
3. Copy the app's client ID into `.env` as `OKTA_APP_CLIENT_ID`. Leave `OKTA_APP_CLIENT_SECRET`,
   `OKTA_APP_PRIVATE_KEY_PATH` and `OKTA_APP_KEY_ID` empty: sign-in then uses the agent's key.
   (If the app uses a client secret instead, put it in `OKTA_APP_CLIENT_SECRET`.)
4. **Assignments → Assign to People** → your test user.

**C5. Okta domain.** Your org URL without `-admin` (or your custom domain) → `.env` as `OKTA_DOMAIN`.

## Part D: Make the servers reachable from Okta

Okta discovers the MCP server's authorization server from the server's URL, so both local servers need public
HTTPS addresses. Okta never sends user traffic to them; the agent does.

**D1.** Install cloudflared (or use ngrok), then restart PyCharm so its terminal finds it:

```powershell
winget install --id Cloudflare.cloudflared
```

**D2.** Start two tunnels, each in its own terminal tab, and leave them running. The servers speak HTTPS, so the
tunnels connect over HTTPS and verify the certificate against the local CA:

```powershell
cloudflared tunnel --url https://localhost:8000 --origin-ca-pool keys/tls/ca.pem
```

```powershell
cloudflared tunnel --url https://localhost:9000 --origin-ca-pool keys/tls/ca.pem
```

If PowerShell says `cloudflared` is not recognized, use the full path:
`& "C:\Program Files (x86)\cloudflared\cloudflared.exe" tunnel --url https://localhost:8000 --origin-ca-pool keys/tls/ca.pem`.

**D3.** Put the two URLs in `.env`:

```ini
MCP_SERVER_URL=https://<tunnel-for-8000>/mcp
RESOURCE_AS_ISSUER=https://<tunnel-for-9000>
```

**D4.** Run **Start servers**.

**D5.** Run **Agent (discovery only)**. Expect a `401` pointing to the Protected Resource Metadata, your
authorization server URL, and `Accepts ID-JAG: True`.

Quick-tunnel URLs change on every restart. Then update `.env`, restart the servers, and update the MCP server in
Okta. Use a static domain if you run the demo often.

## Part E: Okta, part 2 (MCP server and policy)

**E1. Register the MCP server.** **Applications and Resources → MCP Servers → Add custom MCP.**
Name `HR MCP Server`, a description, **Resource identifier URL** = your `MCP_SERVER_URL`. **Save.**

**E2. Authorization server.** If Okta discovered it from the resource URL, click **Configure** to review it.
Otherwise **Add authorization server → External server** with your `RESOURCE_AS_ISSUER`.

**E3. Cross App Access.** On the authorization server page: **Cross App Access → Configure**.

- Subject format: the default (Okta user ID).
- Tenant ID: required by the form; any value works (for example `hr-demo`). This project does not use it.
- **Save → Done and close.**

**E4.** The MCP server's status should be **ACTIVE**. **INVALID** means Okta could not read the authorization
server's metadata: check the tunnels and servers, then D5.

**E5. Resource connection (the admin's policy).** **Directory → AI Agents → HR Assistant Agent → Resource
connections → Add resource connection.**

| Field | Value |
|---|---|
| Resource type | MCP server → `HR MCP Server` |
| HR Assistant Agent's client ID registered in HR MCP Server | `hr-agent` (must equal `RESOURCE_AS_CLIENT_ID`) |
| Scopes | `profile:read`, `tickets:write` (leave out `hr:write` on purpose) |

**E6. Final `.env`.**

```ini
OKTA_DOMAIN=https://<your-org>.okta.com
OKTA_APP_CLIENT_ID=0oa...          # C4
OKTA_APP_CLIENT_SECRET=            # empty: JWT assertion
OKTA_APP_PRIVATE_KEY_PATH=         # empty: agent's key
OKTA_APP_KEY_ID=                   # empty: agent's key ID
AGENT_REDIRECT_URI=http://localhost:8080/callback
OKTA_AGENT_CLIENT_ID=0oa...        # C3
OKTA_AGENT_PRIVATE_KEY_PATH=keys/agent_private.pem
OKTA_AGENT_KEY_ID=...              # B2
RESOURCE_AS_ISSUER=https://<tunnel-for-9000>
RESOURCE_AS_CLIENT_ID=hr-agent     # E5
RESOURCE_AS_CLIENT_SECRET=...      # B1
RESOURCE_ALLOWED_SCOPES=profile:read tickets:write hr:write
MCP_SERVER_URL=https://<tunnel-for-8000>/mcp
TLS_CERT_FILE=keys/tls/localhost.pem   # B4
TLS_KEY_FILE=keys/tls/localhost-key.pem
TLS_CA_FILE=keys/tls/ca.pem
```

Restart **Start servers** after any `.env` change: the servers read it only at startup.

## Part F: Run the demo

1. **Full flow:** run **3. Agent (full XAA flow)** and sign in as the test user (a private window helps if you
   are signed in as admin). Expect `whoami` and `create_ticket` ALLOWED, `update_salary_band` DENIED.
2. **Check the ID-JAG** in the `--show-tokens` output: `client_id` = `hr-agent`, `aud` = `RESOURCE_AS_ISSUER`,
   `resource` = `MCP_SERVER_URL`, and an `act` claim naming the agent.
3. **Enterprise policy:** set the run configuration's parameters to
   `--show-tokens --scopes "profile:read tickets:write hr:write"`. Okta refuses the token exchange.
4. **Kill switch:** in Okta, open the resource connection's **⋮ → Deactivate connection**, run again (refused),
   then **Activate connection**.
5. **Audit:** compare `logs/audit.jsonl` with **Reports → System Log**. Both carry the user ID and the agent ID.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Public key failed to add` / `Key 'use' must be 'sig'` | Copy the JWK from `keys/agent_public_jwk.json`, not the console |
| `cloudflared` is not recognized | Restart PyCharm fully (File → Exit), or use the full path (D2) |
| Okta: `authorizationEndpoint` required | The resource AS publishes one; restart it and let Okta re-read the metadata |
| `redirect_uri` error in the browser | C4: exactly `http://localhost:8080/callback` |
| `Okta code exchange failed ... invalid_client` | C4: add the agent's JWK to the linked app's public keys, or check `OKTA_APP_CLIENT_ID` |
| `User is not assigned to the client application` | C4: assign the test user |
| `invalid_client` at the token exchange | `OKTA_AGENT_CLIENT_ID` / `OKTA_AGENT_KEY_ID` wrong, or the key is missing on the agent (C3) |
| `requested_token_type ... not supported` | `OKTA_DOMAIN` must be the org URL, not a custom authorization server |
| MCP server **INVALID** in Okta | Tunnels or servers down, or `.env` URLs don't match the tunnels |
| `invalid_target` | Okta's resource identifier ≠ `MCP_SERVER_URL` |
| `ID-JAG audience is not this authorization server` | `RESOURCE_AS_ISSUER` ≠ the authorization server registered in E2 |
| `ID-JAG client_id does not match` | E5 client ID ≠ `RESOURCE_AS_CLIENT_ID` |
| Discovery gets `421` / `400` instead of `401` | Servers started before `.env` had the tunnel URLs: restart them |
| Everything broke after restarting cloudflared | New tunnel URLs: update `.env`, restart the servers, update E1 |
| Tunnel: `502 Bad Gateway`, or the probe fails through the tunnel | The tunnel must point at `https://localhost:...` with `--origin-ca-pool keys/tls/ca.pem` (D2) |
| `keys/tls/localhost.pem not found` | Run **Generate TLS certificate** (B4) |
| `CERTIFICATE_VERIFY_FAILED` | `TLS_CA_FILE` must be the CA that signed `TLS_CERT_FILE`; re-run B4 and restart the servers |
| `... is https, but TLS_CERT_FILE and TLS_KEY_FILE are empty` | Set the TLS files, or use `http://` URLs for plain HTTP |
| `Address already in use` | Stop old runs (Ctrl+F2) or check **Services** (Alt+8) |

For any denied token exchange, **Reports → System Log** in Okta shows the exact reason.
