# Securing MCP Servers with Okta Cross App Access (XAA)

![Who is your agent acting for? The access token carries the user (sub) and the agent (act), issued through Okta Cross App Access](docs/img/cover.png)

**Who is your AI agent acting for?** This repository is a working reference implementation of
**enterprise-managed authorization for AI agents**. An AI agent calls an
[MCP](https://modelcontextprotocol.io) server on behalf of a signed-in user, and:

- **Okta decides** whether this agent may reach this MCP server, for this user, with which scopes.
- **The resource verifies** Okta's decision (an ID-JAG) and issues a short-lived token bound to one MCP server.
- **Every tool enforces** its own scope, and every decision is logged with **both the user and the agent**.

No static API keys. No consent screen for each app. One switch in Okta to stop an agent.

Tested end to end against a real Okta org. All tests also run **without** Okta.

> From my *Identity for the AI Era* series. The companion LinkedIn article walks through the design and a real run.

---

## Contents

- [How it works](#how-it-works)
- [What a real run looks like](#what-a-real-run-looks-like)
- [Quick start](#quick-start)
- [Project layout](#project-layout)
- [The eight checks on an ID-JAG](#the-eight-checks-on-an-id-jag)
- [Audit trail: user and agent](#audit-trail-user-and-agent)
- [Security notes](#security-notes)
- [Standards used](#standards-used)
- [Troubleshooting](#troubleshooting)

## How it works

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Agent as AI agent<br/>(requesting app)
    participant Okta as Okta<br/>(enterprise IdP)
    participant AS as Resource<br/>authorization server
    participant MCP as MCP server

    Agent->>MCP: tools/list (no token)
    MCP-->>Agent: 401 + resource_metadata (RFC 9728)
    Agent->>AS: GET /.well-known/oauth-authorization-server
    AS-->>Agent: issuer, token endpoint, ID-JAG profile supported
    User->>Agent: Sign in
    Agent->>Okta: OIDC Authorization Code + PKCE (private_key_jwt)
    Okta-->>Agent: ID token
    Agent->>Okta: Token exchange: ID token → ID-JAG (RFC 8693)
    Note over Okta: Checks the admin's resource connection:<br/>this agent, this MCP server, these scopes
    Okta-->>Agent: ID-JAG (5 min, aud = resource AS)
    Agent->>AS: JWT bearer grant with the ID-JAG (RFC 7523)
    Note over AS: 8 checks, then scope down
    AS-->>Agent: Access token (10 min, aud = MCP server, no refresh token)
    Agent->>MCP: tools/call + Bearer token
    Note over MCP: Scope check per tool + audit line
    MCP-->>Agent: Result, or insufficient_scope
```

**The key idea: Okta does not issue the MCP access token.** Okta issues an **ID-JAG** (Identity Assertion
JWT Authorization Grant): a 5-minute signed statement that says *"the enterprise allows agent X to reach
resource Y for user Z with these scopes"*. The resource's own authorization server validates it and issues
an access token bound to the MCP server. The resource keeps the final say.

| Component | Folder | Role in XAA |
|---|---|---|
| AI agent | [`agent/`](agent) | *Requesting app.* Discovers the AS, signs the user in, gets the ID-JAG, redeems it, calls tools |
| Resource authorization server | [`resource_as/`](resource_as) | Validates the ID-JAG ([`id_jag.py`](resource_as/id_jag.py)) and issues access tokens |
| MCP server | [`mcp_server/`](mcp_server) | *Protected resource.* Publishes metadata, validates tokens, checks a scope per tool, writes the audit log |
| Okta | your org | *Enterprise IdP.* Holds the policy: which agent may reach which MCP server, with which scopes |

The demo MCP server exposes three HR tools with increasing risk:

| Tool | Scope | Risk |
|---|---|---|
| `whoami` | `profile:read` | Low |
| `create_ticket` | `tickets:write` | Medium |
| `update_salary_band` | `hr:write` | High: deliberately **not** granted in the demo |

## What a real run looks like

Output from a run against a real Okta org (URLs, IDs and the email redacted):

```text
[1] Discovery: calling https://<mcp-server>/mcp without a token
  401 WWW-Authenticate: Bearer error="invalid_token", resource_metadata="https://<mcp-server>/.well-known/oauth-protected-resource/mcp"
  Authorization server: https://<resource-as>
  Accepts ID-JAG:       True

[2] User signs in to the agent with Okta (Authorization Code + PKCE)
  Got a verified ID token.

[3] Token exchange at Okta: ID token -> ID-JAG (Okta checks the admin's resource connection)
  --- ID-JAG (issued by Okta) ---
  header: {"typ": "oauth-id-jag+jwt", "alg": "RS256", "kid": "..."}
  claims: {
    "iss": "https://<okta-org>",
    "sub": "00u<redacted>",
    "sub_profile": "user",
    "aud": "https://<resource-as>",
    "resource": "https://<mcp-server>/mcp",
    "client_id": "hr-agent",
    "scope": "profile:read tickets:write",
    "act": { "sub": "wlp<redacted>", "sub_profile": "ai_agent web_app" },
    ...
  }

[4] JWT bearer grant at the resource AS: ID-JAG -> MCP access token
  Got an access token. scope='profile:read tickets:write' expires_in=600s
  --- Access token (issued by the resource AS) ---
  claims: {
    "iss": "https://<resource-as>",
    "sub": "00u<redacted>",
    "aud": "https://<mcp-server>/mcp",
    "scope": "profile:read tickets:write",
    "act": {
      "iss": "https://<okta-org>",
      "sub": "wlp<redacted>",
      "sub_profile": "ai_agent web_app",
      "client_id": "hr-agent"
    },
    ...
  }

[5] Calling MCP tools with the access token
  ALLOWED  whoami
  ALLOWED  create_ticket
  DENIED   update_salary_band
    insufficient_scope: 'update_salary_band' requires the 'hr:write' scope
```

Note the `act` claim: **Okta names the AI agent itself**, separately from the user. The resource carries it
into its own access token, the tools and every audit line.

## Quick start

There are two ways to run it:

| Path | Time | What you need |
|---|---|---|
| [A. Without Okta](#a-run-it-without-okta) | 2 minutes | Python 3.11+ and [uv](https://docs.astral.sh/uv/) |
| [B. End to end with your Okta org](#b-run-it-end-to-end-with-your-okta-org) | 30 to 45 minutes | The above, plus an Okta org with Cross App Access and a tunnel tool |

### A. Run it without Okta

```powershell
git clone https://github.com/IAM-FSantos/okta-xaa-mcp.git
cd okta-xaa-mcp
uv sync
uv run pytest
```

The 22 tests start the real authorization server and MCP server **over HTTPS** (with a throwaway local CA), and a
**fake IdP** standing in for Okta. They cover every ID-JAG check, discovery, per-tool scopes, the agent identity
chain and certificate verification.

### B. Run it end to end with your Okta org

**Before you start, check that you have:**

- An Okta org where **Directory → AI Agents** is visible in the Admin Console (Cross App Access enabled), and a
  super admin account.
- [cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) (or
  ngrok) to give the two local servers public HTTPS URLs. On Windows:
  `winget install --id Cloudflare.cloudflared`.
- Step A done: `uv sync` run and the tests passing.

The order matters: Okta needs the agent's public key first, and the MCP server must be **running and reachable**
before you register it in Okta, because Okta reads its authorization server's metadata from the URL.

```mermaid
flowchart LR
    S1["1. Local keys<br/>and secret"] --> S2["2. Okta: user,<br/>agent, sign-in app"]
    S2 --> S3["3. Tunnels and<br/>servers running"]
    S3 --> S4["4. Okta: MCP server,<br/>XAA, resource connection"]
    S4 --> S5["5. Run the agent"]
```

#### Step 1. Local keys, certificate and secret

```powershell
Copy-Item .env.example .env                                    # macOS/Linux: cp .env.example .env
uv run python scripts/gen_keys.py                              # the agent's key pair
uv run python scripts/gen_tls_cert.py                          # the servers' HTTPS certificate
uv run python -c "import secrets; print(secrets.token_urlsafe(32))"   # the resource AS client secret
```

- `gen_keys.py` writes `keys/agent_private.pem` (git-ignored, never share it) and `keys/agent_public_jwk.json`
  (the public key for Okta). Copy the printed `OKTA_AGENT_KEY_ID=...` into `.env`.
- `gen_tls_cert.py` writes a private local CA and a certificate for `localhost` to `keys/tls/` (git-ignored). Both
  servers serve HTTPS with it, and the agent and servers trust that CA (`TLS_CA_FILE`) on top of the public CAs:
  certificates are always verified, never skipped. See [HTTPS](#https) for details and options.
- Put the random string in `.env` as `RESOURCE_AS_CLIENT_SECRET`.
- When Okta asks for the public key, **open `keys/agent_public_jwk.json` and copy its single line**. Copying it
  from the console can break it (`Key 'use' must be 'sig'`).

#### Step 2. Okta: user, AI agent and sign-in app

In the Okta Admin Console, as a super admin:

1. **Test user.** **Directory → People → Add person.** Choose *Set by admin* for the password and untick
   *User must change password on first login*. Use this user for the demo, not your admin account.
2. **Register the AI agent.** **Directory → AI Agents → Register AI agent.**
   - Name `HR Assistant Agent`, plus a description.
   - User access and authentication: **Create a new OIDC app linked to this AI agent**.
3. **The agent's credentials.** On the agent, open **Client registration**:
   - **Okta-generated client ID**, client authentication **Public/private key**.
   - **Add key** → paste `keys/agent_public_jwk.json` → **Save**.
   - Copy the client ID into `.env` as `OKTA_AGENT_CLIENT_ID`.
   - **Actions → Activate.**
4. **The linked sign-in app.** **Applications and Resources → Applications** → the OIDC app created with the agent:
   - **General → Edit:** grant type **Authorization Code**; sign-in redirect URI exactly
     `http://localhost:8080/callback`.
   - **Client Credentials:** client authentication **JWT (JSON Web Token) assertion**; tick **Require PKCE** if
     shown. Under **Public keys**, if the agent's key is not listed, **Add key** → paste the same JWK.
   - Copy the app's client ID into `.env` as `OKTA_APP_CLIENT_ID`. Leave `OKTA_APP_CLIENT_SECRET`,
     `OKTA_APP_PRIVATE_KEY_PATH` and `OKTA_APP_KEY_ID` empty: the sign-in then uses the agent's key.
   - **Assignments → Assign → Assign to People** → your test user.
5. **Okta domain.** Put your org URL in `.env` as `OKTA_DOMAIN`, for example `https://acme.okta.com`.
   Not the `-admin` URL, and not a custom authorization server URL (`/oauth2/default`).

#### Step 3. Make the servers reachable, then start them

Start two tunnels, each in its own terminal, and leave them running. The servers speak HTTPS, so the tunnels
connect to them over HTTPS and verify their certificate against the local CA:

```powershell
cloudflared tunnel --url https://localhost:8000 --origin-ca-pool keys/tls/ca.pem    # the MCP server
cloudflared tunnel --url https://localhost:9000 --origin-ca-pool keys/tls/ca.pem    # the resource AS
```

Each prints a `https://<random>.trycloudflare.com` URL. Put them in `.env`:

```ini
MCP_SERVER_URL=https://<tunnel-for-8000>/mcp
RESOURCE_AS_ISSUER=https://<tunnel-for-9000>
```

Then start the two servers, each in its own terminal, and check discovery through the tunnel:

```powershell
uv run python -m resource_as          # https://localhost:9000
uv run python -m mcp_server           # https://localhost:8000
uv run python -m agent --probe        # discovery only, no sign-in
```

The probe must show a `401` with a `resource_metadata` URL, your `RESOURCE_AS_ISSUER` as the authorization
server, and `Accepts ID-JAG: True`. Do not go on to step 4 until it does: Okta performs the same discovery.

> Quick-tunnel URLs change every time cloudflared restarts. When they do, update `.env`, restart both servers and
> update the MCP server's URL in Okta (step 4.1). Use a named tunnel or a static ngrok domain if you run the demo
> often.

#### Step 4. Okta: MCP server, Cross App Access and the resource connection

1. **Register the MCP server.** **Applications and Resources → MCP Servers → Add custom MCP.** Name
   `HR MCP Server`, a description, and **Resource identifier URL** = your `MCP_SERVER_URL`, exactly
   (`https://<tunnel-for-8000>/mcp`). **Save.**
2. **Its authorization server.** Okta discovers it from the URL: click **Configure** to review it. If it was not
   discovered, **Add authorization server → External server** with your `RESOURCE_AS_ISSUER`.
3. **Enable Cross App Access.** On the authorization server page: **Cross App Access → Configure**. Keep the
   default subject format (Okta user ID). The form requires a tenant ID: any value works (for example
   `hr-demo`); this project does not use it. **Save → Done and close.**
4. **Check the status.** The MCP server must be **ACTIVE**. **INVALID** means Okta could not read the
   authorization server's metadata: check that the tunnels and servers are running, and re-run the probe.
5. **Add the resource connection (the admin's policy).** **Directory → AI Agents → HR Assistant Agent →
   Resource connections → Add resource connection:**

   | Field | Value |
   |---|---|
   | Resource type | MCP server → `HR MCP Server` |
   | *HR Assistant Agent's client ID registered in HR MCP Server* | `hr-agent` (must equal `RESOURCE_AS_CLIENT_ID` in `.env`) |
   | Scopes | `profile:read` and `tickets:write`. Leave out `hr:write` on purpose |

Your `.env` should now look like this:

```ini
OKTA_DOMAIN=https://<your-org>.okta.com             # step 2.5
OKTA_APP_CLIENT_ID=0oa...                           # step 2.4, the linked sign-in app
OKTA_APP_CLIENT_SECRET=                             # empty: JWT assertion with the agent's key
OKTA_APP_PRIVATE_KEY_PATH=
OKTA_APP_KEY_ID=
AGENT_REDIRECT_URI=http://localhost:8080/callback
OKTA_AGENT_CLIENT_ID=0oa...                         # step 2.3, the AI agent
OKTA_AGENT_PRIVATE_KEY_PATH=keys/agent_private.pem
OKTA_AGENT_KEY_ID=...                               # step 1, printed by gen_keys.py
RESOURCE_AS_ISSUER=https://<tunnel-for-9000>        # step 3
RESOURCE_AS_CLIENT_ID=hr-agent                      # step 4.5
RESOURCE_AS_CLIENT_SECRET=...                       # step 1
RESOURCE_ALLOWED_SCOPES=profile:read tickets:write hr:write
MCP_SERVER_URL=https://<tunnel-for-8000>/mcp        # step 3
TLS_CERT_FILE=keys/tls/localhost.pem                # step 1, gen_tls_cert.py
TLS_KEY_FILE=keys/tls/localhost-key.pem
TLS_CA_FILE=keys/tls/ca.pem
```

The servers read `.env` only at startup: **restart both** after any change.

#### Step 5. Run the full flow

```powershell
uv run python -m agent --show-tokens
```

1. A browser opens on Okta's sign-in page. Sign in as the **test user** (use a private window if your browser is
   signed in as the admin). The agent receives the callback on `http://localhost:8080/callback`.
2. The terminal then shows the five steps from [What a real run looks like](#what-a-real-run-looks-like):
   discovery, sign-in, ID-JAG from Okta, access token from the resource AS, and the tool calls.
3. **Expected result:** `whoami` and `create_ticket` **ALLOWED**, `update_salary_band` **DENIED** with
   `insufficient_scope`.
4. **Check the ID-JAG** printed by `--show-tokens`: `client_id` = `hr-agent`, `aud` = your `RESOURCE_AS_ISSUER`,
   `resource` = your `MCP_SERVER_URL`, and an `act` claim naming the agent.

If a step fails, the agent prints which party refused and why. See [Troubleshooting](#troubleshooting) and
Okta's **Reports → System Log**.

PyCharm users: the `.run/` folder adds shared run configurations (**Start servers**, **3. Agent (full XAA flow)**,
**Agent (discovery only)**, **Generate agent keys**, **Generate TLS certificate**, **All tests**). [docs/SETUP.md](docs/SETUP.md) is the same
guide written for PyCharm.

### HTTPS

Both local servers serve HTTPS by default, on `https://localhost:9000` (resource AS) and
`https://localhost:8000/mcp` (MCP server), with the certificate from `scripts/gen_tls_cert.py`.

| Setting | Default | Meaning |
|---|---|---|
| `TLS_CERT_FILE` | `keys/tls/localhost.pem` | Certificate both servers present |
| `TLS_KEY_FILE` | `keys/tls/localhost-key.pem` | Its private key |
| `TLS_CA_FILE` | `keys/tls/ca.pem` | Extra CA the agent and servers trust, on top of the public CAs (Okta's certificate is verified as usual) |

- **Browsers and curl** do not trust the local CA. Pass it explicitly (`curl --cacert keys/tls/ca.pem ...`), import
  `keys/tls/ca.pem` into your OS trust store, or use [mkcert](https://github.com/FiloSottile/mkcert) and point the
  three settings at its files.
- **Plain HTTP**, for example behind a tunnel or proxy that terminates TLS: set `TLS_CERT_FILE` and `TLS_KEY_FILE`
  to empty and use `http://` URLs for local runs. The servers refuse to start with an `https://localhost` URL and no
  certificate, so a mismatch shows up at once.
- The agent's sign-in callback stays on `http://localhost:8080/callback`: it never leaves the machine, and Okta
  allows `http` for loopback redirect URIs.

### Things to try

| Try | How | Expected |
|---|---|---|
| Discovery | `uv run python -m agent --probe` | `401` → Protected Resource Metadata → AS that accepts ID-JAGs |
| Least privilege | the full run | `whoami` and `create_ticket` allowed, `update_salary_band` denied |
| Enterprise policy | `uv run python -m agent --scopes "profile:read tickets:write hr:write"` | Okta refuses the token exchange: the admin never allowed `hr:write` |
| Kill switch | in Okta, the resource connection's **⋮ → Deactivate connection**, then run again | Token exchange fails: no new tokens for that agent. **Activate connection** to restore |
| Audit | open `logs/audit.jsonl` next to Okta's **Reports → System Log** | Same user ID and agent ID on both sides |

## Project layout

```
agent/            The AI agent (requesting app)
  discovery.py      401 → Protected Resource Metadata → AS metadata
  okta_login.py     OIDC Authorization Code + PKCE, private_key_jwt or client secret
  xaa.py            Token exchange at Okta (ID-JAG) and JWT bearer grant at the resource AS
  mcp_calls.py      MCP client calls with the access token
resource_as/      The resource's authorization server
  id_jag.py         The eight ID-JAG checks, each documented
  app.py            Metadata, JWKS, /token, /authorize (always refuses)
mcp_server/       The protected MCP server
  server.py         Demo tools
  auth.py           Token verification, scope check per tool, audit
common/           Config, keys, private_key_jwt client assertions, audit logging, TLS (tls.py)
scripts/          gen_keys.py: the agent's key pair and Okta-ready public JWK
                  gen_tls_cert.py: local CA and localhost certificate for HTTPS
tests/            Fake IdP, unit tests for each check, end-to-end tests with real servers
docs/SETUP.md     Step-by-step PyCharm + Okta setup
.run/             PyCharm run configurations
```

## The eight checks on an ID-JAG

[`resource_as/id_jag.py`](resource_as/id_jag.py) refuses an ID-JAG unless all eight hold. Each one has its own test.

| # | Check | What it stops |
|---|---|---|
| 1 | Header `typ` is `oauth-id-jag+jwt` | An ID token or access token passed off as a grant |
| 2 | Signature verifies against the IdP's JWKS | Forged grants |
| 3 | `iss` is the trusted Okta org | Grants from another IdP |
| 4 | `aud` is this authorization server | A grant minted for a different app |
| 5 | `exp` is in the future | Replay of old grants |
| 6 | `client_id` equals the authenticated client | Agent A redeeming agent B's grant |
| 7 | `resource` is this MCP server | A grant for one server used on another |
| 8 | Scopes cut down to what the resource allows | The IdP granting more than the resource honours |

For check 6, the Okta resource connection records the agent's client ID **as the resource knows it**
(`hr-agent` here). Okta writes that value into the ID-JAG's `client_id`, and the resource refuses the
ID-JAG from any other client.

## Audit trail: user and agent

Every decision writes one JSON line to `logs/audit.jsonl`:

```json
{"component": "mcp_server", "event": "tool_call", "outcome": "denied",
 "sub": "00u<redacted>", "client_id": "hr-agent",
 "agent_id": "wlp<redacted>", "agent_profile": "ai_agent web_app",
 "tool": "update_salary_band", "required_scope": "hr:write",
 "token_scopes": ["profile:read", "tickets:write"]}
```

`agent_id` is the ID **Okta** assigned to the agent, so these lines join directly with Okta's System Log.
Records created by tools (a ticket here) store the same agent ID and its issuer.

## Security notes

- **The model choosing a tool is not authorization.** Each tool checks its own scope.
- **Audience binding at every hop.** The ID-JAG is addressed to *this* authorization server, the access token to
  *this* MCP server. Tokens are never passed through to other services.
- **Short lifetimes, no refresh tokens.** ID-JAG about 5 minutes, access token 10. The agent must go back to Okta,
  so policy is re-evaluated and revocation takes effect quickly.
- **`private_key_jwt` everywhere at Okta**: no client secret for the sign-in or the token exchange.
- **Interactive authorization is disabled at the resource.** `/authorize` exists because Okta requires the
  metadata field, but it always answers `access_denied`.
- **HTTPS on every hop.** Both local servers serve TLS, and every client verifies certificates: the local CA is
  added to the public CAs, verification is never turned off.
- **DNS-rebinding protection stays on** for the MCP server; a public tunnel host is added explicitly.
- **This is a reference implementation, not a product.** One client from `.env`, keys stored as files, no
  ID-JAG `jti` replay cache. In production: a client registry, keys in a KMS/HSM, replay tracking matched to your
  threat model, and TLS terminated by real infrastructure rather than tunnels.
- Okta's XAA is designed for agents acting within a **live user session**, and limits usage per user per resource
  app per month on standard SSO plans. Autonomous background agents need a different pattern.

## Standards used

| Standard | Used for |
|---|---|
| [draft-ietf-oauth-identity-assertion-authz-grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/) | The ID-JAG itself |
| [MCP Enterprise-Managed Authorization](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization) | XAA for MCP servers |
| [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) | Token exchange at Okta; the `act` claim |
| [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) | JWT bearer grant; `private_key_jwt` |
| [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) | Protected Resource Metadata (discovery from a 401) |
| [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) | Authorization Server Metadata |
| [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) | Resource indicators (audience binding) |
| [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) | JWT access tokens (`at+jwt`) |
| [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636) | PKCE |

Okta documentation: [Cross App Access concepts](https://developer.okta.com/docs/concepts/xaa/) ·
[Add an MCP server](https://help.okta.com/oie/en-us/content/topics/ai-agents/ai-agent-mcp-server.htm) ·
[Configure XAA for an MCP server](https://help.okta.com/oie/en-us/content/topics/ai-agents/ai-agent-mcp-server-xaa.htm)

## Troubleshooting

The most common errors and their fixes are in [docs/SETUP.md](docs/SETUP.md#troubleshooting). For any denied
token exchange, Okta's **Reports → System Log** shows the exact reason.

## License

[MIT](LICENSE)
