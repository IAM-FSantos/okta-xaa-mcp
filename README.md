# Securing MCP Servers with Okta Cross App Access (XAA)

A working reference implementation of **enterprise-managed authorization for AI agents**: an AI agent
calls an MCP server on behalf of a signed-in user. Okta decides centrally whether that agent may
reach that server, and the MCP server knows exactly **who** the user is and **which agent** is acting.

No static API keys. No consent screen for each app. Every tool call is audited with both identities.

Built on:
- **Okta Cross App Access (XAA)**, Okta's implementation of the IETF draft
  [Identity Assertion JWT Authorization Grant (ID-JAG)](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/)
- The MCP extension [Enterprise-Managed Authorization](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization)
- OAuth standards: RFC 8693 (Token Exchange), RFC 7523 (JWT Bearer Grant), RFC 9728 (Protected Resource
  Metadata), RFC 8414 (AS Metadata), RFC 8707 (Resource Indicators), RFC 7636 (PKCE)

## How it works

```
 User            AI Agent                    Okta (IdP)              Resource AS            MCP Server
  |                 |                            |                   (localhost:9000)       (localhost:8000/mcp)
  |                 |-- 1. tools/list (no token) ---------------------------------------------->|
  |                 |<------------------------------------------- 401 + resource_metadata ------|
  |                 |-- discover PRM + AS metadata ------------------>|                        |
  |-- 2. sign in -->|--- OIDC code + PKCE ------>|                   |                        |
  |                 |<-------------- ID token ---|                   |                        |
  |                 |-- 3. token exchange ------>|  Okta checks the  |                        |
  |                 |   (ID token -> ID-JAG)     |  admin's resource |                        |
  |                 |<-------------- ID-JAG -----|  connection       |                        |
  |                 |-- 4. JWT bearer grant (ID-JAG) --------------->| validates ID-JAG       |
  |                 |<---------------- access token (aud = MCP) -----|                        |
  |                 |-- 5. tools/call + Bearer token ------------------------------------------>| checks scope
  |                 |<---------------------------------------------------------- result -------| for each tool
```

The key idea is that **Okta does not issue the MCP access token**. Okta issues an ID-JAG, a 5-minute,
signed statement that says "the enterprise allows agent X to access resource Y for user Z with these
scopes". The resource's own authorization server checks it and issues an access token bound to the
MCP server.

| Component | Folder | Role in XAA |
|---|---|---|
| AI agent | [`agent/`](agent) | *Requesting app.* Signs the user in, gets the ID-JAG, redeems it, calls tools |
| Resource AS | [`resource_as/`](resource_as) | *Resource authorization server.* Validates the ID-JAG ([`id_jag.py`](resource_as/id_jag.py)) and issues access tokens |
| MCP server | [`mcp_server/`](mcp_server) | *Protected resource.* Publishes PRM, validates tokens, checks a scope for each tool, writes the audit log |

## Prerequisites

- Python 3.11+ and [uv](https://docs.astral.sh/uv/)
- PyCharm 2024.3 or later (or any IDE)
- An Okta org with Cross App Access: **Directory → AI Agents** must be visible in the Admin Console

## 1. Set up the project in PyCharm

1. `git clone` this repo and open the folder in PyCharm.
2. Create the environment: `uv sync`. PyCharm detects `.venv`. If not, go to **Settings → Python Interpreter →
   Add Interpreter → uv** (or *Existing* → `.venv\Scripts\python.exe`).
3. Copy `.env.example` to `.env`.
4. Run **All tests** from the run configurations drop-down. All 16 should pass. They run without Okta
   (a fake IdP signs the ID-JAGs).
5. Run **Generate agent keys**. Keep the printed public JWK for Okta and put `OKTA_AGENT_KEY_ID` in `.env`.

The `.run/` folder contains shared run configurations: **Start servers** (the resource AS and the MCP server together),
**3. Agent (full XAA flow)**, **Agent (discovery only)**, **Generate agent keys** and **All tests**.

## 2. Configure Okta

> Okta's admin console changes often. If a label differs, see Okta's
> [XAA agent-to-app guide](https://developer.okta.com/docs/guides/xaa-agent-to-app/main/).

**a. Register the AI agent (the requesting app)**
1. **Directory → AI Agents → Register AI agent.** Name it `HR Assistant Agent`.
2. Under *User access and authentication*, choose **Create a new OIDC app linked to this AI agent**.
   - Sign-in redirect URI: `http://localhost:8080/callback`
   - Put its client ID (and secret, if it has one) in `.env` as `OKTA_APP_CLIENT_ID` / `OKTA_APP_CLIENT_SECRET`.
3. **Client registration** tab: **Okta-generated client ID** with **public/private key**. Add the public JWK from
   step 1.5. Put the client ID in `.env` as `OKTA_AGENT_CLIENT_ID`.
4. **Activate** the agent and assign your test user (or a group) to the linked app.

**b. Create the resource app (the MCP server)**
1. **Applications → Create App Integration → OIDC → Web Application.** Name it `HR MCP Server`.
2. Open it, then **Machine Assignments → Callers → Cross App Access (XAA) → Edit → Enable**:
   - Issuer URL: `http://localhost:9000` (must match `RESOURCE_AS_ISSUER`)
   - Audience: `http://localhost:9000`
   - Scopes: `profile:read`, `tickets:write`, `hr:write`

**c. Connect them (the admin's policy decision)**
1. **Directory → AI Agents → HR Assistant Agent → Resource connections → Add resource connection.**
2. Application instance: `HR MCP Server`.
3. *Client ID registered in HR MCP Server*: `hr-agent` (must match `RESOURCE_AS_CLIENT_ID`).
4. Resource identifier: `http://localhost:8000/mcp`.
5. Scopes: **Allow specific scopes**: `profile:read`, `tickets:write`. Leave out `hr:write` on purpose.

> If Okta rejects an `http://localhost` issuer URL, expose port 9000 through an HTTPS tunnel (for example
> `ngrok http 9000`) and use that URL for `RESOURCE_AS_ISSUER` and the Okta Issuer URL. Okta never calls
> the resource AS. The resource AS only fetches Okta's public keys.

## 3. Run the demo

1. Run **Start servers**.
2. Run **3. Agent (full XAA flow)**. Your browser opens for Okta sign-in, then the console shows each step
   and the decoded ID-JAG and access token.

What to look for:

| Moment | How | Expected |
|---|---|---|
| Discovery | **Agent (discovery only)** | `401` with `resource_metadata=...`, then the resource AS advertises the ID-JAG profile |
| Least privilege at the MCP server | Full flow | `whoami` and `create_ticket` are **ALLOWED**, `update_salary_band` is **DENIED** (`insufficient_scope`) |
| Enterprise policy at Okta | Add `--scopes "profile:read tickets:write hr:write"` to the agent run configuration | Okta refuses the token exchange because the admin did not allow `hr:write` |
| Audit | Open `logs/audit.jsonl` | Every decision records the user (`sub`) **and** the agent (`client_id`) |
| Kill switch | Remove the resource connection (or deactivate the agent) in Okta, then run the agent again | The token exchange fails, so no new access token can be issued |

## Security notes

- **The model choosing a tool is not authorization.** Each tool checks its own scope ([`mcp_server/auth.py`](mcp_server/auth.py)).
- **Audience binding everywhere.** The ID-JAG must be addressed to *this* AS, and the access token to *this* MCP server.
  Tokens are never passed through to other services.
- **No refresh tokens.** Access tokens last 10 minutes and ID-JAGs about 5 minutes, so revocation in Okta takes
  effect quickly and policy is re-evaluated on each exchange.
- **private_key_jwt** for the agent at Okta: no shared secret for the most sensitive call.
- **This is a demo.** The resource AS has a single client from `.env`, keys stored as files, and no ID-JAG `jti`
  replay cache. In production, use a client registry, a KMS/HSM for keys, and track replays as your threat model
  requires.
- Okta limits XAA to 250 ID-JAGs per user, per resource app, per month on standard SSO plans. XAA targets agents
  acting in a live user session, not background agents.

## Project layout

```
agent/          okta_login.py (OIDC + PKCE), discovery.py, xaa.py (token exchange + JWT bearer), mcp_calls.py
resource_as/    app.py (metadata, JWKS, /token), id_jag.py (every validation rule, documented)
mcp_server/     server.py (tools), auth.py (token verifier, per-tool scopes, audit)
common/         config.py, keys.py, audit.py
scripts/        gen_keys.py
tests/          fake_idp.py, test_resource_as.py (each ID-JAG rule), test_end_to_end.py (real servers)
.run/           PyCharm run configurations
```

## Troubleshooting

| Error | Likely cause |
|---|---|
| `invalid_client` at Okta | `OKTA_AGENT_CLIENT_ID` / key ID does not match the key uploaded in Okta |
| `requested_token_type ... not supported` | You are calling a custom authorization server. ID-JAGs come from the org server (`/oauth2/v1/token`) |
| `invalid_target` | `resource` does not match the resource identifier in the Okta resource connection |
| `unauthorized_client` / scope error at Okta | You asked for a scope the resource connection does not allow (this is the policy working) |
| `ID-JAG audience is not this authorization server` | The Okta Issuer URL / Audience differs from `RESOURCE_AS_ISSUER` |
| `ID-JAG client_id does not match` | The resource connection's client ID differs from `RESOURCE_AS_CLIENT_ID` |

## License

Choose a license (for example MIT) and add a `LICENSE` file before publishing.
