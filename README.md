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

> Part 4 of my *Identity for the AI Era* series. The companion LinkedIn article walks through the design and a real run.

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

### 1. Run it without Okta (2 minutes)

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```powershell
git clone https://github.com/IAM-FSantos/okta-xaa-mcp.git
cd okta-xaa-mcp
uv sync
uv run pytest
```

The 20 tests start the real authorization server and MCP server, with a **fake IdP** standing in for Okta. They
cover every ID-JAG check, discovery, per-tool scopes and the agent identity chain.

### 2. Run it with your Okta org

You need an Okta org with Cross App Access (**Directory → AI Agents** visible in the Admin Console) and a
super admin account. The full click-by-click guide, including PyCharm setup, is in
**[docs/SETUP.md](docs/SETUP.md)**. In short:

1. `uv run python scripts/gen_keys.py`: creates the agent's key pair.
2. In Okta: register the **AI agent** (with that key), configure its linked sign-in app, register the
   **MCP server** under *Applications and Resources → MCP Servers*, enable **Cross App Access** on its
   authorization server, and add a **resource connection** with the scopes you allow.
3. Expose the two local servers over HTTPS (for example Cloudflare quick tunnels): Okta discovers the MCP
   server's authorization server from its URL.
4. Copy `.env.example` to `.env` and fill it in.
5. Start the servers and the agent:

```powershell
uv run python -m resource_as
uv run python -m mcp_server
uv run python -m agent --show-tokens
```

PyCharm users: the `.run/` folder adds shared run configurations: **Start servers**,
**3. Agent (full XAA flow)**, **Agent (discovery only)**, **Generate agent keys** and **All tests**.

### Things to try

| Try | How | Expected |
|---|---|---|
| Discovery | `python -m agent --probe` | `401` → Protected Resource Metadata → AS that accepts ID-JAGs |
| Least privilege | the full run | `whoami` and `create_ticket` allowed, `update_salary_band` denied |
| Enterprise policy | `python -m agent --scopes "profile:read tickets:write hr:write"` | Okta refuses the token exchange: the admin never allowed `hr:write` |
| Kill switch | deactivate the resource connection in Okta, run again | Token exchange fails: no new tokens for that agent |
| Audit | open `logs/audit.jsonl` next to Okta's System Log | Same user ID and agent ID on both sides |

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
common/           Config, keys, private_key_jwt client assertions, audit logging
scripts/          gen_keys.py: the agent's key pair and Okta-ready public JWK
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
