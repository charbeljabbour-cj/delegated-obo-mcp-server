# delegated-obo-mcp-server

A user-delegated **Model Context Protocol (MCP) server** in Python 3.11+ that uses the
**OAuth 2.0 On-Behalf-Of (OBO)** token exchange so every downstream CRM and mail call runs
strictly as the signed-in user. Row-level security stays in the downstream systems, where it
belongs, instead of being re-implemented on top of a shared service principal.

- Inbound JWT validation against JWKS: `iss`, `aud`, `exp`, `nbf`, `scp`, `tid`, `azp`, RS256 only.
- OBO exchange in two styles: Entra style `jwt-bearer` (`requested_token_use=on_behalf_of`) and
  RFC 8693 `token-exchange`, authenticated with an RFC 7523 certificate client assertion (no secrets).
- Per-user, per-scope token cache keyed by tenant + user + scopes + hashed assertion, with
  expiry skew, identity re-checks on every hit, LRU bounds, and stampede control.
- Consent and step-up surfaced as structured MCP tool errors (`consent_required`,
  `interaction_required` with a claims challenge, `insufficient_scope` with a `WWW-Authenticate` hint).
- Mock multi-tenant Dynamics-like CRM and Graph-like mail APIs that enforce row-level security
  purely from the delegated token (tenant, owner, team).
- Official `mcp` Python SDK (FastMCP) over streamable HTTP with OAuth protected resource metadata.
- Audit log and OpenTelemetry spans that are tested to never contain token material.
- Dockerfile and Azure Terraform (Container Apps, Key Vault certificate credential, Entra app
  registration via the `azuread` provider).

Everything runs offline and deterministically: signing keys are generated at runtime, the
identity provider is an in-process mock, and all data is synthetic.

## Why delegation

| | Shared service principal | User-delegated OBO (this repo) |
| --- | --- | --- |
| Who the downstream API sees | The MCP server | The signed-in user |
| Where row-level security lives | Re-implemented in the MCP server | In the downstream system, unchanged |
| Blast radius of a server bug or prompt injection | Everything the principal can read | Only what the calling user can already read |
| Consent and conditional access (MFA) | Bypassed | Enforced per user, surfaced to the agent |
| Audit trail in the downstream system | One technical identity | Real user identities |

The sibling project [enterprise-mcp-gateway](https://github.com/charbeljabbour-cj/enterprise-mcp-gateway)
covers the service principal pattern (RBAC and approvals). This project covers the delegated one.

## Architecture

```mermaid
flowchart LR
    U["User"] --> C["MCP client / agent host<br/>(public client: agent-host)"]
    C -- "Bearer token<br/>aud=api://obo-mcp-server<br/>scp=crm.read mail.read" --> S
    subgraph S["delegated-obo-mcp-server"]
        V["TokenValidator<br/>JWKS, iss, aud, exp, nbf, tid, azp, scp"]
        P["Tool policy<br/>inbound scope step-up"]
        B["OboTokenBroker<br/>client assertion + per-user cache"]
        T["DelegatedToolService<br/>narrow-only arguments"]
        A["Audit log + OTel spans<br/>(redacted)"]
        V --> P --> B --> T
        T --> A
    end
    B -- "OBO / token-exchange" --> I["Identity provider<br/>(mock or Entra)"]
    C -. "sign-in" .-> I
    T -- "Bearer token<br/>aud=api://mock-crm, user oid/tid/groups" --> CRM["CRM API<br/>RLS: tenant + owner + team"]
    T -- "Bearer token<br/>aud=api://mock-mail, user oid/tid" --> MAIL["Mail API<br/>own mailbox only"]
```

## On-Behalf-Of flow

```mermaid
sequenceDiagram
    autonumber
    participant User
    participant Client as MCP client (agent-host)
    participant IdP as Identity provider
    participant MCP as MCP server (obo-mcp-server)
    participant CRM as CRM API

    User->>Client: Sign in
    Client->>IdP: Authorization code flow
    IdP-->>Client: Access token (aud=api://obo-mcp-server, scp=crm.read)
    Client->>MCP: tools/call search_accounts + Authorization: Bearer
    MCP->>IdP: GET JWKS (cached by kid, rate-limited refresh)
    MCP->>MCP: Validate iss, aud, exp, nbf, tid, azp, scp and check tool scope
    alt cache hit for (tid, oid, scopes, hash(assertion))
        MCP->>MCP: Re-check cached token oid and tid match caller
    else cache miss
        MCP->>IdP: POST /{tid}/oauth2/v2.0/token<br/>grant=jwt-bearer, requested_token_use=on_behalf_of,<br/>assertion, scope=api://mock-crm/CRM.Read,<br/>client_assertion (RFC 7523, single-use jti)
        IdP->>IdP: Verify client, assertion audience, consent, MFA policy
        alt consent or MFA missing
            IdP-->>MCP: invalid_grant + consent_required / interaction_required + claims
            MCP-->>Client: isError result {code, required_scopes, claims_challenge}
        else ok
            IdP-->>MCP: Downstream token (aud=api://mock-crm, oid, tid, groups, act=obo-mcp-server)
        end
    end
    MCP->>CRM: GET /accounts + Bearer downstream token
    CRM->>CRM: Validate token, apply RLS from tid/oid/groups only
    CRM-->>MCP: Rows the user may see
    MCP-->>Client: Structured result (audited, token never logged)
```

## Tools

| Tool | Inbound MCP scope | Downstream OBO scope | Notes |
| --- | --- | --- | --- |
| `whoami` | any delegated token | none | User, tenant, scopes, MFA flag. Never the token. |
| `search_accounts` | `crm.read` | `api://mock-crm/CRM.Read` | `query` is a literal substring; `filter` uses the narrow-only grammar. |
| `get_opportunity` | `crm.read` | `api://mock-crm/CRM.Read` | Hidden and missing both return `not_found`. |
| `list_account_contacts` | `crm.read` | `api://mock-crm/CRM.Read` | Account must be visible to the caller. |
| `list_my_emails` | `mail.read` | `api://mock-mail/Mail.Read` | Always the caller's own mailbox. |
| `draft_email` | `mail.draft` | `api://mock-mail/Mail.ReadWrite` | Write tool: explicit scope, consent, and MFA. Creates drafts only. |

Tool failures are returned as `CallToolResult` with `isError: true` and structured content:

```json
{
  "error": {
    "code": "insufficient_scope",
    "message": "tool 'draft_email' requires the 'mail.draft' scope",
    "required_scopes": ["api://obo-mcp-server/mail.draft"],
    "www_authenticate": "Bearer error=\"insufficient_scope\", scope=\"api://obo-mcp-server/mail.draft\""
  }
}
```

## Quickstart

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --extra dev

uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src
uv run pytest -v

# Offline security demo (exit code 1 if any check fails)
uv run obo-mcp demo
uv run obo-mcp demo --grant-style rfc8693
```

Demo output:

```text
delegated-obo-mcp-server offline demo (grant style: entra_obo)
  [PASS] user sees only own and team rows
  [PASS] user B cannot read user A record
  [PASS] cross-tenant access blocked
  [PASS] prompt-injection argument cannot widen RLS
  [PASS] OData filter injection rejected
  [PASS] write tool requires inbound scope (step-up)
  [PASS] write tool requires downstream consent
  [PASS] write tool requires MFA claims challenge
  [PASS] expired assertion rejected
  [PASS] OBO cache reuses per-user token
  [PASS] audit log contains no tokens
11/11 checks passed
```

### Local sandbox over streamable HTTP

The sandbox serves the MCP endpoint plus the mock identity provider and mock APIs in one
process, bound to loopback. It adds a dev-only sign-in endpoint that mints user tokens, so it
refuses to bind to a non-loopback host unless `--allow-remote-sandbox` is passed.

```bash
# Terminal 1
uv run obo-mcp serve --mode sandbox --port 8000

# Terminal 2: signs in as two synthetic users and calls tools as each
uv run python examples/sandbox_client.py http://127.0.0.1:8000
```

An unauthenticated request receives `401` with a `WWW-Authenticate` header that points at
`/.well-known/oauth-protected-resource/mcp` (RFC 9728 protected resource metadata).

Synthetic directory: `user-alice` and `user-carol` (tenant-alpha, team-north), `user-bob`
(tenant-alpha, team-south), `user-dave` (tenant-beta, team-east). Alice consented to all
downstream scopes, Bob only to read scopes, Carol only to CRM; tenant-beta has admin consent for
read scopes. `Mail.ReadWrite` requires an MFA sign-in.

### Production mode

`obo-mcp serve --mode entra` reads `.env.example` style variables: the authority, the API
audience, tenant and client allowlists, a PKCS#12 certificate credential (base64, normally a Key
Vault secret reference), and the base URLs and OBO scopes of the downstream CRM and mail
**facades**. The server speaks a small REST contract (`/accounts`, `/opportunities/{id}`,
`/accounts/{id}/contacts`, `/me/messages`, `/me/drafts`) so a thin facade in front of a real
system keeps that system's own delegated security model in force.

## Security properties and where they are tested

| Property | Tests |
| --- | --- |
| User A cannot read user B's records (owner and team RLS) | `tests/test_row_level_security.py` |
| Cross-tenant reads blocked, tenant allowlist on `tid`, issuer bound to `tid` | `test_row_level_security.py`, `test_token_validation.py` |
| Prompt-injection arguments (`ignore RLS, owner=*`, `' or 1 eq 1 --`) cannot widen access | `test_row_level_security.py` |
| OData injection (`or`, parentheses, functions, identity columns) rejected | `test_row_level_security.py` |
| Path traversal and query smuggling in IDs rejected before any exchange | `test_row_level_security.py` |
| Expired, not-yet-valid, wrong-audience, wrong-issuer, app-only, unknown-client tokens rejected | `test_token_validation.py` |
| `alg=none`, HS256 confusion, forged signatures, unknown `kid` rejected | `test_token_validation.py` |
| Downstream token replayed against the MCP server rejected (audience) | `test_token_validation.py` |
| Replayed client assertion rejected (single-use `jti`) | `test_obo_exchange.py` |
| Assertion minted for another API cannot be exchanged | `test_obo_exchange.py` |
| Cache never serves one user's token to another; poisoned entries discarded | `test_token_cache.py` |
| Cache expiry honours skew and never outlives the inbound assertion | `test_token_cache.py` |
| No token in logs, audit JSONL, span attributes, error payloads, or reprs | `test_redaction_audit_telemetry.py` |
| Draft sender cannot be spoofed; read token cannot write | `test_row_level_security.py` |
| Streamable HTTP requires a bearer token and runs tools as that user | `test_mcp_server.py` |

## Threat model

Assets: CRM rows and mailbox content per user and tenant; user access tokens; the middle
tier's certificate credential.

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Agent (or injected content) asks for wider data | No identity parameters exist; RLS computed downstream from token claims; narrow-only filter grammar; bounded literal search | Agent can still misuse data the user legitimately sees |
| Confused deputy: server reads with its own privileges | Server has no data-plane permissions; only OBO tokens reach APIs; app-only tokens refused | Downstream APIs must enforce RLS correctly |
| Token theft from logs or telemetry | Redacting log filter, `repr`-safe token type, audit records argument shape only, tests scan every sink | Process memory compromise exposes live tokens |
| Token replay | Audience checks at every hop; client assertions single-use with short expiry; downstream tokens unusable against the MCP API and vice versa | Bearer tokens are not sender-constrained (no DPoP or mTLS here) |
| Cross-user cache bleed | Key includes tenant, user, scopes, assertion hash; identity re-check on hit; bounded by assertion expiry | Per-replica cache only |
| Cross-tenant access | `tid` allowlist; issuer must equal the `tid` template; tenant-specific token endpoint; RLS checks tenant first | Misconfigured allowlist |
| Algorithm confusion and key injection | RS256 only, `kid` required, keys only from JWKS, rate-limited refresh | JWKS endpoint availability |
| Silent privilege escalation for writes | Separate `mail.draft` inbound scope, separate downstream consent, MFA conditional access, drafts only | User may approve consent without reading it |
| Sandbox exposed by mistake | Dev sign-in exists only in sandbox mode, which refuses non-loopback binds by default; container default is `--mode entra` | Operator can override with an explicit flag |
| Credential leakage | Certificate in Key Vault with RBAC, read by a user-assigned identity; no client secrets; test keys generated at runtime | Exportable key is required for the PKCS#12 secret |

Out of scope: sender-constrained tokens (DPoP), token revocation push (CAE), shared encrypted
cache, real downstream facades.

## Azure deployment (Terraform)

`infra/azure` provisions: resource group, Log Analytics, Container Apps environment and app
(running `serve --mode entra`), user-assigned identity, RBAC Key Vault with an auto-renewing
self-signed certificate used as the OBO client credential, and an Entra app registration with
the `crm.read`, `mail.read`, `mail.draft` delegated scopes, identifier URI, pre-authorized
clients, service principal, and certificate credential.

```bash
cd infra/azure
cp terraform.tfvars.example terraform.tfvars   # fill in tenant ids, image, facades
terraform fmt -check -recursive
terraform init -backend=false && terraform validate
```

## Project layout

```text
src/delegated_obo_mcp/
  tokens.py      JWKS key store and TokenValidator (inbound and downstream)
  obo.py         ClientAssertionSigner, OboTokenCache, OboTokenBroker
  service.py     DelegatedToolService: validation, step-up, OBO, downstream call, audit
  server.py      FastMCP server, TokenVerifier adapter, structured tool errors
  idp.py         Mock multi-tenant identity provider (OBO + RFC 8693, consent, MFA, replay)
  backends/      Mock CRM and mail APIs, RLS predicate, narrow-only filter grammar, seed data
  entra.py       Production settings and certificate credential loading
  audit.py, telemetry.py, redaction.py, downstream.py, stack.py, cli.py
tests/           pytest suite (offline, runtime-generated keys)
docs/adr/        Architecture decision records
infra/azure/     Terraform for Azure Container Apps, Key Vault, Entra app registration
```

## Architecture decision records

- [ADR 0001: User-delegated On-Behalf-Of access instead of a shared service principal](docs/adr/0001-user-delegated-obo-instead-of-service-principal.md)
- [ADR 0002: OBO token cache keyed by tenant, user, scopes, and assertion hash](docs/adr/0002-obo-token-cache-keying-and-bounds.md)
- [ADR 0003: Row-level security from token claims only; tool arguments can only narrow](docs/adr/0003-rls-from-token-claims-and-narrow-only-arguments.md)

## License

MIT. See [LICENSE](LICENSE).
