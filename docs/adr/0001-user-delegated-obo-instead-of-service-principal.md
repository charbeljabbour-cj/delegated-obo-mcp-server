# ADR 0001: User-delegated On-Behalf-Of access instead of a shared service principal

- Status: Accepted
- Date: 2026-12-13

## Context

An MCP server that fronts a CRM and a mailbox can authenticate downstream in two ways:

1. **Shared service principal.** The server holds one app credential with broad application
   permissions and re-implements authorization (roles, ownership, teams) in its own code.
2. **User delegation.** The server exchanges the signed-in user's token for a downstream token
   that represents the same user, and lets each downstream system apply its own security model.

Option 1 concentrates risk. Any bug in the server's authorization layer, or any prompt that
convinces an agent to pass a wider filter, exposes every row the service principal can read.
Row-level security already exists in the downstream systems and is maintained by their owners;
duplicating it in the MCP server means two models that drift apart.

## Decision

Every downstream call runs as the signed-in user through the OAuth 2.0 On-Behalf-Of flow:

- The MCP client signs the user in and calls the server with an access token whose audience is
  the MCP server API (`api://obo-mcp-server`) and whose `scp` claim lists MCP scopes
  (`crm.read`, `mail.read`, `mail.draft`).
- The server validates that token (signature via JWKS, `iss`, `aud`, `exp`, `nbf`, `tid`, `azp`,
  delegated `scp`) and then exchanges it at the user's home-tenant token endpoint for a token
  scoped to exactly one downstream resource.
- Both the Entra style grant (`jwt-bearer` with `requested_token_use=on_behalf_of`) and the
  RFC 8693 `token-exchange` grant are supported; the identity provider is the only thing that
  differs.
- The server authenticates to the token endpoint with an RFC 7523 client assertion signed by a
  certificate key. There is no client secret anywhere.
- App-only tokens (no `scp`) are rejected, so the server can never be driven by a daemon
  identity.

## Consequences

- The server has no data-plane privileges of its own. A compromised server process can only act
  as users who are actively calling it, for the lifetime of their tokens.
- Consent and conditional access become visible to the agent. `consent_required` and
  `interaction_required` (with a claims challenge) are returned as structured tool errors so the
  client can drive the user through consent or MFA instead of failing silently.
- Each first call per user, scope set, and inbound token costs one token-endpoint round trip. ADR
  0002 covers caching.
- Downstream systems must accept delegated tokens and enforce row-level security from their
  claims. The mock CRM and mail APIs in this repository do exactly that.
