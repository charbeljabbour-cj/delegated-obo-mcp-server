# ADR 0002: OBO token cache keyed by tenant, user, scopes, and assertion hash

- Status: Accepted
- Date: 2026-12-13

## Context

Without a cache, every tool call performs a token exchange. With a careless cache, the server
can hand one user's downstream token to another user, or keep using a token after the user's
own session has ended. Both failures are silent and severe.

## Decision

`OboTokenCache` stores downstream tokens under
`sha256(tid | oid | sorted(scopes) | sha256(inbound assertion))`.

- **Tenant and user** in the key stop cross-user and cross-tenant reuse by construction.
- **Sorted scope set** in the key means a read token is never returned for a write request.
- **Hash of the inbound assertion** ties the entry to one inbound token. When the client
  refreshes its token, the server performs a fresh exchange, which re-evaluates consent,
  conditional access, and revocation at the identity provider. The raw assertion is never stored.
- **Expiry.** An entry is valid until `min(downstream exp, inbound assertion exp)` minus a
  60 second skew, so a downstream token never outlives the user token that justified it.
- **Defense in depth.** On every hit the cached token's `oid` and `tid` are compared with the
  requesting principal. A mismatch (key collision or poisoned entry) evicts the entry and forces
  a new exchange.
- **Bounded memory.** LRU eviction at a configurable maximum, plus `evict_user` for sign-out.
- **Stampede control.** A per-key `asyncio.Lock` with a double-checked lookup makes concurrent
  calls for the same key share a single exchange.

Token values live only in memory, are excluded from `repr`, and are redacted from logs, audit
records, and span attributes (all enforced by tests).

## Consequences

- One exchange per (user, scope set, inbound token) in the common case; tests assert this.
- The cache is per replica. Horizontal scaling multiplies exchanges by the replica count, which is
  acceptable for token-endpoint quotas at the expected load. A shared cache would need encryption
  at rest and is deliberately out of scope.
