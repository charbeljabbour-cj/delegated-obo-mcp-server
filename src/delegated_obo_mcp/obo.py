"""On-Behalf-Of token broker: exchanges the user's inbound token for downstream tokens.

Downstream tokens are cached per user, tenant, scope set, and inbound assertion. A cache
entry is never valid past the earlier of the downstream token expiry and the inbound
assertion expiry, and every hit is re-checked against the requesting principal.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from opentelemetry.trace import Tracer

from delegated_obo_mcp.clock import Clock
from delegated_obo_mcp.errors import (
    ConsentRequiredError,
    InteractionRequiredError,
    InvalidTokenError,
    OboExchangeError,
)
from delegated_obo_mcp.idp import (
    CLIENT_ASSERTION_TYPE,
    GRANT_JWT_BEARER,
    GRANT_TOKEN_EXCHANGE,
    TOKEN_TYPE_ACCESS,
)
from delegated_obo_mcp.redaction import fingerprint, get_logger
from delegated_obo_mcp.tokens import Principal

GrantStyle = Literal["entra_obo", "rfc8693"]
logger = get_logger(__name__)


class ClientAssertionSigner:
    """Signs RFC 7523 client assertions so the middle tier holds no shared secret."""

    def __init__(
        self,
        *,
        client_id: str,
        private_key: rsa.RSAPrivateKey,
        kid: str,
        clock: Clock,
        x5t: str | None = None,
    ) -> None:
        self.client_id = client_id
        self._key = private_key
        self._headers = {"kid": kid} if x5t is None else {"kid": kid, "x5t": x5t}
        self._clock = clock

    def sign(self, token_endpoint: str) -> str:
        now = int(self._clock())
        claims = {
            "iss": self.client_id,
            "sub": self.client_id,
            "aud": token_endpoint,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": secrets.token_urlsafe(16),
        }
        return jwt.encode(claims, self._key, algorithm="RS256", headers=self._headers)


@dataclass(frozen=True)
class DownstreamToken:
    """A delegated downstream access token. The value is excluded from ``repr``."""

    value: str = field(repr=False)
    audience: str
    scopes: tuple[str, ...]
    expires_at: float
    oid: str
    tid: str

    def __str__(self) -> str:
        return f"DownstreamToken(aud={self.audience}, oid={self.oid}, value=[REDACTED])"


@dataclass
class _CacheEntry:
    token: DownstreamToken
    not_after: float


def cache_key(principal: Principal, scopes: Sequence[str], assertion: str) -> str:
    """Derive the cache key from tenant, user, sorted scopes, and a hash of the assertion."""
    material = "|".join(
        [
            principal.tid,
            principal.oid,
            " ".join(sorted(set(scopes))),
            hashlib.sha256(assertion.encode("utf-8")).hexdigest(),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class OboTokenCache:
    """Bounded LRU cache of downstream tokens with expiry skew and identity re-checks."""

    def __init__(self, *, clock: Clock, max_entries: int = 1024, skew_seconds: float = 60.0):
        self._clock = clock
        self._max = max_entries
        self._skew = skew_seconds
        self._entries: OrderedDict[str, _CacheEntry] = OrderedDict()
        self.hits = 0
        self.misses = 0

    def __len__(self) -> int:
        return len(self._entries)

    def get(self, key: str, principal: Principal) -> DownstreamToken | None:
        entry = self._entries.get(key)
        if entry is None:
            self.misses += 1
            return None
        if self._clock() + self._skew >= entry.not_after:
            del self._entries[key]
            self.misses += 1
            return None
        token = entry.token
        if token.oid != principal.oid or token.tid != principal.tid:
            # Defense in depth: a key collision or poisoned entry must never cross users.
            del self._entries[key]
            self.misses += 1
            logger.warning("discarded cache entry bound to a different principal")
            return None
        self._entries.move_to_end(key)
        self.hits += 1
        return token

    def put(self, key: str, token: DownstreamToken, *, not_after: float) -> None:
        self._entries[key] = _CacheEntry(token=token, not_after=min(not_after, token.expires_at))
        self._entries.move_to_end(key)
        while len(self._entries) > self._max:
            self._entries.popitem(last=False)

    def evict_user(self, tid: str, oid: str) -> int:
        """Drop every cached token for one user (for example after sign-out)."""
        doomed = [k for k, e in self._entries.items() if e.token.tid == tid and e.token.oid == oid]
        for key in doomed:
            del self._entries[key]
        return len(doomed)


class OboTokenBroker:
    """Performs the OBO exchange against a tenant-specific token endpoint."""

    def __init__(
        self,
        *,
        http: httpx.AsyncClient,
        token_endpoint: Callable[[str], str],
        signer: ClientAssertionSigner,
        cache: OboTokenCache,
        tracer: Tracer,
        clock: Clock,
        grant_style: GrantStyle = "entra_obo",
    ) -> None:
        self._http = http
        self._token_endpoint = token_endpoint
        self._signer = signer
        self.cache = cache
        self._tracer = tracer
        self._clock = clock
        self.grant_style: GrantStyle = grant_style
        self._locks: dict[str, asyncio.Lock] = {}

    async def acquire(
        self, principal: Principal, assertion: str, scopes: Sequence[str]
    ) -> tuple[DownstreamToken, bool]:
        """Return ``(token, cache_hit)`` for ``scopes`` on behalf of ``principal``."""
        key = cache_key(principal, scopes, assertion)
        with self._tracer.start_as_current_span("obo.acquire") as span:
            span.set_attribute("obo.scopes", " ".join(sorted(scopes)))
            span.set_attribute("obo.grant_style", self.grant_style)
            cached = self.cache.get(key, principal)
            if cached is not None:
                span.set_attribute("obo.cache_hit", True)
                return cached, True
            lock = self._locks.setdefault(key, asyncio.Lock())
            async with lock:
                cached = self.cache.get(key, principal)
                if cached is not None:
                    span.set_attribute("obo.cache_hit", True)
                    return cached, True
                span.set_attribute("obo.cache_hit", False)
                token = await self._exchange(principal, assertion, scopes)
                self.cache.put(key, token, not_after=principal.expires_at)
            self._locks.pop(key, None)
            return token, False

    async def _exchange(
        self, principal: Principal, assertion: str, scopes: Sequence[str]
    ) -> DownstreamToken:
        endpoint = self._token_endpoint(principal.tid)
        form: dict[str, str] = {
            "client_id": self._signer.client_id,
            "client_assertion_type": CLIENT_ASSERTION_TYPE,
            "client_assertion": self._signer.sign(endpoint),
            "scope": " ".join(sorted(set(scopes))),
        }
        if self.grant_style == "entra_obo":
            form.update(
                {
                    "grant_type": GRANT_JWT_BEARER,
                    "requested_token_use": "on_behalf_of",
                    "assertion": assertion,
                }
            )
        else:
            form.update(
                {
                    "grant_type": GRANT_TOKEN_EXCHANGE,
                    "subject_token": assertion,
                    "subject_token_type": TOKEN_TYPE_ACCESS,
                    "requested_token_type": TOKEN_TYPE_ACCESS,
                }
            )
        logger.info(
            "obo exchange tenant=%s user=%s assertion=%s",
            principal.tid,
            principal.oid,
            fingerprint(assertion),
        )
        try:
            response = await self._http.post(endpoint, data=form)
        except httpx.HTTPError as exc:
            raise OboExchangeError("identity provider unreachable", reason="network") from exc
        try:
            body: dict[str, Any] = response.json()
        except json.JSONDecodeError as exc:
            raise OboExchangeError("identity provider returned invalid JSON") from exc
        if response.status_code != 200:
            raise self._map_error(body, scopes)
        return self._parse_success(body, principal)

    def _parse_success(self, body: dict[str, Any], principal: Principal) -> DownstreamToken:
        value = body.get("access_token")
        if body.get("token_type") != "Bearer" or not isinstance(value, str):
            raise OboExchangeError("identity provider response missing bearer token")
        # Bind check only; the downstream API verifies the signature itself.
        claims = jwt.decode(value, options={"verify_signature": False})
        if claims.get("oid") != principal.oid or claims.get("tid") != principal.tid:
            raise OboExchangeError("issued token is bound to a different user", reason="binding")
        expires_in = float(body.get("expires_in", 0))
        return DownstreamToken(
            value=value,
            audience=str(claims.get("aud", "")),
            scopes=tuple(str(body.get("scope", "")).split()),
            expires_at=min(self._clock() + expires_in, float(claims.get("exp", 0))),
            oid=principal.oid,
            tid=principal.tid,
        )

    @staticmethod
    def _map_error(body: dict[str, Any], scopes: Sequence[str]) -> Exception:
        error = str(body.get("error", ""))
        suberror = str(body.get("suberror", ""))
        description = str(body.get("error_description", "token exchange failed"))
        if suberror == "consent_required" or error == "consent_required":
            missing = body.get("missing_scopes") or list(scopes)
            return ConsentRequiredError(
                "consent is required before this tool can act on your behalf",
                required_scopes=[str(s) for s in missing],
            )
        if error == "interaction_required":
            return InteractionRequiredError(
                "sign in again to satisfy the identity provider policy",
                required_scopes=list(scopes),
                claims_challenge=str(body.get("claims")) if body.get("claims") else None,
            )
        if error == "invalid_grant":
            return InvalidTokenError(
                "the identity provider rejected the user assertion", reason=description
            )
        return OboExchangeError("token exchange failed", reason=error or None)
