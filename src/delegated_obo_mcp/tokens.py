"""Bearer token validation (iss, aud, exp, nbf, scp, tid, azp) against a JWKS key set."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt

from delegated_obo_mcp.clock import Clock
from delegated_obo_mcp.errors import InvalidTokenError

JwksFetcher = Callable[[], Awaitable[dict[str, Any]]]


def http_jwks_fetcher(http: httpx.AsyncClient, url: str) -> JwksFetcher:
    """Return a fetcher that downloads a JWKS document over HTTP."""

    async def fetch() -> dict[str, Any]:
        response = await http.get(url)
        response.raise_for_status()
        document: dict[str, Any] = response.json()
        return document

    return fetch


def static_jwks_fetcher(provider: Callable[[], dict[str, Any]]) -> JwksFetcher:
    """Wrap an in-process JWKS provider (used by the mock downstream APIs)."""

    async def fetch() -> dict[str, Any]:
        return provider()

    return fetch


class JwksKeyStore:
    """Caches signing keys by ``kid`` and refreshes on unknown ``kid`` at a bounded rate."""

    def __init__(self, fetcher: JwksFetcher, *, clock: Clock, min_refresh_seconds: float = 60.0):
        self._fetcher = fetcher
        self._clock = clock
        self._min_refresh = min_refresh_seconds
        self._keys: dict[str, jwt.PyJWK] = {}
        self._last_refresh: float | None = None

    async def get(self, kid: str) -> jwt.PyJWK:
        key = self._keys.get(kid)
        if key is not None:
            return key
        now = self._clock()
        if self._last_refresh is None or now - self._last_refresh >= self._min_refresh:
            await self._refresh(now)
            key = self._keys.get(kid)
        if key is None:
            raise InvalidTokenError("token signed with an unknown key", reason="unknown_kid")
        return key

    async def _refresh(self, now: float) -> None:
        document = await self._fetcher()
        keys: dict[str, jwt.PyJWK] = {}
        for jwk in document.get("keys", []):
            if jwk.get("kty") == "RSA" and isinstance(jwk.get("kid"), str):
                keys[jwk["kid"]] = jwt.PyJWK(jwk, algorithm="RS256")
        self._keys = keys
        self._last_refresh = now


@dataclass(frozen=True)
class Principal:
    """The signed-in user as proven by a validated delegated token."""

    oid: str
    tid: str
    upn: str
    name: str
    client_id: str
    scopes: frozenset[str]
    expires_at: float
    token_id: str
    groups: frozenset[str] = field(default_factory=frozenset)
    amr: frozenset[str] = field(default_factory=frozenset)


class TokenValidator:
    """Validates RS256 delegated access tokens for a single audience.

    The same class protects the MCP server (inbound tokens) and each mock downstream API
    (OBO-issued tokens); only the audience and allowed callers differ.
    """

    def __init__(
        self,
        *,
        keys: JwksKeyStore,
        audience: str,
        issuer_template: str,
        allowed_tenants: Iterable[str],
        allowed_client_ids: Iterable[str],
        clock: Clock,
        leeway_seconds: float = 30.0,
    ) -> None:
        if "{tid}" not in issuer_template:
            raise ValueError("issuer_template must contain '{tid}'")
        self._keys = keys
        self.audience = audience
        self._issuer_template = issuer_template
        self._allowed_tenants = frozenset(allowed_tenants)
        self._allowed_clients = frozenset(allowed_client_ids)
        self._clock = clock
        self._leeway = leeway_seconds

    async def validate(self, token: str) -> Principal:
        """Validate ``token`` and return the principal, or raise ``InvalidTokenError``."""
        if not token or token.count(".") != 2:
            raise InvalidTokenError("malformed bearer token", reason="malformed")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise InvalidTokenError("malformed bearer token", reason="malformed") from exc
        if header.get("alg") != "RS256":
            raise InvalidTokenError("unsupported signing algorithm", reason="bad_alg")
        kid = header.get("kid")
        if not isinstance(kid, str):
            raise InvalidTokenError("token has no key id", reason="unknown_kid")
        key = await self._keys.get(kid)
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=["RS256"],
                audience=self.audience,
                options={
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                    "verify_iss": False,
                    "require": ["iss", "aud", "exp", "nbf", "iat", "tid", "oid"],
                },
            )
        except jwt.InvalidAudienceError as exc:
            raise InvalidTokenError("token audience mismatch", reason="wrong_audience") from exc
        except jwt.PyJWTError as exc:
            raise InvalidTokenError("token signature or claims invalid", reason="invalid") from exc
        return self._check_claims(claims)

    def _check_claims(self, claims: dict[str, Any]) -> Principal:
        now = self._clock()
        tid = claims.get("tid")
        if not isinstance(tid, str) or tid not in self._allowed_tenants:
            raise InvalidTokenError("tenant not allowed", reason="tenant_not_allowed")
        if claims.get("iss") != self._issuer_template.format(tid=tid):
            raise InvalidTokenError("issuer does not match tenant", reason="wrong_issuer")
        if now >= float(claims["exp"]) + self._leeway:
            raise InvalidTokenError("token expired", reason="expired")
        if now + self._leeway < float(claims["nbf"]):
            raise InvalidTokenError("token not yet valid", reason="not_yet_valid")
        scp = claims.get("scp")
        if not isinstance(scp, str) or not scp.strip():
            raise InvalidTokenError("delegated user token required", reason="app_only_token")
        client_id = claims.get("azp")
        if not isinstance(client_id, str) or client_id not in self._allowed_clients:
            raise InvalidTokenError("calling client not allowed", reason="client_not_allowed")
        groups = claims.get("groups") or []
        amr = claims.get("amr") or []
        return Principal(
            oid=str(claims["oid"]),
            tid=tid,
            upn=str(claims.get("preferred_username", "")),
            name=str(claims.get("name", "")),
            client_id=client_id,
            scopes=frozenset(scp.split()),
            expires_at=float(claims["exp"]),
            token_id=str(claims.get("jti", "")),
            groups=frozenset(str(g) for g in groups),
            amr=frozenset(str(a) for a in amr),
        )
