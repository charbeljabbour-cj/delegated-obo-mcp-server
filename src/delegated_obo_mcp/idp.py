"""Mock multi-tenant identity provider with Entra-style On-Behalf-Of and RFC 8693 exchange.

Everything here is synthetic. Signing keys are generated in memory at construction time and
never written to disk. The provider implements just enough of OAuth 2.0 to exercise the
security properties of a delegated middle tier:

* user sign-in (simulated) that yields an access token for the MCP server API;
* a token endpoint accepting the ``jwt-bearer`` On-Behalf-Of grant and the RFC 8693
  ``token-exchange`` grant, authenticated with an RFC 7523 client assertion;
* per-user and tenant-wide consent, conditional access (MFA) step-up, and client assertion
  replay detection.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from delegated_obo_mcp.clock import Clock

GRANT_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
GRANT_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"  # noqa: S105 (protocol URN)
TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105 (protocol URN)
TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt"  # noqa: S105 (protocol URN)
CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
MFA_CLAIMS_CHALLENGE = json.dumps(
    {"access_token": {"amr": {"essential": True, "values": ["mfa"]}}}, separators=(",", ":")
)
_IGNORED_SCOPES = frozenset({"openid", "profile", "offline_access"})


def generate_rsa_key() -> rsa.RSAPrivateKey:
    """Generate an in-memory 2048-bit RSA key (never persisted)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def public_jwk(key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    """Export the public half of ``key`` as a JWK dict."""
    jwk: dict[str, Any] = RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return jwk


@dataclass(frozen=True)
class DirectoryUser:
    """A user object in the mock directory. ``groups`` drives team-based row visibility."""

    oid: str
    tid: str
    upn: str
    name: str
    groups: tuple[str, ...] = ()


@dataclass(frozen=True)
class ResourceServer:
    """A downstream API registration with the scopes it exposes."""

    audience: str
    scopes: frozenset[str]
    mfa_required_scopes: frozenset[str] = frozenset()


@dataclass
class ConfidentialClient:
    """A middle-tier app that exposes ``api_audience`` and may perform OBO exchanges."""

    client_id: str
    api_audience: str
    public_keys: dict[str, dict[str, Any]] = field(default_factory=dict)


class TokenEndpointError(Exception):
    """An OAuth error response from the token endpoint."""

    def __init__(
        self,
        error: str,
        description: str,
        *,
        status: int = 400,
        suberror: str | None = None,
        claims: str | None = None,
        extra: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(description)
        self.error = error
        self.description = description
        self.status = status
        self.suberror = suberror
        self.claims = claims
        self.extra = dict(extra or {})

    def to_body(self) -> dict[str, Any]:
        body: dict[str, Any] = {"error": self.error, "error_description": self.description}
        if self.suberror:
            body["suberror"] = self.suberror
        if self.claims:
            body["claims"] = self.claims
        body.update(self.extra)
        return body


class MockIdentityProvider:
    """In-memory OAuth 2.0 authorization server for offline, deterministic tests."""

    def __init__(
        self,
        *,
        clock: Clock,
        issuer_base: str = "https://login.idp.example.test",
        token_endpoint_base: str = "http://local.test/idp",  # noqa: S107
        token_lifetime: int = 3600,
    ) -> None:
        self._clock = clock
        self.issuer_base = issuer_base.rstrip("/")
        self.token_endpoint_base = token_endpoint_base.rstrip("/")
        self.token_lifetime = token_lifetime
        self._signing_key = generate_rsa_key()
        self._kid = secrets.token_hex(8)
        self.tenants: set[str] = set()
        self.users: dict[str, DirectoryUser] = {}
        self.clients: dict[str, ConfidentialClient] = {}
        self.public_clients: set[str] = set()
        self.resources: dict[str, ResourceServer] = {}
        self._user_consents: dict[tuple[str, str, str], set[str]] = {}
        self._admin_consents: dict[tuple[str, str], set[str]] = {}
        self._used_client_assertions: dict[str, float] = {}
        self.exchange_count = 0

    # ------------------------------------------------------------------ directory setup
    def issuer(self, tid: str) -> str:
        return f"{self.issuer_base}/{tid}/v2.0"

    def token_endpoint(self, tid: str) -> str:
        return f"{self.token_endpoint_base}/{tid}/oauth2/v2.0/token"

    def jwks(self) -> dict[str, Any]:
        return {"keys": [public_jwk(self._signing_key, self._kid)]}

    def add_tenant(self, tid: str) -> None:
        self.tenants.add(tid)

    def add_user(self, user: DirectoryUser) -> None:
        if user.tid not in self.tenants:
            raise ValueError(f"unknown tenant {user.tid}")
        self.users[user.oid] = user

    def register_public_client(self, client_id: str) -> None:
        self.public_clients.add(client_id)

    def register_confidential_client(
        self, client_id: str, api_audience: str, public_key_jwk: dict[str, Any]
    ) -> None:
        client = self.clients.setdefault(
            client_id, ConfidentialClient(client_id=client_id, api_audience=api_audience)
        )
        client.public_keys[str(public_key_jwk["kid"])] = public_key_jwk

    def register_resource(self, resource: ResourceServer) -> None:
        self.resources[resource.audience] = resource

    def grant_user_consent(self, tid: str, oid: str, client_id: str, scopes: Iterable[str]) -> None:
        self._user_consents.setdefault((tid, oid, client_id), set()).update(scopes)

    def grant_admin_consent(self, tid: str, client_id: str, scopes: Iterable[str]) -> None:
        self._admin_consents.setdefault((tid, client_id), set()).update(scopes)

    # ------------------------------------------------------------------ token minting
    def sign_claims(self, claims: Mapping[str, Any]) -> str:
        """Sign arbitrary claims with the provider key (tests use this to build edge cases)."""
        return jwt.encode(
            dict(claims), self._signing_key, algorithm="RS256", headers={"kid": self._kid}
        )

    def sign_in(
        self,
        oid: str,
        *,
        client_id: str,
        audience: str,
        scopes: Iterable[str],
        mfa: bool = False,
        lifetime: int | None = None,
    ) -> str:
        """Simulate an interactive authorization-code sign-in and return the access token."""
        user = self.users[oid]
        if client_id not in self.public_clients:
            raise ValueError("unknown public client")
        now = int(self._clock())
        claims = {
            "iss": self.issuer(user.tid),
            "aud": audience,
            "sub": oid,
            "oid": oid,
            "tid": user.tid,
            "preferred_username": user.upn,
            "name": user.name,
            "scp": " ".join(sorted(scopes)),
            "azp": client_id,
            "amr": ["pwd", "mfa"] if mfa else ["pwd"],
            "iat": now,
            "nbf": now,
            "exp": now + (lifetime or self.token_lifetime),
            "jti": secrets.token_urlsafe(12),
            "ver": "2.0",
        }
        return self.sign_claims(claims)

    # ------------------------------------------------------------------ token endpoint
    def exchange(self, tid: str, form: Mapping[str, str]) -> dict[str, Any]:
        """Handle a token request for tenant ``tid``; raise ``TokenEndpointError`` on failure."""
        if tid not in self.tenants:
            raise TokenEndpointError("invalid_request", "unknown tenant")
        client = self._authenticate_client(tid, form)
        grant_type = form.get("grant_type", "")
        if grant_type == GRANT_JWT_BEARER:
            if form.get("requested_token_use") != "on_behalf_of":
                raise TokenEndpointError(
                    "invalid_request", "requested_token_use must be on_behalf_of"
                )
            user_assertion = form.get("assertion", "")
        elif grant_type == GRANT_TOKEN_EXCHANGE:
            if form.get("subject_token_type") not in (TOKEN_TYPE_ACCESS, TOKEN_TYPE_JWT):
                raise TokenEndpointError("invalid_request", "unsupported subject_token_type")
            user_assertion = form.get("subject_token", "")
        else:
            raise TokenEndpointError("unsupported_grant_type", "grant type not supported")

        assertion_claims = self._validate_user_assertion(tid, client, user_assertion)
        user = self.users.get(str(assertion_claims["oid"]))
        if user is None or user.tid != tid:
            raise TokenEndpointError("invalid_grant", "user not found in tenant")

        resource, bare_scopes = self._resolve_scopes(form.get("scope", ""))
        requested = {f"{resource.audience}/{s}" for s in bare_scopes}
        granted = self._user_consents.get((tid, user.oid, client.client_id), set()) | (
            self._admin_consents.get((tid, client.client_id), set())
        )
        missing = sorted(requested - granted)
        if missing:
            raise TokenEndpointError(
                "invalid_grant",
                "the user or administrator has not consented to the requested scopes",
                suberror="consent_required",
                extra={"missing_scopes": missing},
            )
        amr = assertion_claims.get("amr") or []
        if bare_scopes & resource.mfa_required_scopes and "mfa" not in amr:
            raise TokenEndpointError(
                "interaction_required",
                "conditional access requires multi-factor authentication for this scope",
                claims=MFA_CLAIMS_CHALLENGE,
            )

        now = int(self._clock())
        downstream = self.sign_claims(
            {
                "iss": self.issuer(tid),
                "aud": resource.audience,
                "sub": user.oid,
                "oid": user.oid,
                "tid": tid,
                "preferred_username": user.upn,
                "name": user.name,
                "groups": list(user.groups),
                "scp": " ".join(sorted(bare_scopes)),
                "azp": client.client_id,
                "amr": list(amr),
                "act": {"sub": client.client_id},
                "iat": now,
                "nbf": now,
                "exp": now + self.token_lifetime,
                "jti": secrets.token_urlsafe(12),
                "ver": "2.0",
            }
        )
        self.exchange_count += 1
        body: dict[str, Any] = {
            "token_type": "Bearer",
            "access_token": downstream,
            "expires_in": self.token_lifetime,
            "scope": " ".join(sorted(requested)),
        }
        if grant_type == GRANT_TOKEN_EXCHANGE:
            body["issued_token_type"] = TOKEN_TYPE_ACCESS
        return body

    def _authenticate_client(self, tid: str, form: Mapping[str, str]) -> ConfidentialClient:
        if form.get("client_assertion_type") != CLIENT_ASSERTION_TYPE:
            raise TokenEndpointError("invalid_client", "client assertion required", status=401)
        assertion = form.get("client_assertion", "")
        client = self.clients.get(form.get("client_id", ""))
        if client is None:
            raise TokenEndpointError("invalid_client", "unknown client", status=401)
        try:
            kid = jwt.get_unverified_header(assertion).get("kid")
            jwk = client.public_keys.get(str(kid))
            if jwk is None:
                raise TokenEndpointError("invalid_client", "unknown client key", status=401)
            claims = jwt.decode(
                assertion,
                key=jwt.PyJWK(jwk),
                algorithms=["RS256"],
                audience=self.token_endpoint(tid),
                options={"verify_exp": False, "verify_nbf": False, "verify_iat": False},
            )
        except jwt.PyJWTError as exc:
            raise TokenEndpointError(
                "invalid_client", "client assertion invalid", status=401
            ) from exc
        now = self._clock()
        if claims.get("iss") != client.client_id or claims.get("sub") != client.client_id:
            raise TokenEndpointError(
                "invalid_client", "client assertion issuer mismatch", status=401
            )
        if float(claims.get("exp", 0)) <= now:
            raise TokenEndpointError("invalid_client", "client assertion expired", status=401)
        jti = claims.get("jti")
        if not isinstance(jti, str) or not jti:
            raise TokenEndpointError("invalid_client", "client assertion jti missing", status=401)
        self._used_client_assertions = {
            k: exp for k, exp in self._used_client_assertions.items() if exp > now
        }
        if jti in self._used_client_assertions:
            raise TokenEndpointError(
                "invalid_client", "client assertion replay detected", status=401
            )
        self._used_client_assertions[jti] = float(claims["exp"])
        return client

    def _validate_user_assertion(
        self, tid: str, client: ConfidentialClient, assertion: str
    ) -> dict[str, Any]:
        try:
            claims: dict[str, Any] = jwt.decode(
                assertion,
                key=self._signing_key.public_key(),
                algorithms=["RS256"],
                options={
                    "verify_aud": False,
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                },
            )
        except jwt.PyJWTError as exc:
            raise TokenEndpointError("invalid_grant", "assertion signature invalid") from exc
        now = self._clock()
        if claims.get("aud") != client.api_audience:
            raise TokenEndpointError("invalid_grant", "assertion was not issued to this client")
        if claims.get("tid") != tid or claims.get("iss") != self.issuer(tid):
            raise TokenEndpointError("invalid_grant", "assertion tenant mismatch")
        if float(claims.get("exp", 0)) <= now:
            raise TokenEndpointError("invalid_grant", "assertion expired")
        if float(claims.get("nbf", 0)) > now:
            raise TokenEndpointError("invalid_grant", "assertion not yet valid")
        if not claims.get("scp"):
            raise TokenEndpointError("invalid_grant", "app-only tokens cannot be exchanged")
        return claims

    def _resolve_scopes(self, raw: str) -> tuple[ResourceServer, frozenset[str]]:
        requested = [s for s in raw.split() if s not in _IGNORED_SCOPES]
        if not requested:
            raise TokenEndpointError("invalid_scope", "no scopes requested")
        audiences: set[str] = set()
        bare: set[str] = set()
        for scope in requested:
            audience, sep, name = scope.rpartition("/")
            if not sep or not audience or not name:
                raise TokenEndpointError("invalid_scope", "scopes must be resource-qualified")
            audiences.add(audience)
            bare.add(name)
        if len(audiences) != 1:
            raise TokenEndpointError("invalid_scope", "scopes must target exactly one resource")
        resource = self.resources.get(audiences.pop())
        if resource is None:
            raise TokenEndpointError("invalid_resource", "unknown resource")
        unknown = bare - resource.scopes
        if unknown:
            raise TokenEndpointError("invalid_scope", "scope not exposed by resource")
        return resource, frozenset(bare)


def create_idp_app(idp: MockIdentityProvider, *, enable_dev_sign_in: bool = False) -> Starlette:
    """Expose JWKS, discovery, and token endpoints over HTTP (Starlette ASGI app)."""

    async def jwks(_: Request) -> JSONResponse:
        return JSONResponse(idp.jwks())

    async def discovery(request: Request) -> JSONResponse:
        tid = request.path_params["tid"]
        if tid not in idp.tenants:
            return JSONResponse({"error": "invalid_tenant"}, status_code=404)
        return JSONResponse(
            {
                "issuer": idp.issuer(tid),
                "token_endpoint": idp.token_endpoint(tid),
                "jwks_uri": f"{idp.token_endpoint_base}/common/discovery/v2.0/keys",
                "grant_types_supported": [GRANT_JWT_BEARER, GRANT_TOKEN_EXCHANGE],
                "token_endpoint_auth_methods_supported": ["private_key_jwt"],
            }
        )

    async def token(request: Request) -> JSONResponse:
        tid = request.path_params["tid"]
        form = dict(parse_qsl((await request.body()).decode("utf-8")))
        try:
            return JSONResponse(idp.exchange(tid, form), headers={"Cache-Control": "no-store"})
        except TokenEndpointError as exc:
            return JSONResponse(exc.to_body(), status_code=exc.status)

    async def dev_sign_in(request: Request) -> JSONResponse:
        body = await request.json()
        try:
            access_token = idp.sign_in(
                str(body["user"]),
                client_id=str(body["client_id"]),
                audience=str(body["audience"]),
                scopes=[str(s) for s in body.get("scopes", [])],
                mfa=bool(body.get("mfa", False)),
            )
        except (KeyError, ValueError):
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        return JSONResponse({"access_token": access_token, "token_type": "Bearer"})

    routes = [
        Route("/common/discovery/v2.0/keys", jwks, methods=["GET"]),
        Route("/{tid}/v2.0/.well-known/openid-configuration", discovery, methods=["GET"]),
        Route("/{tid}/oauth2/v2.0/token", token, methods=["POST"]),
    ]
    if enable_dev_sign_in:
        routes.append(Route("/dev/sign-in", dev_sign_in, methods=["POST"]))
    return Starlette(routes=routes)
