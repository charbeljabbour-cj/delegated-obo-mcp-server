"""Production wiring for a Microsoft Entra style identity provider.

The validator and broker are endpoint-agnostic; this module only supplies real authority
URLs and loads the certificate credential (PKCS#12, for example mounted from Key Vault).
Nothing here is exercised against a live tenant in CI: tests use generated certificates.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping
from dataclasses import dataclass

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, pkcs12
from opentelemetry.trace import Tracer

from delegated_obo_mcp.clock import Clock
from delegated_obo_mcp.obo import ClientAssertionSigner, GrantStyle, OboTokenBroker, OboTokenCache
from delegated_obo_mcp.service import DownstreamScopes
from delegated_obo_mcp.tokens import JwksKeyStore, TokenValidator, http_jwks_fetcher


def _csv(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


@dataclass(frozen=True)
class EntraSettings:
    api_audience: str
    client_id: str
    allowed_tenants: tuple[str, ...]
    allowed_client_ids: tuple[str, ...]
    authority: str = "https://login.microsoftonline.com"
    grant_style: GrantStyle = "entra_obo"

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> EntraSettings:
        """Read settings from environment variables (see ``.env.example``)."""
        missing = [
            name
            for name in (
                "OBO_API_AUDIENCE",
                "OBO_CLIENT_ID",
                "OBO_ALLOWED_TENANTS",
                "OBO_ALLOWED_CLIENT_IDS",
            )
            if not env.get(name)
        ]
        if missing:
            raise ValueError(f"missing settings: {', '.join(missing)}")
        style = env.get("OBO_GRANT_STYLE", "entra_obo")
        if style not in ("entra_obo", "rfc8693"):
            raise ValueError("OBO_GRANT_STYLE must be entra_obo or rfc8693")
        return cls(
            api_audience=env["OBO_API_AUDIENCE"],
            client_id=env["OBO_CLIENT_ID"],
            allowed_tenants=_csv(env["OBO_ALLOWED_TENANTS"]),
            allowed_client_ids=_csv(env["OBO_ALLOWED_CLIENT_IDS"]),
            authority=env.get("OBO_AUTHORITY", cls.authority).rstrip("/"),
            grant_style="rfc8693" if style == "rfc8693" else "entra_obo",
        )

    @property
    def issuer_template(self) -> str:
        return f"{self.authority}/{{tid}}/v2.0"

    @property
    def jwks_url(self) -> str:
        return f"{self.authority}/common/discovery/v2.0/keys"

    def token_endpoint(self, tid: str) -> str:
        return f"{self.authority}/{tid}/oauth2/v2.0/token"


@dataclass(frozen=True)
class CertificateCredential:
    private_key: rsa.RSAPrivateKey
    x5t: str


def load_certificate_credential(pfx: bytes, password: bytes | None = None) -> CertificateCredential:
    """Load an RSA certificate credential and compute its base64url SHA-1 thumbprint."""
    key, certificate, _ = pkcs12.load_key_and_certificates(pfx, password)
    if not isinstance(key, rsa.RSAPrivateKey) or certificate is None:
        raise ValueError("credential must contain an RSA private key and certificate")
    digest = hashes.Hash(hashes.SHA1())  # noqa: S303 (x5t is defined as a SHA-1 thumbprint)
    digest.update(certificate.public_bytes(Encoding.DER))
    x5t = base64.urlsafe_b64encode(digest.finalize()).rstrip(b"=").decode("ascii")
    return CertificateCredential(private_key=key, x5t=x5t)


def credential_from_env(env: Mapping[str, str]) -> CertificateCredential:
    """Decode ``OBO_CLIENT_CREDENTIAL_PFX_BASE64`` (a Key Vault certificate secret)."""
    raw = env.get("OBO_CLIENT_CREDENTIAL_PFX_BASE64", "")
    if not raw:
        raise ValueError("missing settings: OBO_CLIENT_CREDENTIAL_PFX_BASE64")
    try:
        pfx = base64.b64decode(raw, validate=True)
    except binascii.Error as exc:
        raise ValueError("OBO_CLIENT_CREDENTIAL_PFX_BASE64 is not valid base64") from exc
    password = env.get("OBO_CLIENT_CREDENTIAL_PASSWORD")
    return load_certificate_credential(pfx, password.encode() if password else None)


@dataclass(frozen=True)
class DownstreamSettings:
    """Base URLs and OBO scopes of the downstream CRM and mail facades."""

    crm_base_url: str
    mail_base_url: str
    scopes: DownstreamScopes

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> DownstreamSettings:
        names = (
            "OBO_CRM_BASE_URL",
            "OBO_CRM_SCOPE",
            "OBO_MAIL_BASE_URL",
            "OBO_MAIL_READ_SCOPE",
            "OBO_MAIL_WRITE_SCOPE",
        )
        missing = [name for name in names if not env.get(name)]
        if missing:
            raise ValueError(f"missing settings: {', '.join(missing)}")
        return cls(
            crm_base_url=env["OBO_CRM_BASE_URL"],
            mail_base_url=env["OBO_MAIL_BASE_URL"],
            scopes=DownstreamScopes(
                crm_read=env["OBO_CRM_SCOPE"],
                mail_read=env["OBO_MAIL_READ_SCOPE"],
                mail_write=env["OBO_MAIL_WRITE_SCOPE"],
            ),
        )


def build_entra_components(
    settings: EntraSettings,
    *,
    http: httpx.AsyncClient,
    credential: CertificateCredential,
    tracer: Tracer,
    clock: Clock,
) -> tuple[TokenValidator, OboTokenBroker]:
    """Create the inbound validator and OBO broker pointed at the configured authority."""
    validator = TokenValidator(
        keys=JwksKeyStore(http_jwks_fetcher(http, settings.jwks_url), clock=clock),
        audience=settings.api_audience,
        issuer_template=settings.issuer_template,
        allowed_tenants=settings.allowed_tenants,
        allowed_client_ids=settings.allowed_client_ids,
        clock=clock,
    )
    broker = OboTokenBroker(
        http=http,
        token_endpoint=settings.token_endpoint,
        signer=ClientAssertionSigner(
            client_id=settings.client_id,
            private_key=credential.private_key,
            kid=credential.x5t,
            x5t=credential.x5t,
            clock=clock,
        ),
        cache=OboTokenCache(clock=clock),
        tracer=tracer,
        clock=clock,
        grant_style=settings.grant_style,
    )
    return validator, broker
