"""Entra-style production wiring, using a certificate generated at test time."""

from __future__ import annotations

import base64
import datetime as dt

import httpx
import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, pkcs12
from cryptography.x509.oid import NameOID

from delegated_obo_mcp.cli import main
from delegated_obo_mcp.clock import ManualClock
from delegated_obo_mcp.entra import (
    DownstreamSettings,
    EntraSettings,
    build_entra_components,
    credential_from_env,
    load_certificate_credential,
)
from delegated_obo_mcp.idp import generate_rsa_key
from delegated_obo_mcp.telemetry import build_telemetry

ENV = {
    "OBO_API_AUDIENCE": "api://obo-mcp-server",
    "OBO_CLIENT_ID": "obo-mcp-server",
    "OBO_ALLOWED_TENANTS": "tenant-alpha, tenant-beta",
    "OBO_ALLOWED_CLIENT_IDS": "agent-host",
    "OBO_AUTHORITY": "https://login.idp.example.test/",
}


def _self_signed_pfx() -> tuple[bytes, x509.Certificate]:
    key = generate_rsa_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "obo-mcp-test")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pfx = pkcs12.serialize_key_and_certificates(
        b"obo", key, cert, None, pkcs12.serialization.NoEncryption()
    )
    return pfx, cert


def test_settings_from_env_and_endpoints() -> None:
    settings = EntraSettings.from_env(ENV)
    assert settings.allowed_tenants == ("tenant-alpha", "tenant-beta")
    assert settings.issuer_template == "https://login.idp.example.test/{tid}/v2.0"
    assert settings.token_endpoint("t1") == "https://login.idp.example.test/t1/oauth2/v2.0/token"
    with pytest.raises(ValueError, match="OBO_CLIENT_ID"):
        EntraSettings.from_env({k: v for k, v in ENV.items() if k != "OBO_CLIENT_ID"})


async def test_certificate_credential_signs_assertion_with_x5t() -> None:
    pfx, cert = _self_signed_pfx()
    credential = load_certificate_credential(pfx)
    digest = hashes.Hash(hashes.SHA1())  # noqa: S303
    digest.update(cert.public_bytes(Encoding.DER))
    expected = base64.urlsafe_b64encode(digest.finalize()).rstrip(b"=").decode()
    assert credential.x5t == expected

    clock = ManualClock()
    async with httpx.AsyncClient() as http:
        _, broker = build_entra_components(
            EntraSettings.from_env(ENV),
            http=http,
            credential=credential,
            tracer=build_telemetry().tracer,
            clock=clock,
        )
        signed = broker._signer.sign("https://login.idp.example.test/t1/oauth2/v2.0/token")
    assert jwt.get_unverified_header(signed)["x5t"] == expected
    claims = jwt.decode(
        signed,
        cert.public_key(),  # type: ignore[arg-type]
        algorithms=["RS256"],
        audience="https://login.idp.example.test/t1/oauth2/v2.0/token",
        options={"verify_exp": False, "verify_iat": False, "verify_nbf": False},
    )
    assert claims["iss"] == claims["sub"] == "obo-mcp-server"


def test_downstream_settings_and_credential_from_env() -> None:
    pfx, _ = _self_signed_pfx()
    env = {
        "OBO_CRM_BASE_URL": "https://crm-facade.example.com",
        "OBO_CRM_SCOPE": "api://crm-facade/CRM.Read",
        "OBO_MAIL_BASE_URL": "https://mail-facade.example.com",
        "OBO_MAIL_READ_SCOPE": "api://mail-facade/Mail.Read",
        "OBO_MAIL_WRITE_SCOPE": "api://mail-facade/Mail.ReadWrite",
        "OBO_CLIENT_CREDENTIAL_PFX_BASE64": base64.b64encode(pfx).decode(),
    }
    downstream = DownstreamSettings.from_env(env)
    policies = downstream.scopes.policies()
    assert policies["draft_email"].downstream_scopes == ("api://mail-facade/Mail.ReadWrite",)
    assert policies["draft_email"].write is True
    assert credential_from_env(env).x5t
    with pytest.raises(ValueError, match="not valid base64"):
        credential_from_env({"OBO_CLIENT_CREDENTIAL_PFX_BASE64": "%%%"})


def test_cli_refuses_unsafe_or_unconfigured_servers(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [*ENV, "OBO_CLIENT_CREDENTIAL_PFX_BASE64"]:
        monkeypatch.delenv(name, raising=False)
    assert main(["serve", "--mode", "sandbox", "--host", "0.0.0.0"]) == 2  # noqa: S104
    assert main(["serve", "--mode", "entra"]) == 2
