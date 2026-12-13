"""Inbound JWT validation: iss, aud, exp, nbf, scp, tid, azp, alg, and key checks."""

from __future__ import annotations

import time
from typing import Any

import jwt
import pytest

from delegated_obo_mcp.clock import ManualClock
from delegated_obo_mcp.errors import InvalidTokenError
from delegated_obo_mcp.idp import generate_rsa_key
from delegated_obo_mcp.stack import AGENT_CLIENT_ID, MCP_API_AUDIENCE, LocalStack


def _claims(stack: LocalStack, **overrides: Any) -> dict[str, Any]:
    now = int(stack.clock())
    claims: dict[str, Any] = {
        "iss": stack.idp.issuer("tenant-alpha"),
        "aud": MCP_API_AUDIENCE,
        "sub": "user-alice",
        "oid": "user-alice",
        "tid": "tenant-alpha",
        "preferred_username": "alice@example.com",
        "scp": "crm.read",
        "azp": AGENT_CLIENT_ID,
        "iat": now,
        "nbf": now,
        "exp": now + 600,
        "jti": "test-jti",
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


async def _reason(stack: LocalStack, token: str) -> str | None:
    with pytest.raises(InvalidTokenError) as info:
        await stack.service.validator.validate(token)
    return info.value.reason


async def test_valid_token_yields_principal(stack: LocalStack) -> None:
    principal = await stack.service.validator.validate(stack.sign_in("user-alice", mfa=True))
    assert principal.oid == "user-alice"
    assert principal.tid == "tenant-alpha"
    assert principal.scopes == frozenset({"crm.read", "mail.read"})
    assert "mfa" in principal.amr


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"aud": "api://some-other-api"}, "wrong_audience"),
        (
            {"tid": "tenant-unknown", "iss": "https://login.idp.example.test/tenant-unknown/v2.0"},
            "tenant_not_allowed",
        ),
        ({"iss": "https://login.idp.example.test/tenant-beta/v2.0"}, "wrong_issuer"),
        ({"scp": None, "roles": ["Everything.ReadWrite.All"]}, "app_only_token"),
        ({"azp": "some-unregistered-client"}, "client_not_allowed"),
    ],
)
async def test_claim_violations_rejected(
    stack: LocalStack, overrides: dict[str, Any], reason: str
) -> None:
    token = stack.idp.sign_claims(_claims(stack, **overrides))
    assert await _reason(stack, token) == reason


async def test_expired_and_not_yet_valid_rejected(stack: LocalStack, clock: ManualClock) -> None:
    future = stack.idp.sign_claims(_claims(stack, nbf=int(clock()) + 3600))
    assert await _reason(stack, future) == "not_yet_valid"
    short = stack.sign_in("user-alice", lifetime=60)
    clock.advance(60 + 31)  # past exp plus the 30 second leeway
    assert await _reason(stack, short) == "expired"


async def test_algorithm_confusion_and_unsigned_tokens_rejected(stack: LocalStack) -> None:
    claims = _claims(stack)
    unsigned = jwt.encode(claims, key=None, algorithm="none")  # type: ignore[arg-type]
    hmac = jwt.encode(claims, "x" * 32, algorithm="HS256", headers={"kid": "any"})
    assert await _reason(stack, unsigned) == "bad_alg"
    assert await _reason(stack, hmac) == "bad_alg"
    assert await _reason(stack, "not-a-jwt") == "malformed"


async def test_forged_signature_rejected(stack: LocalStack) -> None:
    real_kid = jwt.get_unverified_header(stack.sign_in("user-alice"))["kid"]
    attacker_key = generate_rsa_key()
    forged = jwt.encode(_claims(stack), attacker_key, algorithm="RS256", headers={"kid": real_kid})
    assert await _reason(stack, forged) == "invalid"
    unknown_kid = jwt.encode(_claims(stack), attacker_key, algorithm="RS256", headers={"kid": "x1"})
    assert await _reason(stack, unknown_kid) == "unknown_kid"


async def test_downstream_token_replayed_as_inbound_is_rejected(stack: LocalStack) -> None:
    """A CRM token captured from a downstream hop cannot be replayed against the MCP server."""
    assertion = stack.sign_in("user-alice")
    principal = await stack.service.validator.validate(assertion)
    downstream, _ = await stack.broker.acquire(principal, assertion, ["api://mock-crm/CRM.Read"])
    assert await _reason(stack, downstream.value) == "wrong_audience"


def test_manual_clock_is_independent_of_wall_clock() -> None:
    clock = ManualClock(start=100.0)
    clock.advance(5)
    assert clock() == 105.0
    assert time.time() > clock()
