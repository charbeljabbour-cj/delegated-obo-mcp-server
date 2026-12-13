"""On-Behalf-Of exchange semantics against the mock identity provider."""

from __future__ import annotations

import jwt
import pytest

from delegated_obo_mcp.clock import ManualClock
from delegated_obo_mcp.errors import (
    ConsentRequiredError,
    InteractionRequiredError,
    InvalidTokenError,
)
from delegated_obo_mcp.idp import CLIENT_ASSERTION_TYPE, GRANT_JWT_BEARER
from delegated_obo_mcp.obo import GrantStyle
from delegated_obo_mcp.stack import SERVER_CLIENT_ID, LocalStack, build_local_stack


@pytest.mark.parametrize("grant_style", ["entra_obo", "rfc8693"])
async def test_exchange_issues_user_bound_downstream_token(grant_style: GrantStyle) -> None:
    stack = build_local_stack(clock=ManualClock(), grant_style=grant_style)
    try:
        assertion = stack.sign_in("user-alice")
        principal = await stack.service.validator.validate(assertion)
        token, hit = await stack.broker.acquire(principal, assertion, ["api://mock-crm/CRM.Read"])
        claims = jwt.decode(token.value, options={"verify_signature": False})
        assert hit is False
        assert claims["aud"] == "api://mock-crm"
        assert claims["oid"] == "user-alice" and claims["tid"] == "tenant-alpha"
        assert claims["scp"] == "CRM.Read"
        assert claims["act"] == {"sub": SERVER_CLIENT_ID}
        assert claims["groups"] == ["team-north"]
    finally:
        await stack.aclose()


async def test_replayed_client_assertion_is_rejected(stack: LocalStack) -> None:
    """The IdP enforces single use of the middle tier's RFC 7523 client assertion."""
    endpoint = stack.idp.token_endpoint("tenant-alpha")
    client_assertion = stack.broker._signer.sign(endpoint)
    form = {
        "grant_type": GRANT_JWT_BEARER,
        "requested_token_use": "on_behalf_of",
        "client_id": SERVER_CLIENT_ID,
        "client_assertion_type": CLIENT_ASSERTION_TYPE,
        "client_assertion": client_assertion,
        "assertion": stack.sign_in("user-alice"),
        "scope": "api://mock-crm/CRM.Read",
    }
    first = await stack.http.post(endpoint, data=form)
    replay = await stack.http.post(endpoint, data=form)
    assert first.status_code == 200
    assert replay.status_code == 401
    assert replay.json()["error_description"] == "client assertion replay detected"


async def test_assertion_for_another_api_cannot_be_exchanged(stack: LocalStack) -> None:
    """A user token minted for some other API is refused at the token endpoint too."""
    stray = stack.sign_in("user-alice", audience="api://unrelated-api")
    principal = await stack.service.validator.validate(stack.sign_in("user-alice"))
    with pytest.raises(InvalidTokenError) as info:
        await stack.broker.acquire(principal, stray, ["api://mock-crm/CRM.Read"])
    assert info.value.reason == "assertion was not issued to this client"


async def test_consent_required_is_structured(stack: LocalStack) -> None:
    token = stack.sign_in("user-carol", ["mail.read"])
    with pytest.raises(ConsentRequiredError) as info:
        await stack.service.list_my_emails(token)
    payload = info.value.to_payload()
    assert payload["code"] == "consent_required"
    assert payload["required_scopes"] == ["api://mock-mail/Mail.Read"]


async def test_mfa_step_up_returns_claims_challenge(stack: LocalStack) -> None:
    token = stack.sign_in("user-alice", ["mail.draft"])
    with pytest.raises(InteractionRequiredError) as info:
        await stack.service.draft_email(token, to=["ines.okafor@example.com"], subject="x", body="")
    assert info.value.claims_challenge is not None
    assert '"mfa"' in info.value.claims_challenge


async def test_tenant_admin_consent_covers_all_users(stack: LocalStack) -> None:
    result = await stack.service.list_my_emails(stack.sign_in("user-dave"))
    assert [m["message_id"] for m in result["messages"]] == ["MSG-B1"]
