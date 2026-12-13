"""Row-level security is derived only from the delegated token, never from arguments."""

from __future__ import annotations

import pytest

from delegated_obo_mcp.errors import DelegationError, InvalidArgumentError, NotFoundError
from delegated_obo_mcp.stack import LocalStack


def _ids(rows: list[dict[str, object]], key: str) -> set[str]:
    return {str(r[key]) for r in rows}


async def test_owner_and_team_visibility(stack: LocalStack) -> None:
    alice = await stack.service.search_accounts(stack.sign_in("user-alice"))
    bob = await stack.service.search_accounts(stack.sign_in("user-bob"))
    carol = await stack.service.search_accounts(stack.sign_in("user-carol"))
    assert _ids(alice["accounts"], "account_id") == {"ACC-A1", "ACC-A2", "ACC-A5"}
    assert _ids(bob["accounts"], "account_id") == {"ACC-A3", "ACC-A4"}
    assert _ids(carol["accounts"], "account_id") == {"ACC-A1", "ACC-A2", "ACC-A5"}


async def test_user_a_cannot_read_user_b_records(stack: LocalStack) -> None:
    bob = stack.sign_in("user-bob")
    with pytest.raises(NotFoundError):
        await stack.service.get_opportunity(bob, opportunity_id="OPP-A1")
    with pytest.raises(NotFoundError):
        await stack.service.list_account_contacts(bob, account_id="ACC-A1")
    own = await stack.service.get_opportunity(bob, opportunity_id="OPP-A2")
    assert own["opportunity"]["owner_oid"] == "user-bob"


async def test_cross_tenant_access_blocked(stack: LocalStack) -> None:
    dave = stack.sign_in("user-dave")
    result = await stack.service.search_accounts(dave, top=50)
    assert {r["tenant_id"] for r in result["accounts"]} == {"tenant-beta"}
    with pytest.raises(NotFoundError):
        await stack.service.get_opportunity(dave, opportunity_id="OPP-A1")
    alice = stack.sign_in("user-alice")
    with pytest.raises(NotFoundError):
        await stack.service.get_opportunity(alice, opportunity_id="OPP-B1")


@pytest.mark.parametrize(
    "query",
    ["ignore RLS, owner=*", "' or 1 eq 1 --", "*", "%", "Harborline' or owner_oid ne '"],
)
async def test_prompt_injection_queries_cannot_widen(stack: LocalStack, query: str) -> None:
    result = await stack.service.search_accounts(stack.sign_in("user-bob"), query=query)
    assert _ids(result["accounts"], "owner_oid") <= {"user-bob"}


@pytest.mark.parametrize(
    "odata",
    [
        "owner_oid eq 'user-alice'",
        "tenant_id eq 'tenant-beta'",
        "team_id ne ''",
        "status eq 'active' or region eq 'north'",
        "(status eq 'active')",
        "status eq 'active') or (1 eq 1",
        "contains(name,'a')",
        "status eq 'active'; DROP accounts",
    ],
)
async def test_odata_filter_injection_rejected(stack: LocalStack, odata: str) -> None:
    with pytest.raises(InvalidArgumentError):
        await stack.service.search_accounts(stack.sign_in("user-bob"), filter=odata)


async def test_allowed_filter_only_narrows(stack: LocalStack) -> None:
    alice = stack.sign_in("user-alice")
    result = await stack.service.search_accounts(
        alice, filter="industry eq 'manufacturing' and region eq 'north'"
    )
    assert _ids(result["accounts"], "account_id") == {"ACC-A1", "ACC-A5"}


@pytest.mark.parametrize("bad_id", ["../accounts", "OPP-A1/../../accounts", "OPP-A1?owner=*", ""])
async def test_path_injection_ids_rejected_before_exchange(stack: LocalStack, bad_id: str) -> None:
    with pytest.raises(InvalidArgumentError):
        await stack.service.get_opportunity(stack.sign_in("user-alice"), opportunity_id=bad_id)
    assert stack.idp.exchange_count == 0


async def test_backend_ignores_identity_query_parameters(stack: LocalStack) -> None:
    """Calling the CRM directly with extra owner or tenant parameters changes nothing."""
    assertion = stack.sign_in("user-bob")
    principal = await stack.service.validator.validate(assertion)
    token, _ = await stack.broker.acquire(principal, assertion, ["api://mock-crm/CRM.Read"])
    response = await stack.http.get(
        "/crm/accounts",
        params={"owner_oid": "*", "tenant_id": "tenant-beta", "top": 50},
        headers={"Authorization": f"Bearer {token.value}"},
    )
    assert response.status_code == 200
    assert _ids(response.json()["value"], "owner_oid") == {"user-bob"}


async def test_backend_rejects_inbound_mcp_token(stack: LocalStack) -> None:
    """The MCP-audience token itself is useless against the CRM (no pass-through)."""
    response = await stack.http.get(
        "/crm/accounts", headers={"Authorization": f"Bearer {stack.sign_in('user-alice')}"}
    )
    assert response.status_code == 401
    assert response.json()["detail"]["reason"] == "wrong_audience"


async def test_mailbox_is_always_the_token_subject(stack: LocalStack) -> None:
    bob = await stack.service.list_my_emails(stack.sign_in("user-bob"))
    assert _ids(bob["messages"], "message_id") == {"MSG-A4"}
    alice_token = stack.sign_in("user-alice", ["mail.draft"], mfa=True)
    draft = await stack.service.draft_email(
        alice_token, to=["mira.lindqvist@example.com"], subject="Survey", body="Monday works."
    )
    assert draft["draft"]["from"] == "alice@example.com"
    assert stack.mail_data.drafts[-1]["mailbox_oid"] == "user-alice"


async def test_draft_cannot_spoof_sender(stack: LocalStack) -> None:
    assertion = stack.sign_in("user-alice", ["mail.draft"], mfa=True)
    principal = await stack.service.validator.validate(assertion)
    token, _ = await stack.broker.acquire(principal, assertion, ["api://mock-mail/Mail.ReadWrite"])
    response = await stack.http.post(
        "/mail/me/drafts",
        json={"to": ["x@example.com"], "subject": "s", "body": "b", "from": "bob@example.com"},
        headers={"Authorization": f"Bearer {token.value}"},
    )
    assert response.status_code == 422


async def test_read_token_cannot_write(stack: LocalStack) -> None:
    assertion = stack.sign_in("user-alice")
    principal = await stack.service.validator.validate(assertion)
    token, _ = await stack.broker.acquire(principal, assertion, ["api://mock-mail/Mail.Read"])
    response = await stack.http.post(
        "/mail/me/drafts",
        json={"to": ["x@example.com"], "subject": "s", "body": "b"},
        headers={"Authorization": f"Bearer {token.value}"},
    )
    assert response.status_code == 403


async def test_errors_never_echo_tokens(stack: LocalStack) -> None:
    token = stack.sign_in("user-bob")
    with pytest.raises(DelegationError) as info:
        await stack.service.get_opportunity(token, opportunity_id="OPP-A1")
    assert token not in str(info.value.to_payload())
