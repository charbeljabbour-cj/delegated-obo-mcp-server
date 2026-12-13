"""The OBO cache is per user, tenant, scope set, and assertion, and honours expiry."""

from __future__ import annotations

import asyncio

from delegated_obo_mcp.clock import ManualClock
from delegated_obo_mcp.obo import DownstreamToken, OboTokenCache, cache_key
from delegated_obo_mcp.stack import LocalStack
from delegated_obo_mcp.tokens import Principal

CRM = ["api://mock-crm/CRM.Read"]


def _principal(oid: str, tid: str = "tenant-alpha", expires_at: float = 10_000.0) -> Principal:
    return Principal(
        oid=oid,
        tid=tid,
        upn=f"{oid}@example.com",
        name=oid,
        client_id="agent-host",
        scopes=frozenset({"crm.read"}),
        expires_at=expires_at,
        token_id="j",
    )


async def test_cache_hit_skips_second_exchange(stack: LocalStack) -> None:
    assertion = stack.sign_in("user-alice")
    await stack.service.search_accounts(assertion)
    await stack.service.get_opportunity(assertion, opportunity_id="OPP-A1")
    assert stack.idp.exchange_count == 1
    assert stack.broker.cache.hits == 1


async def test_cache_never_serves_one_users_token_to_another(stack: LocalStack) -> None:
    alice_assertion, bob_assertion = stack.sign_in("user-alice"), stack.sign_in("user-bob")
    alice = await stack.service.validator.validate(alice_assertion)
    bob = await stack.service.validator.validate(bob_assertion)
    alice_token, _ = await stack.broker.acquire(alice, alice_assertion, CRM)
    bob_token, bob_hit = await stack.broker.acquire(bob, bob_assertion, CRM)
    assert bob_hit is False
    assert bob_token.oid == "user-bob" and alice_token.oid == "user-alice"
    assert bob_token.value != alice_token.value
    # Even if Bob presents Alice's assertion hash material, the key includes his oid.
    assert cache_key(alice, CRM, alice_assertion) != cache_key(bob, CRM, alice_assertion)


def test_poisoned_cache_entry_is_discarded() -> None:
    clock = ManualClock(start=0.0)
    cache = OboTokenCache(clock=clock)
    alice_token = DownstreamToken("v", "api://mock-crm", ("CRM.Read",), 3600.0, "user-alice", "t")
    bob = _principal("user-bob", tid="t")
    key = cache_key(bob, CRM, "bob-assertion")
    cache.put(key, alice_token, not_after=3600.0)
    assert cache.get(key, bob) is None
    assert len(cache) == 0


def test_entries_expire_with_skew_and_never_outlive_assertion() -> None:
    clock = ManualClock(start=0.0)
    cache = OboTokenCache(clock=clock, skew_seconds=60)
    alice = _principal("user-alice", expires_at=600.0)
    token = DownstreamToken(
        "v", "api://mock-crm", ("CRM.Read",), 3600.0, "user-alice", "tenant-alpha"
    )
    key = cache_key(alice, CRM, "a")
    cache.put(key, token, not_after=alice.expires_at)
    clock.advance(500)
    assert cache.get(key, alice) is token
    clock.advance(41)  # 541 + 60 skew >= 600 (assertion expiry, not token expiry)
    assert cache.get(key, alice) is None


def test_cache_is_bounded_lru_and_can_evict_a_user() -> None:
    cache = OboTokenCache(clock=ManualClock(start=0.0), max_entries=2)
    users = [_principal(f"user-{i}") for i in range(3)]
    for p in users:
        tok = DownstreamToken("v", "api://mock-crm", (), 3600.0, p.oid, p.tid)
        cache.put(cache_key(p, CRM, p.oid), tok, not_after=3600.0)
    assert len(cache) == 2
    assert cache.get(cache_key(users[0], CRM, "user-0"), users[0]) is None
    assert cache.evict_user("tenant-alpha", "user-2") == 1


async def test_expired_downstream_token_triggers_new_exchange(
    stack: LocalStack, clock: ManualClock
) -> None:
    assertion = stack.sign_in("user-alice", lifetime=7200)
    await stack.service.search_accounts(assertion)
    clock.advance(3600 - 30)  # within the 60 second refresh skew of the 3600s OBO token
    await stack.service.search_accounts(assertion)
    assert stack.idp.exchange_count == 2


async def test_concurrent_calls_share_one_exchange(stack: LocalStack) -> None:
    assertion = stack.sign_in("user-alice")
    await asyncio.gather(*(stack.service.search_accounts(assertion) for _ in range(5)))
    assert stack.idp.exchange_count == 1
