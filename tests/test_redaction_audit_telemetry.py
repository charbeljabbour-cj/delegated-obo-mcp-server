"""No token ever reaches logs, audit records, span attributes, or reprs."""

from __future__ import annotations

import contextlib
import json
import logging
from pathlib import Path

import pytest

from delegated_obo_mcp.clock import ManualClock
from delegated_obo_mcp.errors import DelegationError
from delegated_obo_mcp.obo import DownstreamToken
from delegated_obo_mcp.redaction import REDACTED, get_logger, redact
from delegated_obo_mcp.stack import LocalStack, build_local_stack


def test_redact_patterns() -> None:
    jwt_like = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl"
    assert redact(f"token={jwt_like}") == f"token={REDACTED}"
    assert redact("Authorization: Bearer abcdefghijkl") == f"Authorization: Bearer {REDACTED}"
    assert redact("assertion=abc&scope=x") == f"assertion={REDACTED}&scope=x"


def test_logger_filter_redacts_arguments(caplog: pytest.LogCaptureFixture) -> None:
    logger = get_logger("delegated_obo_mcp.test")
    with caplog.at_level(logging.INFO, logger="delegated_obo_mcp.test"):
        logger.info("got %s", "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln")
    assert "eyJ" not in caplog.text
    assert REDACTED in caplog.text


def test_downstream_token_repr_hides_value() -> None:
    token = DownstreamToken("super-secret-value", "api://mock-crm", (), 1.0, "u", "t")
    assert "super-secret-value" not in repr(token)
    assert "super-secret-value" not in str(token)


async def test_full_flow_leaks_no_tokens(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    audit_file = tmp_path / "audit.jsonl"
    stack = build_local_stack(clock=ManualClock(), audit_path=audit_file)
    issued: list[str] = []
    try:
        with caplog.at_level(logging.DEBUG):
            for user in ("user-alice", "user-bob", "user-dave"):
                token = stack.sign_in(user, ["crm.read", "mail.read", "mail.draft"], mfa=True)
                issued.append(token)
                await stack.service.search_accounts(token)
                await stack.service.list_my_emails(token)
                with contextlib.suppress(DelegationError):
                    await stack.service.draft_email(
                        token, to=["a@example.com"], subject="s", body=""
                    )
        cached = [e.token.value for e in stack.broker.cache._entries.values()]
    finally:
        await stack.aclose()
    secrets_seen = issued + cached
    assert len(cached) >= 3
    span_text = json.dumps(
        [dict(s.attributes or {}) for s in stack.telemetry.exporter.spans], default=str
    )
    for haystack in (caplog.text, stack.audit.dump(), audit_file.read_text("utf-8"), span_text):
        for secret in secrets_seen:
            assert secret not in haystack
            assert secret.split(".")[1] not in haystack  # not even the payload segment


async def test_audit_records_outcomes_with_trace_ids(stack: LocalStack) -> None:
    alice = stack.sign_in("user-alice")
    await stack.service.search_accounts(alice, query="harbor")
    with pytest.raises(DelegationError):
        await stack.service.get_opportunity(stack.sign_in("user-bob"), opportunity_id="OPP-A1")
    with pytest.raises(DelegationError):
        await stack.service.whoami("garbage")
    allowed, denied_rls, denied_token = stack.audit.events
    assert (allowed.outcome, allowed.user_oid, allowed.record_count) == ("allowed", "user-alice", 1)
    assert allowed.cache_hit is False and allowed.arguments["query"] == "harbor"
    assert (denied_rls.outcome, denied_rls.error_code) == ("denied", "not_found")
    assert (denied_token.outcome, denied_token.user_oid) == ("denied", None)
    span_trace_ids = {f"{s.context.trace_id:032x}" for s in stack.telemetry.exporter.spans}
    assert {e.trace_id for e in stack.audit.events} <= span_trace_ids


async def test_spans_cover_validation_exchange_and_downstream(stack: LocalStack) -> None:
    await stack.service.search_accounts(stack.sign_in("user-alice"))
    names = [s.name for s in stack.telemetry.exporter.spans]
    assert {"auth.validate_inbound", "obo.acquire", "downstream.request"} <= set(names)
    tool_span = next(
        s for s in stack.telemetry.exporter.spans if s.name == "mcp.tool search_accounts"
    )
    attributes = dict(tool_span.attributes or {})
    assert attributes["enduser.id"] == "user-alice"
    assert attributes["tenant.id"] == "tenant-alpha"


async def test_draft_audit_records_shape_not_content(stack: LocalStack) -> None:
    token = stack.sign_in("user-alice", ["mail.draft"], mfa=True)
    await stack.service.draft_email(
        token, to=["ines.okafor@example.com"], subject="Confidential pricing", body="Secret body"
    )
    dumped = stack.audit.dump()
    assert "Confidential pricing" not in dumped and "Secret body" not in dumped
    assert stack.audit.events[-1].arguments == {
        "to_count": 1,
        "subject_length": 20,
        "body_length": 11,
    }
