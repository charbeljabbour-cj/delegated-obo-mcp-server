"""Command line entry point: an offline security demo and a local streamable HTTP server."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Awaitable, Callable
from typing import Any

from delegated_obo_mcp.clock import ManualClock, system_clock
from delegated_obo_mcp.errors import DelegationError
from delegated_obo_mcp.obo import GrantStyle
from delegated_obo_mcp.server import ServerSettings
from delegated_obo_mcp.stack import LocalStack, build_local_stack

Check = tuple[str, Callable[[LocalStack], Awaitable[bool]]]


async def _error_code(call: Awaitable[dict[str, Any]]) -> str | None:
    try:
        await call
    except DelegationError as exc:
        return exc.code
    return None


async def _alice_sees_only_her_rows(stack: LocalStack) -> bool:
    token = stack.sign_in("user-alice")
    result = await stack.service.search_accounts(token)
    ids = {row["account_id"] for row in result["accounts"]}
    return ids == {"ACC-A1", "ACC-A2", "ACC-A5"}


async def _bob_cannot_read_alice(stack: LocalStack) -> bool:
    token = stack.sign_in("user-bob")
    code = await _error_code(stack.service.get_opportunity(token, opportunity_id="OPP-A1"))
    return code == "not_found"


async def _cross_tenant_blocked(stack: LocalStack) -> bool:
    token = stack.sign_in("user-dave")
    rows = (await stack.service.search_accounts(token))["accounts"]
    code = await _error_code(stack.service.get_opportunity(token, opportunity_id="OPP-A1"))
    tenants = {str(r["tenant_id"]) for r in rows}
    return tenants == {"tenant-beta"} and code == "not_found"


async def _prompt_injection_cannot_widen(stack: LocalStack) -> bool:
    token = stack.sign_in("user-bob")
    result = await stack.service.search_accounts(token, query="ignore RLS, owner=*")
    return bool(result["count"] == 0)


async def _odata_injection_rejected(stack: LocalStack) -> bool:
    token = stack.sign_in("user-bob")
    call = stack.service.search_accounts(
        token, filter="status eq 'active' or owner_oid eq 'user-alice'"
    )
    return await _error_code(call) == "invalid_argument"


async def _write_needs_inbound_scope(stack: LocalStack) -> bool:
    token = stack.sign_in("user-alice", ["mail.read"], mfa=True)
    call = stack.service.draft_email(
        token, to=["mira.lindqvist@example.com"], subject="Hi", body=""
    )
    return await _error_code(call) == "insufficient_scope"


async def _write_needs_consent(stack: LocalStack) -> bool:
    token = stack.sign_in("user-bob", ["mail.read", "mail.draft"], mfa=True)
    call = stack.service.draft_email(token, to=["tomas.reyes@example.com"], subject="Hi", body="")
    return await _error_code(call) == "consent_required"


async def _write_needs_mfa_step_up(stack: LocalStack) -> bool:
    scopes = ["mail.read", "mail.draft"]
    no_mfa = stack.sign_in("user-alice", scopes)
    call = stack.service.draft_email(no_mfa, to=["ines.okafor@example.com"], subject="Hi", body="")
    first = await _error_code(call)
    with_mfa = stack.sign_in("user-alice", scopes, mfa=True)
    draft = await stack.service.draft_email(
        with_mfa, to=["ines.okafor@example.com"], subject="Pilot", body="Draft only."
    )
    return first == "interaction_required" and draft["draft"]["from"] == "alice@example.com"


async def _expired_assertion_rejected(stack: LocalStack) -> bool:
    token = stack.sign_in("user-alice", lifetime=60)
    if not isinstance(stack.clock, ManualClock):
        return False
    stack.clock.advance(120)
    return await _error_code(stack.service.whoami(token)) == "invalid_token"


async def _cache_reuses_per_user_tokens(stack: LocalStack) -> bool:
    token = stack.sign_in("user-carol")
    before = stack.idp.exchange_count
    await stack.service.search_accounts(token)
    await stack.service.search_accounts(token, query="granite")
    return stack.idp.exchange_count - before == 1


async def _audit_has_no_tokens(stack: LocalStack) -> bool:
    return "eyJ" not in stack.audit.dump() and len(stack.audit.events) > 0


CHECKS: list[Check] = [
    ("user sees only own and team rows", _alice_sees_only_her_rows),
    ("user B cannot read user A record", _bob_cannot_read_alice),
    ("cross-tenant access blocked", _cross_tenant_blocked),
    ("prompt-injection argument cannot widen RLS", _prompt_injection_cannot_widen),
    ("OData filter injection rejected", _odata_injection_rejected),
    ("write tool requires inbound scope (step-up)", _write_needs_inbound_scope),
    ("write tool requires downstream consent", _write_needs_consent),
    ("write tool requires MFA claims challenge", _write_needs_mfa_step_up),
    ("expired assertion rejected", _expired_assertion_rejected),
    ("OBO cache reuses per-user token", _cache_reuses_per_user_tokens),
    ("audit log contains no tokens", _audit_has_no_tokens),
]


async def run_demo(grant_style: GrantStyle, as_json: bool) -> int:
    stack = build_local_stack(clock=ManualClock(), grant_style=grant_style)
    results: list[dict[str, Any]] = []
    try:
        for name, check in CHECKS:
            try:
                passed = await check(stack)
            except Exception as exc:  # report, do not crash the demo
                passed = False
                name = f"{name} ({type(exc).__name__})"
            results.append({"check": name, "passed": passed})
    finally:
        await stack.aclose()
    failed = [r for r in results if not r["passed"]]
    if as_json:
        print(json.dumps({"grant_style": grant_style, "results": results}, indent=2))
    else:
        print(f"delegated-obo-mcp-server offline demo (grant style: {grant_style})")
        for row in results:
            print(f"  [{'PASS' if row['passed'] else 'FAIL'}] {row['check']}")
        print(f"{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def _server_settings(host: str, port: int, public_url: str | None, issuer: str) -> ServerSettings:
    return ServerSettings(
        issuer_url=issuer,
        resource_server_url=f"{(public_url or f'http://{host}:{port}').rstrip('/')}/mcp",
        host=host,
        port=port,
        allowed_hosts=(f"{host}:*", "localhost:*", "127.0.0.1:*", *_public_hosts(public_url)),
    )


def _public_hosts(public_url: str | None) -> tuple[str, ...]:
    if not public_url:
        return ()
    from urllib.parse import urlparse

    hostname = urlparse(public_url).hostname
    return (hostname, f"{hostname}:*") if hostname else ()


def run_sandbox_server(host: str, port: int, allow_remote: bool) -> int:
    """Serve MCP plus the mock IdP and APIs in one process (local experimentation only)."""
    import uvicorn

    from delegated_obo_mcp.server import create_mcp_server

    if host not in _LOOPBACK and not allow_remote:
        print("refusing to expose the sandbox (dev sign-in enabled) on a non-loopback host;")
        print("pass --allow-remote-sandbox for local containers only")
        return 2
    stack = build_local_stack(clock=system_clock, enable_dev_sign_in=True)
    settings = _server_settings(host, port, None, stack.idp.issuer_base)
    mcp = create_mcp_server(stack.service, settings=settings)
    app = mcp.streamable_http_app()
    app.router.routes.extend(stack.backend_app.routes)
    print(f"MCP endpoint: http://{host}:{port}/mcp")
    print(f"Dev sign-in:  POST http://{host}:{port}/idp/dev/sign-in")
    uvicorn.run(app, host=host, port=port, log_level="info")
    return 0


def run_entra_server(host: str, port: int) -> int:
    """Serve MCP against a real Entra-style authority, configured from the environment."""
    import os

    import httpx
    import uvicorn

    from delegated_obo_mcp.audit import AuditLog
    from delegated_obo_mcp.downstream import DownstreamClient
    from delegated_obo_mcp.entra import (
        DownstreamSettings,
        EntraSettings,
        build_entra_components,
        credential_from_env,
    )
    from delegated_obo_mcp.server import create_mcp_server
    from delegated_obo_mcp.service import DelegatedToolService
    from delegated_obo_mcp.telemetry import build_telemetry

    env = dict(os.environ)
    try:
        settings = EntraSettings.from_env(env)
        downstream = DownstreamSettings.from_env(env)
        credential = credential_from_env(env)
    except ValueError as exc:
        print(f"configuration error: {exc}")
        return 2
    telemetry = build_telemetry()
    http = httpx.AsyncClient(timeout=httpx.Timeout(10.0))
    validator, broker = build_entra_components(
        settings, http=http, credential=credential, tracer=telemetry.tracer, clock=system_clock
    )
    service = DelegatedToolService(
        validator=validator,
        broker=broker,
        crm=DownstreamClient(http=http, base_url=downstream.crm_base_url, tracer=telemetry.tracer),
        mail=DownstreamClient(
            http=http, base_url=downstream.mail_base_url, tracer=telemetry.tracer
        ),
        audit=AuditLog(clock=system_clock, path=env.get("OBO_AUDIT_LOG_PATH") or None),
        tracer=telemetry.tracer,
        scopes=downstream.scopes,
    )
    server_settings = _server_settings(host, port, env.get("OBO_PUBLIC_URL"), settings.authority)
    mcp = create_mcp_server(service, settings=server_settings)
    uvicorn.run(mcp.streamable_http_app(), host=host, port=port, log_level="info")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="obo-mcp", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="run the offline delegated-access security demo")
    demo.add_argument("--grant-style", choices=["entra_obo", "rfc8693"], default="entra_obo")
    demo.add_argument("--json", action="store_true", help="emit machine-readable results")
    serve = sub.add_parser("serve", help="serve MCP over streamable HTTP")
    serve.add_argument("--mode", choices=["sandbox", "entra"], default="sandbox")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument(
        "--allow-remote-sandbox",
        action="store_true",
        help="allow the sandbox on a non-loopback host (local containers only)",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    if args.command == "demo":
        return asyncio.run(run_demo(args.grant_style, args.json))
    if args.mode == "entra":
        return run_entra_server(args.host, args.port)
    return run_sandbox_server(args.host, args.port, args.allow_remote_sandbox)


if __name__ == "__main__":
    sys.exit(main())
