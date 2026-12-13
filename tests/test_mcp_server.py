"""FastMCP wiring: tool registry, structured errors, and streamable HTTP with bearer auth."""

from __future__ import annotations

import json
from contextvars import ContextVar
from typing import Any

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.types import CallToolResult

from delegated_obo_mcp.server import ServerSettings, create_mcp_server
from delegated_obo_mcp.stack import LocalStack

EXPECTED_TOOLS = {
    "whoami",
    "search_accounts",
    "get_opportunity",
    "list_account_contacts",
    "list_my_emails",
    "draft_email",
}
BASE = "http://127.0.0.1:8000"


def _structured(result: Any) -> dict[str, Any]:
    if isinstance(result, CallToolResult):
        assert result.structuredContent is not None
        return result.structuredContent
    blocks = result[0] if isinstance(result, tuple) else result
    parsed: dict[str, Any] = json.loads(blocks[0].text)
    return parsed


async def test_tools_registered_and_structured_errors(stack: LocalStack) -> None:
    current: ContextVar[str | None] = ContextVar("assertion", default=None)
    mcp = create_mcp_server(stack.service, assertion_provider=current.get)
    assert {t.name for t in await mcp.list_tools()} == EXPECTED_TOOLS

    missing = _structured(await mcp.call_tool("whoami", {}))
    assert missing["error"]["code"] == "invalid_token"

    current.set(stack.sign_in("user-bob", ["mail.read", "mail.draft"], mfa=True))
    denied = _structured(
        await mcp.call_tool(
            "draft_email", {"to": ["tomas.reyes@example.com"], "subject": "s", "body": "b"}
        )
    )
    assert denied["error"]["code"] == "consent_required"
    assert denied["error"]["required_scopes"] == ["api://mock-mail/Mail.ReadWrite"]

    current.set(stack.sign_in("user-bob", ["mail.read"]))
    step_up = _structured(
        await mcp.call_tool("draft_email", {"to": ["a@example.com"], "subject": "s", "body": "b"})
    )
    assert step_up["error"]["code"] == "insufficient_scope"
    assert 'scope="api://obo-mcp-server/mail.draft"' in step_up["error"]["www_authenticate"]


async def test_streamable_http_requires_bearer_and_runs_as_user(stack: LocalStack) -> None:
    mcp = create_mcp_server(
        stack.service, settings=ServerSettings(resource_server_url=f"{BASE}/mcp")
    )
    app = mcp.streamable_http_app()
    async with mcp.session_manager.run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=BASE) as anon:
            response = await anon.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            assert response.status_code == 401
            assert "resource_metadata" in response.headers["www-authenticate"]
            metadata = await anon.get("/.well-known/oauth-protected-resource/mcp")
            assert metadata.status_code == 200

        token = stack.sign_in("user-dave")
        headers = {"Authorization": f"Bearer {token}"}
        async with (
            httpx.AsyncClient(transport=transport, base_url=BASE, headers=headers) as client,
            streamable_http_client(f"{BASE}/mcp", http_client=client) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            listed = await session.list_tools()
            assert {t.name for t in listed.tools} == EXPECTED_TOOLS
            result = await session.call_tool("search_accounts", {"query": "", "top": 50})
            assert result.isError is False
            assert result.structuredContent is not None
            tenants = {a["tenant_id"] for a in result.structuredContent["accounts"]}
            assert tenants == {"tenant-beta"}
            who = await session.call_tool("whoami", {})
            assert who.structuredContent is not None
            assert who.structuredContent["user"] == "dave@example.org"
            assert token not in json.dumps(who.structuredContent)
