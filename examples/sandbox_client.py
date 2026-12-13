"""Drive a running sandbox server (`obo-mcp serve`) as two different users.

Usage: uv run python examples/sandbox_client.py [base_url]
"""

from __future__ import annotations

import asyncio
import json
import sys

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def sign_in(base: str, user: str, scopes: list[str], mfa: bool = False) -> str:
    async with httpx.AsyncClient(base_url=base) as http:
        response = await http.post(
            "/idp/dev/sign-in",
            json={
                "user": user,
                "client_id": "agent-host",
                "audience": "api://obo-mcp-server",
                "scopes": scopes,
                "mfa": mfa,
            },
        )
        response.raise_for_status()
        token: str = response.json()["access_token"]
        return token


async def call_as(base: str, token: str, tool: str, args: dict[str, object]) -> object:
    headers = {"Authorization": f"Bearer {token}"}
    async with (
        httpx.AsyncClient(headers=headers, timeout=30) as http,
        streamable_http_client(f"{base}/mcp", http_client=http) as (read, write, _),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        result = await session.call_tool(tool, args)
        return {"isError": result.isError, "content": result.structuredContent}


async def main(base: str) -> None:
    alice = await sign_in(base, "user-alice", ["crm.read", "mail.read"])
    bob = await sign_in(base, "user-bob", ["crm.read"])
    for label, token, tool, args in [
        ("alice search", alice, "search_accounts", {}),
        ("bob reads alice opportunity", bob, "get_opportunity", {"opportunity_id": "OPP-A1"}),
        (
            "bob drafts without scope",
            bob,
            "draft_email",
            {"to": ["a@example.com"], "subject": "s", "body": "b"},
        ),
    ]:
        print(f"== {label}")
        print(json.dumps(await call_as(base, token, tool, args), indent=2))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"))
