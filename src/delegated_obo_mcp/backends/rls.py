"""Row-level security predicate and bearer-token dependency shared by the mock APIs."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Protocol

from fastapi import HTTPException, Request

from delegated_obo_mcp.errors import InvalidTokenError
from delegated_obo_mcp.tokens import Principal, TokenValidator


class OwnedRow(Protocol):
    """Any record with tenant, owner, and team columns."""

    @property
    def tenant_id(self) -> str: ...

    @property
    def owner_oid(self) -> str: ...

    @property
    def team_id(self) -> str: ...


def row_visible(row: OwnedRow, principal: Principal) -> bool:
    """A row is visible only inside the caller's tenant, to its owner or the owning team.

    Every input comes from the validated token. Nothing a tool argument says can widen it.
    """
    if row.tenant_id != principal.tid:
        return False
    return row.owner_oid == principal.oid or row.team_id in principal.groups


def bearer_dependency(
    validator: TokenValidator, required_scope: str
) -> Callable[[Request], Awaitable[Principal]]:
    """Build a FastAPI dependency that authenticates the delegated caller."""

    async def dependency(request: Request) -> Principal:
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise HTTPException(status_code=401, detail={"error": "invalid_token"})
        try:
            principal = await validator.validate(token.strip())
        except InvalidTokenError as exc:
            raise HTTPException(
                status_code=401, detail={"error": "invalid_token", "reason": exc.reason}
            ) from exc
        if required_scope not in principal.scopes:
            raise HTTPException(
                status_code=403, detail={"error": "insufficient_scope", "scope": required_scope}
            )
        return principal

    return dependency
