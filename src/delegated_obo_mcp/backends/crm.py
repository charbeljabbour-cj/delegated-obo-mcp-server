"""Mock Dynamics-like CRM API. Row visibility is computed only from the bearer token."""

from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query

from delegated_obo_mcp.backends.data import CrmData
from delegated_obo_mcp.backends.filters import FilterSyntaxError, compile_filter, parse_filter
from delegated_obo_mcp.backends.rls import bearer_dependency, row_visible
from delegated_obo_mcp.tokens import Principal, TokenValidator

CRM_AUDIENCE = "api://mock-crm"
CRM_READ = "CRM.Read"
ACCOUNT_FILTER_FIELDS = frozenset({"industry", "region", "status"})


def create_crm_app(data: CrmData, validator: TokenValidator) -> FastAPI:
    """Create the CRM API. There is deliberately no parameter that names an owner or tenant."""
    app = FastAPI(title="mock-crm", docs_url=None, redoc_url=None, openapi_url=None)
    reader = Annotated[Principal, Depends(bearer_dependency(validator, CRM_READ))]

    @app.get("/accounts")
    async def list_accounts(
        principal: reader,
        search: Annotated[str, Query(max_length=100)] = "",
        filter_: Annotated[str | None, Query(alias="$filter", max_length=200)] = None,
        top: Annotated[int, Query(ge=1, le=50)] = 10,
    ) -> dict[str, Any]:
        rows = [a for a in data.accounts if row_visible(a, principal)]
        if search:
            needle = search.lower()
            rows = [a for a in rows if needle in a.name.lower()]
        if filter_:
            try:
                predicate = compile_filter(parse_filter(filter_, ACCOUNT_FILTER_FIELDS))
            except FilterSyntaxError as exc:
                raise HTTPException(400, {"error": "invalid_filter", "reason": str(exc)}) from exc
            rows = [a for a in rows if predicate(a)]
        return {"value": [a.public() for a in rows[:top]]}

    @app.get("/opportunities/{opportunity_id}")
    async def get_opportunity(principal: reader, opportunity_id: str) -> dict[str, Any]:
        for opp in data.opportunities:
            if opp.opportunity_id == opportunity_id and row_visible(opp, principal):
                return opp.public()
        # Same response whether the row is missing or hidden, so existence does not leak.
        raise HTTPException(404, {"error": "not_found"})

    @app.get("/accounts/{account_id}/contacts")
    async def list_contacts(principal: reader, account_id: str) -> dict[str, Any]:
        account = next(
            (a for a in data.accounts if a.account_id == account_id and row_visible(a, principal)),
            None,
        )
        if account is None:
            raise HTTPException(404, {"error": "not_found"})
        rows = [
            c for c in data.contacts if c.account_id == account_id and row_visible(c, principal)
        ]
        return {"value": [c.public() for c in rows]}

    return app
