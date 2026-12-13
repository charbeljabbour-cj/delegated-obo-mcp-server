"""HTTP client for downstream APIs. Every request carries only the delegated user token."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx
from opentelemetry.trace import Tracer

from delegated_obo_mcp.errors import (
    AccessDeniedError,
    DelegationError,
    InvalidArgumentError,
    InvalidTokenError,
    NotFoundError,
    OboExchangeError,
)
from delegated_obo_mcp.obo import DownstreamToken


def path_segment(value: str) -> str:
    """Percent-encode a single path segment so IDs cannot traverse or inject query strings."""
    return quote(value, safe="")


class DownstreamClient:
    """Calls one downstream API (CRM or mail) with a delegated bearer token."""

    def __init__(self, *, http: httpx.AsyncClient, base_url: str, tracer: Tracer) -> None:
        self._http = http
        self._base = base_url.rstrip("/")
        self._tracer = tracer

    async def request(
        self,
        method: str,
        path: str,
        token: DownstreamToken,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._tracer.start_as_current_span("downstream.request") as span:
            span.set_attribute("http.request.method", method)
            span.set_attribute("downstream.audience", token.audience)
            span.set_attribute("url.path", path)
            try:
                response = await self._http.request(
                    method,
                    f"{self._base}{path}",
                    params={k: v for k, v in (params or {}).items() if v is not None},
                    json=json_body,
                    headers={"Authorization": f"Bearer {token.value}"},
                )
            except httpx.HTTPError as exc:
                raise OboExchangeError("downstream API unreachable", reason="network") from exc
            span.set_attribute("http.response.status_code", response.status_code)
            if response.status_code >= 400:
                raise _map_status(response)
            body: dict[str, Any] = response.json()
            return body


def _map_status(response: httpx.Response) -> DelegationError:
    try:
        detail = response.json().get("detail")
    except ValueError:
        detail = None
    reason = None
    if isinstance(detail, dict):
        reason = str(detail.get("reason") or detail.get("error") or "") or None
    status = response.status_code
    if status == 401:
        return InvalidTokenError("downstream API rejected the delegated token", reason=reason)
    if status == 403:
        return AccessDeniedError("downstream API denied the request", reason=reason)
    if status == 404:
        return NotFoundError("record not found or not visible to you")
    if status in (400, 422):
        return InvalidArgumentError("downstream API rejected the arguments", reason=reason)
    return OboExchangeError("downstream API error", reason=f"http_{status}")
