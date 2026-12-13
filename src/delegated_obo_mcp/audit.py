"""Append-only audit trail of delegated tool calls. Tokens are never recorded."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from delegated_obo_mcp.clock import Clock
from delegated_obo_mcp.redaction import redact_value

Outcome = Literal["allowed", "denied", "error"]


@dataclass(frozen=True)
class AuditEvent:
    timestamp: str
    trace_id: str
    tool: str
    outcome: Outcome
    tenant_id: str | None = None
    user_oid: str | None = None
    client_id: str | None = None
    downstream_audience: str | None = None
    downstream_scopes: tuple[str, ...] = ()
    cache_hit: bool | None = None
    record_count: int | None = None
    error_code: str | None = None
    error_reason: str | None = None
    arguments: dict[str, Any] = field(default_factory=dict)


class AuditLog:
    """In-memory audit log with optional JSON Lines persistence."""

    def __init__(self, *, clock: Clock, path: str | Path | None = None) -> None:
        self._clock = clock
        self._path = Path(path) if path else None
        self._events: list[AuditEvent] = []

    def now_iso(self) -> str:
        return datetime.fromtimestamp(self._clock(), tz=UTC).isoformat()

    def record(self, event: AuditEvent) -> None:
        safe = AuditEvent(**redact_value(asdict(event)))
        self._events.append(safe)
        if self._path is not None:
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(asdict(safe), sort_keys=True) + "\n")

    @property
    def events(self) -> list[AuditEvent]:
        return list(self._events)

    def dump(self) -> str:
        return "\n".join(json.dumps(asdict(e), sort_keys=True) for e in self._events)
