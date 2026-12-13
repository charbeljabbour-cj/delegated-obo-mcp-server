"""OpenTelemetry setup with an in-memory exporter so tests can assert on spans."""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass

from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (
    ConsoleSpanExporter,
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)
from opentelemetry.trace import Span, Tracer


class MemorySpanExporter(SpanExporter):
    """Keeps finished spans in a list."""

    def __init__(self) -> None:
        self.spans: list[ReadableSpan] = []

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        self.spans.extend(spans)
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        return None


@dataclass
class Telemetry:
    provider: TracerProvider
    tracer: Tracer
    exporter: MemorySpanExporter


def build_telemetry(service_name: str | None = None, *, console: bool | None = None) -> Telemetry:
    """Create an isolated tracer provider (no global state, so tests stay independent)."""
    name = service_name or os.environ.get("OTEL_SERVICE_NAME", "delegated-obo-mcp-server")
    if console is None:
        console = os.environ.get("OTEL_CONSOLE_EXPORT", "false").lower() == "true"
    provider = TracerProvider(resource=Resource.create({"service.name": name}))
    exporter = MemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    if console:
        provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))
    return Telemetry(
        provider=provider, tracer=provider.get_tracer("delegated_obo_mcp"), exporter=exporter
    )


def trace_id_of(span: Span) -> str:
    """Return the span's trace id as 32 hex characters."""
    return f"{span.get_span_context().trace_id:032x}"
