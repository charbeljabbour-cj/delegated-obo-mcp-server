"""Shared fixtures: a fresh in-process stack with runtime-generated keys per test."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest

from delegated_obo_mcp.clock import ManualClock
from delegated_obo_mcp.stack import LocalStack, build_local_stack


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock()


@pytest.fixture
async def stack(clock: ManualClock) -> AsyncIterator[LocalStack]:
    built = build_local_stack(clock=clock)
    try:
        yield built
    finally:
        await built.aclose()
