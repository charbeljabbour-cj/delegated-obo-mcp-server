"""A deliberately tiny OData-style filter grammar that can only narrow results.

Grammar: ``clause ( 'and' clause )*`` where ``clause := field ('eq' | 'ne') 'literal'``.
Fields must be on an allowlist that never includes tenant, owner, or team columns. There is
no ``or``, no parentheses, and no functions, so a filter cannot express a wider predicate.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

MAX_FILTER_LENGTH = 200
_CLAUSE = r"([A-Za-z_][A-Za-z0-9_]*)\s+(eq|ne)\s+'((?:[^']|'')*)'"
_FULL = re.compile(rf"\s*{_CLAUSE}(?:\s+and\s+{_CLAUSE})*\s*")
_ONE = re.compile(_CLAUSE)


class FilterSyntaxError(ValueError):
    """Raised for any filter the grammar does not accept."""


@dataclass(frozen=True)
class Clause:
    field: str
    op: str
    value: str


def parse_filter(expression: str, allowed_fields: Iterable[str]) -> list[Clause]:
    """Parse ``expression`` or raise ``FilterSyntaxError``."""
    if len(expression) > MAX_FILTER_LENGTH:
        raise FilterSyntaxError("filter too long")
    if not _FULL.fullmatch(expression):
        raise FilterSyntaxError("unsupported filter syntax")
    allowed = frozenset(allowed_fields)
    clauses: list[Clause] = []
    for match in _ONE.finditer(expression):
        field, op, raw = match.group(1), match.group(2).lower(), match.group(3)
        if field not in allowed:
            raise FilterSyntaxError(f"field '{field}' is not filterable")
        clauses.append(Clause(field=field, op=op, value=raw.replace("''", "'")))
    return clauses


def compile_filter(clauses: list[Clause]) -> Callable[[Any], bool]:
    """Turn parsed clauses into a predicate over objects exposing the fields as attributes."""

    def predicate(row: Any) -> bool:
        for clause in clauses:
            actual = str(getattr(row, clause.field)).lower()
            expected = clause.value.lower()
            if (clause.op == "eq") != (actual == expected):
                return False
        return True

    return predicate
