"""Structured delegation errors that map cleanly onto MCP tool error payloads."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any


class DelegationError(Exception):
    """Base error for anything that stops a call from running as the signed-in user.

    Messages are written for the MCP client and must never contain token material.
    """

    code = "delegation_error"
    http_status = 500

    def __init__(
        self,
        message: str,
        *,
        reason: str | None = None,
        required_scopes: Sequence[str] = (),
        claims_challenge: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.reason = reason
        self.required_scopes = tuple(required_scopes)
        self.claims_challenge = claims_challenge

    def www_authenticate(self) -> str | None:
        """Return an RFC 6750 style challenge hint, when one applies."""
        return None

    def to_payload(self) -> dict[str, Any]:
        """Serialize into the ``error`` object returned in MCP structured content."""
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.reason:
            payload["reason"] = self.reason
        if self.required_scopes:
            payload["required_scopes"] = list(self.required_scopes)
        if self.claims_challenge:
            payload["claims_challenge"] = self.claims_challenge
        challenge = self.www_authenticate()
        if challenge:
            payload["www_authenticate"] = challenge
        return payload


class InvalidTokenError(DelegationError):
    """The inbound or downstream bearer token failed validation."""

    code = "invalid_token"
    http_status = 401

    def www_authenticate(self) -> str:
        return 'Bearer error="invalid_token"'


class InsufficientScopeError(DelegationError):
    """The inbound token lacks the MCP scope a tool requires (client must step up)."""

    code = "insufficient_scope"
    http_status = 403

    def www_authenticate(self) -> str:
        scope = " ".join(self.required_scopes)
        return f'Bearer error="insufficient_scope", scope="{scope}"'


class ConsentRequiredError(DelegationError):
    """The user (or tenant admin) has not consented to the downstream scopes."""

    code = "consent_required"
    http_status = 403


class InteractionRequiredError(DelegationError):
    """The identity provider requires a fresh interactive sign-in (for example MFA)."""

    code = "interaction_required"
    http_status = 401


class OboExchangeError(DelegationError):
    """The On-Behalf-Of exchange failed for a reason the user cannot fix."""

    code = "obo_exchange_failed"
    http_status = 502


class AccessDeniedError(DelegationError):
    """The downstream API refused the delegated call."""

    code = "access_denied"
    http_status = 403


class NotFoundError(DelegationError):
    """The record does not exist or is not visible to the signed-in user."""

    code = "not_found"
    http_status = 404


class InvalidArgumentError(DelegationError):
    """A tool argument was rejected before or by the downstream API."""

    code = "invalid_argument"
    http_status = 400
