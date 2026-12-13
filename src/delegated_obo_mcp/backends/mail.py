"""Mock Graph-like mail API. The mailbox is always the token subject's own mailbox."""

import secrets
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Query
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from delegated_obo_mcp.backends.data import MailData
from delegated_obo_mcp.backends.rls import bearer_dependency
from delegated_obo_mcp.tokens import Principal, TokenValidator

MAIL_AUDIENCE = "api://mock-mail"
MAIL_READ = "Mail.Read"
MAIL_READWRITE = "Mail.ReadWrite"
EmailAddress = Annotated[
    str, StringConstraints(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=254)
]


class DraftRequest(BaseModel):
    """Draft payload. Extra fields such as ``from`` or ``mailbox`` are rejected outright."""

    model_config = ConfigDict(extra="forbid")

    to: list[EmailAddress] = Field(min_length=1, max_length=10)
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(max_length=5000)


def create_mail_app(data: MailData, validator: TokenValidator) -> FastAPI:
    app = FastAPI(title="mock-mail", docs_url=None, redoc_url=None, openapi_url=None)
    reader = Annotated[Principal, Depends(bearer_dependency(validator, MAIL_READ))]
    writer = Annotated[Principal, Depends(bearer_dependency(validator, MAIL_READWRITE))]

    @app.get("/me/messages")
    async def list_messages(
        principal: reader,
        folder: Annotated[str, Query(pattern="^(inbox|archive)$")] = "inbox",
        top: Annotated[int, Query(ge=1, le=50)] = 10,
    ) -> dict[str, Any]:
        rows = [
            m
            for m in data.messages
            if m.tenant_id == principal.tid
            and m.mailbox_oid == principal.oid
            and m.folder == folder
        ]
        rows.sort(key=lambda m: m.received_at, reverse=True)
        return {"value": [m.public() for m in rows[:top]]}

    @app.post("/me/drafts", status_code=201)
    async def create_draft(principal: writer, draft: DraftRequest) -> dict[str, Any]:
        record: dict[str, Any] = {
            "draft_id": f"DRF-{secrets.token_hex(4).upper()}",
            "tenant_id": principal.tid,
            "mailbox_oid": principal.oid,
            "from": principal.upn,
            "to": [str(t) for t in draft.to],
            "subject": draft.subject,
            "body": draft.body,
            "status": "draft",
        }
        data.drafts.append(record)
        return {k: v for k, v in record.items() if k != "mailbox_oid"}

    return app
