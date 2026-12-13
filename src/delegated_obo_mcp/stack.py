"""Wires the mock IdP, mock CRM and mail APIs, OBO broker, and tool service together.

The stack runs fully in process: HTTP calls go through ``httpx.ASGITransport`` so the
demo and tests are offline and deterministic. In a real deployment the same classes point
at an external identity provider and external APIs instead.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import httpx
from starlette.applications import Starlette
from starlette.routing import Mount

from delegated_obo_mcp.audit import AuditLog
from delegated_obo_mcp.backends.crm import CRM_AUDIENCE, CRM_READ, create_crm_app
from delegated_obo_mcp.backends.data import (
    TENANT_ALPHA,
    TENANT_BETA,
    CrmData,
    MailData,
    seed_crm,
    seed_mail,
)
from delegated_obo_mcp.backends.mail import (
    MAIL_AUDIENCE,
    MAIL_READ,
    MAIL_READWRITE,
    create_mail_app,
)
from delegated_obo_mcp.clock import Clock, ManualClock
from delegated_obo_mcp.downstream import DownstreamClient
from delegated_obo_mcp.idp import (
    DirectoryUser,
    MockIdentityProvider,
    ResourceServer,
    create_idp_app,
    generate_rsa_key,
    public_jwk,
)
from delegated_obo_mcp.obo import ClientAssertionSigner, GrantStyle, OboTokenBroker, OboTokenCache
from delegated_obo_mcp.service import DelegatedToolService
from delegated_obo_mcp.telemetry import Telemetry, build_telemetry
from delegated_obo_mcp.tokens import (
    JwksKeyStore,
    TokenValidator,
    http_jwks_fetcher,
    static_jwks_fetcher,
)

LOCAL_BASE_URL = "http://local.test"
MCP_API_AUDIENCE = "api://obo-mcp-server"
SERVER_CLIENT_ID = "obo-mcp-server"
AGENT_CLIENT_ID = "agent-host"

DEMO_USERS = (
    DirectoryUser(
        "user-alice", TENANT_ALPHA, "alice@example.com", "Alice Example", ("team-north",)
    ),
    DirectoryUser("user-bob", TENANT_ALPHA, "bob@example.com", "Bob Example", ("team-south",)),
    DirectoryUser(
        "user-carol", TENANT_ALPHA, "carol@example.com", "Carol Example", ("team-north",)
    ),
    DirectoryUser("user-dave", TENANT_BETA, "dave@example.org", "Dave Example", ("team-east",)),
)
CRM_SCOPE = f"{CRM_AUDIENCE}/{CRM_READ}"
MAIL_READ_SCOPE = f"{MAIL_AUDIENCE}/{MAIL_READ}"
MAIL_WRITE_SCOPE = f"{MAIL_AUDIENCE}/{MAIL_READWRITE}"


@dataclass
class LocalStack:
    clock: Clock
    idp: MockIdentityProvider
    backend_app: Starlette
    http: httpx.AsyncClient
    service: DelegatedToolService
    broker: OboTokenBroker
    audit: AuditLog
    telemetry: Telemetry
    crm_data: CrmData
    mail_data: MailData

    def sign_in(
        self,
        oid: str,
        scopes: Iterable[str] = ("crm.read", "mail.read"),
        *,
        mfa: bool = False,
        lifetime: int | None = None,
        audience: str = MCP_API_AUDIENCE,
    ) -> str:
        """Simulate the MCP client's interactive sign-in for a demo user."""
        return self.idp.sign_in(
            oid,
            client_id=AGENT_CLIENT_ID,
            audience=audience,
            scopes=scopes,
            mfa=mfa,
            lifetime=lifetime,
        )

    async def aclose(self) -> None:
        await self.http.aclose()


def _register_directory(idp: MockIdentityProvider) -> None:
    for tid in (TENANT_ALPHA, TENANT_BETA):
        idp.add_tenant(tid)
    for user in DEMO_USERS:
        idp.add_user(user)
    idp.register_public_client(AGENT_CLIENT_ID)
    idp.register_resource(ResourceServer(CRM_AUDIENCE, frozenset({CRM_READ})))
    idp.register_resource(
        ResourceServer(
            MAIL_AUDIENCE,
            frozenset({MAIL_READ, MAIL_READWRITE}),
            mfa_required_scopes=frozenset({MAIL_READWRITE}),
        )
    )
    idp.grant_user_consent(
        TENANT_ALPHA, "user-alice", SERVER_CLIENT_ID, [CRM_SCOPE, MAIL_READ_SCOPE, MAIL_WRITE_SCOPE]
    )
    idp.grant_user_consent(TENANT_ALPHA, "user-bob", SERVER_CLIENT_ID, [CRM_SCOPE, MAIL_READ_SCOPE])
    idp.grant_user_consent(TENANT_ALPHA, "user-carol", SERVER_CLIENT_ID, [CRM_SCOPE])
    idp.grant_admin_consent(TENANT_BETA, SERVER_CLIENT_ID, [CRM_SCOPE, MAIL_READ_SCOPE])


def build_local_stack(
    *,
    clock: Clock | None = None,
    grant_style: GrantStyle = "entra_obo",
    audit_path: str | Path | None = None,
    enable_dev_sign_in: bool = False,
    cache_max_entries: int = 1024,
) -> LocalStack:
    """Build a complete in-process stack with freshly generated signing keys."""
    clock = clock or ManualClock()
    telemetry = build_telemetry()
    idp = MockIdentityProvider(clock=clock, token_endpoint_base=f"{LOCAL_BASE_URL}/idp")
    _register_directory(idp)

    server_key = generate_rsa_key()
    server_kid = secrets.token_hex(8)
    idp.register_confidential_client(
        SERVER_CLIENT_ID, MCP_API_AUDIENCE, public_jwk(server_key, server_kid)
    )
    issuer_template = f"{idp.issuer_base}/{{tid}}/v2.0"

    def downstream_validator(audience: str) -> TokenValidator:
        return TokenValidator(
            keys=JwksKeyStore(static_jwks_fetcher(idp.jwks), clock=clock),
            audience=audience,
            issuer_template=issuer_template,
            allowed_tenants=idp.tenants,
            allowed_client_ids=[SERVER_CLIENT_ID],
            clock=clock,
        )

    crm_data, mail_data = seed_crm(), seed_mail()
    backend_app = Starlette(
        routes=[
            Mount("/idp", app=create_idp_app(idp, enable_dev_sign_in=enable_dev_sign_in)),
            Mount("/crm", app=create_crm_app(crm_data, downstream_validator(CRM_AUDIENCE))),
            Mount("/mail", app=create_mail_app(mail_data, downstream_validator(MAIL_AUDIENCE))),
        ]
    )
    http = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=backend_app), base_url=LOCAL_BASE_URL
    )

    inbound = TokenValidator(
        keys=JwksKeyStore(
            http_jwks_fetcher(http, f"{LOCAL_BASE_URL}/idp/common/discovery/v2.0/keys"),
            clock=clock,
        ),
        audience=MCP_API_AUDIENCE,
        issuer_template=issuer_template,
        allowed_tenants=idp.tenants,
        allowed_client_ids=[AGENT_CLIENT_ID],
        clock=clock,
    )
    broker = OboTokenBroker(
        http=http,
        token_endpoint=idp.token_endpoint,
        signer=ClientAssertionSigner(
            client_id=SERVER_CLIENT_ID, private_key=server_key, kid=server_kid, clock=clock
        ),
        cache=OboTokenCache(clock=clock, max_entries=cache_max_entries),
        tracer=telemetry.tracer,
        clock=clock,
        grant_style=grant_style,
    )
    audit = AuditLog(clock=clock, path=audit_path)
    service = DelegatedToolService(
        validator=inbound,
        broker=broker,
        crm=DownstreamClient(http=http, base_url=f"{LOCAL_BASE_URL}/crm", tracer=telemetry.tracer),
        mail=DownstreamClient(
            http=http, base_url=f"{LOCAL_BASE_URL}/mail", tracer=telemetry.tracer
        ),
        audit=audit,
        tracer=telemetry.tracer,
    )
    return LocalStack(
        clock=clock,
        idp=idp,
        backend_app=backend_app,
        http=http,
        service=service,
        broker=broker,
        audit=audit,
        telemetry=telemetry,
        crm_data=crm_data,
        mail_data=mail_data,
    )
