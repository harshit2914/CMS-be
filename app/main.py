"""VividNexus Cloud CMS API entry point."""
import logging

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.config import KEY_BACKEND_OPENBAO, Settings, load_settings
from app.core.errors import register_error_handlers
from app.core.openbao import OpenBaoClient
from app.core.rate_limit import limiter, register_rate_limit
from app.core.responses import ok
from app.core.security import signed_in_user
from app.database.connection import make_engine, make_session_factory, session_scope
from app.modules.audit import routes as audit_routes
from app.modules.auth import routes as auth_routes
from app.modules.auth.service import ensure_admin
from app.modules.auth.totp import SecretBox
from app.modules.customers import routes as customer_routes
from app.modules.feeds import agent_routes
from app.modules.feeds import routes as feed_routes
from app.modules.feeds.vault import OpenBaoRootKey, RootKey, load_root_key
from app.modules.licenses import routes as license_routes
from app.modules.licenses.signer import LicenseSigner, OpenBaoSigner, load_signer
from app.modules.roles import routes as role_routes
from app.modules.staff import routes as staff_routes

API_PREFIX = "/api/v1"

# Default deny: every router in API_ROUTERS gets the sign-in guard. Only PUBLIC_ROUTERS go without, and
# tests/test_permissions.py fails if they hold anything but the sign-in steps, refresh and sign-out.
PUBLIC_ROUTERS = (auth_routes.public_router,)
# ADPI installs: no staff sign-in; each call proves itself (one-time code, or the install's signature). ADR-005.
AGENT_ROUTERS = (agent_routes.router,)
API_ROUTERS = (auth_routes.router, customer_routes.router, license_routes.router, staff_routes.router,
               audit_routes.router, feed_routes.router, role_routes.router)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",                 # answers carry customer and license data
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}


def _configure_logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def load_keys(settings: Settings) -> tuple[LicenseSigner | None, RootKey | None]:
    """The license signer and the feed root key, from files or from OpenBao (ADR-008)."""
    if settings.key_backend == KEY_BACKEND_OPENBAO:
        client = OpenBaoClient(settings.openbao_addr, settings.openbao_role_id, settings.openbao_secret_id_file)
        return OpenBaoSigner(client), OpenBaoRootKey(client)
    return load_signer(settings.license_signing_key_path), load_root_key(settings.feed_root_key_path)


def create_app(settings: Settings | None = None, seed: bool = True) -> FastAPI:
    settings = settings or load_settings()
    _configure_logging()
    engine = make_engine(settings.database_url)
    factory = make_session_factory(engine)
    if seed:
        with session_scope(factory) as session:
            ensure_admin(session, settings)

    docs = settings.api_docs_enabled
    app = FastAPI(title="VividNexus CMS API", version="0.1.0", docs_url="/docs" if docs else None,
                  redoc_url="/redoc" if docs else None, openapi_url="/openapi.json" if docs else None)
    app.state.settings, app.state.session_factory = settings, factory
    app.state.secret_box = SecretBox(settings.totp_encryption_key)
    app.state.license_signer, app.state.feed_root_key = load_keys(settings)
    limiter.enabled = settings.rate_limit_enabled
    register_error_handlers(app)
    register_rate_limit(app)

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    app.add_middleware(CORSMiddleware, allow_origins=list(settings.allowed_origins), allow_credentials=True,
                       allow_methods=["GET", "POST", "PUT", "PATCH", "OPTIONS"],
                       allow_headers=["Authorization", "Content-Type", auth_routes.CSRF_HEADER])

    @app.get("/health", tags=["health"], summary="Liveness")
    def health():
        return ok("OK", {"status": "ok"})

    for router in PUBLIC_ROUTERS + AGENT_ROUTERS:
        app.include_router(router, prefix=API_PREFIX)
    for router in API_ROUTERS:
        app.include_router(router, prefix=API_PREFIX, dependencies=[Depends(signed_in_user)])
    return app
