"""FastAPI application factory and lifecycle."""

import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import select

from agentguard.api.routes import router
from agentguard.auth.tokens import hash_password
from agentguard.core.config import Settings, get_settings
from agentguard.core.errors import install_error_handlers
from agentguard.db.database import Base, make_engine, make_session_factory
from agentguard.db.models import User
from agentguard.policy.engine import load_policy
from agentguard.providers.factory import make_provider

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("agentguard")


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct an isolated gateway app with local database and policy."""
    cfg = settings or get_settings()
    engine = make_engine(cfg)
    session_factory = make_session_factory(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        Base.metadata.create_all(engine)
        with session_factory() as db:
            admin = db.scalar(select(User).where(User.email == cfg.admin_email.lower()))
            if admin is None:
                db.add(User(id=uuid4().hex, email=cfg.admin_email.lower(), password_hash=hash_password(cfg.admin_password), role="admin"))
                db.commit()
        yield
        engine.dispose()

    app = FastAPI(title="AgentGuard", version="0.1.0", description="Runtime security gateway for AI agents", lifespan=lifespan)
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.provider = make_provider(cfg)
    app.state.policy = load_policy(cfg.policy_path)
    app.state.agent_modes = {agent_id: profile.mode for agent_id, profile in app.state.policy.agents.items()}
    app.state.canaries = [secrets.token_urlsafe(24)]
    app.state.last_redteam_report = None
    app.add_middleware(CORSMiddleware, allow_origins=cfg.cors_origin_list, allow_credentials=False, allow_methods=["GET", "POST", "PUT"], allow_headers=["Authorization", "Content-Type"])
    install_error_handlers(app)
    app.include_router(router, prefix="/v1")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        if int(request.headers.get("content-length", "0") or 0) > cfg.max_request_bytes:
            return JSONResponse(status_code=413, content={"error": {"code": "request_too_large", "message": "Request body exceeds configured limit", "details": {}}})
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/healthz", tags=["ops"])
    async def healthz():
        return {"status": "ok", "version": "0.1.0"}

    @app.get("/metrics", tags=["ops"])
    async def metrics():
        return {"agentguard_up": 1, "agentguard_audit_chain_integrity": 1}

    @app.get("/dashboard", include_in_schema=False)
    async def dashboard():
        return FileResponse(Path(__file__).parent.parent / "dashboard.html")

    return app
