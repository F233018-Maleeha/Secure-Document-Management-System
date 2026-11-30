"""Application factory: ``uvicorn app.main:create_app --factory``."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.formparsers import MultiPartParser

from app.api import admin, auth, documents
from app.config import PROJECT_ROOT, Settings
from app.context import AppContext
from app.services.access import AccessDenied

FRONTEND = PROJECT_ROOT / "frontend"
log = logging.getLogger("sdms")

SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    ctx = AppContext(settings)

    # Keep uploads in memory (never spooled to a plaintext temp file on disk).
    MultiPartParser.spool_max_size = settings.max_upload_bytes + 1024 * 1024

    @asynccontextmanager
    async def lifespan(_app):
        yield
        ctx.dispose()

    app = FastAPI(title=settings.app_name, docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)
    app.state.ctx = ctx

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        # Reject oversized bodies before they are parsed.
        if request.method in ("POST", "PUT", "PATCH"):
            try:
                length = int(request.headers.get("content-length") or 0)
            except ValueError:
                length = 0
            if length > settings.max_upload_bytes + 1024 * 1024:
                return JSONResponse({"detail": "Request body too large"}, status_code=413)
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        if settings.cookie_secure:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    @app.exception_handler(AccessDenied)
    async def _access_denied(_req: Request, exc: AccessDenied):
        return JSONResponse({"detail": exc.message}, status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def _validation(_req: Request, exc: RequestValidationError):
        errors = [{"field": ".".join(str(p) for p in e.get("loc", [])[1:]), "msg": e.get("msg")} for e in exc.errors()]
        return JSONResponse({"detail": "Invalid request", "errors": errors}, status_code=422)

    @app.exception_handler(Exception)
    async def _unhandled(_req: Request, exc: Exception):  # never leak stack traces to clients
        if isinstance(exc, HTTPException):
            raise exc
        log.exception("Unhandled error")
        return JSONResponse({"detail": "Internal server error"}, status_code=500)

    app.include_router(auth.router)
    app.include_router(documents.router)
    app.include_router(admin.router)

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(FRONTEND / "index.html")

    @app.get("/app", include_in_schema=False)
    def app_page():
        return FileResponse(FRONTEND / "app.html")

    app.mount("/static", StaticFiles(directory=FRONTEND / "static"), name="static")
    return app
