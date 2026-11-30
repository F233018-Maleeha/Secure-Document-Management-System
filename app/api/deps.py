"""FastAPI dependencies: database session, authentication, CSRF, roles."""
from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.context import AppContext
from app.models import User, UserSession
from app.security.crypto import constant_time_equal
from app.services.audit import RequestInfo
from app.services.sessions import CSRF_HEADER, SESSION_COOKIE, csrf_token_for, resolve_session

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class CurrentUser:
    user: User
    session: UserSession
    token: str


def get_ctx(request: Request) -> AppContext:
    return request.app.state.ctx


def get_db(ctx: AppContext = Depends(get_ctx)):
    db = ctx.Session()
    try:
        yield db
    finally:
        db.close()


def req_info(request: Request) -> RequestInfo:
    return RequestInfo(ip=request.client.host if request.client else None,
                       user_agent=request.headers.get("user-agent"))


def _authenticate(request: Request, ctx: AppContext, db: Session, enforce_pw_change: bool) -> CurrentUser:
    token = request.cookies.get(SESSION_COOKIE)
    resolved = resolve_session(ctx, db, token)
    if resolved is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    sess, user = resolved
    if request.method not in SAFE_METHODS:
        sent = request.headers.get(CSRF_HEADER, "")
        if not constant_time_equal(sent, csrf_token_for(ctx, token)):
            ctx.audit.record("security.csrf_failed", "denied", actor=user, target_type="api",
                             target_id=request.url.path[:64], details={"method": request.method},
                             req=req_info(request))
            raise HTTPException(status_code=403, detail="CSRF token missing or invalid")
    if enforce_pw_change and user.must_change_password:
        raise HTTPException(status_code=403, detail="Password change required before continuing")
    return CurrentUser(user=user, session=sess, token=token)


def authenticated(request: Request, ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)) -> CurrentUser:
    """Any valid session (used by /me, logout, change-password)."""
    return _authenticate(request, ctx, db, enforce_pw_change=False)


def active_user(request: Request, ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)) -> CurrentUser:
    """Valid session and no pending forced password change."""
    return _authenticate(request, ctx, db, enforce_pw_change=True)


def admin_user(request: Request, cu: CurrentUser = Depends(active_user),
               ctx: AppContext = Depends(get_ctx)) -> CurrentUser:
    if cu.user.role != "admin":
        ctx.audit.record("access.denied", "denied", actor=cu.user, target_type="admin_api",
                         target_id=request.url.path[:64], details={"reason": "not_admin"}, req=req_info(request))
        raise HTTPException(status_code=403, detail="Administrator role required")
    return cu
