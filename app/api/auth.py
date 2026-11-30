"""Identity management and authentication endpoints."""
from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import CurrentUser, active_user, authenticated, get_ctx, get_db, req_info
from app.context import AppContext
from app.models import User, utcnow
from app.security.passwords import validate_password, validate_username
from app.services.sessions import (
    SESSION_COOKIE, create_session, csrf_token_for, revoke_session, revoke_user_sessions,
)

router = APIRouter(prefix="/api", tags=["auth"])

GENERIC_LOGIN_ERROR = "Invalid username or password"


class RegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


def user_to_dict(u: User) -> dict:
    return {"id": u.id, "username": u.username, "email": u.email, "role": u.role,
            "is_active": u.is_active, "must_change_password": u.must_change_password,
            "created_at": u.created_at.isoformat() + "Z"}


def _rate_limit(ctx: AppContext, request: Request, what: str) -> None:
    info = req_info(request)
    if not ctx.auth_limiter.allow(f"{what}:{info.ip}"):
        ctx.audit.record("security.rate_limited", "denied", target_type="api", target_id=what,
                         details={"endpoint": what}, req=info)
        raise HTTPException(status_code=429, detail="Too many requests – slow down")


@router.post("/auth/register", status_code=201)
def register(body: RegisterIn, request: Request, ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    _rate_limit(ctx, request, "register")
    if err := validate_username(body.username):
        raise HTTPException(400, err)
    if err := validate_password(body.password, body.username):
        raise HTTPException(400, err)
    email = body.email.lower()
    exists = db.execute(select(User).where(
        (func.lower(User.username) == body.username.lower()) | (User.email == email))).first()
    if exists:
        raise HTTPException(409, "Username or e-mail is already registered")
    # Self-registration always yields the least-privileged role.  Admins are
    # created only through the offline CLI (scripts/create_admin.py).
    user = User(username=body.username, email=email, password_hash=ctx.passwords.hash(body.password), role="user")
    db.add(user)
    db.commit()
    ctx.audit.record("auth.register", actor=user, target_type="user", target_id=str(user.id), req=req_info(request))
    return user_to_dict(user)


@router.post("/auth/login")
def login(body: LoginIn, request: Request, response: Response,
          ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    _rate_limit(ctx, request, "login")
    info = req_info(request)
    s = ctx.settings
    user = db.execute(select(User).where(func.lower(User.username) == body.username.lower())).scalar_one_or_none()
    now = utcnow()

    if user is not None and user.locked_until and user.locked_until > now:
        ctx.audit.record("auth.login_failed", "denied", actor=user, target_type="user", target_id=str(user.id),
                         details={"username": body.username, "reason": "account_locked"}, req=info)
        raise HTTPException(423, "Account temporarily locked after repeated failed logins. Try again later.")

    # verify() runs a dummy Argon2 hash when the user does not exist, so the
    # response time does not reveal whether a username is registered.
    ok = ctx.passwords.verify(user.password_hash if user else None, body.password)
    if not ok or user is None or not user.is_active:
        reason = "unknown_user" if user is None else ("inactive" if not user.is_active and ok else "bad_password")
        if user is not None and reason == "bad_password":
            user.failed_logins += 1
            if user.failed_logins >= s.login_max_failures:
                user.locked_until = now + timedelta(minutes=s.lockout_minutes)
                user.failed_logins = 0
                db.commit()
                ctx.audit.record("auth.account_locked", "failure", actor=user, target_type="user",
                                 target_id=str(user.id), details={"minutes": s.lockout_minutes}, req=info)
            db.commit()
        ctx.audit.record("auth.login_failed", "failure",
                         actor_id=user.id if user else None, actor_name=user.username if user else None,
                         target_type="user", target_id=str(user.id) if user else None,
                         details={"username": body.username[:64], "reason": reason}, req=info)
        raise HTTPException(401, GENERIC_LOGIN_ERROR)

    user.failed_logins = 0
    user.locked_until = None
    if ctx.passwords.needs_rehash(user.password_hash):
        user.password_hash = ctx.passwords.hash(body.password)
    db.commit()
    token = create_session(ctx, db, user, info.ip, info.user_agent)
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="strict", secure=s.cookie_secure,
                        max_age=s.session_absolute_hours * 3600, path="/")
    ctx.audit.record("auth.login", actor=user, target_type="user", target_id=str(user.id), req=info)
    return {"user": user_to_dict(user), "csrf_token": csrf_token_for(ctx, token)}


@router.post("/auth/logout")
def logout(request: Request, response: Response, cu: CurrentUser = Depends(authenticated),
           ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    revoke_session(db, db.merge(cu.session))
    response.delete_cookie(SESSION_COOKIE, path="/")
    ctx.audit.record("auth.logout", actor=cu.user, target_type="user", target_id=str(cu.user.id), req=req_info(request))
    return {"message": "Logged out"}


@router.post("/auth/logout-all")
def logout_all(request: Request, response: Response, cu: CurrentUser = Depends(authenticated),
               ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    n = revoke_user_sessions(db, cu.user.id)
    response.delete_cookie(SESSION_COOKIE, path="/")
    ctx.audit.record("auth.logout_all", actor=cu.user, target_type="user", target_id=str(cu.user.id),
                     details={"sessions_revoked": n}, req=req_info(request))
    return {"message": f"Logged out of {n} session(s)"}


@router.get("/auth/me")
def me(cu: CurrentUser = Depends(authenticated), ctx: AppContext = Depends(get_ctx)):
    return {"user": user_to_dict(cu.user), "csrf_token": csrf_token_for(ctx, cu.token)}


@router.post("/auth/change-password")
def change_password(body: ChangePasswordIn, request: Request, cu: CurrentUser = Depends(authenticated),
                    ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    user = db.merge(cu.user)
    if not ctx.passwords.verify(user.password_hash, body.current_password):
        ctx.audit.record("auth.password_change", "failure", actor=user, target_type="user",
                         target_id=str(user.id), details={"reason": "wrong_current_password"}, req=req_info(request))
        raise HTTPException(400, "Current password is incorrect")
    if err := validate_password(body.new_password, user.username):
        raise HTTPException(400, err)
    if body.new_password == body.current_password:
        raise HTTPException(400, "New password must differ from the current password")
    user.password_hash = ctx.passwords.hash(body.new_password)
    user.must_change_password = False
    user.password_changed_at = utcnow()
    db.commit()
    # Any other session (possibly an attacker's) is terminated immediately.
    n = revoke_user_sessions(db, user.id, except_session_id=cu.session.id)
    ctx.audit.record("auth.password_change", actor=user, target_type="user", target_id=str(user.id),
                     details={"other_sessions_revoked": n}, req=req_info(request))
    return {"message": "Password changed", "other_sessions_revoked": n}


@router.get("/users/lookup")
def lookup_user(username: str, cu: CurrentUser = Depends(active_user), db: Session = Depends(get_db)):
    """Exact-match lookup used by the share dialog.  Returns only id+username
    (no e-mail, no partial-match search) to limit user enumeration."""
    u = db.execute(select(User).where(func.lower(User.username) == username.strip().lower(),
                                      User.is_active.is_(True))).scalar_one_or_none()
    if u is None or u.id == cu.user.id:
        raise HTTPException(404, "No active user with that username")
    return {"id": u.id, "username": u.username}
