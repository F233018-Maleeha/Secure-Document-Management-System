"""Server-side sessions.

Why opaque server-side sessions instead of JWTs: they can be revoked
instantly (logout, password change, deactivation, "log out everywhere"),
they carry no claims an attacker could replay after a role change, and the
token never needs to be readable by JavaScript (HttpOnly cookie => not
stealable through XSS).
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models import User, UserSession, utcnow
from app.security.crypto import hmac_hex

SESSION_COOKIE = "sdms_session"
CSRF_HEADER = "X-CSRF-Token"


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(ctx, db: Session, user: User, ip: str | None, ua: str | None) -> str:
    token = secrets.token_urlsafe(32)
    now = utcnow()
    db.add(UserSession(token_hash=_token_hash(token), user_id=user.id, created_at=now, last_seen_at=now,
                       expires_at=now + timedelta(hours=ctx.settings.session_absolute_hours),
                       ip=ip, user_agent=(ua or "")[:256]))
    db.commit()
    return token


def resolve_session(ctx, db: Session, token: str | None) -> tuple[UserSession, User] | None:
    if not token or len(token) > 128:
        return None
    sess = db.execute(select(UserSession).where(UserSession.token_hash == _token_hash(token))).scalar_one_or_none()
    if sess is None or sess.revoked_at is not None:
        return None
    now = utcnow()
    idle_limit = sess.last_seen_at + timedelta(minutes=ctx.settings.session_idle_minutes)
    if now >= sess.expires_at or now >= idle_limit:
        sess.revoked_at = now
        db.commit()
        return None
    user = db.get(User, sess.user_id)
    if user is None or not user.is_active:
        return None
    sess.last_seen_at = now
    db.commit()
    return sess, user


def csrf_token_for(ctx, session_token: str) -> str:
    # Derived, not stored: HMAC(server key, session token).  An attacker on
    # another origin can neither read the cookie nor compute this value.
    return hmac_hex(ctx.settings.integrity_key, b"sdms/v1/csrf|" + session_token.encode())


def revoke_session(db: Session, sess: UserSession) -> None:
    sess.revoked_at = utcnow()
    db.commit()


def revoke_user_sessions(db: Session, user_id: int, except_session_id: int | None = None) -> int:
    stmt = update(UserSession).where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
    if except_session_id is not None:
        stmt = stmt.where(UserSession.id != except_session_id)
    result = db.execute(stmt.values(revoked_at=utcnow()))
    db.commit()
    return result.rowcount or 0
