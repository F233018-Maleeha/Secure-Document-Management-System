"""Administrator and audit endpoints.

Administrators manage accounts and investigate activity.  They deliberately
have **no** endpoint that returns document contents (least privilege).
"""
from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.auth import user_to_dict
from app.api.deps import CurrentUser, active_user, admin_user, get_ctx, get_db, req_info
from app.context import AppContext
from app.models import AuditLog, Document, DocumentGrant, User, UserSession, utcnow
from app.services import documents as docsvc
from app.services.alerts import compute_alerts
from app.services.audit import audit_to_dict
from app.services.sessions import revoke_user_sessions

router = APIRouter(prefix="/api", tags=["admin", "audit"])


# --------------------------------------------------------- own activity log
@router.get("/audit/me")
def my_activity(limit: int = 100, cu: CurrentUser = Depends(active_user), db: Session = Depends(get_db)):
    limit = max(1, min(limit, 500))
    rows = db.execute(select(AuditLog).where(AuditLog.actor_id == cu.user.id)
                      .order_by(AuditLog.seq.desc()).limit(limit)).scalars().all()
    return [audit_to_dict(r) for r in rows]


# ---------------------------------------------------------- user management
class UserUpdate(BaseModel):
    role: str | None = Field(default=None, pattern="^(admin|user)$")
    is_active: bool | None = None


@router.get("/admin/users")
def list_users(cu: CurrentUser = Depends(admin_user), db: Session = Depends(get_db)):
    users = db.execute(select(User).order_by(User.id)).scalars().all()
    doc_counts = dict(db.execute(select(Document.owner_id, func.count()).group_by(Document.owner_id)).all())
    now = utcnow()
    out = []
    for u in users:
        d = user_to_dict(u)
        d["documents"] = doc_counts.get(u.id, 0)
        d["locked"] = bool(u.locked_until and u.locked_until > now)
        d["failed_logins"] = u.failed_logins
        out.append(d)
    return out


def _active_admins(db: Session) -> int:
    return db.execute(select(func.count()).select_from(User)
                      .where(User.role == "admin", User.is_active.is_(True))).scalar_one()


@router.patch("/admin/users/{user_id}")
def update_user(user_id: int, body: UserUpdate, request: Request, cu: CurrentUser = Depends(admin_user),
                ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(404, "User not found")
    if target.id == cu.user.id:
        raise HTTPException(400, "Administrators cannot change their own role or status")
    changes = {}
    if body.role is not None and body.role != target.role:
        if target.role == "admin" and _active_admins(db) <= 1:
            raise HTTPException(400, "Cannot demote the last administrator")
        changes["role"] = [target.role, body.role]
        target.role = body.role
    if body.is_active is not None and body.is_active != target.is_active:
        changes["is_active"] = [target.is_active, body.is_active]
        target.is_active = body.is_active
    db.commit()
    revoked = 0
    if changes:  # any privilege/status change invalidates the user's sessions
        revoked = revoke_user_sessions(db, target.id)
    ctx.audit.record("admin.user_update", actor=cu.user, target_type="user", target_id=str(target.id),
                     details={"username": target.username, "changes": changes, "sessions_revoked": revoked},
                     req=req_info(request))
    return user_to_dict(target)


@router.post("/admin/users/{user_id}/unlock")
def unlock_user(user_id: int, request: Request, cu: CurrentUser = Depends(admin_user),
                ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(404, "User not found")
    target.locked_until, target.failed_logins = None, 0
    db.commit()
    ctx.audit.record("admin.user_unlock", actor=cu.user, target_type="user", target_id=str(target.id),
                     details={"username": target.username}, req=req_info(request))
    return {"message": f"{target.username} unlocked"}


@router.post("/admin/users/{user_id}/reset-password")
def reset_password(user_id: int, request: Request, cu: CurrentUser = Depends(admin_user),
                   ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    """Recovery path for lost credentials.  Issues a one-time temporary
    password that must be changed at next login; all sessions are revoked."""
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(404, "User not found")
    if target.id == cu.user.id:
        raise HTTPException(400, "Use change-password for your own account")
    temp = secrets.token_urlsafe(12) + "aA1!"
    target.password_hash = ctx.passwords.hash(temp)
    target.must_change_password = True
    target.locked_until, target.failed_logins = None, 0
    db.commit()
    revoked = revoke_user_sessions(db, target.id)
    ctx.audit.record("admin.password_reset", actor=cu.user, target_type="user", target_id=str(target.id),
                     details={"username": target.username, "sessions_revoked": revoked}, req=req_info(request))
    return {"temporary_password": temp,
            "message": "Give this to the user over a separate channel. It must be changed at next login."}


# --------------------------------------------------------------- audit log
@router.get("/admin/audit")
def search_audit(actor: str | None = None, action: str | None = None, outcome: str | None = None,
                 target: str | None = None, limit: int = 100, offset: int = 0,
                 cu: CurrentUser = Depends(admin_user), db: Session = Depends(get_db)):
    q = select(AuditLog)
    if actor:
        q = q.where(AuditLog.actor_name == actor)
    if action:
        q = q.where(AuditLog.action.like(f"{action}%"))
    if outcome:
        q = q.where(AuditLog.outcome == outcome)
    if target:
        q = q.where(AuditLog.target_id == target)
    total = db.execute(select(func.count()).select_from(q.subquery())).scalar_one()
    rows = db.execute(q.order_by(AuditLog.seq.desc()).offset(max(0, offset))
                      .limit(max(1, min(limit, 500)))).scalars().all()
    return {"total": total, "items": [audit_to_dict(r) for r in rows]}


@router.get("/admin/audit/verify")
def verify_audit(request: Request, cu: CurrentUser = Depends(admin_user), ctx: AppContext = Depends(get_ctx)):
    result = ctx.audit.verify()
    ctx.audit.record("admin.audit_verify", "success" if result["valid"] else "failure", actor=cu.user,
                     target_type="audit_log", details={"valid": result["valid"], "issues": len(result["issues"]),
                                                       "records": result["total_records"]},
                     req=req_info(request))
    return result


@router.get("/admin/alerts")
def alerts(hours: int = 24, cu: CurrentUser = Depends(admin_user), db: Session = Depends(get_db)):
    return compute_alerts(db, window_minutes=max(1, min(hours, 24 * 30)) * 60)


# --------------------------------------------------------- integrity / stats
@router.post("/admin/integrity-scan")
def integrity_scan(request: Request, cu: CurrentUser = Depends(admin_user), ctx: AppContext = Depends(get_ctx),
                   db: Session = Depends(get_db)):
    """Verify every stored document.  Only pass/fail and the failing stage are
    returned – never file names or contents."""
    results, failures = [], 0
    for doc in db.execute(select(Document).order_by(Document.created_at)).scalars():
        try:
            report, _ = docsvc.verify_document(ctx, doc)
        except docsvc.IntegrityFailure as exc:
            report = exc.report
            failures += 1
            ctx.audit.record("doc.integrity_failure", "failure", actor=cu.user, target_type="document",
                             target_id=doc.id, details={"failed_stage": report["failed_stage"], "via": "scan"},
                             req=req_info(request))
        results.append({"document_id": doc.id, "owner": doc.owner.username, "version": doc.version,
                        "status": report["status"], "failed_stage": report.get("failed_stage")})
    ctx.audit.record("admin.integrity_scan", "success" if not failures else "failure", actor=cu.user,
                     target_type="storage", details={"documents": len(results), "failures": failures},
                     req=req_info(request))
    return {"documents": len(results), "failures": failures, "results": results}


@router.get("/admin/stats")
def stats(cu: CurrentUser = Depends(admin_user), db: Session = Depends(get_db)):
    now = utcnow()
    count = lambda q: db.execute(q).scalar_one()  # noqa: E731
    return {
        "users": count(select(func.count()).select_from(User)),
        "active_users": count(select(func.count()).select_from(User).where(User.is_active.is_(True))),
        "documents": count(select(func.count()).select_from(Document)),
        "active_grants": count(select(func.count()).select_from(DocumentGrant)
                               .where(DocumentGrant.revoked_at.is_(None))),
        "active_sessions": count(select(func.count()).select_from(UserSession)
                                 .where(UserSession.revoked_at.is_(None), UserSession.expires_at > now)),
        "audit_records": count(select(func.count()).select_from(AuditLog)),
    }
