"""Document and sharing endpoints.  Every handler that touches a specific
document calls ``authorize()`` first – there is no other way to load one."""
from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import CurrentUser, active_user, get_ctx, get_db, req_info
from app.context import AppContext
from app.models import AuditLog, Document, DocumentGrant, User, utcnow
from app.services import documents as docsvc
from app.services.access import GRANTABLE_ROLES, Action, authorize
from app.services.audit import audit_to_dict

router = APIRouter(prefix="/api/documents", tags=["documents"])


# ----------------------------------------------------------------- helpers
async def _read_upload(ctx: AppContext, file: UploadFile) -> bytes:
    limit = ctx.settings.max_upload_bytes
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"File exceeds the {ctx.settings.max_upload_mb} MB limit")
    return data


def _naive_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _grant_to_dict(g: DocumentGrant) -> dict:
    now = utcnow()
    status = "revoked" if g.revoked_at else ("expired" if g.expires_at and g.expires_at <= now else "active")
    iso = lambda d: d.isoformat() + "Z" if d else None  # noqa: E731
    return {"id": g.id, "grantee_id": g.grantee_id, "grantee": g.grantee.username, "permission": g.permission,
            "created_at": iso(g.created_at), "expires_at": iso(g.expires_at), "revoked_at": iso(g.revoked_at),
            "status": status}


def _content_disposition(filename: str) -> str:
    ascii_name = filename.encode("ascii", "replace").decode().replace("?", "_").replace('"', "_")
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename)}"


def _record_integrity_failure(ctx, user, doc, report, request):
    ctx.audit.record("doc.integrity_failure", "failure", actor=user, target_type="document", target_id=doc.id,
                     details={"failed_stage": report.get("failed_stage"), "version": doc.version},
                     req=req_info(request))


# ---------------------------------------------------------------- listings
@router.get("")
def list_my_documents(cu: CurrentUser = Depends(active_user), db: Session = Depends(get_db)):
    docs = db.execute(select(Document).where(Document.owner_id == cu.user.id)
                      .order_by(Document.updated_at.desc())).scalars().all()
    out = []
    for d in docs:
        item = docsvc.document_to_dict(d, "owner", cu.user.username)
        item["active_shares"] = sum(1 for g in d.grants if g.is_active())
        out.append(item)
    return out


@router.get("/shared-with-me")
def shared_with_me(cu: CurrentUser = Depends(active_user), db: Session = Depends(get_db)):
    now = utcnow()
    rows = db.execute(
        select(Document, DocumentGrant).join(DocumentGrant, DocumentGrant.document_id == Document.id)
        .where(DocumentGrant.grantee_id == cu.user.id, DocumentGrant.revoked_at.is_(None),
               or_(DocumentGrant.expires_at.is_(None), DocumentGrant.expires_at > now))
        .order_by(Document.updated_at.desc())
    ).all()
    out = []
    for d, g in rows:
        item = docsvc.document_to_dict(d, g.permission)
        item["expires_at"] = g.expires_at.isoformat() + "Z" if g.expires_at else None
        out.append(item)
    return out


# ------------------------------------------------------------ CRUD on docs
@router.post("", status_code=201)
async def upload(request: Request, file: UploadFile = File(...), cu: CurrentUser = Depends(active_user),
                 ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    data = await _read_upload(ctx, file)
    try:
        doc = docsvc.create_document(ctx, db, cu.user, file.filename or "unnamed", data)
    except docsvc.UploadRejected as exc:
        ctx.audit.record("doc.upload", "failure", actor=cu.user, target_type="document",
                         details={"reason": str(exc)}, req=req_info(request))
        raise HTTPException(400, str(exc))
    ctx.audit.record("doc.upload", actor=cu.user, target_type="document", target_id=doc.id,
                     details={"filename": doc.filename, "size": doc.size, "sha256": doc.sha256,
                              "kek_id": doc.kek_id}, req=req_info(request))
    return docsvc.document_to_dict(doc, "owner", cu.user.username)


@router.get("/{doc_id}")
def get_document(doc_id: str, request: Request, cu: CurrentUser = Depends(active_user),
                 ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    doc, role = authorize(ctx, db, cu.user, doc_id, Action.VIEW, req_info(request))
    item = docsvc.document_to_dict(doc, role)
    if role == "owner":  # only the owner sees who else has access
        item["grants"] = [_grant_to_dict(g) for g in doc.grants]
    return item


@router.get("/{doc_id}/download")
def download(doc_id: str, request: Request, cu: CurrentUser = Depends(active_user),
             ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    doc, role = authorize(ctx, db, cu.user, doc_id, Action.DOWNLOAD, req_info(request))
    try:
        report, plaintext = docsvc.verify_document(ctx, doc, return_plaintext=True)
    except docsvc.IntegrityFailure as exc:
        _record_integrity_failure(ctx, cu.user, doc, exc.report, request)
        raise HTTPException(409, {"message": "Document failed integrity verification and will not be served",
                                  "report": exc.report})
    ctx.audit.record("doc.download", actor=cu.user, target_type="document", target_id=doc.id,
                     details={"role": role, "version": doc.version}, req=req_info(request))
    # Decrypted bytes exist only in memory for this response; nothing is
    # written to disk and the browser is told not to cache the response.
    return Response(content=plaintext, media_type=doc.mime_type, headers={
        "Content-Disposition": _content_disposition(doc.filename),
        "Cache-Control": "no-store, private",
        "X-Document-SHA256": doc.sha256,
        "Content-Security-Policy": "sandbox; default-src 'none'",
    })


@router.get("/{doc_id}/verify")
def verify(doc_id: str, request: Request, cu: CurrentUser = Depends(active_user),
           ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    doc, _ = authorize(ctx, db, cu.user, doc_id, Action.VERIFY, req_info(request))
    try:
        report, _ = docsvc.verify_document(ctx, doc)
    except docsvc.IntegrityFailure as exc:
        _record_integrity_failure(ctx, cu.user, doc, exc.report, request)
        return exc.report
    ctx.audit.record("doc.verify", actor=cu.user, target_type="document", target_id=doc.id,
                     details={"status": "intact"}, req=req_info(request))
    return report


@router.put("/{doc_id}/content")
async def update_content(doc_id: str, request: Request, file: UploadFile = File(...),
                         cu: CurrentUser = Depends(active_user), ctx: AppContext = Depends(get_ctx),
                         db: Session = Depends(get_db)):
    doc, role = authorize(ctx, db, cu.user, doc_id, Action.UPDATE, req_info(request))
    data = await _read_upload(ctx, file)
    old_version = doc.version
    try:
        docsvc.update_document(ctx, db, doc, cu.user, file.filename or doc.filename, data)
    except docsvc.UploadRejected as exc:
        raise HTTPException(400, str(exc))
    ctx.audit.record("doc.update", actor=cu.user, target_type="document", target_id=doc.id,
                     details={"role": role, "from_version": old_version, "to_version": doc.version,
                              "sha256": doc.sha256}, req=req_info(request))
    return docsvc.document_to_dict(doc, role)


@router.delete("/{doc_id}")
def delete(doc_id: str, request: Request, cu: CurrentUser = Depends(active_user),
           ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    doc, _ = authorize(ctx, db, cu.user, doc_id, Action.DELETE, req_info(request))
    filename, did = doc.filename, doc.id
    docsvc.delete_document(ctx, db, doc)
    ctx.audit.record("doc.delete", actor=cu.user, target_type="document", target_id=did,
                     details={"filename": filename}, req=req_info(request))
    return {"message": "Document deleted"}


@router.get("/{doc_id}/activity")
def document_activity(doc_id: str, request: Request, cu: CurrentUser = Depends(active_user),
                      ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    """Owner can see who accessed / tried to access their document."""
    doc, _ = authorize(ctx, db, cu.user, doc_id, Action.HISTORY, req_info(request))
    rows = db.execute(select(AuditLog).where(AuditLog.target_id == doc.id)
                      .order_by(AuditLog.seq.desc()).limit(200)).scalars().all()
    return [audit_to_dict(r) for r in rows]


# ----------------------------------------------------------------- sharing
class GrantIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    permission: str = Field(pattern="^(viewer|editor)$")
    expires_at: datetime | None = None


class GrantUpdate(BaseModel):
    permission: str | None = Field(default=None, pattern="^(viewer|editor)$")
    expires_at: datetime | None = None
    clear_expiry: bool = False


@router.get("/{doc_id}/grants")
def list_grants(doc_id: str, request: Request, cu: CurrentUser = Depends(active_user),
                ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    doc, _ = authorize(ctx, db, cu.user, doc_id, Action.SHARE, req_info(request))
    return [_grant_to_dict(g) for g in doc.grants]


@router.post("/{doc_id}/grants", status_code=201)
def create_grant(doc_id: str, body: GrantIn, request: Request, cu: CurrentUser = Depends(active_user),
                 ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    doc, _ = authorize(ctx, db, cu.user, doc_id, Action.SHARE, req_info(request))
    target = db.execute(select(User).where(func.lower(User.username) == body.username.strip().lower())).scalar_one_or_none()
    if target is None or not target.is_active:
        raise HTTPException(404, "No active user with that username")
    if target.id == doc.owner_id:
        raise HTTPException(400, "The owner already has full access")
    if body.permission not in GRANTABLE_ROLES:
        raise HTTPException(400, "Permission must be viewer or editor")
    expires = _naive_utc(body.expires_at)
    if expires is not None and expires <= utcnow():
        raise HTTPException(400, "Expiry must be in the future")

    grant = db.execute(select(DocumentGrant).where(DocumentGrant.document_id == doc.id,
                                                   DocumentGrant.grantee_id == target.id)).scalar_one_or_none()
    if grant is None:
        grant = DocumentGrant(document_id=doc.id, grantee_id=target.id, permission=body.permission,
                              granted_by=cu.user.id, expires_at=expires, created_at=utcnow())
        db.add(grant)
    else:  # re-grant (e.g. after revocation) – reuse the row, history is in the audit log
        grant.permission, grant.expires_at = body.permission, expires
        grant.revoked_at = grant.revoked_by = None
        grant.granted_by, grant.created_at = cu.user.id, utcnow()
    db.commit()
    db.refresh(grant)
    ctx.audit.record("share.grant", actor=cu.user, target_type="document", target_id=doc.id,
                     details={"grantee": target.username, "grantee_id": target.id, "permission": body.permission,
                              "expires_at": expires.isoformat() if expires else None}, req=req_info(request))
    return _grant_to_dict(grant)


def _load_grant(db: Session, doc: Document, grant_id: int) -> DocumentGrant:
    grant = db.get(DocumentGrant, grant_id)
    if grant is None or grant.document_id != doc.id:  # grant IDs are checked against the document too
        raise HTTPException(404, "Grant not found")
    return grant


@router.patch("/{doc_id}/grants/{grant_id}")
def update_grant(doc_id: str, grant_id: int, body: GrantUpdate, request: Request,
                 cu: CurrentUser = Depends(active_user), ctx: AppContext = Depends(get_ctx),
                 db: Session = Depends(get_db)):
    doc, _ = authorize(ctx, db, cu.user, doc_id, Action.SHARE, req_info(request))
    grant = _load_grant(db, doc, grant_id)
    if grant.revoked_at is not None:
        raise HTTPException(400, "Grant is revoked – share the document again instead")
    changes = {}
    if body.permission:
        changes["permission"] = [grant.permission, body.permission]
        grant.permission = body.permission
    if body.clear_expiry:
        changes["expires_at"] = [str(grant.expires_at), None]
        grant.expires_at = None
    elif body.expires_at is not None:
        exp = _naive_utc(body.expires_at)
        if exp <= utcnow():
            raise HTTPException(400, "Expiry must be in the future")
        changes["expires_at"] = [str(grant.expires_at), exp.isoformat()]
        grant.expires_at = exp
    db.commit()
    ctx.audit.record("share.update", actor=cu.user, target_type="document", target_id=doc.id,
                     details={"grantee": grant.grantee.username, "changes": changes}, req=req_info(request))
    return _grant_to_dict(grant)


@router.delete("/{doc_id}/grants/{grant_id}")
def revoke_grant(doc_id: str, grant_id: int, request: Request, cu: CurrentUser = Depends(active_user),
                 ctx: AppContext = Depends(get_ctx), db: Session = Depends(get_db)):
    doc, _ = authorize(ctx, db, cu.user, doc_id, Action.SHARE, req_info(request))
    grant = _load_grant(db, doc, grant_id)
    if grant.revoked_at is None:
        grant.revoked_at, grant.revoked_by = utcnow(), cu.user.id
        db.commit()
    ctx.audit.record("share.revoke", actor=cu.user, target_type="document", target_id=doc.id,
                     details={"grantee": grant.grantee.username, "grantee_id": grant.grantee_id,
                              "permission": grant.permission}, req=req_info(request))
    return _grant_to_dict(grant)
