"""Central authorization policy.

Model: **RBAC** for system roles (``admin`` / ``user``) + **DAC** for documents
(the owner grants ``viewer`` / ``editor`` to named users) + **ABAC-style
conditions** on each grant (not revoked, not expired, account active).

Every document endpoint goes through :func:`authorize`.  There is no other
code path that loads a document for a user, so a forgotten check cannot
happen in one handler only.

Least privilege: the ``admin`` system role grants **no** document rights.
Administrators manage accounts and investigate the audit trail; they cannot
read, download, share or delete other users' documents.
"""
from __future__ import annotations

from enum import Enum

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Document, DocumentGrant, User, utcnow


class Action(str, Enum):
    VIEW = "view"          # see metadata
    DOWNLOAD = "download"  # decrypt and download contents
    VERIFY = "verify"      # run integrity verification
    UPDATE = "update"      # upload a new version of the contents
    SHARE = "share"        # grant / modify / revoke access, list grants
    DELETE = "delete"      # destroy the document
    HISTORY = "history"    # read the audit trail of this document (owner only)


ROLE_PERMISSIONS: dict[str, frozenset[Action]] = {
    "owner": frozenset(Action),
    "editor": frozenset({Action.VIEW, Action.DOWNLOAD, Action.VERIFY, Action.UPDATE}),
    "viewer": frozenset({Action.VIEW, Action.DOWNLOAD, Action.VERIFY}),
}

GRANTABLE_ROLES = ("viewer", "editor")


class AccessDenied(Exception):
    def __init__(self, status: int, message: str, reason: str):
        super().__init__(message)
        self.status = status
        self.message = message
        self.reason = reason


def document_role(db: Session, user: User, doc: Document) -> tuple[str | None, str]:
    """Return ``(role, reason)``; role is None when the user has no access."""
    if not user.is_active:
        return None, "account_inactive"
    if doc.owner_id == user.id:
        return "owner", "owner"
    grant = db.execute(
        select(DocumentGrant).where(DocumentGrant.document_id == doc.id,
                                    DocumentGrant.grantee_id == user.id)
    ).scalar_one_or_none()
    if grant is None:
        return None, "no_grant"
    if grant.revoked_at is not None:
        return None, "grant_revoked"
    if grant.expires_at is not None and grant.expires_at <= utcnow():
        return None, "grant_expired"
    return grant.permission, "grant"


def authorize(ctx, db: Session, user: User, doc_id: str, action: Action, req=None) -> tuple[Document, str]:
    """Load ``doc_id`` for ``user`` if – and only if – policy allows ``action``.

    * Unknown document **or** no relationship to it → 404.  The two cases are
      indistinguishable to the caller, so IDs cannot be probed for existence.
    * Has a role but the role does not permit the action → 403.
    Every denial is written to the audit trail.
    """
    doc = db.get(Document, doc_id) if isinstance(doc_id, str) and len(doc_id) <= 64 else None
    if doc is None:
        ctx.audit.record("access.denied", "denied", actor=user, target_type="document",
                         target_id=str(doc_id)[:64], details={"action": action.value, "reason": "not_found"}, req=req)
        raise AccessDenied(404, "Document not found", "not_found")

    role, reason = document_role(db, user, doc)
    if role is None:
        ctx.audit.record("access.denied", "denied", actor=user, target_type="document", target_id=doc.id,
                         details={"action": action.value, "reason": reason}, req=req)
        raise AccessDenied(404, "Document not found", reason)

    if action not in ROLE_PERMISSIONS[role]:
        ctx.audit.record("access.denied", "denied", actor=user, target_type="document", target_id=doc.id,
                         details={"action": action.value, "reason": "insufficient_permission", "role": role},
                         req=req)
        raise AccessDenied(403, f"Your role on this document ({role}) does not allow '{action.value}'",
                           "insufficient_permission")
    return doc, role
