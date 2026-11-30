"""Document lifecycle: validation, encryption at upload, verified decryption,
new versions, deletion and key rotation."""
from __future__ import annotations

import re
import unicodedata
import uuid
from pathlib import PurePosixPath, PureWindowsPath

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Document, utcnow
from app.security import crypto
from app.security.crypto import CryptoError
from app.security.storage import StorageError


class UploadRejected(Exception):
    pass


class IntegrityFailure(Exception):
    def __init__(self, stage: str, report: dict):
        super().__init__(stage)
        self.stage = stage
        self.report = report


# extension -> (MIME type we serve, magic-byte check)
ALLOWED_TYPES: dict[str, tuple[str, object]] = {
    ".pdf": ("application/pdf", lambda b: b.startswith(b"%PDF-")),
    ".png": ("image/png", lambda b: b.startswith(b"\x89PNG\r\n\x1a\n")),
    ".jpg": ("image/jpeg", lambda b: b.startswith(b"\xff\xd8\xff")),
    ".jpeg": ("image/jpeg", lambda b: b.startswith(b"\xff\xd8\xff")),
    ".docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document",
              lambda b: b.startswith(b"PK\x03\x04")),
    ".xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
              lambda b: b.startswith(b"PK\x03\x04")),
    ".txt": ("text/plain", "text"),
    ".md": ("text/markdown", "text"),
    ".csv": ("text/csv", "text"),
}


def _is_text(data: bytes) -> bool:
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def sanitize_filename(name: str) -> str:
    # Strip any directory component (both / and \ separators), control chars
    # and characters that are dangerous in headers or file systems.
    name = PureWindowsPath(PurePosixPath(name or "").name).name
    name = unicodedata.normalize("NFC", name)
    name = "".join(ch for ch in name if unicodedata.category(ch)[0] != "C")
    name = re.sub(r'[<>:"/\\|?*;]', "_", name).strip(" .")
    if len(name) > 200:
        stem, dot, ext = name.rpartition(".")
        name = (stem[: 200 - len(ext) - 1] + "." + ext) if dot else name[:200]
    return name or "unnamed"


def validate_upload(filename: str, data: bytes, max_bytes: int) -> tuple[str, str]:
    safe = sanitize_filename(filename)
    if not data:
        raise UploadRejected("File is empty")
    if len(data) > max_bytes:
        raise UploadRejected(f"File exceeds the {max_bytes // (1024 * 1024)} MB limit")
    ext = ("." + safe.rsplit(".", 1)[-1].lower()) if "." in safe else ""
    if ext not in ALLOWED_TYPES:
        raise UploadRejected("File type not allowed. Allowed: " + ", ".join(sorted(ALLOWED_TYPES)))
    mime, check = ALLOWED_TYPES[ext]
    ok = _is_text(data) if check == "text" else check(data)
    if not ok:
        raise UploadRejected(f"File content does not match its '{ext}' extension")
    return safe, mime


def _encrypt_into(ctx, doc: Document, data: bytes) -> str:
    """Encrypt ``data`` for ``doc`` (using doc.id / doc.version), write the
    blob, fill the crypto columns and return the new storage name."""
    dek = crypto.new_dek()
    blob = crypto.encrypt_content(dek, data, doc.id, doc.version)
    doc.kek_id, doc.wrapped_dek = ctx.keyring.wrap(dek, doc.id, doc.version)
    del dek  # best effort – Python cannot guarantee memory zeroisation
    name = ctx.storage.new_name()
    ctx.storage.write(name, blob)
    doc.storage_name = name
    doc.sha256 = crypto.sha256_hex(data)
    doc.size = len(data)
    doc.integrity_tag = crypto.metadata_tag(ctx.settings.integrity_key, doc)
    return name


def create_document(ctx, db: Session, owner, filename: str, data: bytes) -> Document:
    safe, mime = validate_upload(filename, data, ctx.settings.max_upload_bytes)
    doc = Document(id=str(uuid.uuid4()), owner_id=owner.id, filename=safe, mime_type=mime,
                   version=1, created_at=utcnow(), updated_at=utcnow(), updated_by=owner.id)
    name = _encrypt_into(ctx, doc, data)
    try:
        db.add(doc)
        db.commit()
    except Exception:
        db.rollback()
        ctx.storage.delete(name)
        raise
    return doc


def update_document(ctx, db: Session, doc: Document, editor, filename: str, data: bytes) -> Document:
    safe, mime = validate_upload(filename, data, ctx.settings.max_upload_bytes)
    old_name = doc.storage_name
    doc.version += 1
    doc.filename, doc.mime_type = safe, mime
    doc.updated_at, doc.updated_by = utcnow(), editor.id
    new_name = _encrypt_into(ctx, doc, data)  # fresh DEK for every version
    try:
        db.commit()
    except Exception:
        db.rollback()
        ctx.storage.delete(new_name)
        raise
    ctx.storage.delete(old_name)
    return doc


def delete_document(ctx, db: Session, doc: Document) -> None:
    name = doc.storage_name
    db.delete(doc)  # grants cascade; wrapped DEK destroyed with the row
    db.commit()
    ctx.storage.delete(name)


def verify_document(ctx, doc: Document, return_plaintext: bool = False):
    """Run every integrity check.  Returns ``(report, plaintext|None)``.
    Raises :class:`IntegrityFailure` if any check fails."""
    checks = {"metadata_hmac": False, "blob_present": False, "key_unwrap": False,
              "aead_tag": False, "sha256_match": False}
    report = {"document_id": doc.id, "version": doc.version, "expected_sha256": doc.sha256,
              "checks": checks, "status": "tampered", "failed_stage": None}

    def fail(stage: str, detail: str):
        report["failed_stage"] = stage
        report["detail"] = detail
        raise IntegrityFailure(stage, report)

    if crypto.constant_time_equal(crypto.metadata_tag(ctx.settings.integrity_key, doc), doc.integrity_tag):
        checks["metadata_hmac"] = True
    else:
        fail("metadata_hmac", "Database metadata was modified outside the application")
    try:
        blob = ctx.storage.read(doc.storage_name)
        checks["blob_present"] = True
    except StorageError:
        report["status"] = "missing"
        fail("blob_present", "Encrypted file is missing from storage")
    try:
        dek = ctx.keyring.unwrap(doc.kek_id, doc.wrapped_dek, doc.id, doc.version)
        checks["key_unwrap"] = True
    except CryptoError as exc:
        fail("key_unwrap", f"Document key could not be unwrapped: {exc}")
    try:
        plaintext = crypto.decrypt_content(dek, blob, doc.id, doc.version)
        checks["aead_tag"] = True
    except CryptoError:
        fail("aead_tag", "Encrypted file was modified, truncated or swapped (GCM tag mismatch)")
    actual = crypto.sha256_hex(plaintext)
    report["actual_sha256"] = actual
    if crypto.constant_time_equal(actual, doc.sha256):
        checks["sha256_match"] = True
    else:
        fail("sha256_match", "Plaintext hash does not match the recorded SHA-256")
    report["status"] = "intact"
    report["detail"] = "All integrity checks passed"
    return report, (plaintext if return_plaintext else None)


def rewrap_all(ctx, db: Session) -> int:
    """Re-wrap every DEK under the keyring's active KEK (KEK rotation).
    Document contents are not re-encrypted – only the small wrapped keys."""
    count = 0
    for doc in db.execute(select(Document)).scalars():
        if doc.kek_id == ctx.keyring.active_id:
            continue
        dek = ctx.keyring.unwrap(doc.kek_id, doc.wrapped_dek, doc.id, doc.version)
        doc.kek_id, doc.wrapped_dek = ctx.keyring.wrap(dek, doc.id, doc.version)
        doc.integrity_tag = crypto.metadata_tag(ctx.settings.integrity_key, doc)
        count += 1
    db.commit()
    return count


def document_to_dict(doc: Document, role: str | None = None, owner_name: str | None = None) -> dict:
    return {
        "id": doc.id, "filename": doc.filename, "mime_type": doc.mime_type, "size": doc.size,
        "sha256": doc.sha256, "version": doc.version, "owner_id": doc.owner_id,
        "owner": owner_name if owner_name is not None else (doc.owner.username if doc.owner else None),
        "created_at": doc.created_at.isoformat() + "Z", "updated_at": doc.updated_at.isoformat() + "Z",
        "my_role": role,
    }
