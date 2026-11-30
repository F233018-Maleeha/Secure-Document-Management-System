"""Envelope encryption and integrity primitives.

Only the vetted ``cryptography`` library (OpenSSL backend) is used – no
algorithm is implemented here, we only *compose* standard primitives:

* AES-256-GCM (AEAD) for document contents, one fresh random 256-bit Data
  Encryption Key (DEK) per document version.
* AES-256-GCM key wrapping of each DEK under a Key Encryption Key (KEK) held
  outside the database (environment / secret manager).  KEKs are versioned so
  they can be rotated by re-wrapping DEKs without re-encrypting documents.
* Associated data (AAD) binds every ciphertext and wrapped key to its document
  ID and version, so blobs or key rows cannot be swapped between documents.
* SHA-256 of the plaintext (user-visible fingerprint) and HMAC-SHA256 over the
  metadata row (detects tampering with the database itself).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_LEN = 12  # 96-bit nonce, the GCM recommendation (NIST SP 800-38D)
KEY_LEN = 32  # AES-256


class CryptoError(Exception):
    """Raised when authenticated decryption fails (wrong key or tampering)."""


def content_aad(doc_id: str, version: int) -> bytes:
    return f"sdms/v1/content|{doc_id}|v{version}".encode()


def dek_aad(doc_id: str, version: int, kek_id: int) -> bytes:
    return f"sdms/v1/dek|{doc_id}|v{version}|kek{kek_id}".encode()


def _seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def _open(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if len(blob) < NONCE_LEN + 16:
        raise CryptoError("ciphertext too short")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
    except InvalidTag as exc:
        raise CryptoError("authentication tag mismatch") from exc


class KeyRing:
    """Holds the versioned KEKs.  KEKs never leave this object and are never
    written to the database, the blob store or the logs."""

    def __init__(self, keys: dict[int, bytes], active_id: int):
        if active_id not in keys:
            raise ValueError("active KEK id not in keyring")
        for kid, key in keys.items():
            if len(key) != KEY_LEN:
                raise ValueError(f"KEK {kid} must be 32 bytes")
        self._keys = dict(keys)
        self.active_id = active_id

    def ids(self) -> list[int]:
        return sorted(self._keys)

    def wrap(self, dek: bytes, doc_id: str, version: int) -> tuple[int, bytes]:
        kid = self.active_id
        return kid, _seal(self._keys[kid], dek, dek_aad(doc_id, version, kid))

    def unwrap(self, kek_id: int, wrapped: bytes, doc_id: str, version: int) -> bytes:
        key = self._keys.get(kek_id)
        if key is None:
            raise CryptoError(f"KEK {kek_id} is not available (retired or missing)")
        return _open(key, wrapped, dek_aad(doc_id, version, kek_id))


def new_dek() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def encrypt_content(dek: bytes, plaintext: bytes, doc_id: str, version: int) -> bytes:
    """Returns ``nonce || ciphertext || tag``."""
    return _seal(dek, plaintext, content_aad(doc_id, version))


def decrypt_content(dek: bytes, blob: bytes, doc_id: str, version: int) -> bytes:
    return _open(dek, blob, content_aad(doc_id, version))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_hex(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def canonical_json(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def metadata_tag(integrity_key: bytes, doc) -> str:
    """HMAC over every security-relevant column of a Document row."""
    fields = {
        "id": doc.id,
        "owner_id": doc.owner_id,
        "filename": doc.filename,
        "mime_type": doc.mime_type,
        "size": doc.size,
        "sha256": doc.sha256,
        "version": doc.version,
        "storage_name": doc.storage_name,
        "kek_id": doc.kek_id,
        "wrapped_dek": sha256_hex(doc.wrapped_dek),
    }
    return hmac_hex(integrity_key, b"sdms/v1/doc-meta|" + canonical_json(fields))
