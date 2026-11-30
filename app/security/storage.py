"""Blob store for encrypted documents.

The blob store is deliberately "dumb": it only ever sees ciphertext under a
random 256-bit name.  It contains no filenames, owners, MIME types or keys.
"""
from __future__ import annotations

import os
import re
import secrets
from pathlib import Path

_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


class StorageError(Exception):
    pass


class BlobStorage:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def new_name() -> str:
        return secrets.token_urlsafe(32)  # 43 chars, 256 bits of randomness

    def _path(self, name: str) -> Path:
        # Strict whitelist => no path traversal even if a DB row is tampered with.
        if not _NAME_RE.match(name):
            raise StorageError("invalid blob name")
        return self.root / name

    def write(self, name: str, data: bytes) -> None:
        path = self._path(name)
        tmp = path.with_suffix(".tmp")
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)  # atomic: never a half-written blob

    def read(self, name: str) -> bytes:
        path = self._path(name)
        if not path.exists():
            raise StorageError("blob missing from storage")
        return path.read_bytes()

    def exists(self, name: str) -> bool:
        return self._path(name).exists()

    def delete(self, name: str) -> None:
        path = self._path(name)
        if path.exists():
            # Best-effort overwrite before unlink.  On SSDs / copy-on-write file
            # systems this is NOT a guarantee – the real protection is that the
            # blob is ciphertext and its DEK is destroyed with the DB row.
            try:
                size = path.stat().st_size
                with open(path, "r+b") as fh:
                    fh.write(os.urandom(size))
                    fh.flush()
                    os.fsync(fh.fileno())
            except OSError:
                pass
            path.unlink()
