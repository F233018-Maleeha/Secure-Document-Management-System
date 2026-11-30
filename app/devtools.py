"""Helpers shared by the test-suite and the security demonstration script.

They build a completely isolated instance (temporary DB, blob store, anchor
and freshly generated keys) so tests never touch real data.
"""
from __future__ import annotations

import os
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings


def ephemeral_settings(root: Path, **overrides) -> Settings:
    root = Path(root)
    kw = dict(
        data_dir=root,
        database_url=f"sqlite:///{(root / 'sdms.db').as_posix()}",
        storage_dir=root / "blobs",
        audit_anchor_path=root / "anchor" / "audit_head.json",
        keks={1: os.urandom(32)},
        active_kek_id=1,
        integrity_key=os.urandom(32),
        audit_key=os.urandom(32),
        # cheaper Argon2 parameters so the suite runs quickly (production uses the defaults)
        argon2_time_cost=1, argon2_memory_kib=8192, argon2_parallelism=1,
        rate_limit_per_minute=1000,
        max_upload_mb=2,
    )
    kw.update(overrides)
    return Settings(**kw)


class Actor:
    """A logged-in browser: own cookie jar + CSRF token."""

    def __init__(self, app, username: str, password: str, client_ip: str = "testclient"):
        self.username = username
        self.password = password
        self.client = TestClient(app, base_url="http://testserver")
        self.csrf = ""

    def register(self, email: str | None = None):
        return self.client.post("/api/auth/register", json={
            "username": self.username, "email": email or f"{self.username}@example.com",
            "password": self.password})

    def login(self):
        r = self.client.post("/api/auth/login", json={"username": self.username, "password": self.password})
        if r.status_code == 200:
            self.csrf = r.json()["csrf_token"]
        return r

    @property
    def h(self) -> dict:
        return {"X-CSRF-Token": self.csrf}

    def get(self, url, **kw):
        return self.client.get(url, **kw)

    def post(self, url, **kw):
        return self.client.post(url, headers={**self.h, **kw.pop("headers", {})}, **kw)

    def put(self, url, **kw):
        return self.client.put(url, headers={**self.h, **kw.pop("headers", {})}, **kw)

    def patch(self, url, **kw):
        return self.client.patch(url, headers={**self.h, **kw.pop("headers", {})}, **kw)

    def delete(self, url, **kw):
        return self.client.delete(url, headers={**self.h, **kw.pop("headers", {})}, **kw)

    def upload(self, filename: str, data: bytes, mime: str = "text/plain"):
        return self.post("/api/documents", files={"file": (filename, data, mime)})

    def share(self, doc_id: str, username: str, permission: str, expires_at: str | None = None):
        body = {"username": username, "permission": permission}
        if expires_at:
            body["expires_at"] = expires_at
        return self.post(f"/api/documents/{doc_id}/grants", json=body)


def make_admin(ctx, username: str, password: str, email: str | None = None):
    from app.models import User
    with ctx.Session() as db:
        u = User(username=username, email=email or f"{username}@example.com",
                 password_hash=ctx.passwords.hash(password), role="admin")
        db.add(u)
        db.commit()
        ctx.audit.record("admin.bootstrap", actor_name="cli", target_type="user", target_id=str(u.id),
                         details={"username": username})
        return u.id
