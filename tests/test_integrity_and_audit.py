import sqlite3

import pytest
from sqlalchemy import text

from app.models import Document


def _db_path(ctx):
    return ctx.settings.data_dir / "sdms.db"


def test_blob_tamper_detected(users, ctx):
    alice = users["alice"]
    doc = alice.upload("a.txt", b"important").json()
    with ctx.Session() as db:
        name = db.get(Document, doc["id"]).storage_name
    p = ctx.storage.root / name
    b = bytearray(p.read_bytes())
    b[-1] ^= 1
    p.write_bytes(bytes(b))
    rep = alice.get(f"/api/documents/{doc['id']}/verify").json()
    assert rep["status"] == "tampered" and rep["failed_stage"] == "aead_tag"
    assert alice.get(f"/api/documents/{doc['id']}/download").status_code == 409


def test_missing_blob_detected(users, ctx):
    doc = users["alice"].upload("a.txt", b"x").json()
    with ctx.Session() as db:
        (ctx.storage.root / db.get(Document, doc["id"]).storage_name).unlink()
    assert users["alice"].get(f"/api/documents/{doc['id']}/verify").json()["status"] == "missing"


def test_metadata_tamper_detected(users, ctx):
    doc = users["alice"].upload("a.txt", b"x").json()
    con = sqlite3.connect(_db_path(ctx))
    con.execute("update documents set filename='renamed.txt' where id=?", (doc["id"],))
    con.commit()
    con.close()
    rep = users["alice"].get(f"/api/documents/{doc['id']}/verify").json()
    assert rep["failed_stage"] == "metadata_hmac"
    scan = users["admin"].post("/api/admin/integrity-scan").json()
    assert scan["failures"] == 1 and "filename" not in scan["results"][0]


def test_audit_records_events_without_secrets(users, ctx):
    users["alice"].upload("a.txt", b"SECRET-BODY")
    rows = users["admin"].get("/api/admin/audit").json()["items"]
    actions = {r["action"] for r in rows}
    assert {"auth.register", "auth.login", "doc.upload", "admin.bootstrap"} <= actions
    dump = str(rows)
    assert "SECRET-BODY" not in dump and "Test#Pass2026!" not in dump


def test_failed_login_audited(app, users):
    from app.devtools import Actor
    Actor(app, "alice", "Wrong#Pass2026!").login()
    rows = users["admin"].get("/api/admin/audit", params={"action": "auth.login_failed"}).json()["items"]
    assert rows[0]["details"]["username"] == "alice" and rows[0]["details"]["reason"] == "bad_password"


def test_non_admin_cannot_read_audit(users):
    assert users["bob"].get("/api/admin/audit").status_code == 403
    assert users["bob"].get("/api/admin/audit/verify").status_code == 403
    assert users["bob"].get("/api/audit/me").status_code == 200


def test_audit_chain_valid(users):
    assert users["admin"].get("/api/admin/audit/verify").json()["valid"] is True


def test_audit_triggers_block_update_delete(users, ctx):
    with ctx.engine.connect() as conn:
        with pytest.raises(Exception, match="append-only"):
            conn.execute(text("update audit_logs set outcome='x'"))
        with pytest.raises(Exception, match="append-only"):
            conn.execute(text("delete from audit_logs"))


def _raw(ctx, *sqls):
    con = sqlite3.connect(_db_path(ctx))
    con.execute("DROP TRIGGER audit_logs_no_update")
    con.execute("DROP TRIGGER audit_logs_no_delete")
    for s in sqls:
        con.execute(s)
    con.commit()
    con.close()


def test_audit_modification_detected(users, ctx):
    _raw(ctx, "update audit_logs set actor_name='someone_else' where seq=3")
    res = ctx.audit.verify()
    assert not res["valid"] and any(i["problem"] == "record_modified" and i["seq"] == 3 for i in res["issues"])


def test_audit_middle_deletion_detected(users, ctx):
    _raw(ctx, "delete from audit_logs where seq=4")
    problems = {i["problem"] for i in ctx.audit.verify()["issues"]}
    assert {"missing_records", "chain_broken"} <= problems


def test_audit_truncation_detected(users, ctx):
    head = ctx.audit.verify()["head_seq"]
    _raw(ctx, f"delete from audit_logs where seq>{head - 2}")
    assert any(i["problem"] == "truncated" for i in ctx.audit.verify()["issues"])


def test_truncation_stays_detected_after_new_events(users, ctx):
    head = ctx.audit.verify()["head_seq"]
    _raw(ctx, f"delete from audit_logs where seq>{head - 2}")
    users["alice"].upload("later.txt", b"a legitimate event after the truncation")
    res = ctx.audit.verify()
    assert not res["valid"]
    assert any(i["problem"] == "missing_records" for i in res["issues"])


def test_alerts(app, users):
    from app.devtools import Actor
    for _ in range(3):
        users["mallory"].get("/api/documents/00000000-0000-0000-0000-000000000000")
    for _ in range(3):
        Actor(app, "alice", "Wrong#Pass2026!").login()
    rules = {a["rule"] for a in users["admin"].get("/api/admin/alerts").json()}
    assert {"repeated_access_denied", "failed_logins_user"} <= rules
