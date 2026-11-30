import hashlib

from app.models import Document
from app.security import crypto


def test_upload_list_download_delete(users, ctx):
    alice = users["alice"]
    data = b"hello confidential world"
    doc = alice.upload("notes.txt", data).json()
    assert doc["sha256"] == hashlib.sha256(data).hexdigest()
    assert [d["id"] for d in alice.get("/api/documents").json()] == [doc["id"]]
    r = alice.get(f"/api/documents/{doc['id']}/download")
    assert r.status_code == 200 and r.content == data
    assert r.headers["cache-control"].startswith("no-store")
    assert "attachment" in r.headers["content-disposition"]
    with ctx.Session() as db:
        blob_name = db.get(Document, doc["id"]).storage_name
    assert ctx.storage.exists(blob_name)
    assert alice.delete(f"/api/documents/{doc['id']}").status_code == 200
    assert alice.get(f"/api/documents/{doc['id']}").status_code == 404
    assert not ctx.storage.exists(blob_name)


def test_stored_blob_is_ciphertext(users, ctx):
    data = b"PLAINTEXT-MARKER-123" * 10
    doc = users["alice"].upload("m.txt", data).json()
    with ctx.Session() as db:
        d = db.get(Document, doc["id"])
        blob = ctx.storage.read(d.storage_name)
        assert data[:20] not in blob
        assert len(d.wrapped_dek) == 12 + 32 + 16  # nonce + key + tag
        assert d.kek_id == 1


def test_upload_validation(users):
    alice = users["alice"]
    assert alice.upload("evil.exe", b"MZ....").status_code == 400
    assert alice.upload("fake.pdf", b"not a pdf").status_code == 400  # magic bytes
    assert alice.upload("empty.txt", b"").status_code == 400
    assert alice.upload("big.txt", b"a" * (3 * 1024 * 1024)).status_code in (400, 413)
    r = alice.upload("../../etc/pass<wd>.txt", b"ok")
    assert r.status_code == 201 and r.json()["filename"] == "pass_wd_.txt"


def test_unique_dek_and_nonce_per_document(users, ctx):
    a = users["alice"].upload("a.txt", b"same").json()
    b = users["alice"].upload("b.txt", b"same").json()
    with ctx.Session() as db:
        da, dbb = db.get(Document, a["id"]), db.get(Document, b["id"])
        assert ctx.storage.read(da.storage_name) != ctx.storage.read(dbb.storage_name)
        assert da.wrapped_dek != dbb.wrapped_dek


def test_verify_endpoint_intact(users):
    doc = users["alice"].upload("a.txt", b"abc").json()
    rep = users["alice"].get(f"/api/documents/{doc['id']}/verify").json()
    assert rep["status"] == "intact" and all(rep["checks"].values())


def test_editor_creates_new_version_with_new_key(shared_setup, ctx):
    sid = shared_setup["shared"]["id"]
    with ctx.Session() as db:
        old = db.get(Document, sid)
        old_blob, old_dek = old.storage_name, old.wrapped_dek
    r = shared_setup["carol"].put(f"/api/documents/{sid}/content", files={"file": ("shared.txt", b"v2", "text/plain")})
    assert r.status_code == 200 and r.json()["version"] == 2
    with ctx.Session() as db:
        new = db.get(Document, sid)
        assert new.storage_name != old_blob and new.wrapped_dek != old_dek
    assert not ctx.storage.exists(old_blob)
    assert shared_setup["alice"].get(f"/api/documents/{sid}/download").content == b"v2"


def test_kek_rotation_rewraps(users, ctx):
    from app.security.crypto import KeyRing
    from app.services.documents import rewrap_all
    import os
    doc = users["alice"].upload("a.txt", b"rotate me").json()
    ctx.keyring = KeyRing({1: ctx.settings.keks[1], 2: os.urandom(32)}, 2)
    with ctx.Session() as db:
        assert rewrap_all(ctx, db) == 1
        assert db.get(Document, doc["id"]).kek_id == 2
    ctx.keyring = KeyRing({2: ctx.keyring._keys[2]}, 2)  # old KEK retired
    assert users["alice"].get(f"/api/documents/{doc['id']}/download").content == b"rotate me"


def test_crypto_aad_binding():
    dek = crypto.new_dek()
    blob = crypto.encrypt_content(dek, b"x", "doc-a", 1)
    assert crypto.decrypt_content(dek, blob, "doc-a", 1) == b"x"
    for doc_id, ver in (("doc-b", 1), ("doc-a", 2)):
        try:
            crypto.decrypt_content(dek, blob, doc_id, ver)
            raise AssertionError("AAD not enforced")
        except crypto.CryptoError:
            pass
