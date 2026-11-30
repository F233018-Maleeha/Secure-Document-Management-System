from datetime import timedelta

from app.models import DocumentGrant, utcnow


def test_viewer_can_read_not_write(shared_setup):
    bob, sid = shared_setup["bob"], shared_setup["shared"]["id"]
    assert bob.get(f"/api/documents/{sid}/download").content == b"shared content v1"
    assert bob.delete(f"/api/documents/{sid}").status_code == 403
    assert bob.put(f"/api/documents/{sid}/content", files={"file": ("a.txt", b"x", "text/plain")}).status_code == 403
    assert bob.share(sid, "mallory", "viewer").status_code == 403
    assert bob.get(f"/api/documents/{sid}/grants").status_code == 403
    assert "grants" not in bob.get(f"/api/documents/{sid}").json()  # viewers don't see the ACL


def test_editor_rights(shared_setup):
    carol, sid = shared_setup["carol"], shared_setup["shared"]["id"]
    assert carol.put(f"/api/documents/{sid}/content", files={"file": ("a.txt", b"new", "text/plain")}).status_code == 200
    assert carol.share(sid, "mallory", "viewer").status_code == 403
    assert carol.delete(f"/api/documents/{sid}").status_code == 403


def test_shared_with_me_lists(shared_setup):
    items = shared_setup["bob"].get("/api/documents/shared-with-me").json()
    assert [(i["id"], i["my_role"]) for i in items] == [(shared_setup["shared"]["id"], "viewer")]


def test_no_access_returns_404(shared_setup):
    m, sec = shared_setup["mallory"], shared_setup["secret"]["id"]
    for path in ("", "/download", "/verify", "/grants", "/activity"):
        assert m.get(f"/api/documents/{sec}{path}").status_code == 404
    assert m.get("/api/documents/does-not-exist").status_code == 404


def test_admin_cannot_read_documents(shared_setup):
    admin, sec = shared_setup["admin"], shared_setup["secret"]["id"]
    assert admin.get(f"/api/documents/{sec}/download").status_code == 404
    assert admin.delete(f"/api/documents/{sec}").status_code == 404


def test_revocation_immediate(shared_setup):
    alice, bob, sid = shared_setup["alice"], shared_setup["bob"], shared_setup["shared"]["id"]
    gid = next(g["id"] for g in alice.get(f"/api/documents/{sid}/grants").json() if g["grantee"] == "bob")
    assert alice.delete(f"/api/documents/{sid}/grants/{gid}").json()["status"] == "revoked"
    assert bob.get(f"/api/documents/{sid}/download").status_code == 404
    assert bob.get("/api/documents/shared-with-me").json() == []
    # re-sharing restores access
    assert alice.share(sid, "bob", "viewer").status_code == 201
    assert bob.get(f"/api/documents/{sid}/download").status_code == 200


def test_expiry(shared_setup, ctx):
    alice, carol, sid = shared_setup["alice"], shared_setup["carol"], shared_setup["shared"]["id"]
    assert alice.share(sid, "mallory", "viewer", "2000-01-01T00:00:00Z").status_code == 400  # past
    with ctx.Session() as db:
        g = db.query(DocumentGrant).filter_by(document_id=sid).filter(DocumentGrant.permission == "editor").one()
        g.expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    assert carol.get(f"/api/documents/{sid}/download").status_code == 404


def test_grant_id_bound_to_document(shared_setup):
    alice, bob = shared_setup["alice"], shared_setup["bob"]
    sid = shared_setup["shared"]["id"]
    bob_doc = bob.upload("b.txt", b"b").json()["id"]
    carol_gid = next(g["id"] for g in alice.get(f"/api/documents/{sid}/grants").json() if g["grantee"] == "carol")
    assert bob.delete(f"/api/documents/{bob_doc}/grants/{carol_gid}").status_code == 404
    assert any(g["status"] == "active" for g in alice.get(f"/api/documents/{sid}/grants").json() if g["grantee"] == "carol")


def test_cannot_share_with_inactive_or_self(shared_setup):
    alice, admin, sid = shared_setup["alice"], shared_setup["admin"], shared_setup["secret"]["id"]
    assert alice.share(sid, "alice", "viewer").status_code == 400
    mid = next(u["id"] for u in admin.get("/api/admin/users").json() if u["username"] == "mallory")
    admin.patch(f"/api/admin/users/{mid}", json={"is_active": False})
    assert alice.share(sid, "mallory", "viewer").status_code == 404
    assert alice.share(sid, "bob", "owner").status_code == 422


def test_user_lookup_is_exact_and_minimal(shared_setup):
    bob = shared_setup["bob"]
    r = bob.get("/api/users/lookup", params={"username": "alice"}).json()
    assert r == {"id": r["id"], "username": "alice"}
    assert bob.get("/api/users/lookup", params={"username": "ali"}).status_code == 404


def test_owner_sees_document_activity(shared_setup):
    alice, bob, m = shared_setup["alice"], shared_setup["bob"], shared_setup["mallory"]
    sid = shared_setup["shared"]["id"]
    bob.get(f"/api/documents/{sid}/download")
    m.get(f"/api/documents/{sid}/download")
    acts = {(a["actor_name"], a["action"]) for a in alice.get(f"/api/documents/{sid}/activity").json()}
    assert ("bob", "doc.download") in acts and ("mallory", "access.denied") in acts
    assert bob.get(f"/api/documents/{sid}/activity").status_code == 403
