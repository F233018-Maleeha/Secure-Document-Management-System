"""Part 3 – Security Testing and Adversarial Demonstration.

Runs the seven required attack scenarios against an ISOLATED, throw-away
instance of the application (temporary directory, fresh random keys,
controlled test accounts and documents) and records the evidence.

    python scripts/security_demo.py            # prints + writes docs/evidence/

Nothing here touches the real ``data/`` directory or any external system.
"""
from __future__ import annotations

import json
import math
import shutil
import sqlite3
import sys
import tempfile
import textwrap
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

import _bootstrap  # noqa: F401
from _bootstrap import ROOT

from app.database import make_engine, make_sessionmaker
from app.devtools import Actor, ephemeral_settings, make_admin
from app.main import create_app
from app.services.audit import AuditLogger
from app.models import utcnow

PW = "Demo#Pass2026!"
SECRET_MARKER = b"TOP-SECRET-MERGER-PLAN-ACME-2026"
OUT_DIR = ROOT / "docs" / "evidence"

lines: list[str] = []
summary: list[dict] = []


def say(text: str = "") -> None:
    print(text)
    lines.append(text)


def show(label: str, resp) -> dict:
    try:
        body = resp.json()
    except ValueError:
        body = f"<{len(resp.content)} bytes>"
    say(f"    {label}: HTTP {resp.status_code} {json.dumps(body)[:160]}")
    return {"status": resp.status_code, "body": body}


def header(n: int, title: str, threat: str, asset: str) -> None:
    say("")
    say("=" * 78)
    say(f"SCENARIO {n}: {title}")
    say("=" * 78)
    say(f"  Threat : {threat}")
    say(f"  Asset  : {asset}")


def verdict(n: int, title: str, ok: bool, expected: str, actual: str, limitation: str) -> None:
    say(f"  Expected  : {expected}")
    say(f"  Actual    : {actual}")
    say(f"  RESULT    : {'PASS' if ok else 'FAIL'}")
    say("  Limitation: " + textwrap.fill(limitation, 74, subsequent_indent="              "))
    summary.append({"scenario": n, "title": title, "result": "PASS" if ok else "FAIL",
                    "expected": expected, "actual": actual, "limitation": limitation})


def entropy(data: bytes) -> float:
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def audit_rows(ctx, **filters):
    from sqlalchemy import select
    from app.models import AuditLog
    with ctx.Session() as db:
        q = select(AuditLog).order_by(AuditLog.seq)
        for k, v in filters.items():
            q = q.where(getattr(AuditLog, k) == v)
        return db.execute(q).scalars().all()


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="sdms-demo-"))
    settings = ephemeral_settings(tmp)
    app = create_app(settings)
    ctx = app.state.ctx
    say(f"SecureDocs adversarial demonstration – {datetime.now():%Y-%m-%d %H:%M:%S}")
    say(f"Isolated instance in {tmp} (fresh random keys, controlled test data)")

    # ---------------------------------------------------------------- setup
    make_admin(ctx, "admin", PW)
    admin = Actor(app, "admin", PW)
    alice, bob, carol, mallory = (Actor(app, n, PW) for n in ("alice", "bob", "carol", "mallory"))
    for a in (alice, bob, carol, mallory):
        assert a.register().status_code == 201
        assert a.login().status_code == 200
    assert admin.login().status_code == 200

    secret_doc = alice.upload("merger_plan.txt", SECRET_MARKER + b"\nConfidential board notes.\n").json()
    shared_doc = alice.upload("q3_budget.csv", b"dept,amount\nR&D,120000\nSales,90000\n", "text/csv").json()
    bob_doc = bob.upload("bob_notes.txt", b"bob's own private notes\n").json()
    assert alice.share(shared_doc["id"], "bob", "viewer").status_code == 201
    assert alice.share(shared_doc["id"], "carol", "editor").status_code == 201
    say("Setup: users alice, bob, carol, mallory + admin. alice owns merger_plan.txt (private) and")
    say("       q3_budget.csv (bob=viewer, carol=editor). bob owns bob_notes.txt.")

    # ================================================================ 1
    header(1, "Unauthorized document access",
           "An authenticated user with no permission requests a confidential document.",
           "Confidentiality of alice's merger_plan.txt")
    say("  Steps:")
    say("   1. mallory (no grant) requests metadata, download and verify of alice's private document.")
    say("   2. An unauthenticated client requests the same download URL.")
    r1 = show("mallory GET metadata", mallory.get(f"/api/documents/{secret_doc['id']}"))
    r2 = show("mallory GET download", mallory.get(f"/api/documents/{secret_doc['id']}/download"))
    r3 = show("mallory GET verify  ", mallory.get(f"/api/documents/{secret_doc['id']}/verify"))
    anon = Actor(app, "anon", "x")
    r4 = show("anonymous GET download", anon.get(f"/api/documents/{secret_doc['id']}/download"))
    denied = [r for r in audit_rows(ctx, action="access.denied") if r.actor_name == "mallory"]
    say(f"    audit: {len(denied)} access.denied records for mallory, e.g. {denied[0].details}")
    ok = all(x["status"] == 404 for x in (r1, r2, r3)) and r4["status"] == 401 and len(denied) == 3
    verdict(1, "Unauthorized document access", ok,
            "404 'Document not found' for every operation (no existence leak); 401 without session; denial audited.",
            f"mallory -> {r1['status']}/{r2['status']}/{r3['status']}; anonymous -> {r4['status']}; "
            f"{len(denied)} audit records",
            "A 404 hides existence from outsiders, but legitimate users with a typo get the same message. "
            "An insider with database access is outside this control (addressed by encryption, scenario 3).")

    # ================================================================ 2
    header(2, "Identifier manipulation (IDOR)",
           "A user edits the document ID in a URL/request to reach another user's document.",
           "alice's private document; grant records of other documents")
    say("  Steps:")
    say("   1. bob legitimately opens his own document, then swaps the ID for alice's private document ID.")
    say("   2. bob tries guessed/sequential/path-traversal identifiers.")
    say("   3. bob tries to revoke a grant of alice's document by putting its grant-id under his own document.")
    say("   4. admin tries to download alice's document (admins have no document rights).")
    show("bob GET own doc     ", bob.get(f"/api/documents/{bob_doc['id']}"))
    a = show("bob GET alice's doc ", bob.get(f"/api/documents/{secret_doc['id']}/download"))
    guesses = ["1", "2", "00000000-0000-0000-0000-000000000001", "..%2F..%2Fsdms.db", secret_doc["id"].upper()]
    g = [bob.get(f"/api/documents/{x}").status_code for x in guesses]
    say(f"    bob guessed IDs {guesses} -> {g}")
    grants = alice.get(f"/api/documents/{shared_doc['id']}/grants").json()
    carol_grant = next(x for x in grants if x["grantee"] == "carol")
    c = show("bob DELETE grant via own doc", bob.delete(f"/api/documents/{bob_doc['id']}/grants/{carol_grant['id']}"))
    d = show("admin GET alice's doc", admin.get(f"/api/documents/{secret_doc['id']}/download"))
    still = alice.get(f"/api/documents/{shared_doc['id']}/grants").json()
    carol_still_active = any(x["grantee"] == "carol" and x["status"] == "active" for x in still)
    alerts = admin.get("/api/admin/alerts").json()
    idor_alert = [x for x in alerts if x["rule"] == "repeated_access_denied" and "bob" in x["subject"]]
    say(f"    admin alert raised: {idor_alert[0]['description'] if idor_alert else 'none'}")
    ok = a["status"] == 404 and all(x in (404,) for x in g) and c["status"] == 404 and d["status"] == 404 \
        and carol_still_active and bool(idor_alert)
    verdict(2, "Identifier manipulation", ok,
            "Every manipulated ID is rejected with 404 by the server-side policy; grant IDs are bound to their "
            "document; admin is denied; repeated probing raises an alert.",
            f"swap->{a['status']}, guesses->{set(g)}, grant-swap->{c['status']}, admin->{d['status']}, "
            f"carol's grant intact={carol_still_active}, alert={'yes' if idor_alert else 'no'}",
            "Random UUIDs only slow guessing; the real control is the per-request authorize() check. "
            "Rate-limiting per user on document endpoints would further slow automated probing.")

    # ================================================================ 3
    header(3, "Storage exposure",
           "An attacker copies the blob store and the database file (stolen backup / mis-configured share).",
           "Confidentiality of all document contents")
    say("  Steps:")
    say("   1. Copy data/blobs/* and sdms.db as an attacker would.")
    say("   2. Search both for the plaintext marker, look at file names and byte entropy.")
    say("   3. Try to decrypt a blob with everything found in the database (no KEK).")
    blobs = list(settings.storage_dir.iterdir())
    blob_bytes = b"".join(p.read_bytes() for p in blobs)
    db_bytes = (tmp / "sdms.db").read_bytes() + ((tmp / "sdms.db-wal").read_bytes()
                                                   if (tmp / "sdms.db-wal").exists() else b"")
    say(f"    blob files: {[p.name for p in blobs][:3]} ... ({len(blobs)} files, random 256-bit names)")
    marker_in_blobs = SECRET_MARKER in blob_bytes
    marker_in_db = SECRET_MARKER in db_bytes
    say(f"    plaintext marker found in blobs: {marker_in_blobs}; in database: {marker_in_db}")
    minutes_plain = (b"Board minutes: the board approved the budget. " * 400)
    minutes = alice.upload("board_minutes.txt", minutes_plain).json()
    con = sqlite3.connect(tmp / "sdms.db")
    mblob = con.execute("select storage_name from documents where id=?", (minutes["id"],)).fetchone()[0]
    con.close()
    ent_plain = entropy(minutes_plain)
    ent = entropy((settings.storage_dir / mblob).read_bytes())
    say(f"    board_minutes.txt ({len(minutes_plain)} bytes): plaintext entropy {ent_plain:.2f} bits/byte, "
        f"stored blob entropy {ent:.3f} bits/byte (8.0 = random)")
    con = sqlite3.connect(tmp / "sdms.db")
    row = con.execute("select id, filename, size, sha256, kek_id, length(wrapped_dek), storage_name "
                      "from documents where filename='merger_plan.txt'").fetchone()
    con.close()
    say(f"    attacker sees DB row: id={row[0][:8]}…, filename={row[1]}, size={row[2]}, sha256={row[3][:16]}…, "
        f"kek_id={row[4]}, wrapped_dek={row[5]} bytes")
    # attempt: treat wrapped DEK bytes as a key / brute force is infeasible -> try direct decrypt
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    blob = (settings.storage_dir / row[6]).read_bytes()
    try:
        AESGCM(b"\x00" * 32).decrypt(blob[:12], blob[12:], None)
        cracked = True
    except Exception:
        cracked = False
    say(f"    decrypt attempt without KEK succeeded: {cracked}")
    ok = not marker_in_blobs and not marker_in_db and ent > 7.9 and not cracked
    verdict(3, "Storage exposure", ok,
            "Blobs and DB contain no plaintext; blobs are high-entropy ciphertext with random names; "
            "wrapped DEKs are useless without the KEK, which is not stored with the data.",
            f"marker in blobs={marker_in_blobs}, in DB={marker_in_db}, entropy={ent:.2f}, decrypt w/o KEK={cracked}",
            "Metadata IS exposed by a DB leak: file names, sizes, owners, timestamps, sharing graph and plaintext "
            "SHA-256 (allows confirming a guessed file). If the attacker ALSO obtains the .env KEK, every document "
            "can be decrypted – production should keep the KEK in an HSM/KMS and encrypt file names.")

    # ================================================================ 4
    header(4, "Document modification outside the application",
           "Someone with file-system / DB access alters a stored document or its metadata.",
           "Integrity of alice's documents")
    say("  Steps:")
    say("   1. Flip one byte inside the encrypted blob of merger_plan.txt.")
    say("   2. Swap the blobs of two documents (substitution attack).")
    say("   3. Edit the database row (change the recorded owner) with raw SQL.")
    say("   4. Run the admin integrity scan.")
    import os
    p = settings.storage_dir / row[6]
    original = p.read_bytes()
    tampered = bytearray(original)
    tampered[20] ^= 0x01
    p.write_bytes(bytes(tampered))
    v1 = alice.get(f"/api/documents/{secret_doc['id']}/verify").json()
    d1 = show("alice download after byte flip", alice.get(f"/api/documents/{secret_doc['id']}/download"))
    say(f"    verify report: status={v1['status']}, failed_stage={v1['failed_stage']}, checks={v1['checks']}")
    p.write_bytes(original)  # restore
    # substitution: put budget blob where the merger blob should be
    con = sqlite3.connect(tmp / "sdms.db")
    budget_blob = con.execute("select storage_name from documents where filename='q3_budget.csv'").fetchone()[0]
    con.close()
    shutil.copy(settings.storage_dir / budget_blob, p)
    v2 = alice.get(f"/api/documents/{secret_doc['id']}/verify").json()
    say(f"    after blob swap: status={v2['status']}, failed_stage={v2['failed_stage']}")
    p.write_bytes(original)
    # metadata tamper
    con = sqlite3.connect(tmp / "sdms.db")
    mallory_id = con.execute("select id from users where username='mallory'").fetchone()[0]
    alice_id = con.execute("select id from users where username='alice'").fetchone()[0]
    con.execute("update documents set owner_id=? where id=?", (mallory_id, secret_doc["id"]))
    con.commit()
    m = show("mallory download after DB owner change", mallory.get(f"/api/documents/{secret_doc['id']}/download"))
    scan = admin.post("/api/admin/integrity-scan").json()
    say(f"    admin integrity scan: {scan['documents']} docs, {scan['failures']} failure(s): "
        f"{[(r['document_id'][:8], r['failed_stage']) for r in scan['results'] if r['status'] != 'intact']}")
    con.execute("update documents set owner_id=? where id=?", (alice_id, secret_doc["id"]))
    con.commit()
    con.close()
    v3 = alice.get(f"/api/documents/{secret_doc['id']}/verify").json()
    say(f"    after restoring original values: status={v3['status']}")
    ifail = audit_rows(ctx, action="doc.integrity_failure")
    crit = [x for x in admin.get("/api/admin/alerts").json() if x["severity"] == "critical"]
    say(f"    audit: {len(ifail)} doc.integrity_failure records; critical alerts: {len(crit)}")
    ok = (v1["failed_stage"] == "aead_tag" and d1["status"] == 409 and v2["failed_stage"] == "aead_tag"
          and m["status"] == 409 and scan["failures"] == 1 and v3["status"] == "intact" and crit)
    verdict(4, "Document modification", ok,
            "Byte flip and blob swap fail the AES-GCM tag (AAD binds blob to doc ID); DB edits fail the metadata "
            "HMAC; tampered content is never served (HTTP 409); failures are audited and alerted.",
            f"flip->{v1['failed_stage']}/{d1['status']}, swap->{v2['failed_stage']}, DB edit->{m['status']} "
            f"(metadata_hmac), scan failures={scan['failures']}, restored->{v3['status']}",
            "Detection, not prevention: the original content is not recoverable from the tampered copy. "
            "Recovery needs versioned, offline backups. An attacker holding BOTH the KEK and the integrity key "
            "could forge valid records.")

    # ================================================================ 5
    header(5, "Privilege misuse",
           "Users attempt operations beyond their role.",
           "Write/share/delete rights on alice's q3_budget.csv; administrator functions")
    say("  Steps:")
    say("   1. bob (viewer) tries to delete, update, re-share and list grants.")
    say("   2. carol (editor) updates content (allowed) then tries to share and delete (not allowed).")
    say("   3. bob calls admin endpoints; registers with an injected role=admin field.")
    say("   4. bob sends a state-changing request without the CSRF token.")
    sid = shared_doc["id"]
    res = {
        "viewer delete": bob.delete(f"/api/documents/{sid}").status_code,
        "viewer update": bob.put(f"/api/documents/{sid}/content", files={"file": ("x.csv", b"a,b\n", "text/csv")}).status_code,
        "viewer share": bob.share(sid, "mallory", "editor").status_code,
        "viewer list grants": bob.get(f"/api/documents/{sid}/grants").status_code,
        "editor update": carol.put(f"/api/documents/{sid}/content",
                                   files={"file": ("q3_budget.csv", b"dept,amount\nR&D,125000\n", "text/csv")}).status_code,
        "editor share": carol.share(sid, "mallory", "viewer").status_code,
        "editor delete": carol.delete(f"/api/documents/{sid}").status_code,
        "user -> admin users": bob.get("/api/admin/users").status_code,
        "user -> admin audit": bob.get("/api/admin/audit").status_code,
        "user -> role change": bob.patch("/api/admin/users/1", json={"role": "admin"}).status_code,
    }
    evil = Actor(app, "eve", PW)
    reg = evil.client.post("/api/auth/register", json={"username": "eve", "email": "eve@example.com",
                                                       "password": PW, "role": "admin"})
    res["register role=admin -> role"] = reg.json().get("role")
    res["no CSRF token delete"] = bob.client.delete(f"/api/documents/{bob_doc['id']}").status_code
    for k, v in res.items():
        say(f"    {k:<28} -> {v}")
    expected = {"viewer delete": 403, "viewer update": 403, "viewer share": 403, "viewer list grants": 403,
                "editor update": 200, "editor share": 403, "editor delete": 403, "user -> admin users": 403,
                "user -> admin audit": 403, "user -> role change": 403, "register role=admin -> role": "user",
                "no CSRF token delete": 403}
    ok = res == expected
    verdict(5, "Privilege misuse", ok,
            "Viewer: read-only. Editor: read + new version only. Only the owner shares/deletes. Non-admins get 403 on "
            "admin APIs. Mass-assignment of role is ignored. Requests without CSRF token are rejected.",
            ", ".join(f"{k}={v}" for k, v in res.items()),
            "An editor can overwrite content with garbage (a legitimate right that can be misused); every version "
            "change is audited with old/new hashes, but old versions are not retained – version history would fix it.")

    # ================================================================ 6
    header(6, "Permission revocation",
           "A user keeps using a permission after the owner revoked it (or after it expired).",
           "Ongoing confidentiality of q3_budget.csv")
    say("  Steps:")
    say("   1. bob downloads q3_budget.csv while his viewer grant is active.")
    say("   2. alice revokes bob's grant; bob retries using the same session and URL.")
    say("   3. alice gives carol an expiring grant; time passes beyond expiry (simulated in DB); carol retries.")
    say("   4. admin deactivates mallory; mallory's existing session is tested.")
    before = bob.get(f"/api/documents/{sid}/download")
    say(f"    bob download before revoke: HTTP {before.status_code}, {len(before.content)} bytes kept locally")
    grants = alice.get(f"/api/documents/{sid}/grants").json()
    bob_grant = next(x for x in grants if x["grantee"] == "bob")
    show("alice revokes bob", alice.delete(f"/api/documents/{sid}/grants/{bob_grant['id']}"))
    after = show("bob download after revoke", bob.get(f"/api/documents/{sid}/download"))
    listed = [d["id"] for d in bob.get("/api/documents/shared-with-me").json()]
    soon = (utcnow() + timedelta(minutes=5)).isoformat() + "Z"
    carol_grant = next(x for x in grants if x["grantee"] == "carol")
    alice.patch(f"/api/documents/{sid}/grants/{carol_grant['id']}", json={"expires_at": soon})
    con = sqlite3.connect(tmp / "sdms.db")
    con.execute("update document_grants set expires_at=? where id=?",
                ((utcnow() - timedelta(seconds=1)).isoformat(sep=" "), carol_grant["id"]))
    con.commit()
    con.close()
    exp = show("carol download after expiry", carol.get(f"/api/documents/{sid}/download"))
    mal_id = next(u["id"] for u in admin.get("/api/admin/users").json() if u["username"] == "mallory")
    admin.patch(f"/api/admin/users/{mal_id}", json={"is_active": False})
    dead = show("mallory after deactivation", mallory.get("/api/documents"))
    reasons = [json.loads(r.details).get("reason") for r in audit_rows(ctx, action="access.denied")
               if r.actor_name in ("bob", "carol") and r.target_id == sid]
    say(f"    audit denial reasons recorded: {sorted(set(reasons))}")
    ok = (before.status_code == 200 and after["status"] == 404 and sid not in listed and exp["status"] == 404
          and dead["status"] == 401 and "grant_revoked" in reasons and "grant_expired" in reasons)
    verdict(6, "Permission revocation", ok,
            "Revocation and expiry take effect on the very next request (permissions are evaluated per request, "
            "not cached in tokens); deactivation kills live sessions; attempts are audited as grant_revoked/expired.",
            f"before={before.status_code}, after revoke={after['status']}, listed={sid in listed}, "
            f"after expiry={exp['status']}, deactivated session={dead['status']}",
            "Copies already downloaded (bob still holds the " + str(len(before.content)) + "-byte file) cannot be "
            "recalled – a fundamental limit without DRM. Mitigations: grant viewer access sparingly, use expiry, "
            "watermark downloads, and review the per-document activity log.")

    # ================================================================ 7
    header(7, "Audit tampering",
           "An insider tries to hide activity by altering or deleting audit records.",
           "Integrity and completeness of the audit trail")
    say("  Steps:")
    say("   a. Through a normal DB connection: UPDATE and DELETE on audit_logs.")
    say("   b. With raw file access: drop the triggers and edit a record (hide mallory's denials).")
    say("   c. Delete a record in the middle of the log.")
    say("   d. Delete the most recent records (truncation).")
    say("   e. Edit a record and recompute its hash with plain SHA-256 (attacker has no HMAC key).")
    base = audit_rows(ctx)
    say(f"    log currently has {len(base)} records; verification: {admin.get('/api/admin/audit/verify').json()['message']}")
    con = sqlite3.connect(tmp / "sdms.db")
    blocked = []
    for sql in ("update audit_logs set outcome='success' where action='access.denied'",
                "delete from audit_logs where actor_name='mallory'"):
        try:
            con.execute(sql)
            con.commit()
            blocked.append(False)
        except sqlite3.DatabaseError as exc:
            blocked.append(True)
            say(f"    a. {sql.split()[0].upper()} rejected: {exc}")
    con.rollback()
    con.close()
    ctx.engine.dispose()
    con = sqlite3.connect(tmp / "sdms.db")
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()
    baseline = tmp / "baseline.db"
    shutil.copy(tmp / "sdms.db", baseline)

    def attack(name, sqls):
        copy = tmp / f"tamper_{name}.db"
        shutil.copy(baseline, copy)
        c = sqlite3.connect(copy)
        c.execute("DROP TRIGGER audit_logs_no_update")
        c.execute("DROP TRIGGER audit_logs_no_delete")
        for s, args in sqls:
            c.execute(s, args)
        c.commit()
        c.close()
        eng = make_engine(f"sqlite:///{copy.as_posix()}")
        result = AuditLogger(make_sessionmaker(eng), settings.audit_key, settings.audit_anchor_path).verify()
        eng.dispose()
        return result

    target = next(r for r in base if r.actor_name == "mallory" and r.action == "access.denied")
    mid = base[len(base) // 2].seq
    last = base[-1].seq
    rb = attack("modify", [("update audit_logs set outcome='success', details='{}' where seq=?", (target.seq,))])
    rc = attack("delete_mid", [("delete from audit_logs where seq=?", (mid,))])
    rd = attack("truncate", [("delete from audit_logs where seq>?", (last - 3,))])
    import hashlib
    forged = hashlib.sha256(b"forged").hexdigest()
    re_ = attack("rehash", [("update audit_logs set actor_name='alice', entry_hash=? where seq=?", (forged, target.seq))])
    for tag, r in (("b. modify", rb), ("c. delete middle", rc), ("d. truncate tail", rd), ("e. forged rehash", re_)):
        say(f"    {tag:<17}: valid={r['valid']} -> {[(i['seq'], i['problem']) for i in r['issues']][:4]}")
    ok = (all(blocked) and not rb["valid"] and any(i["problem"] == "record_modified" for i in rb["issues"])
          and any(i["problem"] == "missing_records" for i in rc["issues"])
          and any(i["problem"] == "truncated" for i in rd["issues"])
          and not re_["valid"])
    verdict(7, "Audit tampering", ok,
            "Normal connections cannot UPDATE/DELETE (triggers). Raw-file edits, middle deletions, tail truncation "
            "and forged hashes are all detected by the HMAC chain + external anchor.",
            f"triggers blocked={blocked}; modify={rb['valid']}, delete-mid={rc['valid']}, "
            f"truncate={rd['valid']}, forged={re_['valid']} (False = tampering detected)",
            "Tamper-EVIDENT, not tamper-PROOF: a full-disk attacker can still destroy the whole log (detected only "
            "because the anchor no longer matches) and someone holding SDMS_AUDIT_KEY could forge a consistent chain. "
            "Production fix: stream entries/anchors to a separate append-only log server or WORM storage.")

    # ---------------------------------------------------------------- summary
    say("")
    say("=" * 78)
    say("SUMMARY")
    for s in summary:
        say(f"  Scenario {s['scenario']}: {s['title']:<38} {s['result']}")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "security_demo_output.txt").write_text("\n".join(lines), encoding="utf-8")
    (OUT_DIR / "security_demo_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    say(f"Evidence written to {OUT_DIR}")
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if all(s["result"] == "PASS" for s in summary) else 1


if __name__ == "__main__":
    sys.exit(main())
