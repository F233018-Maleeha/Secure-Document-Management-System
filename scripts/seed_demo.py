"""Populate the database with DEMO accounts and documents (test data only –
no real secrets).  Goes through the real HTTP API so every action is
validated, encrypted and audited exactly like a user action.

    python scripts/seed_demo.py
"""
import sys

import _bootstrap  # noqa: F401
from _bootstrap import ROOT
from sqlalchemy import select

from app.config import Settings
from app.devtools import Actor, make_admin
from app.main import create_app
from app.models import User

DEMO_PASSWORD = "SecureDocs#2026"  # demo-only credential, documented in README
USERS = ["alice", "bob", "carol", "dave"]
TEST_DATA = ROOT / "test_data"


def main() -> int:
    app = create_app(Settings.from_env())
    ctx = app.state.ctx
    with ctx.Session() as db:
        if db.execute(select(User).where(User.username.in_(USERS + ["admin"]))).first():
            print("Demo data already present – nothing to do.")
            return 0

    make_admin(ctx, "admin", DEMO_PASSWORD, "admin@example.com")
    actors = {}
    for name in USERS:
        a = Actor(app, name, DEMO_PASSWORD)
        assert a.register().status_code == 201, name
        assert a.login().status_code == 200, name
        actors[name] = a

    alice, bob = actors["alice"], actors["bob"]

    def up(actor, fname, mime):
        r = actor.upload(fname, (TEST_DATA / fname).read_bytes(), mime)
        assert r.status_code == 201, r.text
        return r.json()["id"]

    salary = up(alice, "q3_salary_report.csv", "text/csv")
    plan = up(alice, "project_plan.md", "text/markdown")
    up(alice, "contract_draft.pdf", "application/pdf")
    up(bob, "bob_private_notes.txt", "text/plain")
    up(bob, "network_diagram.png", "image/png")

    assert alice.share(salary, "bob", "viewer").status_code == 201
    assert alice.share(plan, "carol", "editor").status_code == 201
    assert alice.share(plan, "bob", "viewer", "2030-01-01T00:00:00Z").status_code == 201

    for a in actors.values():
        a.post("/api/auth/logout")

    print("Demo data created.")
    print(f"  Accounts: admin (administrator), {', '.join(USERS)}  – password for all: {DEMO_PASSWORD}")
    print("  alice owns 3 docs; shared q3_salary_report.csv -> bob (viewer),")
    print("  project_plan.md -> carol (editor) and bob (viewer, expires 2030). bob owns 2 docs. dave has none.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
