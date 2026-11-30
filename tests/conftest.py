import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.devtools import Actor, ephemeral_settings, make_admin  # noqa: E402
from app.main import create_app  # noqa: E402

PW = "Test#Pass2026!"


@pytest.fixture
def app(tmp_path):
    application = create_app(ephemeral_settings(tmp_path))
    yield application
    application.state.ctx.dispose()


@pytest.fixture
def ctx(app):
    return app.state.ctx


@pytest.fixture
def users(app, ctx):
    """Logged-in actors: alice, bob, carol, mallory and an admin."""
    make_admin(ctx, "admin", PW)
    out = {"admin": Actor(app, "admin", PW)}
    assert out["admin"].login().status_code == 200
    for name in ("alice", "bob", "carol", "mallory"):
        a = Actor(app, name, PW)
        assert a.register().status_code == 201
        assert a.login().status_code == 200
        out[name] = a
    return out


@pytest.fixture
def shared_setup(users):
    """alice owns `secret` (private) and `shared` (bob viewer, carol editor)."""
    alice = users["alice"]
    secret = alice.upload("secret.txt", b"TOP SECRET CONTENT").json()
    shared = alice.upload("shared.txt", b"shared content v1").json()
    assert alice.share(shared["id"], "bob", "viewer").status_code == 201
    assert alice.share(shared["id"], "carol", "editor").status_code == 201
    return {"secret": secret, "shared": shared, **users}
