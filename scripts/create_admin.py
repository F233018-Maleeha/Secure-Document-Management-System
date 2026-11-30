"""Create an administrator account (offline, server-side only).

    python scripts/create_admin.py <username> <email>

The password is read interactively (or from SDMS_ADMIN_PASSWORD for automated
setups) so it never appears in shell history or the process list.
"""
import argparse
import getpass
import os
import sys

import _bootstrap  # noqa: F401
from sqlalchemy import select

from app.config import Settings
from app.context import AppContext
from app.devtools import make_admin
from app.models import User
from app.security.passwords import validate_password, validate_username


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("username")
    ap.add_argument("email")
    args = ap.parse_args()
    if err := validate_username(args.username):
        print(err)
        return 1
    pw = os.environ.get("SDMS_ADMIN_PASSWORD") or getpass.getpass("Admin password: ")
    if not os.environ.get("SDMS_ADMIN_PASSWORD") and pw != getpass.getpass("Repeat password: "):
        print("Passwords do not match")
        return 1
    if err := validate_password(pw, args.username):
        print(err)
        return 1
    ctx = AppContext(Settings.from_env())
    with ctx.Session() as db:
        if db.execute(select(User).where(User.username == args.username)).first():
            print("User already exists")
            return 1
    uid = make_admin(ctx, args.username, pw, args.email.lower())
    print(f"Administrator '{args.username}' created (id={uid}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
