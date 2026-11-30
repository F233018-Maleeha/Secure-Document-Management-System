"""Rotate the Key Encryption Key.

1. Generates a new random KEK with the next key id and makes it active.
2. Re-wraps every document's DEK under the new KEK (documents themselves are
   not re-encrypted – only the 60-byte wrapped keys change) and refreshes
   each metadata HMAC.
3. With ``--retire-old`` removes old KEKs from ``.env`` once no document
   depends on them, so a leaked old KEK becomes useless.

    python scripts/rotate_kek.py [--retire-old]

Stop the server first and back up ``data/`` and ``.env``.
"""
import argparse
import re
import secrets
import sys

import _bootstrap  # noqa: F401
from _bootstrap import ROOT
from sqlalchemy import select

from app.config import Settings, format_keyring, parse_keyring
from app.context import AppContext
from app.models import Document
from app.services.documents import rewrap_all

ENV = ROOT / ".env"


def set_env_value(text: str, key: str, value: str) -> str:
    pattern = re.compile(rf"^{key}=.*$", re.M)
    return pattern.sub(f"{key}={value}", text) if pattern.search(text) else text + f"\n{key}={value}\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--retire-old", action="store_true", help="drop KEKs no longer referenced")
    args = ap.parse_args()

    text = ENV.read_text(encoding="utf-8")
    current = Settings.from_env()
    ring = dict(current.keks)
    new_id = max(ring) + 1
    ring[new_id] = secrets.token_bytes(32)
    text = set_env_value(text, "SDMS_KEKS", format_keyring(ring))
    text = set_env_value(text, "SDMS_ACTIVE_KEK_ID", str(new_id))
    ENV.write_text(text, encoding="utf-8")  # persist BEFORE re-wrapping, so the new key can never be lost

    current.keks, current.active_kek_id = ring, new_id
    ctx = AppContext(current)
    with ctx.Session() as db:
        n = rewrap_all(ctx, db)
        used = {k for (k,) in db.execute(select(Document.kek_id).distinct())}
    ctx.audit.record("system.kek_rotation", actor_name="cli", target_type="keyring",
                     details={"new_kek_id": new_id, "documents_rewrapped": n})
    print(f"New KEK id {new_id} is active; re-wrapped {n} document key(s).")

    if args.retire_old:
        keep = {k: v for k, v in ring.items() if k in used or k == new_id}
        retired = sorted(set(ring) - set(keep))
        ENV.write_text(set_env_value(ENV.read_text(encoding="utf-8"), "SDMS_KEKS", format_keyring(keep)), encoding="utf-8")
        parse_keyring(format_keyring(keep))
        ctx.audit.record("system.kek_retired", actor_name="cli", target_type="keyring",
                         details={"retired_ids": retired})
        print(f"Retired KEK id(s): {retired or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
