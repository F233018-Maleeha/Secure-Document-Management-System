"""Offline audit-log verification (exit code 1 if tampering is detected).

    python scripts/verify_audit.py
"""
import json
import sys

import _bootstrap  # noqa: F401

from app.config import Settings
from app.context import AppContext


def main() -> int:
    ctx = AppContext(Settings.from_env())
    result = ctx.audit.verify()
    print(json.dumps(result, indent=2))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
