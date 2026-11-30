"""Application configuration.

All secrets are loaded from the environment (or a local ``.env`` file that is
never committed).  Configuration *fails closed*: if any key is missing or has
the wrong length the application refuses to start instead of silently running
with a weak/empty key.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class ConfigError(RuntimeError):
    pass


def _hex_key(name: str, value: str | None, length: int = 32) -> bytes:
    if not value:
        raise ConfigError(f"{name} is not set. Run `python scripts/init_env.py` to generate keys.")
    try:
        raw = bytes.fromhex(value.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be hex encoded") from exc
    if len(raw) != length:
        raise ConfigError(f"{name} must be {length} bytes ({length * 2} hex chars)")
    return raw


def parse_keyring(spec: str | None) -> dict[int, bytes]:
    """Parse ``"1:<hex>,2:<hex>"`` into ``{1: key, 2: key}``."""
    if not spec:
        raise ConfigError("SDMS_KEKS is not set. Run `python scripts/init_env.py` to generate keys.")
    ring: dict[int, bytes] = {}
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        kid, _, hexkey = part.partition(":")
        if not kid.isdigit():
            raise ConfigError("SDMS_KEKS entries must look like '<id>:<64 hex chars>'")
        ring[int(kid)] = _hex_key(f"SDMS_KEKS[{kid}]", hexkey)
    if not ring:
        raise ConfigError("SDMS_KEKS contains no keys")
    return ring


def format_keyring(ring: dict[int, bytes]) -> str:
    return ",".join(f"{kid}:{key.hex()}" for kid, key in sorted(ring.items()))


@dataclass
class Settings:
    # --- storage locations -------------------------------------------------
    data_dir: Path
    database_url: str
    storage_dir: Path
    audit_anchor_path: Path

    # --- key material -------------------------------------------------------
    keks: dict[int, bytes]
    active_kek_id: int
    integrity_key: bytes  # HMAC key for document-metadata tags + CSRF derivation
    audit_key: bytes  # HMAC key for the audit hash-chain (separate from the above)

    # --- sessions / authentication -----------------------------------------
    session_idle_minutes: int = 30
    session_absolute_hours: int = 8
    cookie_secure: bool = False
    login_max_failures: int = 5
    lockout_minutes: int = 15
    rate_limit_per_minute: int = 20
    argon2_time_cost: int = 3
    argon2_memory_kib: int = 65536
    argon2_parallelism: int = 4

    # --- uploads ------------------------------------------------------------
    max_upload_mb: int = 20

    app_name: str = "SecureDocs – Secure Document Management System"
    debug: bool = False
    host: str = "127.0.0.1"
    port: int = 8000

    extra: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.active_kek_id not in self.keks:
            raise ConfigError(f"SDMS_ACTIVE_KEK_ID={self.active_kek_id} is not present in SDMS_KEKS")
        if self.integrity_key == self.audit_key:
            raise ConfigError("SDMS_INTEGRITY_KEY and SDMS_AUDIT_KEY must be different keys")

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.audit_anchor_path.parent.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> "Settings":
        load_dotenv(env_file or PROJECT_ROOT / ".env", override=False)
        e = os.environ.get

        def p(value: str) -> Path:
            path = Path(value)
            return path if path.is_absolute() else (PROJECT_ROOT / path).resolve()

        data_dir = p(e("SDMS_DATA_DIR", "data"))
        db_url = e("SDMS_DATABASE_URL") or f"sqlite:///{(data_dir / 'sdms.db').as_posix()}"
        return cls(
            data_dir=data_dir,
            database_url=db_url,
            storage_dir=p(e("SDMS_STORAGE_DIR", str(data_dir / "blobs"))),
            audit_anchor_path=p(e("SDMS_AUDIT_ANCHOR", str(data_dir / "anchor" / "audit_head.json"))),
            keks=parse_keyring(e("SDMS_KEKS")),
            active_kek_id=int(e("SDMS_ACTIVE_KEK_ID", "1")),
            integrity_key=_hex_key("SDMS_INTEGRITY_KEY", e("SDMS_INTEGRITY_KEY")),
            audit_key=_hex_key("SDMS_AUDIT_KEY", e("SDMS_AUDIT_KEY")),
            session_idle_minutes=int(e("SDMS_SESSION_IDLE_MINUTES", "30")),
            session_absolute_hours=int(e("SDMS_SESSION_ABSOLUTE_HOURS", "8")),
            cookie_secure=e("SDMS_COOKIE_SECURE", "false").lower() == "true",
            login_max_failures=int(e("SDMS_LOGIN_MAX_FAILURES", "5")),
            lockout_minutes=int(e("SDMS_LOCKOUT_MINUTES", "15")),
            rate_limit_per_minute=int(e("SDMS_RATE_LIMIT_PER_MINUTE", "20")),
            argon2_time_cost=int(e("SDMS_ARGON2_TIME_COST", "3")),
            argon2_memory_kib=int(e("SDMS_ARGON2_MEMORY_KIB", "65536")),
            argon2_parallelism=int(e("SDMS_ARGON2_PARALLELISM", "4")),
            max_upload_mb=int(e("SDMS_MAX_UPLOAD_MB", "20")),
            debug=e("SDMS_DEBUG", "false").lower() == "true",
            host=e("SDMS_HOST", "127.0.0.1"),
            port=int(e("SDMS_PORT", "8000")),
        )
