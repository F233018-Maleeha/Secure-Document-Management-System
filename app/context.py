"""Wires configuration, database, key material and services together.

One ``AppContext`` per running application (and one per test), which keeps
the code free of import-time global state.
"""
from __future__ import annotations

from app.config import Settings
from app.database import init_db, make_engine, make_sessionmaker
from app.security.crypto import KeyRing
from app.security.passwords import PasswordService
from app.security.ratelimit import RateLimiter
from app.security.storage import BlobStorage
from app.services.audit import AuditLogger


class AppContext:
    def __init__(self, settings: Settings):
        settings.ensure_dirs()
        self.settings = settings
        self.engine = make_engine(settings.database_url, echo=False)
        init_db(self.engine)
        self.Session = make_sessionmaker(self.engine)
        self.keyring = KeyRing(settings.keks, settings.active_kek_id)
        self.storage = BlobStorage(settings.storage_dir)
        self.passwords = PasswordService(settings.argon2_time_cost, settings.argon2_memory_kib,
                                         settings.argon2_parallelism)
        self.audit = AuditLogger(self.Session, settings.audit_key, settings.audit_anchor_path)
        self.auth_limiter = RateLimiter(settings.rate_limit_per_minute, 60)

    def dispose(self) -> None:
        self.engine.dispose()
