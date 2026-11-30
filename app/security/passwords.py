"""Password hashing (Argon2id via argon2-cffi) and password policy."""
from __future__ import annotations

import re

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456789", "qwerty123", "letmein",
    "welcome1", "admin123", "iloveyou", "p@ssw0rd", "passw0rd",
}


class PasswordService:
    def __init__(self, time_cost: int = 3, memory_kib: int = 65536, parallelism: int = 4):
        # Argon2id: memory-hard, winner of the Password Hashing Competition and
        # the first recommendation of the OWASP Password Storage Cheat Sheet.
        self._ph = PasswordHasher(time_cost=time_cost, memory_cost=memory_kib, parallelism=parallelism)
        # Pre-computed hash used to equalise timing when the username does not exist.
        self._dummy = self._ph.hash("dummy-password-for-timing-equalisation")

    def hash(self, password: str) -> str:
        return self._ph.hash(password)

    def verify(self, stored_hash: str | None, password: str) -> bool:
        try:
            return self._ph.verify(stored_hash or self._dummy, password) and stored_hash is not None
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def needs_rehash(self, stored_hash: str) -> bool:
        return self._ph.check_needs_rehash(stored_hash)


def validate_username(username: str) -> str | None:
    if not USERNAME_RE.match(username or ""):
        return "Username must be 3-32 characters: letters, digits, '_', '.', '-'"
    return None


def validate_password(password: str, username: str = "") -> str | None:
    """Return an error message, or None if the password is acceptable."""
    if len(password) < 10:
        return "Password must be at least 10 characters long"
    if len(password) > 128:
        return "Password must not exceed 128 characters"
    classes = [
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ]
    if not all(classes):
        return "Password must contain upper-case, lower-case, digit and special characters"
    if password.lower() in COMMON_PASSWORDS:
        return "Password is too common"
    if username and username.lower() in password.lower():
        return "Password must not contain the username"
    return None
