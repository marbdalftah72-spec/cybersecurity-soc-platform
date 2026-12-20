"""Users, roles, password hashing and session tokens (stdlib only).

Passwords are hashed with PBKDF2-HMAC-SHA256 and a per-user random salt.
Session tokens are random values; only their SHA-256 digest is kept, so a
leaked snapshot does not reveal usable tokens.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from datetime import datetime, timedelta

from .models import User, utcnow
from .validation import ValidationError, validate_email, validate_username

ROLES: dict[str, set[str]] = {
    "viewer": {"read"},
    "analyst": {"read", "triage", "ingest"},
    "responder": {"read", "triage", "ingest", "respond", "manage_assets"},
    "admin": {"read", "triage", "ingest", "respond", "manage_assets",
              "manage_users", "manage_rules", "export"},
}
ITERATIONS = 120_000


def hash_password(password: str, salt: bytes | None = None) -> str:
    if len(password) < 10:
        raise ValidationError("password must be at least 10 characters")
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_hex, digest_hex = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex),
            int(iterations))
        return hmac.compare_digest(candidate.hex(), digest_hex)
    except (ValueError, AttributeError):
        return False


def has_permission(role: str, permission: str) -> bool:
    return permission in ROLES.get(role, set())


def require_permission(user: User, permission: str) -> None:
    if not user.active:
        raise ValidationError(f"user {user.username} is deactivated")
    if not has_permission(user.role, permission):
        raise ValidationError(
            f"role {user.role} lacks permission {permission!r}")


class AuthService:
    def __init__(self) -> None:
        self.users: dict[str, User] = {}
        self._by_username: dict[str, str] = {}
        self._sessions: dict[str, dict] = {}  # token digest -> session

    def register(self, username: str, password: str, role: str = "analyst",
                 email: str = "") -> User:
        username = validate_username(username)
        if role not in ROLES:
            raise ValidationError(f"unknown role: {role!r}")
        if username.lower() in self._by_username:
            raise ValidationError(f"username already exists: {username}")
        user = User(username=username, role=role,
                    email=validate_email(email) if email else "",
                    password_hash=hash_password(password))
        self.users[user.id] = user
        self._by_username[username.lower()] = user.id
        return user

    def authenticate(self, username: str, password: str) -> User:
        user_id = self._by_username.get(username.strip().lower())
        user = self.users.get(user_id) if user_id else None
        if user is None or not user.active or not verify_password(
                password, user.password_hash):
            raise ValidationError("invalid username or password")
        return user

    def create_session(self, user: User, hours: int = 12) -> str:
        token = os.urandom(32).hex()
        digest = hashlib.sha256(token.encode()).hexdigest()
        self._sessions[digest] = {
            "user_id": user.id,
            "expires_at": utcnow() + timedelta(hours=hours)}
        return token

    def resolve_session(self, token: str,
                        at: datetime | None = None) -> User | None:
        digest = hashlib.sha256(token.encode()).hexdigest()
        session = self._sessions.get(digest)
        if session is None or session["expires_at"] <= (at or utcnow()):
            return None
        return self.users.get(session["user_id"])

    def revoke_session(self, token: str) -> bool:
        digest = hashlib.sha256(token.encode()).hexdigest()
        return self._sessions.pop(digest, None) is not None

    def deactivate(self, username: str) -> User:
        user_id = self._by_username.get(username.strip().lower())
        if user_id is None:
            raise ValidationError(f"unknown user: {username}")
        user = self.users[user_id]
        user.active = False
        self._sessions = {d: s for d, s in self._sessions.items()
                          if s["user_id"] != user.id}
        return user

    def sync_from(self, users: list[User]) -> None:
        self.users = {u.id: u for u in users}
        self._by_username = {u.username.lower(): u.id for u in users}
