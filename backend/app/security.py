"""Password hashing, JWT access/MFA tokens, TOTP and backup codes."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import string
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# Argon2id parameters (OWASP-aligned: time_cost=3, 64 MiB memory, parallelism=4).
_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16)

# Pre-computed hash used to equalise timing when an account does not exist.
_DUMMY_HASH = _hasher.hash("sentinelops-dummy-password-for-timing")

JWT_ALGORITHM = "HS256"

_DATA_FILE = Path(__file__).resolve().parent / "data" / "common_passwords.txt"


# --------------------------------------------------------------------- passwords


@lru_cache(maxsize=1)
def _common_passwords() -> frozenset[str]:
    try:
        with _DATA_FILE.open("r", encoding="utf-8", errors="ignore") as handle:
            return frozenset(line.strip().lower() for line in handle if line.strip())
    except OSError:  # pragma: no cover - data file is shipped with the package
        return frozenset()


def validate_password(password: str, email: str | None = None) -> str:
    """Enforce the password policy: >= 12 chars and not a known common password."""
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("password must be at least 12 characters long")
    if len(password) > 128:
        raise ValueError("password must be at most 128 characters long")
    lowered = password.lower()
    common = _common_passwords()
    # Also catch a common base word with digits/symbols appended (e.g. "password1234").
    base = lowered.rstrip("0123456789!@#$%^&*._-")
    if lowered in common or (len(base) >= 4 and base in common):
        raise ValueError("password is too common; choose a less predictable passphrase")
    if email:
        local = email.split("@", 1)[0].lower()
        if len(local) >= 4 and local in lowered:
            raise ValueError("password must not contain your email address")
    if len(set(password)) < 4:
        raise ValueError("password is too repetitive")
    return password


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    """Verify a password; unknown users still pay the Argon2 cost (timing equalisation)."""
    if not password_hash:
        try:
            _hasher.verify(_DUMMY_HASH, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            pass
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def burn_dummy_hash(password: str) -> None:
    """Spend roughly the same CPU time as a real verification (used on rate-limited logins)."""
    verify_password(password, None)


# -------------------------------------------------------------------------- tokens


def create_access_token(
    user_id: str,
    role: str,
    secret: str,
    ttl_minutes: int = 15,
    now: datetime | None = None,
) -> tuple[str, str]:
    """Return ``(token, jti)`` for a short-lived HS256 access token."""
    issued_at = now or datetime.now(UTC)
    jti = str(secrets.token_hex(16))
    payload = {
        "sub": user_id,
        "role": role,
        "jti": jti,
        "type": "access",
        "iat": issued_at,
        "exp": issued_at + timedelta(minutes=ttl_minutes),
    }
    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM), jti


def create_mfa_token(user_id: str, secret: str, ttl_seconds: int = 300) -> str:
    issued_at = datetime.now(UTC)
    payload = {
        "sub": user_id,
        "jti": secrets.token_hex(16),
        "type": "mfa",
        "iat": issued_at,
        "exp": issued_at + timedelta(seconds=ttl_seconds),
    }
    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM)


def decode_token(token: str, secret: str, expected_type: str = "access") -> dict:
    """Decode and validate a JWT. Raises ``jwt.InvalidTokenError`` on any problem."""
    payload = jwt.decode(
        token,
        secret,
        algorithms=[JWT_ALGORITHM],
        options={"require": ["exp", "iat", "sub", "jti", "type"]},
    )
    if payload.get("type") != expected_type:
        raise jwt.InvalidTokenError("unexpected token type")
    return payload


def generate_refresh_token() -> tuple[str, str]:
    """Return ``(raw_token, sha256_hex)``. Only the hash is persisted."""
    raw = secrets.token_urlsafe(48)
    return raw, hash_refresh_token(raw)


def hash_refresh_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def constant_time_equals(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


# ---------------------------------------------------------------------------- MFA


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def totp_provisioning_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="SentinelOps")


def verify_totp(secret: str | None, code: str) -> bool:
    if not secret or not code:
        return False
    cleaned = str(code).strip().replace(" ", "").replace("-", "")
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False
    return bool(pyotp.TOTP(secret).verify(cleaned, valid_window=1))


_BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def generate_backup_codes(count: int = 10) -> list[str]:
    codes: list[str] = []
    for _ in range(count):
        raw = "".join(secrets.choice(_BACKUP_ALPHABET) for _ in range(8))
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes


def hash_backup_codes(codes: list[str]) -> list[str]:
    return [hash_password(code) for code in codes]


def _normalize_backup_code(code: str) -> str:
    cleaned = "".join(ch for ch in code.upper() if ch in _BACKUP_ALPHABET)
    return f"{cleaned[:4]}-{cleaned[4:]}" if len(cleaned) == 8 else cleaned


def consume_backup_code(code: str, hashes: list[str]) -> tuple[bool, list[str]]:
    """Check a single-use backup code. Returns ``(matched, remaining_hashes)``."""
    normalized = _normalize_backup_code(code)
    if len(normalized) != 9:
        return False, list(hashes)
    for index, stored in enumerate(hashes):
        if verify_password(normalized, stored):
            remaining = list(hashes)
            del remaining[index]
            return True, remaining
    return False, list(hashes)


def random_api_key() -> tuple[str, str, str]:
    """Return ``(raw_key, sha256_hex, display_prefix)`` for an asset ingestion key."""
    body = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(40))
    raw = f"so_{body}"
    return raw, hash_refresh_token(raw), raw[:10]


def hash_api_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
