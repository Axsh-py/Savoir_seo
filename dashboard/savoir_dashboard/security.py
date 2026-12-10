"""Passwords, sessions, CSRF, credential encryption and secret redaction.

- Passwords: scrypt (stdlib) with a per-user salt.
- Sessions: random tokens; only their SHA-256 is stored, so a database leak
  does not hand out live sessions.
- Credentials: Fernet (AES-128-CBC + HMAC) with a key derived from
  SAVOIR_SEO_SECRET_KEY through HKDF. Ciphertext never leaves the server; the
  browser only ever sees whether a credential is set.
- Redaction: every log line, job message and AI transcript stored by the
  dashboard passes through ``redact`` first.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from typing import Any, Iterable

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import settings

_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1
MIN_PASSWORD_LEN = 12


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return "scrypt${}${}${}${}${}".format(
        _SCRYPT_N, _SCRYPT_R, _SCRYPT_P, base64.b64encode(salt).decode(), base64.b64encode(digest).decode()
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _fernet() -> Fernet:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"savoir-seo-credentials-v1", info=b"fernet")
    key = hkdf.derive(settings().secret_key.encode("utf-8"))
    return Fernet(base64.urlsafe_b64encode(key))


def key_fingerprint(secret_key: str | None = None) -> str:
    """Non-reversible identifier of SAVOIR_SEO_SECRET_KEY, stored in backup manifests so a
    restore can tell whether the right key is configured (the key itself is never stored)."""
    key = (secret_key if secret_key is not None else settings().secret_key).encode("utf-8")
    return hmac.new(key, b"savoir-seo-key-fingerprint-v1", hashlib.sha256).hexdigest()[:24]


def encrypt_json(value: dict[str, Any]) -> str:
    return _fernet().encrypt(json.dumps(value).encode("utf-8")).decode("ascii")


def decrypt_json(token: str | None) -> dict[str, Any]:
    if not token:
        return {}
    try:
        return json.loads(_fernet().decrypt(token.encode("ascii")).decode("utf-8"))
    except (InvalidToken, ValueError):
        return {}


# Patterns for values that must never be persisted or shown, even if a
# provider or a build tool prints them.
_SECRET_PATTERNS = [
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{10,}"),
    re.compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{30,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[abpr]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)[^\s'\"]+"),
    re.compile(r"(?i)((?:api[_-]?key|token|secret|password|passwd|client_secret)[\"']?\s*[:=]\s*[\"']?)[^\s'\",}]{6,}"),
    re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
]


def redact(text: str, extra_secrets: Iterable[str] = ()) -> str:
    if not text:
        return text
    out = text
    for secret in extra_secrets:
        if secret and len(secret) >= 6:
            out = out.replace(secret, "[REDACTED]")
    for pattern in _SECRET_PATTERNS:
        if pattern.groups:
            out = pattern.sub(lambda m: (m.group(1) if m.lastindex else "") + "[REDACTED]", out)
        else:
            out = pattern.sub("[REDACTED]", out)
    return out


def contains_secret(text: str, extra_secrets: Iterable[str] = ()) -> bool:
    """True when ``redact`` would change the text: a known secret or a credential-shaped value."""
    return bool(text) and redact(text, extra_secrets) != text


# Burns the same scrypt time when the email is unknown, so response timing does not
# reveal which email addresses have accounts.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def verify_password_or_dummy(password: str, stored: str | None) -> bool:
    if not stored:
        verify_password(password, _DUMMY_HASH)
        return False
    return verify_password(password, stored)


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
