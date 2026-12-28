"""Name normalization and safe placeholder identifier helpers for accounts & roster matching."""

from __future__ import annotations

import re

HOMONYM_SUFFIX_RE = re.compile(r"\s*\(\d+\)$")
INVALID_ID_CHARS_RE = re.compile(r"[^A-Za-z0-9_.-]+")
INVALID_EMAIL_LOCAL_RE = re.compile(r"[^a-z0-9_.-]+")
PLACEHOLDER_EMAIL_DOMAIN = "@pending.local"
PLACEHOLDER_ID_PREFIX = "pre_"


def strip_homonym_suffix(name: str) -> str:
    """Remove trailing NEIS homonym disambiguation suffix such as '홍길동(1)' -> '홍길동'."""
    return HOMONYM_SUFFIX_RE.sub("", name.strip()).strip()


def derive_login_id_from_email(email: str, *, fallback: str = "user") -> str:
    """Derive a valid login ID base (<= 42 chars, [A-Za-z0-9_.-]) from an email local part."""
    local = email.strip().split("@", 1)[0]
    cleaned = INVALID_ID_CHARS_RE.sub("_", local).strip("._-")
    if not cleaned:
        cleaned = fallback
    if len(cleaned) < 3:
        cleaned = (cleaned + "_00")[:3]
    return cleaned[:42]


def derive_student_placeholder_id(student_uid: str) -> str:
    """Generate a deterministic placeholder login ID for a pre-registered student roster row."""
    cleaned = INVALID_ID_CHARS_RE.sub("_", student_uid.strip()).strip("._-") or "stu"
    return f"{PLACEHOLDER_ID_PREFIX}{cleaned}"[:42]


def derive_student_placeholder_email(student_uid: str) -> str:
    """Generate a unique placeholder email satisfying students.email NOT NULL UNIQUE."""
    cleaned = INVALID_EMAIL_LOCAL_RE.sub("-", student_uid.strip().lower()).strip("._-") or "student"
    return f"pending-{cleaned[:200]}{PLACEHOLDER_EMAIL_DOMAIN}"


def is_placeholder_email(email: str | None) -> bool:
    """Return True if email is an unverified roster placeholder address."""
    return bool(email and email.strip().lower().endswith(PLACEHOLDER_EMAIL_DOMAIN))


def is_placeholder_login_id(login_id: str | None) -> bool:
    """Return True if login_id was auto-generated as a pre-registration placeholder."""
    return bool(login_id and login_id.strip().startswith(PLACEHOLDER_ID_PREFIX))
