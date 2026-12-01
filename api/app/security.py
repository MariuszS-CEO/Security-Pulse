"""Authentication primitives and the role-based access control (RBAC) matrix.

bcrypt password hashes plus opaque, revocable bearer tokens (only a SHA-256 digest is stored).
Enterprise SSO (OIDC / Entra ID) is on the roadmap; see docs/security.md.
"""

import hashlib
import secrets
from enum import StrEnum

import bcrypt

from app.config import get_settings

TOKEN_PREFIX = "sp_"  # noqa: S105 - public prefix so leaked tokens are easy for secret scanners to detect


class Permission(StrEnum):
    VIEW_BOARD = "board:view"  # board summary, board pack, executive overview
    VIEW_DETAIL = "detail:view"  # registers, operational dashboards, BI datasets
    UPDATE_RECORDS = "records:update"  # incidents, risks, vendors, controls
    EXPORT_REPORTS = "reports:export"
    VIEW_AUDIT_LOG = "audit_log:view"
    MANAGE_TOKENS = "tokens:manage"


ROLE_PERMISSIONS: dict[str, frozenset[Permission]] = {
    "admin": frozenset(Permission),
    "security_lead": frozenset(
        {
            Permission.VIEW_BOARD,
            Permission.VIEW_DETAIL,
            Permission.UPDATE_RECORDS,
            Permission.EXPORT_REPORTS,
            Permission.VIEW_AUDIT_LOG,
        }
    ),
    "analyst": frozenset({Permission.VIEW_BOARD, Permission.VIEW_DETAIL, Permission.UPDATE_RECORDS}),
    "executive": frozenset({Permission.VIEW_BOARD, Permission.VIEW_DETAIL, Permission.EXPORT_REPORTS}),
    # Board members see aggregated, board-level material only: no registers or raw incident detail.
    "board_member": frozenset({Permission.VIEW_BOARD, Permission.EXPORT_REPORTS}),
}

ROLES = tuple(ROLE_PERMISSIONS)


def has_permission(role: str, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


def hash_password(password: str) -> str:
    rounds = get_settings().bcrypt_rounds
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=rounds)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except ValueError:
        return False


_DUMMY_HASH: dict[int, str] = {}


def burn_password_check(password: str) -> None:
    """Spend the same bcrypt work as a real check so unknown accounts are not distinguishable by timing."""
    rounds = get_settings().bcrypt_rounds
    if rounds not in _DUMMY_HASH:
        _DUMMY_HASH[rounds] = bcrypt.hashpw(b"timing-equalizer", bcrypt.gensalt(rounds=rounds)).decode(
            "ascii"
        )
    verify_password(password, _DUMMY_HASH[rounds])


def new_token() -> tuple[str, str]:
    """Return ``(token, sha256_hex)``. Only the digest is persisted."""
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    return token, digest_token(token)


def digest_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
