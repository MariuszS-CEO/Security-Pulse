"""Login, logout, current user and long-lived integration tokens (Power BI, Grafana, scripts)."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select

from app.config import get_settings
from app.deps import CurrentPrincipal, DbSession, Principal, as_utc, record_audit, require
from app.models import ApiToken, Tenant, User
from app.schemas import LoginRequest, LoginResponse, MeResponse, TokenRequest, TokenResponse, UserOut
from app.security import ROLE_PERMISSIONS, Permission, burn_password_check, new_token, verify_password

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
_BAD_LOGIN = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid tenant, email or password")


def _permissions(role: str) -> list[str]:
    return sorted(p.value for p in ROLE_PERMISSIONS.get(role, frozenset()))


@router.post("/login", response_model=LoginResponse)
def login(body: LoginRequest, request: Request, db: DbSession) -> LoginResponse:
    settings = get_settings()
    now = datetime.now(UTC)
    tenant = db.scalar(select(Tenant).where(Tenant.slug == body.tenant.lower()))
    user = (
        db.scalar(select(User).where(User.tenant_id == tenant.id, User.email == body.email.lower()))
        if tenant
        else None
    )
    ip = request.client.host if request.client else None
    if tenant is None or user is None or not user.is_active:
        burn_password_check(body.password)
        raise _BAD_LOGIN
    if user.locked_until and as_utc(user.locked_until) > now:
        burn_password_check(body.password)
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Account temporarily locked; try again later")
    if not verify_password(body.password, user.password_hash):
        user.failed_logins += 1
        if user.failed_logins >= settings.login_max_failures:
            user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
            user.failed_logins = 0
        record_audit(
            db,
            None,
            "auth.login_failed",
            "user",
            str(user.id),
            tenant_id=tenant.id,
            user_id=user.id,
            ip_address=ip,
        )
        db.commit()
        raise _BAD_LOGIN
    user.failed_logins = 0
    user.locked_until = None
    token, digest = new_token()
    expires = now + timedelta(hours=settings.token_ttl_hours)
    db.add(ApiToken(tenant_id=tenant.id, user_id=user.id, token_hash=digest, expires_at=expires))
    record_audit(
        db, None, "auth.login", "user", str(user.id), tenant_id=tenant.id, user_id=user.id, ip_address=ip
    )
    db.commit()
    return LoginResponse(
        access_token=token,
        expires_at=expires,
        user=UserOut.model_validate(user),
        tenant_name=tenant.name,
        is_sample=tenant.is_sample,
        permissions=_permissions(user.role),
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(principal: CurrentPrincipal, db: DbSession) -> None:
    token = db.get(ApiToken, principal.token_id)
    if token is not None:
        token.revoked_at = datetime.now(UTC)
    record_audit(db, principal, "auth.logout", "user", str(principal.user.id))
    db.commit()


@router.get("/me", response_model=MeResponse)
def me(principal: CurrentPrincipal) -> MeResponse:
    return MeResponse(
        user=UserOut.model_validate(principal.user),
        tenant_name=principal.tenant.name,
        is_sample=principal.tenant.is_sample,
        permissions=_permissions(principal.role),
    )


@router.post("/tokens", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def issue_integration_token(
    body: TokenRequest, db: DbSession, principal: Principal = Depends(require(Permission.MANAGE_TOKENS))
) -> TokenResponse:
    """Admin-only: issue a long-lived token for a (usually read-only) user, e.g. a Power BI service account.

    The token inherits that user's role, so issue it for an ``executive`` account to keep BI read-only.
    The plaintext token is returned once and never stored.
    """
    user = db.scalar(
        select(User).where(User.tenant_id == principal.tenant_id, User.email == body.email.lower())
    )
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    token, digest = new_token()
    expires = datetime.now(UTC) + timedelta(days=body.days)
    db.add(
        ApiToken(
            tenant_id=principal.tenant_id,
            user_id=user.id,
            token_hash=digest,
            label=body.label,
            expires_at=expires,
        )
    )
    record_audit(
        db, principal, "token.issued", "user", str(user.id), {"label": body.label, "days": body.days}
    )
    db.commit()
    return TokenResponse(token=token, label=body.label, expires_at=expires)
