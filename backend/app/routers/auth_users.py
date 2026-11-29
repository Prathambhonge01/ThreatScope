from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from ..auth import (
    create_user_session_token,
    get_current_user,
    hash_password,
    rate_limit,
    record_audit,
    require_admin,
    require_analyst,
    revoke_all_user_sessions,
    revoke_session_by_jti,
    verify_password,
)
from ..config import get_settings, validate_production_configuration
from ..database import get_db
from ..models import AuditLog, DataRetentionPolicy, User, UserSession
from ..schemas import (
    AuditLogOut,
    LoginRequest,
    RetentionPolicyOut,
    RetentionPolicyUpdate,
    TokenResponse,
    UserCreate,
    UserOut,
    UserSessionOut,
    UserUpdate,
)
from ..services.retention import apply_retention_policies
from ..ws import ws_manager

router = APIRouter(tags=["Auth, Users & Audit"])


@router.get("/api/auth/capabilities")
def auth_capabilities():
    settings = get_settings()
    return {
        "enable_demo_auth": settings.ENABLE_DEMO_AUTH,
        "environment": settings.ENVIRONMENT,
        "strict_production": settings.STRICT_PRODUCTION,
        "config_issues_count": len(validate_production_configuration(settings)),
    }


@router.post(
    "/api/auth/login",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit("auth_login", max_requests=25, window_seconds=60))],
)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        record_audit(
            db,
            actor_email=payload.email,
            actor_role=user.role if user else "unknown",
            action="AUTH_LOGIN_FAILED",
            resource_type="session",
            resource_id=payload.email,
            details="Failed login attempt (invalid credentials).",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    if not user.is_active:
        record_audit(
            db,
            actor_email=user.email,
            actor_role=user.role,
            action="AUTH_LOGIN_FAILED",
            resource_type="session",
            resource_id=user.email,
            details="Failed login attempt (deactivated account).",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated. Contact your security administrator.",
        )
    if payload.expected_role and user.role != payload.expected_role:
        record_audit(
            db,
            actor_email=user.email,
            actor_role=user.role,
            action="AUTH_LOGIN_FAILED",
            resource_type="session",
            resource_id=user.email,
            details=f"Failed login attempt (role mismatch: requested {payload.expected_role}).",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role mismatch: account '{user.email}' has role '{user.role}', not '{payload.expected_role}'.",
        )
    user.last_login = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    token, jti = create_user_session_token(user, db=db, request=request, is_demo=False)
    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="AUTH_LOGIN",
        resource_type="session",
        resource_id=jti,
        details=f"Authenticated via password ({user.role} role).",
        request=request,
    )
    return TokenResponse(access_token=token, session_id=jti, is_demo=False, user=UserOut.model_validate(user))


@router.post(
    "/api/auth/register",
    response_model=TokenResponse,
    status_code=201,
    dependencies=[Depends(rate_limit("auth_register", max_requests=15, window_seconds=60))],
)
def register(payload: UserCreate, request: Request, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == payload.email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email is already registered.")
    # Least-privilege account onboarding: self-registration always starts as viewer;
    # administrators explicitly promote accounts to analyst/admin via /api/users/{id}.
    safe_role = "viewer"
    user = User(
        email=payload.email,
        full_name=payload.full_name,
        hashed_password=hash_password(payload.password),
        role=safe_role,
        department=payload.department,
        is_active=True,
        last_login=datetime.now(timezone.utc),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token, jti = create_user_session_token(user, db=db, request=request, is_demo=False)
    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="USER_REGISTER",
        resource_type="user",
        resource_id=str(user.id),
        details="Self-registered SOC account with least-privilege role 'viewer'.",
        request=request,
    )
    return TokenResponse(access_token=token, session_id=jti, is_demo=False, user=UserOut.model_validate(user))


@router.post(
    "/api/auth/demo-session",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit("auth_demo", max_requests=25, window_seconds=60))],
)
def demo_session(
    role: str = Query(default="analyst", pattern="^(admin|analyst|viewer)$"),
    request: Request = None,
    db: Session = Depends(get_db),
):
    """Issues an explicitly tagged demo JWT for lab/portfolio inspection when enabled."""
    settings = get_settings()
    if settings.STRICT_PRODUCTION or not settings.ENABLE_DEMO_AUTH:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Demo sessions are disabled in this environment.",
        )
    user = db.query(User).filter(User.role == role, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=404, detail="Demo role account not found.")
    user.last_login = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)
    token, jti = create_user_session_token(user, db=db, request=request, is_demo=True)
    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="AUTH_DEMO_SESSION",
        resource_type="session",
        resource_id=jti,
        details=f"Started isolated DEMO session ({user.role} role).",
        request=request,
    )
    return TokenResponse(access_token=token, session_id=jti, is_demo=True, user=UserOut.model_validate(user))


@router.get("/api/auth/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user


@router.get("/api/auth/session-info")
def session_info(user: User = Depends(get_current_user)):
    settings = get_settings()
    return {
        "user": UserOut.model_validate(user).model_dump(),
        "session_id": getattr(user, "_session_jti", ""),
        "is_demo": bool(getattr(user, "_is_demo", False)),
        "environment": settings.ENVIRONMENT,
        "strict_production": settings.STRICT_PRODUCTION,
    }


@router.get("/api/auth/sessions", response_model=list[UserSessionOut])
def list_my_sessions(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    current_jti = getattr(user, "_session_jti", "")
    rows = (
        db.query(UserSession)
        .filter(UserSession.user_id == user.id)
        .order_by(UserSession.created_at.desc())
        .limit(20)
        .all()
    )
    out = []
    for row in rows:
        item = UserSessionOut.model_validate(row)
        item.is_current = row.jti == current_jti
        out.append(item)
    return out


@router.post("/api/auth/logout")
async def logout(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    jti = getattr(user, "_session_jti", "")
    if jti:
        revoke_session_by_jti(db, jti)
        await ws_manager.disconnect_session(jti)
    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="AUTH_LOGOUT",
        resource_type="session",
        resource_id=jti or user.email,
        details="User logged out and server-side session was revoked.",
        request=request,
    )
    return {"status": "logged_out", "session_id": jti}


@router.post("/api/auth/logout-all")
async def logout_all(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    active_rows = (
        db.query(UserSession)
        .filter(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
        .all()
    )
    revoked_count = revoke_all_user_sessions(db, user.id)
    for row in active_rows:
        await ws_manager.disconnect_session(row.jti)
    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="AUTH_LOGOUT_ALL",
        resource_type="session",
        resource_id=str(user.id),
        details=f"Revoked all active sessions (count={revoked_count}).",
        request=request,
    )
    return {"status": "all_sessions_revoked", "revoked_count": revoked_count}


@router.post("/api/auth/sessions/{jti}/revoke")
async def revoke_specific_session(
    jti: str,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = db.query(UserSession).filter(UserSession.jti == jti).first()
    if not row:
        raise HTTPException(status_code=404, detail="Session not found.")
    if row.user_id != user.id and user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to revoke another user's session.",
        )
    revoke_session_by_jti(db, jti)
    await ws_manager.disconnect_session(jti)
    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="AUTH_SESSION_REVOKED",
        resource_type="session",
        resource_id=jti,
        details=f"Revoked session {jti} (owner_id={row.user_id}).",
        request=request,
    )
    return {"status": "revoked", "session_id": jti}


@router.get("/api/users/responders")
def list_responders(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Minimal active analyst/admin directory for alert and incident assignment."""
    rows = (
        db.query(User)
        .filter(User.is_active.is_(True), User.role.in_(["admin", "analyst"]))
        .order_by(User.full_name.asc())
        .all()
    )
    return [{"id": u.id, "full_name": u.full_name, "role": u.role} for u in rows]


@router.get("/api/users", response_model=list[UserOut])
def list_users(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    return db.query(User).order_by(User.id.asc()).all()


@router.post("/api/users", response_model=UserOut, status_code=201)
def create_user(
    payload: UserCreate,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=400, detail="User with this email already exists.")
    new_user = User(
        email=payload.email,
        full_name=payload.full_name,
        hashed_password=hash_password(payload.password),
        role=payload.role,
        department=payload.department,
        is_active=True,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    record_audit(
        db,
        actor_email=admin.email,
        actor_role=admin.role,
        action="USER_CREATE",
        resource_type="user",
        resource_id=str(new_user.id),
        details=f"Provisioned {new_user.email} with role '{new_user.role}'.",
        request=request,
    )
    return new_user


@router.patch("/api/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")

    changes: list[str] = []
    if payload.full_name is not None:
        target.full_name = payload.full_name
        changes.append(f"name={payload.full_name}")
    if payload.role is not None:
        target.role = payload.role
        changes.append(f"role={payload.role}")
    if payload.department is not None:
        target.department = payload.department
        changes.append(f"department={payload.department}")
    if payload.is_active is not None:
        target.is_active = payload.is_active
        changes.append(f"active={payload.is_active}")

    db.commit()
    db.refresh(target)

    record_audit(
        db,
        actor_email=admin.email,
        actor_role=admin.role,
        action="USER_UPDATE",
        resource_type="user",
        resource_id=str(target.id),
        details=f"Updated {target.email}: {', '.join(changes)}",
        request=request,
    )
    return target


@router.get("/api/audit-logs", response_model=list[AuditLogOut])
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    action: Optional[str] = None,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    q = db.query(AuditLog)
    if action:
        q = q.filter(AuditLog.action.ilike(f"%{action}%"))
    return q.order_by(AuditLog.created_at.desc()).limit(limit).all()


@router.get("/api/admin/retention", response_model=list[RetentionPolicyOut])
def list_retention_policies(
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    return db.query(DataRetentionPolicy).order_by(DataRetentionPolicy.resource_type.asc()).all()


@router.patch("/api/admin/retention/{resource_type}", response_model=RetentionPolicyOut)
def update_retention_policy(
    resource_type: str,
    payload: RetentionPolicyUpdate,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    policy = (
        db.query(DataRetentionPolicy)
        .filter(DataRetentionPolicy.resource_type == resource_type)
        .first()
    )
    if not policy:
        raise HTTPException(status_code=404, detail="Retention policy not found.")
    if payload.retain_days is not None:
        policy.retain_days = payload.retain_days
    if payload.is_enabled is not None:
        policy.is_enabled = payload.is_enabled
    policy.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(policy)
    record_audit(
        db,
        actor_email=admin.email,
        actor_role=admin.role,
        action="RETENTION_UPDATE",
        resource_type="retention_policy",
        resource_id=resource_type,
        details=f"Updated {resource_type} retention: days={policy.retain_days}, enabled={policy.is_enabled}.",
        request=request,
    )
    return policy


@router.post("/api/admin/retention/apply")
def run_retention_cleanup(
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    deleted = apply_retention_policies(db)
    record_audit(
        db,
        actor_email=admin.email,
        actor_role=admin.role,
        action="RETENTION_APPLY",
        resource_type="retention_policy",
        resource_id="all",
        details=f"Applied data retention cleanup: {deleted}",
        request=request,
    )
    return {"status": "applied", "deleted": deleted}
