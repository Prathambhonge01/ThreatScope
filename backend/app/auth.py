import hashlib
import hmac
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from .config import get_settings
from .database import get_db
from .models import AuditLog, User, UserSession

bearer_scheme = HTTPBearer(auto_error=False)
argon2_hasher = PasswordHasher()

# Bounded sliding-window rate limiter buckets (in-memory per process)
_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)
_MAX_RATE_BUCKET_KEYS = 4096


def _extract_client_ip(request: Optional[Request]) -> str:
    if not request:
        return "unknown"
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    return request.client.host if request.client else "unknown"


def _as_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def rate_limit(key_prefix: str, max_requests: int = 20, window_seconds: int = 60):
    """FastAPI dependency enforcing sliding-window rate limits per client IP."""
    def _checker(request: Request):
        client_ip = _extract_client_ip(request)
        bucket_key = f"{key_prefix}:{client_ip}"
        now = time.time()

        if len(_RATE_BUCKETS) >= _MAX_RATE_BUCKET_KEYS and bucket_key not in _RATE_BUCKETS:
            stale_keys = [
                k for k, dq in _RATE_BUCKETS.items()
                if not dq or (now - dq[-1]) > window_seconds
            ]
            for k in stale_keys[:1024]:
                _RATE_BUCKETS.pop(k, None)

        q = _RATE_BUCKETS[bucket_key]
        while q and now - q[0] > window_seconds:
            q.popleft()
        if len(q) >= max_requests:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded for {key_prefix}. Please retry in {window_seconds}s.",
            )
        q.append(now)
    return _checker


def hash_password(password: str) -> str:
    return argon2_hasher.hash(password)


def verify_password(password: str, stored_hash: str) -> bool:
    if stored_hash.startswith("$argon2"):
        try:
            return argon2_hasher.verify(stored_hash, password)
        except VerifyMismatchError:
            return False
        except Exception:
            return False
    # Backward compatibility with pbkdf2_sha256 hashes from initial seed
    try:
        scheme, salt, expected_hex = stored_hash.split("$", 2)
        if scheme != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def create_user_session_token(
    user: User,
    db: Optional[Session] = None,
    request: Optional[Request] = None,
    *,
    is_demo: bool = False,
) -> tuple[str, str]:
    """Issue a signed JWT with unique jti and persist a revocable UserSession row."""
    cfg = get_settings()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=cfg.ACCESS_TOKEN_EXPIRE_MINUTES)
    jti = uuid.uuid4().hex
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "jti": jti,
        "is_demo": bool(is_demo),
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, cfg.JWT_SECRET, algorithm=cfg.JWT_ALGORITHM)

    if db is not None:
        ua = (request.headers.get("user-agent", "") if request else "")[:255]
        session_row = UserSession(
            jti=jti,
            user_id=user.id,
            role=user.role,
            ip_address=_extract_client_ip(request),
            user_agent=ua,
            is_demo=bool(is_demo),
            expires_at=expires_at,
            created_at=now,
        )
        db.add(session_row)
        db.commit()

    return token, jti


def create_access_token(
    user: User,
    db: Optional[Session] = None,
    request: Optional[Request] = None,
    *,
    is_demo: bool = False,
) -> str:
    token, _ = create_user_session_token(user, db=db, request=request, is_demo=is_demo)
    return token


def decode_access_token(token: str) -> Optional[dict[str, Any]]:
    if not token:
        return None
    cfg = get_settings()
    try:
        return jwt.decode(
            token,
            cfg.JWT_SECRET,
            algorithms=[cfg.JWT_ALGORITHM],
        )
    except Exception:
        return None


def _resolve_active_user_from_payload(payload: dict[str, Any], db: Session) -> Optional[User]:
    try:
        user_id = int(payload.get("sub", 0))
    except (TypeError, ValueError):
        return None

    jti = payload.get("jti")
    if jti:
        session_row = db.query(UserSession).filter(UserSession.jti == str(jti)).first()
        if session_row is not None:
            if session_row.revoked_at is not None:
                return None
            exp = _as_utc(session_row.expires_at)
            if exp is not None and exp <= datetime.now(timezone.utc):
                return None

    user = db.query(User).filter(User.id == user_id, User.is_active.is_(True)).first()
    if user is not None:
        setattr(user, "_session_jti", str(jti) if jti else "")
        setattr(user, "_is_demo", bool(payload.get("is_demo", False)))
    return user


def revoke_session_by_jti(db: Session, jti: str) -> Optional[UserSession]:
    if not jti:
        return None
    row = db.query(UserSession).filter(UserSession.jti == jti).first()
    if row and row.revoked_at is None:
        row.revoked_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(row)
    return row


def revoke_all_user_sessions(db: Session, user_id: int) -> int:
    now = datetime.now(timezone.utc)
    rows = (
        db.query(UserSession)
        .filter(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .all()
    )
    for row in rows:
        row.revoked_at = now
    if rows:
        db.commit()
    return len(rows)


def authenticate_ws_token(token: Optional[str], db: Session) -> Optional[User]:
    """Validates a WebSocket bearer token against active users and non-revoked sessions."""
    if not token:
        return None
    payload = decode_access_token(token)
    if not payload:
        return None
    return _resolve_active_user_from_payload(payload, db)


def get_optional_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Optional[User]:
    if not credentials:
        return None
    payload = decode_access_token(credentials.credentials)
    if not payload:
        return None
    return _resolve_active_user_from_payload(payload, db)


def get_current_user(user: Optional[User] = Depends(get_optional_user)) -> User:
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please sign in.",
        )
    return user


def require_analyst(user: User = Depends(get_current_user)) -> User:
    if user.role not in ("admin", "analyst"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analyst or Admin privileges required for this action.",
        )
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required for this action.",
        )
    return user


def record_audit(
    db: Session,
    actor_email: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str = "",
    details: str = "",
    request: Optional[Request] = None,
) -> AuditLog:
    ip = _extract_client_ip(request) if request else "127.0.0.1"
    entry = AuditLog(
        actor_email=actor_email,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        details=details,
        ip_address=ip,
    )
    db.add(entry)
    db.commit()
    return entry
