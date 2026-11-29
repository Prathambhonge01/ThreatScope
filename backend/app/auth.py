import hashlib
import hmac
import time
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
from .models import AuditLog, User

settings = get_settings()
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


def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


def decode_access_token(token: str) -> Optional[dict[str, Any]]:
    if not token:
        return None
    try:
        return jwt.decode(
            token,
            settings.JWT_SECRET,
            algorithms=[settings.JWT_ALGORITHM],
        )
    except Exception:
        return None


def authenticate_ws_token(token: Optional[str], db: Session) -> Optional[User]:
    """Validates a WebSocket bearer token against active users."""
    if not token:
        return None
    payload = decode_access_token(token)
    if not payload:
        return None
    try:
        user_id = int(payload.get("sub", 0))
    except (TypeError, ValueError):
        return None
    return db.query(User).filter(User.id == user_id, User.is_active.is_(True)).first()


def get_optional_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Optional[User]:
    if not credentials:
        return None
    payload = decode_access_token(credentials.credentials)
    if not payload:
        return None
    try:
        user_id = int(payload.get("sub", 0))
    except (TypeError, ValueError):
        return None
    return db.query(User).filter(User.id == user_id, User.is_active.is_(True)).first()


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
