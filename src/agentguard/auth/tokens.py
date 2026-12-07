"""JWT issuance and password hashing."""

from datetime import UTC, datetime, timedelta

import bcrypt
import jwt

from agentguard.core.config import Settings


def hash_password(password: str) -> str:
    """Hash a password using bcrypt."""
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    """Check a password against its bcrypt hash."""
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except ValueError:
        return False


def create_access_token(settings: Settings, *, subject: str, role: str, agent_scope: str = "*") -> str:
    """Create a signed access token."""
    now = datetime.now(UTC)
    payload = {"sub": subject, "role": role, "agent_scope": agent_scope, "iat": now, "exp": now + timedelta(minutes=settings.access_token_minutes)}
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(settings: Settings, token: str) -> dict[str, str]:
    """Verify JWT signature and expiry."""
    payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    return {key: str(payload[key]) for key in ("sub", "role", "agent_scope") if key in payload}
