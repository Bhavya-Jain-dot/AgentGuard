"""Authentication and authorization dependency helpers."""

from typing import Any

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from agentguard.core.config import Settings, get_settings

bearer = HTTPBearer(auto_error=False)


def current_principal(credentials: HTTPAuthorizationCredentials | None = Depends(bearer), settings: Settings = Depends(get_settings)) -> dict[str, str]:
    """Decode bearer JWT; local development permits a clearly scoped demo admin."""
    if credentials is None:
        if settings.environment == "development":
            return {"sub": "local-admin", "role": "admin", "agent_scope": "*"}
        raise HTTPException(401, detail={"code": "authentication_required", "message": "Bearer token required"}, headers={"WWW-Authenticate": "Bearer"})
    try:
        payload: dict[str, Any] = jwt.decode(credentials.credentials, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
        return {"sub": str(payload["sub"]), "role": str(payload["role"]), "agent_scope": str(payload.get("agent_scope", "*"))}
    except (jwt.InvalidTokenError, KeyError):
        raise HTTPException(401, detail={"code": "invalid_token", "message": "Token is invalid or expired"}) from None


def require_roles(*roles: str):
    """Build dependency restricting endpoint access to named roles."""
    def check(principal: dict[str, str] = Depends(current_principal)) -> dict[str, str]:
        if principal["role"] not in roles:
            raise HTTPException(403, detail={"code": "forbidden", "message": "Role is not permitted"})
        return principal
    return check
