#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Authentication and Authorization

Implements JWT (JSON Web Token) based authentication and Role-Based Access Control (RBAC)
"""

import os
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from fastapi import HTTPException, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from passlib.context import CryptContext

# Password hashing context
# Using argon2 (newer and more secure than bcrypt)
pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")

# JWT configuration
_env_secret = os.getenv("JWT_SECRET_KEY", "")
ENVIRONMENT = os.getenv("ENVIRONMENT", "development")

if not _env_secret and ENVIRONMENT == "production":
    raise RuntimeError(
        "JWT_SECRET_KEY environment variable is not set. "
        "It must be set in production: export JWT_SECRET_KEY=$(openssl rand -hex 32)"
    )

# Allow default value only in development environment (warning displayed at startup)
if not _env_secret:
    import secrets

    _env_secret = secrets.token_hex(32)
    print(
        "[WARNING] JWT_SECRET_KEY is not set. A temporary secret key has been auto-generated."
    )
    print(
        "[WARNING] Tokens will be invalidated on restart. Please set JWT_SECRET_KEY in .env."
    )

SECRET_KEY = _env_secret
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60  # 1 hour (shortened: SEC-03)
REFRESH_TOKEN_EXPIRE_MINUTES = 60 * 24  # 24 hours

# --- JWT Payload Schema ---
# Access token:
#   { "sub": "<username>", "role": "<admin|operator|viewer>",
#     "iat": <issued_at(unix)>, "exp": <expiration(unix)> }
# Refresh token:
#   { "sub": "<username>", "type": "refresh",
#     "iat": <issued_at(unix)>, "exp": <expiration(unix)> }
# Signing algorithm: HS256, Secret key: JWT_SECRET_KEY environment variable

# HTTP Bearer security scheme
security = HTTPBearer()

# Role definitions
ROLES = {
    "admin": {
        "name": "Administrator",
        "permissions": ["scan", "view", "manage_users", "configure"],
        "description": "Administrator with full permissions",
    },
    "operator": {
        "name": "Operator",
        "permissions": ["scan", "view"],
        "description": "Can execute scans and view results",
    },
    "viewer": {
        "name": "Viewer",
        "permissions": ["view"],
        "description": "View only access",
    },
}


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a password

    Args:
        plain_password: Plaintext password
        hashed_password: Hashed password

    Returns:
        True if the password matches
    """
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    """
    Hash a password

    Args:
        password: Plaintext password

    Returns:
        Hashed password
    """
    return pwd_context.hash(password)


def create_access_token(data: Dict, expires_delta: Optional[timedelta] = None) -> str:
    """
    Generate a JWT access token

    Args:
        data: Data to include in the token (username, role, etc.)
        expires_delta: Token expiration period (default: 1 hour)

    Returns:
        JWT token string
    """
    to_encode = data.copy()

    now = datetime.utcnow()
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode.update({"exp": expire, "iat": now})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

    return encoded_jwt


def create_refresh_token(data: Dict) -> str:
    """Generate a refresh token

    Args:
        data: Data to include in the token (username, etc.)

    Returns:
        Refresh token string
    """
    to_encode = data.copy()
    now = datetime.utcnow()
    expire = now + timedelta(minutes=REFRESH_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire, "iat": now, "type": "refresh"})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def verify_refresh_token(token: str) -> Dict:
    """Verify a refresh token

    Args:
        token: Refresh token string

    Returns:
        Token payload

    Raises:
        HTTPException: If the token is invalid
    """
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("type") != "refresh":
            raise HTTPException(
                status_code=401,
                detail="Invalid token type: expected refresh token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        username = payload.get("sub")
        role = payload.get("role")
        if username is None or role is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid refresh token: missing username or role",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return {"username": username, "role": role}
    except JWTError as e:
        raise HTTPException(
            status_code=401,
            detail=f"Invalid refresh token: {str(e)}",
            headers={"WWW-Authenticate": "Bearer"},
        )


def verify_token(
    credentials: HTTPAuthorizationCredentials = Security(security),
) -> Dict:
    """
    Verify a JWT token

    Args:
        credentials: HTTP Bearer authentication credentials

    Returns:
        Token payload (username, role, etc.)

    Raises:
        HTTPException: If the token is invalid
    """
    try:
        payload = jwt.decode(
            credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM]
        )
        username = payload.get("sub")
        role = payload.get("role")

        if username is None or role is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid token: missing username or role",
                headers={"WWW-Authenticate": "Bearer"},
            )

        return {
            "username": username,
            "role": role,
            "exp": payload.get("exp"),
            "iat": payload.get("iat"),
        }

    except JWTError as e:
        raise HTTPException(
            status_code=401,
            detail=f"Invalid token: {str(e)}",
            headers={"WWW-Authenticate": "Bearer"},
        )


def check_permission(user: Dict, required_permission: str) -> bool:
    """
    Check if a user has the specified permission

    Args:
        user: User information (return value of verify_token)
        required_permission: Required permission (scan, view, manage_users, configure)

    Returns:
        True if the user has the permission
    """
    role = user.get("role")

    if role not in ROLES:
        return False

    return required_permission in ROLES[role]["permissions"]


def require_permission(required_permission: str):
    """
    Decorator that requires a specific permission

    Args:
        required_permission: Required permission

    Returns:
        Decorator function

    Usage:
        @app.get("/api/scan")
        @require_permission("scan")
        async def scan_endpoint(user: Dict = Depends(verify_token)):
            # User is already verified
            pass
    """

    def decorator(func):
        async def wrapper(user: Dict = Security(verify_token), *args, **kwargs):
            if not check_permission(user, required_permission):
                raise HTTPException(
                    status_code=403,
                    detail=f"Permission denied: '{required_permission}' permission required. Your role: {user.get('role')}",
                )

            return await func(user=user, *args, **kwargs)

        return wrapper

    return decorator


def require_roles(allowed_roles: List[str]):
    """
    Decorator that requires one of the specified roles

    Args:
        allowed_roles: List of allowed roles (e.g., ["admin", "operator"])

    Returns:
        Decorator function

    Usage:
        @app.post("/api/scan")
        @require_roles(["admin", "operator"])
        async def scan_endpoint(user: Dict = Depends(verify_token)):
            # User is already verified
            pass
    """

    def decorator(func):
        async def wrapper(user: Dict = Security(verify_token), *args, **kwargs):
            if user.get("role") not in allowed_roles:
                raise HTTPException(
                    status_code=403,
                    detail=f"Access denied: role '{user.get('role')}' is not allowed. Required roles: {allowed_roles}",
                )

            return await func(user=user, *args, **kwargs)

        return wrapper

    return decorator


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Security(security),
) -> Dict:
    """
    Get current user information (FastAPI dependency function)

    Args:
        credentials: HTTP Bearer authentication credentials

    Returns:
        User information

    Usage:
        from fastapi import Depends

        @app.get("/api/me")
        async def get_me(user: Dict = Depends(get_current_user)):
            return user
    """
    return verify_token(credentials)
