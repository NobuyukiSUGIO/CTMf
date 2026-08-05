#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Authenticated API Gateway

Gateway that controls access to each agent using JWT authentication
Port: 8000
"""

import os

# Import common modules
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Optional

import requests
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request, Security, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from common.audit_logger import (
    get_audit_logger,
    log_permission_check,
    log_report_access,
    log_scan_execution,
    log_user_login,
)
from common.audit_models import AuditActionType, AuditResult, create_audit_entry
from common.auth import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    ROLES,
    check_permission,
    create_access_token,
    create_refresh_token,
    get_current_user,
    verify_refresh_token,
    verify_token,
)
from common.user_manager import UserManager

# FastAPI application
app = FastAPI(
    title="Security Monitoring AI Agent - API Gateway",
    description="Authenticated API Gateway using JWT authentication",
    version="1.0.0",
)

# CORS configuration (controlled by environment variables)
_cors_origins_env = os.getenv("CORS_ALLOWED_ORIGINS", "")
_environment = os.getenv("ENVIRONMENT", "development")

if _cors_origins_env:
    _cors_origins = [origin.strip() for origin in _cors_origins_env.split(",")]
elif _environment == "production":
    # Reject all origins if CORS_ALLOWED_ORIGINS is not set in production
    _cors_origins = []
    print(
        "[WARNING] CORS_ALLOWED_ORIGINS is not set in production. All CORS requests will be rejected."
    )
else:
    # Allow only localhost in development environment
    _cors_origins = [
        "http://localhost:3000",
        "http://localhost:8080",
        "http://127.0.0.1:3000",
    ]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

# Common modules
from common.constants import AGENT_URLS as _AGENT_URLS
from common.logging_config import log_console

# User manager
user_manager = UserManager()

# Agent URL definitions (key mapping for API Gateway)
AGENTS = {
    "main": _AGENT_URLS["main_agent"],
    "sa1": _AGENT_URLS["sb1_agent"],
    "sa2": _AGENT_URLS["sb2_agent"],
    "sa3": _AGENT_URLS["sb3_agent"],
    "sa4": _AGENT_URLS["sb4_agent"],
    "sa5": _AGENT_URLS["sb5_agent"],
    "sa6": _AGENT_URLS["sb6_agent"],
    "sa7": _AGENT_URLS["sb7_agent"],
    "sa8": _AGENT_URLS["sb8_agent"],
}


# Log output function
def log_info(message: str):
    log_console("api_gateway", "INFO", message)


# Login attempt rate limit
class LoginRateLimiter:
    """Limit login attempts per IP address"""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: Dict[str, list] = defaultdict(list)
        self._lock = threading.Lock()

    def is_allowed(self, key: str) -> bool:
        with self._lock:
            now = time.time()
            # Remove old entries
            self._attempts[key] = [
                t for t in self._attempts[key] if now - t < self.window_seconds
            ]
            if len(self._attempts[key]) >= self.max_attempts:
                return False
            self._attempts[key].append(now)
            return True

    def remaining(self, key: str) -> int:
        with self._lock:
            now = time.time()
            self._attempts[key] = [
                t for t in self._attempts[key] if now - t < self.window_seconds
            ]
            return max(0, self.max_attempts - len(self._attempts[key]))


login_rate_limiter = LoginRateLimiter(max_attempts=5, window_seconds=300)

# IP address-based login rate limit (up to 10 attempts per IP within 5 minutes)
ip_login_rate_limiter = LoginRateLimiter(max_attempts=10, window_seconds=300)

# Agent API rate limit (10 requests per user per minute)
agent_rate_limiter = LoginRateLimiter(max_attempts=10, window_seconds=60)


def get_verified_user(
    credentials: HTTPAuthorizationCredentials = Security(HTTPBearer()),
) -> Dict:
    """Get user with token invalidation check after password change"""
    user = verify_token(credentials)
    username = user.get("username")
    iat = user.get("iat")  # Token issuance time (UNIX timestamp)

    if username and iat:
        db_user = user_manager.get_user(username)
        if db_user and db_user.get("password_changed_at"):
            from datetime import datetime

            pwd_changed = datetime.fromisoformat(db_user["password_changed_at"])
            token_issued = datetime.utcfromtimestamp(iat)
            if token_issued < pwd_changed:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Token invalidated by password change. Please login again.",
                    headers={"WWW-Authenticate": "Bearer"},
                )

    return user


# Request models
class LoginRequest(BaseModel):
    username: str
    password: str


class CreateUserRequest(BaseModel):
    username: str
    password: str
    role: str
    email: Optional[str] = None
    full_name: Optional[str] = None


class UpdateUserRequest(BaseModel):
    role: Optional[str] = None
    email: Optional[str] = None
    full_name: Optional[str] = None
    disabled: Optional[bool] = None


class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str


class AgentRequest(BaseModel):
    prompt: str
    parameters: Optional[Dict] = None


# Response models
class RefreshRequest(BaseModel):
    refresh_token: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str
    role: str
    username: str
    expires_in: int


class UserResponse(BaseModel):
    id: int
    username: str
    role: str
    email: Optional[str]
    full_name: Optional[str]
    disabled: bool
    created_at: str
    updated_at: str
    last_login: Optional[str]


# ============================================================
# Authentication endpoints
# ============================================================


@app.post("/api/login", response_model=TokenResponse, tags=["Authentication"])
async def login(request: LoginRequest, raw_request: Request):
    """
    Login (JWT token issuance)

    Authenticate with username and password, and issue a JWT token.
    Rate limit: 5 attempts per username within 5 minutes, 10 attempts per IP within 5 minutes.
    """
    # Get client IP address (refer to X-Forwarded-For when behind a proxy)
    client_ip = raw_request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    if not client_ip:
        client_ip = raw_request.client.host if raw_request.client else "unknown"

    # IP address-based rate limit check
    if not ip_login_rate_limiter.is_allowed(client_ip):
        log_user_login(
            username=request.username,
            user_role="",
            success=False,
            ip_address=client_ip,
            error_message="IP rate limit exceeded",
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts from this IP. Please try again later.",
            headers={"Retry-After": "300"},
        )

    # Username-based rate limit check
    if not login_rate_limiter.is_allowed(request.username):
        log_user_login(
            username=request.username,
            user_role="",
            success=False,
            ip_address=client_ip,
            error_message="Username rate limit exceeded",
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please try again later.",
            headers={"Retry-After": "300"},
        )

    # User authentication
    user = user_manager.authenticate_user(request.username, request.password)

    if not user:
        log_info(f"Login failed: {request.username}")

        # Audit log: login failure
        log_user_login(
            username=request.username,
            user_role="",
            success=False,
            error_message="Incorrect username or password",
        )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # JWT token generation (access token: 1 hour, refresh token: 24 hours)
    token_data = {"sub": user["username"], "role": user["role"]}
    access_token = create_access_token(
        data=token_data,
        expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
    )
    refresh_token = create_refresh_token(data=token_data)

    log_info(f"Login successful: {request.username} (role: {user['role']})")

    # Audit log: login success
    log_user_login(username=user["username"], user_role=user["role"], success=True)

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "role": user["role"],
        "username": user["username"],
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    }


@app.post("/api/refresh", response_model=TokenResponse, tags=["Authentication"])
async def refresh_access_token(request: RefreshRequest):
    """
    Obtain a new access token using a refresh token

    Verify the refresh token and issue a new access token and refresh token.
    """
    payload = verify_refresh_token(request.refresh_token)

    # Check if user is still active
    db_user = user_manager.get_user(payload["username"])
    if not db_user or db_user.get("disabled"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User is disabled or not found",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token_data = {"sub": payload["username"], "role": payload["role"]}
    new_access_token = create_access_token(
        data=token_data,
        expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
    )
    new_refresh_token = create_refresh_token(data=token_data)

    return {
        "access_token": new_access_token,
        "refresh_token": new_refresh_token,
        "token_type": "bearer",
        "role": payload["role"],
        "username": payload["username"],
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    }


@app.get("/api/me", tags=["Authentication"])
async def get_current_user_info(user: Dict = Depends(get_verified_user)):
    """
    Get current user information

    Retrieve current user information from the JWT token.
    """
    return user


# ============================================================
# User management endpoints (admin only)
# ============================================================


@app.get("/api/users", response_model=List[UserResponse], tags=["User Management"])
async def list_users(user: Dict = Depends(get_verified_user)):
    """
    Get user list (admin only)
    """
    if user["role"] != "admin":
        # Audit log: permission denied
        log_permission_check(
            username=user["username"],
            user_role=user["role"],
            action="list_users",
            allowed=False,
        )

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin permission required"
        )

    # Audit log: permission check passed
    log_permission_check(
        username=user["username"],
        user_role=user["role"],
        action="list_users",
        allowed=True,
    )

    users = user_manager.list_users()
    return users


@app.post("/api/users", response_model=UserResponse, tags=["User Management"])
async def create_user(
    request: CreateUserRequest, user: Dict = Depends(get_verified_user)
):
    """
    Create a user (admin only)
    """
    if user["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin permission required"
        )

    try:
        new_user = user_manager.create_user(
            username=request.username,
            password=request.password,
            role=request.role,
            email=request.email,
            full_name=request.full_name,
        )

        log_info(
            f"User created: {request.username} (role: {request.role}) by {user['username']}"
        )

        return {
            **new_user,
            "disabled": False,
            "updated_at": new_user["created_at"],
            "last_login": None,
        }

    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@app.put("/api/users/{username}", tags=["User Management"])
async def update_user(
    username: str, request: UpdateUserRequest, user: Dict = Depends(get_verified_user)
):
    """
    Update user information (admin only)
    """
    if user["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin permission required"
        )

    try:
        success = user_manager.update_user(
            username=username,
            role=request.role,
            email=request.email,
            full_name=request.full_name,
            disabled=request.disabled,
        )

        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User '{username}' not found",
            )

        log_info(f"User updated: {username} by {user['username']}")

        return {"message": f"User '{username}' updated successfully"}

    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@app.delete("/api/users/{username}", tags=["User Management"])
async def delete_user(username: str, user: Dict = Depends(get_verified_user)):
    """
    Delete a user (admin only)
    """
    if user["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin permission required"
        )

    try:
        success = user_manager.delete_user(username)

        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User '{username}' not found",
            )

        log_info(f"User deleted: {username} by {user['username']}")

        return {"message": f"User '{username}' deleted successfully"}

    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@app.post("/api/users/change-password", tags=["User Management"])
async def change_password(
    request: ChangePasswordRequest, user: Dict = Depends(get_verified_user)
):
    """
    Change password
    """
    try:
        success = user_manager.change_password(
            username=user["username"],
            old_password=request.old_password,
            new_password=request.new_password,
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    if not success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Incorrect old password"
        )

    log_info(f"Password changed: {user['username']}")

    return {"message": "Password changed successfully"}


# ============================================================
# Agent proxy endpoints
# ============================================================


@app.post("/api/agent/{agent_name}", tags=["Agent"])
async def call_agent(
    agent_name: str, request: AgentRequest, user: Dict = Depends(get_verified_user)
):
    """
    Call an agent (authentication required)

    Only authenticated users can access agents.
    Permission check:
    - viewer: read-only (can only access SA1, SA6)
    - operator: can execute scans (can also access SA2, SA4)
    - admin: can access all agents
    """
    # Rate limit check (10 requests per user per minute)
    rate_key = f"agent:{user['username']}"
    if not agent_rate_limiter.is_allowed(rate_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many agent requests. Please try again later.",
            headers={"Retry-After": "60"},
        )

    # Check agent existence
    if agent_name not in AGENTS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent '{agent_name}' not found. Available agents: {list(AGENTS.keys())}",
        )

    # Permission check
    role = user["role"]

    # viewer: read-only (SA1, SA6 only)
    if role == "viewer" and agent_name not in ["sa1", "sa5", "sa6"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role 'viewer' cannot access agent '{agent_name}'. Allowed agents: sa1, sa5, sa6",
        )

    # operator: can execute scans (can also access SA2, SA4, SA8)
    if role == "operator" and agent_name not in [
        "sa1",
        "sa2",
        "sa4",
        "sa5",
        "sa6",
        "sa8",
    ]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role 'operator' cannot access agent '{agent_name}'. Allowed agents: sa1, sa2, sa4, sa5, sa6, sa8",
        )

    # Forward request to agent (A2A protocol compliant)
    agent_url = AGENTS[agent_name]

    try:
        # Call agent via A2A protocol
        a2a_payload = {
            "jsonrpc": "2.0",
            "method": "message/send",
            "id": f"gw-{int(time.time())}",
            "params": {
                "message": {
                    "role": "user",
                    "parts": [{"kind": "text", "text": request.prompt}],
                }
            },
        }

        response = requests.post(
            agent_url,
            json=a2a_payload,
            timeout=600,
        )
        response.raise_for_status()

        log_info(f"Agent called: {agent_name} by {user['username']} (role: {role})")

        return {
            "agent": agent_name,
            "user": user["username"],
            "role": role,
            "status": "success",
            "response": response.json(),
        }

    except requests.RequestException as e:
        log_info(f"Agent call failed: {agent_name} - {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Agent '{agent_name}' is not available: {str(e)}",
        )


# ============================================================
# System information endpoints
# ============================================================


@app.get("/api/health", tags=["System"])
async def health_check():
    """Simple health check (no authentication required, does not expose internal information)"""
    return {
        "status": "ok",
        "service": "API Gateway",
        "version": "1.0.0",
    }


@app.get("/api/health/detail", tags=["System"])
async def health_check_detail(user: Dict = Depends(get_verified_user)):
    """Detailed health check (admin only: checks DB connection, disk space, agent responsiveness)"""
    if user["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin permission required"
        )

    import shutil

    health = {
        "status": "healthy",
        "service": "API Gateway",
        "version": "1.0.0",
        "checks": {},
    }

    # DB connection check
    try:
        import sqlite3

        db_path = user_manager.db_path
        with sqlite3.connect(db_path, timeout=5) as conn:
            conn.execute("SELECT 1")
        health["checks"]["database"] = "ok"
    except Exception as e:
        health["checks"]["database"] = f"error: {e}"
        health["status"] = "degraded"

    # Disk space check
    try:
        disk_usage = shutil.disk_usage(".")
        free_gb = disk_usage.free / (1024**3)
        health["checks"]["disk_free_gb"] = round(free_gb, 2)
        if free_gb < 1.0:
            health["status"] = "degraded"
            health["checks"]["disk_warning"] = "Less than 1GB free"
    except Exception:
        health["checks"]["disk_free_gb"] = "unknown"

    # Agent response check
    agent_status = {}
    for name, url in AGENTS.items():
        try:
            resp = requests.get(f"{url}/.well-known/agent-card.json", timeout=3)
            agent_status[name] = "online" if resp.status_code == 200 else "offline"
        except requests.RequestException:
            agent_status[name] = "offline"
    health["checks"]["agents"] = agent_status

    offline_count = sum(1 for s in agent_status.values() if s == "offline")
    if offline_count > 0:
        health["status"] = "degraded"

    return health


@app.get("/api/metrics", tags=["System"])
async def get_metrics(user: Dict = Depends(get_verified_user)):
    """Get system metrics (admin only)"""
    if user["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin permission required"
        )

    metrics = {
        "timestamp": datetime.now().isoformat(),
    }

    # Get statistics from audit logs
    try:
        audit_logger = get_audit_logger()
        stats = audit_logger.get_statistics()

        # Scan count
        scan_count = stats.get("action_counts", {}).get("SCAN_EXECUTE", 0)
        vuln_scan_count = stats.get("action_counts", {}).get("VULN_SCAN_EXECUTE", 0)
        metrics["scan_count"] = scan_count
        metrics["vuln_scan_count"] = vuln_scan_count
        metrics["total_audit_logs"] = stats.get("total_logs", 0)
        metrics["result_counts"] = stats.get("result_counts", {})
    except Exception as e:
        metrics["audit_error"] = str(e)

    # Agent status
    agent_status = {}
    for name, url in AGENTS.items():
        try:
            resp = requests.get(f"{url}/.well-known/agent-card.json", timeout=3)
            agent_status[name] = "online" if resp.status_code == 200 else "offline"
        except requests.RequestException:
            agent_status[name] = "offline"
    metrics["agent_status"] = agent_status

    return metrics


@app.get("/api/roles", tags=["System"])
async def get_roles(user: Dict = Depends(get_verified_user)):
    """Get list of roles"""
    return ROLES


@app.get("/api/agents", tags=["System"])
async def list_agents(user: Dict = Depends(get_verified_user)):
    """Get list of agents"""
    agents_info = []

    for name, url in AGENTS.items():
        try:
            response = requests.get(f"{url}/.well-known/agent-card.json", timeout=5)
            if response.status_code == 200:
                info = response.json()
                agents_info.append(
                    {
                        "name": name,
                        "url": url,
                        "status": "online",
                        "description": info.get("description", ""),
                    }
                )
            else:
                agents_info.append(
                    {"name": name, "url": url, "status": "offline", "description": ""}
                )
        except requests.RequestException:
            agents_info.append(
                {"name": name, "url": url, "status": "offline", "description": ""}
            )

    return {"agents": agents_info, "user_role": user["role"]}


# ============================================================
# Audit log endpoints (admin only)
# ============================================================


@app.get("/api/audit-logs", tags=["Audit Logs"])
async def get_audit_logs(
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    username: Optional[str] = None,
    action_type: Optional[str] = None,
    result: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    user: Dict = Depends(get_verified_user),
):
    """
    Get audit logs (admin only)

    Parameters:
    - start_date: Start datetime (ISO 8601 format)
    - end_date: End datetime (ISO 8601 format)
    - username: Filter by username
    - action_type: Filter by action type
    - result: Filter by result
    - limit: Number of records to retrieve (default: 100)
    - offset: Offset (default: 0)
    """
    # Admin permission check
    if user["role"] != "admin":
        # Audit log: permission denied
        log_permission_check(
            username=user["username"],
            user_role=user["role"],
            action="view_audit_logs",
            allowed=False,
        )

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin permission required"
        )

    # Audit log: audit log viewing
    audit_logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=AuditActionType.AUDIT_LOG_VIEW,
        result=AuditResult.SUCCESS,
        username=user["username"],
        user_role=user["role"],
        details={
            "start_date": start_date,
            "end_date": end_date,
            "username_filter": username,
            "action_type_filter": action_type,
        },
    )
    audit_logger.log(entry)

    # Search audit logs
    logs = audit_logger.search(
        start_date=start_date,
        end_date=end_date,
        username=username,
        action_type=action_type,
        result=result,
        limit=limit,
        offset=offset,
    )

    return {"logs": logs, "count": len(logs), "limit": limit, "offset": offset}


@app.get("/api/audit-logs/statistics", tags=["Audit Logs"])
async def get_audit_statistics(
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    user: Dict = Depends(get_verified_user),
):
    """
    Get audit log statistics (admin only)

    Parameters:
    - start_date: Start datetime (ISO 8601 format)
    - end_date: End datetime (ISO 8601 format)
    """
    # Admin permission check
    if user["role"] != "admin":
        log_permission_check(
            username=user["username"],
            user_role=user["role"],
            action="view_audit_statistics",
            allowed=False,
        )

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin permission required"
        )

    # Get statistics
    audit_logger = get_audit_logger()
    statistics = audit_logger.get_statistics(start_date=start_date, end_date=end_date)

    return statistics


@app.get("/api/audit-logs/export", tags=["Audit Logs"])
async def export_audit_logs(
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    user: Dict = Depends(get_verified_user),
):
    """
    Export audit logs in CSV format (admin only)

    Parameters:
    - start_date: Start datetime (ISO 8601 format)
    - end_date: End datetime (ISO 8601 format)
    """
    # Admin permission check
    if user["role"] != "admin":
        log_permission_check(
            username=user["username"],
            user_role=user["role"],
            action="export_audit_logs",
            allowed=False,
        )

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin permission required"
        )

    # Audit log: export
    audit_logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=AuditActionType.AUDIT_LOG_EXPORT,
        result=AuditResult.SUCCESS,
        username=user["username"],
        user_role=user["role"],
        details={"start_date": start_date, "end_date": end_date},
    )
    audit_logger.log(entry)

    # Export
    import tempfile

    from fastapi.responses import FileResponse
    from starlette.background import BackgroundTask

    temp_file = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".csv")
    temp_path = temp_file.name
    temp_file.close()
    audit_logger.export_to_csv(temp_path, start_date=start_date, end_date=end_date)

    return FileResponse(
        temp_path,
        media_type="text/csv",
        filename=f"audit_logs_{start_date or 'all'}_{end_date or 'now'}.csv",
        background=BackgroundTask(os.remove, temp_path),
    )


# ============================================================
# Main function
# ============================================================

if __name__ == "__main__":
    # Bind to loopback by default so that a development run does not expose the
    # gateway on every interface. Containerised deployments must reach it from
    # outside the container, so docker-compose.yml sets API_GATEWAY_HOST=0.0.0.0
    # explicitly and publishes the port.
    host = os.environ.get("API_GATEWAY_HOST", "127.0.0.1")
    port = int(os.environ.get("API_GATEWAY_PORT", "8000"))

    log_info(f"Starting API Gateway... (host: {host}, port: {port})")
    log_info(f"Swagger UI: http://localhost:{port}/docs")
    log_info(f"ReDoc: http://localhost:{port}/redoc")

    uvicorn.run(app, host=host, port=port, log_level="info")
