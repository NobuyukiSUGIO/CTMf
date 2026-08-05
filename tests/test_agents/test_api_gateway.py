"""
Unit tests for api_gateway.py (Authenticated API Gateway)

Test targets:
- POST /api/login: User authentication and JWT token issuance
- POST /api/refresh: Access token renewal with refresh token
- GET /api/health: Health check (no authentication required)
- GET /api/me: Get current user info (authentication required)
- GET /api/users: User list (admin only)
- POST /api/agent/{agent_name}: Agent invocation (authentication required)
- CORS headers
- LoginRateLimiter

Uses FastAPI TestClient with mocked UserManager and external APIs.
"""

import os
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# api_gateway does not use strands, but uses common modules
# Mock to control audit_logger initialization
from unittest.mock import patch

from fastapi.testclient import TestClient

from common.auth import ALGORITHM, SECRET_KEY, create_access_token, create_refresh_token


def _make_token(username: str, role: str, expired: bool = False) -> str:
    """Generate a JWT token for testing"""
    data = {"sub": username, "role": role}
    if expired:
        expires = timedelta(minutes=-10)
    else:
        expires = timedelta(minutes=60)
    return create_access_token(data=data, expires_delta=expires)


def _make_refresh_token(username: str, role: str) -> str:
    """Generate a refresh token for testing"""
    data = {"sub": username, "role": role}
    return create_refresh_token(data=data)


# Import api_gateway (mock UserManager initialization)
@pytest.fixture(scope="module")
def client():
    """TestClient fixture (with mocked UserManager)"""
    # Mock UserManager initialization
    mock_user_manager = MagicMock()

    # Set default authentication responses
    mock_user_manager.authenticate_user.return_value = None
    mock_user_manager.get_user.return_value = None

    with (
        patch("common.user_manager.UserManager.__init__", return_value=None),
        patch(
            "common.user_manager.UserManager.authenticate_user",
            side_effect=mock_user_manager.authenticate_user,
        ),
        patch(
            "common.user_manager.UserManager.get_user",
            side_effect=mock_user_manager.get_user,
        ),
        patch(
            "common.user_manager.UserManager.list_users",
            side_effect=mock_user_manager.list_users,
        ),
    ):

        # user_manager is initialized when api_gateway is imported
        import importlib

        if "api_gateway" in sys.modules:
            importlib.reload(sys.modules["api_gateway"])
        import api_gateway

        # Replace user_manager instance
        api_gateway.user_manager = mock_user_manager

        yield TestClient(api_gateway.app), mock_user_manager, api_gateway


# ============================================================
# Tests for GET /api/health
# ============================================================


class TestHealthEndpoint:
    """Tests for GET /api/health (no authentication required)"""

    def test_health_returns_ok(self, client):
        """Health check returns a normal response"""
        test_client, _, _ = client
        response = test_client.get("/api/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"

    def test_health_returns_service_name(self, client):
        """Health check includes the service name"""
        test_client, _, _ = client
        response = test_client.get("/api/health")
        data = response.json()
        assert data["service"] == "API Gateway"

    def test_health_returns_version(self, client):
        """Health check includes the version"""
        test_client, _, _ = client
        response = test_client.get("/api/health")
        data = response.json()
        assert data["version"] == "1.0.0"

    def test_health_no_auth_required(self, client):
        """Accessible without an authentication header"""
        test_client, _, _ = client
        response = test_client.get("/api/health")
        assert response.status_code == 200


# ============================================================
# Tests for POST /api/login
# ============================================================


class TestLoginEndpoint:
    """Tests for POST /api/login"""

    def test_login_success(self, client):
        """Login succeeds with correct credentials"""
        test_client, mock_um, gw = client

        # Reset rate limiters
        gw.login_rate_limiter._attempts.clear()
        gw.ip_login_rate_limiter._attempts.clear()

        mock_um.authenticate_user.return_value = {
            "id": 1,
            "username": "admin",
            "role": "admin",
            "email": "admin@example.com",
            "full_name": "Admin User",
        }

        response = test_client.post(
            "/api/login", json={"username": "admin", "password": "SecureP@ss123!"}
        )

        assert response.status_code == 200
        data = response.json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["token_type"] == "bearer"
        assert data["role"] == "admin"
        assert data["username"] == "admin"
        assert "expires_in" in data

    def test_login_invalid_credentials(self, client):
        """Login fails with invalid credentials"""
        test_client, mock_um, gw = client

        gw.login_rate_limiter._attempts.clear()
        gw.ip_login_rate_limiter._attempts.clear()

        mock_um.authenticate_user.return_value = None

        response = test_client.post(
            "/api/login", json={"username": "admin", "password": "wrongpassword"}
        )

        assert response.status_code == 401
        data = response.json()
        assert "Incorrect username or password" in data["detail"]

    def test_login_missing_fields(self, client):
        """Validation error when required fields are missing"""
        test_client, _, _ = client

        response = test_client.post(
            "/api/login",
            json={
                "username": "admin"
                # password is missing
            },
        )

        assert response.status_code == 422  # Validation Error

    def test_login_returns_correct_role(self, client):
        """Login response includes the correct role"""
        test_client, mock_um, gw = client

        gw.login_rate_limiter._attempts.clear()
        gw.ip_login_rate_limiter._attempts.clear()

        mock_um.authenticate_user.return_value = {
            "id": 2,
            "username": "operator",
            "role": "operator",
            "email": "op@example.com",
            "full_name": "Operator",
        }

        response = test_client.post(
            "/api/login", json={"username": "operator", "password": "SecureP@ss123!"}
        )

        assert response.status_code == 200
        assert response.json()["role"] == "operator"

    def test_login_viewer_role(self, client):
        """Login succeeds with viewer role"""
        test_client, mock_um, gw = client

        gw.login_rate_limiter._attempts.clear()
        gw.ip_login_rate_limiter._attempts.clear()

        mock_um.authenticate_user.return_value = {
            "id": 3,
            "username": "viewer",
            "role": "viewer",
            "email": "viewer@example.com",
            "full_name": "Viewer",
        }

        response = test_client.post(
            "/api/login", json={"username": "viewer", "password": "SecureP@ss123!"}
        )

        assert response.status_code == 200
        assert response.json()["role"] == "viewer"


# ============================================================
# Tests for POST /api/refresh
# ============================================================


class TestRefreshEndpoint:
    """Tests for POST /api/refresh"""

    def test_refresh_valid_token(self, client):
        """Can obtain a new token with a valid refresh token"""
        test_client, mock_um, _ = client

        mock_um.get_user.return_value = {
            "id": 1,
            "username": "admin",
            "role": "admin",
            "disabled": False,
        }

        refresh_token = _make_refresh_token("admin", "admin")

        response = test_client.post(
            "/api/refresh", json={"refresh_token": refresh_token}
        )

        assert response.status_code == 200
        data = response.json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["username"] == "admin"
        assert data["role"] == "admin"

    def test_refresh_invalid_token(self, client):
        """Invalid refresh token is rejected"""
        test_client, _, _ = client

        response = test_client.post(
            "/api/refresh", json={"refresh_token": "invalid.token.string"}
        )

        assert response.status_code == 401

    def test_refresh_disabled_user(self, client):
        """Refresh is rejected for a disabled user"""
        test_client, mock_um, _ = client

        mock_um.get_user.return_value = {
            "id": 1,
            "username": "disabled_user",
            "role": "viewer",
            "disabled": True,
        }

        refresh_token = _make_refresh_token("disabled_user", "viewer")

        response = test_client.post(
            "/api/refresh", json={"refresh_token": refresh_token}
        )

        assert response.status_code == 401

    def test_refresh_using_access_token_rejected(self, client):
        """Rejected when an access token is used as a refresh token"""
        test_client, _, _ = client

        access_token = _make_token("admin", "admin")

        response = test_client.post(
            "/api/refresh", json={"refresh_token": access_token}
        )

        # Access token does not have type: "refresh", so it is rejected
        assert response.status_code == 401


# ============================================================
# Tests for authenticated endpoints
# ============================================================


class TestAuthenticatedEndpoints:
    """Tests for endpoints requiring authentication"""

    def test_me_with_valid_token(self, client):
        """Can access /api/me with a valid token"""
        test_client, mock_um, _ = client

        mock_um.get_user.return_value = (
            None  # Skip password change check in get_verified_user
        )

        token = _make_token("admin", "admin")
        response = test_client.get(
            "/api/me", headers={"Authorization": f"Bearer {token}"}
        )

        assert response.status_code == 200
        data = response.json()
        assert data["username"] == "admin"
        assert data["role"] == "admin"

    def test_me_without_token(self, client):
        """Accessing /api/me without a token returns an error"""
        test_client, _, _ = client

        response = test_client.get("/api/me")
        # HTTPBearer returns 401 or 403 depending on the version
        assert response.status_code in (401, 403)

    def test_me_with_expired_token(self, client):
        """Accessing /api/me with an expired token returns 401"""
        test_client, _, _ = client

        token = _make_token("admin", "admin", expired=True)
        response = test_client.get(
            "/api/me", headers={"Authorization": f"Bearer {token}"}
        )

        assert response.status_code == 401

    def test_users_list_admin_only(self, client):
        """GET /api/users is only accessible by admin"""
        test_client, mock_um, _ = client

        mock_um.get_user.return_value = None
        mock_um.list_users.return_value = [
            {
                "id": 1,
                "username": "admin",
                "role": "admin",
                "email": "a@b.com",
                "full_name": "Admin",
                "disabled": False,
                "created_at": "2026-01-01",
                "updated_at": "2026-01-01",
                "last_login": None,
            }
        ]

        token = _make_token("admin", "admin")
        response = test_client.get(
            "/api/users", headers={"Authorization": f"Bearer {token}"}
        )
        assert response.status_code == 200

    def test_users_list_viewer_forbidden(self, client):
        """Accessing GET /api/users with viewer role returns 403"""
        test_client, mock_um, _ = client
        mock_um.get_user.return_value = None

        token = _make_token("viewer", "viewer")
        response = test_client.get(
            "/api/users", headers={"Authorization": f"Bearer {token}"}
        )
        assert response.status_code == 403

    def test_users_list_operator_forbidden(self, client):
        """Accessing GET /api/users with operator role returns 403"""
        test_client, mock_um, _ = client
        mock_um.get_user.return_value = None

        token = _make_token("operator", "operator")
        response = test_client.get(
            "/api/users", headers={"Authorization": f"Bearer {token}"}
        )
        assert response.status_code == 403


# ============================================================
# Tests for POST /api/agent/{agent_name}
# ============================================================


class TestAgentEndpoint:
    """Tests for POST /api/agent/{agent_name}"""

    def test_agent_nonexistent(self, client):
        """Request to a nonexistent agent returns 404"""
        test_client, mock_um, gw = client
        mock_um.get_user.return_value = None

        # Reset rate limiter
        gw.agent_rate_limiter._attempts.clear()

        token = _make_token("admin", "admin")
        response = test_client.post(
            "/api/agent/nonexistent",
            json={"prompt": "test"},
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 404

    def test_viewer_cannot_access_sa2(self, client):
        """Viewer role cannot access sa2"""
        test_client, mock_um, gw = client
        mock_um.get_user.return_value = None
        gw.agent_rate_limiter._attempts.clear()

        token = _make_token("viewer", "viewer")
        response = test_client.post(
            "/api/agent/sa2",
            json={"prompt": "scan 192.168.1.1"},
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 403

    def test_viewer_can_access_sa1(self, client):
        """Viewer role can access sa1"""
        test_client, mock_um, gw = client
        mock_um.get_user.return_value = None
        gw.agent_rate_limiter._attempts.clear()

        token = _make_token("viewer", "viewer")

        # Mock requests.post (prevent actual communication to agents)
        with patch("api_gateway.requests.post") as mock_post:
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = {"result": "ok"}
            mock_response.raise_for_status.return_value = None
            mock_post.return_value = mock_response

            response = test_client.post(
                "/api/agent/sa1",
                json={"prompt": "evaluate results"},
                headers={"Authorization": f"Bearer {token}"},
            )

        assert response.status_code == 200

    def test_operator_can_access_sa2(self, client):
        """Operator role can access sa2"""
        test_client, mock_um, gw = client
        mock_um.get_user.return_value = None
        gw.agent_rate_limiter._attempts.clear()

        token = _make_token("operator", "operator")

        with patch("api_gateway.requests.post") as mock_post:
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = {"result": "ok"}
            mock_response.raise_for_status.return_value = None
            mock_post.return_value = mock_response

            response = test_client.post(
                "/api/agent/sa2",
                json={"prompt": "scan 192.168.1.1"},
                headers={"Authorization": f"Bearer {token}"},
            )

        assert response.status_code == 200

    def test_operator_cannot_access_main(self, client):
        """Operator role cannot access main agent"""
        test_client, mock_um, gw = client
        mock_um.get_user.return_value = None
        gw.agent_rate_limiter._attempts.clear()

        token = _make_token("operator", "operator")
        response = test_client.post(
            "/api/agent/main",
            json={"prompt": "test"},
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 403


# ============================================================
# Tests for LoginRateLimiter
# ============================================================


class TestLoginRateLimiter:
    """Tests for the LoginRateLimiter class"""

    def test_rate_limiter_allows_initial(self, client):
        """Initial request is allowed"""
        _, _, gw = client
        limiter = gw.LoginRateLimiter(max_attempts=3, window_seconds=10)
        assert limiter.is_allowed("test_user") is True

    def test_rate_limiter_blocks_after_max(self, client):
        """Blocked after exceeding maximum attempts"""
        _, _, gw = client
        limiter = gw.LoginRateLimiter(max_attempts=3, window_seconds=10)

        for _ in range(3):
            limiter.is_allowed("test_user")

        assert limiter.is_allowed("test_user") is False

    def test_rate_limiter_remaining(self, client):
        """Remaining attempts are calculated correctly"""
        _, _, gw = client
        limiter = gw.LoginRateLimiter(max_attempts=5, window_seconds=10)

        assert limiter.remaining("test_user") == 5
        limiter.is_allowed("test_user")
        assert limiter.remaining("test_user") == 4

    def test_rate_limiter_separate_keys(self, client):
        """Different keys are counted independently"""
        _, _, gw = client
        limiter = gw.LoginRateLimiter(max_attempts=2, window_seconds=10)

        limiter.is_allowed("user_a")
        limiter.is_allowed("user_a")

        # user_a is blocked but user_b is still available
        assert limiter.is_allowed("user_a") is False
        assert limiter.is_allowed("user_b") is True


# ============================================================
# Tests for CORS headers
# ============================================================


class TestCORSHeaders:
    """Tests for CORS middleware"""

    def test_cors_preflight_allowed_origin(self, client):
        """Preflight request from an allowed origin passes"""
        test_client, _, _ = client

        response = test_client.options(
            "/api/health",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Authorization, Content-Type",
            },
        )

        # CORS middleware responds (200 OK)
        assert response.status_code == 200
        # Access-Control-Allow-Origin header is set
        assert "access-control-allow-origin" in response.headers

    def test_cors_blocked_origin(self, client):
        """CORS request from a disallowed origin is rejected"""
        test_client, _, _ = client

        response = test_client.options(
            "/api/health",
            headers={
                "Origin": "http://evil-site.com",
                "Access-Control-Request-Method": "GET",
            },
        )

        # CORS header should not contain evil-site
        allowed_origin = response.headers.get("access-control-allow-origin", "")
        assert "evil-site.com" not in allowed_origin
