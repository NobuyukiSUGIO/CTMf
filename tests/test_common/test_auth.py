"""
Unit tests for common/auth.py

Tests for authentication and authorization features:
- Password hashing and verification
- JWT token generation and verification
- Role-Based Access Control (RBAC)
"""

from datetime import datetime, timedelta
from unittest.mock import MagicMock

import pytest
from jose import jwt

from common.auth import (
    ALGORITHM,
    ROLES,
    SECRET_KEY,
    check_permission,
    create_access_token,
    get_password_hash,
    verify_password,
)


class TestPasswordHashing:
    """Tests for password hashing"""

    def test_hash_password_creates_valid_hash(self):
        """Password hash is generated correctly"""
        password = "test_password_123"
        hashed = get_password_hash(password)

        # Hash is generated
        assert hashed is not None
        assert isinstance(hashed, str)
        assert len(hashed) > 0

        # Hash differs from original password
        assert hashed != password

    def test_hash_password_different_each_time(self):
        """Same password produces different hashes each time (salt)"""
        password = "test_password_123"
        hash1 = get_password_hash(password)
        hash2 = get_password_hash(password)

        # Both are valid hashes but have different values
        assert hash1 != hash2

    def test_verify_password_correct(self):
        """Verification succeeds with the correct password"""
        password = "test_password_123"
        hashed = get_password_hash(password)

        # Verify with correct password
        assert verify_password(password, hashed) is True

    def test_verify_password_incorrect(self):
        """Verification fails with an incorrect password"""
        password = "test_password_123"
        hashed = get_password_hash(password)

        # Verify with incorrect password
        assert verify_password("wrong_password", hashed) is False

    def test_verify_password_empty(self):
        """Verification fails with an empty password"""
        password = "test_password_123"
        hashed = get_password_hash(password)

        # Verify with empty password
        assert verify_password("", hashed) is False


class TestJWTToken:
    """Tests for JWT tokens"""

    def test_create_access_token(self):
        """Access token is generated correctly"""
        data = {"sub": "testuser", "role": "admin"}
        token = create_access_token(data)

        # Token is generated
        assert token is not None
        assert isinstance(token, str)
        assert len(token) > 0

    def test_verify_token_valid(self):
        """Verification of a valid token succeeds"""
        data = {"sub": "testuser", "role": "admin"}
        token = create_access_token(data)

        # Verify directly with jwt.decode
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

        assert payload is not None
        assert payload["sub"] == "testuser"
        assert payload["role"] == "admin"
        assert "exp" in payload

    def test_verify_token_expired(self):
        """Verification of an expired token fails"""
        data = {"sub": "testuser", "role": "admin"}
        # Set expiration to -1 hour (already expired)
        token = create_access_token(data, expires_delta=timedelta(hours=-1))

        # Decoding an expired token raises an exception
        from jose import ExpiredSignatureError

        with pytest.raises(ExpiredSignatureError):
            jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

    def test_verify_token_invalid(self):
        """Verification of an invalid token fails"""
        from jose import JWTError

        with pytest.raises(JWTError):
            jwt.decode("invalid.token.here", SECRET_KEY, algorithms=[ALGORITHM])

    def test_token_expiration_time(self):
        """Token expiration time is set correctly"""
        data = {"sub": "testuser", "role": "admin"}
        expires_delta = timedelta(hours=2)
        token = create_access_token(data, expires_delta=expires_delta)

        # Verify the token
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

        # Expiration should be set to approximately 2 hours from now
        exp_timestamp = payload["exp"]
        exp_datetime = datetime.fromtimestamp(exp_timestamp)
        now = datetime.now()
        time_diff = (exp_datetime - now).total_seconds()

        # Allow a margin of error: 1.9 to 2.1 hours
        assert 6800 < time_diff < 7600  # 1.9 hours to 2.1 hours


class TestRBACPermissions:
    """Tests for Role-Based Access Control"""

    def test_roles_defined(self):
        """Roles are correctly defined"""
        assert "admin" in ROLES
        assert "operator" in ROLES
        assert "viewer" in ROLES

    def test_admin_has_all_permissions(self):
        """Admin has all permissions"""
        admin_perms = ROLES["admin"]["permissions"]
        assert "scan" in admin_perms
        assert "view" in admin_perms
        assert "manage_users" in admin_perms
        assert "configure" in admin_perms

    def test_operator_limited_permissions(self):
        """Operator has limited permissions"""
        op_perms = ROLES["operator"]["permissions"]
        assert "scan" in op_perms
        assert "view" in op_perms
        assert "manage_users" not in op_perms
        assert "configure" not in op_perms

    def test_viewer_minimal_permissions(self):
        """Viewer has view-only permissions"""
        viewer_perms = ROLES["viewer"]["permissions"]
        assert "view" in viewer_perms
        assert "scan" not in viewer_perms
        assert "manage_users" not in viewer_perms

    def test_check_permission_admin(self):
        """Permission check for admin works correctly"""
        user = {"username": "admin", "role": "admin"}
        assert check_permission(user, "manage_users") is True
        assert check_permission(user, "scan") is True
        assert check_permission(user, "view") is True

    def test_check_permission_operator(self):
        """Permission check for operator works correctly"""
        user = {"username": "op", "role": "operator"}
        assert check_permission(user, "scan") is True
        assert check_permission(user, "view") is True
        assert check_permission(user, "manage_users") is False

    def test_check_permission_viewer(self):
        """Permission check for viewer works correctly"""
        user = {"username": "viewer", "role": "viewer"}
        assert check_permission(user, "view") is True
        assert check_permission(user, "scan") is False
        assert check_permission(user, "manage_users") is False

    def test_check_permission_invalid_role(self):
        """Permission check for an invalid role returns False"""
        user = {"username": "bad", "role": "invalid_role"}
        assert check_permission(user, "view") is False

    def test_check_permission_invalid_permission(self):
        """Permission check for an invalid permission returns False"""
        user = {"username": "admin", "role": "admin"}
        assert check_permission(user, "invalid_permission") is False


class TestSecurityBestPractices:
    """Tests for security best practices"""

    def test_password_hash_not_reversible(self):
        """Password hash is irreversible"""
        password = "test_password_123"
        hashed = get_password_hash(password)

        # Confirm the original password cannot be recovered from the hash
        assert password not in hashed

    def test_short_password_still_hashes(self):
        """Short passwords are still hashed (length restrictions are enforced separately)"""
        short_password = "123"
        hashed = get_password_hash(short_password)

        # Hash is generated
        assert hashed is not None
        assert verify_password(short_password, hashed) is True


@pytest.mark.parametrize(
    "role,permission,expected",
    [
        ("admin", "manage_users", True),
        ("admin", "scan", True),
        ("operator", "scan", True),
        ("operator", "manage_users", False),
        ("viewer", "view", True),
        ("viewer", "scan", False),
        ("invalid_role", "view", False),
    ],
)
def test_permission_matrix(role, permission, expected):
    """Parameterized test for the permission matrix"""
    user = {"username": "test", "role": role}
    assert check_permission(user, permission) == expected
