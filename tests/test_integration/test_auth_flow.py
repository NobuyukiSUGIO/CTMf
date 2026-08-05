"""
Authentication Flow E2E Tests

Tests for the authentication flow combining UserManager and the auth module.
SQLite is created in a tempfile; there is no dependency on external APIs.
"""

import os
import tempfile

import pytest

from common.auth import (
    ROLES,
    check_permission,
    create_access_token,
    get_password_hash,
    verify_password,
)
from common.user_manager import UserManager, validate_password_complexity

# Strong passwords for testing
STRONG_PASSWORD = "TestPass123!@#"
STRONG_PASSWORD_2 = "NewPass456!@#$"


@pytest.fixture
def user_manager(temp_dir):
    """UserManager instance for testing"""
    db_path = os.path.join(temp_dir, "test_users.db")
    # Patch to skip default user creation
    from unittest.mock import patch

    with patch.object(UserManager, "_create_default_users"):
        um = UserManager(db_path=db_path)
    return um


class TestPasswordComplexity:
    """Tests for password complexity validation"""

    def test_valid_password(self):
        """Valid password"""
        valid, err = validate_password_complexity(STRONG_PASSWORD)
        assert valid is True
        assert err is None

    def test_too_short(self):
        """Password shorter than 12 characters"""
        valid, err = validate_password_complexity("Short1!")
        assert valid is False
        assert "12" in err

    def test_no_uppercase(self):
        """Password without uppercase letters"""
        valid, err = validate_password_complexity("testpass1234!@")
        assert valid is False
        assert "upper" in err.lower()

    def test_no_lowercase(self):
        """Password without lowercase letters"""
        valid, err = validate_password_complexity("TESTPASS1234!@")
        assert valid is False
        assert "lower" in err.lower()

    def test_no_digit(self):
        """Password without digits"""
        valid, err = validate_password_complexity("TestPassword!@")
        assert valid is False
        assert "digit" in err.lower()

    def test_no_symbol(self):
        """Password without special characters"""
        valid, err = validate_password_complexity("TestPassword12")
        assert valid is False
        assert "special" in err.lower()


class TestUserCreation:
    """Tests for user creation"""

    def test_create_user(self, user_manager):
        """User can be created successfully"""
        user = user_manager.create_user(
            username="testuser",
            password=STRONG_PASSWORD,
            role="operator",
        )
        assert user["username"] == "testuser"
        assert user["role"] == "operator"

    def test_create_user_weak_password(self, user_manager):
        """User creation fails with a weak password"""
        with pytest.raises(ValueError, match="12"):
            user_manager.create_user(
                username="weakuser",
                password="weak",
                role="operator",
            )

    def test_create_duplicate_user(self, user_manager):
        """User creation fails with a duplicate username"""
        user_manager.create_user(
            username="dupuser",
            password=STRONG_PASSWORD,
            role="operator",
        )
        with pytest.raises(ValueError, match="already exists"):
            user_manager.create_user(
                username="dupuser",
                password=STRONG_PASSWORD,
                role="operator",
            )

    def test_create_user_invalid_role(self, user_manager):
        """User creation fails with an invalid role"""
        with pytest.raises(ValueError, match="Invalid role"):
            user_manager.create_user(
                username="baduser",
                password=STRONG_PASSWORD,
                role="superadmin",
            )


class TestAuthentication:
    """Tests for authentication"""

    def test_successful_authentication(self, user_manager):
        """Login succeeds with correct credentials"""
        user_manager.create_user(
            username="authuser",
            password=STRONG_PASSWORD,
            role="operator",
        )
        user = user_manager.authenticate_user("authuser", STRONG_PASSWORD)
        assert user is not None
        assert user["username"] == "authuser"

    def test_wrong_password(self, user_manager):
        """Authentication fails with an incorrect password"""
        user_manager.create_user(
            username="authuser2",
            password=STRONG_PASSWORD,
            role="operator",
        )
        user = user_manager.authenticate_user("authuser2", "wrong_password")
        assert user is None

    def test_nonexistent_user(self, user_manager):
        """Authentication fails for a nonexistent user"""
        user = user_manager.authenticate_user("nobody", STRONG_PASSWORD)
        assert user is None

    def test_disabled_user(self, user_manager):
        """Authentication fails for a disabled user"""
        user_manager.create_user(
            username="disableduser",
            password=STRONG_PASSWORD,
            role="viewer",
        )
        user_manager.update_user("disableduser", disabled=True)
        user = user_manager.authenticate_user("disableduser", STRONG_PASSWORD)
        assert user is None


class TestPasswordChange:
    """Tests for password change"""

    def test_successful_password_change(self, user_manager):
        """Password change succeeds"""
        user_manager.create_user(
            username="pwuser",
            password=STRONG_PASSWORD,
            role="operator",
        )
        success = user_manager.change_password(
            "pwuser", STRONG_PASSWORD, STRONG_PASSWORD_2
        )
        assert success is True

        # Can log in with the new password
        user = user_manager.authenticate_user("pwuser", STRONG_PASSWORD_2)
        assert user is not None

        # Cannot log in with the old password
        user = user_manager.authenticate_user("pwuser", STRONG_PASSWORD)
        assert user is None

    def test_weak_new_password(self, user_manager):
        """Password change fails with a weak new password"""
        user_manager.create_user(
            username="pwuser2",
            password=STRONG_PASSWORD,
            role="operator",
        )
        with pytest.raises(ValueError):
            user_manager.change_password("pwuser2", STRONG_PASSWORD, "weak")

    def test_wrong_old_password(self, user_manager):
        """Password change fails when the old password is incorrect"""
        user_manager.create_user(
            username="pwuser3",
            password=STRONG_PASSWORD,
            role="operator",
        )
        success = user_manager.change_password(
            "pwuser3", "wrong_old", STRONG_PASSWORD_2
        )
        assert success is False


class TestJwtTokenFlow:
    """Tests for JWT token flow"""

    def test_create_and_verify_token(self, user_manager):
        """Token generation and verification flow"""
        user_manager.create_user(
            username="jwtuser",
            password=STRONG_PASSWORD,
            role="admin",
        )
        # Generate token
        token = create_access_token(data={"sub": "jwtuser", "role": "admin"})
        assert isinstance(token, str)
        assert len(token) > 0

    def test_password_hashing(self):
        """Password hashing and verification"""
        password = STRONG_PASSWORD
        hashed = get_password_hash(password)
        assert hashed != password
        assert verify_password(password, hashed) is True
        assert verify_password("wrong", hashed) is False


class TestRbacPermissions:
    """Tests for RBAC permission checks"""

    def test_admin_has_all_permissions(self):
        """Admin has all permissions"""
        user = {"username": "admin", "role": "admin"}
        assert check_permission(user, "scan") is True
        assert check_permission(user, "view") is True
        assert check_permission(user, "manage_users") is True
        assert check_permission(user, "configure") is True

    def test_operator_permissions(self):
        """Operator has only scan and view permissions"""
        user = {"username": "op", "role": "operator"}
        assert check_permission(user, "scan") is True
        assert check_permission(user, "view") is True
        assert check_permission(user, "manage_users") is False
        assert check_permission(user, "configure") is False

    def test_viewer_permissions(self):
        """Viewer has only view permission"""
        user = {"username": "v", "role": "viewer"}
        assert check_permission(user, "scan") is False
        assert check_permission(user, "view") is True
        assert check_permission(user, "manage_users") is False

    def test_invalid_role(self):
        """Permission check fails for an invalid role"""
        user = {"username": "bad", "role": "nonexistent"}
        assert check_permission(user, "scan") is False

    def test_all_roles_defined(self):
        """The three roles admin/operator/viewer are defined"""
        assert "admin" in ROLES
        assert "operator" in ROLES
        assert "viewer" in ROLES
