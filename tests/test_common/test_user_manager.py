"""
Comprehensive tests for common/user_manager.py

Tests cover:
- UserManager initialization (SQLite DB creation)
- CRUD operations: create_user, get_user, list_users, update_user, delete_user
- Authentication: authenticate_user with valid/invalid credentials
- Password complexity validation (12+ chars, upper, lower, digit, special)
- Duplicate user handling
- Disabled user login blocking
- change_password with old password verification and complexity requirements
"""

import os
import sys
import sqlite3
from pathlib import Path

import pytest

# Ensure project root is on the path
PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from common.user_manager import UserManager


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture
def db_path(tmp_path):
    """Provide a temporary DB path for UserManager."""
    return str(tmp_path / "users.db")


@pytest.fixture
def manager(db_path):
    """Create a UserManager instance with a temp database."""
    return UserManager(db_path=db_path)


@pytest.fixture
def populated_manager(manager):
    """UserManager with a pre-created user."""
    manager.create_user(
        username="alice",
        password="SecureP@ss1234",
        role="operator",
        email="alice@example.com",
        full_name="Alice Smith",
    )
    return manager


# A valid password meeting all complexity requirements
VALID_PASSWORD = "C0mpl3x!Pass"  # 12 chars, upper, lower, digit, special


# ---------------------------------------------------------------------------
# Initialization
# ---------------------------------------------------------------------------
class TestUserManagerInit:
    """Tests for UserManager initialization."""

    def test_creates_database_file(self, db_path):
        manager = UserManager(db_path=db_path)
        assert os.path.exists(db_path), "Database file should be created"

    def test_creates_users_table(self, db_path):
        manager = UserManager(db_path=db_path)
        conn = sqlite3.connect(db_path)
        cursor = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='users'"
        )
        tables = cursor.fetchall()
        conn.close()
        assert len(tables) == 1, "users table should exist"

    def test_reinitialize_existing_db(self, db_path):
        """Creating a second manager on the same DB should not raise."""
        m1 = UserManager(db_path=db_path)
        m2 = UserManager(db_path=db_path)
        assert m2 is not None


# ---------------------------------------------------------------------------
# create_user
# ---------------------------------------------------------------------------
class TestCreateUser:
    """Tests for create_user method."""

    def test_create_user_returns_dict(self, manager):
        user = manager.create_user(
            username="bob",
            password=VALID_PASSWORD,
            role="viewer",
            email="bob@example.com",
            full_name="Bob Jones",
        )
        assert isinstance(user, dict)

    def test_create_user_contains_username(self, manager):
        user = manager.create_user(
            username="carol",
            password=VALID_PASSWORD,
            role="admin",
            email="carol@example.com",
            full_name="Carol White",
        )
        assert user["username"] == "carol"

    def test_create_user_contains_role(self, manager):
        user = manager.create_user(
            username="dave",
            password=VALID_PASSWORD,
            role="operator",
            email="dave@example.com",
            full_name="Dave Brown",
        )
        assert user["role"] == "operator"

    def test_create_user_contains_email(self, manager):
        user = manager.create_user(
            username="eve",
            password=VALID_PASSWORD,
            role="viewer",
            email="eve@example.com",
            full_name="Eve Green",
        )
        assert user["email"] == "eve@example.com"

    def test_create_user_contains_full_name(self, manager):
        user = manager.create_user(
            username="frank",
            password=VALID_PASSWORD,
            role="admin",
            email="frank@example.com",
            full_name="Frank Black",
        )
        assert user["full_name"] == "Frank Black"

    def test_create_user_does_not_expose_password(self, manager):
        user = manager.create_user(
            username="grace",
            password=VALID_PASSWORD,
            role="operator",
            email="grace@example.com",
            full_name="Grace Lee",
        )
        # The returned dict should not contain the plaintext password
        assert user.get("password") != VALID_PASSWORD

    def test_create_duplicate_user_raises_or_fails(self, populated_manager):
        """Creating a user with a duplicate username should fail."""
        with pytest.raises(Exception):
            populated_manager.create_user(
                username="alice",
                password=VALID_PASSWORD,
                role="admin",
                email="alice2@example.com",
                full_name="Alice Duplicate",
            )


# ---------------------------------------------------------------------------
# get_user
# ---------------------------------------------------------------------------
class TestGetUser:
    """Tests for get_user method."""

    def test_get_existing_user(self, populated_manager):
        user = populated_manager.get_user("alice")
        assert user is not None
        assert user["username"] == "alice"

    def test_get_nonexistent_user(self, manager):
        user = manager.get_user("nobody")
        assert user is None

    def test_get_user_has_email(self, populated_manager):
        user = populated_manager.get_user("alice")
        assert user["email"] == "alice@example.com"

    def test_get_user_has_full_name(self, populated_manager):
        user = populated_manager.get_user("alice")
        assert user["full_name"] == "Alice Smith"

    def test_get_user_has_role(self, populated_manager):
        user = populated_manager.get_user("alice")
        assert user["role"] == "operator"


# ---------------------------------------------------------------------------
# list_users
# ---------------------------------------------------------------------------
class TestListUsers:
    """Tests for list_users method."""

    def test_list_users_has_defaults(self, manager):
        # UserManager constructor creates 3 default users (admin, operator, viewer)
        users = manager.list_users()
        assert isinstance(users, list)
        assert len(users) == 3

    def test_list_users_returns_all(self, manager):
        # 3 default users already exist (admin, operator, viewer)
        for name in ["user1", "user2", "user3"]:
            manager.create_user(
                username=name,
                password=VALID_PASSWORD,
                role="operator",
                email=f"{name}@example.com",
                full_name=name.title(),
            )
        users = manager.list_users()
        assert len(users) == 6  # 3 defaults + 3 new

    def test_list_users_returns_list_of_dicts(self, populated_manager):
        users = populated_manager.list_users()
        assert all(isinstance(u, dict) for u in users)


# ---------------------------------------------------------------------------
# update_user
# ---------------------------------------------------------------------------
class TestUpdateUser:
    """Tests for update_user method."""

    def test_update_role(self, populated_manager):
        result = populated_manager.update_user("alice", role="admin")
        assert result is True
        user = populated_manager.get_user("alice")
        assert user["role"] == "admin"

    def test_update_email(self, populated_manager):
        result = populated_manager.update_user("alice", email="newalice@example.com")
        assert result is True
        user = populated_manager.get_user("alice")
        assert user["email"] == "newalice@example.com"

    def test_update_full_name(self, populated_manager):
        result = populated_manager.update_user("alice", full_name="Alice Johnson")
        assert result is True
        user = populated_manager.get_user("alice")
        assert user["full_name"] == "Alice Johnson"

    def test_update_disabled_flag(self, populated_manager):
        result = populated_manager.update_user("alice", disabled=True)
        assert result is True
        user = populated_manager.get_user("alice")
        # The user dict should reflect the disabled state
        assert user.get("disabled") is True or user.get("disabled") == 1

    def test_update_nonexistent_user(self, manager):
        result = manager.update_user("ghost", role="admin")
        assert result is False

    def test_update_multiple_fields(self, populated_manager):
        result = populated_manager.update_user(
            "alice",
            role="admin",
            email="admin@example.com",
            full_name="Alice Admin",
        )
        assert result is True
        user = populated_manager.get_user("alice")
        assert user["role"] == "admin"
        assert user["email"] == "admin@example.com"
        assert user["full_name"] == "Alice Admin"


# ---------------------------------------------------------------------------
# delete_user
# ---------------------------------------------------------------------------
class TestDeleteUser:
    """Tests for delete_user method."""

    def test_delete_existing_user(self, populated_manager):
        result = populated_manager.delete_user("alice")
        assert result is True
        user = populated_manager.get_user("alice")
        assert user is None

    def test_delete_nonexistent_user(self, manager):
        result = manager.delete_user("ghost")
        assert result is False

    def test_delete_removes_from_list(self, populated_manager):
        populated_manager.delete_user("alice")
        users = populated_manager.list_users()
        usernames = [u["username"] for u in users]
        assert "alice" not in usernames


# ---------------------------------------------------------------------------
# authenticate_user
# ---------------------------------------------------------------------------
class TestAuthenticateUser:
    """Tests for authenticate_user method."""

    def test_authenticate_valid_credentials(self, populated_manager):
        user = populated_manager.authenticate_user("alice", "SecureP@ss1234")
        assert user is not None
        assert user["username"] == "alice"

    def test_authenticate_wrong_password(self, populated_manager):
        user = populated_manager.authenticate_user("alice", "WrongPassword123!")
        assert user is None

    def test_authenticate_nonexistent_user(self, manager):
        user = manager.authenticate_user("nobody", "SomeP@ssw0rd!")
        assert user is None

    def test_authenticate_empty_password(self, populated_manager):
        user = populated_manager.authenticate_user("alice", "")
        assert user is None

    def test_authenticate_disabled_user_blocked(self, populated_manager):
        """A disabled user should not be able to authenticate."""
        populated_manager.update_user("alice", disabled=True)
        user = populated_manager.authenticate_user("alice", "SecureP@ss1234")
        assert user is None, "Disabled users should not be able to log in"


# ---------------------------------------------------------------------------
# change_password
# ---------------------------------------------------------------------------
class TestChangePassword:
    """Tests for change_password method."""

    def test_change_password_success(self, populated_manager):
        new_pass = "N3wSecur3!Pass"
        result = populated_manager.change_password("alice", "SecureP@ss1234", new_pass)
        assert result is True
        # Verify new password works
        user = populated_manager.authenticate_user("alice", new_pass)
        assert user is not None

    def test_change_password_wrong_old_password(self, populated_manager):
        result = populated_manager.change_password(
            "alice", "WrongOldPass1!", "N3wSecur3!Pass"
        )
        assert result is False

    def test_change_password_old_still_works_after_failure(self, populated_manager):
        populated_manager.change_password(
            "alice", "WrongOldPass1!", "N3wSecur3!Pass"
        )
        user = populated_manager.authenticate_user("alice", "SecureP@ss1234")
        assert user is not None

    def test_change_password_nonexistent_user(self, manager):
        result = manager.change_password("ghost", "OldP@ss1234!", "N3wP@ss5678!")
        assert result is False


# ---------------------------------------------------------------------------
# Password complexity validation
# ---------------------------------------------------------------------------
class TestPasswordComplexity:
    """Tests for password complexity requirements during user creation."""

    def test_password_too_short(self, manager):
        """Passwords under 12 characters should be rejected."""
        with pytest.raises(Exception):
            manager.create_user(
                username="short",
                password="Sh0rt!",  # 6 chars
                role="operator",
                email="short@example.com",
                full_name="Short Pass",
            )

    def test_password_no_uppercase(self, manager):
        """Passwords without uppercase letters should be rejected."""
        with pytest.raises(Exception):
            manager.create_user(
                username="noupper",
                password="nouppercase1!x",  # no uppercase
                role="operator",
                email="noupper@example.com",
                full_name="No Upper",
            )

    def test_password_no_lowercase(self, manager):
        """Passwords without lowercase letters should be rejected."""
        with pytest.raises(Exception):
            manager.create_user(
                username="nolower",
                password="NOLOWERCASE1!X",  # no lowercase
                role="operator",
                email="nolower@example.com",
                full_name="No Lower",
            )

    def test_password_no_digit(self, manager):
        """Passwords without digits should be rejected."""
        with pytest.raises(Exception):
            manager.create_user(
                username="nodigit",
                password="NoDigitHere!!xx",  # no digit
                role="operator",
                email="nodigit@example.com",
                full_name="No Digit",
            )

    def test_password_no_special_char(self, manager):
        """Passwords without special characters should be rejected."""
        with pytest.raises(Exception):
            manager.create_user(
                username="nospecial",
                password="NoSpecialChar1x",  # no special
                role="operator",
                email="nospecial@example.com",
                full_name="No Special",
            )

    def test_password_exactly_12_chars_valid(self, manager):
        """A password with exactly 12 characters meeting all criteria should pass."""
        user = manager.create_user(
            username="exact12",
            password="Aa1!xxxxxxxx",  # 12 chars: upper, lower, digit, special
            role="operator",
            email="exact12@example.com",
            full_name="Exact Twelve",
        )
        assert user is not None
        assert user["username"] == "exact12"

    def test_change_password_complexity_enforced(self, populated_manager):
        """change_password should raise ValueError for weak new password."""
        with pytest.raises(ValueError):
            populated_manager.change_password(
                "alice",
                "SecureP@ss1234",
                "weak",  # too weak
            )

    def test_valid_complex_password(self, manager):
        """A strong password meeting all requirements should succeed."""
        user = manager.create_user(
            username="stronguser",
            password="Str0ng!P@ssw0rd",
            role="admin",
            email="strong@example.com",
            full_name="Strong User",
        )
        assert user is not None
        assert user["username"] == "stronguser"
