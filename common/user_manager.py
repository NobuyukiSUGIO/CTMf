#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
User Management

User information management using SQLite database
"""

import os
import secrets
import sqlite3
import string
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from .auth import ROLES, get_password_hash, verify_password


def validate_password_complexity(password: str) -> tuple:
    """Validate password complexity.

    Requirements: At least 12 characters, must contain at least one uppercase letter,
    one lowercase letter, one digit, and one special character.

    Args:
        password: The password to validate

    Returns:
        A tuple of (valid: bool, error_message: str | None)
    """
    if len(password) < 12:
        return False, "Password must be at least 12 characters"
    if not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter"
    if not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter"
    if not any(c.isdigit() for c in password):
        return False, "Password must contain at least one digit"
    if not any(c in string.punctuation for c in password):
        return False, "Password must contain at least one special character"
    return True, None


class UserManager:
    """User management class"""

    def __init__(self, db_path: str = os.getenv("USER_DB_PATH", "./data/users.db")):
        self.db_path = db_path

        # Create directory
        os.makedirs(os.path.dirname(db_path), exist_ok=True)

        # Initialize database
        self._init_database()

        # Create default users
        self._create_default_users()

    def _init_database(self):
        """Initialize the database"""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    email TEXT,
                    full_name TEXT,
                    disabled BOOLEAN DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    last_login TEXT,
                    password_changed_at TEXT
                )
            """)
            # Migration for existing DB: add password_changed_at column
            try:
                conn.execute("ALTER TABLE users ADD COLUMN password_changed_at TEXT")
            except sqlite3.OperationalError:
                pass  # Ignore if column already exists
            conn.commit()

    @staticmethod
    def _generate_secure_password(length: int = 16) -> str:
        """Generate a cryptographically secure random password"""
        alphabet = string.ascii_letters + string.digits + string.punctuation
        # Ensure minimum complexity (at least one uppercase, lowercase, digit, and special character)
        while True:
            password = "".join(secrets.choice(alphabet) for _ in range(length))
            if (
                any(c.islower() for c in password)
                and any(c.isupper() for c in password)
                and any(c.isdigit() for c in password)
                and any(c in string.punctuation for c in password)
            ):
                return password

    def _create_default_users(self):
        """Create default users (first time only).

        For security, passwords are randomly generated and
        written to data/initial_credentials.txt only once.
        """
        credentials_file = (
            Path(os.path.dirname(self.db_path)) / "initial_credentials.txt"
        )
        new_credentials = []

        default_users = [
            ("admin", "admin", "admin@example.com", "System Administrator"),
            ("operator", "operator", "operator@example.com", "Security Operator"),
            ("viewer", "viewer", "viewer@example.com", "Report Viewer"),
        ]

        for username, role, email, full_name in default_users:
            if not self.get_user(username):
                password = self._generate_secure_password()
                self.create_user(
                    username=username,
                    password=password,
                    role=role,
                    email=email,
                    full_name=full_name,
                )
                new_credentials.append((username, role, password))
                print(f"[INFO] Default account created: {username} (role: {role})")

        if new_credentials:
            # Write passwords to file securely (permission 600)
            with open(credentials_file, "w") as f:
                f.write(
                    "# Initial credentials (please change password after first login)\n"
                )
                f.write(f"# Generated at: {datetime.now().isoformat()}\n")
                f.write("# Please delete this file after changing passwords\n\n")
                for username, role, password in new_credentials:
                    f.write(
                        f"Username: {username}\nRole: {role}\nPassword: {password}\n\n"
                    )
            os.chmod(credentials_file, 0o600)
            print(f"[WARNING] Initial passwords saved to {credentials_file}.")
            print(
                "[WARNING] Please change passwords after first login and delete this file."
            )

    def create_user(
        self,
        username: str,
        password: str,
        role: str,
        email: Optional[str] = None,
        full_name: Optional[str] = None,
    ) -> Dict:
        """
        Create a user

        Args:
            username: Username
            password: Password (plaintext)
            role: Role (admin/operator/viewer)
            email: Email address
            full_name: Full name

        Returns:
            Created user information

        Raises:
            ValueError: If the username already exists or the role is invalid
        """
        # Role validation
        if role not in ROLES:
            raise ValueError(
                f"Invalid role: {role}. Allowed roles: {list(ROLES.keys())}"
            )

        # Password complexity validation
        valid, err_msg = validate_password_complexity(password)
        if not valid:
            raise ValueError(err_msg)

        # Hash password
        password_hash = get_password_hash(password)

        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    """
                    INSERT INTO users (username, password_hash, role, email, full_name)
                    VALUES (?, ?, ?, ?, ?)
                """,
                    (username, password_hash, role, email, full_name),
                )
                conn.commit()
                user_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

            return {
                "id": user_id,
                "username": username,
                "role": role,
                "email": email,
                "full_name": full_name,
                "created_at": datetime.now().isoformat(),
            }

        except sqlite3.IntegrityError:
            raise ValueError(f"Username '{username}' already exists")

    def get_user(self, username: str) -> Optional[Dict]:
        """
        Get user information

        Args:
            username: Username

        Returns:
            User information (None if not found)
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("SELECT * FROM users WHERE username = ?", (username,))
            row = cursor.fetchone()

        if row:
            return dict(row)
        return None

    def authenticate_user(self, username: str, password: str) -> Optional[Dict]:
        """
        Authenticate a user

        Args:
            username: Username
            password: Password (plaintext)

        Returns:
            User information on success, None on failure
        """
        user = self.get_user(username)

        if not user:
            return None

        # Disabled user
        if user.get("disabled"):
            return None

        # Password verification
        if not verify_password(password, user["password_hash"]):
            return None

        # Update last login timestamp
        self.update_last_login(username)

        # Do not return password hash
        user_info = {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
            "email": user["email"],
            "full_name": user["full_name"],
        }

        return user_info

    def update_last_login(self, username: str):
        """Update last login timestamp"""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                UPDATE users SET last_login = ? WHERE username = ?
            """,
                (datetime.now().isoformat(), username),
            )
            conn.commit()

    def change_password(
        self, username: str, old_password: str, new_password: str
    ) -> bool:
        """
        Change password

        Args:
            username: Username
            old_password: Current password
            new_password: New password

        Returns:
            True on success, False on failure
        """
        # Authenticate
        user = self.authenticate_user(username, old_password)
        if not user:
            return False

        # Password complexity validation
        valid, err_msg = validate_password_complexity(new_password)
        if not valid:
            raise ValueError(err_msg)

        # Hash the new password
        new_password_hash = get_password_hash(new_password)

        # Update (record password_changed_at for JWT token invalidation)
        now = datetime.now().isoformat()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                UPDATE users SET password_hash = ?, updated_at = ?, password_changed_at = ?
                WHERE username = ?
            """,
                (new_password_hash, now, now, username),
            )
            conn.commit()

        return True

    # Whitelist of updatable columns (SQL injection prevention)
    _UPDATABLE_COLUMNS = frozenset(
        {"role", "email", "full_name", "disabled", "updated_at"}
    )

    def update_user(
        self,
        username: str,
        role: Optional[str] = None,
        email: Optional[str] = None,
        full_name: Optional[str] = None,
        disabled: Optional[bool] = None,
    ) -> bool:
        """
        Update user information

        Args:
            username: Username
            role: New role
            email: New email address
            full_name: New full name
            disabled: Disabled flag

        Returns:
            True on success, False on failure
        """
        user = self.get_user(username)
        if not user:
            return False

        # Role validation
        if role and role not in ROLES:
            raise ValueError(f"Invalid role: {role}")

        # Only update whitelist-validated columns
        update_fields = {}

        if role:
            update_fields["role"] = role

        if email is not None:
            update_fields["email"] = email

        if full_name is not None:
            update_fields["full_name"] = full_name

        if disabled is not None:
            update_fields["disabled"] = 1 if disabled else 0

        if not update_fields:
            return False

        update_fields["updated_at"] = datetime.now().isoformat()

        # Validate column names against whitelist before building SQL
        for col in update_fields:
            if col not in self._UPDATABLE_COLUMNS:
                raise ValueError(f"Non-updatable column: {col}")

        set_clause = ", ".join(f"{col} = ?" for col in update_fields)
        params = list(update_fields.values()) + [username]

        with sqlite3.connect(self.db_path) as conn:
            # Column names are validated against _UPDATABLE_COLUMNS above and
            # every value is bound via a ? placeholder.
            conn.execute(f"UPDATE users SET {set_clause} WHERE username = ?", params)
            conn.commit()

        return True

    def list_users(self) -> List[Dict]:
        """
        Get all users

        Returns:
            List of user information (password hashes are excluded)
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("""
                SELECT id, username, role, email, full_name, disabled, created_at, updated_at, last_login
                FROM users
                ORDER BY id
            """)
            users = [dict(row) for row in cursor.fetchall()]

        return users

    def delete_user(self, username: str) -> bool:
        """
        Delete a user

        Args:
            username: Username

        Returns:
            True on success, False on failure
        """
        # Admin user cannot be deleted
        if username == "admin":
            raise ValueError("Cannot delete admin user")

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("DELETE FROM users WHERE username = ?", (username,))
            deleted = cursor.rowcount > 0
            conn.commit()

        return deleted
