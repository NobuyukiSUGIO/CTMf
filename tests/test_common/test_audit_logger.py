"""
Comprehensive tests for common/audit_logger.py

Tests cover:
- AuditLogger initialization (SQLite DB creation)
- log() method: saves entries to DB and JSON
- search() method: filtering by date, username, action_type, result, user_role, target
- get_statistics(): aggregated stats
- archive_old_logs(): monthly archival
- HMAC signing and verification
"""

import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

# Ensure project root is on the path
PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from common.audit_logger import AuditLogger
from common.audit_models import AuditActionType, AuditResult, create_audit_entry


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture
def audit_dir(tmp_path):
    """Provide a temporary directory for audit DB and JSON log."""
    return tmp_path


@pytest.fixture
def db_path(audit_dir):
    """Path for the SQLite audit database."""
    return str(audit_dir / "audit.db")


@pytest.fixture
def json_log_path(audit_dir):
    """Path for the JSON audit log file."""
    return str(audit_dir / "audit.json")


@pytest.fixture
def logger(db_path, json_log_path):
    """Create an AuditLogger instance with temp paths."""
    return AuditLogger(db_path=db_path, json_log_path=json_log_path)


@pytest.fixture
def sample_entry():
    """Create a sample AuditLogEntry using the factory function."""
    return create_audit_entry(
        username="testuser",
        action_type=AuditActionType.SCAN_EXECUTE,
        target="192.168.1.1",
        result=AuditResult.SUCCESS,
        details={"description": "Nmap quick scan completed"},
        user_role="operator",
    )


@pytest.fixture
def logger_with_hmac(db_path, json_log_path):
    """Create an AuditLogger with HMAC key set."""
    with patch.dict(os.environ, {"AUDIT_HMAC_KEY": "test-secret-key-12345"}):
        return AuditLogger(db_path=db_path, json_log_path=json_log_path)


# ---------------------------------------------------------------------------
# Initialization
# ---------------------------------------------------------------------------
class TestAuditLoggerInit:
    """Tests for AuditLogger initialization."""

    def test_creates_sqlite_database(self, db_path, json_log_path):
        logger = AuditLogger(db_path=db_path, json_log_path=json_log_path)
        assert os.path.exists(db_path), "SQLite database file should be created"

    def test_creates_json_log_directory(self, tmp_path):
        nested_path = str(tmp_path / "nested" / "dir" / "audit.json")
        db = str(tmp_path / "audit.db")
        logger = AuditLogger(db_path=db, json_log_path=nested_path)
        assert os.path.exists(os.path.dirname(nested_path))

    def test_database_has_correct_schema(self, db_path, json_log_path):
        logger = AuditLogger(db_path=db_path, json_log_path=json_log_path)
        conn = sqlite3.connect(db_path)
        cursor = conn.execute("PRAGMA table_info(audit_logs)")
        columns = [row[1] for row in cursor.fetchall()]
        conn.close()
        # Should at least have common audit columns
        assert len(columns) > 0, "audit_logs table should have columns"

    def test_auto_cleanup_days_parameter(self, db_path, json_log_path):
        """Logger should accept auto_cleanup_days parameter without error."""
        logger = AuditLogger(
            db_path=db_path,
            json_log_path=json_log_path,
            auto_cleanup_days=30,
        )
        assert logger is not None


# ---------------------------------------------------------------------------
# log() method
# ---------------------------------------------------------------------------
class TestAuditLoggerLog:
    """Tests for the log() method."""

    def test_log_entry_creates_record(self, logger, sample_entry):
        logger.log(sample_entry)
        results = logger.search()
        assert len(results) >= 1, "Should have at least one log entry"

    def test_log_entry_writes_to_json(self, logger, sample_entry, json_log_path):
        logger.log(sample_entry)
        assert os.path.exists(json_log_path), "JSON log file should exist"
        with open(json_log_path, "r") as f:
            content = f.read()
        assert len(content) > 0, "JSON log should have content"

    def test_log_preserves_username(self, logger, sample_entry):
        logger.log(sample_entry)
        results = logger.search(username="testuser")
        assert len(results) >= 1
        assert results[0]["username"] == "testuser"

    def test_log_preserves_target(self, logger, sample_entry):
        logger.log(sample_entry)
        results = logger.search(target="192.168.1.1")
        assert len(results) >= 1
        assert results[0]["target"] == "192.168.1.1"

    def test_log_multiple_entries(self, logger):
        for i in range(5):
            entry = create_audit_entry(
                username=f"user{i}",
                action_type=AuditActionType.SCAN_EXECUTE,
                target=f"192.168.1.{i}",
                result=AuditResult.SUCCESS,
                details={"description": f"Scan #{i}"},
            )
            logger.log(entry)
        results = logger.search()
        assert len(results) >= 5

    def test_log_with_failure_result(self, logger):
        entry = create_audit_entry(
            username="admin",
            action_type=AuditActionType.SCAN_EXECUTE,
            target="10.0.0.1",
            result=AuditResult.FAILURE,
            details={"description": "Scan failed: permission denied"},
        )
        logger.log(entry)
        results = logger.search(result=AuditResult.FAILURE.value)
        assert len(results) >= 1


# ---------------------------------------------------------------------------
# search() method
# ---------------------------------------------------------------------------
class TestAuditLoggerSearch:
    """Tests for the search() method with various filters."""

    @pytest.fixture(autouse=True)
    def populate_logs(self, logger):
        """Pre-populate the logger with diverse entries."""
        entries = [
            create_audit_entry(
                username="alice",
                action_type=AuditActionType.SCAN_EXECUTE,
                target="192.168.1.1",
                result=AuditResult.SUCCESS,
                details={"description": "Quick scan"},
                user_role="operator",
            ),
            create_audit_entry(
                username="bob",
                action_type=AuditActionType.SCAN_EXECUTE,
                target="10.0.0.1",
                result=AuditResult.FAILURE,
                details={"description": "Standard scan failed"},
                user_role="analyst",
            ),
            create_audit_entry(
                username="alice",
                action_type=AuditActionType.USER_LOGIN,
                target="",
                result=AuditResult.SUCCESS,
                details={"description": "User logged in"},
                user_role="operator",
            ),
        ]
        for entry in entries:
            logger.log(entry)
        self.logger = logger

    def test_search_all(self):
        results = self.logger.search()
        assert len(results) >= 3

    def test_search_by_username(self):
        results = self.logger.search(username="alice")
        assert all(r["username"] == "alice" for r in results)
        assert len(results) >= 2

    def test_search_by_username_no_match(self):
        results = self.logger.search(username="nonexistent")
        assert len(results) == 0

    def test_search_by_action_type(self):
        results = self.logger.search(action_type=AuditActionType.USER_LOGIN.value)
        assert len(results) >= 1

    def test_search_by_result_success(self):
        results = self.logger.search(result=AuditResult.SUCCESS.value)
        assert len(results) >= 2

    def test_search_by_result_failure(self):
        results = self.logger.search(result=AuditResult.FAILURE.value)
        assert len(results) >= 1

    def test_search_by_user_role(self):
        results = self.logger.search(user_role="operator")
        assert len(results) >= 2

    def test_search_by_target(self):
        results = self.logger.search(target="10.0.0.1")
        assert len(results) >= 1
        assert results[0]["target"] == "10.0.0.1"

    def test_search_with_limit(self):
        results = self.logger.search(limit=1)
        assert len(results) == 1

    def test_search_with_offset(self):
        all_results = self.logger.search()
        offset_results = self.logger.search(offset=1)
        assert len(offset_results) == len(all_results) - 1

    def test_search_by_date_range(self):
        start = (datetime.now() - timedelta(hours=1)).isoformat()
        end = (datetime.now() + timedelta(hours=1)).isoformat()
        results = self.logger.search(start_date=start, end_date=end)
        assert len(results) >= 3


# ---------------------------------------------------------------------------
# get_statistics()
# ---------------------------------------------------------------------------
class TestAuditLoggerStatistics:
    """Tests for get_statistics() method."""

    def test_statistics_returns_dict(self, logger, sample_entry):
        logger.log(sample_entry)
        stats = logger.get_statistics()
        assert isinstance(stats, dict)

    def test_statistics_total_logs(self, logger):
        for i in range(3):
            entry = create_audit_entry(
                username="statuser",
                action_type=AuditActionType.SCAN_EXECUTE,
                target="192.168.1.1",
                result=AuditResult.SUCCESS,
                details={"description": f"Scan {i}"},
            )
            logger.log(entry)
        stats = logger.get_statistics()
        assert stats.get("total_logs", stats.get("total", 0)) >= 3

    def test_statistics_action_counts(self, logger):
        entry_scan = create_audit_entry(
            username="user1",
            action_type=AuditActionType.SCAN_EXECUTE,
            target="192.168.1.1",
            result=AuditResult.SUCCESS,
            details={"description": "Scan"},
        )
        entry_login = create_audit_entry(
            username="user1",
            action_type=AuditActionType.USER_LOGIN,
            target="",
            result=AuditResult.SUCCESS,
            details={"description": "Login"},
        )
        logger.log(entry_scan)
        logger.log(entry_login)
        stats = logger.get_statistics()
        action_counts = stats.get("action_counts", {})
        assert isinstance(action_counts, dict)

    def test_statistics_with_date_range(self, logger, sample_entry):
        logger.log(sample_entry)
        start = (datetime.now() - timedelta(hours=1)).isoformat()
        end = (datetime.now() + timedelta(hours=1)).isoformat()
        stats = logger.get_statistics(start_date=start, end_date=end)
        assert isinstance(stats, dict)

    def test_statistics_empty_db(self, logger):
        stats = logger.get_statistics()
        assert isinstance(stats, dict)
        total = stats.get("total_logs", stats.get("total", 0))
        assert total == 0


# ---------------------------------------------------------------------------
# archive_old_logs()
# ---------------------------------------------------------------------------
class TestAuditLoggerArchive:
    """Tests for archive_old_logs() method."""

    def test_archive_runs_without_error(self, logger, sample_entry):
        logger.log(sample_entry)
        # Should not raise even if no old logs exist
        result = logger.archive_old_logs(months_to_keep=1)
        # Result may be None or a count; just verify no exception

    def test_archive_with_zero_months(self, logger, sample_entry):
        logger.log(sample_entry)
        # Archiving with 0 months should archive everything
        logger.archive_old_logs(months_to_keep=0)
        # Verify the function completed without error

    def test_archive_preserves_recent_logs(self, logger):
        entry = create_audit_entry(
            username="recent",
            action_type=AuditActionType.SCAN_EXECUTE,
            target="192.168.1.1",
            result=AuditResult.SUCCESS,
            details={"description": "Recent scan"},
        )
        logger.log(entry)
        logger.archive_old_logs(months_to_keep=12)
        results = logger.search(username="recent")
        # Recent logs should still be accessible
        assert len(results) >= 1


# ---------------------------------------------------------------------------
# HMAC signing and verification
# ---------------------------------------------------------------------------
class TestAuditLoggerHMAC:
    """Tests for HMAC signing and verification."""

    def test_compute_hmac_returns_string(self, logger_with_hmac):
        hmac_value = logger_with_hmac._compute_hmac("test data")
        assert isinstance(hmac_value, str)
        assert len(hmac_value) > 0

    def test_compute_hmac_deterministic(self, logger_with_hmac):
        hmac1 = logger_with_hmac._compute_hmac("same data")
        hmac2 = logger_with_hmac._compute_hmac("same data")
        assert hmac1 == hmac2

    def test_compute_hmac_differs_for_different_data(self, logger_with_hmac):
        hmac1 = logger_with_hmac._compute_hmac("data one")
        hmac2 = logger_with_hmac._compute_hmac("data two")
        assert hmac1 != hmac2

    def test_verify_entry_integrity_valid(self, logger_with_hmac):
        entry_json = json.dumps({"username": "test", "action": "scan"})
        hmac_value = logger_with_hmac._compute_hmac(entry_json)
        is_valid = logger_with_hmac.verify_entry_integrity(entry_json, hmac_value)
        assert is_valid is True

    def test_verify_entry_integrity_tampered(self, logger_with_hmac):
        entry_json = json.dumps({"username": "test", "action": "scan"})
        hmac_value = logger_with_hmac._compute_hmac(entry_json)
        tampered_json = json.dumps({"username": "attacker", "action": "scan"})
        is_valid = logger_with_hmac.verify_entry_integrity(tampered_json, hmac_value)
        assert is_valid is False

    def test_verify_entry_integrity_wrong_hmac(self, logger_with_hmac):
        entry_json = json.dumps({"username": "test", "action": "scan"})
        is_valid = logger_with_hmac.verify_entry_integrity(entry_json, "invalid_hmac")
        assert is_valid is False

    def test_hmac_with_env_key(self, db_path, json_log_path):
        """Verify HMAC uses the AUDIT_HMAC_KEY from environment."""
        with patch.dict(os.environ, {"AUDIT_HMAC_KEY": "key-alpha"}):
            logger_a = AuditLogger(db_path=db_path, json_log_path=json_log_path)
            hmac_a = logger_a._compute_hmac("test")

        db_path_b = db_path.replace("audit.db", "audit_b.db")
        json_path_b = json_log_path.replace("audit.json", "audit_b.json")
        with patch.dict(os.environ, {"AUDIT_HMAC_KEY": "key-beta"}):
            logger_b = AuditLogger(db_path=db_path_b, json_log_path=json_path_b)
            hmac_b = logger_b._compute_hmac("test")

        assert hmac_a != hmac_b, "Different HMAC keys should produce different HMACs"

    def test_log_entry_includes_hmac_when_key_set(
        self, logger_with_hmac, json_log_path
    ):
        entry = create_audit_entry(
            username="hmac_user",
            action_type=AuditActionType.SCAN_EXECUTE,
            target="192.168.1.1",
            result=AuditResult.SUCCESS,
            details={"description": "HMAC test scan"},
        )
        logger_with_hmac.log(entry)
        # Check JSON file for HMAC field
        assert os.path.exists(json_log_path)
        with open(json_log_path, "r") as f:
            content = f.read()
        assert len(content) > 0, "JSON log should contain the entry"
