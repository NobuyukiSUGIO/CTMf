"""
Audit Log Recording System

Comprehensive audit log recording and management based on RBAC
Supports HMAC-SHA256 signature for audit log entries
"""

import hashlib
import hmac
import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from common.audit_models import (
    AuditActionType,
    AuditLogEntry,
    AuditResult,
    create_audit_entry,
)
from common.encryption import (
    decrypt_field,
    decrypt_json,
    encrypt_field,
    encrypt_json,
    is_encryption_available,
)


class AuditLogger:
    """Audit log recorder class

    Features:
    - Structured log storage using SQLite database
    - JSON file logging (backup)
    - Thread-safe implementation
    - Fast search functionality
    """

    def __init__(
        self,
        db_path: str = "audit_logs/audit.db",
        json_log_path: str = "audit_logs/audit.json",
        auto_cleanup_days: int = 90,
    ):
        """Initialize

        Args:
            db_path: Path to the SQLite database
            json_log_path: Path to the JSON log file
            auto_cleanup_days: Number of days before automatic deletion (0 to disable)
        """
        self.db_path = db_path
        self.json_log_path = json_log_path
        self.auto_cleanup_days = auto_cleanup_days
        self.lock = threading.Lock()
        self._log_count = 0  # PF-01: Counter-based cleanup tracking
        self._cleanup_interval = 100  # Cleanup every 100 writes

        # HMAC signature key (retrieved from environment variable; no signature if unset)
        _hmac_raw = os.getenv("AUDIT_HMAC_KEY", "")
        self._hmac_key = _hmac_raw.encode("utf-8") if _hmac_raw else None
        if not self._hmac_key:
            _env = os.getenv("ENVIRONMENT", "development")
            if _env == "production":
                print(
                    "[WARNING] AUDIT_HMAC_KEY is not set in production environment. HMAC signature for audit logs is disabled."
                )
            else:
                print(
                    "[INFO] AUDIT_HMAC_KEY not set: HMAC signature for audit logs is disabled (development environment)"
                )

        # Create directories
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        os.makedirs(os.path.dirname(json_log_path), exist_ok=True)

        # Initialize database
        self._init_database()

    def _init_database(self):
        """Initialize database tables"""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    result TEXT NOT NULL,
                    username TEXT,
                    user_role TEXT,
                    user_id INTEGER,
                    target TEXT,
                    target_type TEXT,
                    details TEXT,
                    error_message TEXT,
                    ip_address TEXT,
                    user_agent TEXT,
                    session_id TEXT,
                    source_agent TEXT,
                    target_agent TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # Create indexes (for search optimization)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_timestamp ON audit_logs(timestamp)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_action_type ON audit_logs(action_type)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_username ON audit_logs(username)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_result ON audit_logs(result)")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_user_role ON audit_logs(user_role)"
            )

            conn.commit()

    def log(self, entry: AuditLogEntry):
        """Record an audit log entry

        Args:
            entry: Audit log entry
        """
        with self.lock:
            # Save to SQLite
            self._save_to_db(entry)

            # Append to JSON file
            self._save_to_json(entry)

            # Automatic cleanup (periodically triggered by counter)
            if self.auto_cleanup_days > 0:
                self._log_count += 1
                if self._log_count >= self._cleanup_interval:
                    self._cleanup_old_logs()
                    self._log_count = 0

    def _save_to_db(self, entry: AuditLogEntry):
        """Save to SQLite database (sensitive fields are encrypted)"""
        # Encrypt sensitive fields
        encrypted_details = encrypt_json(entry.details) if entry.details else None
        encrypted_ip = encrypt_field(entry.ip_address) if entry.ip_address else None

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    timestamp, action_type, result, username, user_role, user_id,
                    target, target_type, details, error_message,
                    ip_address, user_agent, session_id,
                    source_agent, target_agent
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
                (
                    entry.timestamp,
                    entry.action_type,
                    entry.result,
                    entry.username,
                    entry.user_role,
                    entry.user_id,
                    entry.target,
                    entry.target_type,
                    encrypted_details,
                    entry.error_message,
                    encrypted_ip,
                    entry.user_agent,
                    entry.session_id,
                    entry.source_agent,
                    entry.target_agent,
                ),
            )
            conn.commit()

    def _compute_hmac(self, data: str) -> str:
        """Compute HMAC-SHA256 signature

        Args:
            data: String to sign

        Returns:
            HMAC-SHA256 signature as hex string. Empty string if key is not set.
        """
        if not self._hmac_key:
            return ""
        return hmac.new(
            self._hmac_key, data.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def verify_entry_integrity(self, entry_json: str, expected_hmac: str) -> bool:
        """Verify HMAC integrity of an audit log entry

        Args:
            entry_json: JSON string of the entry
            expected_hmac: Expected HMAC signature

        Returns:
            True if integrity is verified
        """
        if not self._hmac_key:
            return True  # Always True when signature is not configured
        computed = self._compute_hmac(entry_json)
        return hmac.compare_digest(computed, expected_hmac)

    # OP-06: JSON log rotation size threshold (10MB)
    _JSON_MAX_SIZE = 10 * 1024 * 1024

    def _save_to_json(self, entry: AuditLogEntry):
        """Append to JSON file (with HMAC signature, rotation support)"""
        # Rotation: move to .1 when file size exceeds threshold
        try:
            if (
                os.path.exists(self.json_log_path)
                and os.path.getsize(self.json_log_path) > self._JSON_MAX_SIZE
            ):
                rotated = self.json_log_path + ".1"
                if os.path.exists(rotated):
                    os.remove(rotated)
                os.rename(self.json_log_path, rotated)
        except OSError:
            pass  # Ignore rotation failure and continue writing

        json_str = entry.to_json_string()
        signature = self._compute_hmac(json_str)
        line = (
            json_str
            if not signature
            else json.dumps(
                {
                    "entry": json.loads(json_str),
                    "hmac_sha256": signature,
                },
                ensure_ascii=False,
            )
        )
        with open(self.json_log_path, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def _cleanup_old_logs(self):
        """Automatically delete old logs"""
        cutoff_date = (
            datetime.now() - timedelta(days=self.auto_cleanup_days)
        ).isoformat()

        with sqlite3.connect(self.db_path) as conn:
            conn.execute("DELETE FROM audit_logs WHERE timestamp < ?", (cutoff_date,))
            conn.commit()

    def search(
        self,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        username: Optional[str] = None,
        action_type: Optional[str] = None,
        result: Optional[str] = None,
        user_role: Optional[str] = None,
        target: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """Search audit logs

        Args:
            start_date: Start datetime (ISO 8601 format)
            end_date: End datetime (ISO 8601 format)
            username: Username
            action_type: Action type
            result: Result
            user_role: User role
            target: Operation target
            limit: Number of entries to retrieve
            offset: Offset

        Returns:
            List[Dict]: List of audit log entries
        """
        query = "SELECT * FROM audit_logs WHERE 1=1"
        params = []

        if start_date:
            query += " AND timestamp >= ?"
            params.append(start_date)

        if end_date:
            query += " AND timestamp <= ?"
            params.append(end_date)

        if username:
            query += " AND username = ?"
            params.append(username)

        if action_type:
            query += " AND action_type = ?"
            params.append(action_type)

        if result:
            query += " AND result = ?"
            params.append(result)

        if user_role:
            query += " AND user_role = ?"
            params.append(user_role)

        if target:
            query += " AND target LIKE ?"
            params.append(f"%{target}%")

        # Sort in descending order (newest first)
        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(query, params)
            rows = cursor.fetchall()

            # Convert to dictionary format (decrypt encrypted fields)
            results = []
            for row in rows:
                entry = dict(row)
                # Decrypt details and convert to JSON format
                if entry["details"]:
                    entry["details"] = decrypt_json(entry["details"])
                # Decrypt ip_address
                if entry.get("ip_address"):
                    entry["ip_address"] = decrypt_field(entry["ip_address"])
                results.append(entry)

            return results

    def get_statistics(
        self, start_date: Optional[str] = None, end_date: Optional[str] = None
    ) -> Dict[str, Any]:
        """Get audit log statistics (optimized with aggregation queries)

        Args:
            start_date: Start datetime
            end_date: End datetime

        Returns:
            Dict: Statistics
        """
        # NOTE for static analysis (bandit B608): where_clause below is assembled
        # only from literal fragments ending in "?" placeholders; every caller
        # value travels in `params`. No caller input is interpolated into SQL.
        where_clause = "WHERE 1=1"
        params = []

        if start_date:
            where_clause += " AND timestamp >= ?"
            params.append(start_date)

        if end_date:
            where_clause += " AND timestamp <= ?"
            params.append(end_date)

        with sqlite3.connect(self.db_path) as conn:
            # Total log count
            cursor = conn.execute(
                f"SELECT COUNT(*) FROM audit_logs {where_clause}", params  # nosec B608
            )
            total_logs = cursor.fetchone()[0]

            # Count by action type
            cursor = conn.execute(
                f"""
                SELECT action_type, COUNT(*) as count
                FROM audit_logs {where_clause}
                GROUP BY action_type
                ORDER BY count DESC
            """,
                params,
            )
            action_counts = {row[0]: row[1] for row in cursor.fetchall()}

            # Count by user
            cursor = conn.execute(
                f"""
                SELECT username, COUNT(*) as count
                FROM audit_logs {where_clause} AND username IS NOT NULL
                GROUP BY username
                ORDER BY count DESC
                LIMIT 10
            """,
                params,
            )
            user_counts = {row[0]: row[1] for row in cursor.fetchall()}

            # Count by result
            cursor = conn.execute(
                f"""
                SELECT result, COUNT(*) as count
                FROM audit_logs {where_clause}
                GROUP BY result
            """,
                params,
            )
            result_counts = {row[0]: row[1] for row in cursor.fetchall()}

            # Count by role
            cursor = conn.execute(
                f"""
                SELECT user_role, COUNT(*) as count
                FROM audit_logs {where_clause} AND user_role IS NOT NULL
                GROUP BY user_role
            """,
                params,
            )
            role_counts = {row[0]: row[1] for row in cursor.fetchall()}

            return {
                "total_logs": total_logs,
                "action_counts": action_counts,
                "user_counts": user_counts,
                "result_counts": result_counts,
                "role_counts": role_counts,
                "start_date": start_date,
                "end_date": end_date,
            }

    def archive_old_logs(self, months_to_keep: int = 3) -> Dict[str, Any]:
        """Archive old audit logs to monthly tables and delete from main table

        Args:
            months_to_keep: Number of months to keep in the main table

        Returns:
            Archive result
        """
        cutoff_date = (datetime.now() - timedelta(days=months_to_keep * 30)).isoformat()
        archived_count = 0

        with sqlite3.connect(self.db_path) as conn:
            # Retrieve logs to be archived
            cursor = conn.execute(
                "SELECT * FROM audit_logs WHERE timestamp < ?", (cutoff_date,)
            )
            rows = cursor.fetchall()
            if not rows:
                return {"archived_count": 0, "message": "No logs to archive"}

            # Get column names
            col_names = [desc[0] for desc in cursor.description]

            # Group by month and move to archive tables
            import re as _re

            _month_key_pattern = _re.compile(r"^[0-9]{4}_[0-9]{2}$")

            months_archived = set()
            for row in rows:
                row_dict = dict(zip(col_names, row))
                ts = row_dict.get("timestamp", "")
                month_key = ts[:7].replace("-", "_")  # "2026_01"

                # SQL injection prevention: strictly validate month_key format
                if not _month_key_pattern.match(month_key):
                    continue  # Skip timestamps with invalid format

                table_name = f"audit_logs_archive_{month_key}"

                # Create archive table (if it does not exist)
                conn.execute(f"""
                    CREATE TABLE IF NOT EXISTS {table_name} AS
                    SELECT * FROM audit_logs WHERE 0
                """)

                # Insert record
                placeholders = ", ".join(["?"] * len(row))
                # table_name is validated against _month_key_pattern above;
                # row values are bound via ? placeholders.
                conn.execute(f"INSERT INTO {table_name} VALUES ({placeholders})", row)
                archived_count += 1
                months_archived.add(month_key)

            # Delete from main table
            conn.execute("DELETE FROM audit_logs WHERE timestamp < ?", (cutoff_date,))
            conn.commit()

        return {
            "archived_count": archived_count,
            "months_archived": sorted(months_archived),
            "cutoff_date": cutoff_date,
        }

    def export_to_csv(
        self,
        output_path: str,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
    ):
        """Export audit logs in CSV format

        Args:
            output_path: Output file path
            start_date: Start datetime
            end_date: End datetime
        """
        import csv

        logs = self.search(start_date=start_date, end_date=end_date, limit=1000000)

        with open(output_path, "w", newline="", encoding="utf-8") as f:
            if not logs:
                return

            writer = csv.DictWriter(f, fieldnames=logs[0].keys())
            writer.writeheader()
            writer.writerows(logs)


# Global instance (singleton)
_global_audit_logger: Optional[AuditLogger] = None


def get_audit_logger(
    db_path: str = "audit_logs/audit.db",
    json_log_path: str = "audit_logs/audit.json",
    auto_cleanup_days: int = 90,
) -> AuditLogger:
    """Get global audit logger (singleton)

    Args:
        db_path: Path to the SQLite database
        json_log_path: Path to the JSON log file
        auto_cleanup_days: Number of days before automatic deletion

    Returns:
        AuditLogger: Audit logger instance
    """
    global _global_audit_logger

    if _global_audit_logger is None:
        _global_audit_logger = AuditLogger(
            db_path=db_path,
            json_log_path=json_log_path,
            auto_cleanup_days=auto_cleanup_days,
        )
        if is_encryption_available():
            print(
                "[INFO] Encryption of sensitive audit log fields is enabled (AES-256-GCM)"
            )
        else:
            import os as _os

            if _os.getenv("ENVIRONMENT", "development") == "production":
                print(
                    "[WARNING] AUDIT_ENCRYPTION_KEY is not set in production environment. Sensitive audit log fields will be stored in plaintext."
                )

    return _global_audit_logger


# Convenience functions


def log_user_login(
    username: str,
    user_role: str,
    success: bool,
    ip_address: Optional[str] = None,
    error_message: Optional[str] = None,
):
    """Record user login"""
    logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=(
            AuditActionType.USER_LOGIN if success else AuditActionType.USER_LOGIN_FAILED
        ),
        result=AuditResult.SUCCESS if success else AuditResult.FAILURE,
        username=username,
        user_role=user_role if success else None,
        ip_address=ip_address,
        error_message=error_message,
    )
    logger.log(entry)


def log_permission_check(
    username: str,
    user_role: str,
    action: str,
    allowed: bool,
    target: Optional[str] = None,
):
    """Record permission check"""
    logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=(
            AuditActionType.PERMISSION_CHECK
            if allowed
            else AuditActionType.PERMISSION_DENIED
        ),
        result=AuditResult.SUCCESS if allowed else AuditResult.DENIED,
        username=username,
        user_role=user_role,
        target=target,
        details={"action": action},
    )
    logger.log(entry)


def log_agent_communication(
    source_agent: str,
    target_agent: str,
    action: str,
    success: bool,
    details: Optional[Dict] = None,
):
    """Record inter-agent communication"""
    logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=AuditActionType.AGENT_COMMUNICATE,
        result=AuditResult.SUCCESS if success else AuditResult.ERROR,
        source_agent=source_agent,
        target_agent=target_agent,
        details={"action": action, **(details or {})},
    )
    logger.log(entry)


def log_scan_execution(
    username: str, user_role: str, target_host: str, scan_type: str, success: bool
):
    """Record scan execution"""
    logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=AuditActionType.SCAN_EXECUTE,
        result=AuditResult.SUCCESS if success else AuditResult.ERROR,
        username=username,
        user_role=user_role,
        target=target_host,
        target_type="host",
        details={"scan_type": scan_type},
    )
    logger.log(entry)


def log_report_access(username: str, user_role: str, report_id: str, action: str):
    """Record report access"""
    logger = get_audit_logger()
    action_map = {
        "view": AuditActionType.REPORT_VIEW,
        "download": AuditActionType.REPORT_DOWNLOAD,
        "delete": AuditActionType.REPORT_DELETE,
    }
    entry = create_audit_entry(
        action_type=action_map.get(action, AuditActionType.REPORT_VIEW),
        result=AuditResult.SUCCESS,
        username=username,
        user_role=user_role,
        target=report_id,
        target_type="report",
    )
    logger.log(entry)
