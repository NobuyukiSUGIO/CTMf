"""
Audit Log Data Models

Structure definitions for audit logs based on RBAC
"""

from dataclasses import asdict, dataclass
from datetime import datetime
from enum import Enum
from typing import Any, Dict, Optional


class AuditActionType(Enum):
    """Action types subject to auditing"""

    # Authentication related
    USER_LOGIN = "user.login"
    USER_LOGOUT = "user.logout"
    USER_LOGIN_FAILED = "user.login_failed"
    USER_PASSWORD_CHANGE = "user.password_change"

    # User management (admin only)
    USER_CREATE = "user.create"
    USER_UPDATE = "user.update"
    USER_DELETE = "user.delete"
    USER_ROLE_CHANGE = "user.role_change"

    # Scan and diagnostics
    SCAN_EXECUTE = "scan.execute"
    SCAN_CANCEL = "scan.cancel"
    VULN_SCAN_EXECUTE = "vuln_scan.execute"

    # Reports
    REPORT_VIEW = "report.view"
    REPORT_DOWNLOAD = "report.download"
    REPORT_DELETE = "report.delete"
    REPORT_SAVE = "report.save"

    # Inter-agent communication
    AGENT_COMMUNICATE = "agent.communicate"
    AGENT_TOOL_CALL = "agent.tool_call"

    # Permission related
    PERMISSION_CHECK = "permission.check"
    PERMISSION_DENIED = "permission.denied"

    # System management
    SYSTEM_CONFIG_CHANGE = "system.config_change"
    SYSTEM_SHUTDOWN = "system.shutdown"

    # Audit log viewing
    AUDIT_LOG_VIEW = "audit_log.view"
    AUDIT_LOG_EXPORT = "audit_log.export"


class AuditResult(Enum):
    """Audit log result"""

    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"
    ERROR = "error"


@dataclass
class AuditLogEntry:
    """Audit log entry"""

    # Required fields
    timestamp: str  # ISO 8601 format
    action_type: str  # AuditActionType.value
    result: str  # AuditResult.value

    # User information
    username: Optional[str] = None
    user_role: Optional[str] = None
    user_id: Optional[int] = None

    # Action details
    target: Optional[str] = (
        None  # Operation target (e.g., "192.168.1.100", "report_123", "user_bob")
    )
    target_type: Optional[str] = None  # Target type (e.g., "host", "report", "user")

    # Additional information
    details: Optional[Dict[str, Any]] = None  # Detailed information (JSON format)
    error_message: Optional[str] = None  # Error message

    # Network information
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None

    # Session information
    session_id: Optional[str] = None

    # For inter-agent communication
    source_agent: Optional[str] = None  # Source agent
    target_agent: Optional[str] = None  # Destination agent

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary format"""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditLogEntry":
        """Create from dictionary"""
        return cls(**data)

    def to_json_string(self) -> str:
        """Convert to JSON string"""
        import json

        return json.dumps(self.to_dict(), ensure_ascii=False)


def create_audit_entry(
    action_type: AuditActionType,
    result: AuditResult,
    username: Optional[str] = None,
    user_role: Optional[str] = None,
    target: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    **kwargs,
) -> AuditLogEntry:
    """Helper function to create an audit log entry

    Args:
        action_type: Action type
        result: Result
        username: Username
        user_role: User role
        target: Operation target
        details: Detailed information
        **kwargs: Other fields

    Returns:
        AuditLogEntry: Audit log entry
    """
    return AuditLogEntry(
        timestamp=datetime.now().isoformat(),
        action_type=action_type.value,
        result=result.value,
        username=username,
        user_role=user_role,
        target=target,
        details=details,
        **kwargs,
    )
