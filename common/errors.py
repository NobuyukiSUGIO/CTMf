#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Custom exceptions and error responses

Defines common error types for all agents and unifies error handling.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Optional

# ============================================================
# Custom exception classes
# ============================================================


class AgentBaseError(Exception):
    """Base class for all agent errors"""

    pass


class NmapError(AgentBaseError):
    """Error related to Nmap execution"""

    pass


class NmapNotFoundError(NmapError):
    """Nmap is not found"""

    pass


class NmapTimeoutError(NmapError):
    """Nmap execution timed out"""

    def __init__(self, timeout_seconds: int):
        self.timeout_seconds = timeout_seconds
        super().__init__(
            f"Nmap execution timed out (exceeded {timeout_seconds} seconds)"
        )


class A2ACommunicationError(AgentBaseError):
    """A2A protocol communication error"""

    def __init__(self, source: str, target: str, detail: str = ""):
        self.source = source
        self.target = target
        super().__init__(f"A2A communication error ({source} -> {target}): {detail}")


class ScanTimeoutError(AgentBaseError):
    """Scan timeout error"""

    def __init__(self, scan_type: str, timeout_seconds: int):
        self.scan_type = scan_type
        self.timeout_seconds = timeout_seconds
        super().__init__(f"{scan_type} timed out (exceeded {timeout_seconds} seconds)")


class ValidationError(AgentBaseError):
    """Input validation error"""

    pass


class ConfigurationError(AgentBaseError):
    """Configuration error"""

    pass


# ============================================================
# Standardized error response class
# ============================================================


@dataclass
class ErrorResponse:
    """Standardized error response

    Unifies error responses returned by tool functions across all agents.
    """

    error: str
    error_type: str = "unknown"
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    details: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary format"""
        result = {
            "error": self.error,
            "error_type": self.error_type,
            "timestamp": self.timestamp,
        }
        if self.details:
            result["details"] = self.details
        return result

    @classmethod
    def from_exception(
        cls, exc: Exception, error_type: Optional[str] = None
    ) -> "ErrorResponse":
        """Create an ErrorResponse from an exception"""
        return cls(
            error=str(exc),
            error_type=error_type or type(exc).__name__,
        )

    @classmethod
    def nmap_not_found(cls) -> "ErrorResponse":
        """Standard response when Nmap is not found"""
        return cls(
            error="nmap not found. Please install it.",
            error_type="NmapNotFoundError",
        )

    @classmethod
    def nmap_timeout(cls, timeout_seconds: int) -> "ErrorResponse":
        """Standard response for Nmap timeout"""
        return cls(
            error=f"Nmap execution timed out (exceeded {timeout_seconds} seconds).",
            error_type="NmapTimeoutError",
            details={"timeout_seconds": timeout_seconds},
        )

    @classmethod
    def validation_error(cls, message: str) -> "ErrorResponse":
        """Standard response for validation error"""
        return cls(
            error=message,
            error_type="ValidationError",
        )
