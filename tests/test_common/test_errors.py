"""
Unit tests for common/errors.py
"""

import pytest

from common.errors import (
    A2ACommunicationError,
    AgentBaseError,
    ConfigurationError,
    ErrorResponse,
    NmapError,
    NmapNotFoundError,
    NmapTimeoutError,
    ScanTimeoutError,
    ValidationError,
)


class TestExceptionHierarchy:
    """Tests for exception class inheritance hierarchy"""

    def test_nmap_error_is_agent_base(self):
        assert issubclass(NmapError, AgentBaseError)

    def test_nmap_not_found_is_nmap_error(self):
        assert issubclass(NmapNotFoundError, NmapError)

    def test_nmap_timeout_is_nmap_error(self):
        assert issubclass(NmapTimeoutError, NmapError)

    def test_a2a_communication_is_agent_base(self):
        assert issubclass(A2ACommunicationError, AgentBaseError)

    def test_scan_timeout_is_agent_base(self):
        assert issubclass(ScanTimeoutError, AgentBaseError)

    def test_validation_is_agent_base(self):
        assert issubclass(ValidationError, AgentBaseError)

    def test_configuration_is_agent_base(self):
        assert issubclass(ConfigurationError, AgentBaseError)


class TestNmapTimeoutError:
    """Tests for NmapTimeoutError"""

    def test_message_contains_timeout(self):
        """Error message contains the timeout duration in seconds"""
        err = NmapTimeoutError(120)
        assert "120" in str(err)
        assert err.timeout_seconds == 120


class TestA2ACommunicationError:
    """Tests for A2ACommunicationError"""

    def test_message_contains_source_and_target(self):
        """Error message contains source and target"""
        err = A2ACommunicationError("sb2_agent", "sb3_agent", "connection refused")
        assert "sb2_agent" in str(err)
        assert "sb3_agent" in str(err)
        assert err.source == "sb2_agent"
        assert err.target == "sb3_agent"


class TestScanTimeoutError:
    """Tests for ScanTimeoutError"""

    def test_message(self):
        err = ScanTimeoutError("vulnerability_scan", 600)
        assert "vulnerability_scan" in str(err)
        assert "600" in str(err)
        assert err.scan_type == "vulnerability_scan"
        assert err.timeout_seconds == 600


class TestErrorResponse:
    """Tests for ErrorResponse"""

    def test_basic_creation(self):
        """Basic ErrorResponse can be created"""
        er = ErrorResponse(error="something failed", error_type="TestError")
        assert er.error == "something failed"
        assert er.error_type == "TestError"
        assert er.timestamp  # Timestamp is automatically set

    def test_to_dict(self):
        """to_dict returns the correct dictionary"""
        er = ErrorResponse(error="test", error_type="TestError")
        d = er.to_dict()
        assert d["error"] == "test"
        assert d["error_type"] == "TestError"
        assert "timestamp" in d
        assert "details" not in d  # details is not included when None

    def test_to_dict_with_details(self):
        """to_dict with details returns the correct result"""
        er = ErrorResponse(
            error="test",
            error_type="TestError",
            details={"key": "value"},
        )
        d = er.to_dict()
        assert d["details"] == {"key": "value"}

    def test_from_exception(self):
        """ErrorResponse can be generated from an exception via from_exception"""
        exc = ValueError("invalid value")
        er = ErrorResponse.from_exception(exc)
        assert er.error == "invalid value"
        assert er.error_type == "ValueError"

    def test_from_exception_with_custom_type(self):
        """Custom error type can be specified with from_exception"""
        exc = Exception("generic")
        er = ErrorResponse.from_exception(exc, error_type="CustomError")
        assert er.error_type == "CustomError"

    def test_nmap_not_found(self):
        """Test for nmap_not_found factory method"""
        er = ErrorResponse.nmap_not_found()
        assert "nmap" in er.error.lower()
        assert er.error_type == "NmapNotFoundError"

    def test_nmap_timeout(self):
        """Test for nmap_timeout factory method"""
        er = ErrorResponse.nmap_timeout(300)
        assert "300" in er.error
        assert er.error_type == "NmapTimeoutError"
        assert er.details["timeout_seconds"] == 300

    def test_validation_error(self):
        """Test for validation_error factory method"""
        er = ErrorResponse.validation_error("invalid input")
        assert er.error == "invalid input"
        assert er.error_type == "ValidationError"
