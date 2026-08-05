"""
Unit tests for common/circuit_breaker.py
"""

import time

import pytest

from common.circuit_breaker import CircuitBreaker, CircuitBreakerOpenError, CircuitState


class TestCircuitBreakerInit:
    """Tests for initialization"""

    def test_default_state_is_closed(self):
        """Initial state is CLOSED"""
        cb = CircuitBreaker(service_name="test")
        assert cb.state == CircuitState.CLOSED

    def test_default_parameters(self):
        """Default parameters are correct"""
        cb = CircuitBreaker()
        assert cb.failure_threshold == 5
        assert cb.recovery_timeout == 60.0
        assert cb.success_threshold == 2

    def test_custom_parameters(self):
        """Custom parameters can be set"""
        cb = CircuitBreaker(
            service_name="custom",
            failure_threshold=3,
            recovery_timeout=30.0,
            success_threshold=1,
        )
        assert cb.service_name == "custom"
        assert cb.failure_threshold == 3
        assert cb.recovery_timeout == 30.0
        assert cb.success_threshold == 1


class TestCircuitBreakerClosedState:
    """Tests for CLOSED state"""

    def test_allow_request_when_closed(self):
        """Requests are allowed in CLOSED state"""
        cb = CircuitBreaker(service_name="test")
        assert cb.allow_request() is True

    def test_success_resets_failure_count(self):
        """Recording success resets the failure count"""
        cb = CircuitBreaker(service_name="test", failure_threshold=5)
        cb.record_failure()
        cb.record_failure()
        assert cb._failure_count == 2
        cb.record_success()
        assert cb._failure_count == 0

    def test_stays_closed_below_threshold(self):
        """Remains CLOSED when failures are below the threshold"""
        cb = CircuitBreaker(service_name="test", failure_threshold=3)
        cb.record_failure()
        cb.record_failure()
        assert cb.state == CircuitState.CLOSED
        assert cb.allow_request() is True


class TestCircuitBreakerOpenState:
    """Tests for OPEN state"""

    def test_transitions_to_open_at_threshold(self):
        """Transitions to OPEN when the threshold is reached"""
        cb = CircuitBreaker(service_name="test", failure_threshold=3)
        for _ in range(3):
            cb.record_failure()
        assert cb.state == CircuitState.OPEN

    def test_deny_request_when_open(self):
        """Requests are denied in OPEN state"""
        cb = CircuitBreaker(service_name="test", failure_threshold=2)
        cb.record_failure()
        cb.record_failure()
        assert cb.allow_request() is False

    def test_get_retry_after_when_open(self):
        """retry_after returns a positive value in OPEN state"""
        cb = CircuitBreaker(
            service_name="test", failure_threshold=2, recovery_timeout=60.0
        )
        cb.record_failure()
        cb.record_failure()
        retry = cb.get_retry_after()
        assert retry > 0
        assert retry <= 60.0

    def test_get_retry_after_when_closed(self):
        """retry_after returns 0 in CLOSED state"""
        cb = CircuitBreaker(service_name="test")
        assert cb.get_retry_after() == 0.0


class TestCircuitBreakerHalfOpenState:
    """Tests for HALF_OPEN state"""

    def test_transitions_to_half_open_after_timeout(self):
        """Transitions to HALF_OPEN after recovery_timeout"""
        cb = CircuitBreaker(
            service_name="test",
            failure_threshold=2,
            recovery_timeout=0.1,  # 100ms
        )
        cb.record_failure()
        cb.record_failure()
        assert cb.state == CircuitState.OPEN

        time.sleep(0.15)
        assert cb.state == CircuitState.HALF_OPEN

    def test_allow_request_when_half_open(self):
        """Requests are allowed in HALF_OPEN state"""
        cb = CircuitBreaker(
            service_name="test",
            failure_threshold=2,
            recovery_timeout=0.1,
        )
        cb.record_failure()
        cb.record_failure()
        time.sleep(0.15)
        assert cb.allow_request() is True

    def test_half_open_to_closed_on_success(self):
        """Transitions back to CLOSED after consecutive successes in HALF_OPEN"""
        cb = CircuitBreaker(
            service_name="test",
            failure_threshold=2,
            recovery_timeout=0.1,
            success_threshold=2,
        )
        cb.record_failure()
        cb.record_failure()
        time.sleep(0.15)
        assert cb.state == CircuitState.HALF_OPEN

        cb.record_success()
        assert cb.state == CircuitState.HALF_OPEN  # Still only 1st success
        cb.record_success()
        assert cb.state == CircuitState.CLOSED  # CLOSED after 2 successes

    def test_half_open_to_open_on_failure(self):
        """Transitions back to OPEN immediately on failure in HALF_OPEN"""
        cb = CircuitBreaker(
            service_name="test",
            failure_threshold=2,
            recovery_timeout=0.1,
        )
        cb.record_failure()
        cb.record_failure()
        time.sleep(0.15)
        assert cb.state == CircuitState.HALF_OPEN

        cb.record_failure()
        assert cb.state == CircuitState.OPEN


class TestCircuitBreakerReset:
    """Tests for reset functionality"""

    def test_manual_reset(self):
        """Manual reset returns to CLOSED state"""
        cb = CircuitBreaker(service_name="test", failure_threshold=2)
        cb.record_failure()
        cb.record_failure()
        assert cb.state == CircuitState.OPEN

        cb.reset()
        assert cb.state == CircuitState.CLOSED
        assert cb._failure_count == 0
        assert cb._success_count == 0


class TestCircuitBreakerStats:
    """Tests for statistics information"""

    def test_get_stats(self):
        """Statistics information is retrieved correctly"""
        cb = CircuitBreaker(service_name="test_service", failure_threshold=5)
        cb.record_failure()
        cb.record_failure()

        stats = cb.get_stats()
        assert stats["service_name"] == "test_service"
        assert stats["state"] == "closed"
        assert stats["failure_count"] == 2
        assert stats["failure_threshold"] == 5


class TestCircuitBreakerOpenError:
    """Tests for CircuitBreakerOpenError"""

    def test_error_message(self):
        """Error message contains the service name"""
        err = CircuitBreakerOpenError("sb3_agent", 30.0)
        assert "sb3_agent" in str(err)
        assert err.service_name == "sb3_agent"
        assert err.retry_after == 30.0
