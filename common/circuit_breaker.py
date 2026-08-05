#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Circuit Breaker Pattern

Temporarily blocks connections to a service upon consecutive failures to prevent overload.
"""

import threading
import time
from enum import Enum
from typing import Optional


class CircuitState(Enum):
    """Circuit breaker states"""

    CLOSED = "closed"  # Normal operation
    OPEN = "open"  # Blocked (requests rejected)
    HALF_OPEN = "half_open"  # Test communication in progress


class CircuitBreakerOpenError(Exception):
    """Raised when a request is rejected because the circuit breaker is in OPEN state"""

    def __init__(self, service_name: str, retry_after: float):
        self.service_name = service_name
        self.retry_after = retry_after
        super().__init__(
            f"Circuit breaker is OPEN for '{service_name}'. "
            f"Retry after {retry_after:.0f}s."
        )


class CircuitBreaker:
    """Circuit Breaker

    Transitions to OPEN state when the number of consecutive failures exceeds the threshold,
    then enters HALF_OPEN state after a specified timeout to perform test communication.

    Args:
        service_name: Target service name (for logging)
        failure_threshold: Number of consecutive failures before transitioning to OPEN (default: 5)
        recovery_timeout: Seconds to wait before transitioning from OPEN to HALF_OPEN (default: 60)
        success_threshold: Number of consecutive successes required to transition from HALF_OPEN to CLOSED (default: 2)
    """

    def __init__(
        self,
        service_name: str = "unknown",
        failure_threshold: int = 5,
        recovery_timeout: float = 60.0,
        success_threshold: int = 2,
    ):
        self.service_name = service_name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.success_threshold = success_threshold

        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._success_count = 0
        self._last_failure_time: Optional[float] = None
        self._lock = threading.Lock()

    @property
    def state(self) -> CircuitState:
        """Get current state (with automatic OPEN to HALF_OPEN transition)"""
        with self._lock:
            if self._state == CircuitState.OPEN:
                if (
                    self._last_failure_time
                    and time.time() - self._last_failure_time >= self.recovery_timeout
                ):
                    self._state = CircuitState.HALF_OPEN
                    self._success_count = 0
            return self._state

    def allow_request(self) -> bool:
        """Determine whether a request is allowed

        Returns:
            True: Request allowed
            False: Request rejected (OPEN state)
        """
        current_state = self.state
        if current_state == CircuitState.CLOSED:
            return True
        elif current_state == CircuitState.HALF_OPEN:
            return True  # Allow test communication
        else:
            return False

    def record_success(self) -> None:
        """Record a success"""
        with self._lock:
            if self._state == CircuitState.HALF_OPEN:
                self._success_count += 1
                if self._success_count >= self.success_threshold:
                    self._state = CircuitState.CLOSED
                    self._failure_count = 0
                    self._success_count = 0
            elif self._state == CircuitState.CLOSED:
                self._failure_count = 0

    def record_failure(self) -> None:
        """Record a failure"""
        with self._lock:
            self._failure_count += 1
            self._last_failure_time = time.time()

            if self._state == CircuitState.HALF_OPEN:
                # Failure during HALF_OPEN immediately reverts to OPEN
                self._state = CircuitState.OPEN
                self._success_count = 0
            elif self._state == CircuitState.CLOSED:
                if self._failure_count >= self.failure_threshold:
                    self._state = CircuitState.OPEN

    def get_retry_after(self) -> float:
        """Get remaining time (in seconds) until the OPEN state is lifted"""
        with self._lock:
            if self._state != CircuitState.OPEN or not self._last_failure_time:
                return 0.0
            elapsed = time.time() - self._last_failure_time
            remaining = self.recovery_timeout - elapsed
            return max(0.0, remaining)

    def reset(self) -> None:
        """Manual reset"""
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failure_count = 0
            self._success_count = 0
            self._last_failure_time = None

    def get_stats(self) -> dict:
        """Get statistics"""
        return {
            "service_name": self.service_name,
            "state": self.state.value,
            "failure_count": self._failure_count,
            "success_count": self._success_count,
            "failure_threshold": self.failure_threshold,
            "recovery_timeout": self.recovery_timeout,
        }
