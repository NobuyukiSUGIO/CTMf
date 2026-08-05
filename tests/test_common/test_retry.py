"""
Unit tests for common/retry.py

Tests for retry mechanism:
- Retry with exponential backoff
- Maximum retry count
- Exception handling
"""

import time
from unittest.mock import MagicMock, call, patch

import pytest

from common.retry import retry_with_backoff


def _make_mock(side_effect=None, return_value=None):
    """Helper to create a Mock with __name__ attribute"""
    mock = MagicMock(side_effect=side_effect, return_value=return_value)
    mock.__name__ = "mock_function"
    mock.__qualname__ = "mock_function"
    mock.__module__ = "test_retry"
    return mock


class TestRetryMechanism:
    """Basic tests for retry mechanism"""

    def test_success_on_first_try(self):
        """Case where success occurs on first try"""
        mock_func = _make_mock(return_value="success")
        decorated_func = retry_with_backoff(max_retries=3, backoff_factor=2)(mock_func)
        result = decorated_func()
        assert result == "success"
        assert mock_func.call_count == 1

    @patch("common.retry.time.sleep")
    def test_success_on_second_try(self, mock_sleep):
        """Case where success occurs on second try"""
        mock_func = _make_mock(side_effect=[Exception("error"), "success"])
        decorated_func = retry_with_backoff(max_retries=3, backoff_factor=2)(mock_func)
        result = decorated_func()
        assert result == "success"
        assert mock_func.call_count == 2

    @patch("common.retry.time.sleep")
    def test_success_on_third_try(self, mock_sleep):
        """Case where success occurs on third try"""
        mock_func = _make_mock(
            side_effect=[Exception("error1"), Exception("error2"), "success"]
        )
        decorated_func = retry_with_backoff(max_retries=3, backoff_factor=2)(mock_func)
        result = decorated_func()
        assert result == "success"
        assert mock_func.call_count == 3

    @patch("common.retry.time.sleep")
    def test_all_retries_fail(self, mock_sleep):
        """Case where all retries fail"""
        mock_func = _make_mock(side_effect=Exception("persistent error"))
        decorated_func = retry_with_backoff(max_retries=3, backoff_factor=2)(mock_func)
        with pytest.raises(Exception, match="persistent error"):
            decorated_func()
        assert mock_func.call_count == 3

    def test_max_retries_one(self):
        """When max_retries=1, only one attempt is made"""
        mock_func = _make_mock(side_effect=Exception("error"))
        decorated_func = retry_with_backoff(max_retries=1, backoff_factor=2)(mock_func)
        with pytest.raises(Exception):
            decorated_func()
        assert mock_func.call_count == 1


class TestBackoffTiming:
    """Tests for backoff timing"""

    @patch("common.retry.time.sleep")
    def test_backoff_timing_default(self, mock_sleep):
        """Timing with default backoff factor (2)"""
        mock_func = _make_mock(
            side_effect=[Exception("error1"), Exception("error2"), "success"]
        )
        decorated_func = retry_with_backoff(max_retries=3, backoff_factor=2)(mock_func)
        decorated_func()
        # After 1st failure: 2^0 = 1 second wait
        # After 2nd failure: 2^1 = 2 seconds wait
        assert mock_sleep.call_count == 2
        assert mock_sleep.call_args_list[0] == call(1)
        assert mock_sleep.call_args_list[1] == call(2)

    @patch("common.retry.time.sleep")
    def test_backoff_timing_custom_factor(self, mock_sleep):
        """Timing with custom backoff factor (3)"""
        mock_func = _make_mock(
            side_effect=[Exception("error1"), Exception("error2"), "success"]
        )
        decorated_func = retry_with_backoff(max_retries=3, backoff_factor=3)(mock_func)
        decorated_func()
        assert mock_sleep.call_count == 2
        assert mock_sleep.call_args_list[0] == call(1)
        assert mock_sleep.call_args_list[1] == call(3)

    @patch("common.retry.time.sleep")
    def test_backoff_no_sleep_on_success(self, mock_sleep):
        """No sleep on success"""
        mock_func = _make_mock(return_value="success")
        decorated_func = retry_with_backoff(max_retries=3, backoff_factor=2)(mock_func)
        decorated_func()
        assert mock_sleep.call_count == 0

    @patch("common.retry.time.sleep")
    def test_backoff_no_sleep_on_last_attempt(self, mock_sleep):
        """No sleep after the last attempt fails"""
        mock_func = _make_mock(side_effect=Exception("error"))
        decorated_func = retry_with_backoff(max_retries=3, backoff_factor=2)(mock_func)
        with pytest.raises(Exception):
            decorated_func()
        # Sleep after 1st and 2nd failures. No sleep after 3rd (last) attempt
        assert mock_sleep.call_count == 2


class TestFunctionArguments:
    """Tests for function argument preservation"""

    def test_positional_arguments(self):
        """Positional arguments are passed correctly"""
        mock_func = _make_mock(return_value="success")
        decorated_func = retry_with_backoff(max_retries=3)(mock_func)
        result = decorated_func("arg1", "arg2", "arg3")
        assert result == "success"
        mock_func.assert_called_with("arg1", "arg2", "arg3")

    def test_keyword_arguments(self):
        """Keyword arguments are passed correctly"""
        mock_func = _make_mock(return_value="success")
        decorated_func = retry_with_backoff(max_retries=3)(mock_func)
        result = decorated_func(key1="value1", key2="value2")
        assert result == "success"
        mock_func.assert_called_with(key1="value1", key2="value2")

    def test_mixed_arguments(self):
        """Mixed positional and keyword arguments"""
        mock_func = _make_mock(return_value="success")
        decorated_func = retry_with_backoff(max_retries=3)(mock_func)
        result = decorated_func("arg1", key1="value1")
        assert result == "success"
        mock_func.assert_called_with("arg1", key1="value1")

    @patch("common.retry.time.sleep")
    def test_arguments_preserved_on_retry(self, mock_sleep):
        """Arguments are preserved on retry"""
        mock_func = _make_mock(side_effect=[Exception("error"), "success"])
        decorated_func = retry_with_backoff(max_retries=3)(mock_func)
        result = decorated_func("arg1", key1="value1")
        assert result == "success"
        assert mock_func.call_count == 2
        assert mock_func.call_args_list[0] == call("arg1", key1="value1")
        assert mock_func.call_args_list[1] == call("arg1", key1="value1")


class TestExceptionTypes:
    """Tests for exception type handling"""

    @patch("common.retry.time.sleep")
    def test_value_error_retry(self, mock_sleep):
        """Retries on ValueError"""
        mock_func = _make_mock(side_effect=[ValueError("error"), "success"])
        decorated_func = retry_with_backoff(max_retries=3)(mock_func)
        result = decorated_func()
        assert result == "success"
        assert mock_func.call_count == 2

    @patch("common.retry.time.sleep")
    def test_runtime_error_retry(self, mock_sleep):
        """Retries on RuntimeError"""
        mock_func = _make_mock(side_effect=[RuntimeError("error"), "success"])
        decorated_func = retry_with_backoff(max_retries=3)(mock_func)
        result = decorated_func()
        assert result == "success"
        assert mock_func.call_count == 2

    @patch("common.retry.time.sleep")
    def test_custom_exception_retry(self, mock_sleep):
        """Retries on custom exception"""

        class CustomError(Exception):
            pass

        mock_func = _make_mock(side_effect=[CustomError("error"), "success"])
        decorated_func = retry_with_backoff(max_retries=3)(mock_func)
        result = decorated_func()
        assert result == "success"
        assert mock_func.call_count == 2


class TestRealWorldScenarios:
    """Tests for real-world usage scenarios"""

    @patch("common.retry.time.sleep")
    def test_network_timeout_scenario(self, mock_sleep):
        """Network timeout scenario"""
        mock_func = _make_mock(
            side_effect=[
                TimeoutError("Connection timeout"),
                TimeoutError("Connection timeout"),
                {"status": "success", "data": "response"},
            ]
        )
        decorated_func = retry_with_backoff(max_retries=3, backoff_factor=2)(mock_func)
        result = decorated_func()
        assert result["status"] == "success"
        assert mock_func.call_count == 3
        assert mock_sleep.call_count == 2

    @patch("common.retry.time.sleep")
    def test_api_rate_limit_scenario(self, mock_sleep):
        """API rate limit scenario"""
        mock_func = _make_mock(
            side_effect=[
                Exception("Rate limit exceeded"),
                {"status": 200, "data": "response"},
            ]
        )
        decorated_func = retry_with_backoff(max_retries=3, backoff_factor=2)(mock_func)
        result = decorated_func()
        assert result["status"] == 200
        assert mock_func.call_count == 2
        assert mock_sleep.call_args_list[0] == call(1)


@pytest.mark.parametrize(
    "max_retries,failures,expected_calls",
    [
        (1, 0, 1),
        (3, 1, 2),
        (3, 2, 3),
        (5, 4, 5),
    ],
)
@patch("common.retry.time.sleep")
def test_retry_count_matrix(mock_sleep, max_retries, failures, expected_calls):
    """Parameterized test for retry counts"""
    side_effects = [Exception("error")] * failures + ["success"]
    mock_func = _make_mock(side_effect=side_effects)
    decorated_func = retry_with_backoff(max_retries=max_retries)(mock_func)
    result = decorated_func()
    assert result == "success"
    assert mock_func.call_count == expected_calls
