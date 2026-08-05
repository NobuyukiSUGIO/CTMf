#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unified retry mechanism
"""

import time
from datetime import datetime
from functools import wraps


def log_retry(func_name, attempt, max_retries, wait_time, error):
    """Output retry log"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(
        f"[{timestamp}] retry (WARNING): {func_name} failed - {error}. Retrying in {wait_time} seconds ({attempt}/{max_retries})"
    )


def retry_with_backoff(max_retries=3, backoff_factor=2, exceptions=(Exception,)):
    """
    Retry decorator with exponential backoff

    Args:
        max_retries: Maximum number of retries (default: 3)
        backoff_factor: Backoff multiplier (default: 2)
        exceptions: Tuple of exceptions to catch (default: Exception)

    Usage:
        @retry_with_backoff(max_retries=3, backoff_factor=2)
        def risky_function():
            # Risky operation
            pass
    """

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            for attempt in range(1, max_retries + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions as e:
                    if attempt == max_retries:
                        # Re-raise exception on the last attempt failure
                        raise

                    wait_time = backoff_factor ** (attempt - 1)
                    log_retry(func.__name__, attempt, max_retries, wait_time, str(e))
                    time.sleep(wait_time)

            # Should not reach here, but just in case
            raise RuntimeError(f"{func.__name__} failed after {max_retries} retries")

        return wrapper

    return decorator


def retry_with_linear_backoff(max_retries=3, wait_time=1, exceptions=(Exception,)):
    """
    Retry decorator with linear backoff

    Args:
        max_retries: Maximum number of retries (default: 3)
        wait_time: Wait time in seconds (default: 1)
        exceptions: Tuple of exceptions to catch (default: Exception)

    Usage:
        @retry_with_linear_backoff(max_retries=5, wait_time=2)
        def risky_function():
            # Risky operation
            pass
    """

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            for attempt in range(1, max_retries + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions as e:
                    if attempt == max_retries:
                        raise

                    log_retry(func.__name__, attempt, max_retries, wait_time, str(e))
                    time.sleep(wait_time)

            raise RuntimeError(f"{func.__name__} failed after {max_retries} retries")

        return wrapper

    return decorator
