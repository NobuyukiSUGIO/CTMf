#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A2A Communication Utilities

Consolidates the duplicated send_to_sb3_sync from sub2_agent / sub4_agent.
send_to_agent_sync: A generic version capable of sending to any target agent.
"""

import asyncio
import concurrent.futures
import random
import time
from typing import Optional

from strands_tools.a2a_client import A2AClientToolProvider

from common.circuit_breaker import CircuitBreaker
from common.constants import (
    A2A_BACKOFF_BASE,
    A2A_BACKOFF_JITTER,
    A2A_MAX_RETRIES,
    A2A_TIMEOUT,
    SB3_AGENT_URL,
)
from common.logging_config import log_console


def send_to_agent_sync(
    report: str,
    *,
    target_agent_url: str,
    target_agent_name: str,
    agent_name: str,
    provider: A2AClientToolProvider,
    circuit_breaker: CircuitBreaker,
    max_retries: int = A2A_MAX_RETRIES,
    sender_agent_id: str = "",
) -> dict:
    """Synchronously send to any target agent via A2A protocol (with retry + circuit breaker).

    R1 (verification-gated acceptance) compliant: sends with HMAC signature attached.

    Args:
        report: The report string to send
        target_agent_url: URL of the destination agent
        target_agent_name: Name of the destination agent (for log output)
        agent_name: Name of the calling agent (for log output)
        provider: A2AClientToolProvider instance
        circuit_breaker: CircuitBreaker instance
        max_retries: Maximum number of retries
        sender_agent_id: Agent ID in the ZT framework (for HMAC signing)
    """
    # Attach HMAC signature (R1: verification-gated acceptance)
    message_hmac = ""
    if sender_agent_id:
        try:
            from common.zt_middleware import zt_compute_message_hmac

            message_hmac = zt_compute_message_hmac(sender_agent_id, report)
        except Exception:
            pass  # Skip if ZT middleware is not initialized

    # Build message with HMAC
    if message_hmac:
        # Append HMAC header to end of message (receiver separates and verifies)
        report_with_hmac = (
            f"{report}\n\n---ZT-HMAC---\nSENDER:{sender_agent_id}\nHMAC:{message_hmac}"
        )
    else:
        report_with_hmac = report

    # Circuit breaker check
    if not circuit_breaker.allow_request():
        retry_after = circuit_breaker.get_retry_after()
        log_console(
            agent_name,
            "BLOCKED",
            f"Connection to {target_agent_name} is temporarily blocked (retry after {retry_after:.0f} seconds)",
        )
        return {"error": f"Circuit breaker is OPEN. Retry after {retry_after:.0f}s."}

    async def _send():
        try:
            await provider._discover_known_agents()
        except Exception:
            pass
        return await provider._send_message(
            message_text=report_with_hmac,
            target_agent_url=target_agent_url,
        )

    for attempt in range(max_retries):
        try:
            result = _run_async(_send())
            circuit_breaker.record_success()
            return result
        except Exception as e:
            circuit_breaker.record_failure()
            if attempt < max_retries - 1:
                wait_time = A2A_BACKOFF_BASE**attempt + random.uniform(
                    0, A2A_BACKOFF_JITTER
                )
                log_console(
                    agent_name,
                    "RETRY",
                    f"Failed to send to {target_agent_name} ({attempt+1}/{max_retries}): {e}. Retrying in {wait_time:.1f} seconds...",
                )
                time.sleep(wait_time)
            else:
                log_console(
                    agent_name,
                    "ERROR",
                    f"Failed to send to {target_agent_name} (all retries exhausted): {e}",
                )
                return {"error": str(e)}


def send_to_sb3_sync(
    report: str,
    *,
    agent_name: str,
    sb3_provider: A2AClientToolProvider,
    circuit_breaker: CircuitBreaker,
    max_retries: int = A2A_MAX_RETRIES,
    sender_agent_id: str = "",
) -> dict:
    """Synchronously send diagnostic results to sb3_agent via A2A protocol (with retry + circuit breaker).

    A SB3-specific wrapper for send_to_agent_sync().
    R1 (verification-gated acceptance) compliant: sends with HMAC signature attached.

    Args:
        report: The report string to send
        agent_name: Name of the calling agent (for log output)
        sb3_provider: A2AClientToolProvider instance
        circuit_breaker: CircuitBreaker instance
        max_retries: Maximum number of retries
        sender_agent_id: Agent ID in the ZT framework (for HMAC signing)
    """
    return send_to_agent_sync(
        report,
        target_agent_url=SB3_AGENT_URL,
        target_agent_name="sb3_agent",
        agent_name=agent_name,
        provider=sb3_provider,
        circuit_breaker=circuit_breaker,
        max_retries=max_retries,
        sender_agent_id=sender_agent_id,
    )


def _run_async(coro):
    """Execute a coroutine synchronously (automatically detects event loop state)."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            with concurrent.futures.ThreadPoolExecutor() as pool:
                future = pool.submit(asyncio.run, coro)
                return future.result(timeout=A2A_TIMEOUT)
        else:
            return loop.run_until_complete(coro)
    except RuntimeError:
        return asyncio.run(coro)
