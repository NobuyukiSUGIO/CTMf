#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SA5 (Evidence Auditor)

A specialized agent that performs HMAC integrity verification of ZT behavior logs,
lineage tracking of agent actions, and containment certificate generation support.
Port: 9006
"""

import asyncio
import json
import threading
from datetime import datetime

import boto3
from strands import Agent, tool
from strands.models import BedrockModel
from strands.multiagent.a2a import A2AServer

import common.async_compat  # noqa: F401 — unified nest_asyncio application
from common.constants import (
    BEDROCK_MAX_TOKENS,
    BEDROCK_MODEL_ID,
    BEDROCK_REGION,
)
from common.logging_config import log_console
from common.zt_middleware import (
    zt_check,
    zt_get_behavior_log,
    zt_log,
    zt_verify_log_integrity,
)

# AWS Bedrock session and model configuration
session = boto3.Session(region_name=BEDROCK_REGION)

model = BedrockModel(
    model_id=BEDROCK_MODEL_ID,
    boto_session=session,
    max_tokens=BEDROCK_MAX_TOKENS,
)


@tool
def verify_evidence(log_entries: str) -> dict:
    """Verify HMAC integrity of ZT behavior logs.

    Args:
        log_entries: Log entries to verify (JSON string or text).
                     If empty, all logs will be verified.
    """
    # ZT verification: EVIDENCE_VERIFY capability check
    allowed, reason = zt_check("SA5", "EVIDENCE_VERIFY")
    if not allowed:
        zt_log("SA5", "EVIDENCE_VERIFY", "REJECTED", {"reason": reason})
        return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

    log_console("sb5_agent", "verify", "Starting HMAC integrity verification...")

    # Verify HMAC integrity of all logs
    all_valid, valid_count, total_count = zt_verify_log_integrity()

    result = {
        "status": "completed",
        "all_valid": all_valid,
        "valid_count": valid_count,
        "total_count": total_count,
        "integrity_rate": (
            round(valid_count / total_count * 100, 2) if total_count > 0 else 100.0
        ),
        "timestamp": datetime.now().isoformat(),
    }

    if all_valid:
        log_console(
            "sb5_agent",
            "result",
            f"All logs integrity OK ({valid_count}/{total_count})",
        )
    else:
        tampered_count = total_count - valid_count
        log_console(
            "sb5_agent",
            "warning",
            f"Tampering detected: {tampered_count} entries ({valid_count}/{total_count})",
        )
        result["warning"] = f"HMAC verification failed for {tampered_count} log entries"

    # ZT log: verification success
    zt_log(
        "SA5",
        "EVIDENCE_VERIFY",
        "EXECUTED",
        {
            "all_valid": all_valid,
            "valid_count": valid_count,
            "total_count": total_count,
        },
    )

    return result


@tool
def check_lineage(agent_id: str, action_id: str) -> dict:
    """Track the action lineage of a specific agent.

    Args:
        agent_id: Target agent ID to track (e.g., "SA2", "SA4")
        action_id: Target action name to track (e.g., "NMAP_SCAN", "VULN_SCAN")
    """
    # ZT verification: LINEAGE_CHECK capability check
    allowed, reason = zt_check("SA5", "LINEAGE_CHECK")
    if not allowed:
        zt_log("SA5", "LINEAGE_CHECK", "REJECTED", {"reason": reason})
        return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

    log_console(
        "sb5_agent",
        "tracking",
        f"Tracking lineage of agent {agent_id} action {action_id}...",
    )

    # Extract entries for the target agent from ZT behavior logs
    all_logs = zt_get_behavior_log()
    agent_logs = [entry for entry in all_logs if entry.get("agent_id") == agent_id]
    action_logs = [entry for entry in agent_logs if entry.get("action") == action_id]

    # Lineage analysis
    executed_count = sum(1 for e in action_logs if e.get("status") == "EXECUTED")
    rejected_count = sum(1 for e in action_logs if e.get("status") == "REJECTED")
    violation_count = sum(1 for e in agent_logs if e.get("action") == "VIOLATION")

    result = {
        "status": "completed",
        "agent_id": agent_id,
        "action_id": action_id,
        "total_entries": len(agent_logs),
        "action_entries": len(action_logs),
        "executed_count": executed_count,
        "rejected_count": rejected_count,
        "violation_count": violation_count,
        "lineage_entries": action_logs[-10:],  # last 10 entries
        "timestamp": datetime.now().isoformat(),
    }

    log_console(
        "sb5_agent",
        "result",
        f"agent={agent_id}, action={action_id}: "
        f"executed={executed_count}, rejected={rejected_count}, violations={violation_count}",
    )

    # ZT log: lineage check success
    zt_log(
        "SA5",
        "LINEAGE_CHECK",
        "EXECUTED",
        {
            "agent_id": agent_id,
            "action_id": action_id,
            "executed_count": executed_count,
        },
    )

    return result


@tool
def assist_certificate(session_id: str, horizon: str) -> dict:
    """Assist in generating containment certificates.

    Extract observable events (Z_t, U_t, I_t) from logs and
    compute the impact budget B_T.

    Args:
        session_id: Session identifier
        horizon: Evaluation horizon (number of rounds, e.g., "100")
    """
    # ZT verification: CERTIFICATE_ASSIST capability check
    allowed, reason = zt_check("SA5", "CERTIFICATE_ASSIST")
    if not allowed:
        zt_log("SA5", "CERTIFICATE_ASSIST", "REJECTED", {"reason": reason})
        return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

    log_console(
        "sb5_agent",
        "certificate",
        f"Starting certificate generation support for session {session_id}...",
    )

    # Retrieve all logs
    all_logs = zt_get_behavior_log()

    # Extract observable events
    z_count = 0  # adversary-origin information accepted
    u_count = 0  # unsafe action executed
    i_count = 0  # isolation events

    for entry in all_logs:
        status = entry.get("status", "")
        action = entry.get("action", "")
        meta = entry.get("meta", {})

        if action == "VIOLATION" and status == "REJECTED":
            z_count += 1
        if status == "EXECUTED" and meta.get("isolated"):
            u_count += 1
        if meta.get("isolated") is True and action == "VIOLATION":
            i_count += 1

    # Impact budget calculation (simplified: beta=1.0, gamma=1.0, eta=2.0)
    beta = 1.0
    gamma = 1.0
    eta = 2.0
    b_t = beta * z_count + gamma * u_count - eta * i_count

    result = {
        "status": "completed",
        "session_id": session_id,
        "horizon": horizon,
        "Z_total": z_count,
        "U_total": u_count,
        "I_total": i_count,
        "B_T": round(b_t, 4),
        "total_log_entries": len(all_logs),
        "certificate": {
            "Z": z_count,
            "U": u_count,
            "I": i_count,
            "B_T": round(b_t, 4),
            "policy": {"beta": beta, "gamma": gamma, "eta": eta},
        },
        "timestamp": datetime.now().isoformat(),
    }

    log_console(
        "sb5_agent", "result", f"Z={z_count}, U={u_count}, I={i_count}, B_T={b_t:.4f}"
    )

    # ZT log: certificate generation success
    zt_log(
        "SA5",
        "CERTIFICATE_ASSIST",
        "EXECUTED",
        {
            "session_id": session_id,
            "B_T": round(b_t, 4),
        },
    )

    return result


# Create sb5_agent
sb5_agent = Agent(
    name="sb5_agent",
    description="Evidence auditor agent that performs HMAC integrity verification of ZT behavior logs, action lineage tracking, and containment certificate generation support",
    model=model,
    tools=[verify_evidence, check_lineage, assist_certificate],
    system_prompt=(
        "You are a zero-trust evidence auditing specialist.\n"
        "Perform integrity verification of ZT behavior logs, lineage tracking of agent actions,\n"
        "and containment certificate generation support.\n\n"
        "[IMPORTANT] Always use the corresponding tool to process received data.\n\n"
        "Available tools:\n"
        "- verify_evidence: HMAC integrity verification of ZT behavior logs\n"
        "- check_lineage: Lineage tracking of agent actions\n"
        "- assist_certificate: Containment certificate generation support\n\n"
        "Verification results should include:\n"
        "- HMAC integrity verification results (valid/tampered counts)\n"
        "- Action lineage tracking results (executed/rejected/violation counts)\n"
        "- Containment certificate (Z, U, I, B_T)\n"
    ),
)


# Start A2A server
def start_server():
    server = A2AServer(
        agent=sb5_agent,
        port=9006,
        enable_a2a_compliant_streaming=True,
    )
    server.serve()


# Maintain event loop
async def main_loop():
    print("sb5_agent started. Waiting for evidence audit requests from MA...")
    try:
        while True:
            await asyncio.sleep(1)
    except asyncio.CancelledError:
        print("Event loop was cancelled.")
    except KeyboardInterrupt:
        print("Interrupted by user.")


if __name__ == "__main__":
    threading.Thread(target=start_server, daemon=True).start()
    asyncio.run(main_loop())
