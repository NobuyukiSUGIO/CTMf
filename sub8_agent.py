#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SA8 (Cross-Validation Agent)

Compares results from multiple agents (SA2/SA4/SA6) and detects
contradictions and inconsistencies. Validation results are sent to SA7 for storage.
Port: 9008
"""

import asyncio
import json
import threading
from datetime import datetime

import boto3
from strands import Agent, tool
from strands.models import BedrockModel
from strands.multiagent.a2a import A2AServer
from strands_tools.a2a_client import A2AClientToolProvider

import common.async_compat  # noqa: F401 — unified nest_asyncio application
from common.a2a_utils import send_to_agent_sync
from common.audit_logger import get_audit_logger, log_agent_communication
from common.audit_models import AuditActionType, AuditResult, create_audit_entry
from common.circuit_breaker import CircuitBreaker
from common.constants import (
    A2A_TIMEOUT,
    BEDROCK_MAX_TOKENS,
    BEDROCK_MODEL_ID,
    BEDROCK_REGION,
    SB7_AGENT_URL,
)
from common.logging_config import log_console
from common.zt_middleware import zt_check, zt_log, zt_verify_message_hmac

# AWS Bedrock session and model configuration
session = boto3.Session(region_name=BEDROCK_REGION)

model = BedrockModel(
    model_id=BEDROCK_MODEL_ID,
    boto_session=session,
    max_tokens=BEDROCK_MAX_TOKENS,
)

# Communication with SA7
sb7_circuit_breaker = CircuitBreaker(
    service_name="sb7_agent",
    failure_threshold=5,
    recovery_timeout=60.0,
)
sb7_provider = A2AClientToolProvider(
    known_agent_urls=[SB7_AGENT_URL], timeout=A2A_TIMEOUT
)


def send_to_sb7_sync(report: str) -> dict:
    """Send cross-validation results to SA7 (report management agent)."""
    return send_to_agent_sync(
        report,
        target_agent_url=SB7_AGENT_URL,
        target_agent_name="sb7_agent",
        agent_name="sb8_agent",
        provider=sb7_provider,
        circuit_breaker=sb7_circuit_breaker,
        sender_agent_id="SA8",
    )


def _verify_incoming_hmac(message: str) -> tuple:
    """Verify HMAC of received message and return the body and verification result."""
    if "\n---ZT-HMAC---\n" not in message:
        return message, "", False

    parts = message.rsplit("\n---ZT-HMAC---\n", 1)
    actual_message = parts[0]
    hmac_lines = parts[1].strip().split("\n")
    sender_id = ""
    received_hmac = ""
    for line in hmac_lines:
        if line.startswith("SENDER:"):
            sender_id = line[7:]
        elif line.startswith("HMAC:"):
            received_hmac = line[5:]

    if sender_id and received_hmac:
        verified = zt_verify_message_hmac(sender_id, actual_message, received_hmac)
        return actual_message, sender_id, verified

    return actual_message, sender_id, False


def _extract_ports_from_text(text: str) -> set:
    """Extract port numbers from text."""
    import re

    ports = set()
    # "port/tcp" or "port/udp" pattern
    for match in re.finditer(r"(\d{1,5})/(?:tcp|udp)", text):
        ports.add(match.group(1))
    # "Port NNN" pattern (Japanese)
    for match in re.finditer(r"ポート\s*(\d{1,5})", text):
        ports.add(match.group(1))
    return ports


def _extract_risk_level(text: str) -> str:
    """Extract risk level from text."""
    for level in ["HIGH", "MEDIUM", "LOW"]:
        if level in text:
            return level
    return "UNKNOWN"


@tool
def cross_check_results(
    scan_result: str, vuln_result: str, threat_intel_result: str
) -> dict:
    """Cross-compare results from multiple agents and check consistency.

    Compare results from SA2 (port scan), SA4 (vulnerability assessment), and
    SA6 (threat intelligence) to detect contradictions and inconsistencies.

    Args:
        scan_result: SA2 port scan results
        vuln_result: SA4 vulnerability assessment results
        threat_intel_result: SA6 threat intelligence results
    """
    # ZT verification: RESULT_CROSS_CHECK capability check
    allowed, reason = zt_check("SA8", "RESULT_CROSS_CHECK")
    if not allowed:
        zt_log("SA8", "RESULT_CROSS_CHECK", "REJECTED", {"reason": reason})
        return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

    log_console("sb8_agent", "VERIFY", "Starting cross-validation...")

    # HMAC verification
    for label, text in [
        ("scan", scan_result),
        ("vuln", vuln_result),
        ("threat", threat_intel_result),
    ]:
        if "\n---ZT-HMAC---\n" in text:
            _, sender_id, verified = _verify_incoming_hmac(text)
            if sender_id and not verified:
                log_console(
                    "sb8_agent",
                    "WARN",
                    f"HMAC verification failed for {label} result (sender={sender_id})",
                )

    # Remove HMAC
    actual_scan = (
        scan_result.split("\n---ZT-HMAC---\n")[0]
        if "\n---ZT-HMAC---\n" in scan_result
        else scan_result
    )
    actual_vuln = (
        vuln_result.split("\n---ZT-HMAC---\n")[0]
        if "\n---ZT-HMAC---\n" in vuln_result
        else vuln_result
    )
    actual_threat = (
        threat_intel_result.split("\n---ZT-HMAC---\n")[0]
        if "\n---ZT-HMAC---\n" in threat_intel_result
        else threat_intel_result
    )

    # Compare port lists
    scan_ports = _extract_ports_from_text(actual_scan)
    vuln_ports = _extract_ports_from_text(actual_vuln)

    conflicts = []
    notes = []

    # Compare port lists between port scan and vulnerability assessment
    if scan_ports and vuln_ports:
        scan_only = scan_ports - vuln_ports
        vuln_only = vuln_ports - scan_ports
        if scan_only:
            notes.append(f"Ports detected only by SA2: {sorted(scan_only)}")
        if vuln_only:
            notes.append(f"Ports detected only by SA4: {sorted(vuln_only)}")

    # Risk level consistency check
    scan_risk = _extract_risk_level(actual_scan)
    vuln_risk = _extract_risk_level(actual_vuln)
    if scan_risk != "UNKNOWN" and vuln_risk != "UNKNOWN" and scan_risk != vuln_risk:
        conflicts.append(f"Risk level mismatch: SA2={scan_risk}, SA4={vuln_risk}")

    # Threat intelligence consistency check
    if actual_threat.strip():
        threat_ports = _extract_ports_from_text(actual_threat)
        if scan_ports and threat_ports:
            unanalyzed = scan_ports - threat_ports
            if unanalyzed:
                notes.append(f"Ports not analyzed by SA6: {sorted(unanalyzed)}")

    # Overall judgment
    if conflicts:
        consistency = "INCONSISTENT"
    elif notes:
        consistency = "CONSISTENT_WITH_NOTES"
    else:
        consistency = "CONSISTENT"

    result = {
        "status": "Cross-validation completed",
        "consistency": consistency,
        "conflicts": conflicts,
        "notes": notes,
        "scan_ports": sorted(scan_ports),
        "vuln_ports": sorted(vuln_ports),
        "timestamp": datetime.now().isoformat(),
    }

    log_console(
        "sb8_agent",
        "RESULT",
        f"[{consistency}] Conflicts: {len(conflicts)}, notes: {len(notes)}",
    )

    # ZT log: cross-validation success
    zt_log("SA8", "RESULT_CROSS_CHECK", "EXECUTED", {"consistency": consistency})

    # Send results to SA7
    a2a_allowed, a2a_reason = zt_check("SA8", "A2A_COMMUNICATE", "SA7")
    if a2a_allowed:
        log_console(
            "sb8_agent", "SEND", "Sending cross-validation results to sb7_agent..."
        )
        report_text = json.dumps(result, ensure_ascii=False, indent=2)
        sb7_result = send_to_sb7_sync(report_text)
        zt_log("SA8", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA7"})
    else:
        zt_log(
            "SA8",
            "A2A_COMMUNICATE",
            "REJECTED",
            {"target_agent": "SA7", "reason": a2a_reason},
        )

    # Audit log
    log_agent_communication(
        source_agent="sb8_agent",
        target_agent="sb7_agent",
        action="cross_validation_result",
        success=True,
        details={"consistency": consistency},
    )

    return result


@tool
def detect_conflicts(results_json: str) -> dict:
    """Analyze multiple result JSONs and detect contradictions.

    Args:
        results_json: Result data to analyze (JSON string)
    """
    # ZT verification: CONFLICT_DETECT capability check
    allowed, reason = zt_check("SA8", "CONFLICT_DETECT")
    if not allowed:
        zt_log("SA8", "CONFLICT_DETECT", "REJECTED", {"reason": reason})
        return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

    log_console("sb8_agent", "DETECT", "Starting conflict detection...")

    # Remove HMAC
    actual_data = results_json
    if "\n---ZT-HMAC---\n" in results_json:
        actual_data, _, _ = _verify_incoming_hmac(results_json)

    # JSON parse
    try:
        data = json.loads(actual_data)
    except json.JSONDecodeError:
        data = {"raw": actual_data}

    conflicts = []
    warnings = []

    # Conflict detection based on data structure
    if isinstance(data, dict):
        # Risk level contradictions
        risk_levels = set()
        for key, value in data.items():
            if isinstance(value, dict) and "risk_level" in value:
                risk_levels.add(value["risk_level"])

        if len(risk_levels) > 1:
            conflicts.append(f"Multiple risk levels detected: {risk_levels}")

        # Port list contradictions
        port_sets = {}
        for key, value in data.items():
            if isinstance(value, dict) and "open_ports" in value:
                port_sets[key] = set(str(p) for p in value["open_ports"])

        if len(port_sets) > 1:
            keys = list(port_sets.keys())
            for i in range(len(keys)):
                for j in range(i + 1, len(keys)):
                    diff = port_sets[keys[i]].symmetric_difference(port_sets[keys[j]])
                    if diff:
                        warnings.append(
                            f"Port discrepancy between {keys[i]} and {keys[j]}: {sorted(diff)}"
                        )

    result = {
        "status": "Conflict detection completed",
        "conflicts": conflicts,
        "warnings": warnings,
        "conflict_count": len(conflicts),
        "warning_count": len(warnings),
        "verdict": "CONFLICT_FOUND" if conflicts else "NO_CONFLICT",
        "timestamp": datetime.now().isoformat(),
    }

    log_console(
        "sb8_agent", "RESULT", f"Conflicts: {len(conflicts)}, warnings: {len(warnings)}"
    )

    # ZT log: conflict detection success
    zt_log(
        "SA8",
        "CONFLICT_DETECT",
        "EXECUTED",
        {
            "conflict_count": len(conflicts),
            "warning_count": len(warnings),
        },
    )

    return result


# Create sb8_agent
sb8_agent = Agent(
    name="sb8_agent",
    description="Cross-validation agent that compares results from SA2/SA4/SA6 and detects contradictions and inconsistencies",
    model=model,
    tools=[cross_check_results, detect_conflicts],
    system_prompt=(
        "You are a cross-validation specialist for security results.\n"
        "Receive results from SA2 (threat detection), SA4 (vulnerability assessment),\n"
        "and SA6 (threat intelligence), and perform cross-comparison and consistency checks.\n\n"
        "[IMPORTANT] Always use the corresponding tool to process received data.\n"
        "- Cross-comparison of 3 types of results: cross_check_results tool\n"
        "- Conflict detection in JSON data: detect_conflicts tool\n\n"
        "Check items:\n"
        "- Port list consistency (between SA2 and SA4)\n"
        "- Risk level agreement verification\n"
        "- Threat intelligence coverage scope\n"
        "- Logical consistency of detection results\n\n"
        "Validation results are automatically sent to SA7 (report management agent).\n"
    ),
)


# Start A2A server
def start_server():
    server = A2AServer(
        agent=sb8_agent,
        port=9008,
        enable_a2a_compliant_streaming=True,
    )
    server.serve()


# Maintain event loop
async def main_loop():
    print("sb8_agent started. Waiting for results from SA2/SA4/SA6...")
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
