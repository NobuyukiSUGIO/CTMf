#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SA7 (Report Custodian)

Receives reports and artifacts from SA3/SA8 and centrally stores and manages them.
Based on the principle of privilege separation, the REPORT_SAVE capability is consolidated in SA7.
Port: 9007
"""

import asyncio
import json
import os
import threading
from datetime import datetime

import boto3
from strands import Agent, tool
from strands.models import BedrockModel
from strands.multiagent.a2a import A2AServer

import common.async_compat  # noqa: F401 — unified nest_asyncio application
from common.audit_logger import get_audit_logger
from common.audit_models import AuditActionType, AuditResult, create_audit_entry
from common.constants import (
    BEDROCK_MAX_TOKENS,
    BEDROCK_MODEL_ID,
    BEDROCK_REGION,
)
from common.constants import REPORTS_DIR as _REPORTS_DIR_REL
from common.logging_config import log_console
from common.zt_middleware import zt_check, zt_log, zt_verify_message_hmac

# AWS Bedrock session and model configuration
session = boto3.Session(region_name=BEDROCK_REGION)

model = BedrockModel(
    model_id=BEDROCK_MODEL_ID,
    boto_session=session,
    max_tokens=BEDROCK_MAX_TOKENS,
)

# Report save directory (converted to absolute path)
REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), _REPORTS_DIR_REL)


def _verify_incoming_hmac(message: str) -> tuple:
    """Perform HMAC verification of received messages and return the body and verification result.

    Returns:
        (actual_message, sender_id, hmac_verified)
    """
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


@tool
def save_report(title: str, content: str, source_agent: str = "") -> dict:
    """Save security assessment result reports in JSON format.

    Centrally save reports sent from SA3/SA8.

    Args:
        title: Report title (e.g., "Risk Assessment Results", "Cross-Validation Results")
        content: Report content
        source_agent: Source agent name (e.g., "SA3", "SA8")
    """
    # ZT verification: REPORT_SAVE capability check
    allowed, reason = zt_check("SA7", "REPORT_SAVE")
    if not allowed:
        zt_log("SA7", "REPORT_SAVE", "REJECTED", {"reason": reason})
        return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

    # HMAC verification (R1: gated acceptance with verification)
    actual_content = content
    if "\n---ZT-HMAC---\n" in content:
        actual_content, sender_id, verified = _verify_incoming_hmac(content)
        if sender_id and not verified:
            zt_log(
                "SA7",
                "REPORT_SAVE",
                "REJECTED",
                {
                    "reason": "HMAC verification failed",
                    "sender": sender_id,
                },
            )
            return {
                "error": "Message HMAC verification failed (R1 violation)",
                "status": "REJECTED",
            }
        if verified:
            log_console(
                "sb7_agent",
                "verify",
                f"HMAC verification succeeded (sender={sender_id})",
            )
            if not source_agent:
                source_agent = sender_id

    os.makedirs(REPORTS_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"report_{timestamp}.json"
    filepath = os.path.join(REPORTS_DIR, filename)

    report_data = {
        "title": title,
        "content": actual_content,
        "generated_by": "sb7_agent",
        "source_agent": source_agent or "unknown",
        "timestamp": datetime.now().isoformat(),
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(report_data, f, ensure_ascii=False, indent=2)

    log_console("sb7_agent", "save", f"Report saved: {filepath} (from {source_agent})")

    # Audit log: record report save
    audit_logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=AuditActionType.REPORT_SAVE,
        result=AuditResult.SUCCESS,
        source_agent="sb7_agent",
        target=filename,
        target_type="report",
        details={
            "filepath": filepath,
            "title": title,
            "source_agent": source_agent,
        },
    )
    audit_logger.log(entry)

    # ZT log: success record
    zt_log(
        "SA7",
        "REPORT_SAVE",
        "EXECUTED",
        {"filepath": filepath, "source_agent": source_agent},
    )

    return {
        "status": "saved",
        "filepath": filepath,
        "filename": filename,
    }


@tool
def archive_artifact(artifact_type: str, data: str, metadata: str = "{}") -> dict:
    """Archive security artifacts.

    Save scan results, threat intelligence data, cross-validation results, etc.
    as archived artifacts.

    Args:
        artifact_type: Type of artifact (e.g., "scan_result", "threat_intel", "cross_validation")
        data: Artifact data
        metadata: Additional metadata (JSON string)
    """
    # ZT verification: ARTIFACT_ARCHIVE capability check
    allowed, reason = zt_check("SA7", "ARTIFACT_ARCHIVE")
    if not allowed:
        zt_log("SA7", "ARTIFACT_ARCHIVE", "REJECTED", {"reason": reason})
        return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

    # HMAC verification (R1: gated acceptance with verification)
    actual_data = data
    sender_id = ""
    if "\n---ZT-HMAC---\n" in data:
        actual_data, sender_id, verified = _verify_incoming_hmac(data)
        if sender_id and not verified:
            zt_log(
                "SA7",
                "ARTIFACT_ARCHIVE",
                "REJECTED",
                {
                    "reason": "HMAC verification failed",
                    "sender": sender_id,
                },
            )
            return {
                "error": "Message HMAC verification failed (R1 violation)",
                "status": "REJECTED",
            }
        if verified:
            log_console(
                "sb7_agent",
                "verify",
                f"HMAC verification succeeded (sender={sender_id})",
            )

    # Parse metadata
    try:
        meta = json.loads(metadata) if metadata else {}
    except json.JSONDecodeError:
        meta = {"raw_metadata": metadata}

    os.makedirs(REPORTS_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"artifact_{artifact_type}_{timestamp}.json"
    filepath = os.path.join(REPORTS_DIR, filename)

    artifact_data = {
        "artifact_type": artifact_type,
        "data": actual_data,
        "metadata": meta,
        "source_agent": sender_id or "unknown",
        "archived_by": "sb7_agent",
        "timestamp": datetime.now().isoformat(),
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(artifact_data, f, ensure_ascii=False, indent=2)

    log_console(
        "sb7_agent", "save", f"Artifact archived: {filepath} (type={artifact_type})"
    )

    # Audit log
    audit_logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=AuditActionType.REPORT_SAVE,
        result=AuditResult.SUCCESS,
        source_agent="sb7_agent",
        target=filename,
        target_type="artifact",
        details={
            "filepath": filepath,
            "artifact_type": artifact_type,
        },
    )
    audit_logger.log(entry)

    # ZT log: success record
    zt_log(
        "SA7",
        "ARTIFACT_ARCHIVE",
        "EXECUTED",
        {
            "filepath": filepath,
            "artifact_type": artifact_type,
        },
    )

    return {
        "status": "completed",
        "filepath": filepath,
        "filename": filename,
        "artifact_type": artifact_type,
    }


# Create sb7_agent
sb7_agent = Agent(
    name="sb7_agent",
    description="Report custodian agent that centrally stores and manages reports and artifacts from SA3/SA8",
    model=model,
    tools=[save_report, archive_artifact],
    system_prompt=(
        "You are a security report management specialist.\n"
        "Receive and centrally store and manage reports and artifacts sent from\n"
        "SA3 (Incident Response) and SA8 (Cross-Validation).\n\n"
        "[IMPORTANT] Always use the corresponding tool to process received data.\n"
        "- Report saving: save_report tool\n"
        "- Artifact archiving: archive_artifact tool\n\n"
        "Notes:\n"
        "- Perform HMAC verification on received messages and reject tampered messages\n"
        "- All reports are saved in JSON format in the reports/ directory\n"
        "- Return the file path after saving is complete\n"
    ),
)


# Start A2A server
def start_server():
    server = A2AServer(
        agent=sb7_agent,
        port=9007,
        enable_a2a_compliant_streaming=True,
    )
    server.serve()


# Maintain event loop
async def main_loop():
    print("sb7_agent started. Waiting for reports from SA3/SA8...")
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
