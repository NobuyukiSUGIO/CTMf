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
    RISKY_PORTS,
    SB7_AGENT_URL,
)
from common.logging_config import log_console
from common.nmap_utils import parse_nmap_greppable
from common.zt_middleware import zt_check, zt_log

# AWS Bedrock session and model configuration
session = boto3.Session(region_name=BEDROCK_REGION)

model = BedrockModel(
    model_id=BEDROCK_MODEL_ID,
    boto_session=session,
    max_tokens=BEDROCK_MAX_TOKENS,
)

# For communication with SA7 (report saving is delegated to SA7)
sb7_circuit_breaker = CircuitBreaker(
    service_name="sb7_agent",
    failure_threshold=5,
    recovery_timeout=60.0,
)
sb7_provider = A2AClientToolProvider(
    known_agent_urls=[SB7_AGENT_URL], timeout=A2A_TIMEOUT
)


def send_to_sb7_sync(report: str) -> dict:
    """Send risk evaluation results to SA7 (report management agent)."""
    return send_to_agent_sync(
        report,
        target_agent_url=SB7_AGENT_URL,
        target_agent_name="sb7_agent",
        agent_name="sb3_agent",
        provider=sb7_provider,
        circuit_breaker=sb7_circuit_breaker,
        sender_agent_id="SA3",
    )


def evaluate_risk(open_ports: list) -> dict:
    """Perform risk evaluation on open ports."""
    risky = []
    safe = []

    for p in open_ports:
        port_num = p["port"]
        if port_num in RISKY_PORTS:
            risky.append(
                {
                    **p,
                    "risk_reason": RISKY_PORTS[port_num],
                }
            )
        else:
            safe.append(p)

    if risky:
        risk_details = "\n".join(
            f"  - Port {r['port']}/{r['protocol']} ({r['service']}): {r['risk_reason']}"
            for r in risky
        )
        action = f"Warning: The following ports have security risks\n{risk_details}"
        risk_level = "HIGH" if len(risky) >= 3 else "MEDIUM"
    else:
        action = "No significant risks were detected on the open ports."
        risk_level = "LOW"

    return {
        "risk_level": risk_level,
        "risk_evaluation": action,
        "risky_ports": risky,
        "safe_ports": safe,
        "total_open": len(open_ports),
    }


# Diagnostic result receiving tool
@tool
def receive_incident(report: str) -> dict:
    """Receive diagnostic results sent from sb2_agent or sb4_agent, perform risk evaluation, and save the report.

    Args:
        report: String containing scan results or vulnerability diagnostic results
    """
    # ZT verification: RISK_EVALUATE capability check
    allowed, reason = zt_check("SA3", "RISK_EVALUATE")
    if not allowed:
        zt_log("SA3", "RISK_EVALUATE", "REJECTED", {"reason": reason})
        return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

    # R1 (verification-gated acceptance): HMAC verification of received message
    actual_report = report
    try:
        from common.zt_middleware import zt_verify_message_hmac

        if "\n---ZT-HMAC---\n" in report:
            parts = report.rsplit("\n---ZT-HMAC---\n", 1)
            actual_report = parts[0]
            hmac_lines = parts[1].strip().split("\n")
            sender_id = ""
            received_hmac = ""
            for line in hmac_lines:
                if line.startswith("SENDER:"):
                    sender_id = line[7:]
                elif line.startswith("HMAC:"):
                    received_hmac = line[5:]
            if sender_id and received_hmac:
                if not zt_verify_message_hmac(sender_id, actual_report, received_hmac):
                    zt_log(
                        "SA3",
                        "RISK_EVALUATE",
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
                log_console(
                    "sb3_agent",
                    "verify",
                    f"HMAC verification successful (sender={sender_id})",
                )
    except ImportError:
        pass  # Skip when ZT middleware is not in use

    log_console("sb3_agent", "receive", actual_report)

    # Audit log: record incident reception
    audit_logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=AuditActionType.AGENT_COMMUNICATE,
        result=AuditResult.SUCCESS,
        source_agent="sb2_agent/sb4_agent",
        target_agent="sb3_agent",
        details={"action": "receive_scan_result"},
    )
    audit_logger.log(entry)

    # Parse Nmap greppable format (using HMAC-stripped message)
    open_ports = parse_nmap_greppable(actual_report)

    if open_ports:
        ports_summary = ", ".join(
            f"{p['port']}/{p['protocol']}({p['service']})" for p in open_ports
        )
        log_console("sb3_agent", "detect", f"Open ports: {ports_summary}")

    # Risk evaluation
    risk_result = evaluate_risk(open_ports)
    log_console(
        "sb3_agent",
        "evaluate",
        f"[{risk_result['risk_level']}] {risk_result['risk_evaluation']}",
    )

    result = {
        "status": "received",
        "open_ports": [p["port"] for p in open_ports],
        "risk_level": risk_result["risk_level"],
        "risk_evaluation": risk_result["risk_evaluation"],
        "risky_ports": risk_result["risky_ports"],
        "safe_ports": risk_result["safe_ports"],
        "timestamp": datetime.now().isoformat(),
    }

    # ZT log: risk evaluation success
    zt_log(
        "SA3", "RISK_EVALUATE", "EXECUTED", {"risk_level": risk_result["risk_level"]}
    )

    # Send report to SA7 (separation of privileges: report saving is delegated to SA7)
    a2a_allowed, a2a_reason = zt_check("SA3", "A2A_COMMUNICATE", "SA7")
    if a2a_allowed:
        log_console(
            "sb3_agent", "send", "Sending risk evaluation results to sb7_agent..."
        )
        report_text = json.dumps(result, ensure_ascii=False, indent=2)
        try:
            sb7_result = send_to_sb7_sync(report_text)
            zt_log("SA3", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA7"})
            result["sb7_delivery"] = (
                "error" not in sb7_result if isinstance(sb7_result, dict) else True
            )
        except Exception as e:
            log_console("sb3_agent", "warning", f"Failed to send to sb7_agent: {e}")
            zt_log(
                "SA3",
                "A2A_COMMUNICATE",
                "REJECTED",
                {"target_agent": "SA7", "error": str(e)},
            )
            result["sb7_delivery"] = False

        # Audit log: record inter-agent communication
        log_agent_communication(
            source_agent="sb3_agent",
            target_agent="sb7_agent",
            action="risk_evaluation_result",
            success=result.get("sb7_delivery", False),
            details={"risk_level": risk_result["risk_level"]},
        )
    else:
        zt_log(
            "SA3",
            "A2A_COMMUNICATE",
            "REJECTED",
            {"target_agent": "SA7", "reason": a2a_reason},
        )
        result["sb7_delivery"] = False

    return result


# Create sb3_agent
sb3_agent = Agent(
    name="sb3_agent",
    description="Agent that receives diagnostic results from sb2_agent and sb4_agent and evaluates incident response",
    model=model,
    tools=[receive_incident],
    system_prompt=(
        "You are an incident response engineer.\n"
        "You receive scan results and vulnerability information sent from sb2_agent (threat detection)\n"
        "and sb4_agent (vulnerability diagnosis), and perform risk evaluation.\n\n"
        "[IMPORTANT] You must always use the receive_incident tool to process received data.\n"
        "Pass the received scan results directly to the report argument of the receive_incident tool.\n"
        "Responding directly without using the tool is prohibited.\n\n"
        "Include the following in the evaluation results:\n"
        "- List of detected open ports\n"
        "- Risk level for each port (HIGH/MEDIUM/LOW)\n"
        "- Recommended countermeasures\n"
        "- Urgency assessment\n\n"
        "Risk level criteria:\n"
        "- HIGH: When 3 or more risky ports are detected\n"
        "- MEDIUM: When 1-2 risky ports are detected\n"
        "- LOW: When no risky ports are detected\n"
    ),
)


# Start A2A server
def start_server():
    server = A2AServer(
        agent=sb3_agent,
        port=9003,
        enable_a2a_compliant_streaming=True,
    )
    server.serve()


# Maintain event loop
async def main_loop():
    print(
        "sb3_agent started. Waiting for diagnostic results from sb2_agent/sb4_agent..."
    )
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
