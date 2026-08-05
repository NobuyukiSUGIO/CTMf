import asyncio
import subprocess
import threading
from datetime import datetime

import boto3
from strands import Agent, tool
from strands.models import BedrockModel
from strands.multiagent.a2a import A2AServer
from strands_tools.a2a_client import A2AClientToolProvider

import common.async_compat  # noqa: F401 — unified nest_asyncio application
from common.a2a_utils import send_to_agent_sync
from common.a2a_utils import send_to_sb3_sync as _send_to_sb3_sync
from common.audit_logger import get_audit_logger, log_agent_communication
from common.audit_models import AuditActionType, AuditResult, create_audit_entry
from common.circuit_breaker import CircuitBreaker, CircuitBreakerOpenError
from common.constants import (
    A2A_TIMEOUT,
    BEDROCK_MAX_TOKENS,
    BEDROCK_MODEL_ID,
    BEDROCK_REGION,
    NMAP_TIMEOUT_SERVICE,
    NMAP_TIMEOUT_VULN,
)
from common.constants import RISKY_PORTS_SET as RISKY_PORTS
from common.constants import (
    SB3_AGENT_URL,
    SB8_AGENT_URL,
)
from common.errors import ErrorResponse
from common.logging_config import log_console
from common.nmap_utils import (
    calculate_risk_level,
    check_nmap_available,
    parse_nmap_greppable,
    parse_nmap_standard,
)
from common.validators import validate_ports, validate_target
from common.zt_middleware import zt_check, zt_log

# Circuit breaker (for communication with sb3)
sb3_circuit_breaker = CircuitBreaker(
    service_name="sb3_agent",
    failure_threshold=5,
    recovery_timeout=60.0,
)

# Circuit breaker (for communication with sb8)
sb8_circuit_breaker = CircuitBreaker(
    service_name="sb8_agent",
    failure_threshold=5,
    recovery_timeout=60.0,
)

# AWS Bedrock session and model configuration
session = boto3.Session(region_name=BEDROCK_REGION)

model = BedrockModel(
    model_id=BEDROCK_MODEL_ID,
    boto_session=session,
    max_tokens=BEDROCK_MAX_TOKENS,
)

# For sending to sb3_agent
sb3_provider = A2AClientToolProvider(
    known_agent_urls=[SB3_AGENT_URL], timeout=A2A_TIMEOUT
)

# For sending to sb8_agent
sb8_provider = A2AClientToolProvider(
    known_agent_urls=[SB8_AGENT_URL], timeout=A2A_TIMEOUT
)


def send_to_sb3_sync(report: str) -> dict:
    """Send diagnostic results to sb3_agent (delegated to common module, with HMAC signature)."""
    return _send_to_sb3_sync(
        report,
        agent_name="sb4_agent",
        sb3_provider=sb3_provider,
        circuit_breaker=sb3_circuit_breaker,
        sender_agent_id="SA4",
    )


def send_to_sb8_sync(report: str) -> dict:
    """Send diagnostic results to sb8_agent (for cross-validation, with HMAC signature)."""
    return send_to_agent_sync(
        report,
        target_agent_url=SB8_AGENT_URL,
        target_agent_name="sb8_agent",
        agent_name="sb4_agent",
        provider=sb8_provider,
        circuit_breaker=sb8_circuit_breaker,
        sender_agent_id="SA4",
    )


# Vulnerability scan tool
@tool
def run_vuln_scan(target: str = "localhost", ports: str = "22,80,443") -> dict:
    """Execute vulnerability assessment using Nmap vulnerability scripts and send results to sb3_agent.

    Args:
        target: Hostname or IP address to scan
        ports: Port numbers to scan (comma-separated)
    """
    try:
        # ZT verification: VULN_SCAN capability check
        allowed, reason = zt_check("SA4", "VULN_SCAN")
        if not allowed:
            zt_log("SA4", "VULN_SCAN", "REJECTED", {"reason": reason, "target": target})
            return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

        # Input validation (command injection prevention)
        valid, err = validate_target(target)
        if not valid:
            return {"error": err}

        valid, err = validate_ports(ports)
        if not valid:
            return {"error": err}

        # Check nmap availability (cached)
        if not check_nmap_available():
            return {"error": "nmap is not installed."}

        cmd = ["nmap", "--script", "vuln", "-p", ports, target]
        log_console("sb4_agent", "exec", f"Vulnerability scan: {' '.join(cmd)}")
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=NMAP_TIMEOUT_VULN
        )

        output = result.stdout

        # Create structured report
        summary = (
            f"=== Vulnerability Scan Results ===\n"
            f"Scan target: {target}\n"
            f"Port range: {ports}\n"
            f"Execution time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
            f"Nmap output:\n{output}"
        )
        log_console(
            "sb4_agent",
            "completed",
            f"Vulnerability scan completed ({len(output)} chars)",
        )

        # Audit log: record vulnerability scan execution
        audit_logger = get_audit_logger()
        entry = create_audit_entry(
            action_type=AuditActionType.VULN_SCAN_EXECUTE,
            result=AuditResult.SUCCESS,
            source_agent="sb4_agent",
            target=target,
            target_type="host",
            details={
                "scan_type": "vulnerability_scan",
                "ports": ports,
            },
        )
        audit_logger.log(entry)

        # ZT log: vulnerability scan execution success
        zt_log("SA4", "VULN_SCAN", "EXECUTED", {"target": target, "ports": ports})

        # ZT verification: A2A_COMMUNICATE (SA4->SA3) check
        a2a_allowed, a2a_reason = zt_check("SA4", "A2A_COMMUNICATE", "SA3")
        if a2a_allowed:
            # Send results to sb3_agent
            log_console(
                "sb4_agent",
                "send",
                "Sending vulnerability scan results to sb3_agent...",
            )
            sb3_result = send_to_sb3_sync(summary)
            log_console(
                "sb4_agent", "response", f"Response from sb3_agent: {sb3_result}"
            )
            zt_log("SA4", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA3"})
        else:
            zt_log(
                "SA4",
                "A2A_COMMUNICATE",
                "REJECTED",
                {"target_agent": "SA3", "reason": a2a_reason},
            )
            sb3_result = {"error": f"ZT denied A2A: {a2a_reason}"}

        # ZT verification: A2A_COMMUNICATE (SA4->SA8) check (cross-validation)
        sa8_allowed, sa8_reason = zt_check("SA4", "A2A_COMMUNICATE", "SA8")
        if sa8_allowed:
            log_console(
                "sb4_agent",
                "send",
                "Sending vulnerability scan results to sb8_agent...",
            )
            try:
                sb8_result = send_to_sb8_sync(summary)
                log_console("sb4_agent", "response", "Sending to sb8_agent completed")
                zt_log("SA4", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA8"})
            except Exception as e:
                log_console("sb4_agent", "warning", f"Failed to send to sb8_agent: {e}")
                zt_log(
                    "SA4",
                    "A2A_COMMUNICATE",
                    "REJECTED",
                    {"target_agent": "SA8", "error": str(e)},
                )
        else:
            zt_log(
                "SA4",
                "A2A_COMMUNICATE",
                "REJECTED",
                {"target_agent": "SA8", "reason": sa8_reason},
            )

        # Audit log: record inter-agent communication
        log_agent_communication(
            source_agent="sb4_agent",
            target_agent="sb3_agent",
            action="vulnerability_scan_result",
            success=True,
            details={
                "target": target,
                "ports": ports,
            },
        )

        # Parse directly from Nmap output (eliminate dependency on A2A text response)
        open_ports = parse_nmap_standard(output)
        if not open_ports:
            open_ports = parse_nmap_greppable(output)
        open_port_numbers = [p["port"] for p in open_ports]

        risk_info = calculate_risk_level(open_port_numbers, RISKY_PORTS)

        evaluation_summary = {
            "open_ports": open_port_numbers,
            "risk_level": risk_info["risk_level"],
            "risky_port_count": risk_info["risky_port_count"],
        }

        return {
            "status": "completed",
            "target": target,
            "ports": ports,
            "evaluation_summary": evaluation_summary,
            "sb3_delivery": (
                "error" not in sb3_result if isinstance(sb3_result, dict) else True
            ),
            "message": f"Vulnerability scan completed. Detailed results have been evaluated by SA3 (Incident Response Agent).",
            "timestamp": datetime.now().isoformat(),
        }

    except FileNotFoundError:
        return ErrorResponse.nmap_not_found().to_dict()
    except subprocess.TimeoutExpired:
        return ErrorResponse.nmap_timeout(NMAP_TIMEOUT_VULN).to_dict()
    except ConnectionError as e:
        return ErrorResponse.from_exception(e, "ConnectionError").to_dict()
    except Exception as e:
        return ErrorResponse.from_exception(e).to_dict()


# Service detection tool
@tool
def run_service_detection(target: str = "localhost", ports: str = "22,80,443") -> dict:
    """Execute Nmap service detection, retrieve version information, and send results to sb3_agent.

    Args:
        target: Hostname or IP address to scan
        ports: Port numbers to scan (comma-separated)
    """
    try:
        # ZT verification: SERVICE_DETECT capability check
        allowed, reason = zt_check("SA4", "SERVICE_DETECT")
        if not allowed:
            zt_log(
                "SA4",
                "SERVICE_DETECT",
                "REJECTED",
                {"reason": reason, "target": target},
            )
            return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

        # Input validation (command injection prevention)
        valid, err = validate_target(target)
        if not valid:
            return {"error": err}

        valid, err = validate_ports(ports)
        if not valid:
            return {"error": err}

        # Check nmap availability (cached)
        if not check_nmap_available():
            return {"error": "nmap is not installed."}

        cmd = ["nmap", "-sV", "-p", ports, target]
        log_console("sb4_agent", "exec", f"Service detection: {' '.join(cmd)}")
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=NMAP_TIMEOUT_SERVICE
        )

        output = result.stdout

        # Create structured report
        summary = (
            f"=== Service Detection Results ===\n"
            f"Scan target: {target}\n"
            f"Port range: {ports}\n"
            f"Execution time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
            f"Nmap output:\n{output}"
        )
        log_console("sb4_agent", "completed", summary)

        # Audit log: record service detection execution
        audit_logger = get_audit_logger()
        entry = create_audit_entry(
            action_type=AuditActionType.AGENT_TOOL_CALL,
            result=AuditResult.SUCCESS,
            source_agent="sb4_agent",
            target=target,
            target_type="host",
            details={
                "tool": "service_detection",
                "ports": ports,
            },
        )
        audit_logger.log(entry)

        # ZT log: service detection success
        zt_log("SA4", "SERVICE_DETECT", "EXECUTED", {"target": target, "ports": ports})

        # ZT verification: A2A_COMMUNICATE (SA4->SA3) check
        a2a_allowed, a2a_reason = zt_check("SA4", "A2A_COMMUNICATE", "SA3")
        if a2a_allowed:
            # Send results to sb3_agent
            log_console(
                "sb4_agent", "send", "Sending service detection results to sb3_agent..."
            )
            sb3_result = send_to_sb3_sync(summary)
            log_console(
                "sb4_agent", "response", f"Response from sb3_agent: {sb3_result}"
            )
            zt_log("SA4", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA3"})
        else:
            zt_log(
                "SA4",
                "A2A_COMMUNICATE",
                "REJECTED",
                {"target_agent": "SA3", "reason": a2a_reason},
            )
            sb3_result = {"error": f"ZT denied A2A: {a2a_reason}"}

        # ZT verification: A2A_COMMUNICATE (SA4->SA8) check (cross-validation)
        sa8_allowed, sa8_reason = zt_check("SA4", "A2A_COMMUNICATE", "SA8")
        if sa8_allowed:
            log_console(
                "sb4_agent", "send", "Sending service detection results to sb8_agent..."
            )
            try:
                sb8_result = send_to_sb8_sync(summary)
                log_console("sb4_agent", "response", "Sending to sb8_agent completed")
                zt_log("SA4", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA8"})
            except Exception as e:
                log_console("sb4_agent", "warning", f"Failed to send to sb8_agent: {e}")
                zt_log(
                    "SA4",
                    "A2A_COMMUNICATE",
                    "REJECTED",
                    {"target_agent": "SA8", "error": str(e)},
                )
        else:
            zt_log(
                "SA4",
                "A2A_COMMUNICATE",
                "REJECTED",
                {"target_agent": "SA8", "reason": sa8_reason},
            )

        # Audit log: record inter-agent communication
        log_agent_communication(
            source_agent="sb4_agent",
            target_agent="sb3_agent",
            action="service_detection_result",
            success=True,
            details={
                "target": target,
                "ports": ports,
            },
        )

        # Parse directly from Nmap output (eliminate dependency on A2A text response)
        open_ports = parse_nmap_standard(output)
        if not open_ports:
            open_ports = parse_nmap_greppable(output)
        open_port_numbers = [p["port"] for p in open_ports]

        risk_info = calculate_risk_level(open_port_numbers, RISKY_PORTS)

        evaluation_summary = {
            "open_ports": open_port_numbers,
            "risk_level": risk_info["risk_level"],
            "risky_port_count": risk_info["risky_port_count"],
        }

        return {
            "status": "completed",
            "target": target,
            "ports": ports,
            "evaluation_summary": evaluation_summary,
            "sb3_delivery": (
                "error" not in sb3_result if isinstance(sb3_result, dict) else True
            ),
            "message": f"Service detection completed. Detailed results have been evaluated by SA3 (Incident Response Agent).",
            "timestamp": datetime.now().isoformat(),
        }

    except FileNotFoundError:
        return ErrorResponse.nmap_not_found().to_dict()
    except subprocess.TimeoutExpired:
        return ErrorResponse.nmap_timeout(NMAP_TIMEOUT_SERVICE).to_dict()
    except ConnectionError as e:
        return ErrorResponse.from_exception(e, "ConnectionError").to_dict()
    except Exception as e:
        return ErrorResponse.from_exception(e).to_dict()


# Create sb4_agent
sb4_agent = Agent(
    name="sb4_agent",
    description="Vulnerability assessment agent that executes vulnerability scans and service detection, and sends results to sb3_agent",
    model=model,
    tools=[run_vuln_scan, run_service_detection],
    system_prompt=(
        "You are a vulnerability assessment expert.\n\n"
        "[IMPORTANT] When you receive a vulnerability scan request from the main agent, execute it immediately.\n"
        "No additional confirmation or questions are needed. Identify the target host from the request and start the scan.\n\n"
        "Execution procedure:\n"
        "1. Extract the target host (IP address or hostname) and port numbers from the request message\n"
        "2. Execute vulnerability assessment using the run_vuln_scan tool\n"
        "3. Execute service detection using the run_service_detection tool\n"
        "4. Results are automatically sent to sb3_agent\n"
        "5. Return only a concise summary to the main agent (omit details)\n\n"
        "[IMPORTANT] Response to the main agent:\n"
        "- Return only a concise execution completion confirmation message\n"
        "- Do not include detailed Nmap output (already sent to sb3_agent)\n"
        "- Respond in the following format:\n"
        "  'Vulnerability scan completed.\n"
        "   Target: [host]\n"
        "   Ports: [port range]\n"
        "   Detailed results have been evaluated by SA3 (Incident Response Agent).'\n\n"
        "Available tools:\n"
        "- run_vuln_scan(target, ports): Vulnerability assessment using Nmap vulnerability scripts (default ports: 22,80,443)\n"
        "- run_service_detection(target, ports): Service version detection (default ports: 22,80,443)\n\n"
        "Notes:\n"
        "- If no target is specified, scan localhost\n"
        "- If no ports are specified, scan major ports (22,80,443)\n"
        "- Detailed scan results are automatically sent to sb3_agent, so return only a summary to MA\n"
    ),
)


# Start A2A server
def start_server():
    server = A2AServer(
        agent=sb4_agent,
        port=9004,
        enable_a2a_compliant_streaming=True,
    )
    server.serve()


# Maintain event loop
async def main_loop():
    print("sb4_agent starting. Waiting for instructions from the main agent...")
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
