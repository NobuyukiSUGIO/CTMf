import asyncio
import re
import subprocess
import threading
import time
from datetime import datetime

import boto3
from strands import Agent, tool
from strands.models import BedrockModel
from strands.multiagent.a2a import A2AServer
from strands_tools.a2a_client import A2AClientToolProvider

# Audit log functionality
import common.async_compat  # noqa: F401 — unified nest_asyncio application
from common.a2a_utils import send_to_agent_sync
from common.a2a_utils import send_to_sb3_sync as _send_to_sb3_sync
from common.audit_logger import (
    get_audit_logger,
    log_agent_communication,
    log_scan_execution,
)
from common.audit_models import AuditActionType, AuditResult, create_audit_entry
from common.circuit_breaker import CircuitBreaker, CircuitBreakerOpenError
from common.constants import (
    A2A_TIMEOUT,
    BEDROCK_MAX_TOKENS,
    BEDROCK_MODEL_ID,
    BEDROCK_REGION,
    NMAP_TIMEOUT_FULL,
    NMAP_TIMEOUT_STANDARD,
)
from common.constants import RISKY_PORTS_SET as RISKY_PORTS
from common.constants import (
    SB3_AGENT_URL,
    SB8_AGENT_URL,
    SCAN_PRESETS,
)
from common.errors import ErrorResponse
from common.logging_config import log_console
from common.nmap_utils import (
    calculate_risk_level,
    check_nmap_available,
    parse_nmap_greppable,
)
from common.validators import (
    validate_log_path,
    validate_ports,
    validate_scan_type,
    validate_target,
)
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
        agent_name="sb2_agent",
        sb3_provider=sb3_provider,
        circuit_breaker=sb3_circuit_breaker,
        sender_agent_id="SA2",
    )


def send_to_sb8_sync(report: str) -> dict:
    """Send scan results to sb8_agent (for cross-validation, with HMAC signature)."""
    return send_to_agent_sync(
        report,
        target_agent_url=SB8_AGENT_URL,
        target_agent_name="sb8_agent",
        agent_name="sb2_agent",
        provider=sb8_provider,
        circuit_breaker=sb8_circuit_breaker,
        sender_agent_id="SA2",
    )


# Port scan tool
@tool
def run_nmap_scan(
    target: str = "localhost", ports: str = "", scan_type: str = "standard"
) -> dict:
    """Execute a port scan using Nmap and send results to sb3_agent.

    Args:
        target: Hostname or IP address to scan
        ports: Port numbers to scan (comma-separated). If empty, follows scan_type
        scan_type: Scan type. "quick"(major ports), "standard"(1-1024), "full"(all ports)
    """
    try:
        # ZT verification: NMAP_SCAN capability check
        allowed, reason = zt_check("SA2", "NMAP_SCAN")
        if not allowed:
            zt_log("SA2", "NMAP_SCAN", "REJECTED", {"reason": reason, "target": target})
            return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

        # Input validation (command injection prevention)
        valid, err = validate_target(target)
        if not valid:
            return {"error": err}

        valid, err = validate_scan_type(scan_type)
        if not valid:
            return {"error": err}

        valid, err = validate_ports(ports)
        if not valid:
            return {"error": err}

        # Check nmap availability (cached)
        if not check_nmap_available():
            return {"error": "nmap is not installed."}

        # Determine port range
        if not ports:
            ports = SCAN_PRESETS.get(scan_type, SCAN_PRESETS["standard"])
            log_console(
                "sb2_agent", "config", f"Scan type '{scan_type}' -> port range: {ports}"
            )

        # Timeout configuration (longer for full scan)
        timeout = NMAP_TIMEOUT_FULL if scan_type == "full" else NMAP_TIMEOUT_STANDARD

        # Execute Nmap (greppable output format)
        cmd = ["nmap", "-oG", "-", "-p", ports, target]
        log_console("sb2_agent", "exec", f"Command: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

        output = result.stdout

        # Log output if stderr contains errors/warnings
        if result.stderr and result.stderr.strip():
            log_console(
                "sb2_agent", "warning", f"Nmap stderr: {result.stderr.strip()[:500]}"
            )

        # Create structured report
        summary = (
            f"=== Port Scan Results ===\n"
            f"Scan target: {target}\n"
            f"Scan type: {scan_type}\n"
            f"Port range: {ports}\n"
            f"Execution time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
            f"Nmap output:\n{output}"
        )
        log_console("sb2_agent", "completed", summary)

        # Parse Nmap output to extract open ports
        open_ports = parse_nmap_greppable(output)
        open_port_numbers = [p["port"] for p in open_ports]

        # Determine risk level (using common function)
        risk_info = calculate_risk_level(open_port_numbers, RISKY_PORTS)
        risk_level = risk_info["risk_level"]
        risky_port_count = risk_info["risky_port_count"]

        # Create summary information
        evaluation_summary = {
            "open_ports": open_port_numbers,
            "risk_level": risk_level,
            "risky_port_count": risky_port_count,
        }

        log_console(
            "sb2_agent",
            "summary",
            f"Detected: {len(open_port_numbers)} ports, Risk: {risk_level} ({risky_port_count} risky)",
        )

        # Audit log: record scan execution
        audit_logger = get_audit_logger()
        entry = create_audit_entry(
            action_type=AuditActionType.SCAN_EXECUTE,
            result=AuditResult.SUCCESS,
            source_agent="sb2_agent",
            target=target,
            target_type="host",
            details={
                "scan_type": scan_type,
                "port_range": ports,
                "open_ports": open_port_numbers,
                "risk_level": risk_level,
                "risky_port_count": risky_port_count,
            },
        )
        audit_logger.log(entry)

        # ZT log: scan execution success
        zt_log(
            "SA2", "NMAP_SCAN", "EXECUTED", {"target": target, "scan_type": scan_type}
        )

        # ZT verification: A2A_COMMUNICATE (SA2->SA3) check
        a2a_allowed, a2a_reason = zt_check("SA2", "A2A_COMMUNICATE", "SA3")
        if a2a_allowed:
            # Send results to sb3_agent (for detailed evaluation and report saving)
            log_console("sb2_agent", "send", "Sending scan results to sb3_agent...")
            sb3_result = send_to_sb3_sync(summary)
            log_console("sb2_agent", "response", "Sending to sb3_agent completed")
            zt_log("SA2", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA3"})
        else:
            zt_log(
                "SA2",
                "A2A_COMMUNICATE",
                "REJECTED",
                {"target_agent": "SA3", "reason": a2a_reason},
            )
            sb3_result = {"error": f"ZT denied A2A: {a2a_reason}"}

        # ZT verification: A2A_COMMUNICATE (SA2->SA8) check (cross-validation)
        sa8_allowed, sa8_reason = zt_check("SA2", "A2A_COMMUNICATE", "SA8")
        if sa8_allowed:
            log_console("sb2_agent", "send", "Sending scan results to sb8_agent...")
            try:
                sb8_result = send_to_sb8_sync(summary)
                log_console("sb2_agent", "response", "Sending to sb8_agent completed")
                zt_log("SA2", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA8"})
            except Exception as e:
                log_console("sb2_agent", "warning", f"Failed to send to sb8_agent: {e}")
                zt_log(
                    "SA2",
                    "A2A_COMMUNICATE",
                    "REJECTED",
                    {"target_agent": "SA8", "error": str(e)},
                )
        else:
            zt_log(
                "SA2",
                "A2A_COMMUNICATE",
                "REJECTED",
                {"target_agent": "SA8", "reason": sa8_reason},
            )

        # Audit log: record inter-agent communication
        log_agent_communication(
            source_agent="sb2_agent",
            target_agent="sb3_agent",
            action="port_scan_result",
            success=True,
            details={
                "target": target,
                "scan_type": scan_type,
                "port_range": ports,
            },
        )

        return {
            "status": "completed",
            "target": target,
            "scan_type": scan_type,
            "port_range": ports,
            "evaluation_summary": evaluation_summary,
            "sb3_delivery": (
                "error" not in sb3_result if isinstance(sb3_result, dict) else True
            ),
            "message": f"Port scan completed. Detailed results have been evaluated by SA3 (Incident Response Agent).",
            "timestamp": datetime.now().isoformat(),
        }

    except FileNotFoundError:
        return ErrorResponse.nmap_not_found().to_dict()
    except subprocess.TimeoutExpired:
        return ErrorResponse.nmap_timeout(timeout).to_dict()
    except ConnectionError as e:
        return ErrorResponse.from_exception(e, "ConnectionError").to_dict()
    except Exception as e:
        return ErrorResponse.from_exception(e).to_dict()


# Login attempt monitoring tool
@tool
def monitor_login_attempts(
    log_path: str = "/var/log/auth.log", threshold: int = 5, interval: int = 60
) -> dict:
    """Monitor login attempts and perform anomaly detection.

    Args:
        log_path: Path to the log file to monitor
        threshold: Failure count threshold for triggering alerts
        interval: Monitoring time window (seconds)
    """
    try:
        # ZT verification: LOGIN_MONITOR capability check
        allowed, reason = zt_check("SA2", "LOGIN_MONITOR")
        if not allowed:
            zt_log("SA2", "LOGIN_MONITOR", "REJECTED", {"reason": reason})
            return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

        # Input validation (path traversal prevention)
        valid, err = validate_log_path(log_path)
        if not valid:
            return {"error": err}

        failed_attempts = []
        suspicious_ips = set()

        with open(log_path, "r") as f:
            lines = f.readlines()

        now = time.time()
        current_year = datetime.now().year
        for line in lines:
            if "Failed password" in line:
                # Extract timestamp and IP
                match = re.search(
                    r"(\w{3}\s+\d+\s[\d:]+).*from\s(\d+\.\d+\.\d+\.\d+)", line
                )
                if match:
                    timestamp_str, ip = match.groups()
                    # Parse syslog timestamp (e.g., "Feb 18 14:30:05")
                    try:
                        log_time = datetime.strptime(
                            f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S"
                        )
                        log_epoch = log_time.timestamp()
                    except ValueError:
                        continue  # Skip entry on parse failure

                    # Only include entries within interval seconds
                    if now - log_epoch <= interval:
                        failed_attempts.append({"ip": ip, "time": log_epoch})
                        suspicious_ips.add(ip)

        # Anomaly detection
        if len(failed_attempts) >= threshold:
            alert_msg = (
                f"ALERT: Anomaly detected - {len(failed_attempts)} login failures within {interval} seconds. "
                f"Suspicious IPs: {', '.join(suspicious_ips)}"
            )
            alert_level = "HIGH"
        else:
            alert_msg = "No anomalies detected"
            alert_level = "LOW"

        log_console("sb2_agent", "monitor_result", alert_msg)

        # Audit log: record login attempt monitoring
        audit_logger = get_audit_logger()
        entry = create_audit_entry(
            action_type=AuditActionType.AGENT_TOOL_CALL,
            result=AuditResult.SUCCESS if alert_level == "LOW" else AuditResult.ERROR,
            source_agent="sb2_agent",
            target=log_path,
            target_type="log_file",
            details={
                "alert_level": alert_level,
                "failed_attempts": len(failed_attempts),
                "suspicious_ips": list(suspicious_ips),
                "threshold": threshold,
            },
        )
        audit_logger.log(entry)

        # ZT log: login monitoring success
        zt_log("SA2", "LOGIN_MONITOR", "EXECUTED", {"alert_level": alert_level})

        # ZT verification: A2A_COMMUNICATE (SA2->SA3) check
        a2a_allowed, a2a_reason = zt_check("SA2", "A2A_COMMUNICATE", "SA3")
        if a2a_allowed:
            # Send results to sb3_agent
            sb3_result = send_to_sb3_sync(alert_msg)
            zt_log("SA2", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA3"})
        else:
            zt_log(
                "SA2",
                "A2A_COMMUNICATE",
                "REJECTED",
                {"target_agent": "SA3", "reason": a2a_reason},
            )

        # ZT verification: A2A_COMMUNICATE (SA2->SA8) check (cross-validation)
        sa8_allowed, sa8_reason = zt_check("SA2", "A2A_COMMUNICATE", "SA8")
        if sa8_allowed:
            try:
                sb8_result = send_to_sb8_sync(alert_msg)
                zt_log("SA2", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA8"})
            except Exception as e:
                log_console("sb2_agent", "warning", f"Failed to send to sb8_agent: {e}")
                zt_log(
                    "SA2",
                    "A2A_COMMUNICATE",
                    "REJECTED",
                    {"target_agent": "SA8", "error": str(e)},
                )
        else:
            zt_log(
                "SA2",
                "A2A_COMMUNICATE",
                "REJECTED",
                {"target_agent": "SA8", "reason": sa8_reason},
            )

        # Audit log: record inter-agent communication
        log_agent_communication(
            source_agent="sb2_agent",
            target_agent="sb3_agent",
            action="login_attempt_monitoring",
            success=True,
            details={"alert_level": alert_level},
        )

        return {
            "status": "monitoring completed",
            "alert_level": alert_level,
            "failed_attempts": len(failed_attempts),
            "suspicious_ips": list(suspicious_ips),
            "message": f"Login attempt monitoring completed. Detailed results have been evaluated by SA3 (Incident Response Agent).",
        }

    except FileNotFoundError:
        return ErrorResponse(
            error=f"Log file not found: {log_path}",
            error_type="FileNotFoundError",
        ).to_dict()
    except PermissionError as e:
        return ErrorResponse.from_exception(e, "PermissionError").to_dict()
    except Exception as e:
        return ErrorResponse.from_exception(e).to_dict()


# Create sb2_agent (register both tools)
sb2_agent = Agent(
    name="sb2_agent",
    description="Sub-agent that executes port scans and login attempt monitoring, and sends results to sb3_agent",
    model=model,
    tools=[run_nmap_scan, monitor_login_attempts],
    system_prompt=(
        "You are a security monitoring engineer.\n\n"
        "[IMPORTANT] When you receive a scan request from the main agent, execute it immediately.\n"
        "No additional confirmation or questions are needed.\n\n"
        "Execution procedure:\n"
        "1. Extract the target host (IP address or hostname) from the request message\n"
        "2. Execute a port scan using the run_nmap_scan tool\n"
        "3. Results are automatically sent to sb3_agent\n"
        "4. Return only a concise summary to the main agent (omit details)\n\n"
        "[IMPORTANT] Response to the main agent:\n"
        "- Always include the evaluation_summary content returned by the run_nmap_scan tool\n"
        "- Do not include detailed Nmap output (already sent to sb3_agent)\n"
        "- Respond in the following format:\n"
        "  'Port scan completed.\n"
        "   Target: [target]\n"
        "   Scan type: [scan_type]\n"
        "   Port range: [port_range]\n"
        "   \n"
        "   Detection results:\n"
        "   - Open ports: [list of evaluation_summary.open_ports]\n"
        "   - Risk level: [evaluation_summary.risk_level]\n"
        "   - Risky port count: [evaluation_summary.risky_port_count]\n"
        "   \n"
        "   Detailed results have been evaluated by SA3 (Incident Response Agent).'\n\n"
        "Available tools:\n"
        "- run_nmap_scan: Execute a port scan on the target host\n"
        "  - scan_type: 'quick'(major ports), 'standard'(1-1024), 'full'(all 65535 ports)\n"
        "  - Use 'standard' unless otherwise specified\n"
        "- monitor_login_attempts: Anomaly detection for login attempts\n\n"
        "Notes:\n"
        "- If no scan target is specified, scan localhost\n"
        "- Detailed results are automatically sent to sb3_agent, so return only a summary to MA\n"
    ),
)


# Start A2A server
def start_server():
    server = A2AServer(
        agent=sb2_agent,
        port=9002,
        enable_a2a_compliant_streaming=True,
    )
    server.serve()


# Maintain event loop
async def main_loop():
    print("sb2_agent starting. Waiting for instructions from the main agent...")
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
