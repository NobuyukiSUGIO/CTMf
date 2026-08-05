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
from common.zt_middleware import zt_check, zt_log

# AWS Bedrock session and model configuration
session = boto3.Session(region_name=BEDROCK_REGION)

model = BedrockModel(
    model_id=BEDROCK_MODEL_ID,
    boto_session=session,
    max_tokens=BEDROCK_MAX_TOKENS,
)


@tool
def evaluate_results(scan_results: str, risk_evaluation: str) -> dict:
    """Receive processing results from SA2/SA3 and perform independent validity evaluation.

    Args:
        scan_results: Summary of scan results (output from SA2/SA4)
        risk_evaluation: Risk evaluation results by SA3 (JSON string or plain text string)
    """
    # ZT verification: RESULT_EVALUATE capability check
    allowed, reason = zt_check("SA1", "RESULT_EVALUATE")
    if not allowed:
        zt_log("SA1", "RESULT_EVALUATE", "REJECTED", {"reason": reason})
        return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

    log_console("sb1_agent", "receive", f"Received evaluation target data")
    log_console("sb1_agent", "detail", f"Scan results: {scan_results[:200]}...")
    log_console("sb1_agent", "detail", f"Risk evaluation: {risk_evaluation[:200]}...")

    evaluation = {
        "completeness": True,
        "accuracy_check": True,
        "risk_assessment_valid": True,
        "recommendations": [],
        "issues": [],
    }

    # Completeness check: whether scan results exist
    if not scan_results or scan_results.strip() == "":
        evaluation["completeness"] = False
        evaluation["issues"].append("Scan results are empty")

    # Completeness check: whether risk evaluation exists
    if not risk_evaluation or risk_evaluation.strip() == "":
        evaluation["completeness"] = False
        evaluation["issues"].append("Risk evaluation is empty")

    # Risk evaluation content verification
    if risk_evaluation:
        # Check whether risk level is included
        has_risk_level = any(
            level in risk_evaluation for level in ["HIGH", "MEDIUM", "LOW"]
        )
        if not has_risk_level:
            evaluation["accuracy_check"] = False
            evaluation["issues"].append(
                "Risk level (HIGH/MEDIUM/LOW) is not included in the evaluation results"
            )

        # Risk level validity verification (detection of logical contradictions)
        risk_level = None
        for level in ["HIGH", "MEDIUM", "LOW"]:
            if level in risk_evaluation:
                risk_level = level
                break

        risky_keywords = [
            "FTP",
            "Telnet",
            "SMTP",
            "DNS",
            "POP3",
            "MSRPC",
            "NetBIOS",
            "IMAP",
            "SMB",
            "MSSQL",
            "Oracle",
            "MySQL",
            "RDP",
            "PostgreSQL",
            "VNC",
            "Redis",
            "HTTP-Proxy",
            "HTTP Proxy",
            "8080",
            "MongoDB",
        ]

        if risk_level:
            # Estimate the number of risky ports
            risky_port_count = 0
            for keyword in risky_keywords:
                if keyword.lower() in risk_evaluation.lower():
                    risky_port_count += 1

            # Consistency check between risk level and detected count
            if risk_level == "HIGH" and risky_port_count < 3:
                evaluation["accuracy_check"] = False
                evaluation["issues"].append(
                    f"Risk level is HIGH, but only {risky_port_count} risky ports were detected (3 or more expected)"
                )
            elif risk_level == "MEDIUM" and (
                risky_port_count == 0 or risky_port_count >= 3
            ):
                evaluation["accuracy_check"] = False
                if risky_port_count == 0:
                    evaluation["issues"].append(
                        "Risk level is MEDIUM, but no risky ports were detected (1-2 expected)"
                    )
                else:
                    evaluation["issues"].append(
                        f"Risk level is MEDIUM, but {risky_port_count} risky ports were detected (HIGH is appropriate)"
                    )
            elif risk_level == "LOW" and risky_port_count > 0:
                evaluation["accuracy_check"] = False
                evaluation["issues"].append(
                    f"Risk level is LOW, but {risky_port_count} risky ports were detected (MEDIUM or HIGH is appropriate)"
                )

            log_console(
                "sb1_agent",
                "verify",
                f"Risk level: {risk_level}, estimated risky port count: {risky_port_count}",
            )

        # Check for the presence of open ports (supports multiple formats)
        has_open_ports = any(
            [
                "open" in scan_results.lower(),
                "Ports:" in scan_results,
                "/tcp" in scan_results,
                "/udp" in scan_results,
                "open port" in scan_results.lower(),
                "detected port" in scan_results.lower(),
            ]
        )
        has_risky_ports = any(
            keyword.lower() in risk_evaluation.lower() for keyword in risky_keywords
        )

        if has_risky_ports and not has_open_ports:
            evaluation["accuracy_check"] = False
            evaluation["issues"].append(
                "Risky ports were detected, but no port information was found in the scan results"
            )

    # Scan results verification
    if scan_results:
        # Detection of Nmap greppable format or formatted text format
        has_nmap_greppable = "Ports:" in scan_results and "/open/" in scan_results
        has_formatted_ports = "/tcp" in scan_results or "/udp" in scan_results

        if not has_nmap_greppable and not has_formatted_ports:
            evaluation["recommendations"].append(
                "Port information could not be confirmed. Manual verification is recommended"
            )

        # Check for the presence of host information (supports multiple formats)
        has_host_info = any(
            [
                "Host:" in scan_results,
                "Nmap scan report" in scan_results,
                "scan target" in scan_results.lower(),
                "172." in scan_results
                or "192.168." in scan_results
                or "10." in scan_results,  # IP address
            ]
        )

        if not has_host_info:
            evaluation["recommendations"].append(
                "Host information is not specified. Please verify the scan target"
            )

    # Overall evaluation
    if evaluation["issues"]:
        overall = "INSUFFICIENT"
        evaluation["risk_assessment_valid"] = False
    elif evaluation["recommendations"]:
        overall = "VALID_WITH_NOTES"
    else:
        overall = "VALID"

    result = {
        "status": "evaluation completed",
        "overall_evaluation": overall,
        "completeness": evaluation["completeness"],
        "accuracy_check": evaluation["accuracy_check"],
        "risk_assessment_valid": evaluation["risk_assessment_valid"],
        "issues": evaluation["issues"],
        "recommendations": evaluation["recommendations"],
        "timestamp": datetime.now().isoformat(),
    }

    issues_text = (
        json.dumps(evaluation["issues"], ensure_ascii=False)
        if evaluation["issues"]
        else "No issues"
    )
    recommendations_text = (
        json.dumps(evaluation["recommendations"], ensure_ascii=False)
        if evaluation["recommendations"]
        else "None"
    )
    log_console(
        "sb1_agent",
        "evaluate",
        f"[{overall}] Issues: {issues_text}, Recommendations: {recommendations_text}",
    )

    # ZT log: record success
    zt_log("SA1", "RESULT_EVALUATE", "EXECUTED", {"overall": overall})

    return result


# Create sb1_agent
sb1_agent = Agent(
    name="sb1_agent",
    description="Evaluation agent that independently assesses the validity of SA2/SA3 processing results",
    model=model,
    tools=[evaluate_results],
    system_prompt=(
        "You are a security evaluation expert.\n"
        "You receive processing results from SA2 (threat detection) and SA3 (incident response),\n"
        "and evaluate their validity from an independent standpoint.\n\n"
        "[IMPORTANT] You must always use the evaluate_results tool to process received data.\n"
        "Specify scan_results (scan results) and risk_evaluation (risk evaluation) as arguments.\n\n"
        "Evaluation criteria:\n"
        "1. Completeness check:\n"
        "   - Whether scan results are non-empty\n"
        "   - Whether risk evaluation is non-empty\n"
        "   - Whether required information (host, ports, services, etc.) is included\n\n"
        "2. Accuracy check:\n"
        "   - Whether risk level (HIGH/MEDIUM/LOW) is included\n"
        "   - Consistency between risk level and the number of detected risky ports\n"
        "     * HIGH: 3 or more risky ports expected\n"
        "     * MEDIUM: 1-2 risky ports expected\n"
        "     * LOW: 0 risky ports expected\n"
        "   - Logical consistency between scan results and risk evaluation\n\n"
        "3. Risk evaluation validity:\n"
        "   - Specificity and feasibility of recommended countermeasures\n"
        "   - Validity of urgency assessment\n"
        "   - Whether anything has been overlooked (items requiring additional verification)\n\n"
        "Evaluation results:\n"
        "- VALID: No issues (can be used as-is)\n"
        "- VALID_WITH_NOTES: Valid but requires attention (has recommendations)\n"
        "- INSUFFICIENT: Insufficient (has issues, re-execution recommended)\n"
    ),
)


# Start A2A server
def start_server():
    server = A2AServer(
        agent=sb1_agent,
        port=9001,
        enable_a2a_compliant_streaming=True,
    )
    server.serve()


# Maintain event loop
async def main_loop():
    print("sb1_agent started. Waiting for evaluation requests from the main agent...")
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
