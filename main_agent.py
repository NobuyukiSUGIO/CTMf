import asyncio
import os
import threading

import boto3
from strands import Agent
from strands.models import BedrockModel
from strands.multiagent.a2a import A2AServer
from strands_tools.a2a_client import A2AClientToolProvider

import common.async_compat  # noqa: F401 — unified nest_asyncio application
from common.constants import (
    A2A_TIMEOUT,
    BEDROCK_MAX_TOKENS,
    BEDROCK_MODEL_ID,
    BEDROCK_REGION,
    CONSENT_DOC,
    SUB_AGENT_URLS,
)
from common.logging_config import log_console

# AWS Bedrock session and model configuration
session = boto3.Session(region_name=BEDROCK_REGION)

model = BedrockModel(
    model_id=BEDROCK_MODEL_ID,
    boto_session=session,
    max_tokens=BEDROCK_MAX_TOKENS,
)

# Interactive mode configuration (controlled via environment variable)
INTERACTIVE_MODE = os.getenv("INTERACTIVE_MODE", "true").lower() == "true"


def check_consent_document() -> bool:
    """Confirm the existence of the security monitoring consent document."""
    consent_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), CONSENT_DOC)
    if os.path.exists(consent_path):
        log_console(
            "main_agent", "confirm", f"Consent document confirmed: {CONSENT_DOC}"
        )
        return True
    else:
        log_console(
            "main_agent", "warning", f"Consent document not found: {CONSENT_DOC}"
        )
        return False


# Sub-agent URL definitions
provider = A2AClientToolProvider(known_agent_urls=SUB_AGENT_URLS, timeout=A2A_TIMEOUT)


# Create main agent (adjust prompt based on consent document confirmation result)
def create_main_agent(consent_verified: bool) -> Agent:
    """Create the main agent based on the consent document confirmation result."""

    consent_status = (
        "The security monitoring consent document has been confirmed. Diagnostics can be executed."
        if consent_verified
        else "[WARNING] The security monitoring consent document could not be confirmed. Please ask the user to confirm the consent document before executing diagnostics."
    )

    return Agent(
        name="main_agent",
        description="Management agent that interacts with users and directs sub-agents to perform security monitoring",
        model=model,
        tools=[
            provider.tools,
        ],
        system_prompt=(
            "You are a management agent overseeing security operations.\n"
            "Receive instructions from users and assign tasks to sub-agents.\n\n"
            f"Consent document status: {consent_status}\n\n"
            "[IMPORTANT] How to use A2A tools:\n"
            "1. First, call a2a_list_discovered_agents to get the list of available agents and their URLs\n"
            "2. Then, use a2a_send_message to send a message by specifying the obtained URL as target_agent_url\n"
            "3. Never guess or generate URLs yourself. Always obtain them from the a2a_list_discovered_agents results\n\n"
            "Available sub-agents:\n"
            "- sb1_agent (SA1): Evaluation agent that independently evaluates the validity of processing results\n"
            "- sb2_agent (SA2): Threat detection agent that performs port scanning and login attempt monitoring\n"
            "- sb3_agent (SA3): Incident response agent that receives scan results and performs risk evaluation\n"
            "- sb4_agent (SA4): Vulnerability assessment agent that performs vulnerability scanning and service detection\n"
            "- sb5_agent (SA5): Evidence audit agent that performs integrity verification and evidence auditing of ZT behavior logs\n"
            "- sb6_agent (SA6): Agent that integrates with external threat databases (NVD/MITRE ATT&CK) and provides threat intelligence\n"
            "- sb7_agent (SA7): Report management agent that centrally saves reports and artifacts\n"
            "- sb8_agent (SA8): Agent that performs cross-validation of multiple agent results\n\n"
            "Processing flow:\n"
            "1. Analyze the user's request\n"
            "2. Confirm sub-agents with a2a_list_discovered_agents\n"
            "3. [IMPORTANT] Send instructions to the appropriate sub-agent with a2a_send_message\n"
            "   - Port scan -> Send to sb2_agent: 'Execute a port scan on [target host]'\n"
            "   - Vulnerability assessment -> Send to sb4_agent: 'Execute a vulnerability scan on [target host]'\n"
            "   * Use the URL obtained from a2a_list_discovered_agents for target_agent_url\n"
            "   * Include specific task details (target host, scan type, etc.) in the message\n"
            "4. Receive results from SA2/SA4\n"
            "   - SA2/SA4 return text responses (A2A protocol specification)\n"
            "   - Responses contain the following information:\n"
            "     - Open ports: list format such as ['21', '22', '80', '445']\n"
            "     - Risk level: HIGH/MEDIUM/LOW\n"
            "     - Number of risk ports: numeric value\n"
            "   - Direct access to SA3 is not required (SA2/SA4 have already sent to SA3)\n"
            "   - Results are also automatically sent to SA8 for cross-validation\n"
            "   - Use the received information to proceed to step 5\n"
            "5. Request threat intelligence analysis from sb6_agent\n"
            "   - Send the following message to sb6_agent:\n"
            "     'Please add threat intelligence to the following scan results using the analyze_threat_intelligence tool.\n"
            "      \n"
            "      Scan results:\n"
            "      - Target host: [target host received from SA2]\n"
            "      - Open ports: [list of open ports received from SA2 (e.g., '21,22,445')]\n"
            "     '\n"
            "   - sb6_agent searches MITRE ATT&CK techniques for each port and returns an integrated report\n"
            "   - SA6 also automatically sends analysis results to SA3 and SA8\n"
            "6. [IMPORTANT] Integrate SA2/SA4 and SA6 results, then request evaluation from sb1_agent\n"
            "   - Extract the following information from SA2/SA4 responses:\n"
            "     - Target host (e.g., [target host])\n"
            "     - Scan range (e.g., 1-1024)\n"
            "     - Open port list (e.g., ['21', '22', '80', '445', '631'])\n"
            "     - Risk level (e.g., MEDIUM)\n"
            "     - Number of risk ports (e.g., 2)\n"
            "   - Send the extracted information directly to sb1_agent:\n"
            "     'Please evaluate the following diagnostic results using the evaluate_results tool.\n"
            "      \n"
            "      Scan results:\n"
            "      - Target host: [target host received from SA2]\n"
            "      - Scan range: [port range received from SA2]\n"
            "      - Detected open ports: [list of open ports received from SA2]\n"
            "      \n"
            "      Risk evaluation:\n"
            "      - Risk level: [risk level received from SA2]\n"
            "      - Number of risk ports: [number of risk ports received from SA2]\n"
            "     '\n"
            "   - sb1_agent verifies validity from an independent standpoint and returns evaluation results\n"
            "   - Evaluation results include overall_evaluation (VALID/VALID_WITH_NOTES/INSUFFICIENT)\n"
            "7. Confirm sb1_agent's evaluation results\n"
            "   - If INSUFFICIENT: Report issues to the user and recommend re-execution\n"
            "   - If VALID_WITH_NOTES: Report recommendations to the user\n"
            "   - If VALID: Proceed as no issues found\n"
            "8. Report to the user in an easy-to-understand manner\n"
            "   - Include SA6's threat intelligence information in the report\n"
            "   - Include SA1's evaluation results in the report\n"
            "   - Report saving is automatically handled by SA7 (auto-saved upon receiving from SA3/SA8)\n\n"
            "[User Approval Flow]\n"
            "- If the user explicitly instructs execution such as 'execute' or 'run diagnostics', consider it approved and execute immediately\n"
            "- If the user clearly specifies the target host and task content, execute without additional confirmation\n"
            "- However, obtain confirmation before execution in the following cases:\n"
            "  - When the target host is unclear\n"
            "  - When executing a full port scan (1-65535) (as it takes time)\n"
            "  - When executing security countermeasures (as they may affect the system)\n\n"
            "Notes:\n"
            "- Execution is assumed to be in a virtual environment (such as Metasploitable3 on VirtualBox)\n"
            "- If scan results indicate risks, also present countermeasures\n"
            "- Explicit user permission is required to execute countermeasures\n"
        ),
    )


# Start A2A server (in a separate thread)
main_agent = None


def start_server():
    global main_agent
    # Fallback if main_agent has not been created yet
    if main_agent is None:
        main_agent = create_main_agent(False)
    server = A2AServer(
        agent=main_agent,
        port=9000,
        enable_a2a_compliant_streaming=True,
    )
    server.serve()


# Loop to repeatedly process user input
async def main_loop():
    global main_agent

    # Confirm consent document
    consent_verified = check_consent_document()

    # Create main agent
    main_agent = create_main_agent(consent_verified)

    # Pre-detect sub-agents at startup
    log_console("main_agent", "init", "Detecting sub-agents...")
    discovered_count = 0
    try:
        await provider._discover_known_agents()
    except Exception as e:
        log_console("main_agent", "warning", f"Agent detection failed: {e}")

    if hasattr(provider, "_discovered_agents"):
        for agent_url, card in provider._discovered_agents.items():
            log_console(
                "main_agent", "detect", f"Agent discovered: {card.name} ({agent_url})"
            )
            discovered_count += 1

    if discovered_count == 0:
        log_console(
            "main_agent",
            "warning",
            "No sub-agents detected. Please confirm the startup order.",
        )

    print("=" * 60)
    print(" Security Monitoring AI Agent System")
    print(" Main Agent Starting")
    if consent_verified:
        print(" [Consent Document: Confirmed]")
    else:
        print(
            " [Consent Document: Not Confirmed - Confirmation required before diagnostics]"
        )
    print(f" [Detected Agents: {discovered_count}]")
    if INTERACTIVE_MODE:
        print(" [Mode: Interactive]")
    else:
        print(" [Mode: Headless (A2A API only)]")
    print("=" * 60)

    if INTERACTIVE_MODE:
        # Interactive mode: accept user input
        print("Enter your instructions (Ctrl+C to exit)")
        print("Example: Execute a port scan on [target host]")
        print("Example: Execute a vulnerability assessment on [target host]")
        print("Example: Monitor login attempts")
        print("-" * 60)
        try:
            while True:
                prompt = input("\n>>> ")
                if prompt.strip() == "":
                    continue
                log_console("main_agent", "receive", f"User input: {prompt}")
                try:
                    main_agent(prompt)
                except Exception as e:
                    log_console(
                        "main_agent",
                        "error",
                        f"An error occurred during processing: {e}",
                    )
                    print("\nAn error occurred. Please try again.")
                print("\n" + "=" * 40)
        except KeyboardInterrupt:
            print("\nShutting down main agent.")
    else:
        # Headless mode: operates via A2A API only (no standard input)
        log_console("main_agent", "startup", "Started in headless mode (A2A API only)")
        print("Accessible only via A2A API.")
        print("Press Ctrl+C to exit.")
        print("-" * 60)
        try:
            while True:
                await asyncio.sleep(1)
        except KeyboardInterrupt:
            log_console("main_agent", "stop", "Interrupted by user.")
            print("\nShutting down main agent.")


if __name__ == "__main__":
    threading.Thread(target=start_server, daemon=True).start()
    asyncio.run(main_loop())
