#!/bin/bash
cd "$(dirname "$0")"

echo "============================================================"
echo " Security Monitoring AI Agent System - Startup"
echo " 10-Component Configuration (API Gateway + MA + SA1-SA8)"
echo "============================================================"

# Activate virtual environment (if it exists).
# Checked in order: $VENV_PATH override, ./venv, ./.venv, ../venv
for candidate in "$VENV_PATH" "./venv/bin/activate" "./.venv/bin/activate" "../venv/bin/activate"; do
    if [ -n "$candidate" ] && [ -f "$candidate" ]; then
        source "$candidate"
        echo "[INFO] Virtual environment activated: $candidate"
        VENV_ACTIVATED=1
        break
    fi
done
if [ -z "$VENV_ACTIVATED" ]; then
    echo "[WARN] Virtual environment not found. Using system Python."
fi

# Environment variable validation
MISSING_VARS=0
if [ -z "$AWS_ACCESS_KEY_ID" ] && [ -z "$AWS_PROFILE" ] && [ ! -f ~/.aws/credentials ]; then
    echo "[WARN] AWS credentials not configured (AWS_ACCESS_KEY_ID or AWS_PROFILE)"
    MISSING_VARS=1
fi

if [ "$ENVIRONMENT" = "production" ]; then
    if [ -z "$JWT_SECRET_KEY" ]; then
        echo "[ERROR] JWT_SECRET_KEY is not set in production environment"
        exit 1
    fi
fi

# Load .env file (if it exists)
ENV_FILE=".env"
if [ -f "$ENV_FILE" ]; then
    # Exclude comment lines and blank lines, export as environment variables
    set -a
    . "$ENV_FILE"
    set +a
    echo "[INFO] Environment configuration file loaded: $ENV_FILE"
fi

# Check NVD API Key configuration (used by SA6)
if [ -n "$NVD_API_KEY" ] && [ "$NVD_API_KEY" != "your-api-key-here" ]; then
    echo "[INFO] NVD API Key configured (rate limit: 50 requests/30s)"
else
    echo "[WARN] NVD API Key not configured (rate limit: 5 requests/30s)"
    echo "[WARN] Please set NVD_API_KEY in the .env file."
fi

# Check and stop existing processes
for port in 8000 9000 9001 9002 9003 9004 9005 9006 9007 9008; do
    pid=$(lsof -ti :$port 2>/dev/null)
    if [ -n "$pid" ]; then
        echo "[WARN] Port $port is in use (PID: $pid). Stopping..."
        kill $pid 2>/dev/null
        sleep 1
    fi
done

# Create log and report directories
LOG_DIR="./logs"
REPORT_DIR="./reports"
mkdir -p "$LOG_DIR"
mkdir -p "$REPORT_DIR"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

# Auto-delete logs older than 30 days
OLD_LOG_COUNT=$(find "$LOG_DIR" -name "*.log" -mtime +30 -type f 2>/dev/null | wc -l)
if [ "$OLD_LOG_COUNT" -gt 0 ]; then
    echo "[INFO] Deleting logs older than 30 days... ($OLD_LOG_COUNT files)"
    find "$LOG_DIR" -name "*.log" -mtime +30 -type f -delete 2>/dev/null
fi

# Verify consent document
CONSENT_DOC="AIエージェントを使用したセキュリティ監視同意書.pdf"
if [ -f "$CONSENT_DOC" ]; then
    echo "[INFO] Consent document verified: $CONSENT_DOC"
else
    echo "[WARN] Consent document not found: $CONSENT_DOC"
    echo "[WARN] Consent document must be verified before running scans."
fi

# Readiness check function (polls until agent is ready)
wait_for_ready() {
    local name=$1
    local port=$2
    local max_retries=${3:-30}
    local i=0
    while [ $i -lt $max_retries ]; do
        if curl -sf "http://localhost:${port}/.well-known/agent-card.json" > /dev/null 2>&1; then
            echo "       [OK] ${name} (port ${port}) startup confirmed"
            return 0
        fi
        i=$((i + 1))
        sleep 1
    done
    echo "       [WARN] ${name} (port ${port}) startup check timed out (${max_retries}s)"
    return 1
}

# HTTP port readiness check (for api_gateway)
wait_for_http_ready() {
    local name=$1
    local port=$2
    local max_retries=${3:-20}
    local i=0
    while [ $i -lt $max_retries ]; do
        if curl -sf "http://localhost:${port}/api/health" > /dev/null 2>&1; then
            echo "       [OK] ${name} (port ${port}) startup confirmed"
            return 0
        fi
        i=$((i + 1))
        sleep 1
    done
    echo "       [WARN] ${name} (port ${port}) startup check timed out (${max_retries}s)"
    return 1
}

# --- Start API Gateway (authenticated API gateway) ---
echo ""
echo "[1/10] api_gateway (API Gateway - Auth, port 8000) starting..."
python api_gateway.py > "$LOG_DIR/api_gateway_${TIMESTAMP}.log" 2>&1 &
GATEWAY_PID=$!
echo "       PID: $GATEWAY_PID  Log: $LOG_DIR/api_gateway_${TIMESTAMP}.log"
echo "       Swagger UI: http://localhost:8000/docs"
wait_for_http_ready "api_gateway" 8000

# --- Start sb7_agent (Report Management SA7) ---
echo "[2/10] sb7_agent (SA7 - Report Management, port 9007) starting..."
python sub7_agent.py > "$LOG_DIR/sb7_agent_${TIMESTAMP}.log" 2>&1 &
SB7_PID=$!
echo "       PID: $SB7_PID  Log: $LOG_DIR/sb7_agent_${TIMESTAMP}.log"
wait_for_ready "sb7_agent" 9007

# --- Start sb3_agent (Incident Response SA3) ---
echo "[3/10] sb3_agent (SA3 - Incident Response, port 9003) starting..."
python sub3_agent.py > "$LOG_DIR/sb3_agent_${TIMESTAMP}.log" 2>&1 &
SB3_PID=$!
echo "       PID: $SB3_PID  Log: $LOG_DIR/sb3_agent_${TIMESTAMP}.log"
wait_for_ready "sb3_agent" 9003

# --- Start sb8_agent (Cross-Validation SA8) ---
echo "[4/10] sb8_agent (SA8 - Cross-Validation, port 9008) starting..."
python sub8_agent.py > "$LOG_DIR/sb8_agent_${TIMESTAMP}.log" 2>&1 &
SB8_PID=$!
echo "       PID: $SB8_PID  Log: $LOG_DIR/sb8_agent_${TIMESTAMP}.log"
wait_for_ready "sb8_agent" 9008

# --- Start sb5_agent (Evidence Audit SA5) ---
echo "[5/10] sb5_agent (SA5 - Evidence Audit, port 9006) starting..."
python sub5_agent.py > "$LOG_DIR/sb5_agent_${TIMESTAMP}.log" 2>&1 &
SB5_PID=$!
echo "       PID: $SB5_PID  Log: $LOG_DIR/sb5_agent_${TIMESTAMP}.log"
wait_for_ready "sb5_agent" 9006

# --- Start sb1_agent (Evaluation SA1) ---
echo "[6/10] sb1_agent (SA1 - Evaluation, port 9001) starting..."
python sub1_agent.py > "$LOG_DIR/sb1_agent_${TIMESTAMP}.log" 2>&1 &
SB1_PID=$!
echo "       PID: $SB1_PID  Log: $LOG_DIR/sb1_agent_${TIMESTAMP}.log"
wait_for_ready "sb1_agent" 9001

# --- Start sb2_agent (Threat Detection SA2) ---
echo "[7/10] sb2_agent (SA2 - Threat Detection, port 9002) starting..."
python sub2_agent.py > "$LOG_DIR/sb2_agent_${TIMESTAMP}.log" 2>&1 &
SB2_PID=$!
echo "       PID: $SB2_PID  Log: $LOG_DIR/sb2_agent_${TIMESTAMP}.log"
wait_for_ready "sb2_agent" 9002

# --- Start sb4_agent (Vulnerability Assessment SA4) ---
echo "[8/10] sb4_agent (SA4 - Vulnerability Assessment, port 9004) starting..."
python sub4_agent.py > "$LOG_DIR/sb4_agent_${TIMESTAMP}.log" 2>&1 &
SB4_PID=$!
echo "       PID: $SB4_PID  Log: $LOG_DIR/sb4_agent_${TIMESTAMP}.log"
wait_for_ready "sb4_agent" 9004

# --- Start sb6_agent (Threat Intelligence Integration SA6) ---
echo "[9/10] sb6_agent (SA6 - Threat Intelligence Integration, port 9005) starting..."
python sub6_agent.py >> "$LOG_DIR/sb6_agent_${TIMESTAMP}.log" 2>&1 &
SB6_PID=$!
echo "       PID: $SB6_PID  Log: $LOG_DIR/sb6_agent_${TIMESTAMP}.log"
wait_for_ready "sb6_agent" 9005

# --- Start main_agent (Management MA) in foreground ---
echo "[10/10] main_agent (MA - Management, port 9000) starting..."
echo ""
echo "============================================================"
echo " All components started"
echo "  api_gateway (Auth Gateway)          PID: $GATEWAY_PID  Port: 8000"
echo "  sb1_agent (SA1 - Evaluation)        PID: $SB1_PID  Port: 9001"
echo "  sb2_agent (SA2 - Threat Detection)  PID: $SB2_PID  Port: 9002"
echo "  sb3_agent (SA3 - Response)          PID: $SB3_PID  Port: 9003"
echo "  sb4_agent (SA4 - Vulnerability)     PID: $SB4_PID  Port: 9004"
echo "  sb5_agent (SA5 - Evidence Audit)    PID: $SB5_PID  Port: 9006"
echo "  sb6_agent (SA6 - Threat Intel)      PID: $SB6_PID  Port: 9005"
echo "  sb7_agent (SA7 - Report Mgmt)       PID: $SB7_PID  Port: 9007"
echo "  sb8_agent (SA8 - Cross-Validation)  PID: $SB8_PID  Port: 9008"
echo "  main_agent (MA - Management)        Port: 9000"
echo ""
echo "  Auth API: http://localhost:8000/docs (Swagger UI)"
echo "  Initial credentials: see ./data/initial_credentials.txt"
echo "============================================================"
echo ""

# main_agent runs in foreground (to accept user input)
python main_agent.py

# Cleanup function
cleanup() {
    echo ""
    echo "Stopping all components..."
    for pid in $GATEWAY_PID $SB1_PID $SB2_PID $SB3_PID $SB4_PID $SB5_PID $SB6_PID $SB7_PID $SB8_PID; do
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null
        fi
    done
    # Wait for processes to terminate (max 5 seconds)
    for pid in $GATEWAY_PID $SB1_PID $SB2_PID $SB3_PID $SB4_PID $SB5_PID $SB6_PID $SB7_PID $SB8_PID; do
        timeout 5 tail --pid="$pid" -f /dev/null 2>/dev/null || true
    done
    echo "All components stopped."
}

# Signal trap setup (run cleanup on Ctrl+C / SIGTERM)
trap cleanup EXIT

# Cleanup runs automatically when main_agent exits
echo ""
echo "Main agent has terminated."
