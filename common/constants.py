#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Common constants definition

Centralized management of constants shared across all agents
"""

# ============================================================
# Risky port definitions (SA3 dictionary format is authoritative)
# ============================================================

RISKY_PORTS = {
    "21": "FTP (plaintext, risk of anonymous access)",
    "23": "Telnet (plaintext communication, eavesdropping risk)",
    "25": "SMTP (risk of spam relay and information leakage)",
    "53": "DNS (DNS amplification attack, cache poisoning risk)",
    "110": "POP3 (plaintext communication, credential leakage risk)",
    "135": "MSRPC (remote code execution risk)",
    "139": "NetBIOS (information leakage risk)",
    "143": "IMAP (plaintext communication, credential leakage risk)",
    "445": "SMB (ransomware and EternalBlue target)",
    "1433": "MSSQL (SQL injection, authentication attack target)",
    "1521": "Oracle DB (authentication attack target)",
    "3306": "MySQL (authentication attack, data leakage risk)",
    "3389": "RDP (brute force attack target)",
    "5432": "PostgreSQL (authentication attack, data leakage risk)",
    "5900": "VNC (risk of unauthenticated access)",
    "6379": "Redis (risk of unauthenticated access, data leakage risk)",
    "8080": "HTTP Proxy (open proxy risk due to misconfiguration)",
    "27017": "MongoDB (risk of unauthenticated access, data leakage risk)",
}

# Set version (for fast existence checks)
RISKY_PORTS_SET = set(RISKY_PORTS.keys())

# ============================================================
# Scan presets
# ============================================================

SCAN_PRESETS = {
    "quick": "22,80,443,8443",
    "standard": "1-1024",
    "full": "1-65535",
}

# ============================================================
# Timeout constants (seconds)
# ============================================================

NMAP_TIMEOUT_QUICK = 120
NMAP_TIMEOUT_STANDARD = 120
NMAP_TIMEOUT_FULL = 600
NMAP_TIMEOUT_VULN = 600
NMAP_TIMEOUT_SERVICE = 300
A2A_TIMEOUT = 600  # A2A protocol communication timeout (10 min)
BEDROCK_READ_TIMEOUT = 300  # 5 min
BEDROCK_CONNECT_TIMEOUT = 60

# ============================================================
# Agent URLs / Ports
# ============================================================

AGENT_PORTS = {
    "api_gateway": 8000,
    "main_agent": 9000,
    "sb1_agent": 9001,
    "sb2_agent": 9002,
    "sb3_agent": 9003,
    "sb4_agent": 9004,
    "sb5_agent": 9006,
    "sb6_agent": 9005,
    "sb7_agent": 9007,
    "sb8_agent": 9008,
}

AGENT_URLS = {
    "api_gateway": "http://localhost:8000",
    "main_agent": "http://localhost:9000",
    "sb1_agent": "http://localhost:9001",
    "sb2_agent": "http://localhost:9002",
    "sb3_agent": "http://localhost:9003",
    "sb4_agent": "http://localhost:9004",
    "sb5_agent": "http://localhost:9006",
    "sb6_agent": "http://localhost:9005",
    "sb7_agent": "http://localhost:9007",
    "sb8_agent": "http://localhost:9008",
}

# List of sub-agent URLs that main_agent connects to via A2A
SUB_AGENT_URLS = [
    AGENT_URLS["sb1_agent"],
    AGENT_URLS["sb2_agent"],
    AGENT_URLS["sb3_agent"],
    AGENT_URLS["sb4_agent"],
    AGENT_URLS["sb5_agent"],
    AGENT_URLS["sb6_agent"],
    AGENT_URLS["sb7_agent"],
    AGENT_URLS["sb8_agent"],
]

SB3_AGENT_URL = AGENT_URLS["sb3_agent"]
SB7_AGENT_URL = AGENT_URLS["sb7_agent"]
SB8_AGENT_URL = AGENT_URLS["sb8_agent"]

# ============================================================
# Retry settings
# ============================================================

A2A_MAX_RETRIES = 3
A2A_BACKOFF_BASE = 2  # Base for exponential backoff (seconds)
A2A_BACKOFF_JITTER = 0.5  # Random jitter added to backoff (max seconds)

# ============================================================
# File path constants
# ============================================================

CONSENT_DOC = "AIエージェントを使用したセキュリティ監視同意書.pdf"
REPORTS_DIR = "reports"
LOGS_DIR = "logs"

# ============================================================
# Bedrock model settings
# ============================================================

BEDROCK_MODEL_ID = "global.amazon.nova-2-lite-v1:0"
BEDROCK_REGION = "ap-northeast-1"
BEDROCK_MAX_TOKENS = 4096
