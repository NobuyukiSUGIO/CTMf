#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Nmap Parsing Utilities

Consolidates parsing functions that were duplicated across sub2, sub3, and sub4.
"""

import re
import subprocess
from typing import Dict, List

# CQ-03: Cache Nmap version check result
_nmap_available: bool | None = None


def check_nmap_available() -> bool:
    """Check if Nmap is available (result is cached)."""
    global _nmap_available
    if _nmap_available is not None:
        return _nmap_available
    try:
        check = subprocess.run(["nmap", "--version"], capture_output=True, text=True)
        _nmap_available = check.returncode == 0
    except FileNotFoundError:
        _nmap_available = False
    return _nmap_available


def parse_nmap_greppable(report: str) -> List[Dict[str, str]]:
    """Extract open ports from Nmap -oG format output.

    Nmap greppable output format:
      Host: 127.0.0.1 () Ports: 22/open/tcp//ssh///, 80/open/tcp//http///

    Args:
        report: Nmap -oG format output text.

    Returns:
        List of open port information. Each element is a dict with {"port", "protocol", "service"}.
    """
    open_ports: List[Dict[str, str]] = []
    for line in report.splitlines():
        ports_match = re.search(r"Ports:\s*(.*)", line)
        if ports_match:
            ports_str = ports_match.group(1)
            for entry in ports_str.split(","):
                entry = entry.strip()
                parts = entry.split("/")
                if len(parts) >= 3 and parts[1] == "open":
                    port_num = parts[0].strip()
                    protocol = parts[2].strip()
                    service = parts[4].strip() if len(parts) > 4 else "unknown"
                    open_ports.append(
                        {
                            "port": port_num,
                            "protocol": protocol,
                            "service": service,
                        }
                    )
    return open_ports


def calculate_risk_level(open_port_numbers: List[str], risky_ports_set: set) -> dict:
    """Calculate risk level from open ports.

    Args:
        open_port_numbers: List of open port numbers (strings).
        risky_ports_set: Set of risky port numbers (strings).

    Returns:
        {"risk_level": str, "risky_port_count": int}
    """
    risky_port_count = sum(1 for p in open_port_numbers if p in risky_ports_set)
    if risky_port_count >= 3:
        risk_level = "HIGH"
    elif risky_port_count >= 1:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"
    return {"risk_level": risk_level, "risky_port_count": risky_port_count}


def parse_nmap_standard(output: str) -> List[Dict[str, str]]:
    """Extract open ports from standard Nmap output (without -oG).

    Args:
        output: Nmap standard output text.

    Returns:
        List of open port information. Each element is a dict with {"port", "protocol", "service"}.
    """
    open_ports: List[Dict[str, str]] = []
    for line in output.splitlines():
        match = re.match(r"^\s*(\d+)/(tcp|udp)\s+open\s+(\S+)", line)
        if match:
            open_ports.append(
                {
                    "port": match.group(1),
                    "protocol": match.group(2),
                    "service": match.group(3),
                }
            )
    return open_ports
