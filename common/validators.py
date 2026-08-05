"""
Input validation

Validates the safety of parameters passed to external commands such as Nmap.
All user inputs are validated to prevent command injection.
"""

import ipaddress
import os
import re
from typing import List, Optional, Tuple

# Allowed patterns for hostnames/IP addresses
# Permits IPv4, IPv6, FQDN, and CIDR notation
_HOSTNAME_PATTERN = re.compile(
    r"^("
    r"localhost"  # localhost
    r"|(\d{1,3}\.){3}\d{1,3}"  # IPv4 (e.g., 192.168.1.1)
    r"|(\d{1,3}\.){3}\d{1,3}/\d{1,2}"  # IPv4 CIDR (e.g., 192.168.1.0/24)
    r"|[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"  # Simple hostname
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*"  # FQDN
    r"|[0-9a-fA-F:]+"  # IPv6
    r")$"
)

# Allowed pattern for port specification (digits, commas, and hyphens only)
_PORTS_PATTERN = re.compile(r"^[0-9,\-]+$")

# Allowed pattern for log paths (alphanumeric, slashes, dots, hyphens, and underscores only)
_LOG_PATH_PATTERN = re.compile(r"^[a-zA-Z0-9/._\-]+$")


def _get_allowed_subnets() -> Optional[List[ipaddress.IPv4Network]]:
    """Get the whitelist from the ALLOWED_SCAN_SUBNETS environment variable.

    Environment variable format: comma-separated CIDR notation (e.g., "172.28.128.0/24,192.168.1.0/24")
    Returns None if not set, which disables whitelist checking.
    """
    env_val = os.getenv("ALLOWED_SCAN_SUBNETS", "").strip()
    if not env_val:
        return None
    subnets = []
    for part in env_val.split(","):
        part = part.strip()
        if part:
            try:
                subnets.append(ipaddress.IPv4Network(part, strict=False))
            except (ipaddress.AddressValueError, ValueError):
                pass  # Ignore invalid subnet specifications
    return subnets if subnets else None


def validate_target(target: str) -> Tuple[bool, str]:
    """Validate the scan target host.

    Args:
        target: Hostname or IP address

    Returns:
        A tuple of (is_valid, error_message). Returns (True, "") if valid.
    """
    if not target:
        return False, "No scan target specified."

    if len(target) > 253:
        return False, "Hostname is too long (maximum 253 characters)."

    if not _HOSTNAME_PATTERN.match(target):
        return False, (
            f"Invalid scan target: '{target}'. "
            "Please specify an IP address, hostname, or CIDR notation."
        )

    # For IPv4 addresses, verify each octet is in the 0-255 range
    ipv4_match = re.match(
        r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(/\d{1,2})?$", target
    )
    if ipv4_match:
        octets = [int(ipv4_match.group(i)) for i in range(1, 5)]
        if any(o > 255 for o in octets):
            return (
                False,
                f"Invalid IP address: '{target}'. Each octet must be in the range 0-255.",
            )
        if ipv4_match.group(5):
            prefix = int(ipv4_match.group(5)[1:])
            if prefix > 32:
                return (
                    False,
                    f"Invalid CIDR prefix: /{prefix}. Must be in the range 0-32.",
                )

        # Whitelist check (only when ALLOWED_SCAN_SUBNETS is set)
        allowed = _get_allowed_subnets()
        if allowed is not None:
            try:
                addr = ipaddress.IPv4Address(".".join(str(o) for o in octets))
                if not any(addr in subnet for subnet in allowed):
                    return False, (
                        f"Scan target '{target}' is outside the allowed subnets. "
                        f"Allowed subnets: {', '.join(str(s) for s in allowed)}"
                    )
            except ipaddress.AddressValueError:
                pass  # Already checked in previous validation

    return True, ""


def validate_ports(ports: str) -> Tuple[bool, str]:
    """Validate port specification.

    Args:
        ports: Port numbers (comma-separated, ranges allowed)

    Returns:
        A tuple of (is_valid, error_message). Returns (True, "") if valid.
    """
    if not ports:
        return True, ""  # Empty is valid as default values will be used

    if len(ports) > 1024:
        return False, "Port specification is too long."

    if not _PORTS_PATTERN.match(ports):
        return False, (
            f"Invalid port specification: '{ports}'. "
            "Only digits, commas, and hyphens are allowed (e.g., '22,80,443' or '1-1024')."
        )

    # Validate each port number/range
    for part in ports.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            range_parts = part.split("-")
            if len(range_parts) != 2:
                return (
                    False,
                    f"Invalid port range: '{part}'. Please use the 'start-end' format.",
                )
            try:
                start, end = int(range_parts[0]), int(range_parts[1])
                if not (1 <= start <= 65535) or not (1 <= end <= 65535):
                    return (
                        False,
                        f"Port numbers must be in the range 1-65535 (specified: {part}).",
                    )
                if start > end:
                    return False, f"Port range start is greater than end: '{part}'."
            except ValueError:
                return False, f"Invalid port range: '{part}'."
        else:
            try:
                port_num = int(part)
                if not (1 <= port_num <= 65535):
                    return (
                        False,
                        f"Port numbers must be in the range 1-65535 (specified: {port_num}).",
                    )
            except ValueError:
                return False, f"Invalid port number: '{part}'."

    return True, ""


def validate_scan_type(scan_type: str) -> Tuple[bool, str]:
    """Validate scan type.

    Args:
        scan_type: Scan type

    Returns:
        A tuple of (is_valid, error_message).
    """
    allowed = {"quick", "standard", "full"}
    if scan_type not in allowed:
        return False, f"Invalid scan type: '{scan_type}'. Allowed values: {allowed}"
    return True, ""


def validate_log_path(log_path: str) -> Tuple[bool, str]:
    """Validate log file path.

    Args:
        log_path: Log file path

    Returns:
        A tuple of (is_valid, error_message).
    """
    if not log_path:
        return False, "No log file path specified."

    if len(log_path) > 4096:
        return False, "Log file path is too long."

    if not _LOG_PATH_PATTERN.match(log_path):
        return False, (
            f"Invalid log path: '{log_path}'. "
            "Only alphanumeric characters, slashes, dots, hyphens, and underscores are allowed."
        )

    # Path traversal prevention
    if ".." in log_path:
        return False, "Path traversal detected: '..' is not allowed."

    return True, ""
