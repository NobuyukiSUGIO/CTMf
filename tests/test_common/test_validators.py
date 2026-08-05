"""
Comprehensive tests for common/validators.py

Tests cover:
- validate_target: IPv4, CIDR, localhost, FQDN, IPv6, command injection, invalid octets
- validate_ports: valid specs, ranges, invalid values, injection attempts
- validate_scan_type: valid/invalid scan types
- validate_log_path: valid paths, path traversal, invalid characters
- ALLOWED_SCAN_SUBNETS: whitelist enforcement via environment variable
"""

import os
import sys

# Ensure project root is on the path
from pathlib import Path
from unittest.mock import patch

import pytest

PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from common.validators import (
    validate_log_path,
    validate_ports,
    validate_scan_type,
    validate_target,
)


# ---------------------------------------------------------------------------
# validate_target - Valid inputs
# ---------------------------------------------------------------------------
class TestValidateTargetValid:
    """Tests for validate_target with valid inputs."""

    def test_valid_ipv4_address(self):
        ok, msg = validate_target("192.168.1.1")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_ipv4_loopback(self):
        ok, msg = validate_target("127.0.0.1")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_localhost(self):
        ok, msg = validate_target("localhost")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_cidr_24(self):
        ok, msg = validate_target("192.168.1.0/24")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_cidr_32(self):
        ok, msg = validate_target("10.0.0.1/32")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_cidr_16(self):
        ok, msg = validate_target("172.16.0.0/16")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_fqdn(self):
        ok, msg = validate_target("example.com")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_subdomain_fqdn(self):
        ok, msg = validate_target("sub.example.com")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_deep_subdomain(self):
        ok, msg = validate_target("a.b.c.example.com")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_ipv6_full(self):
        ok, msg = validate_target("2001:0db8:85a3:0000:0000:8a2e:0370:7334")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_ipv6_abbreviated(self):
        ok, msg = validate_target("::1")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_ipv6_loopback(self):
        ok, msg = validate_target("fe80::1")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_ipv4_zeros(self):
        ok, msg = validate_target("0.0.0.0")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_ipv4_max(self):
        ok, msg = validate_target("255.255.255.255")
        assert ok is True, f"Expected valid but got: {msg}"


# ---------------------------------------------------------------------------
# validate_target - Invalid / malicious inputs
# ---------------------------------------------------------------------------
class TestValidateTargetInvalid:
    """Tests for validate_target with invalid and malicious inputs."""

    def test_command_injection_semicolon_rm(self):
        ok, msg = validate_target("; rm -rf /")
        assert ok is False

    def test_command_injection_dollar_paren(self):
        ok, msg = validate_target("$(whoami)")
        assert ok is False

    def test_command_injection_backtick(self):
        ok, msg = validate_target("`id`")
        assert ok is False

    def test_command_injection_newline(self):
        ok, msg = validate_target("192.168.1.1\n; rm -rf /")
        assert ok is False

    def test_command_injection_pipe(self):
        ok, msg = validate_target("192.168.1.1 | cat /etc/passwd")
        assert ok is False

    def test_command_injection_ampersand(self):
        ok, msg = validate_target("192.168.1.1 && whoami")
        assert ok is False

    def test_invalid_octet_above_255(self):
        ok, msg = validate_target("256.1.1.1")
        assert ok is False

    def test_invalid_all_octets_above_255(self):
        ok, msg = validate_target("999.999.999.999")
        assert ok is False

    def test_invalid_cidr_above_32(self):
        ok, msg = validate_target("192.168.1.0/33")
        assert ok is False

    def test_invalid_cidr_negative(self):
        ok, msg = validate_target("192.168.1.0/-1")
        assert ok is False

    def test_empty_string(self):
        ok, msg = validate_target("")
        assert ok is False

    def test_whitespace_only(self):
        ok, msg = validate_target("   ")
        assert ok is False

    def test_too_many_octets_matches_as_fqdn(self):
        # "1.2.3.4.5" is matched as a valid FQDN by the hostname regex
        ok, msg = validate_target("1.2.3.4.5")
        assert ok is True

    def test_special_chars(self):
        ok, msg = validate_target("!@#$%^&*()")
        assert ok is False

    def test_null_bytes(self):
        ok, msg = validate_target("192.168.1.1\x00")
        assert ok is False


# ---------------------------------------------------------------------------
# validate_target - ALLOWED_SCAN_SUBNETS whitelist
# ---------------------------------------------------------------------------
class TestValidateTargetSubnetWhitelist:
    """Tests for ALLOWED_SCAN_SUBNETS environment variable enforcement."""

    @patch.dict(os.environ, {"ALLOWED_SCAN_SUBNETS": "192.168.1.0/24,10.0.0.0/8"})
    def test_whitelist_allows_matching_ip(self):
        ok, msg = validate_target("192.168.1.100")
        assert ok is True, f"Expected allowed but got: {msg}"

    @patch.dict(os.environ, {"ALLOWED_SCAN_SUBNETS": "192.168.1.0/24,10.0.0.0/8"})
    def test_whitelist_allows_matching_ip_in_10_range(self):
        ok, msg = validate_target("10.5.3.2")
        assert ok is True, f"Expected allowed but got: {msg}"

    @patch.dict(os.environ, {"ALLOWED_SCAN_SUBNETS": "192.168.1.0/24"})
    def test_whitelist_blocks_non_matching_ip(self):
        ok, msg = validate_target("172.16.0.1")
        assert ok is False, "Expected blocked for IP outside whitelist"

    @patch.dict(os.environ, {"ALLOWED_SCAN_SUBNETS": "192.168.1.0/24"})
    def test_whitelist_blocks_different_subnet(self):
        ok, msg = validate_target("192.168.2.1")
        assert ok is False, "Expected blocked for IP in different subnet"

    @patch.dict(os.environ, {}, clear=False)
    def test_no_whitelist_allows_all(self):
        """When ALLOWED_SCAN_SUBNETS is not set, all valid targets should pass."""
        env_copy = os.environ.copy()
        env_copy.pop("ALLOWED_SCAN_SUBNETS", None)
        with patch.dict(os.environ, env_copy, clear=True):
            ok, msg = validate_target("172.16.0.1")
            assert ok is True, f"Expected allowed when no whitelist set, got: {msg}"

    @patch.dict(os.environ, {"ALLOWED_SCAN_SUBNETS": "192.168.1.0/24"})
    def test_whitelist_allows_cidr_within_range(self):
        ok, msg = validate_target("192.168.1.0/28")
        assert ok is True, f"Expected allowed CIDR within whitelist, got: {msg}"

    @patch.dict(os.environ, {"ALLOWED_SCAN_SUBNETS": "127.0.0.0/8"})
    def test_whitelist_allows_localhost_ip(self):
        ok, msg = validate_target("127.0.0.1")
        assert ok is True, f"Expected localhost allowed in whitelist, got: {msg}"


# ---------------------------------------------------------------------------
# validate_ports
# ---------------------------------------------------------------------------
class TestValidatePorts:
    """Tests for validate_ports function."""

    def test_valid_single_port(self):
        ok, msg = validate_ports("80")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_comma_separated(self):
        ok, msg = validate_ports("22,80,443")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_range(self):
        ok, msg = validate_ports("1-1024")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_mixed_ports_and_ranges(self):
        ok, msg = validate_ports("22,80,443,8000-8100")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_min_port(self):
        ok, msg = validate_ports("1")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_max_port(self):
        ok, msg = validate_ports("65535")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_invalid_alphabetic(self):
        ok, msg = validate_ports("abc")
        assert ok is False

    def test_invalid_negative_port(self):
        ok, msg = validate_ports("-1")
        assert ok is False

    def test_invalid_port_above_max(self):
        ok, msg = validate_ports("65536")
        assert ok is False

    def test_invalid_port_zero(self):
        ok, msg = validate_ports("0")
        assert ok is False

    def test_invalid_injection_semicolon(self):
        ok, msg = validate_ports("80; rm -rf /")
        assert ok is False

    def test_invalid_injection_pipe(self):
        ok, msg = validate_ports("80 | cat /etc/passwd")
        assert ok is False

    def test_invalid_injection_dollar(self):
        ok, msg = validate_ports("$(whoami)")
        assert ok is False

    def test_empty_string_means_defaults(self):
        # Empty ports string means "use defaults" and is treated as valid
        ok, msg = validate_ports("")
        assert ok is True

    def test_invalid_range_reversed(self):
        ok, msg = validate_ports("1024-1")
        assert ok is False

    def test_trailing_comma_tolerated(self):
        # Trailing comma produces empty part which is skipped by the validator
        ok, msg = validate_ports("80,443,")
        assert ok is True

    def test_double_comma_tolerated(self):
        # Double comma produces empty part which is skipped by the validator
        ok, msg = validate_ports("80,,443")
        assert ok is True


# ---------------------------------------------------------------------------
# validate_scan_type
# ---------------------------------------------------------------------------
class TestValidateScanType:
    """Tests for validate_scan_type function."""

    def test_valid_quick(self):
        ok, msg = validate_scan_type("quick")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_standard(self):
        ok, msg = validate_scan_type("standard")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_full(self):
        ok, msg = validate_scan_type("full")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_invalid_unknown_type(self):
        ok, msg = validate_scan_type("aggressive")
        assert ok is False

    def test_invalid_empty(self):
        ok, msg = validate_scan_type("")
        assert ok is False

    def test_invalid_uppercase(self):
        """Scan types should be lowercase only."""
        ok, msg = validate_scan_type("QUICK")
        assert ok is False

    def test_invalid_injection(self):
        ok, msg = validate_scan_type("quick; rm -rf /")
        assert ok is False

    def test_invalid_numeric(self):
        ok, msg = validate_scan_type("123")
        assert ok is False

    def test_invalid_partial_match(self):
        ok, msg = validate_scan_type("qui")
        assert ok is False


# ---------------------------------------------------------------------------
# validate_log_path
# ---------------------------------------------------------------------------
class TestValidateLogPath:
    """Tests for validate_log_path function."""

    def test_valid_absolute_path(self):
        ok, msg = validate_log_path("/var/log/auth.log")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_relative_path(self):
        ok, msg = validate_log_path("logs/app.log")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_valid_home_path(self):
        ok, msg = validate_log_path("/home/user/logs/security.log")
        assert ok is True, f"Expected valid but got: {msg}"

    def test_invalid_path_traversal_double_dot(self):
        ok, msg = validate_log_path("../../etc/passwd")
        assert ok is False

    def test_invalid_path_traversal_mid_path(self):
        ok, msg = validate_log_path("/var/log/../../../etc/shadow")
        assert ok is False

    def test_invalid_special_chars(self):
        ok, msg = validate_log_path("/var/log/$(whoami).log")
        assert ok is False

    def test_invalid_semicolon(self):
        ok, msg = validate_log_path("/var/log/test; rm -rf /")
        assert ok is False

    def test_invalid_backtick(self):
        ok, msg = validate_log_path("/var/log/`id`.log")
        assert ok is False

    def test_invalid_empty(self):
        ok, msg = validate_log_path("")
        assert ok is False

    def test_invalid_null_bytes(self):
        ok, msg = validate_log_path("/var/log/test\x00.log")
        assert ok is False

    def test_invalid_newline(self):
        ok, msg = validate_log_path("/var/log/test\n.log")
        assert ok is False

    def test_valid_with_dashes_underscores(self):
        ok, msg = validate_log_path("/var/log/my-app_2024.log")
        assert ok is True, f"Expected valid but got: {msg}"
