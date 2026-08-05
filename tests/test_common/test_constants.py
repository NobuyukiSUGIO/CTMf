"""
Unit tests for common/constants.py
"""

import pytest

from common.constants import (
    A2A_BACKOFF_BASE,
    A2A_MAX_RETRIES,
    AGENT_PORTS,
    AGENT_URLS,
    BEDROCK_MODEL_ID,
    BEDROCK_REGION,
    NMAP_TIMEOUT_FULL,
    NMAP_TIMEOUT_QUICK,
    NMAP_TIMEOUT_STANDARD,
    RISKY_PORTS,
    RISKY_PORTS_SET,
    SB3_AGENT_URL,
    SCAN_PRESETS,
    SUB_AGENT_URLS,
)


class TestRiskyPorts:
    """Tests for RISKY_PORTS constants"""

    def test_risky_ports_count(self):
        """18 risky ports are defined"""
        assert len(RISKY_PORTS) == 18

    def test_risky_ports_set_sync(self):
        """RISKY_PORTS_SET matches RISKY_PORTS keys"""
        assert RISKY_PORTS_SET == set(RISKY_PORTS.keys())

    def test_well_known_risky_ports_present(self):
        """Major risky ports are present"""
        expected = ["21", "23", "445", "3389", "3306"]
        for port in expected:
            assert port in RISKY_PORTS, f"Port {port} is missing from RISKY_PORTS"

    def test_risky_ports_values_are_strings(self):
        """All keys and values are strings"""
        for port, desc in RISKY_PORTS.items():
            assert isinstance(port, str), f"Port key {port} is not a string"
            assert isinstance(desc, str), f"Description for port {port} is not a string"
            assert len(desc) > 0, f"Description for port {port} is empty"

    def test_risky_ports_keys_are_numeric(self):
        """Port number keys are convertible to numeric values"""
        for port in RISKY_PORTS:
            assert port.isdigit(), f"Port key '{port}' is not numeric"
            assert 1 <= int(port) <= 65535, f"Port {port} is out of range"


class TestScanPresets:
    """Tests for SCAN_PRESETS"""

    def test_presets_exist(self):
        """Three presets exist: quick/standard/full"""
        assert "quick" in SCAN_PRESETS
        assert "standard" in SCAN_PRESETS
        assert "full" in SCAN_PRESETS

    def test_quick_preset(self):
        """Quick preset contains major ports"""
        quick = SCAN_PRESETS["quick"]
        assert "22" in quick
        assert "80" in quick
        assert "443" in quick

    def test_full_preset(self):
        """Full preset covers the entire port range"""
        assert SCAN_PRESETS["full"] == "1-65535"


class TestAgentUrls:
    """Tests for agent URL constants"""

    def test_agent_ports_count(self):
        """10 agent ports are defined"""
        assert len(AGENT_PORTS) == 10

    def test_agent_urls_match_ports(self):
        """AGENT_URLS keys match AGENT_PORTS keys"""
        assert set(AGENT_URLS.keys()) == set(AGENT_PORTS.keys())

    def test_url_format(self):
        """URLs are in http://localhost:PORT format"""
        for name, url in AGENT_URLS.items():
            port = AGENT_PORTS[name]
            assert url == f"http://localhost:{port}", f"URL mismatch for {name}"

    def test_sub_agent_urls_count(self):
        """8 sub-agent URLs are included"""
        assert len(SUB_AGENT_URLS) == 8

    def test_sb3_agent_url(self):
        """SB3_AGENT_URL is correct"""
        assert SB3_AGENT_URL == AGENT_URLS["sb3_agent"]
        assert "9003" in SB3_AGENT_URL


class TestTimeoutConstants:
    """Tests for timeout constants"""

    def test_timeouts_are_positive(self):
        """Timeouts are positive values"""
        assert NMAP_TIMEOUT_QUICK > 0
        assert NMAP_TIMEOUT_STANDARD > 0
        assert NMAP_TIMEOUT_FULL > 0

    def test_full_timeout_is_longest(self):
        """Full scan timeout is the longest"""
        assert NMAP_TIMEOUT_FULL >= NMAP_TIMEOUT_STANDARD
        assert NMAP_TIMEOUT_FULL >= NMAP_TIMEOUT_QUICK


class TestRetryConstants:
    """Tests for retry settings"""

    def test_retry_values(self):
        """Retry settings have reasonable values"""
        assert A2A_MAX_RETRIES >= 1
        assert A2A_BACKOFF_BASE >= 1


class TestBedrockConfig:
    """Tests for Bedrock configuration"""

    def test_model_id(self):
        """Model ID is set"""
        assert BEDROCK_MODEL_ID
        assert "nova" in BEDROCK_MODEL_ID.lower()

    def test_region(self):
        """Region is Tokyo"""
        assert BEDROCK_REGION == "ap-northeast-1"
