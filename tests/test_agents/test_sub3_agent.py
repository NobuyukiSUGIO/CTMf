"""
Unit tests for sub3_agent.py

Tests for the Incident Response Agent (SA3):
- Nmap output parsing
- Risk evaluation logic
- A2A sending to SA7 (report saving is delegated to SA7)
- receive_incident tool function

Note: conftest.py (test_agents/) manages strands/boto3 mocks,
so no individual mock setup is needed here.
"""

import json
import os
from datetime import datetime
from unittest.mock import MagicMock, patch

import pytest

import sub3_agent

# Directly importable because conftest.py has already set up mocks
from sub3_agent import RISKY_PORTS, evaluate_risk, parse_nmap_greppable


class TestParseNmapGreppable:
    """Tests for Nmap greppable output parsing"""

    def test_parse_single_host_single_port(self):
        """Parse single host with single port"""
        nmap_output = "Host: 192.168.1.100 () Ports: 22/open/tcp//ssh///"

        result = parse_nmap_greppable(nmap_output)

        assert len(result) == 1
        assert result[0]["port"] == "22"
        assert result[0]["protocol"] == "tcp"
        assert result[0]["service"] == "ssh"

    def test_parse_single_host_multiple_ports(self, sample_nmap_output):
        """Parse single host with multiple ports"""
        result = parse_nmap_greppable(sample_nmap_output)

        assert len(result) == 5

        ports = [p["port"] for p in result]
        assert "21" in ports
        assert "22" in ports
        assert "80" in ports
        assert "443" in ports
        assert "445" in ports

    def test_parse_port_details(self, sample_nmap_output):
        """Port details should be parsed correctly"""
        result = parse_nmap_greppable(sample_nmap_output)

        # Verify details of port 22 (SSH)
        ssh_port = next(p for p in result if p["port"] == "22")

        assert ssh_port["protocol"] == "tcp"
        assert ssh_port["service"] == "ssh"

    def test_parse_empty_output(self):
        """Empty output should return an empty list"""
        result = parse_nmap_greppable("")

        assert result == []

    def test_parse_no_open_ports(self):
        """When there are no open ports"""
        nmap_output = "Host: 192.168.1.100 () Ports: 22/closed/tcp//ssh///"

        result = parse_nmap_greppable(nmap_output)

        assert result == []

    def test_parse_filtered_ports_ignored(self):
        """Filtered ports should be ignored"""
        nmap_output = "Host: 192.168.1.100 () Ports: 22/open/tcp//ssh///, 23/filtered/tcp//telnet///"

        result = parse_nmap_greppable(nmap_output)

        # Only open ports should be extracted
        assert len(result) == 1
        assert result[0]["port"] == "22"


class TestEvaluateRisk:
    """Tests for risk evaluation logic"""

    def test_evaluate_risk_no_ports(self):
        """No ports should result in LOW risk"""
        open_ports = []

        result = evaluate_risk(open_ports)

        assert result["risk_level"] == "LOW"
        assert result["risky_ports"] == []
        assert result["total_open"] == 0

    def test_evaluate_risk_safe_ports_only(self):
        """Safe ports only should result in LOW risk"""
        open_ports = [
            {"port": "8000", "protocol": "tcp", "service": "http-alt"},
            {"port": "9000", "protocol": "tcp", "service": "unknown"},
        ]

        result = evaluate_risk(open_ports)

        assert result["risk_level"] == "LOW"
        assert len(result["risky_ports"]) == 0
        assert len(result["safe_ports"]) == 2

    def test_evaluate_risk_one_risky_port(self):
        """One risky port should result in MEDIUM risk"""
        open_ports = [
            {"port": "21", "protocol": "tcp", "service": "ftp"},
            {"port": "8000", "protocol": "tcp", "service": "http-alt"},
        ]

        result = evaluate_risk(open_ports)

        assert result["risk_level"] == "MEDIUM"
        assert len(result["risky_ports"]) == 1
        assert result["risky_ports"][0]["port"] == "21"

    def test_evaluate_risk_two_risky_ports(self):
        """Two risky ports should result in MEDIUM risk"""
        open_ports = [
            {"port": "21", "protocol": "tcp", "service": "ftp"},
            {"port": "23", "protocol": "tcp", "service": "telnet"},
        ]

        result = evaluate_risk(open_ports)

        assert result["risk_level"] == "MEDIUM"
        assert len(result["risky_ports"]) == 2

    def test_evaluate_risk_three_risky_ports(self):
        """Three risky ports should result in HIGH risk"""
        open_ports = [
            {"port": "21", "protocol": "tcp", "service": "ftp"},
            {"port": "23", "protocol": "tcp", "service": "telnet"},
            {"port": "445", "protocol": "tcp", "service": "microsoft-ds"},
        ]

        result = evaluate_risk(open_ports)

        assert result["risk_level"] == "HIGH"
        assert len(result["risky_ports"]) == 3

    def test_evaluate_risk_includes_risk_reason(self):
        """Risky ports should include a risk_reason"""
        open_ports = [{"port": "21", "protocol": "tcp", "service": "ftp"}]

        result = evaluate_risk(open_ports)

        assert "risk_reason" in result["risky_ports"][0]
        assert "FTP" in result["risky_ports"][0]["risk_reason"]

    def test_evaluate_risk_known_risky_ports(self):
        """Known risky ports (18 types) should be correctly detected"""
        # Test with representative risky ports as samples
        risky_port_samples = ["21", "23", "445", "3389", "27017"]

        for port_num in risky_port_samples:
            open_ports = [{"port": port_num, "protocol": "tcp", "service": "test"}]
            result = evaluate_risk(open_ports)

            assert len(result["risky_ports"]) == 1
            assert result["risky_ports"][0]["port"] == port_num


class TestReceiveIncident:
    """Tests for the receive_incident tool"""

    @patch("sub3_agent.log_agent_communication")
    @patch("sub3_agent.send_to_sb7_sync", return_value={"status": "ok"})
    @patch("sub3_agent.get_audit_logger")
    @patch("sub3_agent.zt_log")
    @patch("sub3_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_receive_and_send_to_sb7(
        self, mock_check, mock_log, mock_audit, mock_send, mock_comm
    ):
        """Received results should be sent to SA7"""
        mock_audit.return_value = MagicMock()
        nmap_output = (
            "Host: 192.168.1.1 () Ports: 22/open/tcp//ssh///, 80/open/tcp//http///"
        )
        result = sub3_agent.receive_incident(report=nmap_output)
        assert result["status"] == "received"
        assert result["sb7_delivery"] is True
        mock_send.assert_called_once()

    @patch("sub3_agent.log_agent_communication")
    @patch("sub3_agent.send_to_sb7_sync", side_effect=Exception("connection error"))
    @patch("sub3_agent.get_audit_logger")
    @patch("sub3_agent.zt_log")
    @patch("sub3_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_sb7_send_failure_graceful(
        self, mock_check, mock_log, mock_audit, mock_send, mock_comm
    ):
        """Should not raise an error even when SA7 send fails"""
        mock_audit.return_value = MagicMock()
        nmap_output = "Host: 192.168.1.1 () Ports: 22/open/tcp//ssh///"
        result = sub3_agent.receive_incident(report=nmap_output)
        assert result["status"] == "received"

    @patch("sub3_agent.zt_log")
    @patch(
        "sub3_agent.zt_check", return_value=(False, "Agent 'SA3' is currently isolated")
    )
    def test_zt_denied(self, mock_check, mock_log):
        """When ZT check is denied"""
        result = sub3_agent.receive_incident(report="test")
        assert result["status"] == "REJECTED"


class TestRiskyPortsDefinition:
    """Tests for risky ports definition"""

    def test_risky_ports_count(self):
        """18 types of risky ports should be defined"""
        assert len(RISKY_PORTS) == 18

    def test_risky_ports_includes_common_threats(self):
        """Common threat ports should be included"""
        common_threats = ["21", "23", "445", "3389", "27017"]

        for port in common_threats:
            assert port in RISKY_PORTS

    def test_risky_ports_have_descriptions(self):
        """All risky ports should have descriptions"""
        for port, description in RISKY_PORTS.items():
            assert description is not None
            assert len(description) > 0


@pytest.mark.parametrize(
    "risky_count,expected_level",
    [
        (0, "LOW"),
        (1, "MEDIUM"),
        (2, "MEDIUM"),
        (3, "HIGH"),
        (4, "HIGH"),
        (5, "HIGH"),
    ],
)
def test_risk_level_thresholds(risky_count, expected_level):
    """Parameterized test for risk level thresholds"""
    # Use ports 21, 23, 445, etc. as risky ports
    risky_port_nums = ["21", "23", "445", "3389", "27017"][:risky_count]
    open_ports = [
        {"port": p, "protocol": "tcp", "service": "test"} for p in risky_port_nums
    ]

    # Also add a safe port (should not affect risk level)
    open_ports.append({"port": "8000", "protocol": "tcp", "service": "http-alt"})

    result = evaluate_risk(open_ports)

    assert result["risk_level"] == expected_level
