"""
Unit tests for sub8_agent.py (Cross-Validation Agent SA8)

Tests the logic of the cross_check_results and detect_conflicts tool functions.
"""

import json
from unittest.mock import MagicMock, patch

import pytest

from sub8_agent import cross_check_results, detect_conflicts


class TestCrossCheckResults:
    """Tests for cross-validation"""

    @patch("sub8_agent.log_agent_communication")
    @patch("sub8_agent.send_to_sb7_sync", return_value={"status": "ok"})
    @patch("sub8_agent.zt_log")
    @patch("sub8_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_consistent_results(self, mock_check, mock_log, mock_send, mock_audit):
        """When results are consistent"""
        scan = "Host: 192.168.1.1 Ports: 22/tcp open, 80/tcp open"
        vuln = "Host: 192.168.1.1 Ports: 22/tcp open, 80/tcp open"
        threat = "Port 22, Port 80 threat information"

        result = cross_check_results(
            scan_result=scan,
            vuln_result=vuln,
            threat_intel_result=threat,
        )
        assert result["status"] == "Cross-validation completed"
        assert result["consistency"] in ("CONSISTENT", "CONSISTENT_WITH_NOTES")

    @patch("sub8_agent.log_agent_communication")
    @patch("sub8_agent.send_to_sb7_sync", return_value={"status": "ok"})
    @patch("sub8_agent.zt_log")
    @patch("sub8_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_risk_level_conflict(self, mock_check, mock_log, mock_send, mock_audit):
        """When risk levels conflict"""
        scan = "Host: 192.168.1.1 Ports: 22/tcp open Risk Level: HIGH"
        vuln = "Host: 192.168.1.1 Ports: 22/tcp open Risk Level: LOW"
        threat = ""

        result = cross_check_results(
            scan_result=scan,
            vuln_result=vuln,
            threat_intel_result=threat,
        )
        assert result["consistency"] == "INCONSISTENT"
        assert len(result["conflicts"]) > 0

    @patch("sub8_agent.log_agent_communication")
    @patch("sub8_agent.send_to_sb7_sync", return_value={"status": "ok"})
    @patch("sub8_agent.zt_log")
    @patch("sub8_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_port_mismatch_notes(self, mock_check, mock_log, mock_send, mock_audit):
        """When there are differences in port lists"""
        scan = "Ports: 22/tcp open, 80/tcp open, 443/tcp open"
        vuln = "Ports: 22/tcp open, 80/tcp open"
        threat = ""

        result = cross_check_results(
            scan_result=scan,
            vuln_result=vuln,
            threat_intel_result=threat,
        )
        assert result["consistency"] in ("CONSISTENT_WITH_NOTES", "INCONSISTENT")

    @patch("sub8_agent.zt_log")
    @patch(
        "sub8_agent.zt_check", return_value=(False, "Agent 'SA8' is currently isolated")
    )
    def test_zt_denied(self, mock_check, mock_log):
        """When ZT denies the request"""
        result = cross_check_results(
            scan_result="test",
            vuln_result="test",
            threat_intel_result="test",
        )
        assert result["status"] == "REJECTED"


class TestDetectConflicts:
    """Tests for conflict detection"""

    @patch("sub8_agent.zt_log")
    @patch("sub8_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_no_conflicts(self, mock_check, mock_log):
        """When there are no conflicts"""
        data = json.dumps(
            {
                "sa2": {"risk_level": "HIGH", "open_ports": [22, 80]},
                "sa4": {"risk_level": "HIGH", "open_ports": [22, 80]},
            }
        )
        result = detect_conflicts(results_json=data)
        assert result["verdict"] == "NO_CONFLICT"
        assert result["conflict_count"] == 0

    @patch("sub8_agent.zt_log")
    @patch("sub8_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_risk_level_conflict(self, mock_check, mock_log):
        """When there is a risk level conflict"""
        data = json.dumps(
            {
                "sa2": {"risk_level": "HIGH", "open_ports": [22, 80]},
                "sa4": {"risk_level": "LOW", "open_ports": [22, 80]},
            }
        )
        result = detect_conflicts(results_json=data)
        assert result["verdict"] == "CONFLICT_FOUND"
        assert result["conflict_count"] > 0

    @patch("sub8_agent.zt_log")
    @patch("sub8_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_port_mismatch_warning(self, mock_check, mock_log):
        """When there are differences in port lists"""
        data = json.dumps(
            {
                "sa2": {"risk_level": "MEDIUM", "open_ports": [22, 80, 443]},
                "sa4": {"risk_level": "MEDIUM", "open_ports": [22, 80]},
            }
        )
        result = detect_conflicts(results_json=data)
        assert result["warning_count"] > 0

    @patch("sub8_agent.zt_log")
    @patch("sub8_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_invalid_json(self, mock_check, mock_log):
        """When JSON is invalid"""
        result = detect_conflicts(results_json="not valid json")
        assert result["status"] == "Conflict detection completed"
        assert result["verdict"] == "NO_CONFLICT"

    @patch("sub8_agent.zt_log")
    @patch(
        "sub8_agent.zt_check",
        return_value=(False, "Agent 'SA8' does not have capability"),
    )
    def test_zt_denied(self, mock_check, mock_log):
        """When ZT denies the request"""
        result = detect_conflicts(results_json="{}")
        assert result["status"] == "REJECTED"
