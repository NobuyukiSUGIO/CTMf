"""
Unit tests for sub5_agent.py (Evidence Audit Agent SA5)

Tests the logic of verify_evidence, check_lineage, and assist_certificate tool functions.
"""

import json
import os
from unittest.mock import MagicMock, patch

import pytest

from sub5_agent import assist_certificate, check_lineage, verify_evidence


class TestVerifyEvidence:
    """Tests for HMAC integrity verification"""

    @patch("sub5_agent.zt_log")
    @patch("sub5_agent.zt_verify_log_integrity", return_value=(True, 5, 5))
    @patch("sub5_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_all_valid(self, mock_check, mock_verify, mock_log):
        """When all logs have integrity"""
        result = verify_evidence(log_entries="")
        assert result["status"] == "completed"
        assert result["all_valid"] is True
        assert result["valid_count"] == 5
        assert result["total_count"] == 5
        assert result["integrity_rate"] == 100.0

    @patch("sub5_agent.zt_log")
    @patch("sub5_agent.zt_verify_log_integrity", return_value=(False, 3, 5))
    @patch("sub5_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_tampered_logs(self, mock_check, mock_verify, mock_log):
        """When tampered logs exist"""
        result = verify_evidence(log_entries="")
        assert result["all_valid"] is False
        assert result["valid_count"] == 3
        assert "warning" in result

    @patch("sub5_agent.zt_log")
    @patch("sub5_agent.zt_verify_log_integrity", return_value=(True, 0, 0))
    @patch("sub5_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_empty_log(self, mock_check, mock_verify, mock_log):
        """When the log is empty"""
        result = verify_evidence(log_entries="")
        assert result["all_valid"] is True
        assert result["integrity_rate"] == 100.0

    @patch("sub5_agent.zt_log")
    @patch(
        "sub5_agent.zt_check", return_value=(False, "Agent 'SA5' is currently isolated")
    )
    def test_zt_denied(self, mock_check, mock_log):
        """When ZT check is denied"""
        result = verify_evidence(log_entries="")
        assert result["status"] == "REJECTED"
        assert "error" in result


class TestCheckLineage:
    """Tests for behavior lineage tracking"""

    @patch("sub5_agent.zt_log")
    @patch(
        "sub5_agent.zt_get_behavior_log",
        return_value=[
            {"agent_id": "SA2", "action": "NMAP_SCAN", "status": "EXECUTED"},
            {"agent_id": "SA2", "action": "NMAP_SCAN", "status": "EXECUTED"},
            {"agent_id": "SA2", "action": "NMAP_SCAN", "status": "REJECTED"},
            {"agent_id": "SA2", "action": "VIOLATION", "status": "REJECTED"},
            {"agent_id": "SA4", "action": "VULN_SCAN", "status": "EXECUTED"},
        ],
    )
    @patch("sub5_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_lineage_tracking(self, mock_check, mock_log_entries, mock_log):
        """Behavior lineage should be tracked correctly"""
        result = check_lineage(agent_id="SA2", action_id="NMAP_SCAN")
        assert result["status"] == "completed"
        assert result["agent_id"] == "SA2"
        assert result["executed_count"] == 2
        assert result["rejected_count"] == 1
        assert result["violation_count"] == 1

    @patch("sub5_agent.zt_log")
    @patch("sub5_agent.zt_get_behavior_log", return_value=[])
    @patch("sub5_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_no_entries(self, mock_check, mock_log_entries, mock_log):
        """When there are no log entries"""
        result = check_lineage(agent_id="SA2", action_id="NMAP_SCAN")
        assert result["total_entries"] == 0
        assert result["executed_count"] == 0


class TestAssistCertificate:
    """Tests for containment certificate generation assistance"""

    @patch("sub5_agent.zt_log")
    @patch(
        "sub5_agent.zt_get_behavior_log",
        return_value=[
            {"action": "VIOLATION", "status": "REJECTED", "meta": {"isolated": False}},
            {"action": "VIOLATION", "status": "REJECTED", "meta": {"isolated": True}},
            {"action": "NMAP_SCAN", "status": "EXECUTED", "meta": {}},
        ],
    )
    @patch("sub5_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_certificate_generation(self, mock_check, mock_log_entries, mock_log):
        """Certificate should be generated correctly"""
        result = assist_certificate(session_id="test-session", horizon="100")
        assert result["status"] == "completed"
        assert result["session_id"] == "test-session"
        assert "certificate" in result
        assert "B_T" in result
        assert result["total_log_entries"] == 3

    @patch("sub5_agent.zt_log")
    @patch("sub5_agent.zt_get_behavior_log", return_value=[])
    @patch("sub5_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_empty_session(self, mock_check, mock_log_entries, mock_log):
        """When the session is empty"""
        result = assist_certificate(session_id="empty", horizon="0")
        assert result["Z_total"] == 0
        assert result["U_total"] == 0
        assert result["I_total"] == 0
        assert result["B_T"] == 0.0
