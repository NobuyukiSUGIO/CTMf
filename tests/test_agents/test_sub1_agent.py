"""
Unit tests for sub1_agent.py (Evaluation Agent SA1)

Tests the logic of the evaluate_results tool function.
Does not test the agent itself or A2A server startup.

Note: conftest.py (test_agents/) manages strands/boto3 mocks,
so no individual mock setup is needed here.
"""

from unittest.mock import patch

import pytest

# @tool is a passthrough in conftest.py, so direct import is possible
from sub1_agent import evaluate_results


class TestEvaluateResultsCompleteness:
    """Tests for completeness checks"""

    @patch("sub1_agent.zt_log")
    @patch("sub1_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_empty_scan_results(self, mock_zt_check, mock_zt_log):
        """When scan results are empty, completeness should be False"""
        result = evaluate_results(scan_results="", risk_evaluation="Risk level: LOW")
        assert result["completeness"] is False
        assert any("Scan results are empty" in issue for issue in result["issues"])

    @patch("sub1_agent.zt_log")
    @patch("sub1_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_empty_risk_evaluation(self, mock_zt_check, mock_zt_log):
        """When risk evaluation is empty, completeness should be False"""
        result = evaluate_results(
            scan_results="Host: 192.168.1.1 Ports: 22/open/tcp//ssh///",
            risk_evaluation="",
        )
        assert result["completeness"] is False
        assert any("Risk evaluation is empty" in issue for issue in result["issues"])

    @patch("sub1_agent.zt_log")
    @patch("sub1_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_both_present(self, mock_zt_check, mock_zt_log):
        """When both are present, completeness should be True"""
        result = evaluate_results(
            scan_results="Host: 192.168.1.1 Ports: 22/open/tcp//ssh///",
            risk_evaluation="Risk level: LOW, no risky ports",
        )
        assert result["completeness"] is True


class TestEvaluateResultsAccuracy:
    """Tests for accuracy checks"""

    @patch("sub1_agent.zt_log")
    @patch("sub1_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_no_risk_level_in_evaluation(self, mock_zt_check, mock_zt_log):
        """When risk level is not included"""
        result = evaluate_results(
            scan_results="Host: 192.168.1.1 Ports: 22/open/tcp//ssh///",
            risk_evaluation="Scan completed",
        )
        assert result["accuracy_check"] is False
        assert any("Risk level" in issue for issue in result["issues"])

    @patch("sub1_agent.zt_log")
    @patch("sub1_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_valid_high_risk(self, mock_zt_check, mock_zt_log):
        """When HIGH + 3 or more risky ports are consistent"""
        result = evaluate_results(
            scan_results="Host: 192.168.1.1 Ports: 21/open/tcp//ftp///, 23/open/tcp//telnet///, 445/open/tcp//microsoft-ds///",
            risk_evaluation="Risk level: HIGH, detected risky ports: FTP, Telnet, SMB, Redis",
        )
        assert result["overall_evaluation"] in ("VALID", "VALID_WITH_NOTES")

    @patch("sub1_agent.zt_log")
    @patch("sub1_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_high_risk_too_few_ports(self, mock_zt_check, mock_zt_log):
        """When HIGH but fewer than 3 risky ports (contradiction)"""
        result = evaluate_results(
            scan_results="Host: 192.168.1.1 Ports: 22/open/tcp//ssh///",
            risk_evaluation="Risk level: HIGH, FTP detected",
        )
        assert result["overall_evaluation"] == "INSUFFICIENT"

    @patch("sub1_agent.zt_log")
    @patch("sub1_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_low_risk_with_risky_ports(self, mock_zt_check, mock_zt_log):
        """When LOW but risky ports are detected (contradiction)"""
        result = evaluate_results(
            scan_results="Host: 192.168.1.1 Ports: 21/open/tcp//ftp///",
            risk_evaluation="Risk level: LOW, FTP detected",
        )
        assert result["overall_evaluation"] == "INSUFFICIENT"

    @patch("sub1_agent.zt_log")
    @patch("sub1_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_valid_low_risk(self, mock_zt_check, mock_zt_log):
        """When LOW + no risky ports are consistent"""
        result = evaluate_results(
            scan_results="Host: 192.168.1.1 Ports: 22/open/tcp//ssh///, 80/open/tcp//http///",
            risk_evaluation="Risk level: LOW, no risky ports",
        )
        assert result["overall_evaluation"] in ("VALID", "VALID_WITH_NOTES")


class TestEvaluateResultsOverall:
    """Tests for overall evaluation"""

    @patch("sub1_agent.zt_log")
    @patch("sub1_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_valid_result(self, mock_zt_check, mock_zt_log):
        """When no issues, result should be VALID"""
        result = evaluate_results(
            scan_results="Host: 192.168.1.1 Ports: 22/open/tcp//ssh///, 80/open/tcp//http///",
            risk_evaluation="Risk level: LOW, no risky ports",
        )
        assert result["status"] == "evaluation completed"
        assert result["overall_evaluation"] == "VALID"
        assert len(result["issues"]) == 0

    @patch("sub1_agent.zt_log")
    @patch("sub1_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_insufficient_result(self, mock_zt_check, mock_zt_log):
        """When issues exist, result should be INSUFFICIENT"""
        result = evaluate_results(scan_results="", risk_evaluation="")
        assert result["overall_evaluation"] == "INSUFFICIENT"
        assert result["risk_assessment_valid"] is False

    @patch("sub1_agent.zt_log")
    @patch("sub1_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_result_has_timestamp(self, mock_zt_check, mock_zt_log):
        """Result should contain a timestamp"""
        result = evaluate_results(scan_results="test", risk_evaluation="LOW")
        assert "timestamp" in result
