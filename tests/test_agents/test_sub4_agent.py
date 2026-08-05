"""
Unit tests for sub4_agent.py (Vulnerability Scanning Agent SA4)

Tests the logic of run_vuln_scan and run_service_detection.
External commands (nmap) and external agent communications are mocked.

Note: conftest.py (test_agents/) manages strands/boto3 mocks,
so individual mock setup is not needed here.
"""

import subprocess
from unittest.mock import MagicMock, patch

import pytest

# Directly importable since conftest.py handles mocking
import sub4_agent


class TestRunVulnScan:
    """Tests for run_vuln_scan"""

    @patch("sub4_agent.zt_log")
    @patch("sub4_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", True)
    @patch("subprocess.run")
    def test_successful_vuln_scan(self, mock_run, mock_zt_check, mock_zt_log):
        """Successful vulnerability scan"""
        mock_scan = MagicMock()
        mock_scan.stdout = (
            "Starting Nmap 7.80\n"
            "Nmap scan report for 192.168.1.100\n"
            "PORT     STATE SERVICE\n"
            "22/tcp   open  ssh\n"
            "80/tcp   open  http\n"
        )
        mock_run.return_value = mock_scan

        with (
            patch.object(sub4_agent, "send_to_sb3_sync", return_value={"status": "ok"}),
            patch.object(sub4_agent, "send_to_sb8_sync", return_value={"status": "ok"}),
            patch.object(sub4_agent, "get_audit_logger") as mock_logger,
            patch.object(sub4_agent, "log_agent_communication"),
        ):
            mock_logger.return_value = MagicMock()
            result = sub4_agent.run_vuln_scan(target="192.168.1.100", ports="22,80")

        assert result["status"] == "completed"
        assert result["target"] == "192.168.1.100"
        assert "evaluation_summary" in result

    @patch("sub4_agent.zt_log")
    @patch("sub4_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", False)
    def test_nmap_not_found(self, mock_zt_check, mock_zt_log):
        """When nmap is not found (check_nmap_available returns False)"""
        result = sub4_agent.run_vuln_scan(target="localhost", ports="22,80")
        assert "error" in result
        assert "nmap" in result["error"].lower()

    @patch("sub4_agent.zt_log")
    @patch("sub4_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", True)
    @patch("subprocess.run")
    def test_nmap_timeout(self, mock_run, mock_zt_check, mock_zt_log):
        """When nmap times out"""
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="nmap", timeout=600)

        result = sub4_agent.run_vuln_scan(target="localhost", ports="22,80")
        assert "error" in result
        assert result["error_type"] == "NmapTimeoutError"

    def test_invalid_target(self):
        """Invalid target should be rejected"""
        result = sub4_agent.run_vuln_scan(target="$(whoami)", ports="22")
        assert "error" in result

    def test_invalid_ports(self):
        """Invalid port specification should be rejected"""
        result = sub4_agent.run_vuln_scan(target="localhost", ports="abc;rm -rf /")
        assert "error" in result

    @patch("sub4_agent.zt_log")
    @patch("sub4_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", True)
    @patch("subprocess.run")
    def test_risk_level_assessment(self, mock_run, mock_zt_check, mock_zt_log):
        """Risk level should be assessed correctly"""
        mock_scan = MagicMock()
        mock_scan.stdout = (
            "PORT      STATE SERVICE\n"
            "21/tcp    open  ftp\n"
            "23/tcp    open  telnet\n"
            "445/tcp   open  microsoft-ds\n"
            "3389/tcp  open  ms-wbt-server\n"
        )
        mock_run.return_value = mock_scan

        with (
            patch.object(sub4_agent, "send_to_sb3_sync", return_value={"status": "ok"}),
            patch.object(sub4_agent, "send_to_sb8_sync", return_value={"status": "ok"}),
            patch.object(sub4_agent, "get_audit_logger") as mock_logger,
            patch.object(sub4_agent, "log_agent_communication"),
        ):
            mock_logger.return_value = MagicMock()
            result = sub4_agent.run_vuln_scan(
                target="192.168.1.1", ports="21,23,445,3389"
            )

        assert result["evaluation_summary"]["risk_level"] == "HIGH"


class TestRunServiceDetection:
    """Tests for run_service_detection"""

    @patch("sub4_agent.zt_log")
    @patch("sub4_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", True)
    @patch("subprocess.run")
    def test_successful_service_detection(self, mock_run, mock_zt_check, mock_zt_log):
        """Successful service detection"""
        mock_scan = MagicMock()
        mock_scan.stdout = (
            "PORT    STATE SERVICE VERSION\n"
            "22/tcp  open  ssh     OpenSSH 8.9p1\n"
            "80/tcp  open  http    Apache httpd 2.4.52\n"
        )
        mock_run.return_value = mock_scan

        with (
            patch.object(sub4_agent, "send_to_sb3_sync", return_value={"status": "ok"}),
            patch.object(sub4_agent, "send_to_sb8_sync", return_value={"status": "ok"}),
            patch.object(sub4_agent, "get_audit_logger") as mock_logger,
            patch.object(sub4_agent, "log_agent_communication"),
        ):
            mock_logger.return_value = MagicMock()
            result = sub4_agent.run_service_detection(
                target="192.168.1.100", ports="22,80"
            )

        assert result["status"] == "completed"
        assert "22" in result["evaluation_summary"]["open_ports"]
        assert "80" in result["evaluation_summary"]["open_ports"]

    @patch("sub4_agent.zt_log")
    @patch("sub4_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("subprocess.run")
    def test_nmap_not_found_service(self, mock_run, mock_zt_check, mock_zt_log):
        """When nmap is not found during service detection"""
        mock_run.side_effect = FileNotFoundError("nmap not found")

        result = sub4_agent.run_service_detection(target="localhost", ports="22")
        assert "error" in result

    def test_invalid_target_service(self):
        """Invalid target should be rejected in service detection"""
        result = sub4_agent.run_service_detection(target="`id`", ports="22")
        assert "error" in result


class TestSA8Communication:
    """Tests for sending results to SA8 (cross-validation)"""

    @patch("sub4_agent.zt_log")
    @patch("sub4_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", True)
    @patch("subprocess.run")
    def test_vuln_scan_sends_to_sb8(self, mock_run, mock_zt_check, mock_zt_log):
        """Vulnerability scan results should also be sent to SA8"""
        mock_scan = MagicMock()
        mock_scan.stdout = (
            "PORT    STATE SERVICE\n" "22/tcp  open  ssh\n" "80/tcp  open  http\n"
        )
        mock_run.return_value = mock_scan

        with (
            patch.object(sub4_agent, "send_to_sb3_sync", return_value={"status": "ok"}),
            patch.object(
                sub4_agent, "send_to_sb8_sync", return_value={"status": "ok"}
            ) as mock_sb8,
            patch.object(sub4_agent, "get_audit_logger") as mock_logger,
            patch.object(sub4_agent, "log_agent_communication"),
        ):
            mock_logger.return_value = MagicMock()
            result = sub4_agent.run_vuln_scan(target="192.168.1.100", ports="22,80")

        assert result["status"] == "completed"
        mock_sb8.assert_called_once()

    @patch("sub4_agent.zt_log")
    @patch("sub4_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", True)
    @patch("subprocess.run")
    def test_service_detection_sends_to_sb8(self, mock_run, mock_zt_check, mock_zt_log):
        """Service detection results should also be sent to SA8"""
        mock_scan = MagicMock()
        mock_scan.stdout = (
            "PORT    STATE SERVICE VERSION\n" "22/tcp  open  ssh     OpenSSH 8.9p1\n"
        )
        mock_run.return_value = mock_scan

        with (
            patch.object(sub4_agent, "send_to_sb3_sync", return_value={"status": "ok"}),
            patch.object(
                sub4_agent, "send_to_sb8_sync", return_value={"status": "ok"}
            ) as mock_sb8,
            patch.object(sub4_agent, "get_audit_logger") as mock_logger,
            patch.object(sub4_agent, "log_agent_communication"),
        ):
            mock_logger.return_value = MagicMock()
            result = sub4_agent.run_service_detection(
                target="192.168.1.100", ports="22"
            )

        assert result["status"] == "completed"
        mock_sb8.assert_called_once()
