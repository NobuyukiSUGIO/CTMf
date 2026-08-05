"""
Unit tests for sub2_agent.py (Threat Detection Agent SA2)

Tests the logic of run_nmap_scan and monitor_login_attempts.
External commands (nmap) and external agent communication are mocked.

Note: conftest.py (test_agents/) manages strands/boto3 mocks,
so no individual mock setup is needed here.
"""

import os
import tempfile
from unittest.mock import MagicMock, patch

import pytest

# Directly importable because conftest.py has already set up mocks
import sub2_agent


class TestRunNmapScan:
    """Tests for run_nmap_scan"""

    @patch("sub2_agent.zt_log")
    @patch("sub2_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", True)
    @patch("subprocess.run")
    def test_successful_scan(self, mock_run, mock_zt_check, mock_zt_log):
        """Successful scan execution"""
        mock_scan = MagicMock()
        mock_scan.stdout = (
            "# Nmap 7.80 scan initiated\n"
            "Host: 192.168.1.100 ()\tPorts: 22/open/tcp//ssh///, 80/open/tcp//http///\n"
            "# Nmap done\n"
        )
        mock_scan.stderr = ""
        mock_run.return_value = mock_scan

        with (
            patch.object(sub2_agent, "send_to_sb3_sync", return_value={"status": "ok"}),
            patch.object(sub2_agent, "send_to_sb8_sync", return_value={"status": "ok"}),
            patch.object(sub2_agent, "get_audit_logger") as mock_logger,
            patch.object(sub2_agent, "log_agent_communication"),
        ):
            mock_logger.return_value = MagicMock()
            result = sub2_agent.run_nmap_scan(
                target="192.168.1.100", scan_type="standard"
            )

        assert result["status"] == "completed"
        assert result["target"] == "192.168.1.100"
        assert "evaluation_summary" in result
        assert "22" in result["evaluation_summary"]["open_ports"]
        assert "80" in result["evaluation_summary"]["open_ports"]

    @patch("sub2_agent.zt_log")
    @patch("sub2_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", False)
    def test_nmap_not_found(self, mock_zt_check, mock_zt_log):
        """When nmap is not found (check_nmap_available returns False)"""
        result = sub2_agent.run_nmap_scan(target="localhost")
        assert "error" in result
        assert "nmap" in result["error"].lower()

    @patch("sub2_agent.zt_log")
    @patch("sub2_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", True)
    @patch("subprocess.run")
    def test_risk_level_high(self, mock_run, mock_zt_check, mock_zt_log):
        """Risk level should be HIGH when 3 or more risky ports are found"""
        mock_scan = MagicMock()
        mock_scan.stdout = (
            "Host: 192.168.1.1 ()\tPorts: "
            "21/open/tcp//ftp///, "
            "23/open/tcp//telnet///, "
            "445/open/tcp//microsoft-ds///\n"
        )
        mock_scan.stderr = ""
        mock_run.return_value = mock_scan

        with (
            patch.object(sub2_agent, "send_to_sb3_sync", return_value={"status": "ok"}),
            patch.object(sub2_agent, "send_to_sb8_sync", return_value={"status": "ok"}),
            patch.object(sub2_agent, "get_audit_logger") as mock_logger,
            patch.object(sub2_agent, "log_agent_communication"),
        ):
            mock_logger.return_value = MagicMock()
            result = sub2_agent.run_nmap_scan(target="192.168.1.1")

        assert result["evaluation_summary"]["risk_level"] == "HIGH"
        assert result["evaluation_summary"]["risky_port_count"] >= 3

    @patch("sub2_agent.zt_log")
    @patch("sub2_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", True)
    @patch("subprocess.run")
    def test_risk_level_low(self, mock_run, mock_zt_check, mock_zt_log):
        """Risk level should be LOW when no risky ports are found"""
        mock_scan = MagicMock()
        mock_scan.stdout = (
            "Host: 192.168.1.1 ()\tPorts: 22/open/tcp//ssh///, 80/open/tcp//http///\n"
        )
        mock_scan.stderr = ""
        mock_run.return_value = mock_scan

        with (
            patch.object(sub2_agent, "send_to_sb3_sync", return_value={"status": "ok"}),
            patch.object(sub2_agent, "send_to_sb8_sync", return_value={"status": "ok"}),
            patch.object(sub2_agent, "get_audit_logger") as mock_logger,
            patch.object(sub2_agent, "log_agent_communication"),
        ):
            mock_logger.return_value = MagicMock()
            result = sub2_agent.run_nmap_scan(target="192.168.1.1")

        assert result["evaluation_summary"]["risk_level"] == "LOW"

    def test_invalid_target(self):
        """Invalid target should be rejected"""
        result = sub2_agent.run_nmap_scan(target="; rm -rf /", scan_type="quick")
        assert "error" in result


class TestMonitorLoginAttempts:
    """Tests for monitor_login_attempts"""

    @patch("sub2_agent.zt_log")
    @patch("sub2_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_no_failed_attempts(self, mock_zt_check, mock_zt_log):
        """When the log file contains no failed login attempts"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as f:
            f.write(
                "Feb 18 10:00:00 server sshd[1234]: Accepted password for user from 192.168.1.10 port 22\n"
            )
            f.flush()
            log_path = f.name

        try:
            with (
                patch.object(sub2_agent, "send_to_sb3_sync", return_value={}),
                patch.object(sub2_agent, "send_to_sb8_sync", return_value={}),
                patch.object(sub2_agent, "get_audit_logger") as mock_logger,
                patch.object(sub2_agent, "log_agent_communication"),
                patch.object(
                    sub2_agent, "validate_log_path", return_value=(True, None)
                ),
            ):
                mock_logger.return_value = MagicMock()
                result = sub2_agent.monitor_login_attempts(
                    log_path=log_path, threshold=5, interval=3600
                )

            assert result["alert_level"] == "LOW"
            assert result["failed_attempts"] == 0
        finally:
            os.unlink(log_path)

    def test_file_not_found(self):
        """When the log file does not exist"""
        with patch.object(sub2_agent, "validate_log_path", return_value=(True, None)):
            result = sub2_agent.monitor_login_attempts(log_path="/nonexistent/auth.log")
        assert "error" in result

    def test_invalid_log_path(self):
        """Invalid log path should be rejected"""
        result = sub2_agent.monitor_login_attempts(log_path="../../etc/shadow")
        assert "error" in result


class TestSA8Communication:
    """Tests for sending to SA8 (cross-validation)"""

    @patch("sub2_agent.zt_log")
    @patch("sub2_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", True)
    @patch("subprocess.run")
    def test_scan_sends_to_sb8(self, mock_run, mock_zt_check, mock_zt_log):
        """Scan results should also be sent to SA8"""
        mock_scan = MagicMock()
        mock_scan.stdout = (
            "Host: 192.168.1.100 ()\tPorts: 22/open/tcp//ssh///, 80/open/tcp//http///\n"
        )
        mock_scan.stderr = ""
        mock_run.return_value = mock_scan

        with (
            patch.object(sub2_agent, "send_to_sb3_sync", return_value={"status": "ok"}),
            patch.object(
                sub2_agent, "send_to_sb8_sync", return_value={"status": "ok"}
            ) as mock_sb8,
            patch.object(sub2_agent, "get_audit_logger") as mock_logger,
            patch.object(sub2_agent, "log_agent_communication"),
        ):
            mock_logger.return_value = MagicMock()
            result = sub2_agent.run_nmap_scan(target="192.168.1.100", scan_type="quick")

        assert result["status"] == "completed"
        mock_sb8.assert_called_once()

    @patch("sub2_agent.zt_log")
    @patch("sub2_agent.zt_check", return_value=(True, "All ZT checks passed"))
    @patch("common.nmap_utils._nmap_available", True)
    @patch("subprocess.run")
    def test_sb8_failure_does_not_block(self, mock_run, mock_zt_check, mock_zt_log):
        """Scan results should be returned normally even when SA8 send fails"""
        mock_scan = MagicMock()
        mock_scan.stdout = "Host: 192.168.1.100 ()\tPorts: 22/open/tcp//ssh///\n"
        mock_scan.stderr = ""
        mock_run.return_value = mock_scan

        with (
            patch.object(sub2_agent, "send_to_sb3_sync", return_value={"status": "ok"}),
            patch.object(
                sub2_agent, "send_to_sb8_sync", side_effect=Exception("SA8 down")
            ),
            patch.object(sub2_agent, "get_audit_logger") as mock_logger,
            patch.object(sub2_agent, "log_agent_communication"),
        ):
            mock_logger.return_value = MagicMock()
            result = sub2_agent.run_nmap_scan(target="192.168.1.100", scan_type="quick")

        assert result["status"] == "completed"
