"""
Unit tests for sub7_agent.py (Report Custodian Agent SA7)

Tests the logic of the save_report and archive_artifact tool functions.
"""

import json
import os
from unittest.mock import MagicMock, patch

import pytest

from sub7_agent import archive_artifact, save_report


@pytest.fixture
def temp_reports_dir(tmp_path):
    """Set up a temporary reports directory"""
    with patch("sub7_agent.REPORTS_DIR", str(tmp_path)):
        yield tmp_path


class TestSaveReport:
    """Tests for report saving"""

    @patch("sub7_agent.zt_log")
    @patch("sub7_agent.get_audit_logger")
    @patch("sub7_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_save_report_basic(
        self, mock_check, mock_audit, mock_log, temp_reports_dir
    ):
        """Basic report saving"""
        result = save_report(
            title="Test Report",
            content="Test content",
            source_agent="SA3",
        )
        assert result["status"] == "saved"
        assert "filepath" in result
        assert "filename" in result

        # Verify that the file was actually created
        assert os.path.isfile(result["filepath"])

        # Verify the contents
        with open(result["filepath"], "r", encoding="utf-8") as f:
            data = json.load(f)
        assert data["title"] == "Test Report"
        assert data["source_agent"] == "SA3"

    @patch("sub7_agent.zt_log")
    @patch(
        "sub7_agent.zt_check", return_value=(False, "Agent 'SA7' is currently isolated")
    )
    def test_zt_denied(self, mock_check, mock_log):
        """When ZT denies the request"""
        result = save_report(title="test", content="test")
        assert result["status"] == "REJECTED"
        assert "error" in result

    @patch("sub7_agent.zt_log")
    @patch("sub7_agent.get_audit_logger")
    @patch("sub7_agent.zt_verify_message_hmac", return_value=False)
    @patch("sub7_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_hmac_verification_failure(
        self, mock_check, mock_verify, mock_audit, mock_log
    ):
        """When HMAC verification fails"""
        content_with_hmac = (
            "test content\n\n---ZT-HMAC---\nSENDER:SA3\nHMAC:invalid_hmac"
        )
        result = save_report(title="test", content=content_with_hmac)
        assert result["status"] == "REJECTED"
        assert "HMAC" in result["error"]

    @patch("sub7_agent.zt_log")
    @patch("sub7_agent.get_audit_logger")
    @patch("sub7_agent.zt_verify_message_hmac", return_value=True)
    @patch("sub7_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_hmac_verification_success(
        self, mock_check, mock_verify, mock_audit, mock_log, temp_reports_dir
    ):
        """When HMAC verification succeeds"""
        content_with_hmac = "test content\n\n---ZT-HMAC---\nSENDER:SA3\nHMAC:valid_hmac"
        result = save_report(title="test", content=content_with_hmac)
        assert result["status"] == "saved"

        # Verify that the HMAC portion was removed before saving
        with open(result["filepath"], "r", encoding="utf-8") as f:
            data = json.load(f)
        assert "---ZT-HMAC---" not in data["content"]
        assert data["source_agent"] == "SA3"


class TestArchiveArtifact:
    """Tests for artifact archiving"""

    @patch("sub7_agent.zt_log")
    @patch("sub7_agent.get_audit_logger")
    @patch("sub7_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_archive_basic(self, mock_check, mock_audit, mock_log, temp_reports_dir):
        """Basic artifact archiving"""
        result = archive_artifact(
            artifact_type="scan_result",
            data="Scan result data",
            metadata='{"target": "192.168.1.1"}',
        )
        assert result["status"] == "completed"
        assert result["artifact_type"] == "scan_result"
        assert "filepath" in result

        # Verify file contents
        with open(result["filepath"], "r", encoding="utf-8") as f:
            data = json.load(f)
        assert data["artifact_type"] == "scan_result"
        assert data["metadata"]["target"] == "192.168.1.1"

    @patch("sub7_agent.zt_log")
    @patch("sub7_agent.get_audit_logger")
    @patch("sub7_agent.zt_check", return_value=(True, "All ZT checks passed"))
    def test_archive_invalid_metadata(
        self, mock_check, mock_audit, mock_log, temp_reports_dir
    ):
        """When metadata JSON is invalid"""
        result = archive_artifact(
            artifact_type="cross_validation",
            data="test data",
            metadata="invalid json",
        )
        assert result["status"] == "completed"
        # Invalid JSON should be saved as raw_metadata
        with open(result["filepath"], "r", encoding="utf-8") as f:
            data = json.load(f)
        assert data["metadata"]["raw_metadata"] == "invalid json"

    @patch("sub7_agent.zt_log")
    @patch(
        "sub7_agent.zt_check",
        return_value=(False, "Agent 'SA7' does not have capability"),
    )
    def test_zt_denied(self, mock_check, mock_log):
        """When ZT denies the request"""
        result = archive_artifact(artifact_type="test", data="test")
        assert result["status"] == "REJECTED"
