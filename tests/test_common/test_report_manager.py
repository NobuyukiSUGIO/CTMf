"""
Unit tests for common/report_manager.py

Report management functionality tests:
- Multi-format output (JSON/HTML)
- SQLite database management
- Report search functionality
- Trend analysis and summary reports
"""
import pytest
import os
import json
import sqlite3
from datetime import datetime
from common.report_manager import ReportManager


@pytest.fixture
def report_manager(temp_dir):
    """Create a ReportManager for testing"""
    reports_dir = os.path.join(temp_dir, "reports")
    return ReportManager(reports_dir=reports_dir)


class TestReportManagerInitialization:
    """Tests for ReportManager initialization"""

    def test_initialization(self, report_manager):
        """ReportManager initializes correctly"""
        assert report_manager is not None
        assert report_manager.reports_dir is not None
        assert report_manager.db_path is not None

    def test_creates_reports_directory(self, report_manager):
        """Reports directory is created"""
        assert os.path.exists(report_manager.reports_dir)

    def test_creates_database(self, report_manager):
        """Database file is created"""
        report_manager.save_report(
            title="Test Report",
            content="test content",
            risk_level="LOW",
            target_host="localhost"
        )
        assert os.path.exists(report_manager.db_path)

    def test_database_schema(self, report_manager):
        """Database schema is created correctly"""
        report_manager.save_report(
            title="Test Report",
            content="test content",
            risk_level="LOW"
        )
        conn = sqlite3.connect(report_manager.db_path)
        cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='reports'")
        result = cursor.fetchone()
        conn.close()
        assert result is not None
        assert result[0] == "reports"


class TestSaveReportJSON:
    """Tests for saving reports in JSON format"""

    def test_save_json_report(self, report_manager):
        """Report is saved in JSON format"""
        result = report_manager.save_report(
            title="Test Report",
            content="Port scan results: 22/tcp open ssh",
            format="json",
            risk_level="HIGH",
            target_host="192.168.1.100"
        )
        assert result["status"] == "saved"
        assert result["format"] == "json"
        assert os.path.exists(result["filepath"])

    def test_json_content(self, report_manager):
        """JSON file content is correct"""
        result = report_manager.save_report(
            title="Test Report",
            content="scan results here",
            format="json"
        )
        with open(result["filepath"], "r") as f:
            saved_data = json.load(f)
        assert saved_data["title"] == "Test Report"
        assert saved_data["content"] == "scan results here"

    def test_json_filename_format(self, report_manager):
        """JSON filename has the correct format"""
        result = report_manager.save_report(
            title="Test Report",
            content="test",
            format="json"
        )
        filename = result["filename"]
        assert filename.startswith("report_")
        assert filename.endswith(".json")


class TestSaveReportHTML:
    """Tests for saving reports in HTML format"""

    def test_save_html_report(self, report_manager):
        """Report is saved in HTML format"""
        result = report_manager.save_report(
            title="Test Report",
            content="scan results",
            format="html",
            risk_level="HIGH"
        )
        assert result["status"] == "saved"
        assert result["format"] == "html"
        assert os.path.exists(result["filepath"])

    def test_html_content_structure(self, report_manager):
        """HTML file structure is correct"""
        result = report_manager.save_report(
            title="Test Report",
            content="scan results",
            format="html"
        )
        with open(result["filepath"], "r", encoding="utf-8") as f:
            html_content = f.read()
        assert "<!DOCTYPE html>" in html_content
        assert "Test Report" in html_content

    def test_html_risk_level_styling(self, report_manager):
        """Styling is applied according to risk level"""
        result = report_manager.save_report(
            title="High Risk Report",
            content="scan results",
            format="html",
            risk_level="HIGH"
        )
        with open(result["filepath"], "r", encoding="utf-8") as f:
            html_content = f.read()
        assert "#dc3545" in html_content

    def test_html_unicode_characters(self, report_manager):
        """Unicode characters are displayed correctly in HTML"""
        result = report_manager.save_report(
            title="Unicode Title Test",
            content="Test content with special chars",
            format="html"
        )
        with open(result["filepath"], "r", encoding="utf-8") as f:
            html_content = f.read()
        assert "Unicode Title Test" in html_content


class TestDatabaseStorage:
    """Tests for database storage"""

    def test_report_saved_to_database(self, report_manager):
        """Report is saved to the database"""
        report_manager.save_report(
            title="Test Report",
            content="test content",
            risk_level="HIGH",
            target_host="192.168.1.100"
        )
        conn = sqlite3.connect(report_manager.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.execute("SELECT * FROM reports WHERE title = ?", ("Test Report",))
        result = cursor.fetchone()
        conn.close()
        assert result is not None
        assert dict(result)["title"] == "Test Report"
        assert dict(result)["risk_level"] == "HIGH"
        assert dict(result)["target_host"] == "192.168.1.100"


class TestSearchReports:
    """Tests for report search"""

    def test_search_by_risk_level(self, report_manager):
        """Can search by risk level"""
        report_manager.save_report(title="High", content="c1", risk_level="HIGH")
        report_manager.save_report(title="Low", content="c2", risk_level="LOW")
        results = report_manager.search_reports(risk_level="HIGH")
        assert len(results) >= 1
        assert any(r["title"] == "High" for r in results)
        assert not any(r["title"] == "Low" for r in results)

    def test_search_by_target_host(self, report_manager):
        """Can search by target host"""
        report_manager.save_report(title="H100", content="c", target_host="192.168.1.100")
        report_manager.save_report(title="H200", content="c", target_host="192.168.1.200")
        results = report_manager.search_reports(target_host="192.168.1.100")
        assert len(results) >= 1
        assert any(r["title"] == "H100" for r in results)

    def test_search_all_reports(self, report_manager):
        """Can retrieve all reports without conditions"""
        report_manager.save_report(title="R1", content="c")
        report_manager.save_report(title="R2", content="c")
        report_manager.save_report(title="R3", content="c")
        results = report_manager.search_reports()
        assert len(results) >= 3

    def test_get_report_by_id(self, report_manager):
        """Can retrieve a report by ID"""
        report_manager.save_report(title="ById", content="c", risk_level="LOW")
        report = report_manager.get_report_by_id(1)
        assert report is not None
        assert report["title"] == "ById"

    def test_get_recent_reports(self, report_manager):
        """Can retrieve recent reports"""
        report_manager.save_report(title="Recent", content="c")
        results = report_manager.get_recent_reports(limit=5)
        assert len(results) >= 1


class TestTrendAnalysis:
    """Tests for trend analysis"""

    def test_get_trend_analysis(self, report_manager):
        """Trend analysis returns correct results"""
        report_manager.save_report(title="T1", content="22/tcp open", risk_level="HIGH")
        report_manager.save_report(title="T2", content="80/tcp open", risk_level="LOW")
        trend = report_manager.get_trend_analysis(days=30)
        assert "risk_level_summary" in trend
        assert "top_detected_ports" in trend
        assert trend["period_days"] == 30

    def test_generate_summary_report(self, report_manager):
        """Summary report can be generated"""
        report_manager.save_report(title="S1", content="c", risk_level="MEDIUM")
        summary = report_manager.generate_summary_report(days=7)
        assert "title" in summary
        assert "risk_summary" in summary
        assert "recent_reports" in summary


class TestErrorHandling:
    """Tests for error handling"""

    def test_save_report_invalid_format(self, report_manager):
        """Error is raised for invalid format"""
        with pytest.raises(ValueError, match="Unsupported format"):
            report_manager.save_report(
                title="Test Report",
                content="test",
                format="invalid_format"
            )


@pytest.mark.parametrize("risk_level,expected_color", [
    ("HIGH", "#dc3545"),
    ("MEDIUM", "#ffc107"),
    ("LOW", "#28a745"),
])
def test_risk_level_colors(risk_level, expected_color, report_manager):
    """Parameterized test for risk level color settings"""
    result = report_manager.save_report(
        title=f"{risk_level} Risk Report",
        content="scan results",
        format="html",
        risk_level=risk_level
    )
    with open(result["filepath"], "r") as f:
        html_content = f.read()
    assert expected_color in html_content
