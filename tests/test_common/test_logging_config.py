"""
Unit tests for common/logging_config.py

Tests for log management:
- Structured logging (JSON format)
- Log levels
- Log rotation
"""

import json
import os
from pathlib import Path

import pytest

from common.logging_config import StructuredLogger, log_console, setup_logger


class TestStructuredLogger:
    """Tests for structured logging"""

    def test_logger_initialization(self, temp_dir):
        """Logger is initialized correctly"""
        logger = StructuredLogger("test_agent", log_dir=temp_dir)

        assert logger.agent_name == "test_agent"
        assert logger.logger is not None

    def test_log_info_level(self, temp_dir):
        """INFO level log is output correctly"""
        logger = StructuredLogger("test_agent", log_dir=temp_dir)

        logger.log("INFO", "test_event", key1="value1", key2="value2")

        # Read the log file
        log_file = os.path.join(temp_dir, "test_agent.log")
        with open(log_file, "r") as f:
            log_line = f.readline()

        # Parse as JSON
        log_data = json.loads(log_line)

        assert log_data["agent"] == "test_agent"
        assert log_data["level"] == "INFO"
        assert log_data["event"] == "test_event"
        assert log_data["key1"] == "value1"
        assert log_data["key2"] == "value2"
        assert "timestamp" in log_data

    def test_log_warning_level(self, temp_dir):
        """WARNING level log is output correctly"""
        logger = StructuredLogger("test_agent", log_dir=temp_dir)

        logger.log("WARNING", "warning_event", message="This is a warning")

        log_file = os.path.join(temp_dir, "test_agent.log")
        with open(log_file, "r") as f:
            log_line = f.readline()

        log_data = json.loads(log_line)

        assert log_data["level"] == "WARNING"
        assert log_data["event"] == "warning_event"
        assert log_data["message"] == "This is a warning"

    def test_log_error_level(self, temp_dir):
        """ERROR level log is output correctly"""
        logger = StructuredLogger("test_agent", log_dir=temp_dir)

        logger.log("ERROR", "error_event", error_message="Something went wrong")

        log_file = os.path.join(temp_dir, "test_agent.log")
        with open(log_file, "r") as f:
            log_line = f.readline()

        log_data = json.loads(log_line)

        assert log_data["level"] == "ERROR"
        assert log_data["event"] == "error_event"
        assert log_data["error_message"] == "Something went wrong"

    def test_log_multiple_entries(self, temp_dir):
        """Multiple log entries are output correctly"""
        logger = StructuredLogger("test_agent", log_dir=temp_dir)

        logger.log("INFO", "event1", data="data1")
        logger.log("WARNING", "event2", data="data2")
        logger.log("ERROR", "event3", data="data3")

        log_file = os.path.join(temp_dir, "test_agent.log")
        with open(log_file, "r") as f:
            lines = f.readlines()

        assert len(lines) == 3

        # Verify each log entry
        log1 = json.loads(lines[0])
        log2 = json.loads(lines[1])
        log3 = json.loads(lines[2])

        assert log1["event"] == "event1"
        assert log2["event"] == "event2"
        assert log3["event"] == "event3"

    def test_log_with_complex_data(self, temp_dir):
        """Complex data structures are recorded in the log"""
        logger = StructuredLogger("test_agent", log_dir=temp_dir)

        complex_data = {
            "nested": {"key1": "value1", "key2": [1, 2, 3]},
            "list": ["a", "b", "c"],
        }

        logger.log("INFO", "complex_event", data=complex_data)

        log_file = os.path.join(temp_dir, "test_agent.log")
        with open(log_file, "r") as f:
            log_line = f.readline()

        log_data = json.loads(log_line)

        assert log_data["data"]["nested"]["key1"] == "value1"
        assert log_data["data"]["list"] == ["a", "b", "c"]

    def test_log_timestamp_format(self, temp_dir):
        """Timestamp is recorded in correct format"""
        logger = StructuredLogger("test_agent", log_dir=temp_dir)

        logger.log("INFO", "timestamp_test")

        log_file = os.path.join(temp_dir, "test_agent.log")
        with open(log_file, "r") as f:
            log_line = f.readline()

        log_data = json.loads(log_line)

        # ISO 8601 format timestamp (e.g.: 2026-02-17T10:00:00.123456)
        timestamp = log_data["timestamp"]
        assert "T" in timestamp
        assert len(timestamp) > 19  # At least YYYY-MM-DDTHH:MM:SS


class TestSetupLogger:
    """Tests for logging configuration"""

    def test_setup_logger_creates_directory(self, temp_dir):
        """Log directory is created"""
        log_dir = os.path.join(temp_dir, "logs")

        # Verify directory does not exist
        assert not os.path.exists(log_dir)

        logger = setup_logger("test_agent", log_dir=log_dir, structured=True)

        # Directory has been created
        assert os.path.exists(log_dir)

    def test_setup_logger_returns_structured(self, temp_dir):
        """Returns StructuredLogger when structured=True"""
        logger = setup_logger("test_agent", log_dir=temp_dir, structured=True)
        assert isinstance(logger, StructuredLogger)

    def test_setup_logger_returns_simple(self, temp_dir):
        """Returns SimpleLogger when structured=False"""
        from common.logging_config import SimpleLogger

        logger = setup_logger("test_agent", log_dir=temp_dir, structured=False)
        assert isinstance(logger, SimpleLogger)


class TestLogConsole:
    """Tests for log_console function"""

    def test_log_console_output(self, capsys):
        """log_console outputs in correct format"""
        log_console("test_agent", "send", "test message")
        captured = capsys.readouterr()
        assert "test_agent" in captured.out
        assert "send" in captured.out
        assert "test message" in captured.out


class TestLogRotation:
    """Tests for log rotation"""

    def test_log_rotation_creates_backup(self, temp_dir):
        """Backup is created when log file reaches size limit"""
        # Rotation with small size (1KB)
        logger = StructuredLogger(
            "test_agent", log_dir=temp_dir, max_bytes=1024, backup_count=3
        )

        # Output many logs to trigger rotation
        for i in range(100):
            logger.log("INFO", f"event_{i}", data="x" * 100)

        # Backup files have been created
        backup_files = [
            f for f in os.listdir(temp_dir) if f.startswith("test_agent.log")
        ]
        assert len(backup_files) > 1  # Original file + backups

    def test_log_rotation_backup_count(self, temp_dir):
        """Number of backup files is limited"""
        # Small size (500 bytes) with 3 generations retained
        logger = StructuredLogger(
            "test_agent", log_dir=temp_dir, max_bytes=500, backup_count=3
        )

        # Output many logs
        for i in range(200):
            logger.log("INFO", f"event_{i}", data="x" * 100)

        # Check the number of backup files
        backup_files = [
            f for f in os.listdir(temp_dir) if f.startswith("test_agent.log")
        ]
        # Maximum 4 files (original file + 3 backups)
        assert len(backup_files) <= 4


class TestJapaneseCharacters:
    """Tests for Japanese characters"""

    def test_log_japanese_characters(self, temp_dir):
        """Japanese characters are correctly recorded in log"""
        logger = StructuredLogger("test_agent", log_dir=temp_dir)

        logger.log("INFO", "japanese_event", message="this is a test")

        log_file = os.path.join(temp_dir, "test_agent.log")
        with open(log_file, "r", encoding="utf-8") as f:
            log_line = f.readline()

        log_data = json.loads(log_line)

        assert log_data["event"] == "japanese_event"
        assert log_data["message"] == "this is a test"


@pytest.mark.parametrize("level", ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"])
def test_log_levels_matrix(level, temp_dir):
    """Parameterized test for each log level"""
    logger = StructuredLogger("test_agent", log_dir=temp_dir)

    logger.log(level, f"{level.lower()}_event")

    log_file = os.path.join(temp_dir, "test_agent.log")
    with open(log_file, "r") as f:
        log_line = f.readline()

    log_data = json.loads(log_line)
    assert log_data["level"] == level
