#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unified Log Management
"""

import json
import logging
import os
from datetime import datetime
from logging.handlers import RotatingFileHandler


class StructuredLogger:
    """Logger class that outputs structured logs."""

    def __init__(
        self, agent_name, log_dir="./logs", max_bytes=10 * 1024 * 1024, backup_count=5
    ):
        """
        Args:
            agent_name: Agent name (e.g., "sb6_agent").
            log_dir: Log directory (default: "./logs").
            max_bytes: Maximum log file size (default: 10MB).
            backup_count: Number of backup files (default: 5).
        """
        self.agent_name = agent_name
        self.logger = logging.getLogger(agent_name)
        self.logger.setLevel(logging.DEBUG)

        # Create log directory
        os.makedirs(log_dir, exist_ok=True)

        # Log file path
        log_file = os.path.join(log_dir, f"{agent_name}.log")

        # Log handler (with rotation)
        file_handler = RotatingFileHandler(
            filename=log_file,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )

        # Console handler
        console_handler = logging.StreamHandler()

        # Formatter
        formatter = logging.Formatter("%(message)s")
        file_handler.setFormatter(formatter)
        console_handler.setFormatter(formatter)

        # Add handlers
        self.logger.addHandler(file_handler)
        self.logger.addHandler(console_handler)

    def log(self, level, event, **kwargs):
        """
        Output a structured log entry.

        Args:
            level: Log level (DEBUG/INFO/WARNING/ERROR/CRITICAL).
            event: Event name (e.g., "cve_fetch", "scan_complete").
            **kwargs: Additional log data.
        """
        log_data = {
            "timestamp": datetime.now().isoformat(),
            "agent": self.agent_name,
            "level": level,
            "event": event,
            **kwargs,
        }

        # Output log in JSON format
        log_level = getattr(logging, level.upper(), logging.INFO)
        self.logger.log(log_level, json.dumps(log_data, ensure_ascii=False))

    def debug(self, event, **kwargs):
        """DEBUG level log."""
        self.log("DEBUG", event, **kwargs)

    def info(self, event, **kwargs):
        """INFO level log."""
        self.log("INFO", event, **kwargs)

    def warning(self, event, **kwargs):
        """WARNING level log."""
        self.log("WARNING", event, **kwargs)

    def error(self, event, **kwargs):
        """ERROR level log."""
        self.log("ERROR", event, **kwargs)

    def critical(self, event, **kwargs):
        """CRITICAL level log."""
        self.log("CRITICAL", event, **kwargs)


class SimpleLogger:
    """Simple console logger (compatible with the existing log_console function)."""

    def __init__(self, agent_name):
        self.agent_name = agent_name

    def log(self, direction, message):
        """Output log in the same format as the existing log_console function."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"[{timestamp}] {self.agent_name} ({direction}): {message}")


def log_console(agent: str, direction: str, message: str) -> None:
    """Unified console log output function.

    Outputs logs to the console in a common format shared by all agents.

    Args:
        agent: Agent name (e.g., "sb2_agent").
        direction: Direction/type (e.g., "send", "receive", "error").
        message: Log message.
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {agent} ({direction}): {message}")


def setup_logger(agent_name, log_dir="./logs", structured=False):
    """
    Set up a logger.

    Args:
        agent_name: Agent name.
        log_dir: Log directory.
        structured: Whether to use structured logging (default: False).

    Returns:
        StructuredLogger or SimpleLogger.
    """
    if structured:
        return StructuredLogger(agent_name, log_dir)
    else:
        return SimpleLogger(agent_name)
