#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unified settings management

Usage:
    from common.settings import get_settings

    settings = get_settings()
    print(settings.nvd_api_key)
"""

import os
from typing import Optional

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings"""

    # Runtime environment
    environment: str = "development"
    interactive_mode: bool = True

    # API Keys
    nvd_api_key: Optional[str] = None

    # Logging settings
    log_level: str = "INFO"
    log_dir: str = "./logs"

    # Report settings
    reports_dir: str = "./reports"

    # Cache settings
    cache_ttl_days: int = 7
    recent_cves_ttl_days: int = 1

    # Auto-update settings
    auto_update_enabled: bool = True
    auto_update_recent_cves_interval_hours: int = 6
    auto_update_port_mapping_interval_days: int = 7
    auto_update_start_delay_seconds: int = 60

    # AWS Bedrock settings
    aws_region: str = "ap-northeast-1"
    bedrock_model_id: str = "global.amazon.nova-2-lite-v1:0"

    # A2A communication settings
    a2a_timeout_seconds: int = 600

    # Nmap settings
    nmap_timeout_standard: int = 600
    nmap_timeout_full: int = 1200
    nmap_vuln_scan_timeout: int = 600
    nmap_service_detection_timeout: int = 300

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False


# Singleton instance
_settings: Optional[Settings] = None


def get_settings() -> Settings:
    """Get settings (singleton)"""
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def reload_settings():
    """Reload settings"""
    global _settings
    _settings = None
    return get_settings()


# Environment-specific settings retrieval
def is_development() -> bool:
    """Check if running in development environment"""
    return get_settings().environment == "development"


def is_production() -> bool:
    """Check if running in production environment"""
    return get_settings().environment == "production"


def is_staging() -> bool:
    """Check if running in staging environment"""
    return get_settings().environment == "staging"
