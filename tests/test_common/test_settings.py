"""
Unit tests for common/settings.py

Tests for settings management:
- Loading settings from environment variables
- Default values
- Type safety
- Singleton pattern
"""

import os

import pytest

from common.settings import Settings, get_settings, reload_settings


@pytest.fixture(autouse=True)
def reset_settings():
    """Reset singleton before and after each test"""
    reload_settings()
    yield
    reload_settings()


class TestSettingsDefaults:
    """Tests for default values

    These construct Settings with ``_env_file=None`` so that a developer's local
    .env (the README tells users to create one) cannot override the defaults
    under test. mock_env_vars({}) clears the corresponding environment
    variables.
    """

    def test_default_environment(self, mock_env_vars):
        """Default environment is development"""
        mock_env_vars({})
        settings = Settings(_env_file=None)
        assert settings.environment == "development"

    def test_default_log_level(self, mock_env_vars):
        """Default log level is INFO"""
        mock_env_vars({})
        settings = Settings(_env_file=None)
        assert settings.log_level == "INFO"

    def test_default_cache_ttl(self, mock_env_vars):
        """Default cache TTL is 7 days"""
        mock_env_vars({})
        settings = Settings(_env_file=None)
        assert settings.cache_ttl_days == 7

    def test_default_interactive_mode(self, mock_env_vars):
        """Default interactive_mode is True"""
        mock_env_vars({})
        settings = Settings(_env_file=None)
        assert settings.interactive_mode is True


class TestEnvironmentVariables:
    """Tests for loading from environment variables"""

    def test_read_environment_from_env(self, mock_env_vars):
        """ENVIRONMENT is loaded from environment variable"""
        mock_env_vars({"ENVIRONMENT": "production"})
        settings = Settings()
        assert settings.environment == "production"

    def test_read_nvd_api_key_from_env(self, mock_env_vars):
        """NVD_API_KEY is loaded from environment variable"""
        mock_env_vars({"NVD_API_KEY": "test-api-key-123"})
        settings = Settings()
        assert settings.nvd_api_key == "test-api-key-123"

    def test_read_log_level_from_env(self, mock_env_vars):
        """LOG_LEVEL is loaded from environment variable"""
        mock_env_vars({"LOG_LEVEL": "DEBUG"})
        settings = Settings()
        assert settings.log_level == "DEBUG"

    def test_read_cache_ttl_from_env(self, mock_env_vars):
        """CACHE_TTL_DAYS is loaded from environment variable"""
        mock_env_vars({"CACHE_TTL_DAYS": "14"})
        settings = Settings()
        assert settings.cache_ttl_days == 14


class TestTypeSafety:
    """Tests for type safety"""

    def test_cache_ttl_is_integer(self, mock_env_vars):
        """cache_ttl_days is of integer type"""
        mock_env_vars({"CACHE_TTL_DAYS": "7"})
        settings = Settings()
        assert isinstance(settings.cache_ttl_days, int)
        assert settings.cache_ttl_days == 7

    def test_interactive_mode_is_boolean(self, mock_env_vars):
        """interactive_mode is of boolean type"""
        mock_env_vars({"INTERACTIVE_MODE": "false"})
        settings = Settings()
        assert isinstance(settings.interactive_mode, bool)
        assert settings.interactive_mode is False

    def test_interactive_mode_true_string(self, mock_env_vars):
        """INTERACTIVE_MODE=true is converted to boolean"""
        mock_env_vars({"INTERACTIVE_MODE": "true"})
        settings = Settings()
        assert settings.interactive_mode is True

    def test_interactive_mode_yes_string(self, mock_env_vars):
        """INTERACTIVE_MODE=yes is converted to True"""
        mock_env_vars({"INTERACTIVE_MODE": "yes"})
        settings = Settings()
        assert settings.interactive_mode is True

    def test_interactive_mode_1_string(self, mock_env_vars):
        """INTERACTIVE_MODE=1 is converted to True"""
        mock_env_vars({"INTERACTIVE_MODE": "1"})
        settings = Settings()
        assert settings.interactive_mode is True


class TestGetSettings:
    """Tests for get_settings function"""

    def test_get_settings_returns_instance(self, mock_env_vars):
        """get_settings returns a Settings instance"""
        mock_env_vars({})
        settings = get_settings()
        assert isinstance(settings, Settings)

    def test_get_settings_singleton(self, mock_env_vars):
        """get_settings returns a singleton (same instance)"""
        mock_env_vars({})
        settings1 = get_settings()
        settings2 = get_settings()
        assert settings1 is settings2

    def test_singleton_preserves_values(self, mock_env_vars):
        """Singleton preserves values"""
        mock_env_vars({"ENVIRONMENT": "testing"})
        settings1 = get_settings()
        settings1.environment = "modified"
        settings2 = get_settings()
        assert settings2.environment == "modified"


class TestProductionSettings:
    """Tests for production environment settings"""

    def test_production_environment(self, mock_env_vars):
        """Production environment settings are loaded correctly"""
        mock_env_vars(
            {
                "ENVIRONMENT": "production",
                "LOG_LEVEL": "WARNING",
                "CACHE_TTL_DAYS": "30",
                "INTERACTIVE_MODE": "false",
            }
        )
        settings = Settings()
        assert settings.environment == "production"
        assert settings.log_level == "WARNING"
        assert settings.cache_ttl_days == 30
        assert settings.interactive_mode is False


class TestDevelopmentSettings:
    """Tests for development environment settings"""

    def test_development_environment(self, mock_env_vars):
        """Development environment settings are loaded correctly"""
        mock_env_vars(
            {
                "ENVIRONMENT": "development",
                "LOG_LEVEL": "DEBUG",
                "INTERACTIVE_MODE": "true",
            }
        )
        settings = Settings()
        assert settings.environment == "development"
        assert settings.log_level == "DEBUG"
        assert settings.interactive_mode is True


class TestValidation:
    """Tests for validation"""

    def test_invalid_cache_ttl_raises_error(self, mock_env_vars):
        """Invalid cache_ttl_days raises an exception"""
        mock_env_vars({"CACHE_TTL_DAYS": "invalid"})
        with pytest.raises(Exception):
            Settings()


class TestOptionalValues:
    """Tests for optional values"""

    def test_nvd_api_key_optional(self, mock_env_vars):
        """No error when NVD_API_KEY is not set"""
        mock_env_vars({})
        settings = Settings()
        assert settings.nvd_api_key is None or isinstance(settings.nvd_api_key, str)


class TestBedrockSettings:
    """Tests for Bedrock settings"""

    def test_default_aws_region(self, mock_env_vars):
        """Default AWS region is Tokyo"""
        mock_env_vars({})
        settings = Settings()
        assert settings.aws_region == "ap-northeast-1"

    def test_default_bedrock_model(self, mock_env_vars):
        """Default Bedrock model is configured"""
        mock_env_vars({})
        settings = Settings()
        assert "nova" in settings.bedrock_model_id.lower()


@pytest.mark.parametrize(
    "env,log_level,interactive",
    [
        ("development", "DEBUG", True),
        ("production", "WARNING", False),
        ("testing", "INFO", False),
    ],
)
def test_environment_presets(env, log_level, interactive, mock_env_vars):
    """Parameterized test for environment presets"""
    mock_env_vars(
        {
            "ENVIRONMENT": env,
            "LOG_LEVEL": log_level,
            "INTERACTIVE_MODE": str(interactive).lower(),
        }
    )
    settings = Settings()
    assert settings.environment == env
    assert settings.log_level == log_level
    assert settings.interactive_mode == interactive
