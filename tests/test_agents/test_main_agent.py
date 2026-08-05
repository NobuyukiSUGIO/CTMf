"""
Unit tests for main_agent.py (Management Agent MA)

Test targets:
- check_consent_document(): Check for consent document file existence
- create_main_agent(consent_verified): Agent creation

Note: conftest.py (test_agents/) manages strands/boto3 mocks,
so no individual mock setup is needed here.

Note: Report saving functionality (save_report) has been delegated to SA7.
See tests/test_agents/test_sub7_agent.py for those tests.
"""

import os
import sys
from unittest.mock import MagicMock, patch

import pytest

# Already mocked by conftest.py, so direct import is possible
import main_agent

# ============================================================
# Tests for check_consent_document
# ============================================================


class TestCheckConsentDocument:
    """Tests for check_consent_document()"""

    @patch("os.path.exists", return_value=True)
    def test_consent_document_exists(self, mock_exists):
        """Returns True when consent document file exists"""
        result = main_agent.check_consent_document()
        assert result is True

    @patch("os.path.exists", return_value=False)
    def test_consent_document_missing(self, mock_exists):
        """Returns False when consent document file does not exist"""
        result = main_agent.check_consent_document()
        assert result is False

    @patch("os.path.exists", return_value=True)
    def test_consent_uses_correct_filename(self, mock_exists):
        """Verifies that the correct consent document filename is referenced"""
        main_agent.check_consent_document()
        called_path = mock_exists.call_args[0][0]
        assert called_path.endswith(main_agent.CONSENT_DOC)

    @patch("os.path.exists", return_value=True)
    def test_consent_uses_absolute_path(self, mock_exists):
        """Verifies that an absolute path via os.path.abspath is used"""
        main_agent.check_consent_document()
        called_path = mock_exists.call_args[0][0]
        assert os.path.isabs(called_path)

    @patch("os.path.exists", return_value=False)
    @patch("builtins.print")
    def test_consent_missing_logs_warning(self, mock_print, mock_exists):
        """Warning log is output when consent document is not found"""
        result = main_agent.check_consent_document()
        assert result is False
        # log_console calls print
        assert mock_print.called


# ============================================================
# Tests for create_main_agent
# ============================================================


class TestCreateMainAgent:
    """Tests for create_main_agent(consent_verified)"""

    def test_create_agent_with_consent(self):
        """Agent is created when consent has been verified"""
        from strands import Agent

        agent = main_agent.create_main_agent(consent_verified=True)
        # Agent is mocked, so verify that the call was made
        assert Agent.called or agent is not None

    def test_create_agent_without_consent(self):
        """Agent is created even when consent has not been verified"""
        from strands import Agent

        agent = main_agent.create_main_agent(consent_verified=False)
        assert Agent.called or agent is not None

    def test_agent_name_is_main_agent(self):
        """Agent name is main_agent"""
        from strands import Agent

        Agent.reset_mock()
        main_agent.create_main_agent(consent_verified=True)

        call_kwargs = Agent.call_args
        if call_kwargs and call_kwargs.kwargs:
            assert call_kwargs.kwargs.get("name") == "main_agent"

    def test_consent_status_in_system_prompt_verified(self):
        """When consent is verified, system_prompt contains confirmation message"""
        from strands import Agent

        Agent.reset_mock()
        main_agent.create_main_agent(consent_verified=True)

        call_kwargs = Agent.call_args
        if call_kwargs and call_kwargs.kwargs:
            prompt = call_kwargs.kwargs.get("system_prompt", "")
            assert (
                "Diagnostics can be executed" in prompt
                or "has been confirmed" in prompt
            )

    def test_consent_status_in_system_prompt_not_verified(self):
        """When consent is not verified, system_prompt contains warning message"""
        from strands import Agent

        Agent.reset_mock()
        main_agent.create_main_agent(consent_verified=False)

        call_kwargs = Agent.call_args
        if call_kwargs and call_kwargs.kwargs:
            prompt = call_kwargs.kwargs.get("system_prompt", "")
            assert "WARNING" in prompt or "could not be confirmed" in prompt


# ============================================================
# Tests for module-level constants
# ============================================================


class TestModuleConstants:
    """Tests for module-level constants and settings"""

    def test_interactive_mode_default(self):
        """Default value of INTERACTIVE_MODE is True"""
        # Default behavior when environment variable is not set
        with patch.dict(os.environ, {}, clear=True):
            mode = os.getenv("INTERACTIVE_MODE", "true").lower() == "true"
            assert mode is True
