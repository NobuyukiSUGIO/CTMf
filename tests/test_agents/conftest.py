"""
Common pytest fixtures for test_agents/

Agent modules (sub1-sub4, sub6, main_agent) initialize
boto3/strands/nest_asyncio at import time, so tests need to
mock them at the sys.modules level.

This conftest.py centrally manages module replacement and restoration
using pytest_configure/pytest_unconfigure hooks to prevent
cross-test contamination.
"""

import sys
from unittest.mock import MagicMock

# Module names to mock
_MODULES_TO_MOCK = [
    "boto3",
    "botocore",
    "botocore.config",
    "strands",
    "strands.models",
    "strands.multiagent",
    "strands.multiagent.a2a",
    "strands_tools",
    "strands_tools.a2a_client",
    "nest_asyncio",
]

# Agent module names (cache clear targets)
_AGENT_MODULES = [
    "sub1_agent",
    "sub2_agent",
    "sub3_agent",
    "sub4_agent",
    "sub5_agent",
    "sub6_agent",
    "sub7_agent",
    "sub8_agent",
    "main_agent",
]

# Storage area
_saved_modules = {}


def pytest_configure(config):
    """Replace modules with mocks before pytest collection"""
    # Save original modules
    for mod_name in _MODULES_TO_MOCK + _AGENT_MODULES:
        _saved_modules[mod_name] = sys.modules.get(mod_name)

    # strands mock (make @tool a pass-through decorator)
    mock_strands = MagicMock()
    mock_strands.tool = lambda f: f  # @tool returns the function as-is

    sys.modules["boto3"] = MagicMock()
    sys.modules["botocore"] = MagicMock()
    sys.modules["botocore.config"] = MagicMock()
    sys.modules["strands"] = mock_strands
    sys.modules["strands.models"] = MagicMock()
    sys.modules["strands.multiagent"] = MagicMock()
    sys.modules["strands.multiagent.a2a"] = MagicMock()
    sys.modules["strands_tools"] = MagicMock()
    sys.modules["strands_tools.a2a_client"] = MagicMock()
    sys.modules["nest_asyncio"] = MagicMock()

    # Clear agent module cache (force re-import)
    for mod_name in _AGENT_MODULES:
        sys.modules.pop(mod_name, None)


def pytest_unconfigure(config):
    """Restore modules after all tests complete"""
    for mod_name, original in _saved_modules.items():
        if original is None:
            sys.modules.pop(mod_name, None)
        else:
            sys.modules[mod_name] = original
