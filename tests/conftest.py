"""
pytest configuration and fixtures

Defines fixtures commonly used across all tests.
"""

import os
import shutil
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# Add project root to PYTHONPATH
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))


@pytest.fixture(scope="session")
def project_root_dir():
    """Path to the project root directory"""
    return project_root


@pytest.fixture(scope="function")
def temp_dir():
    """Temporary directory for testing"""
    tmp_dir = tempfile.mkdtemp()
    yield tmp_dir
    shutil.rmtree(tmp_dir, ignore_errors=True)


@pytest.fixture(scope="function")
def temp_file():
    """Temporary file for testing"""
    tmp_file = tempfile.NamedTemporaryFile(delete=False)
    tmp_file.close()
    yield tmp_file.name
    if os.path.exists(tmp_file.name):
        os.remove(tmp_file.name)


@pytest.fixture(scope="function")
def mock_env_vars(monkeypatch):
    """Mock for environment variables.

    Every variable that ``common.settings.Settings`` reads is cleared before the
    requested values are applied, so ``mock_env_vars({})`` means "nothing is
    set" regardless of the ambient environment. Without this, a shell (or CI
    job) that exports ENVIRONMENT / LOG_LEVEL / INTERACTIVE_MODE leaks into the
    default-value tests and fails them.
    """

    def _set_env(env_dict):
        from common.settings import Settings

        # Settings uses case_insensitive matching, so clear both spellings.
        for field in Settings.model_fields:
            monkeypatch.delenv(field.upper(), raising=False)
            monkeypatch.delenv(field.lower(), raising=False)
        for key, value in env_dict.items():
            monkeypatch.setenv(key, value)

    return _set_env


@pytest.fixture(scope="function")
def mock_boto3_session():
    """Mock for boto3.Session"""
    with patch("boto3.Session") as mock_session:
        mock_client = MagicMock()
        mock_session.return_value.client.return_value = mock_client
        yield mock_session


@pytest.fixture(scope="function")
def mock_bedrock_model():
    """Mock for BedrockModel"""
    with patch("strands.models.BedrockModel") as mock_model:
        mock_instance = MagicMock()
        mock_model.return_value = mock_instance
        yield mock_model


@pytest.fixture(scope="function")
def sample_nmap_output():
    """Sample data for Nmap scan results"""
    return """# Nmap 7.80 scan initiated
Host: 192.168.1.100 ()	Status: Up
Host: 192.168.1.100 ()	Ports: 21/open/tcp//ftp///, 22/open/tcp//ssh///, 80/open/tcp//http///, 443/open/tcp//https///, 445/open/tcp//microsoft-ds///	Ignored State: closed (995)
# Nmap done at Sun Feb 17 10:00:00 2026 -- 1 IP address (1 host up) scanned in 10.00 seconds
"""


@pytest.fixture(scope="function")
def sample_cve_data():
    """Sample data for CVE information"""
    return {
        "cve_id": "CVE-2024-12345",
        "description": "Sample CVE description for testing",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "published_date": "2024-01-15T10:00:00",
        "last_modified_date": "2024-01-20T15:30:00",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-12345"],
    }


@pytest.fixture(scope="function")
def sample_mitre_attack_data():
    """Sample MITRE ATT&CK data"""
    return {
        "type": "bundle",
        "id": "bundle--test-123",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--test-001",
                "created": "2024-01-01T00:00:00.000Z",
                "modified": "2024-01-01T00:00:00.000Z",
                "name": "Brute Force",
                "description": "Port 22 (SSH) is commonly targeted for brute force attacks.",
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": "T1110",
                        "url": "https://attack.mitre.org/techniques/T1110",
                    }
                ],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--test-002",
                "created": "2024-01-01T00:00:00.000Z",
                "modified": "2024-01-01T00:00:00.000Z",
                "name": "SMB/Windows Admin Shares",
                "description": "Port 445 (SMB) is used for lateral movement.",
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": "T1021.002",
                        "url": "https://attack.mitre.org/techniques/T1021/002",
                    }
                ],
            },
        ],
    }


@pytest.fixture(scope="function")
def sample_user_data():
    """Sample data for user management"""
    return {
        "username": "testuser",
        "email": "testuser@example.com",
        "full_name": "Test User",
        "role": "operator",
        "is_active": True,
    }


@pytest.fixture(scope="function")
def sample_scan_results():
    """Sample data for scan results"""
    return {
        "target": "192.168.1.100",
        "scan_type": "standard",
        "port_range": "1-1024",
        "open_ports": ["21", "22", "80", "443", "445"],
        "risk_level": "HIGH",
        "risky_ports": [
            {
                "port": "21",
                "protocol": "tcp",
                "service": "ftp",
                "risk_reason": "FTP (plaintext communication, risk of anonymous access)",
            },
            {
                "port": "445",
                "protocol": "tcp",
                "service": "microsoft-ds",
                "risk_reason": "SMB (ransomware and EternalBlue target)",
            },
        ],
        "safe_ports": [
            {"port": "22", "protocol": "tcp", "service": "ssh"},
            {"port": "80", "protocol": "tcp", "service": "http"},
            {"port": "443", "protocol": "tcp", "service": "https"},
        ],
        "timestamp": "2026-02-17T10:00:00",
    }


@pytest.fixture(autouse=True)
def reset_singletons():
    """Reset singletons before and after each test"""
    yield
    # Implement singleton reset here if needed
    # Example: Settings._instance = None
