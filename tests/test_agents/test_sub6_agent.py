"""
Unit tests for sub6_agent.py (Threat Intelligence Integration Agent SA6)

Test targets:
- is_cache_valid(cache_file): Cache validity check
- save_cve_to_cache(cve_id, cve_data): Save CVE data to cache
- load_cve_from_cache(cve_id): Load CVE data from cache
- load_port_mapping(): Load port mapping JSON
- load_attack_stix_data(): Load MITRE ATT&CK STIX data
- query_mitre_attack_by_port_impl(port_number): Search MITRE ATT&CK by port
- parse_cve_response(cve_data, cve_id): Parse CVE response

Note: conftest.py (test_agents/) manages strands/boto3 mocks,
so individual mock setup is not needed here.
"""

import json
import os
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, mock_open, patch

import pytest

PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# Already mocked in conftest.py, so direct import is possible
import sub6_agent

# ============================================================
# Tests for is_cache_valid
# ============================================================


class TestIsCacheValid:
    """Tests for is_cache_valid(cache_file)"""

    def test_cache_file_not_exists(self, tmp_path):
        """Returns False when the cache file does not exist"""
        result = sub6_agent.is_cache_valid(str(tmp_path / "nonexistent.json"))
        assert result is False

    def test_cache_valid_future_expiry(self, tmp_path):
        """Returns True when expires_at is in the future"""
        cache_file = tmp_path / "valid_cache.json"
        future = (datetime.now() + timedelta(days=3)).isoformat()
        cache_data = {"expires_at": future, "data": "test"}
        cache_file.write_text(json.dumps(cache_data), encoding="utf-8")

        result = sub6_agent.is_cache_valid(str(cache_file))
        assert result is True

    def test_cache_expired_past_expiry(self, tmp_path):
        """Returns False when expires_at is in the past"""
        cache_file = tmp_path / "expired_cache.json"
        past = (datetime.now() - timedelta(days=1)).isoformat()
        cache_data = {"expires_at": past, "data": "test"}
        cache_file.write_text(json.dumps(cache_data), encoding="utf-8")

        result = sub6_agent.is_cache_valid(str(cache_file))
        assert result is False

    def test_cache_missing_expires_at(self, tmp_path):
        """Returns False when the expires_at field is missing"""
        cache_file = tmp_path / "no_expiry.json"
        cache_data = {"data": "test"}
        cache_file.write_text(json.dumps(cache_data), encoding="utf-8")

        # When expires_at is missing, the default "2000-01-01T00:00:00" is used
        result = sub6_agent.is_cache_valid(str(cache_file))
        assert result is False

    def test_cache_corrupted_json(self, tmp_path):
        """Returns False when the JSON is corrupted"""
        cache_file = tmp_path / "corrupted.json"
        cache_file.write_text("not valid json {{{", encoding="utf-8")

        result = sub6_agent.is_cache_valid(str(cache_file))
        assert result is False


# ============================================================
# Tests for save_cve_to_cache
# ============================================================


class TestSaveCveToCache:
    """Tests for save_cve_to_cache(cve_id, cve_data)"""

    def test_save_creates_cache_file(self, tmp_path):
        """Cache file is created"""
        cache_dir = str(tmp_path / "cve_cache")
        cve_data = {"cve_id": "CVE-2024-12345", "cvss_score": 7.5}

        with patch.object(sub6_agent, "CVE_CACHE_DIR", cache_dir):
            sub6_agent.save_cve_to_cache("CVE-2024-12345", cve_data)

        expected_file = os.path.join(cache_dir, "CVE-2024-12345.json")
        assert os.path.exists(expected_file)

    def test_save_includes_expiry(self, tmp_path):
        """Saved data includes cached_at and expires_at"""
        cache_dir = str(tmp_path / "cve_cache")
        cve_data = {"cve_id": "CVE-2024-99999"}

        with patch.object(sub6_agent, "CVE_CACHE_DIR", cache_dir):
            sub6_agent.save_cve_to_cache("CVE-2024-99999", cve_data, ttl_days=7)

        cache_file = os.path.join(cache_dir, "CVE-2024-99999.json")
        with open(cache_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert "cached_at" in data
        assert "expires_at" in data
        # expires_at should be in the future
        expires_at = datetime.fromisoformat(data["expires_at"])
        assert expires_at > datetime.now()

    def test_save_preserves_original_data(self, tmp_path):
        """Original CVE data is preserved"""
        cache_dir = str(tmp_path / "cve_cache")
        cve_data = {
            "cve_id": "CVE-2024-11111",
            "cvss_score": 9.8,
            "severity": "CRITICAL",
            "description": "Test vulnerability",
        }

        with patch.object(sub6_agent, "CVE_CACHE_DIR", cache_dir):
            sub6_agent.save_cve_to_cache("CVE-2024-11111", cve_data)

        cache_file = os.path.join(cache_dir, "CVE-2024-11111.json")
        with open(cache_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert data["cve_id"] == "CVE-2024-11111"
        assert data["cvss_score"] == 9.8
        assert data["severity"] == "CRITICAL"

    def test_save_creates_directory(self, tmp_path):
        """Cache directory is automatically created"""
        cache_dir = str(tmp_path / "new" / "cve_cache")
        assert not os.path.exists(cache_dir)

        with patch.object(sub6_agent, "CVE_CACHE_DIR", cache_dir):
            sub6_agent.save_cve_to_cache("CVE-2024-00001", {"test": True})

        assert os.path.isdir(cache_dir)

    def test_save_updates_memory_cache(self, tmp_path):
        """Data is also stored in the memory cache"""
        cache_dir = str(tmp_path / "cve_cache")
        cve_data = {"cve_id": "CVE-2024-MEM01"}

        with patch.object(sub6_agent, "CVE_CACHE_DIR", cache_dir):
            sub6_agent.save_cve_to_cache("CVE-2024-MEM01", cve_data)

        # Verify retrieval from memory cache
        with sub6_agent._cve_cache_lock:
            assert "CVE-2024-MEM01" in sub6_agent._cve_memory_cache


# ============================================================
# Tests for load_cve_from_cache
# ============================================================


class TestLoadCveFromCache:
    """Tests for load_cve_from_cache(cve_id)"""

    def test_load_cache_miss(self, tmp_path):
        """Returns None when cache does not exist"""
        cache_dir = str(tmp_path / "cve_cache")
        os.makedirs(cache_dir, exist_ok=True)

        with patch.object(sub6_agent, "CVE_CACHE_DIR", cache_dir):
            # Also remove from memory cache
            with sub6_agent._cve_cache_lock:
                sub6_agent._cve_memory_cache.pop("CVE-NONEXIST", None)
            result = sub6_agent.load_cve_from_cache("CVE-NONEXIST")

        assert result is None

    def test_load_from_memory_cache(self, tmp_path):
        """Preferentially retrieves from memory cache"""
        test_data = {
            "cve_id": "CVE-2024-MEMTEST",
            "cached_at": datetime.now().isoformat(),
        }

        with sub6_agent._cve_cache_lock:
            sub6_agent._cve_memory_cache["CVE-2024-MEMTEST"] = test_data

        try:
            result = sub6_agent.load_cve_from_cache("CVE-2024-MEMTEST")
            assert result is not None
            assert result["cve_id"] == "CVE-2024-MEMTEST"
        finally:
            # Cleanup
            with sub6_agent._cve_cache_lock:
                sub6_agent._cve_memory_cache.pop("CVE-2024-MEMTEST", None)

    def test_load_from_file_cache(self, tmp_path):
        """Can retrieve from file cache"""
        cache_dir = str(tmp_path / "cve_cache")
        os.makedirs(cache_dir, exist_ok=True)
        cve_id = "CVE-2024-FILETEST"

        cache_data = {
            "cve_id": cve_id,
            "cvss_score": 5.0,
            "expires_at": (datetime.now() + timedelta(days=3)).isoformat(),
            "cached_at": datetime.now().isoformat(),
        }
        cache_file = os.path.join(cache_dir, f"{cve_id}.json")
        with open(cache_file, "w", encoding="utf-8") as f:
            json.dump(cache_data, f)

        # Clear memory cache
        with sub6_agent._cve_cache_lock:
            sub6_agent._cve_memory_cache.pop(cve_id, None)

        with patch.object(sub6_agent, "CVE_CACHE_DIR", cache_dir):
            result = sub6_agent.load_cve_from_cache(cve_id)

        assert result is not None
        assert result["cve_id"] == cve_id
        assert result["cvss_score"] == 5.0

    def test_load_expired_cache_returns_none(self, tmp_path):
        """Returns None for expired cache"""
        cache_dir = str(tmp_path / "cve_cache")
        os.makedirs(cache_dir, exist_ok=True)
        cve_id = "CVE-2024-EXPIRED"

        cache_data = {
            "cve_id": cve_id,
            "expires_at": (datetime.now() - timedelta(days=1)).isoformat(),
            "cached_at": (datetime.now() - timedelta(days=8)).isoformat(),
        }
        cache_file = os.path.join(cache_dir, f"{cve_id}.json")
        with open(cache_file, "w", encoding="utf-8") as f:
            json.dump(cache_data, f)

        # Clear memory cache
        with sub6_agent._cve_cache_lock:
            sub6_agent._cve_memory_cache.pop(cve_id, None)

        with patch.object(sub6_agent, "CVE_CACHE_DIR", cache_dir):
            result = sub6_agent.load_cve_from_cache(cve_id)

        assert result is None

    def test_load_corrupted_cache_returns_none(self, tmp_path):
        """Returns None for corrupted cache and deletes the file"""
        cache_dir = str(tmp_path / "cve_cache")
        os.makedirs(cache_dir, exist_ok=True)
        cve_id = "CVE-2024-CORRUPT"

        # Valid filename with future expiry metadata but corrupted contents
        cache_file = os.path.join(cache_dir, f"{cve_id}.json")
        # Valid JSON so is_cache_valid returns True,
        # but causes error during json.load inside load
        valid_wrapper = {"expires_at": (datetime.now() + timedelta(days=3)).isoformat()}
        with open(cache_file, "w", encoding="utf-8") as f:
            json.dump(valid_wrapper, f)

        # Clear memory cache
        with sub6_agent._cve_cache_lock:
            sub6_agent._cve_memory_cache.pop(cve_id, None)

        # If file cache is valid (expires_at in future), json.load succeeds
        # Instead, test with truly corrupted JSON
        with open(cache_file, "w", encoding="utf-8") as f:
            f.write("not valid json {{{")

        with patch.object(sub6_agent, "CVE_CACHE_DIR", cache_dir):
            result = sub6_agent.load_cve_from_cache(cve_id)

        # Corrupted JSON returns False from is_cache_valid, so None is returned
        assert result is None


# ============================================================
# Tests for load_port_mapping
# ============================================================


class TestLoadPortMapping:
    """Tests for load_port_mapping()"""

    def test_load_valid_mapping(self, tmp_path):
        """Can load a valid mapping file"""
        mapping_data = {
            "22": {"service": "SSH", "techniques": ["T1021.004"]},
            "445": {"service": "SMB", "techniques": ["T1021.002", "T1570"]},
            "_comment": "This should be excluded",
        }
        mapping_file = tmp_path / "port_mapping.json"
        mapping_file.write_text(json.dumps(mapping_data), encoding="utf-8")

        with patch.object(sub6_agent, "PORT_MAPPING_FILE", str(mapping_file)):
            result = sub6_agent.load_port_mapping()

        assert "22" in result
        assert "445" in result
        assert "_comment" not in result  # Comment fields are excluded

    def test_load_excludes_comment_fields(self, tmp_path):
        """Keys starting with underscore are excluded"""
        mapping_data = {
            "_version": "1.0",
            "_note": "test",
            "80": {"service": "HTTP", "techniques": ["T1071.001"]},
        }
        mapping_file = tmp_path / "mapping.json"
        mapping_file.write_text(json.dumps(mapping_data), encoding="utf-8")

        with patch.object(sub6_agent, "PORT_MAPPING_FILE", str(mapping_file)):
            result = sub6_agent.load_port_mapping()

        assert "_version" not in result
        assert "_note" not in result
        assert "80" in result

    def test_load_missing_file_returns_empty(self):
        """Returns an empty dict when the file does not exist"""
        with patch.object(sub6_agent, "PORT_MAPPING_FILE", "/nonexistent/path.json"):
            result = sub6_agent.load_port_mapping()

        assert result == {}


# ============================================================
# Tests for load_attack_stix_data
# ============================================================


class TestLoadAttackStixData:
    """Tests for load_attack_stix_data()"""

    def test_load_missing_stix_file(self):
        """Returns an empty objects list when the STIX file does not exist"""
        missing_path = "/nonexistent/path/that/does/not/exist/stix.json"
        with patch.object(sub6_agent, "STIX_FILE_PATH", missing_path):
            result = sub6_agent.load_attack_stix_data()

        assert result.get("objects") == []

    def test_load_corrupted_stix_file(self, tmp_path):
        """Returns an empty objects list for a corrupted STIX file"""
        stix_file = tmp_path / "broken_stix_data.json"
        stix_file.write_text("not valid json {{{{", encoding="utf-8")

        with patch.object(sub6_agent, "STIX_FILE_PATH", str(stix_file)):
            result = sub6_agent.load_attack_stix_data()

        assert result.get("objects") == []

    def test_load_valid_stix_data(self, tmp_path):
        """Can load valid STIX data"""
        stix_data = {
            "type": "bundle",
            "id": "bundle--test",
            "objects": [
                {
                    "type": "attack-pattern",
                    "id": "attack-pattern--test1",
                    "name": "Test Technique",
                    "external_references": [
                        {"source_name": "mitre-attack", "external_id": "T1234"}
                    ],
                }
            ],
        }
        stix_file = tmp_path / "enterprise-attack.json"
        stix_file.write_text(json.dumps(stix_data), encoding="utf-8")

        with patch.object(sub6_agent, "STIX_FILE_PATH", str(stix_file)):
            result = sub6_agent.load_attack_stix_data()

        assert "objects" in result
        assert len(result["objects"]) == 1
        assert result["objects"][0]["name"] == "Test Technique"


# ============================================================
# Tests for query_mitre_attack_by_port_impl
# ============================================================


class TestQueryMitreAttackByPortImpl:
    """Tests for query_mitre_attack_by_port_impl(port_number)"""

    def test_port_with_matching_techniques(self):
        """When both mapping and STIX data match"""
        mapping_data = {"445": {"service": "SMB", "techniques": ["T1021.002"]}}
        stix_data = {
            "objects": [
                {
                    "type": "attack-pattern",
                    "name": "SMB/Windows Admin Shares",
                    "external_references": [
                        {"source_name": "mitre-attack", "external_id": "T1021.002"}
                    ],
                }
            ]
        }

        with (
            patch.object(sub6_agent, "MITRE_INDEX", None),
            patch("sub6_agent.load_port_mapping", return_value=mapping_data),
            patch("sub6_agent.load_attack_stix_data", return_value=stix_data),
        ):
            result = sub6_agent.query_mitre_attack_by_port_impl("445")

        assert len(result) == 1
        assert result[0]["technique_id"] == "T1021.002"
        assert result[0]["name"] == "SMB/Windows Admin Shares"

    def test_port_without_mapping(self, tmp_path):
        """Returns an empty list for a port not in the mapping"""
        mapping_data = {"22": {"service": "SSH", "techniques": ["T1021.004"]}}
        mapping_file = tmp_path / "mapping.json"
        mapping_file.write_text(json.dumps(mapping_data), encoding="utf-8")

        with (
            patch.object(sub6_agent, "PORT_MAPPING_FILE", str(mapping_file)),
            patch.object(sub6_agent, "MITRE_INDEX", None),
        ):
            result = sub6_agent.query_mitre_attack_by_port_impl("99999")

        assert result == []

    def test_port_with_index_available(self):
        """Searches via index when MitreAttackIndex is available"""
        mock_index = MagicMock()
        mock_index.query_by_port.return_value = [
            {"technique_id": "T1021.004", "name": "SSH"}
        ]

        with patch.object(sub6_agent, "MITRE_INDEX", mock_index):
            result = sub6_agent.query_mitre_attack_by_port_impl("22")

        assert len(result) == 1
        assert result[0]["technique_id"] == "T1021.004"
        mock_index.query_by_port.assert_called_once_with("22")

    def test_port_with_empty_techniques(self, tmp_path):
        """Returns an empty list when the mapping's techniques list is empty"""
        mapping_data = {"12345": {"service": "Unknown", "techniques": []}}
        mapping_file = tmp_path / "mapping.json"
        mapping_file.write_text(json.dumps(mapping_data), encoding="utf-8")

        with (
            patch.object(sub6_agent, "PORT_MAPPING_FILE", str(mapping_file)),
            patch.object(sub6_agent, "MITRE_INDEX", None),
        ):
            result = sub6_agent.query_mitre_attack_by_port_impl("12345")

        assert result == []


# ============================================================
# Tests for parse_cve_response
# ============================================================


class TestParseCveResponse:
    """Tests for parse_cve_response(cve_data, cve_id)"""

    def test_parse_valid_response_v31(self):
        """CVSSv3.1 score is correctly parsed"""
        cve_data = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-12345",
                        "descriptions": [
                            {
                                "lang": "en",
                                "value": "A test vulnerability in the system.",
                            }
                        ],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "cvssData": {
                                        "baseScore": 9.8,
                                        "baseSeverity": "CRITICAL",
                                    }
                                }
                            ]
                        },
                        "published": "2024-01-15T00:00:00",
                    }
                }
            ]
        }

        result = sub6_agent.parse_cve_response(cve_data, "CVE-2024-12345")

        assert result["cve_id"] == "CVE-2024-12345"
        assert result["cvss_score"] == 9.8
        assert result["severity"] == "CRITICAL"
        assert "test vulnerability" in result["description"]

    def test_parse_empty_vulnerabilities(self):
        """Returns an error when vulnerabilities is empty"""
        cve_data = {"vulnerabilities": []}
        result = sub6_agent.parse_cve_response(cve_data, "CVE-2024-EMPTY")
        assert "error" in result

    def test_parse_error_response(self):
        """Returns the response as-is when it contains an error"""
        cve_data = {"error": "HTTP 404"}
        result = sub6_agent.parse_cve_response(cve_data, "CVE-2024-ERR")
        assert result == {"error": "HTTP 404"}

    def test_parse_v2_fallback(self):
        """Uses v2 score when CVSSv3.1 is not available but v2 is"""
        cve_data = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2020-00001",
                        "descriptions": [{"lang": "en", "value": "Old vulnerability"}],
                        "metrics": {
                            "cvssMetricV2": [
                                {
                                    "cvssData": {
                                        "baseScore": 6.5,
                                        "baseSeverity": "MEDIUM",
                                    }
                                }
                            ]
                        },
                        "published": "2020-01-01T00:00:00",
                    }
                }
            ]
        }

        result = sub6_agent.parse_cve_response(cve_data, "CVE-2020-00001")
        assert result["cvss_score"] == 6.5
