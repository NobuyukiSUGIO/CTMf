"""
Unit tests for common/mitre_index.py

Tests for MITRE ATT&CK indexing:
- Fast search using SQLite FTS5
- Index building and validation
- Port number search
- Keyword search
"""

import json
import os
import sqlite3
import tempfile
from pathlib import Path

import pytest

from common.mitre_index import MitreAttackIndex


@pytest.fixture
def sample_stix_file(temp_dir, sample_mitre_attack_data):
    """Create a sample STIX file"""
    stix_file = os.path.join(temp_dir, "enterprise-attack.json")
    with open(stix_file, "w") as f:
        json.dump(sample_mitre_attack_data, f)
    return stix_file


@pytest.fixture
def mitre_index(sample_stix_file, temp_dir):
    """Create a MITRE ATT&CK index for testing"""
    db_file = os.path.join(temp_dir, "mitre_attack_index.db")
    index = MitreAttackIndex(stix_file_path=sample_stix_file, db_path=db_file)
    return index


class TestIndexInitialization:
    """Tests for index initialization"""

    def test_index_creation(self, mitre_index):
        """Index is initialized correctly"""
        assert mitre_index is not None
        assert mitre_index.stix_file_path is not None
        assert mitre_index.db_path is not None

    def test_build_index(self, mitre_index):
        """Index is built correctly"""
        result = mitre_index.build_index(force=True)

        assert result["status"] == "built"
        assert result["technique_count"] == 2  # Sample data contains 2 techniques
        assert "indexed_at" in result

    def test_build_index_creates_db_file(self, mitre_index):
        """DB file is created during index building"""
        # Before index building
        assert not os.path.exists(mitre_index.db_path)

        mitre_index.build_index(force=True)

        # After index building
        assert os.path.exists(mitre_index.db_path)

    def test_is_index_valid_before_build(self, mitre_index):
        """is_index_valid returns False before index building"""
        assert mitre_index.is_index_valid() is False

    def test_is_index_valid_after_build(self, mitre_index):
        """is_index_valid returns True after index building"""
        mitre_index.build_index(force=True)
        assert mitre_index.is_index_valid() is True


class TestPortQuery:
    """Tests for port number search"""

    def test_query_by_port_ssh(self, mitre_index):
        """Brute Force attack is found for port 22 (SSH)"""
        mitre_index.build_index(force=True)
        results = mitre_index.query_by_port("22")

        assert len(results) > 0
        # T1110 (Brute Force) should be included
        technique_ids = [r["technique_id"] for r in results]
        assert "T1110" in technique_ids

    def test_query_by_port_smb(self, mitre_index):
        """SMB attack is found for port 445 (SMB)"""
        mitre_index.build_index(force=True)
        results = mitre_index.query_by_port("445")

        assert len(results) > 0
        # T1021.002 (SMB/Windows Admin Shares) should be included
        technique_ids = [r["technique_id"] for r in results]
        assert "T1021.002" in technique_ids

    def test_query_by_port_not_found(self, mitre_index):
        """Empty list is returned for non-existent port number"""
        mitre_index.build_index(force=True)
        results = mitre_index.query_by_port("99999")

        assert results == []

    def test_query_by_port_without_index(self, mitre_index):
        """Error occurs when index is not built"""
        # Do not build index -> OperationalError because table does not exist
        with pytest.raises(sqlite3.OperationalError):
            mitre_index.query_by_port("22")


class TestKeywordQuery:
    """Tests for keyword search"""

    def test_query_by_keyword_brute_force(self, mitre_index):
        """Search by keyword "brute force" returns results"""
        mitre_index.build_index(force=True)
        results = mitre_index.query_by_keyword("brute force")

        assert len(results) > 0
        names = [r["name"] for r in results]
        assert any("Brute Force" in name for name in names)

    def test_query_by_keyword_smb(self, mitre_index):
        """Search by keyword "SMB" returns results"""
        mitre_index.build_index(force=True)
        results = mitre_index.query_by_keyword("SMB")

        assert len(results) > 0
        names = [r["name"] for r in results]
        assert any("SMB" in name for name in names)

    def test_query_by_keyword_partial_match(self, mitre_index):
        """Partial match search returns results"""
        mitre_index.build_index(force=True)
        results = mitre_index.query_by_keyword("lateral")

        assert len(results) > 0
        descriptions = [r["description"] for r in results]
        assert any("lateral movement" in desc.lower() for desc in descriptions)

    def test_query_by_keyword_case_insensitive(self, mitre_index):
        """Case-insensitive search"""
        mitre_index.build_index(force=True)

        results_lower = mitre_index.query_by_keyword("ssh")
        results_upper = mitre_index.query_by_keyword("SSH")

        # Same results are returned
        assert len(results_lower) == len(results_upper)


class TestIndexStatistics:
    """Tests for index statistics"""

    def test_get_statistics(self, mitre_index):
        """Statistics are retrieved correctly"""
        mitre_index.build_index(force=True)
        stats = mitre_index.get_statistics()

        assert stats is not None
        assert "technique_count" in stats
        assert "db_size_mb" in stats
        assert "db_path" in stats
        assert stats["technique_count"] == 2  # Sample data has 2

    def test_statistics_db_size(self, mitre_index):
        """DB size is retrieved correctly"""
        mitre_index.build_index(force=True)
        stats = mitre_index.get_statistics()

        # DB size is a positive value
        assert stats["db_size_mb"] >= 0
        # Matches actual file size
        actual_size_mb = round(os.path.getsize(mitre_index.db_path) / 1024 / 1024, 2)
        assert stats["db_size_mb"] == actual_size_mb


class TestHashValidation:
    """Tests for hash validation"""

    def test_hash_calculation(self, mitre_index, sample_stix_file):
        """SHA256 hash of STIX file is calculated"""
        hash1 = mitre_index._get_stix_hash()
        hash2 = mitre_index._get_stix_hash()

        # Same file produces same hash
        assert hash1 == hash2
        assert len(hash1) == 64  # SHA256 is 64 characters

    def test_hash_changes_on_file_change(self, temp_dir, sample_mitre_attack_data):
        """Hash changes when file is modified"""
        # File 1
        file1 = os.path.join(temp_dir, "file1.json")
        with open(file1, "w") as f:
            json.dump(sample_mitre_attack_data, f)

        # File 2 (different content)
        file2 = os.path.join(temp_dir, "file2.json")
        modified_data = sample_mitre_attack_data.copy()
        modified_data["id"] = "bundle--modified"
        with open(file2, "w") as f:
            json.dump(modified_data, f)

        index1 = MitreAttackIndex(stix_file_path=file1)
        index2 = MitreAttackIndex(stix_file_path=file2)
        hash1 = index1._get_stix_hash()
        hash2 = index2._get_stix_hash()

        # Different hashes
        assert hash1 != hash2

    def test_index_rebuilds_on_file_change(
        self, mitre_index, sample_stix_file, sample_mitre_attack_data
    ):
        """Index is rebuilt when file is modified"""
        # Initial index build
        mitre_index.build_index(force=True)
        assert mitre_index.is_index_valid() is True

        # Modify STIX file
        modified_data = sample_mitre_attack_data.copy()
        modified_data["id"] = "bundle--modified-123"
        with open(sample_stix_file, "w") as f:
            json.dump(modified_data, f)

        # Index becomes invalid
        assert mitre_index.is_index_valid() is False


class TestPortExtraction:
    """Tests for port extraction"""

    def test_extract_ports_from_description(self, mitre_index):
        """Port numbers are extracted from description"""
        description = "Port 22 (SSH) is commonly used for remote access. Port 445 (SMB) is also vulnerable."
        name = "Test Technique"

        ports = mitre_index._extract_ports_from_description(description, name)

        assert "22" in ports
        assert "445" in ports

    def test_extract_ports_various_services(self, mitre_index):
        """Port numbers are extracted from various service names"""
        description = "Attackers may use http and https protocols to exfiltrate data. MySQL databases are also targeted."
        name = "Test Technique"

        ports = mitre_index._extract_ports_from_description(description, name)

        assert "80" in ports
        assert "443" in ports
        assert "3306" in ports


class TestErrorHandling:
    """Tests for error handling"""

    def test_build_index_missing_stix_file(self, temp_dir):
        """FileNotFoundError is raised when STIX file does not exist"""
        non_existent_file = os.path.join(temp_dir, "non_existent.json")
        db_file = os.path.join(temp_dir, "test.db")

        index = MitreAttackIndex(stix_file_path=non_existent_file, db_path=db_file)

        with pytest.raises(FileNotFoundError):
            index.build_index(force=True)

    def test_query_with_invalid_db(self, temp_dir, sample_stix_file):
        """Query error with invalid DB file"""
        invalid_db = os.path.join(temp_dir, "invalid.db")

        # Create an invalid DB file
        with open(invalid_db, "w") as f:
            f.write("invalid database content")

        index = MitreAttackIndex(stix_file_path=sample_stix_file, db_path=invalid_db)

        # Execute query (sqlite3.DatabaseError is raised)
        with pytest.raises(sqlite3.DatabaseError):
            index.query_by_port("22")


@pytest.mark.parametrize(
    "port,expected_technique",
    [
        ("22", "T1110"),  # SSH → Brute Force
        ("445", "T1021.002"),  # SMB → SMB/Windows Admin Shares
    ],
)
def test_port_to_technique_mapping(port, expected_technique, mitre_index):
    """Test for port to attack technique mapping"""
    mitre_index.build_index(force=True)
    results = mitre_index.query_by_port(port)

    technique_ids = [r["technique_id"] for r in results]
    assert expected_technique in technique_ids
