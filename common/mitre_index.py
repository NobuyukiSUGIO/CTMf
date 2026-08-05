#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MITRE ATT&CK Indexing Module

Indexes MITRE ATT&CK STIX 2.1 data (49MB) into a SQLite database
and provides high-speed full-text search (FTS5).
"""

import hashlib
import json
import os
import sqlite3
from datetime import datetime
from typing import Dict, List, Optional


class MitreAttackIndex:
    """Class that manages indexing and searching of MITRE ATT&CK data"""

    def __init__(self, stix_file_path: str, db_path: str = None):
        """
        Args:
            stix_file_path: Path to the MITRE ATT&CK STIX 2.1 file
            db_path: Path to the SQLite database (default: same directory as the STIX file)
        """
        self.stix_file_path = stix_file_path

        if db_path is None:
            # Default: place in the same directory as the STIX file
            base_dir = os.path.dirname(stix_file_path)
            self.db_path = os.path.join(base_dir, "mitre_attack_index.db")
        else:
            self.db_path = db_path

        self.conn: Optional[sqlite3.Connection] = None

    def connect(self):
        """Connect to the database"""
        if self.conn is None:
            self.conn = sqlite3.connect(self.db_path)
            self.conn.row_factory = sqlite3.Row

    def close(self):
        """Close the database connection"""
        if self.conn:
            self.conn.close()
            self.conn = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def _get_stix_hash(self) -> str:
        """Calculate the SHA256 hash of the STIX file"""
        with open(self.stix_file_path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def is_index_valid(self) -> bool:
        """Check if the index is valid (compare with the STIX file hash)"""
        if not os.path.exists(self.db_path):
            return False

        try:
            self.connect()
            cursor = self.conn.cursor()

            # Retrieve hash from the metadata table
            cursor.execute("SELECT stix_hash FROM metadata WHERE id = 1")
            row = cursor.fetchone()

            if not row:
                return False

            stored_hash = row[0]
            current_hash = self._get_stix_hash()

            return stored_hash == current_hash
        except Exception:
            return False

    def build_index(self, force: bool = False) -> Dict:
        """
        Build the index

        Args:
            force: If True, forcefully rebuild the existing index

        Returns:
            Statistics of the build result
        """
        if not force and self.is_index_valid():
            return {
                "status": "already_valid",
                "message": "Index is already up to date",
            }

        print(
            f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] MITRE ATT&CK index build started..."
        )

        # Load STIX data
        with open(self.stix_file_path, "r", encoding="utf-8") as f:
            stix_data = json.load(f)

        stix_hash = self._get_stix_hash()

        self.connect()
        cursor = self.conn.cursor()

        # Drop existing tables
        cursor.execute("DROP TABLE IF EXISTS techniques")
        cursor.execute("DROP TABLE IF EXISTS metadata")

        # Create FTS5 virtual table (for full-text search)
        cursor.execute("""
            CREATE VIRTUAL TABLE techniques USING fts5(
                technique_id,
                name,
                description,
                ports,
                tactics,
                external_id
            )
        """)

        # Create metadata table
        cursor.execute("""
            CREATE TABLE metadata (
                id INTEGER PRIMARY KEY,
                stix_hash TEXT NOT NULL,
                indexed_at TEXT NOT NULL,
                technique_count INTEGER NOT NULL
            )
        """)

        # Build index data
        technique_count = 0

        for obj in stix_data.get("objects", []):
            if obj.get("type") == "attack-pattern":
                # Get Technique ID and name
                ext_refs = obj.get("external_references", [])
                external_id = None
                for ref in ext_refs:
                    if ref.get("source_name") == "mitre-attack":
                        external_id = ref.get("external_id")
                        break

                if not external_id:
                    continue

                name = obj.get("name", "")
                description = obj.get("description", "")

                # Get Tactics
                kill_chain_phases = obj.get("kill_chain_phases", [])
                tactics = ", ".join(
                    [phase.get("phase_name", "") for phase in kill_chain_phases]
                )

                # Search for port number references (keyword-based)
                ports = self._extract_ports_from_description(description, name)

                # Insert into FTS5 table
                cursor.execute(
                    """
                    INSERT INTO techniques (technique_id, name, description, ports, tactics, external_id)
                    VALUES (?, ?, ?, ?, ?, ?)
                """,
                    (external_id, name, description, ports, tactics, external_id),
                )

                technique_count += 1

        # Save metadata
        cursor.execute(
            """
            INSERT INTO metadata (id, stix_hash, indexed_at, technique_count)
            VALUES (1, ?, ?, ?)
        """,
            (stix_hash, datetime.now().isoformat(), technique_count),
        )

        self.conn.commit()

        print(
            f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] MITRE ATT&CK index build completed: {technique_count} attack techniques"
        )

        return {
            "status": "built",
            "message": f"Index built ({technique_count} attack techniques)",
            "technique_count": technique_count,
            "indexed_at": datetime.now().isoformat(),
            "db_path": self.db_path,
        }

    def _extract_ports_from_description(self, description: str, name: str) -> str:
        """Extract port number references from the description and name"""
        description_lower = description.lower()
        name_lower = name.lower()

        # Common service name to port number mapping
        service_port_map = {
            "ftp": "21",
            "ssh": "22",
            "telnet": "23",
            "smtp": "25",
            "dns": "53",
            "http": "80",
            "pop3": "110",
            "msrpc": "135",
            "netbios": "139",
            "imap": "143",
            "https": "443",
            "smb": "445",
            "microsoft-ds": "445",
            "mssql": "1433",
            "oracle": "1521",
            "mysql": "3306",
            "rdp": "3389",
            "postgresql": "5432",
            "vnc": "5900",
            "redis": "6379",
            "mongodb": "27017",
        }

        found_ports = []
        for service, port in service_port_map.items():
            if service in description_lower or service in name_lower:
                found_ports.append(port)

        # Return port numbers as comma-separated without duplicates
        return ", ".join(sorted(set(found_ports)))

    def query_by_port(self, port_number: str) -> List[Dict]:
        """
        Fast search for attack techniques related to a port number

        Args:
            port_number: Port number (e.g., "445")

        Returns:
            List of attack techniques (technique_id, name)
        """
        self.connect()
        cursor = self.conn.cursor()

        # Use FTS5 full-text search
        # Search for records containing the port number in the ports column
        cursor.execute(
            """
            SELECT technique_id, name
            FROM techniques
            WHERE ports MATCH ?
        """,
            (port_number,),
        )

        results = []
        for row in cursor.fetchall():
            results.append(
                {
                    "technique_id": row["technique_id"],
                    "name": row["name"],
                }
            )

        return results

    def query_by_keyword(self, keyword: str) -> List[Dict]:
        """
        Search for attack techniques by keyword

        Args:
            keyword: Search keyword (e.g., "lateral movement")

        Returns:
            List of attack techniques (technique_id, name, description)
        """
        self.connect()
        cursor = self.conn.cursor()

        # Use FTS5 full-text search
        cursor.execute(
            """
            SELECT technique_id, name, description
            FROM techniques
            WHERE techniques MATCH ?
            LIMIT 20
        """,
            (keyword,),
        )

        results = []
        for row in cursor.fetchall():
            results.append(
                {
                    "technique_id": row["technique_id"],
                    "name": row["name"],
                    "description": row["description"][:200] + "...",
                }
            )

        return results

    def get_statistics(self) -> Dict:
        """Get index statistics"""
        self.connect()
        cursor = self.conn.cursor()

        cursor.execute("SELECT * FROM metadata WHERE id = 1")
        row = cursor.fetchone()

        if not row:
            return {"error": "Metadata not found"}

        return {
            "stix_hash": row["stix_hash"][:16] + "...",
            "indexed_at": row["indexed_at"],
            "technique_count": row["technique_count"],
            "db_path": self.db_path,
            "db_size_mb": round(os.path.getsize(self.db_path) / 1024 / 1024, 2),
        }


# ========================================
# Utility Functions
# ========================================


def ensure_index(stix_file_path: str, db_path: str = None, force: bool = False) -> Dict:
    """
    Automatically build the index if it does not exist or is outdated

    Args:
        stix_file_path: Path to the MITRE ATT&CK STIX 2.1 file
        db_path: Path to the SQLite database
        force: Force rebuild

    Returns:
        Statistics of the build result
    """
    with MitreAttackIndex(stix_file_path, db_path) as index:
        if force or not index.is_index_valid():
            return index.build_index(force=True)
        else:
            return {
                "status": "already_valid",
                "message": "Index is already up to date",
            }


if __name__ == "__main__":
    # For testing
    import sys

    if len(sys.argv) < 2:
        print("Usage: python mitre_index.py <STIX_FILE_PATH> [--force]")
        sys.exit(1)

    stix_path = sys.argv[1]
    force_rebuild = "--force" in sys.argv

    result = ensure_index(stix_path, force=force_rebuild)
    print(json.dumps(result, ensure_ascii=False, indent=2))

    # Display statistics
    with MitreAttackIndex(stix_path) as index:
        stats = index.get_statistics()
        print("\nStatistics:")
        print(json.dumps(stats, ensure_ascii=False, indent=2))

        # Test search
        print("\nTest search (port 445):")
        results = index.query_by_port("445")
        for result in results:
            print(f"  - {result['technique_id']}: {result['name']}")
