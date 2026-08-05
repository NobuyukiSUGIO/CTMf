#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SQLite Database Backup Manager

Provides timestamped copies, WAL mode configuration, and generation management
"""

import glob
import os
import shutil
import sqlite3
from datetime import datetime
from typing import List, Optional


class BackupManager:
    """SQLite database backup management class

    Args:
        db_path: Path to the SQLite database to back up
        backup_dir: Backup save directory
        max_generations: Number of generations to retain (default: 7)
    """

    def __init__(
        self,
        db_path: str,
        backup_dir: Optional[str] = None,
        max_generations: int = 7,
    ):
        self.db_path = db_path
        self.backup_dir = backup_dir or os.path.join(
            os.path.dirname(db_path), "backups"
        )
        self.max_generations = max_generations

        os.makedirs(self.backup_dir, exist_ok=True)

    def enable_wal_mode(self) -> bool:
        """Enable WAL mode (allows concurrent read and write operations)

        Returns:
            True if WAL mode was enabled successfully
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("PRAGMA journal_mode=WAL")
            return True
        except sqlite3.Error:
            return False

    def create_backup(self) -> Optional[str]:
        """Create a timestamped backup

        Returns:
            Path to the backup file. None if failed.
        """
        if not os.path.exists(self.db_path):
            return None

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        db_name = os.path.splitext(os.path.basename(self.db_path))[0]
        backup_filename = f"{db_name}_backup_{timestamp}.db"
        backup_path = os.path.join(self.backup_dir, backup_filename)

        try:
            # Use SQLite online backup API (ensures consistency)
            with sqlite3.connect(self.db_path) as src_conn:
                with sqlite3.connect(backup_path) as dst_conn:
                    src_conn.backup(dst_conn)
            return backup_path
        except sqlite3.Error:
            # Fallback: file copy
            try:
                shutil.copy2(self.db_path, backup_path)
                return backup_path
            except OSError:
                return None

    def cleanup_old_backups(self) -> List[str]:
        """Delete old backups based on generation management

        Returns:
            List of deleted file paths
        """
        db_name = os.path.splitext(os.path.basename(self.db_path))[0]
        pattern = os.path.join(self.backup_dir, f"{db_name}_backup_*.db")
        backups = sorted(glob.glob(pattern), reverse=True)

        deleted = []
        for old_backup in backups[self.max_generations :]:
            try:
                os.remove(old_backup)
                deleted.append(old_backup)
            except OSError:
                pass
        return deleted

    def list_backups(self) -> List[dict]:
        """Get a list of available backups

        Returns:
            List of backup information
        """
        db_name = os.path.splitext(os.path.basename(self.db_path))[0]
        pattern = os.path.join(self.backup_dir, f"{db_name}_backup_*.db")
        backups = sorted(glob.glob(pattern), reverse=True)

        result = []
        for backup_path in backups:
            stat = os.stat(backup_path)
            result.append(
                {
                    "path": backup_path,
                    "filename": os.path.basename(backup_path),
                    "size_bytes": stat.st_size,
                    "created_at": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                }
            )
        return result

    def run_backup_cycle(self) -> dict:
        """Execute backup creation + generation management in one cycle

        Returns:
            Execution result dictionary
        """
        backup_path = self.create_backup()
        deleted = self.cleanup_old_backups()
        return {
            "backup_path": backup_path,
            "deleted_count": len(deleted),
            "deleted_files": deleted,
            "timestamp": datetime.now().isoformat(),
        }
