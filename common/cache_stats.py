#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cache Statistics Module

Records and analyzes cache hit rates and performance metrics.
"""

import json
import os
import threading
from datetime import datetime
from typing import Dict, Optional


class CacheStats:
    """Class for recording and managing cache statistics (thread-safe)"""

    def __init__(self, stats_file: str = None):
        """
        Args:
            stats_file: Path to the JSON file for saving statistics
        """
        self.hits = 0
        self.misses = 0
        self.total_response_time_ms = 0.0
        self.request_count = 0

        # Per-category statistics (CVE, MITRE ATT&CK, etc.)
        self.category_stats = {}

        # Lock for thread safety
        self.lock = threading.Lock()

        # Path to the statistics file
        self.stats_file = stats_file

        # Load existing statistics from file
        if self.stats_file and os.path.exists(self.stats_file):
            self._load_from_file()

    def record_hit(self, category: str = "default", response_time_ms: float = 0.0):
        """
        Record a cache hit

        Args:
            category: Category name (e.g., "cve", "mitre", "recent_cves")
            response_time_ms: Response time (milliseconds)
        """
        with self.lock:
            self.hits += 1
            self.request_count += 1
            self.total_response_time_ms += response_time_ms

            # Per-category statistics
            if category not in self.category_stats:
                self.category_stats[category] = {
                    "hits": 0,
                    "misses": 0,
                    "total_response_time_ms": 0.0,
                }

            self.category_stats[category]["hits"] += 1
            self.category_stats[category]["total_response_time_ms"] += response_time_ms

    def record_miss(self, category: str = "default", response_time_ms: float = 0.0):
        """
        Record a cache miss

        Args:
            category: Category name (e.g., "cve", "mitre", "recent_cves")
            response_time_ms: Response time (milliseconds)
        """
        with self.lock:
            self.misses += 1
            self.request_count += 1
            self.total_response_time_ms += response_time_ms

            # Per-category statistics
            if category not in self.category_stats:
                self.category_stats[category] = {
                    "hits": 0,
                    "misses": 0,
                    "total_response_time_ms": 0.0,
                }

            self.category_stats[category]["misses"] += 1
            self.category_stats[category]["total_response_time_ms"] += response_time_ms

    def _get_hit_rate_unlocked(self) -> float:
        """Get the overall cache hit rate (no lock, internal use)"""
        total = self.hits + self.misses
        return self.hits / total if total > 0 else 0.0

    def _get_category_hit_rate_unlocked(self, category: str) -> float:
        """Get the hit rate for a specific category (no lock, internal use)"""
        if category not in self.category_stats:
            return 0.0
        stats = self.category_stats[category]
        total = stats["hits"] + stats["misses"]
        return stats["hits"] / total if total > 0 else 0.0

    def _get_average_response_time_unlocked(self) -> float:
        """Get the average response time (no lock, internal use)"""
        return (
            self.total_response_time_ms / self.request_count
            if self.request_count > 0
            else 0.0
        )

    def get_hit_rate(self) -> float:
        """
        Get the overall cache hit rate

        Returns:
            Hit rate (0.0 to 1.0)
        """
        with self.lock:
            return self._get_hit_rate_unlocked()

    def get_category_hit_rate(self, category: str) -> float:
        """
        Get the hit rate for a specific category

        Args:
            category: Category name

        Returns:
            Hit rate (0.0 to 1.0)
        """
        with self.lock:
            return self._get_category_hit_rate_unlocked(category)

    def get_average_response_time(self) -> float:
        """
        Get the average response time (milliseconds)

        Returns:
            Average response time
        """
        with self.lock:
            return self._get_average_response_time_unlocked()

    def get_statistics(self) -> Dict:
        """
        Get statistics

        Returns:
            Dictionary of statistics
        """
        with self.lock:
            return {
                "overall": {
                    "hits": self.hits,
                    "misses": self.misses,
                    "total_requests": self.request_count,
                    "hit_rate": round(self._get_hit_rate_unlocked() * 100, 2),
                    "average_response_time_ms": round(
                        self._get_average_response_time_unlocked(), 2
                    ),
                },
                "categories": {
                    category: {
                        "hits": stats["hits"],
                        "misses": stats["misses"],
                        "total_requests": stats["hits"] + stats["misses"],
                        "hit_rate": round(
                            self._get_category_hit_rate_unlocked(category) * 100, 2
                        ),
                        "average_response_time_ms": round(
                            (
                                stats["total_response_time_ms"]
                                / (stats["hits"] + stats["misses"])
                                if (stats["hits"] + stats["misses"]) > 0
                                else 0.0
                            ),
                            2,
                        ),
                    }
                    for category, stats in self.category_stats.items()
                },
                "timestamp": datetime.now().isoformat(),
            }

    def reset(self):
        """Reset statistics"""
        with self.lock:
            self.hits = 0
            self.misses = 0
            self.total_response_time_ms = 0.0
            self.request_count = 0
            self.category_stats = {}

    def save_to_file(self):
        """Save statistics to file"""
        if not self.stats_file:
            return

        try:
            os.makedirs(os.path.dirname(self.stats_file), exist_ok=True)

            stats = self.get_statistics()

            with open(self.stats_file, "w", encoding="utf-8") as f:
                json.dump(stats, f, ensure_ascii=False, indent=2)

        except Exception as e:
            print(f"Error saving cache statistics: {e}")

    def _load_from_file(self):
        """Load statistics from file"""
        try:
            with open(self.stats_file, "r", encoding="utf-8") as f:
                data = json.load(f)

            overall = data.get("overall", {})
            self.hits = overall.get("hits", 0)
            self.misses = overall.get("misses", 0)
            self.request_count = overall.get("total_requests", 0)
            # Reconstruct total_response_time_ms from average_response_time_ms
            avg_time = overall.get("average_response_time_ms", 0.0)
            self.total_response_time_ms = avg_time * self.request_count

            # Restore per-category statistics
            categories = data.get("categories", {})
            for category, cat_stats in categories.items():
                hits = cat_stats.get("hits", 0)
                misses = cat_stats.get("misses", 0)
                total_requests = cat_stats.get("total_requests", 0)
                avg_time = cat_stats.get("average_response_time_ms", 0.0)
                total_response_time = avg_time * total_requests

                self.category_stats[category] = {
                    "hits": hits,
                    "misses": misses,
                    "total_response_time_ms": total_response_time,
                }

        except Exception as e:
            print(f"Error loading cache statistics: {e}")


# ========================================
# Global Instance (Singleton)
# ========================================

_global_cache_stats: Optional[CacheStats] = None


def get_global_cache_stats(stats_file: str = None) -> CacheStats:
    """
    Get the global cache statistics instance (singleton pattern)

    Args:
        stats_file: Path to the JSON file for saving statistics

    Returns:
        CacheStats instance
    """
    global _global_cache_stats

    if _global_cache_stats is None:
        _global_cache_stats = CacheStats(stats_file=stats_file)

    return _global_cache_stats


if __name__ == "__main__":
    # For testing
    import time

    stats = CacheStats()

    # Record test data
    print("Testing cache statistics...")

    # CVE related
    stats.record_hit(category="cve", response_time_ms=50.0)
    stats.record_hit(category="cve", response_time_ms=45.0)
    stats.record_miss(category="cve", response_time_ms=500.0)

    # MITRE ATT&CK related
    stats.record_hit(category="mitre", response_time_ms=30.0)
    stats.record_miss(category="mitre", response_time_ms=300.0)

    # Recent CVEs related
    stats.record_hit(category="recent_cves", response_time_ms=40.0)

    # Display statistics
    stats_data = stats.get_statistics()
    print(json.dumps(stats_data, ensure_ascii=False, indent=2))

    print(f"\nOverall hit rate: {stats.get_hit_rate() * 100:.2f}%")
    print(f"CVE hit rate: {stats.get_category_hit_rate('cve') * 100:.2f}%")
    print(f"MITRE ATT&CK hit rate: {stats.get_category_hit_rate('mitre') * 100:.2f}%")
