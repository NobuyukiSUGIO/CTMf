"""
Unit tests for common/cache_stats.py

Tests for cache statistics functionality:
- Recording hits/misses
- Calculating hit rate
- Per-category statistics
- Response time measurement
- Statistics persistence
"""

import json
import os
import time

import pytest

from common.cache_stats import CacheStats, get_global_cache_stats


class TestCacheStatsBasics:
    """Tests for basic statistics functionality"""

    def test_initialization(self):
        """CacheStats is initialized correctly"""
        stats = CacheStats()

        assert stats.hits == 0
        assert stats.misses == 0
        assert stats.get_hit_rate() == 0.0

    def test_record_hit(self):
        """Hits are recorded correctly"""
        stats = CacheStats()
        stats.record_hit(category="test", response_time_ms=10.5)

        assert stats.hits == 1
        assert stats.misses == 0

    def test_record_miss(self):
        """Misses are recorded correctly"""
        stats = CacheStats()
        stats.record_miss(category="test", response_time_ms=50.5)

        assert stats.hits == 0
        assert stats.misses == 1

    def test_multiple_hits(self):
        """Multiple hits are recorded correctly"""
        stats = CacheStats()

        stats.record_hit(category="test", response_time_ms=10)
        stats.record_hit(category="test", response_time_ms=20)
        stats.record_hit(category="test", response_time_ms=30)

        assert stats.hits == 3
        assert stats.misses == 0

    def test_multiple_misses(self):
        """Multiple misses are recorded correctly"""
        stats = CacheStats()

        stats.record_miss(category="test", response_time_ms=100)
        stats.record_miss(category="test", response_time_ms=200)

        assert stats.hits == 0
        assert stats.misses == 2

    def test_mixed_hits_and_misses(self):
        """Mixed hits and misses are recorded correctly"""
        stats = CacheStats()

        stats.record_hit(category="test", response_time_ms=10)
        stats.record_miss(category="test", response_time_ms=50)
        stats.record_hit(category="test", response_time_ms=15)
        stats.record_miss(category="test", response_time_ms=60)

        assert stats.hits == 2
        assert stats.misses == 2


class TestHitRate:
    """Tests for hit rate calculation (get_hit_rate returns a decimal from 0.0 to 1.0)"""

    def test_hit_rate_zero_requests(self):
        """Hit rate is 0.0 when there are 0 requests"""
        stats = CacheStats()
        assert stats.get_hit_rate() == 0.0

    def test_hit_rate_all_hits(self):
        """Hit rate is 1.0 when all requests are hits"""
        stats = CacheStats()

        stats.record_hit(category="test", response_time_ms=10)
        stats.record_hit(category="test", response_time_ms=10)
        stats.record_hit(category="test", response_time_ms=10)

        assert stats.get_hit_rate() == 1.0

    def test_hit_rate_all_misses(self):
        """Hit rate is 0.0 when all requests are misses"""
        stats = CacheStats()

        stats.record_miss(category="test", response_time_ms=50)
        stats.record_miss(category="test", response_time_ms=50)

        assert stats.get_hit_rate() == 0.0

    def test_hit_rate_50_percent(self):
        """Hit rate is 0.5 (50%)"""
        stats = CacheStats()

        stats.record_hit(category="test", response_time_ms=10)
        stats.record_miss(category="test", response_time_ms=50)

        assert stats.get_hit_rate() == 0.5

    def test_hit_rate_75_percent(self):
        """Hit rate is 0.75 (75%)"""
        stats = CacheStats()

        stats.record_hit(category="test", response_time_ms=10)
        stats.record_hit(category="test", response_time_ms=10)
        stats.record_hit(category="test", response_time_ms=10)
        stats.record_miss(category="test", response_time_ms=50)

        assert stats.get_hit_rate() == 0.75


class TestCategoryStatistics:
    """Tests for per-category statistics (hit_rate in get_statistics is shown as a percentage)"""

    def test_category_stats_single_category(self):
        """Statistics for a single category are recorded correctly"""
        stats = CacheStats()

        stats.record_hit(category="cve", response_time_ms=10)
        stats.record_hit(category="cve", response_time_ms=20)
        stats.record_miss(category="cve", response_time_ms=100)

        category_stats = stats.get_statistics()["categories"]["cve"]

        assert category_stats["hits"] == 2
        assert category_stats["misses"] == 1
        assert category_stats["hit_rate"] == pytest.approx(66.67, abs=0.1)

    def test_category_stats_multiple_categories(self):
        """Statistics for multiple categories are recorded correctly"""
        stats = CacheStats()

        stats.record_hit(category="cve", response_time_ms=10)
        stats.record_miss(category="cve", response_time_ms=50)

        stats.record_hit(category="mitre", response_time_ms=5)
        stats.record_hit(category="mitre", response_time_ms=5)
        stats.record_hit(category="mitre", response_time_ms=5)

        category_stats = stats.get_statistics()["categories"]

        # CVE category: 50% hit rate
        assert category_stats["cve"]["hits"] == 1
        assert category_stats["cve"]["misses"] == 1
        assert category_stats["cve"]["hit_rate"] == 50.0

        # MITRE category: 100% hit rate
        assert category_stats["mitre"]["hits"] == 3
        assert category_stats["mitre"]["misses"] == 0
        assert category_stats["mitre"]["hit_rate"] == 100.0

    def test_category_stats_new_category(self):
        """A new category is automatically created"""
        stats = CacheStats()

        stats.record_hit(category="new_category", response_time_ms=10)

        category_stats = stats.get_statistics()["categories"]

        assert "new_category" in category_stats
        assert category_stats["new_category"]["hits"] == 1


class TestResponseTime:
    """Tests for response time measurement"""

    def test_response_time_recorded(self):
        """Response time is recorded"""
        stats = CacheStats()

        stats.record_hit(category="test", response_time_ms=15.5)
        stats.record_hit(category="test", response_time_ms=20.5)

        all_stats = stats.get_statistics()

        # Average response time is recorded
        assert "average_response_time_ms" in all_stats["overall"]

    def test_average_response_time_calculation(self):
        """Average response time is calculated correctly"""
        stats = CacheStats()

        stats.record_hit(category="test", response_time_ms=10)
        stats.record_hit(category="test", response_time_ms=20)
        stats.record_hit(category="test", response_time_ms=30)

        all_stats = stats.get_statistics()

        # Average: (10 + 20 + 30) / 3 = 20
        assert all_stats["overall"]["average_response_time_ms"] == 20.0

    def test_category_average_response_time(self):
        """Per-category average response time is calculated correctly"""
        stats = CacheStats()

        stats.record_hit(category="cve", response_time_ms=100)
        stats.record_hit(category="cve", response_time_ms=200)

        stats.record_hit(category="mitre", response_time_ms=10)
        stats.record_hit(category="mitre", response_time_ms=20)

        category_stats = stats.get_statistics()["categories"]

        # CVE: average 150ms
        assert category_stats["cve"]["average_response_time_ms"] == 150.0

        # MITRE: average 15ms
        assert category_stats["mitre"]["average_response_time_ms"] == 15.0


class TestPersistence:
    """Tests for statistics persistence"""

    def test_save_to_file(self, temp_dir):
        """Statistics are saved to a file"""
        stats_file = os.path.join(temp_dir, "stats", "cache_stats.json")
        stats = CacheStats(stats_file=stats_file)

        stats.record_hit(category="test", response_time_ms=10)
        stats.record_miss(category="test", response_time_ms=50)

        stats.save_to_file()

        # File exists
        assert os.path.exists(stats_file)

        # Verify file contents (saved in get_statistics format)
        with open(stats_file, "r") as f:
            data = json.load(f)

        assert data["overall"]["hits"] == 1
        assert data["overall"]["misses"] == 1

    def test_load_from_file(self, temp_dir):
        """Statistics are loaded from a file"""
        stats_file = os.path.join(temp_dir, "cache_stats.json")

        # Save data in get_statistics() format
        data = {
            "overall": {
                "hits": 10,
                "misses": 5,
                "total_requests": 15,
                "hit_rate": 66.67,
                "average_response_time_ms": 30.0,
            },
            "categories": {
                "test": {
                    "hits": 10,
                    "misses": 5,
                    "total_requests": 15,
                    "hit_rate": 66.67,
                    "average_response_time_ms": 30.0,
                }
            },
        }
        with open(stats_file, "w") as f:
            json.dump(data, f)

        # Load from file
        stats = CacheStats(stats_file=stats_file)

        assert stats.hits == 10
        assert stats.misses == 5
        assert stats.get_hit_rate() == pytest.approx(0.6667, abs=0.01)

    def test_persistence_across_instances(self, temp_dir):
        """Statistics are persisted across instances"""
        stats_file = os.path.join(temp_dir, "cache_stats.json")

        # Instance 1: record statistics and save
        stats1 = CacheStats(stats_file=stats_file)
        stats1.record_hit(category="test", response_time_ms=10)
        stats1.save_to_file()

        # Instance 2: load from the same file
        stats2 = CacheStats(stats_file=stats_file)

        assert stats2.hits == 1
        assert stats2.get_hit_rate() == 1.0


class TestThreadSafety:
    """Tests for thread safety"""

    def test_concurrent_record_hit(self):
        """Concurrent hit recording is processed correctly"""
        import threading

        stats = CacheStats()

        def record_hits():
            for _ in range(100):
                stats.record_hit(category="test", response_time_ms=10)

        # Run concurrently with 2 threads
        thread1 = threading.Thread(target=record_hits)
        thread2 = threading.Thread(target=record_hits)

        thread1.start()
        thread2.start()

        thread1.join()
        thread2.join()

        # 200 hits are recorded
        assert stats.hits == 200


class TestGetStatistics:
    """Tests for the get_statistics function"""

    def test_get_statistics_structure(self):
        """Statistics data structure is correct"""
        stats = CacheStats()

        stats.record_hit(category="test", response_time_ms=10)
        stats.record_miss(category="test", response_time_ms=50)

        all_stats = stats.get_statistics()

        # Overall statistics
        assert "overall" in all_stats
        assert "hits" in all_stats["overall"]
        assert "misses" in all_stats["overall"]
        assert "hit_rate" in all_stats["overall"]
        assert "average_response_time_ms" in all_stats["overall"]

        # Per-category statistics
        assert "categories" in all_stats
        assert "test" in all_stats["categories"]

    def test_get_statistics_values(self):
        """Statistics values are calculated correctly"""
        stats = CacheStats()

        stats.record_hit(category="test", response_time_ms=10)
        stats.record_hit(category="test", response_time_ms=20)
        stats.record_miss(category="test", response_time_ms=100)

        all_stats = stats.get_statistics()

        # Overall statistics values (hit_rate is shown as a percentage)
        assert all_stats["overall"]["hits"] == 2
        assert all_stats["overall"]["misses"] == 1
        assert all_stats["overall"]["hit_rate"] == pytest.approx(66.67, abs=0.1)


class TestGlobalCacheStats:
    """Tests for global cache statistics"""

    def test_get_global_cache_stats_singleton(self):
        """get_global_cache_stats returns a singleton"""
        stats1 = get_global_cache_stats()
        stats2 = get_global_cache_stats()

        assert stats1 is stats2

    def test_global_cache_stats_persists(self):
        """Global statistics are persisted"""
        stats = get_global_cache_stats()

        # Initial state
        initial_hits = stats.hits

        # Record a hit
        stats.record_hit(category="test", response_time_ms=10)

        # Retrieve from another location
        stats2 = get_global_cache_stats()

        assert stats2.hits == initial_hits + 1


@pytest.mark.parametrize(
    "hits,misses,expected_rate",
    [
        (0, 0, 0.0),
        (10, 0, 1.0),
        (0, 10, 0.0),
        (5, 5, 0.5),
        (7, 3, 0.7),
        (1, 9, 0.1),
    ],
)
def test_hit_rate_matrix(hits, misses, expected_rate):
    """Parameterized test for hit rate (get_hit_rate returns 0.0 to 1.0)"""
    stats = CacheStats()

    for _ in range(hits):
        stats.record_hit(category="test", response_time_ms=10)
    for _ in range(misses):
        stats.record_miss(category="test", response_time_ms=50)

    assert stats.get_hit_rate() == expected_rate
