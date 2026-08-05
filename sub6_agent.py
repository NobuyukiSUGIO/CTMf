#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SA6 (Threat Intelligence Integration Agent)

Specialized agent that integrates with external threat databases (NVD/MITRE ATT&CK) to provide threat intelligence.
Port: 9005
"""

import asyncio
import json
import os

# Import common utilities
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta

import boto3
import requests
from cachetools import TTLCache
from strands import Agent, tool
from strands.models import BedrockModel
from strands.multiagent.a2a import A2AServer

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
# Import common constants
from strands_tools.a2a_client import A2AClientToolProvider

import common.async_compat  # noqa: F401 — unified nest_asyncio application
from common.a2a_utils import send_to_agent_sync
from common.audit_logger import log_agent_communication
from common.cache_stats import get_global_cache_stats
from common.circuit_breaker import CircuitBreaker
from common.constants import (
    A2A_TIMEOUT,
    BEDROCK_CONNECT_TIMEOUT,
    BEDROCK_MAX_TOKENS,
    BEDROCK_MODEL_ID,
    BEDROCK_READ_TIMEOUT,
    BEDROCK_REGION,
    SB3_AGENT_URL,
    SB8_AGENT_URL,
)
from common.logging_config import log_console
from common.mitre_index import MitreAttackIndex, ensure_index
from common.retry import retry_with_backoff
from common.zt_middleware import zt_check, zt_log

# AWS Bedrock session and model configuration
session = boto3.Session(region_name=BEDROCK_REGION)

model = BedrockModel(
    model_id=BEDROCK_MODEL_ID,
    boto_session=session,
    max_tokens=BEDROCK_MAX_TOKENS,
)

# Communication with SA3/SA8 (automatic forwarding of threat intelligence results)
sb3_circuit_breaker = CircuitBreaker(
    service_name="sb3_agent", failure_threshold=5, recovery_timeout=60.0
)
sb8_circuit_breaker = CircuitBreaker(
    service_name="sb8_agent", failure_threshold=5, recovery_timeout=60.0
)
sb3_provider = A2AClientToolProvider(
    known_agent_urls=[SB3_AGENT_URL], timeout=A2A_TIMEOUT
)
sb8_provider = A2AClientToolProvider(
    known_agent_urls=[SB8_AGENT_URL], timeout=A2A_TIMEOUT
)


def send_to_sb3_sync(report: str) -> dict:
    """Send threat intelligence results to SA3."""
    return send_to_agent_sync(
        report,
        target_agent_url=SB3_AGENT_URL,
        target_agent_name="sb3_agent",
        agent_name="sb6_agent",
        provider=sb3_provider,
        circuit_breaker=sb3_circuit_breaker,
        sender_agent_id="SA6",
    )


def send_to_sb8_sync(report: str) -> dict:
    """Send threat intelligence results to SA8 (for cross-validation)."""
    return send_to_agent_sync(
        report,
        target_agent_url=SB8_AGENT_URL,
        target_agent_name="sb8_agent",
        agent_name="sb6_agent",
        provider=sb8_provider,
        circuit_breaker=sb8_circuit_breaker,
        sender_agent_id="SA6",
    )


# Load configuration file
CONFIG_PATH = os.path.join(
    os.path.dirname(__file__), "threat_intelligence", "config.json"
)
try:
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        CONFIG = json.load(f)
except FileNotFoundError:
    log_console("sb6_agent", "ERROR", f"Configuration file not found: {CONFIG_PATH}")
    log_console("sb6_agent", "INFO", "Starting with default settings.")
    CONFIG = {
        "nvd_api": {
            "base_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
            "api_key_env_var": "NVD_API_KEY",
            "timeout_seconds": 30,
            "max_retries": 3,
        },
        "mitre_attack": {
            "stix_file_path": "threat_intelligence/attack_data/enterprise-attack.json",
            "port_mapping_file": "threat_intelligence/port_to_attack_mapping.json",
        },
        "cache": {
            "cache_dir": "threat_intelligence/cache",
            "cve_cache_dir": "threat_intelligence/cache/cve",
            "cve_ttl_days": 7,
            "recent_cves_cache_file": "threat_intelligence/cache/recent_cves.json",
        },
    }
except json.JSONDecodeError as e:
    log_console(
        "sb6_agent",
        "ERROR",
        f"Invalid JSON format in configuration file: {CONFIG_PATH} - {e}",
    )
    raise SystemExit(f"SA6 startup failed: invalid configuration file - {e}")

# NVD API configuration
NVD_API_BASE_URL = CONFIG["nvd_api"]["base_url"]
NVD_API_KEY = os.getenv(CONFIG["nvd_api"]["api_key_env_var"], None)
NVD_TIMEOUT = CONFIG["nvd_api"]["timeout_seconds"]
NVD_MAX_RETRIES = CONFIG["nvd_api"]["max_retries"]

# MITRE ATT&CK configuration
STIX_FILE_PATH = os.path.join(
    os.path.dirname(__file__), CONFIG["mitre_attack"]["stix_file_path"]
)
PORT_MAPPING_FILE = os.path.join(
    os.path.dirname(__file__), CONFIG["mitre_attack"]["port_mapping_file"]
)

# Cache configuration
CACHE_DIR = os.path.join(os.path.dirname(__file__), CONFIG["cache"]["cache_dir"])
CVE_CACHE_DIR = os.path.join(
    os.path.dirname(__file__), CONFIG["cache"]["cve_cache_dir"]
)
CVE_TTL_DAYS = CONFIG["cache"]["cve_ttl_days"]
RECENT_CVES_CACHE_FILE = os.path.join(
    os.path.dirname(__file__), CONFIG["cache"]["recent_cves_cache_file"]
)
RECENT_CVES_TTL_DAYS = CONFIG["cache"]["recent_cves_ttl_days"]

# Real-time update configuration
AUTO_UPDATE_ENABLED = CONFIG.get("auto_update", {}).get("enabled", False)
AUTO_UPDATE_RECENT_CVES_INTERVAL_HOURS = CONFIG.get("auto_update", {}).get(
    "recent_cves_interval_hours", 6
)
AUTO_UPDATE_PORT_MAPPING_INTERVAL_DAYS = CONFIG.get("auto_update", {}).get(
    "port_mapping_update_interval_days", 7
)
AUTO_UPDATE_START_DELAY_SECONDS = CONFIG.get("auto_update", {}).get(
    "start_delay_seconds", 60
)

# ========================================
# Performance optimization (MITRE ATT&CK index, cache statistics)
# ========================================

# MITRE ATT&CK index (global instance, thread-safe)
MITRE_INDEX: MitreAttackIndex = None
_mitre_index_lock = threading.Lock()

# Cache statistics (global instance)
CACHE_STATS_FILE = os.path.join(
    os.path.dirname(__file__), "threat_intelligence", "cache_stats.json"
)
cache_stats = get_global_cache_stats(stats_file=CACHE_STATS_FILE)

# In-memory CVE cache (TTL: 7 days, maxsize: 1000)
_cve_memory_cache = TTLCache(maxsize=1000, ttl=CVE_TTL_DAYS * 86400)
_cve_cache_lock = threading.Lock()

# ========================================
# Cache management functions
# ========================================


def is_cache_valid(cache_file: str) -> bool:
    """Check cache validity"""
    if not os.path.exists(cache_file):
        return False

    try:
        with open(cache_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        expires_at = datetime.fromisoformat(
            data.get("expires_at", "2000-01-01T00:00:00")
        )
        return datetime.now() < expires_at
    except Exception as e:
        log_console("sb6_agent", "ERROR", f"Cache validation error: {e}")
        return False


def save_cve_to_cache(
    cve_id: str, cve_data: dict, ttl_days: int = CVE_TTL_DAYS
) -> bool:
    """Save CVE information to cache

    Returns:
        True on success, False on failure
    """
    try:
        os.makedirs(CVE_CACHE_DIR, exist_ok=True)
        cache_file = os.path.join(CVE_CACHE_DIR, f"{cve_id}.json")

        cache_data = {
            **cve_data,
            "cached_at": datetime.now().isoformat(),
            "expires_at": (datetime.now() + timedelta(days=ttl_days)).isoformat(),
        }

        with open(cache_file, "w", encoding="utf-8") as f:
            json.dump(cache_data, f, ensure_ascii=False, indent=2)

        # Also store in memory cache
        with _cve_cache_lock:
            _cve_memory_cache[cve_id] = cache_data

        log_console(
            "sb6_agent", "CACHE", f"Saved {cve_id} to cache (TTL: {ttl_days} days)"
        )
        return True
    except (OSError, TypeError, ValueError) as e:
        log_console("sb6_agent", "ERROR", f"Cache save error ({type(e).__name__}): {e}")
        return False


def load_cve_from_cache(cve_id: str) -> dict:
    """Load CVE information from cache (memory cache priority + auto-recovery + cache statistics recording)"""
    start_time = time.time()

    # Check memory cache first
    with _cve_cache_lock:
        if cve_id in _cve_memory_cache:
            response_time_ms = (time.time() - start_time) * 1000
            cache_stats.record_hit(category="cve", response_time_ms=response_time_ms)
            log_console(
                "sb6_agent",
                "CACHE",
                f"Retrieved {cve_id} from memory cache ({response_time_ms:.2f}ms)",
            )
            return _cve_memory_cache[cve_id]

    cache_file = os.path.join(CVE_CACHE_DIR, f"{cve_id}.json")

    if is_cache_valid(cache_file):
        try:
            with open(cache_file, "r", encoding="utf-8") as f:
                data = json.load(f)

            # Record cache hit
            response_time_ms = (time.time() - start_time) * 1000
            cache_stats.record_hit(category="cve", response_time_ms=response_time_ms)

            # Also store in memory cache
            with _cve_cache_lock:
                _cve_memory_cache[cve_id] = data
            log_console(
                "sb6_agent",
                "CACHE",
                f"Retrieved {cve_id} from file cache ({response_time_ms:.2f}ms)",
            )
            return data
        except json.JSONDecodeError:
            # Cache corruption detected - auto-recovery
            log_console(
                "sb6_agent",
                "WARN",
                f"Cache corruption detected: {cve_id}. Deleting and re-fetching",
            )
            try:
                os.remove(cache_file)
                log_console(
                    "sb6_agent", "RECOVERY", f"Deleted corrupted cache: {cve_id}"
                )
            except Exception as remove_error:
                log_console(
                    "sb6_agent",
                    "ERROR",
                    f"Failed to delete corrupted cache: {remove_error}",
                )

            # Record as cache miss
            response_time_ms = (time.time() - start_time) * 1000
            cache_stats.record_miss(category="cve", response_time_ms=response_time_ms)
            return None
        except Exception as e:
            log_console("sb6_agent", "ERROR", f"Cache read error: {e}")

            # Record as cache miss
            response_time_ms = (time.time() - start_time) * 1000
            cache_stats.record_miss(category="cve", response_time_ms=response_time_ms)
            return None

    # Cache does not exist or has expired
    response_time_ms = (time.time() - start_time) * 1000
    cache_stats.record_miss(category="cve", response_time_ms=response_time_ms)
    return None


# ========================================
# NVD API integration functions
# ========================================


@retry_with_backoff(
    max_retries=NVD_MAX_RETRIES,
    backoff_factor=2,
    exceptions=(requests.Timeout, requests.RequestException),
)
def fetch_cve_from_nvd(cve_id: str) -> dict:
    """Fetch CVE information from NVD API (using retry decorator)"""
    headers = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY
        log_console("sb6_agent", "API", "Using NVD API Key (relaxed rate limit)")
    else:
        log_console(
            "sb6_agent", "WARN", "NVD API Key not set (rate limit: 5 requests/30s)"
        )

    log_console("sb6_agent", "API", f"Requesting NVD API: {cve_id}")
    response = requests.get(
        NVD_API_BASE_URL, params={"cveId": cve_id}, headers=headers, timeout=NVD_TIMEOUT
    )

    if response.status_code == 200:
        data = response.json()
        log_console("sb6_agent", "API", f"NVD API response success: {cve_id}")
        return data
    elif response.status_code == 429:  # Rate limit
        log_console("sb6_agent", "WARN", "Rate limit exceeded. Waiting 30 seconds...")
        time.sleep(30)
        # Raise exception to trigger retry
        raise requests.RequestException("Rate limit exceeded")
    else:
        log_console("sb6_agent", "ERROR", f"NVD API error: HTTP {response.status_code}")
        return {"error": f"HTTP {response.status_code}"}


def parse_cve_response(cve_data: dict, cve_id: str) -> dict:
    """Extract required information from NVD API response"""
    try:
        if "error" in cve_data:
            return cve_data

        vulnerabilities = cve_data.get("vulnerabilities", [])
        if not vulnerabilities:
            return {"error": f"{cve_id} not found"}

        cve = vulnerabilities[0].get("cve", {})

        # Extract CVSS Score
        cvss_score = "N/A"
        severity = "N/A"
        metrics = cve.get("metrics", {})
        if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
            cvss_data = metrics["cvssMetricV31"][0].get("cvssData", {})
            cvss_score = cvss_data.get("baseScore", "N/A")
            severity = cvss_data.get("baseSeverity", "N/A")
        elif "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
            cvss_data = metrics["cvssMetricV2"][0].get("cvssData", {})
            cvss_score = cvss_data.get("baseScore", "N/A")
            severity = cvss_data.get("baseSeverity", "N/A")

        # Extract description
        descriptions = cve.get("descriptions", [])
        description = "No description"
        for desc in descriptions:
            if desc.get("lang") == "en":
                description = desc.get("value", "No description")[:200] + "..."
                break

        return {
            "cve_id": cve_id,
            "cvss_score": cvss_score,
            "severity": severity,
            "description": description,
            "published_date": cve.get("published", "N/A"),
        }
    except Exception as e:
        log_console("sb6_agent", "ERROR", f"CVE response parse error: {e}")
        return {"error": str(e)}


def fetch_recent_cves_from_nvd(days: int = 7, keyword: str = "") -> dict:
    """Fetch CVEs published in the last N days from NVD API"""
    headers = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    # Calculate date range
    end_date = datetime.now()
    start_date = end_date - timedelta(days=days)

    # Convert to ISO 8601 format
    pub_start_date = start_date.strftime("%Y-%m-%dT00:00:00.000")
    pub_end_date = end_date.strftime("%Y-%m-%dT23:59:59.999")

    params = {
        "pubStartDate": pub_start_date,
        "pubEndDate": pub_end_date,
    }

    if keyword:
        params["keywordSearch"] = keyword

    for attempt in range(NVD_MAX_RETRIES):
        try:
            log_console(
                "sb6_agent",
                "API",
                f"Requesting NVD API: CVEs from last {days} days (attempt {attempt+1}/{NVD_MAX_RETRIES})",
            )
            response = requests.get(
                NVD_API_BASE_URL, params=params, headers=headers, timeout=NVD_TIMEOUT
            )

            if response.status_code == 200:
                data = response.json()
                log_console(
                    "sb6_agent",
                    "API",
                    f"NVD API response success: {data.get('totalResults', 0)} CVEs",
                )
                return data
            elif response.status_code == 429:
                log_console(
                    "sb6_agent", "WARN", "Rate limit exceeded. Waiting 30 seconds..."
                )
                time.sleep(30)
                continue
            else:
                log_console(
                    "sb6_agent", "ERROR", f"NVD API error: HTTP {response.status_code}"
                )
                return {"error": f"HTTP {response.status_code}"}

        except requests.Timeout:
            log_console("sb6_agent", "ERROR", "NVD API timeout")
            if attempt < NVD_MAX_RETRIES - 1:
                wait_time = 2**attempt
                log_console("sb6_agent", "RETRY", f"Retrying in {wait_time} seconds...")
                time.sleep(wait_time)
            else:
                return {"error": "Timeout (all retries failed)"}
        except Exception as e:
            log_console("sb6_agent", "ERROR", f"NVD API connection error: {e}")
            if attempt < NVD_MAX_RETRIES - 1:
                wait_time = 2**attempt
                log_console("sb6_agent", "RETRY", f"Retrying in {wait_time} seconds...")
                time.sleep(wait_time)
            else:
                return {"error": str(e)}

    return {"error": "All retries failed"}


def parse_recent_cves_response(cve_data: dict) -> list:
    """Extract recent CVE information from NVD API response"""
    try:
        if "error" in cve_data:
            return []

        vulnerabilities = cve_data.get("vulnerabilities", [])
        results = []

        for vuln in vulnerabilities[:20]:  # Limit to 20 entries
            cve = vuln.get("cve", {})
            cve_id = cve.get("id", "N/A")

            # Extract CVSS Score
            cvss_score = "N/A"
            severity = "N/A"
            metrics = cve.get("metrics", {})
            if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
                cvss_data = metrics["cvssMetricV31"][0].get("cvssData", {})
                cvss_score = cvss_data.get("baseScore", "N/A")
                severity = cvss_data.get("baseSeverity", "N/A")
            elif "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
                cvss_data = metrics["cvssMetricV2"][0].get("cvssData", {})
                cvss_score = cvss_data.get("baseScore", "N/A")
                severity = (
                    "MEDIUM" if cvss_score != "N/A" and cvss_score >= 4.0 else "LOW"
                )

            # Extract description (condensed)
            descriptions = cve.get("descriptions", [])
            description = "No description"
            for desc in descriptions:
                if desc.get("lang") == "en":
                    description = desc.get("value", "No description")[:100] + "..."
                    break

            results.append(
                {
                    "cve_id": cve_id,
                    "cvss_score": cvss_score,
                    "severity": severity,
                    "description": description,
                    "published_date": cve.get("published", "N/A"),
                }
            )

        return results
    except Exception as e:
        log_console("sb6_agent", "ERROR", f"CVE list parse error: {e}")
        return []


# ========================================
# MITRE ATT&CK integration functions
# ========================================


def load_port_mapping() -> dict:
    """Load port number to Technique ID mapping"""
    try:
        with open(PORT_MAPPING_FILE, "r", encoding="utf-8") as f:
            mapping = json.load(f)
        # Exclude comment fields
        return {k: v for k, v in mapping.items() if not k.startswith("_")}
    except Exception as e:
        log_console("sb6_agent", "ERROR", f"Port mapping load error: {e}")
        return {}


_stix_data_cache: dict | None = None


def load_attack_stix_data() -> dict:
    """Load MITRE ATT&CK STIX 2.1 data (with memory cache)"""
    global _stix_data_cache
    if _stix_data_cache is not None:
        return _stix_data_cache
    try:
        with open(STIX_FILE_PATH, "r", encoding="utf-8") as f:
            _stix_data_cache = json.load(f)
            return _stix_data_cache
    except FileNotFoundError:
        log_console("sb6_agent", "ERROR", f"STIX data not found: {STIX_FILE_PATH}")
        return {"objects": []}
    except Exception as e:
        log_console("sb6_agent", "ERROR", f"STIX data load error: {e}")
        return {"objects": []}


def query_mitre_attack_by_port_impl(port_number: str) -> list:
    """Search MITRE ATT&CK attack techniques related to a port number (optimized: uses index)"""
    start_time = time.time()

    # Use fast search if index is available (thread-safe retrieval)
    with _mitre_index_lock:
        _index = MITRE_INDEX
    if _index:
        try:
            results = _index.query_by_port(str(port_number))
            response_time_ms = (time.time() - start_time) * 1000

            # Record as cache hit (index is equivalent to cache)
            cache_stats.record_hit(category="mitre", response_time_ms=response_time_ms)

            log_console(
                "sb6_agent",
                "INFO",
                f"Detected {len(results)} attack techniques for port {port_number} (using index, {response_time_ms:.2f}ms)",
            )
            return results
        except Exception as e:
            log_console("sb6_agent", "WARN", f"Index search error, falling back: {e}")

    # Fallback: legacy method (full data scan)
    mapping = load_port_mapping()
    port_data = mapping.get(str(port_number), None)

    if not port_data:
        log_console("sb6_agent", "INFO", f"No mapping found for port {port_number}")
        response_time_ms = (time.time() - start_time) * 1000
        cache_stats.record_miss(category="mitre", response_time_ms=response_time_ms)
        return []

    technique_ids = port_data.get("techniques", [])
    if not technique_ids:
        response_time_ms = (time.time() - start_time) * 1000
        cache_stats.record_miss(category="mitre", response_time_ms=response_time_ms)
        return []

    stix_data = load_attack_stix_data()
    results = []

    for obj in stix_data.get("objects", []):
        if obj.get("type") == "attack-pattern":
            ext_refs = obj.get("external_references", [])
            for ref in ext_refs:
                if (
                    ref.get("source_name") == "mitre-attack"
                    and ref.get("external_id") in technique_ids
                ):
                    results.append(
                        {
                            "technique_id": ref.get("external_id"),
                            "name": obj.get("name"),
                            # description removed (token limit optimization)
                        }
                    )

    response_time_ms = (time.time() - start_time) * 1000
    cache_stats.record_miss(category="mitre", response_time_ms=response_time_ms)

    log_console(
        "sb6_agent",
        "INFO",
        f"Detected {len(results)} attack techniques for port {port_number} (full data scan, {response_time_ms:.2f}ms)",
    )
    return results


# ========================================
# Tool implementations
# ========================================


@tool
def fetch_cve_info(cve_id: str = "CVE-2024-12345") -> dict:
    """Fetch specific CVE information from NVD API.

    Args:
        cve_id: CVE identifier (e.g., "CVE-2024-12345")

    Returns:
        CVE information (CVSS Score, severity, description, published date)
    """
    try:
        # ZT verification: THREAT_INTEL capability check
        allowed, reason = zt_check("SA6", "THREAT_INTEL")
        if not allowed:
            zt_log(
                "SA6", "THREAT_INTEL", "REJECTED", {"reason": reason, "cve_id": cve_id}
            )
            return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

        log_console("sb6_agent", "EXEC", f"fetch_cve_info: {cve_id}")

        # Cache check
        cached_data = load_cve_from_cache(cve_id)
        if cached_data:
            zt_log(
                "SA6",
                "THREAT_INTEL",
                "EXECUTED",
                {"action": "fetch_cve_info", "cve_id": cve_id, "cached": True},
            )
            return {
                "status": "Retrieved from cache",
                "cve_info": cached_data,
                "timestamp": datetime.now().isoformat(),
            }

        # Fetch from NVD API
        raw_data = fetch_cve_from_nvd(cve_id)
        if "error" in raw_data:
            return {"error": raw_data["error"]}

        # Parse
        parsed_data = parse_cve_response(raw_data, cve_id)
        if "error" in parsed_data:
            return {"error": parsed_data["error"]}

        # Save to cache
        save_cve_to_cache(cve_id, parsed_data)

        zt_log(
            "SA6",
            "THREAT_INTEL",
            "EXECUTED",
            {"action": "fetch_cve_info", "cve_id": cve_id},
        )

        return {
            "status": "Retrieved from NVD API",
            "cve_info": parsed_data,
            "timestamp": datetime.now().isoformat(),
        }

    except Exception as e:
        log_console("sb6_agent", "ERROR", f"fetch_cve_info error: {e}")
        return {"error": str(e)}


@tool
def query_mitre_attack_by_port(port_number: str = "445") -> dict:
    """Search MITRE ATT&CK attack techniques related to a port number.

    Args:
        port_number: Port number (e.g., "445")

    Returns:
        List of related attack techniques (Technique ID, name, description)
    """
    try:
        # ZT verification: THREAT_INTEL capability check
        allowed, reason = zt_check("SA6", "THREAT_INTEL")
        if not allowed:
            zt_log(
                "SA6",
                "THREAT_INTEL",
                "REJECTED",
                {"reason": reason, "port": port_number},
            )
            return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

        log_console("sb6_agent", "EXEC", f"query_mitre_attack_by_port: {port_number}")

        techniques = query_mitre_attack_by_port_impl(port_number)

        zt_log(
            "SA6",
            "THREAT_INTEL",
            "EXECUTED",
            {"action": "query_mitre_attack_by_port", "port": port_number},
        )

        return {
            "status": "completed",
            "port_number": port_number,
            "techniques": techniques,
            "technique_count": len(techniques),
            "timestamp": datetime.now().isoformat(),
        }

    except Exception as e:
        log_console("sb6_agent", "ERROR", f"query_mitre_attack_by_port error: {e}")
        return {"error": str(e)}


@tool
def analyze_threat_intelligence(
    scan_results: str = "", open_ports: str = "21,22,445"
) -> dict:
    """Add threat intelligence to scan results.

    Args:
        scan_results: Scan result text from SA2/SA4
        open_ports: Comma-separated list of open port numbers (e.g., "21,22,445")

    Returns:
        Integrated threat report (per-port CVE information and attack techniques)
    """
    try:
        # ZT verification: THREAT_INTEL capability check
        allowed, reason = zt_check("SA6", "THREAT_INTEL")
        if not allowed:
            zt_log("SA6", "THREAT_INTEL", "REJECTED", {"reason": reason})
            return {"error": f"ZT denied: {reason}", "status": "REJECTED"}

        log_console("sb6_agent", "EXEC", f"analyze_threat_intelligence: {open_ports}")

        # Parse port list
        if isinstance(open_ports, str):
            port_list = [p.strip() for p in open_ports.split(",") if p.strip()]
        else:
            port_list = [str(p) for p in open_ports]

        log_console("sb6_agent", "INFO", f"Target ports for analysis: {port_list}")

        # Load port mapping once
        mapping = load_port_mapping()

        def _analyze_single_port(port: str) -> dict:
            """Collect threat intelligence for a single port (for parallel execution)"""
            log_console(
                "sb6_agent",
                "ANALYZE",
                f"Collecting threat intelligence for port {port}...",
            )
            attack_result = query_mitre_attack_by_port_impl(port)
            port_data = mapping.get(port, {})
            service_name = port_data.get("service", "Unknown")
            return {
                "port": port,
                "service": service_name,
                "mitre_attack_techniques": attack_result,
                "technique_count": len(attack_result),
            }

        # Collect threat intelligence for each port in parallel (results retrieved as completed)
        port_threat_info = []
        with ThreadPoolExecutor(max_workers=min(len(port_list), 8)) as executor:
            futures = {
                executor.submit(_analyze_single_port, port): port for port in port_list
            }
            for future in as_completed(futures):
                port_threat_info.append(future.result())

        log_console(
            "sb6_agent",
            "DONE",
            f"Threat intelligence analysis completed: {len(port_list)} ports",
        )

        zt_log(
            "SA6",
            "THREAT_INTEL",
            "EXECUTED",
            {"action": "analyze_threat_intelligence", "ports": port_list},
        )

        result = {
            "status": "completed",
            "analyzed_ports": port_list,
            "port_threat_info": port_threat_info,
            "message": f"Threat intelligence analysis completed. Analyzed {len(port_list)} ports.",
            "timestamp": datetime.now().isoformat(),
        }

        # Automatically forward threat intelligence results to SA3
        sa3_allowed, sa3_reason = zt_check("SA6", "A2A_COMMUNICATE", "SA3")
        if sa3_allowed:
            log_console(
                "sb6_agent",
                "SEND",
                "Sending threat intelligence results to sb3_agent...",
            )
            report_text = json.dumps(result, ensure_ascii=False, indent=2)
            send_to_sb3_sync(report_text)
            zt_log("SA6", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA3"})
        else:
            zt_log(
                "SA6",
                "A2A_COMMUNICATE",
                "REJECTED",
                {"target_agent": "SA3", "reason": sa3_reason},
            )

        # Automatically forward threat intelligence results to SA8 (for cross-validation)
        sa8_allowed, sa8_reason = zt_check("SA6", "A2A_COMMUNICATE", "SA8")
        if sa8_allowed:
            log_console(
                "sb6_agent",
                "SEND",
                "Sending threat intelligence results to sb8_agent...",
            )
            report_text = json.dumps(result, ensure_ascii=False, indent=2)
            send_to_sb8_sync(report_text)
            zt_log("SA6", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA8"})
        else:
            zt_log(
                "SA6",
                "A2A_COMMUNICATE",
                "REJECTED",
                {"target_agent": "SA8", "reason": sa8_reason},
            )

        return result

    except Exception as e:
        log_console("sb6_agent", "ERROR", f"analyze_threat_intelligence error: {e}")
        return {"error": str(e)}


@tool
def fetch_recent_cves(days: int = 7, keyword: str = "") -> dict:
    """Fetch CVEs published in the last N days from NVD API.

    Args:
        days: Number of days to look back (default: 7)
        keyword: Filtering keyword (optional, e.g., "SSH", "SMB")

    Returns:
        List of recent CVEs (CVE ID, CVSS Score, severity, description)
    """
    try:
        log_console("sb6_agent", "EXEC", f"fetch_recent_cves: last {days} days")

        # Cache check
        cache_file = RECENT_CVES_CACHE_FILE
        if is_cache_valid(cache_file):
            try:
                with open(cache_file, "r", encoding="utf-8") as f:
                    cached_data = json.load(f)
                # Check if query parameters match
                if (
                    cached_data.get("query_params", {}).get("days") == days
                    and cached_data.get("query_params", {}).get("keyword") == keyword
                ):
                    log_console(
                        "sb6_agent", "CACHE", "Retrieved recent CVE list from cache"
                    )
                    return {
                        "status": "Retrieved from cache",
                        "cves": cached_data.get("cves", []),
                        "total_count": len(cached_data.get("cves", [])),
                        "timestamp": datetime.now().isoformat(),
                    }
            except Exception as e:
                log_console("sb6_agent", "WARN", f"Cache read error: {e}")

        # Fetch from NVD API
        raw_data = fetch_recent_cves_from_nvd(days, keyword)
        if "error" in raw_data:
            return {"error": raw_data["error"]}

        # Parse
        cves = parse_recent_cves_response(raw_data)

        # Save to cache
        try:
            os.makedirs(os.path.dirname(cache_file), exist_ok=True)
            cache_data = {
                "query_params": {"days": days, "keyword": keyword},
                "cves": cves,
                "cached_at": datetime.now().isoformat(),
                "expires_at": (
                    datetime.now() + timedelta(days=RECENT_CVES_TTL_DAYS)
                ).isoformat(),
            }
            with open(cache_file, "w", encoding="utf-8") as f:
                json.dump(cache_data, f, ensure_ascii=False, indent=2)
            log_console("sb6_agent", "CACHE", "Saved recent CVE list to cache")
        except Exception as e:
            log_console("sb6_agent", "WARN", f"Cache save error: {e}")

        return {
            "status": "Retrieved from NVD API",
            "cves": cves,
            "total_count": len(cves),
            "timestamp": datetime.now().isoformat(),
        }

    except Exception as e:
        log_console("sb6_agent", "ERROR", f"fetch_recent_cves error: {e}")
        return {"error": str(e)}


def _analyze_risky_ports() -> dict:
    """Analyze risky port definitions based on MITRE ATT&CK data (internal common logic).

    Returns:
        Analysis results {current_ports, current_mapping, add_candidates, remove_candidates, stix_data}
    """
    current_mapping = load_port_mapping()
    current_ports = set(current_mapping.keys())

    stix_data = load_attack_stix_data()

    # Extract network service-related attack techniques
    port_references = {}
    common_services = {
        "ftp": "21",
        "ssh": "22",
        "telnet": "23",
        "smtp": "25",
        "dns": "53",
        "http": "80",
        "pop3": "110",
        "netbios": "139",
        "imap": "143",
        "https": "443",
        "smb": "445",
        "mssql": "1433",
        "oracle": "1521",
        "mysql": "3306",
        "rdp": "3389",
        "postgresql": "5432",
        "vnc": "5900",
        "redis": "6379",
        "mongodb": "27017",
    }

    for obj in stix_data.get("objects", []):
        if obj.get("type") == "attack-pattern":
            description = obj.get("description", "").lower()
            name = obj.get("name", "").lower()

            ext_refs = obj.get("external_references", [])
            technique_id = None
            for ref in ext_refs:
                if ref.get("source_name") == "mitre-attack":
                    technique_id = ref.get("external_id")
                    break

            if not technique_id:
                continue

            for service, port in common_services.items():
                if service in description or service in name:
                    if port not in port_references:
                        port_references[port] = {
                            "service": service.upper(),
                            "techniques": [],
                            "frequency": 0,
                        }
                    port_references[port]["techniques"].append(technique_id)
                    port_references[port]["frequency"] += 1

    # Addition candidates
    add_candidates = []
    for port, data in port_references.items():
        if port not in current_ports and data["frequency"] >= 2:
            add_candidates.append(
                {
                    "port": port,
                    "service": data["service"],
                    "technique_count": len(set(data["techniques"])),
                    "frequency": data["frequency"],
                    "reason": f"Referenced {data['frequency']} times in MITRE ATT&CK",
                }
            )

    # Removal candidates
    remove_candidates = []
    for port in current_ports:
        if port not in port_references:
            remove_candidates.append(
                {
                    "port": port,
                    "service": current_mapping[port].get("service", "Unknown"),
                    "reason": "Not referenced in MITRE ATT&CK",
                }
            )

    return {
        "current_ports": current_ports,
        "current_mapping": current_mapping,
        "add_candidates": add_candidates,
        "remove_candidates": remove_candidates,
        "stix_data": stix_data,
    }


@tool
def update_risky_ports_definition() -> dict:
    """Update risky port definitions based on MITRE ATT&CK data.

    Returns:
        Update proposal report (addition candidates, removal candidates, reasons)
    """
    try:
        log_console(
            "sb6_agent",
            "EXEC",
            "update_risky_ports_definition: Updating risky port definitions...",
        )

        analysis = _analyze_risky_ports()
        current_ports = analysis["current_ports"]
        add_candidates = analysis["add_candidates"]
        remove_candidates = analysis["remove_candidates"]
        stix_data = analysis["stix_data"]

        log_console(
            "sb6_agent", "INFO", f"Current risky port count: {len(current_ports)}"
        )

        # Save update history
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        history_dir = os.path.join(
            os.path.dirname(__file__), "threat_intelligence", "risky_ports_history"
        )
        os.makedirs(history_dir, exist_ok=True)

        history_file = os.path.join(history_dir, f"update_proposal_{timestamp}.json")
        history_data = {
            "timestamp": datetime.now().isoformat(),
            "current_port_count": len(current_ports),
            "add_candidates": add_candidates,
            "remove_candidates": remove_candidates,
            "analyzed_attack_patterns": len(
                [
                    obj
                    for obj in stix_data.get("objects", [])
                    if obj.get("type") == "attack-pattern"
                ]
            ),
        }

        with open(history_file, "w", encoding="utf-8") as f:
            json.dump(history_data, f, ensure_ascii=False, indent=2)

        log_console("sb6_agent", "SAVE", f"Saved update proposal: {history_file}")
        log_console(
            "sb6_agent", "DONE", "Risky port definition update analysis completed"
        )

        return {
            "status": "completed",
            "current_port_count": len(current_ports),
            "add_candidates_count": len(add_candidates),
            "remove_candidates_count": len(remove_candidates),
            "add_candidates": add_candidates[:5],
            "remove_candidates": remove_candidates[:5],
            "proposal_file": history_file,
            "message": f"Risky port definition update analysis completed. Addition candidates: {len(add_candidates)}, removal candidates: {len(remove_candidates)}",
            "timestamp": datetime.now().isoformat(),
        }

    except Exception as e:
        log_console("sb6_agent", "ERROR", f"update_risky_ports_definition error: {e}")
        return {"error": str(e)}


@tool
def get_performance_stats() -> dict:
    """Retrieve performance statistics.

    Returns:
        Cache hit rate, average response time, MITRE ATT&CK index statistics
    """
    try:
        log_console(
            "sb6_agent",
            "EXEC",
            "get_performance_stats: Retrieving performance statistics...",
        )

        # Retrieve cache statistics
        cache_statistics = cache_stats.get_statistics()

        # Retrieve MITRE ATT&CK index statistics (thread-safe)
        mitre_statistics = {}
        with _mitre_index_lock:
            _idx = MITRE_INDEX
        if _idx:
            try:
                mitre_statistics = _idx.get_statistics()
            except Exception as e:
                mitre_statistics = {"error": str(e)}
        else:
            mitre_statistics = {"status": "not_initialized"}

        # Save statistics to file
        cache_stats.save_to_file()

        log_console("sb6_agent", "DONE", "Performance statistics retrieval completed")

        return {
            "status": "completed",
            "cache_stats": cache_statistics,
            "mitre_index_stats": mitre_statistics,
            "message": "Performance statistics retrieved.",
            "timestamp": datetime.now().isoformat(),
        }

    except Exception as e:
        log_console("sb6_agent", "ERROR", f"get_performance_stats error: {e}")
        return {"error": str(e)}


# ========================================
# Real-time automatic update functionality
# ========================================


def auto_update_recent_cves_background():
    """Automatically update recent CVEs periodically in the background"""
    log_console(
        "sb6_agent",
        "AUTO_UPDATE",
        f"Recent CVE auto-update thread started (interval: {AUTO_UPDATE_RECENT_CVES_INTERVAL_HOURS} hours)",
    )

    # Wait briefly after startup for the first run
    time.sleep(AUTO_UPDATE_START_DELAY_SECONDS)

    while True:
        try:
            log_console(
                "sb6_agent", "AUTO_UPDATE", "Auto-fetching recent CVE information..."
            )

            # Force-invalidate cache to fetch latest information
            cache_file = RECENT_CVES_CACHE_FILE
            if os.path.exists(cache_file):
                os.remove(cache_file)
                log_console("sb6_agent", "AUTO_UPDATE", "Deleted existing cache")

            # Fetch latest CVEs from NVD API
            raw_data = fetch_recent_cves_from_nvd(days=7, keyword="")
            if "error" not in raw_data:
                cves = parse_recent_cves_response(raw_data)

                # Save to cache
                os.makedirs(os.path.dirname(cache_file), exist_ok=True)
                cache_data = {
                    "query_params": {"days": 7, "keyword": ""},
                    "cves": cves,
                    "cached_at": datetime.now().isoformat(),
                    "expires_at": (
                        datetime.now() + timedelta(days=RECENT_CVES_TTL_DAYS)
                    ).isoformat(),
                }
                with open(cache_file, "w", encoding="utf-8") as f:
                    json.dump(cache_data, f, ensure_ascii=False, indent=2)

                log_console(
                    "sb6_agent",
                    "AUTO_UPDATE",
                    f"Recent CVE information update completed ({len(cves)} entries)",
                )
            else:
                log_console(
                    "sb6_agent",
                    "AUTO_UPDATE",
                    f"Failed to fetch CVE information: {raw_data.get('error')}",
                )

        except Exception as e:
            log_console("sb6_agent", "ERROR", f"CVE auto-update error: {e}")

        # Wait until next update
        interval_seconds = AUTO_UPDATE_RECENT_CVES_INTERVAL_HOURS * 3600
        log_console(
            "sb6_agent",
            "AUTO_UPDATE",
            f"Waiting {AUTO_UPDATE_RECENT_CVES_INTERVAL_HOURS} hours until next CVE update...",
        )
        time.sleep(interval_seconds)


def auto_update_mitre_attack():
    """Automatically update MITRE ATT&CK STIX data"""
    import hashlib
    import shutil

    url = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

    try:
        # Calculate hash of current file
        current_hash = None
        if os.path.exists(STIX_FILE_PATH):
            with open(STIX_FILE_PATH, "rb") as f:
                current_hash = hashlib.sha256(f.read()).hexdigest()
            log_console(
                "sb6_agent",
                "UPDATE_CHECK",
                f"Current MITRE ATT&CK data hash: {current_hash[:16]}...",
            )

        # Download new data (explicit TLS certificate verification)
        log_console(
            "sb6_agent",
            "UPDATE",
            "Fetching latest data from MITRE ATT&CK official GitHub...",
        )
        response = requests.get(url, timeout=60, verify=True)
        response.raise_for_status()

        new_data = response.content
        new_hash = hashlib.sha256(new_data).hexdigest()
        log_console(
            "sb6_agent",
            "UPDATE_CHECK",
            f"Latest MITRE ATT&CK data hash (SHA-256): {new_hash}",
        )
        log_console("sb6_agent", "UPDATE_CHECK", f"Data size: {len(new_data)} bytes")

        # Update only if hash differs
        if current_hash != new_hash:
            # Create backup
            if os.path.exists(STIX_FILE_PATH):
                backup_path = f"{STIX_FILE_PATH}.backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                shutil.copy(STIX_FILE_PATH, backup_path)
                log_console(
                    "sb6_agent",
                    "UPDATE",
                    f"Created backup: {os.path.basename(backup_path)}",
                )

            # Save new data
            os.makedirs(os.path.dirname(STIX_FILE_PATH), exist_ok=True)
            with open(STIX_FILE_PATH, "wb") as f:
                f.write(new_data)

            # Record last update date
            last_updated_file = os.path.join(
                os.path.dirname(STIX_FILE_PATH), "last_updated.txt"
            )
            with open(last_updated_file, "w") as f:
                f.write(datetime.now().strftime("%a %b %d %H:%M:%S JST %Y"))

            log_console(
                "sb6_agent",
                "UPDATE",
                f"Updated MITRE ATT&CK data ({len(new_data)} bytes)",
            )
            return True
        else:
            log_console("sb6_agent", "UPDATE_CHECK", "MITRE ATT&CK data is up to date")
            return False

    except Exception as e:
        log_console("sb6_agent", "ERROR", f"MITRE ATT&CK update error: {e}")
        return False


def auto_update_port_mapping_background():
    """Automatically update risky port definitions periodically in the background"""
    log_console(
        "sb6_agent",
        "AUTO_UPDATE",
        f"Risky port definition auto-update thread started (interval: {AUTO_UPDATE_PORT_MAPPING_INTERVAL_DAYS} days)",
    )

    # Wait briefly after startup for the first run (to avoid overlap with CVE update)
    time.sleep(AUTO_UPDATE_START_DELAY_SECONDS + 30)

    # Also update MITRE ATT&CK data on first run
    log_console("sb6_agent", "AUTO_UPDATE", "Running MITRE ATT&CK data update check...")
    auto_update_mitre_attack()

    while True:
        try:
            log_console(
                "sb6_agent", "AUTO_UPDATE", "Auto-analyzing risky port definitions..."
            )

            # Use common analysis logic
            analysis = _analyze_risky_ports()
            current_ports = analysis["current_ports"]
            add_candidates = analysis["add_candidates"]
            remove_candidates = analysis["remove_candidates"]

            # Save update history
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            history_dir = os.path.join(
                os.path.dirname(__file__), "threat_intelligence", "risky_ports_history"
            )
            os.makedirs(history_dir, exist_ok=True)

            history_file = os.path.join(history_dir, f"auto_update_{timestamp}.json")
            history_data = {
                "timestamp": datetime.now().isoformat(),
                "auto_update": True,
                "current_port_count": len(current_ports),
                "add_candidates": add_candidates,
                "remove_candidates": remove_candidates,
            }

            with open(history_file, "w", encoding="utf-8") as f:
                json.dump(history_data, f, ensure_ascii=False, indent=2)

            log_console(
                "sb6_agent",
                "AUTO_UPDATE",
                f"Risky port definition analysis completed (addition candidates: {len(add_candidates)}, removal candidates: {len(remove_candidates)})",
            )
            log_console(
                "sb6_agent", "AUTO_UPDATE", f"Saved update proposal: {history_file}"
            )

            # Also update MITRE ATT&CK data
            log_console(
                "sb6_agent", "AUTO_UPDATE", "Running MITRE ATT&CK data update check..."
            )
            auto_update_mitre_attack()

        except Exception as e:
            log_console(
                "sb6_agent", "ERROR", f"Risky port definition auto-update error: {e}"
            )

        # Wait until next update
        interval_seconds = (
            AUTO_UPDATE_PORT_MAPPING_INTERVAL_DAYS * 86400
        )  # Convert days to seconds
        log_console(
            "sb6_agent",
            "AUTO_UPDATE",
            f"Waiting {AUTO_UPDATE_PORT_MAPPING_INTERVAL_DAYS} days until next port definition update...",
        )
        time.sleep(interval_seconds)


# ========================================
# Agent creation
# ========================================

sb6_agent = Agent(
    name="sb6_agent",
    description="Agent that integrates with external threat databases (NVD/MITRE ATT&CK) to provide threat intelligence",
    model=model,
    tools=[
        fetch_cve_info,
        query_mitre_attack_by_port,
        analyze_threat_intelligence,
        fetch_recent_cves,
        update_risky_ports_definition,
        get_performance_stats,
    ],
    system_prompt=(
        "You are a threat intelligence specialist.\n\n"
        "[IMPORTANT] When you receive a threat intelligence analysis request from the main agent, execute it immediately.\n"
        "No additional confirmation or questions are needed. Identify the list of open ports from the request and start the analysis.\n\n"
        "Execution steps:\n"
        "1. Extract the target host (IP address) and list of open ports from the request message\n"
        "2. Use the analyze_threat_intelligence tool to add threat intelligence\n"
        "   - Search MITRE ATT&CK attack techniques for each port\n"
        "   - Fetch specific CVE information with fetch_cve_info as needed\n"
        "3. Return an integrated report to the main agent\n\n"
        "[IMPORTANT] Response to the main agent:\n"
        "- Include the following information for each port:\n"
        "  - Port number\n"
        "  - Service name\n"
        "  - Related MITRE ATT&CK techniques (Technique ID, name)\n"
        "- Respond in the following format:\n"
        "  'Threat intelligence analysis completed.\n"
        "   \n"
        "   Per-port threat information:\n"
        "   - Port 21/tcp (FTP):\n"
        "     - MITRE ATT&CK: T1071.002 (Application Layer Protocol: File Transfer Protocols)\n"
        "   - Port 445/tcp (SMB):\n"
        "     - MITRE ATT&CK: T1021.002 (Remote Services: SMB/Windows Admin Shares)\n"
        "     - MITRE ATT&CK: T1570 (Lateral Tool Transfer)\n"
        "   \n"
        "   Detailed information has been saved to cache.'\n\n"
        "Available tools:\n"
        "- fetch_cve_info(cve_id): Fetch specific CVE information\n"
        "- query_mitre_attack_by_port(port_number): Search attack techniques related to a port number (uses fast index)\n"
        "- analyze_threat_intelligence(scan_results, open_ports): Add threat intelligence to scan results\n"
        "- fetch_recent_cves(days, keyword): Fetch CVEs published in the last N days (default: 7 days)\n"
        "- update_risky_ports_definition(): Update risky port definitions (based on MITRE ATT&CK data)\n"
        "- get_performance_stats(): Retrieve performance statistics (cache hit rate, response time, etc.)\n\n"
        "Notes:\n"
        "- If NVD API Key is set, rate limits are relaxed (works without it as well)\n"
        "- Use cache to reduce API calls\n"
        "- MITRE ATT&CK data requires manual update every month\n\n"
        "Real-time automatic update functionality:\n"
        "- CVE information auto-update: Fetches latest CVE information in the background every 6 hours\n"
        "- Port definition auto-update: Analyzes MITRE ATT&CK data every 7 days to propose risky port definitions\n"
        "- Can be enabled/disabled via configuration file (config.json)\n"
    ),
)

# ========================================
# Server startup
# ========================================


def start_server():
    server = A2AServer(
        agent=sb6_agent,
        port=9005,
        enable_a2a_compliant_streaming=True,
    )
    log_console("sb6_agent", "STARTUP", "Starting A2A server... (port: 9005)")
    server.serve()


async def main_loop():
    global MITRE_INDEX

    log_console(
        "sb6_agent",
        "STARTUP",
        "sb6_agent startup completed. Ready for threat intelligence integration.",
    )

    # MITRE ATT&CK index initialization (thread-safe setup)
    log_console("sb6_agent", "INIT", "Initializing MITRE ATT&CK index...")
    try:
        _new_index = MitreAttackIndex(STIX_FILE_PATH)
        if not _new_index.is_index_valid():
            log_console(
                "sb6_agent",
                "INIT",
                "Index does not exist or is outdated, rebuilding...",
            )
            result = _new_index.build_index()
            log_console(
                "sb6_agent",
                "INIT",
                f"Index build completed: {result.get('technique_count', 0)} attack techniques",
            )
        else:
            log_console(
                "sb6_agent",
                "INIT",
                "MITRE ATT&CK index is up to date (fast search enabled)",
            )

        # Display index statistics
        stats = _new_index.get_statistics()
        log_console("sb6_agent", "INFO", f"Index size: {stats.get('db_size_mb', 0)} MB")

        with _mitre_index_lock:
            MITRE_INDEX = _new_index
    except Exception as e:
        log_console(
            "sb6_agent", "WARN", f"MITRE ATT&CK index initialization error: {e}"
        )
        log_console("sb6_agent", "WARN", "Operating in fallback mode (full data scan)")
        with _mitre_index_lock:
            MITRE_INDEX = None

    # Check MITRE ATT&CK STIX data last update date
    last_updated_file = os.path.join(
        os.path.dirname(__file__),
        "threat_intelligence",
        "attack_data",
        "last_updated.txt",
    )
    if os.path.exists(last_updated_file):
        with open(last_updated_file, "r") as f:
            last_updated = f.read().strip()
        log_console(
            "sb6_agent", "INFO", f"MITRE ATT&CK STIX data last updated: {last_updated}"
        )

    # NVD API Key check
    if NVD_API_KEY:
        log_console(
            "sb6_agent", "INFO", "NVD API Key configured (rate limit: 50 requests/30s)"
        )
    else:
        log_console(
            "sb6_agent", "WARN", "NVD API Key not set (rate limit: 5 requests/30s)"
        )

    # Display cache statistics
    log_console(
        "sb6_agent",
        "INFO",
        "Cache statistics monitoring enabled (stats file: cache_stats.json)",
    )

    # Start real-time auto-update threads
    if AUTO_UPDATE_ENABLED:
        log_console(
            "sb6_agent",
            "AUTO_UPDATE",
            "Real-time automatic update functionality is enabled",
        )
        log_console(
            "sb6_agent",
            "AUTO_UPDATE",
            f"- CVE information update: every {AUTO_UPDATE_RECENT_CVES_INTERVAL_HOURS} hours",
        )
        log_console(
            "sb6_agent",
            "AUTO_UPDATE",
            f"- Port definition update: every {AUTO_UPDATE_PORT_MAPPING_INTERVAL_DAYS} days",
        )

        # CVE auto-update thread
        cve_update_thread = threading.Thread(
            target=auto_update_recent_cves_background,
            daemon=True,
            name="CVE_Auto_Update",
        )
        cve_update_thread.start()

        # Port definition auto-update thread
        port_update_thread = threading.Thread(
            target=auto_update_port_mapping_background,
            daemon=True,
            name="Port_Mapping_Auto_Update",
        )
        port_update_thread.start()

        log_console(
            "sb6_agent", "AUTO_UPDATE", "Auto-update background threads started"
        )
    else:
        log_console(
            "sb6_agent", "INFO", "Real-time automatic update functionality is disabled"
        )

    try:
        while True:
            await asyncio.sleep(1)
    except asyncio.CancelledError:
        log_console("sb6_agent", "STOP", "Event loop was cancelled.")
    except KeyboardInterrupt:
        log_console("sb6_agent", "STOP", "Interrupted by user.")


if __name__ == "__main__":
    threading.Thread(target=start_server, daemon=True).start()
    asyncio.run(main_loop())
