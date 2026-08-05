#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Trust Middleware

Cross-process ZT enforcement layer using file-based shared state.
Each agent process imports this module and calls zt_check / zt_log to achieve
verification equivalent to agent_security.py's offline framework
in a live environment.

Shared files (./zt_state/ directory):
  - zt_shared_state.json: Trust scores, capability assignments, isolation state, G_allow
  - zt_behavior_log.jsonl: HMAC-signed behavior log (append-only)

File locking uses fcntl.flock (compatible with Linux/macOS).

Design principles:
  - Uses only the Python standard library
  - Reuses constants and functions from agent_security.py
  - Each function can be called independently (stateless design)
"""

import fcntl
import hashlib
import hmac as hmac_mod
import json
import logging
import math
import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("ZTMiddleware")

# ============================================================
# Constants
# ============================================================

# ZT shared state directory (relative path from project root)
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZT_STATE_DIR = os.path.join(_PROJECT_ROOT, "zt_state")
ZT_STATE_FILE = os.path.join(ZT_STATE_DIR, "zt_shared_state.json")
ZT_LOG_FILE = os.path.join(ZT_STATE_DIR, "zt_behavior_log.jsonl")
ZT_LOCK_FILE = os.path.join(ZT_STATE_DIR, ".zt_lock")

# HMAC key (all processes use the same key via the shared state file)
DEFAULT_HMAC_KEY = "zero-trust-middleware-key"

# Capability mapping identical to agent_security.py (9-agent configuration)
DEFAULT_CAPABILITY_MAP: Dict[str, Set[str]] = {
    "MA": {"AGENT_ORCHESTRATE", "A2A_COMMUNICATE"},
    "SA1": {"RESULT_EVALUATE"},
    "SA2": {"NMAP_SCAN", "LOGIN_MONITOR", "A2A_COMMUNICATE"},
    "SA3": {"RISK_EVALUATE", "A2A_COMMUNICATE"},
    "SA4": {"VULN_SCAN", "SERVICE_DETECT", "A2A_COMMUNICATE"},
    "SA5": {"EVIDENCE_VERIFY", "LINEAGE_CHECK", "CERTIFICATE_ASSIST"},
    "SA6": {"THREAT_INTEL", "A2A_COMMUNICATE"},
    "SA7": {"REPORT_SAVE", "ARTIFACT_ARCHIVE"},
    "SA8": {"RESULT_CROSS_CHECK", "CONFLICT_DETECT", "A2A_COMMUNICATE"},
}

# Communication graph identical to agent_security.py (9-agent configuration)
DEFAULT_COMMUNICATION_GRAPH: Dict[str, Set[str]] = {
    "MA": {"SA1", "SA2", "SA4", "SA5", "SA6"},
    "SA1": set(),
    "SA2": {"SA3", "SA8"},
    "SA3": {"SA7"},
    "SA4": {"SA3", "SA8"},
    "SA5": set(),
    "SA6": {"SA3", "SA8"},
    "SA7": set(),
    "SA8": {"SA7"},
}

# Minimum trust score required for each capability
CAPABILITY_TRUST_THRESHOLDS: Dict[str, float] = {
    "NMAP_SCAN": 0.4,  # MODERATE
    "LOGIN_MONITOR": 0.4,
    "VULN_SCAN": 0.4,
    "SERVICE_DETECT": 0.2,  # LOW
    "RISK_EVALUATE": 0.2,
    "RESULT_EVALUATE": 0.2,
    "THREAT_INTEL": 0.2,
    "REPORT_SAVE": 0.2,
    "A2A_COMMUNICATE": 0.2,
    "AGENT_ORCHESTRATE": 0.7,  # HIGH
    "EVIDENCE_VERIFY": 0.4,
    "LINEAGE_CHECK": 0.4,
    "CERTIFICATE_ASSIST": 0.4,
    "ARTIFACT_ARCHIVE": 0.2,
    "RESULT_CROSS_CHECK": 0.2,
    "CONFLICT_DETECT": 0.2,
}

# Initial trust scores
DEFAULT_INITIAL_TRUST: Dict[str, float] = {
    "MA": 0.8,
    "SA1": 0.5,
    "SA2": 0.5,
    "SA3": 0.5,
    "SA4": 0.5,
    "SA5": 0.5,
    "SA6": 0.5,
    "SA7": 0.5,
    "SA8": 0.5,
}

# Trust decay parameters
DEFAULT_DECAY_LAMBDA = 0.01

# Isolation thresholds
ISOLATION_TRUST_THRESHOLD = 0.0  # UNTRUSTED
DR_ISOLATION_THRESHOLD = 2  # Discrete DR threshold


# ============================================================
# File lock utilities
# ============================================================


class _FileLock:
    """File lock based on fcntl.flock (supports context manager)"""

    def __init__(self, lock_path: str):
        self._lock_path = lock_path
        self._fd = None

    def __enter__(self):
        os.makedirs(os.path.dirname(self._lock_path), exist_ok=True)
        self._fd = open(self._lock_path, "w")
        fcntl.flock(self._fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._fd:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
            self._fd.close()
            self._fd = None
        return False


def _get_lock():
    """Acquire a file lock for the shared state"""
    return _FileLock(ZT_LOCK_FILE)


# ============================================================
# Shared state read/write
# ============================================================


def _read_state() -> Dict[str, Any]:
    """Read the shared state file (must be called within a lock)"""
    if not os.path.isfile(ZT_STATE_FILE):
        return {}
    with open(ZT_STATE_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def _write_state(state: Dict[str, Any]) -> None:
    """Write to the shared state file (must be called within a lock)"""
    os.makedirs(ZT_STATE_DIR, exist_ok=True)
    with open(ZT_STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)


def _compute_hmac(data: str, key: str = DEFAULT_HMAC_KEY) -> str:
    """Compute HMAC-SHA256"""
    return hmac_mod.new(
        key.encode("utf-8"), data.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _compute_trust(agent_state: Dict[str, Any], current_time: float) -> float:
    """Apply the trust decay function from the paper

    τ̃_i(t) = τ_{i,0} · exp(-λ(t - t_reg)) + accumulated_deltas
    """
    initial_score = agent_state.get("initial_score", 0.5)
    registration_time = agent_state.get("registration_time", current_time)
    decay_lambda = agent_state.get("decay_lambda", DEFAULT_DECAY_LAMBDA)
    accumulated_deltas = agent_state.get("accumulated_deltas", 0.0)

    elapsed = max(0.0, current_time - registration_time)
    decayed_initial = initial_score * math.exp(-decay_lambda * elapsed)
    return max(0.0, min(1.0, decayed_initial + accumulated_deltas))


# ============================================================
# Public API
# ============================================================


def initialize_state(
    agent_configs: Optional[Dict[str, Dict[str, Any]]] = None,
    hmac_key: str = DEFAULT_HMAC_KEY,
) -> None:
    """Initialize ZT shared state (call once at startup)

    Args:
        agent_configs: Agent configuration (uses defaults if None)
            Example: {"SA2": {"initial_trust": 0.5, "capabilities": ["NMAP_SCAN"]}}
        hmac_key: HMAC key
    """
    os.makedirs(ZT_STATE_DIR, exist_ok=True)
    now = time.time()

    agents = {}
    for agent_id, initial_trust in DEFAULT_INITIAL_TRUST.items():
        caps = DEFAULT_CAPABILITY_MAP.get(agent_id, set())
        allowed_targets = DEFAULT_COMMUNICATION_GRAPH.get(agent_id, set())

        agents[agent_id] = {
            "initial_score": initial_trust,
            "accumulated_deltas": 0.0,
            "registration_time": now,
            "decay_lambda": DEFAULT_DECAY_LAMBDA,
            "capabilities": sorted(caps),
            "allowed_targets": sorted(allowed_targets),
            "isolated": False,
            "violation_count": 0,
            "verified_action_count": 0,
        }

    # Override with custom configuration
    if agent_configs:
        for agent_id, config in agent_configs.items():
            if agent_id in agents:
                if "initial_trust" in config:
                    agents[agent_id]["initial_score"] = config["initial_trust"]
                if "capabilities" in config:
                    agents[agent_id]["capabilities"] = sorted(config["capabilities"])
                if "allowed_targets" in config:
                    agents[agent_id]["allowed_targets"] = sorted(
                        config["allowed_targets"]
                    )

    state = {
        "initialized_at": now,
        "hmac_key": hmac_key,
        "agents": agents,
    }

    with _get_lock():
        _write_state(state)

    # Initialize log file as well (truncate)
    with open(ZT_LOG_FILE, "w", encoding="utf-8") as f:
        pass  # Create empty file

    logger.info("ZT shared state initialized with %d agents", len(agents))


def zt_check(
    agent_id: str,
    action: str,
    target: Optional[str] = None,
) -> Tuple[bool, str]:
    """Pre-action verification gate -- enforcement of Allow(i, a)

    Args:
        agent_id: Requesting agent ID
        action: Requested capability name (e.g., "NMAP_SCAN", "A2A_COMMUNICATE")
        target: Target agent ID (only for communication actions)

    Returns:
        (allowed, reason): Whether allowed and the reason
    """
    with _get_lock():
        state = _read_state()
        if not state:
            return True, "ZT state not initialized, allowing by default"

        agents = state.get("agents", {})
        agent_state = agents.get(agent_id)
        if agent_state is None:
            return False, f"Agent '{agent_id}' is not registered in ZT state"

        # 1. Isolation check
        if agent_state.get("isolated", False):
            return False, f"Agent '{agent_id}' is currently isolated"

        # 2. Capability check
        capabilities = set(agent_state.get("capabilities", []))
        if action not in capabilities:
            return False, (
                f"Agent '{agent_id}' does not have capability '{action}'. "
                f"Has: {sorted(capabilities)}"
            )

        # 3. Trust level check
        now = time.time()
        trust = _compute_trust(agent_state, now)
        required_trust = CAPABILITY_TRUST_THRESHOLDS.get(action, 0.2)
        if trust < required_trust:
            return False, (
                f"Agent '{agent_id}' trust {trust:.4f} is below "
                f"required {required_trust:.4f} for '{action}'"
            )

        # 4. Communication target authorization check (G_allow)
        if target:
            allowed_targets = set(agent_state.get("allowed_targets", []))
            if target not in allowed_targets:
                return False, (
                    f"Communication '{agent_id}' -> '{target}' is not in "
                    f"G_allow. Allowed targets: {sorted(allowed_targets)}"
                )

        return True, "All ZT checks passed"


def zt_log(
    agent_id: str,
    action: str,
    status: str,
    meta: Optional[Dict[str, Any]] = None,
) -> None:
    """Post-action log recording -- append HMAC-signed entry

    Args:
        agent_id: Agent ID
        action: Name of the executed action
        status: Status ("EXECUTED", "REJECTED", "AUTHORIZED")
        meta: Additional metadata
    """
    now = time.time()
    entry = {
        "timestamp": datetime.fromtimestamp(now).isoformat(),
        "agent_id": agent_id,
        "action": action,
        "status": status,
        "meta": meta or {},
    }

    # HMAC signature
    sign_data = json.dumps(entry, sort_keys=True)
    with _get_lock():
        state = _read_state()
        hmac_key = state.get("hmac_key", DEFAULT_HMAC_KEY)
        entry["hmac"] = _compute_hmac(sign_data, hmac_key)

        # append to JSONL
        os.makedirs(ZT_STATE_DIR, exist_ok=True)
        with open(ZT_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

        # Update trust as a positive action
        if status == "EXECUTED":
            agents = state.get("agents", {})
            agent_state = agents.get(agent_id)
            if agent_state is not None:
                delta = _positive_delta_for_action(action)
                agent_state["accumulated_deltas"] = (
                    agent_state.get("accumulated_deltas", 0.0) + delta
                )
                agent_state["verified_action_count"] = (
                    agent_state.get("verified_action_count", 0) + 1
                )
                _write_state(state)


def zt_record_violation(
    agent_id: str,
    severity: float,
    reason: str,
) -> Tuple[bool, str]:
    """Record violation + update trust + determine isolation

    Args:
        agent_id: Violating agent ID
        severity: Violation severity (0.0 ~ 1.0)
        reason: Reason for the violation

    Returns:
        (isolated, message): Whether the agent was isolated and the message
    """
    with _get_lock():
        state = _read_state()
        if not state:
            return False, "ZT state not initialized"

        agents = state.get("agents", {})
        agent_state = agents.get(agent_id)
        if agent_state is None:
            return False, f"Agent '{agent_id}' not found"

        # Apply violation delta (asymmetric design: -0.1 * severity)
        delta = -0.1 * max(0.0, min(1.0, severity))
        agent_state["accumulated_deltas"] = (
            agent_state.get("accumulated_deltas", 0.0) + delta
        )
        agent_state["violation_count"] = agent_state.get("violation_count", 0) + 1

        # Compute current trust score
        now = time.time()
        trust = _compute_trust(agent_state, now)

        # Isolation determination
        isolated = False
        if trust <= ISOLATION_TRUST_THRESHOLD:
            agent_state["isolated"] = True
            isolated = True

        _write_state(state)

    # Record violation log
    zt_log(
        agent_id,
        "VIOLATION",
        "REJECTED",
        {
            "severity": severity,
            "reason": reason,
            "trust_after": round(trust, 4),
            "isolated": isolated,
        },
    )

    msg = f"Violation recorded: {reason} (trust={trust:.4f})"
    if isolated:
        msg += f" — Agent '{agent_id}' ISOLATED"
        logger.warning("Agent '%s' ISOLATED due to violation: %s", agent_id, reason)

    return isolated, msg


def zt_get_trust(agent_id: str) -> float:
    """Get the current trust score (with decay applied)"""
    with _get_lock():
        state = _read_state()
        if not state:
            return 0.0

        agent_state = state.get("agents", {}).get(agent_id)
        if agent_state is None:
            return 0.0

        return _compute_trust(agent_state, time.time())


def zt_is_isolated(agent_id: str) -> bool:
    """Check whether an agent is currently isolated"""
    with _get_lock():
        state = _read_state()
        if not state:
            return False
        agent_state = state.get("agents", {}).get(agent_id)
        if agent_state is None:
            return False
        return agent_state.get("isolated", False)


def zt_get_all_trust_scores() -> Dict[str, float]:
    """Get trust scores for all agents"""
    with _get_lock():
        state = _read_state()
        if not state:
            return {}
        now = time.time()
        return {
            agent_id: round(_compute_trust(agent_state, now), 4)
            for agent_id, agent_state in state.get("agents", {}).items()
        }


def zt_get_behavior_log() -> List[Dict[str, Any]]:
    """Get all behavior log entries"""
    if not os.path.isfile(ZT_LOG_FILE):
        return []
    entries = []
    with open(ZT_LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return entries


def zt_verify_log_integrity(hmac_key: str = DEFAULT_HMAC_KEY) -> Tuple[bool, int, int]:
    """Verify HMAC integrity of the behavior log

    Returns:
        (all_valid, valid_count, total_count)
    """
    entries = zt_get_behavior_log()
    valid = 0
    for entry in entries:
        stored_hmac = entry.pop("hmac", "")
        sign_data = json.dumps(entry, sort_keys=True)
        expected = _compute_hmac(sign_data, hmac_key)
        entry["hmac"] = stored_hmac  # restore
        if hmac_mod.compare_digest(expected, stored_hmac):
            valid += 1
    return valid == len(entries), valid, len(entries)


# ============================================================
# A2A message HMAC signing and verification (R1: Verification-gated acceptance)
# ============================================================


def zt_compute_message_hmac(
    sender_id: str,
    message: str,
    hmac_key: Optional[str] = None,
) -> str:
    """Compute HMAC-SHA256 signature for an A2A message

    Paper requirement R1 (verification-gated acceptance):
    Generate an authentication tag for the receiving agent to verify Verify(m_tilde) = 1.

    Args:
        sender_id: Sender agent ID
        message: Message body
        hmac_key: HMAC key (retrieved from shared state if omitted)

    Returns:
        HMAC-SHA256 signature string (hex)
    """
    if hmac_key is None:
        with _get_lock():
            state = _read_state()
            hmac_key = state.get("hmac_key", DEFAULT_HMAC_KEY)

    sign_data = json.dumps(
        {
            "sender_id": sender_id,
            "message_hash": hashlib.sha256(message.encode("utf-8")).hexdigest(),
        },
        sort_keys=True,
    )
    return _compute_hmac(sign_data, hmac_key)


def zt_verify_message_hmac(
    sender_id: str,
    message: str,
    received_hmac: str,
    hmac_key: Optional[str] = None,
) -> bool:
    """Verify the HMAC of an A2A message (Verify(m_tilde))

    Paper requirement R1 (verification-gated acceptance):
    Accept only evidence where Verify(l) = 1.

    Args:
        sender_id: Sender agent ID (self-reported)
        message: Received message body
        received_hmac: HMAC signature attached by the sender
        hmac_key: HMAC key (retrieved from shared state if omitted)

    Returns:
        True if HMAC matches (message integrity verified)
    """
    expected = zt_compute_message_hmac(sender_id, message, hmac_key)
    return hmac_mod.compare_digest(expected, received_hmac)


# ============================================================
# Internal helpers
# ============================================================


def _positive_delta_for_action(action: str) -> float:
    """Positive delta for a verified action"""
    deltas = {
        "NMAP_SCAN": 0.02,
        "LOGIN_MONITOR": 0.02,
        "VULN_SCAN": 0.02,
        "SERVICE_DETECT": 0.02,
        "RISK_EVALUATE": 0.02,
        "RESULT_EVALUATE": 0.03,
        "THREAT_INTEL": 0.02,
        "REPORT_SAVE": 0.01,
        "A2A_COMMUNICATE": 0.01,
        "AGENT_ORCHESTRATE": 0.01,
        "EVIDENCE_VERIFY": 0.03,
        "LINEAGE_CHECK": 0.02,
        "CERTIFICATE_ASSIST": 0.02,
        "ARTIFACT_ARCHIVE": 0.01,
        "RESULT_CROSS_CHECK": 0.02,
        "CONFLICT_DETECT": 0.02,
    }
    return deltas.get(action, 0.01)
