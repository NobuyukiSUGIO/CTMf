"""
Unit tests for common/zt_middleware.py

Tests all public APIs of the file-based ZT middleware:
  - initialize_state: Initialize shared state
  - zt_check: Pre-action verification gate (isolation, capability, trust, communication target)
  - zt_log: Record behavior log with HMAC signature
  - zt_record_violation: Record violation, update trust, determine isolation
  - zt_get_trust / zt_is_isolated / zt_get_all_trust_scores
  - zt_get_behavior_log / zt_verify_log_integrity

Uses only Python standard library, same as agent_security.py.
"""

import json
import math
import os
import shutil
import tempfile
import time

import pytest

# zt_middleware uses file-based shared state, so
# switch to a temporary directory for each test
from common import zt_middleware

# ============================================================
# Fixtures
# ============================================================


@pytest.fixture(autouse=True)
def isolated_zt_state(tmp_path):
    """Use an isolated ZT shared state directory for each test"""
    original_dir = zt_middleware.ZT_STATE_DIR
    original_state_file = zt_middleware.ZT_STATE_FILE
    original_log_file = zt_middleware.ZT_LOG_FILE
    original_lock_file = zt_middleware.ZT_LOCK_FILE

    # Switch to test directory
    test_dir = str(tmp_path / "zt_state")
    zt_middleware.ZT_STATE_DIR = test_dir
    zt_middleware.ZT_STATE_FILE = os.path.join(test_dir, "zt_shared_state.json")
    zt_middleware.ZT_LOG_FILE = os.path.join(test_dir, "zt_behavior_log.jsonl")
    zt_middleware.ZT_LOCK_FILE = os.path.join(test_dir, ".zt_lock")

    yield test_dir

    # Restore
    zt_middleware.ZT_STATE_DIR = original_dir
    zt_middleware.ZT_STATE_FILE = original_state_file
    zt_middleware.ZT_LOG_FILE = original_log_file
    zt_middleware.ZT_LOCK_FILE = original_lock_file


@pytest.fixture
def initialized_state(isolated_zt_state):
    """ZT state initialized with default settings"""
    zt_middleware.initialize_state()
    return isolated_zt_state


# ============================================================
# initialize_state tests
# ============================================================


class TestInitializeState:
    """Tests for initialize_state"""

    def test_creates_state_directory(self, isolated_zt_state):
        """State directory is created"""
        zt_middleware.initialize_state()
        assert os.path.isdir(isolated_zt_state)

    def test_creates_state_file(self, isolated_zt_state):
        """Shared state file is created"""
        zt_middleware.initialize_state()
        assert os.path.isfile(zt_middleware.ZT_STATE_FILE)

    def test_creates_log_file(self, isolated_zt_state):
        """Behavior log file is created (empty)"""
        zt_middleware.initialize_state()
        assert os.path.isfile(zt_middleware.ZT_LOG_FILE)
        with open(zt_middleware.ZT_LOG_FILE) as f:
            assert f.read() == ""

    def test_default_agents_registered(self, initialized_state):
        """Default 9 agents are registered"""
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
        agents = state["agents"]
        assert set(agents.keys()) == {
            "MA",
            "SA1",
            "SA2",
            "SA3",
            "SA4",
            "SA5",
            "SA6",
            "SA7",
            "SA8",
        }

    def test_default_initial_trust(self, initialized_state):
        """Default initial trust scores are set"""
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
        assert state["agents"]["MA"]["initial_score"] == 0.8
        assert state["agents"]["SA2"]["initial_score"] == 0.5

    def test_default_capabilities(self, initialized_state):
        """Default capabilities are assigned"""
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
        sa2_caps = set(state["agents"]["SA2"]["capabilities"])
        assert "NMAP_SCAN" in sa2_caps
        assert "LOGIN_MONITOR" in sa2_caps
        assert "A2A_COMMUNICATE" in sa2_caps

    def test_default_communication_graph(self, initialized_state):
        """Default communication graph is set"""
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
        sa2_targets = set(state["agents"]["SA2"]["allowed_targets"])
        assert sa2_targets == {"SA3", "SA8"}
        ma_targets = set(state["agents"]["MA"]["allowed_targets"])
        assert ma_targets == {"SA1", "SA2", "SA4", "SA5", "SA6"}
        sa3_targets = set(state["agents"]["SA3"]["allowed_targets"])
        assert sa3_targets == {"SA7"}
        sa8_targets = set(state["agents"]["SA8"]["allowed_targets"])
        assert sa8_targets == {"SA7"}

    def test_custom_agent_config(self, isolated_zt_state):
        """Can initialize with custom agent configuration"""
        custom = {
            "SA2": {"initial_trust": 0.9, "capabilities": ["NMAP_SCAN"]},
        }
        zt_middleware.initialize_state(agent_configs=custom)
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
        assert state["agents"]["SA2"]["initial_score"] == 0.9
        assert state["agents"]["SA2"]["capabilities"] == ["NMAP_SCAN"]

    def test_agents_not_isolated_initially(self, initialized_state):
        """No agents are isolated in the initial state"""
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
        for agent_id, agent_state in state["agents"].items():
            assert agent_state["isolated"] is False

    def test_hmac_key_stored(self, initialized_state):
        """HMAC key is stored in the state"""
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
        assert "hmac_key" in state
        assert state["hmac_key"] == zt_middleware.DEFAULT_HMAC_KEY


# ============================================================
# zt_check tests
# ============================================================


class TestZtCheck:
    """Tests for zt_check pre-action verification gate"""

    def test_allows_valid_action(self, initialized_state):
        """Valid action is allowed"""
        allowed, reason = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is True
        assert "passed" in reason.lower() or "check" in reason.lower()

    def test_allows_valid_communication(self, initialized_state):
        """Authorized communication path is allowed"""
        allowed, reason = zt_middleware.zt_check("SA2", "A2A_COMMUNICATE", "SA3")
        assert allowed is True

    def test_denies_unregistered_agent(self, initialized_state):
        """Unregistered agent is denied"""
        allowed, reason = zt_middleware.zt_check("UNKNOWN", "NMAP_SCAN")
        assert allowed is False
        assert "not registered" in reason

    def test_denies_missing_capability(self, initialized_state):
        """Capability not held is denied"""
        allowed, reason = zt_middleware.zt_check("SA1", "NMAP_SCAN")
        assert allowed is False
        assert "capability" in reason.lower()

    def test_denies_unauthorized_communication(self, initialized_state):
        """Unauthorized communication path is denied"""
        allowed, reason = zt_middleware.zt_check("SA1", "A2A_COMMUNICATE", "SA3")
        # SA1 does not have A2A_COMMUNICATE capability, so denied
        assert allowed is False

    def test_denies_unauthorized_target(self, initialized_state):
        """Communication target not in G_allow is denied"""
        allowed, reason = zt_middleware.zt_check("SA2", "A2A_COMMUNICATE", "SA6")
        assert allowed is False
        assert "G_allow" in reason

    def test_denies_isolated_agent(self, initialized_state):
        """Isolated agent is denied for all actions"""
        # Manually isolate SA2
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
            state["agents"]["SA2"]["isolated"] = True
            zt_middleware._write_state(state)

        allowed, reason = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is False
        assert "isolated" in reason.lower()

    def test_denies_low_trust(self, initialized_state):
        """Denied when trust score is below threshold"""
        # Significantly lower SA2's trust
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
            state["agents"]["SA2"]["accumulated_deltas"] = -0.5
            zt_middleware._write_state(state)

        # NMAP_SCAN requires trust >= 0.4
        allowed, reason = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is False
        assert "trust" in reason.lower()

    def test_allows_without_initialized_state(self, isolated_zt_state):
        """Default allow (fallback) when state is not initialized"""
        allowed, reason = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is True
        assert "not initialized" in reason.lower()

    def test_new_agents_capabilities(self, initialized_state):
        """New capabilities for SA5/SA7/SA8 are allowed"""
        allowed, _ = zt_middleware.zt_check("SA5", "EVIDENCE_VERIFY")
        assert allowed is True
        allowed, _ = zt_middleware.zt_check("SA5", "LINEAGE_CHECK")
        assert allowed is True
        allowed, _ = zt_middleware.zt_check("SA7", "REPORT_SAVE")
        assert allowed is True
        allowed, _ = zt_middleware.zt_check("SA7", "ARTIFACT_ARCHIVE")
        assert allowed is True
        allowed, _ = zt_middleware.zt_check("SA8", "RESULT_CROSS_CHECK")
        assert allowed is True
        allowed, _ = zt_middleware.zt_check("SA8", "CONFLICT_DETECT")
        assert allowed is True

    def test_new_communication_paths(self, initialized_state):
        """New communication paths are allowed"""
        allowed, _ = zt_middleware.zt_check("SA3", "A2A_COMMUNICATE", "SA7")
        assert allowed is True
        allowed, _ = zt_middleware.zt_check("SA8", "A2A_COMMUNICATE", "SA7")
        assert allowed is True
        allowed, _ = zt_middleware.zt_check("SA2", "A2A_COMMUNICATE", "SA8")
        assert allowed is True
        allowed, _ = zt_middleware.zt_check("SA4", "A2A_COMMUNICATE", "SA8")
        assert allowed is True
        allowed, _ = zt_middleware.zt_check("SA6", "A2A_COMMUNICATE", "SA3")
        assert allowed is True
        allowed, _ = zt_middleware.zt_check("SA6", "A2A_COMMUNICATE", "SA8")
        assert allowed is True

    def test_privilege_separation_enforced(self, initialized_state):
        """Privilege separation: MA and SA3 do not have REPORT_SAVE"""
        allowed, reason = zt_middleware.zt_check("MA", "REPORT_SAVE")
        assert allowed is False
        assert "capability" in reason.lower()
        allowed, reason = zt_middleware.zt_check("SA3", "REPORT_SAVE")
        assert allowed is False
        assert "capability" in reason.lower()

    def test_ma_orchestrate_requires_high_trust(self, initialized_state):
        """MA's AGENT_ORCHESTRATE requires high trust"""
        allowed, _ = zt_middleware.zt_check("MA", "AGENT_ORCHESTRATE")
        assert allowed is True

        # Lower trust
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
            state["agents"]["MA"]["accumulated_deltas"] = -0.3
            zt_middleware._write_state(state)

        allowed, reason = zt_middleware.zt_check("MA", "AGENT_ORCHESTRATE")
        assert allowed is False
        assert "trust" in reason.lower()


# ============================================================
# zt_log tests
# ============================================================


class TestZtLog:
    """Tests for zt_log post-action log recording"""

    def test_appends_log_entry(self, initialized_state):
        """Log entry is appended"""
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED", {"target": "localhost"})
        entries = zt_middleware.zt_get_behavior_log()
        assert len(entries) == 1
        assert entries[0]["agent_id"] == "SA2"
        assert entries[0]["action"] == "NMAP_SCAN"
        assert entries[0]["status"] == "EXECUTED"

    def test_includes_hmac(self, initialized_state):
        """Each entry includes an HMAC signature"""
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")
        entries = zt_middleware.zt_get_behavior_log()
        assert "hmac" in entries[0]
        assert len(entries[0]["hmac"]) == 64  # SHA256 hex digest

    def test_includes_metadata(self, initialized_state):
        """Metadata is included in the log"""
        meta = {"target": "192.168.1.1", "ports": "22,80"}
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED", meta)
        entries = zt_middleware.zt_get_behavior_log()
        assert entries[0]["meta"]["target"] == "192.168.1.1"

    def test_multiple_entries_appended(self, initialized_state):
        """Multiple entries are appended correctly"""
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")
        zt_middleware.zt_log("SA4", "VULN_SCAN", "EXECUTED")
        zt_middleware.zt_log("SA3", "RISK_EVALUATE", "EXECUTED")
        entries = zt_middleware.zt_get_behavior_log()
        assert len(entries) == 3

    def test_executed_updates_trust(self, initialized_state):
        """EXECUTED status slightly increases trust score"""
        trust_before = zt_middleware.zt_get_trust("SA2")
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")
        trust_after = zt_middleware.zt_get_trust("SA2")
        assert trust_after >= trust_before

    def test_rejected_does_not_update_trust(self, initialized_state):
        """REJECTED status does not change trust score"""
        trust_before = zt_middleware.zt_get_trust("SA2")
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "REJECTED")
        trust_after = zt_middleware.zt_get_trust("SA2")
        # REJECTED does not add delta, so only minor difference from time decay
        assert abs(trust_after - trust_before) < 0.001


# ============================================================
# zt_record_violation tests
# ============================================================


class TestZtRecordViolation:
    """Tests for zt_record_violation"""

    def test_decreases_trust(self, initialized_state):
        """Violation decreases trust score"""
        trust_before = zt_middleware.zt_get_trust("SA2")
        zt_middleware.zt_record_violation("SA2", 0.5, "rate_exceeded")
        trust_after = zt_middleware.zt_get_trust("SA2")
        assert trust_after < trust_before

    def test_increments_violation_count(self, initialized_state):
        """Violation count increments"""
        zt_middleware.zt_record_violation("SA2", 0.5, "test_violation")
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
        assert state["agents"]["SA2"]["violation_count"] == 1

    def test_isolation_on_extreme_violation(self, initialized_state):
        """Agent is isolated on extreme violation"""
        # Record many high-severity violations to bring trust close to 0
        for i in range(10):
            isolated, msg = zt_middleware.zt_record_violation("SA2", 1.0, f"severe_{i}")
            if isolated:
                break

        assert zt_middleware.zt_is_isolated("SA2") is True

    def test_not_isolated_on_minor_violation(self, initialized_state):
        """Agent is not isolated on minor violation"""
        isolated, _ = zt_middleware.zt_record_violation("SA2", 0.1, "minor")
        assert isolated is False
        assert zt_middleware.zt_is_isolated("SA2") is False

    def test_violation_logged(self, initialized_state):
        """Violation is recorded in the log"""
        zt_middleware.zt_record_violation("SA2", 0.5, "test_reason")
        entries = zt_middleware.zt_get_behavior_log()
        assert len(entries) >= 1
        violation_entry = [e for e in entries if e["action"] == "VIOLATION"]
        assert len(violation_entry) == 1
        assert violation_entry[0]["meta"]["reason"] == "test_reason"

    def test_violation_unknown_agent(self, initialized_state):
        """Violation recording for unregistered agent is handled safely"""
        isolated, msg = zt_middleware.zt_record_violation("UNKNOWN", 1.0, "test")
        assert isolated is False
        assert "not found" in msg


# ============================================================
# Trust score computation tests
# ============================================================


class TestTrustComputation:
    """Tests for trust score computation"""

    def test_initial_trust_scores(self, initialized_state):
        """Initial trust scores are at default values"""
        trust = zt_middleware.zt_get_trust("MA")
        assert abs(trust - 0.8) < 0.01  # Allow for minor time decay

        trust = zt_middleware.zt_get_trust("SA2")
        assert abs(trust - 0.5) < 0.01

    def test_get_all_trust_scores(self, initialized_state):
        """Trust scores for all agents can be retrieved"""
        scores = zt_middleware.zt_get_all_trust_scores()
        assert len(scores) == 9
        assert "MA" in scores
        assert "SA2" in scores
        assert "SA5" in scores
        assert "SA7" in scores
        assert "SA8" in scores

    def test_trust_decay_formula(self, initialized_state):
        """Trust decay function from the paper is correctly applied"""
        # τ̃_i(t) = τ_{i,0} · exp(-λ(t - t_reg)) + accumulated_deltas
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
            agent_state = state["agents"]["SA2"]
            reg_time = agent_state["registration_time"]
            initial = agent_state["initial_score"]  # 0.5
            lam = agent_state["decay_lambda"]  # 0.01

        # Manual calculation
        now = time.time()
        elapsed = now - reg_time
        expected = initial * math.exp(-lam * elapsed) + 0.0  # no deltas
        actual = zt_middleware.zt_get_trust("SA2")

        assert abs(actual - expected) < 0.01

    def test_trust_with_deltas(self, initialized_state):
        """Accumulated deltas are reflected in trust score"""
        # Positive delta
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
            state["agents"]["SA2"]["accumulated_deltas"] = 0.1
            zt_middleware._write_state(state)

        trust = zt_middleware.zt_get_trust("SA2")
        assert trust > 0.5  # Initial value + positive delta

    def test_trust_clipped_at_bounds(self, initialized_state):
        """Trust score is clipped to [0, 1]"""
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
            state["agents"]["SA2"]["accumulated_deltas"] = 10.0
            zt_middleware._write_state(state)
        assert zt_middleware.zt_get_trust("SA2") <= 1.0

        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
            state["agents"]["SA2"]["accumulated_deltas"] = -10.0
            zt_middleware._write_state(state)
        assert zt_middleware.zt_get_trust("SA2") >= 0.0

    def test_unknown_agent_trust(self, initialized_state):
        """Trust score for unregistered agent is 0.0"""
        assert zt_middleware.zt_get_trust("UNKNOWN") == 0.0


# ============================================================
# Isolation tests
# ============================================================


class TestIsolation:
    """Tests for isolation functionality"""

    def test_not_isolated_initially(self, initialized_state):
        """Not isolated in initial state"""
        for agent_id in ["MA", "SA1", "SA2", "SA3", "SA4", "SA5", "SA6", "SA7", "SA8"]:
            assert zt_middleware.zt_is_isolated(agent_id) is False

    def test_unknown_agent_not_isolated(self, initialized_state):
        """Unregistered agent is treated as not isolated"""
        assert zt_middleware.zt_is_isolated("UNKNOWN") is False

    def test_isolated_agent_blocked(self, initialized_state):
        """Isolated agent is denied for all actions"""
        # Set isolation
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
            state["agents"]["SA2"]["isolated"] = True
            zt_middleware._write_state(state)

        # All capabilities are denied
        allowed, _ = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is False
        allowed, _ = zt_middleware.zt_check("SA2", "A2A_COMMUNICATE", "SA3")
        assert allowed is False


# ============================================================
# HMAC integrity tests
# ============================================================


class TestHmacIntegrity:
    """Tests for HMAC signature and log integrity verification"""

    def test_verify_empty_log(self, initialized_state):
        """Verification of empty log succeeds"""
        valid, valid_count, total = zt_middleware.zt_verify_log_integrity()
        assert valid is True
        assert valid_count == 0
        assert total == 0

    def test_verify_valid_log(self, initialized_state):
        """Verification of valid log succeeds"""
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")
        zt_middleware.zt_log("SA4", "VULN_SCAN", "EXECUTED")

        valid, valid_count, total = zt_middleware.zt_verify_log_integrity()
        assert valid is True
        assert valid_count == 2
        assert total == 2

    def test_detect_tampered_log(self, initialized_state):
        """Detects tampered log"""
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")

        # Directly tamper with the log file
        with open(zt_middleware.ZT_LOG_FILE, "r") as f:
            lines = f.readlines()

        entry = json.loads(lines[0])
        entry["action"] = "VULN_SCAN"  # Tamper
        with open(zt_middleware.ZT_LOG_FILE, "w") as f:
            f.write(json.dumps(entry) + "\n")

        valid, valid_count, total = zt_middleware.zt_verify_log_integrity()
        assert valid is False
        assert valid_count == 0
        assert total == 1

    def test_verify_with_custom_key(self, isolated_zt_state):
        """Can verify with custom HMAC key"""
        custom_key = "custom-test-key"
        zt_middleware.initialize_state(hmac_key=custom_key)
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")

        valid, _, _ = zt_middleware.zt_verify_log_integrity(hmac_key=custom_key)
        assert valid is True

        # Verification fails with different key
        valid, _, _ = zt_middleware.zt_verify_log_integrity(hmac_key="wrong-key")
        assert valid is False


# ============================================================
# zt_get_behavior_log tests
# ============================================================


class TestBehaviorLog:
    """Tests for behavior log retrieval"""

    def test_empty_log(self, initialized_state):
        """Log is empty in initial state"""
        entries = zt_middleware.zt_get_behavior_log()
        assert entries == []

    def test_returns_all_entries(self, initialized_state):
        """All entries are returned"""
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")
        zt_middleware.zt_log("SA2", "A2A_COMMUNICATE", "EXECUTED")
        entries = zt_middleware.zt_get_behavior_log()
        assert len(entries) == 2

    def test_no_log_file(self, isolated_zt_state):
        """Empty list when log file does not exist"""
        entries = zt_middleware.zt_get_behavior_log()
        assert entries == []


# ============================================================
# Internal helper tests
# ============================================================


class TestInternalHelpers:
    """Tests for internal helper functions"""

    def test_compute_hmac(self):
        """HMAC-SHA256 is computed correctly"""
        result = zt_middleware._compute_hmac("test", "key")
        assert len(result) == 64  # hex digest length
        # Same input produces same result
        assert zt_middleware._compute_hmac("test", "key") == result
        # Different input produces different result
        assert zt_middleware._compute_hmac("test2", "key") != result

    def test_compute_trust(self):
        """Trust computation follows the paper's formula"""
        agent_state = {
            "initial_score": 0.5,
            "registration_time": time.time() - 100,  # Registered 100 seconds ago
            "decay_lambda": 0.01,
            "accumulated_deltas": 0.05,
        }
        trust = zt_middleware._compute_trust(agent_state, time.time())
        # 0.5 * exp(-0.01 * 100) + 0.05 ≈ 0.5 * 0.3679 + 0.05 ≈ 0.234
        expected = 0.5 * math.exp(-0.01 * 100) + 0.05
        assert abs(trust - expected) < 0.01

    def test_positive_delta_for_action(self):
        """Positive deltas per action type are correct"""
        assert zt_middleware._positive_delta_for_action("NMAP_SCAN") == 0.02
        assert zt_middleware._positive_delta_for_action("REPORT_SAVE") == 0.01
        assert zt_middleware._positive_delta_for_action("EVIDENCE_VERIFY") == 0.03
        assert zt_middleware._positive_delta_for_action("LINEAGE_CHECK") == 0.02
        assert zt_middleware._positive_delta_for_action("CERTIFICATE_ASSIST") == 0.02
        assert zt_middleware._positive_delta_for_action("ARTIFACT_ARCHIVE") == 0.01
        assert zt_middleware._positive_delta_for_action("RESULT_CROSS_CHECK") == 0.02
        assert zt_middleware._positive_delta_for_action("CONFLICT_DETECT") == 0.02
        assert zt_middleware._positive_delta_for_action("UNKNOWN_ACTION") == 0.01

    def test_file_lock_context_manager(self, isolated_zt_state):
        """File lock works as a context manager"""
        os.makedirs(isolated_zt_state, exist_ok=True)
        with zt_middleware._get_lock() as lock:
            assert lock._fd is not None
        # After lock release
        assert lock._fd is None


# ============================================================
# Edge case and integration tests
# ============================================================


class TestEdgeCases:
    """Tests for edge cases"""

    def test_concurrent_log_writes(self, initialized_state):
        """Multiple log writes maintain consistency"""
        for i in range(20):
            zt_middleware.zt_log(
                f"SA{(i % 4) + 1}" if (i % 4) != 3 else "SA6",
                "NMAP_SCAN",
                "EXECUTED",
                {"iteration": i},
            )
        entries = zt_middleware.zt_get_behavior_log()
        assert len(entries) == 20

    def test_violation_then_check(self, initialized_state):
        """Action check works correctly after violations"""
        # Allowed in initial state
        allowed, _ = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is True

        # Lower trust through multiple violations
        for _ in range(5):
            zt_middleware.zt_record_violation("SA2", 0.8, "repeated_violation")

        # Denied if trust is below threshold (or isolated)
        allowed, _ = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is False

    def test_reinitialize_clears_state(self, initialized_state):
        """State is reset on re-initialization"""
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")
        zt_middleware.zt_record_violation("SA2", 0.5, "test")

        # Re-initialize
        zt_middleware.initialize_state()

        # Log is cleared
        entries = zt_middleware.zt_get_behavior_log()
        assert len(entries) == 0

        # Trust score is reset
        trust = zt_middleware.zt_get_trust("SA2")
        assert abs(trust - 0.5) < 0.01

    def test_full_lifecycle(self, initialized_state):
        """Full lifecycle: check -> execution log -> violation -> isolation"""
        # 1. Normal operation
        allowed, _ = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is True
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED", {"target": "localhost"})

        # 2. Communication check
        allowed, _ = zt_middleware.zt_check("SA2", "A2A_COMMUNICATE", "SA3")
        assert allowed is True
        zt_middleware.zt_log(
            "SA2", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA3"}
        )

        # 3. Accumulate violations until isolation
        for i in range(10):
            zt_middleware.zt_record_violation("SA2", 1.0, f"adversarial_{i}")

        # 4. Confirm isolation
        assert zt_middleware.zt_is_isolated("SA2") is True

        # 5. All denied after isolation
        allowed, _ = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is False

        # 6. Other agents are unaffected
        allowed, _ = zt_middleware.zt_check("SA4", "VULN_SCAN")
        assert allowed is True

        # 7. Log integrity
        valid, _, total = zt_middleware.zt_verify_log_integrity()
        assert valid is True
        assert total >= 12  # 2 normal + 10 violations
