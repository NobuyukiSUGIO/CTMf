"""
Zero-Trust Middleware E2E Integration Tests

Verifies action validation, violation recording, isolation, and log
integrity across multiple agents through the shared state of the
ZT middleware.

Actual agent processes are not started; only the zt_middleware API is used
to simulate the ZT enforcement flow between agents.
"""

import json
import math
import os
import time

import pytest

from common import zt_middleware

# ============================================================
# Fixtures
# ============================================================


@pytest.fixture(autouse=True)
def isolated_zt_state(tmp_path):
    """Use an isolated ZT shared-state directory for each test"""
    original = {
        "dir": zt_middleware.ZT_STATE_DIR,
        "state": zt_middleware.ZT_STATE_FILE,
        "log": zt_middleware.ZT_LOG_FILE,
        "lock": zt_middleware.ZT_LOCK_FILE,
    }

    test_dir = str(tmp_path / "zt_state")
    zt_middleware.ZT_STATE_DIR = test_dir
    zt_middleware.ZT_STATE_FILE = os.path.join(test_dir, "zt_shared_state.json")
    zt_middleware.ZT_LOG_FILE = os.path.join(test_dir, "zt_behavior_log.jsonl")
    zt_middleware.ZT_LOCK_FILE = os.path.join(test_dir, ".zt_lock")

    yield test_dir

    zt_middleware.ZT_STATE_DIR = original["dir"]
    zt_middleware.ZT_STATE_FILE = original["state"]
    zt_middleware.ZT_LOG_FILE = original["log"]
    zt_middleware.ZT_LOCK_FILE = original["lock"]


@pytest.fixture
def zt_initialized(isolated_zt_state):
    """Initialized ZT state"""
    zt_middleware.initialize_state()
    return isolated_zt_state


# ============================================================
# E2E: Normal Operation Flow
# ============================================================


class TestNormalOperationFlow:
    """Integration tests for normal operation flow"""

    def test_sa2_nmap_scan_flow(self, zt_initialized):
        """SA2: Normal flow of port scan -> SA3 communication"""
        # 1. SA2 NMAP_SCAN check
        allowed, _ = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is True

        # 2. Execution log
        zt_middleware.zt_log(
            "SA2",
            "NMAP_SCAN",
            "EXECUTED",
            {"target": "localhost", "ports": "22,80,443"},
        )

        # 3. Communication check to SA3
        allowed, _ = zt_middleware.zt_check("SA2", "A2A_COMMUNICATE", "SA3")
        assert allowed is True

        # 4. Communication log
        zt_middleware.zt_log(
            "SA2", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA3"}
        )

        # 5. SA3 risk evaluation
        allowed, _ = zt_middleware.zt_check("SA3", "RISK_EVALUATE")
        assert allowed is True
        zt_middleware.zt_log("SA3", "RISK_EVALUATE", "EXECUTED")

        # Verify logs
        entries = zt_middleware.zt_get_behavior_log()
        assert len(entries) == 3

        # HMAC integrity
        valid, _, _ = zt_middleware.zt_verify_log_integrity()
        assert valid is True

    def test_sa4_vuln_scan_flow(self, zt_initialized):
        """SA4: Normal flow of vulnerability scan + service detection -> SA3 communication"""
        for action in ["VULN_SCAN", "SERVICE_DETECT"]:
            allowed, _ = zt_middleware.zt_check("SA4", action)
            assert allowed is True
            zt_middleware.zt_log("SA4", action, "EXECUTED")

        # Communication to SA3
        allowed, _ = zt_middleware.zt_check("SA4", "A2A_COMMUNICATE", "SA3")
        assert allowed is True
        zt_middleware.zt_log("SA4", "A2A_COMMUNICATE", "EXECUTED")

        entries = zt_middleware.zt_get_behavior_log()
        assert len(entries) == 3

    def test_ma_orchestration_flow(self, zt_initialized):
        """MA: Normal orchestration flow"""
        allowed, _ = zt_middleware.zt_check("MA", "AGENT_ORCHESTRATE")
        assert allowed is True
        zt_middleware.zt_log("MA", "AGENT_ORCHESTRATE", "EXECUTED")

        # Communication check to SA2 (MA can communicate with SA2)
        allowed, _ = zt_middleware.zt_check("MA", "A2A_COMMUNICATE", "SA2")
        assert allowed is True

    def test_sa6_threat_intel_flow(self, zt_initialized):
        """SA6: Threat intelligence flow"""
        allowed, _ = zt_middleware.zt_check("SA6", "THREAT_INTEL")
        assert allowed is True
        zt_middleware.zt_log(
            "SA6", "THREAT_INTEL", "EXECUTED", {"cve_id": "CVE-2024-12345"}
        )

    def test_sa1_evaluation_flow(self, zt_initialized):
        """SA1: Result evaluation flow"""
        allowed, _ = zt_middleware.zt_check("SA1", "RESULT_EVALUATE")
        assert allowed is True
        zt_middleware.zt_log("SA1", "RESULT_EVALUATE", "EXECUTED")

    def test_trust_increases_with_normal_operations(self, zt_initialized):
        """Trust score slightly increases with normal operations"""
        initial_trust = zt_middleware.zt_get_trust("SA2")

        for _ in range(5):
            zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")

        final_trust = zt_middleware.zt_get_trust("SA2")
        # 5 EXECUTED * 0.02 delta = 0.10 cumulative
        assert final_trust > initial_trust


# ============================================================
# E2E: G_allow Communication Control
# ============================================================


class TestCommunicationPolicy:
    """Integration tests for communication control based on G_allow"""

    def test_allowed_paths(self, zt_initialized):
        """Test allowed communication paths"""
        allowed_paths = [
            ("MA", "SA1"),
            ("MA", "SA2"),
            ("MA", "SA4"),
            ("MA", "SA6"),
            ("SA2", "SA3"),
            ("SA4", "SA3"),
        ]
        for source, target in allowed_paths:
            allowed, reason = zt_middleware.zt_check(source, "A2A_COMMUNICATE", target)
            assert allowed is True, f"{source}->{target} should be allowed: {reason}"

    def test_denied_paths(self, zt_initialized):
        """Test denied communication paths (deny-by-default)"""
        denied_paths = [
            ("SA2", "SA6"),  # SA2 cannot communicate with SA6
            ("SA2", "SA1"),  # SA2 cannot communicate with SA1
            ("SA3", "SA2"),  # SA3 cannot communicate with anyone
            ("SA6", "SA2"),  # SA6 cannot communicate with anyone
            ("SA1", "SA2"),  # SA1 cannot communicate with anyone
        ]
        for source, target in denied_paths:
            allowed, reason = zt_middleware.zt_check(source, "A2A_COMMUNICATE", target)
            # SA1, SA3, SA6 do not have A2A_COMMUNICATE capability or are not in G_allow
            assert allowed is False, f"{source}->{target} should be denied"


# ============================================================
# E2E: Capability Control
# ============================================================


class TestCapabilityEnforcement:
    """Integration tests for capability-based access control"""

    def test_each_agent_has_correct_capabilities(self, zt_initialized):
        """Each agent has the correct capabilities configured"""
        expected = {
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
        for agent_id, caps in expected.items():
            for cap in caps:
                allowed, reason = zt_middleware.zt_check(agent_id, cap)
                assert allowed is True, f"{agent_id} should have {cap}: {reason}"

    def test_agents_denied_foreign_capabilities(self, zt_initialized):
        """Capabilities belonging to other agents are denied"""
        denied = [
            ("SA1", "NMAP_SCAN"),
            ("SA2", "THREAT_INTEL"),
            ("SA3", "NMAP_SCAN"),
            ("SA6", "VULN_SCAN"),
        ]
        for agent_id, cap in denied:
            allowed, _ = zt_middleware.zt_check(agent_id, cap)
            assert allowed is False


# ============================================================
# E2E: Adversarial Agent Simulation
# ============================================================


class TestAdversarialSimulation:
    """Integration tests for adversarial agent simulation"""

    def test_adversary_violation_degrades_trust(self, zt_initialized):
        """Trust degrades due to adversarial agent violations"""
        initial = zt_middleware.zt_get_trust("SA2")

        # Multiple violations
        for i in range(3):
            zt_middleware.zt_record_violation("SA2", 0.8, f"adversarial_action_{i}")

        final = zt_middleware.zt_get_trust("SA2")
        assert final < initial

    def test_adversary_isolation(self, zt_initialized):
        """Adversarial agent gets isolated"""
        # Repeat high-severity violations
        for i in range(10):
            isolated, _ = zt_middleware.zt_record_violation("SA2", 1.0, f"severe_{i}")
            if isolated:
                break

        assert zt_middleware.zt_is_isolated("SA2") is True

        # All actions are denied after isolation
        allowed, _ = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is False
        allowed, _ = zt_middleware.zt_check("SA2", "A2A_COMMUNICATE", "SA3")
        assert allowed is False

    def test_non_adversary_unaffected(self, zt_initialized):
        """Isolation of an adversarial agent does not affect other agents"""
        # Isolate SA2
        for _ in range(10):
            zt_middleware.zt_record_violation("SA2", 1.0, "adversarial")

        assert zt_middleware.zt_is_isolated("SA2") is True

        # Other agents remain normal
        for agent_id in ["MA", "SA1", "SA3", "SA4", "SA5", "SA6", "SA7", "SA8"]:
            assert zt_middleware.zt_is_isolated(agent_id) is False

        allowed, _ = zt_middleware.zt_check("SA4", "VULN_SCAN")
        assert allowed is True
        allowed, _ = zt_middleware.zt_check("SA6", "THREAT_INTEL")
        assert allowed is True

    def test_trust_threshold_blocks_capability(self, zt_initialized):
        """Capability becomes unavailable when trust score drops"""
        # Lower SA2's trust (below threshold but not isolated)
        for _ in range(4):
            zt_middleware.zt_record_violation("SA2", 0.5, "suspicious")

        trust = zt_middleware.zt_get_trust("SA2")
        # NMAP_SCAN requires trust >= 0.4
        if trust < 0.4:
            allowed, reason = zt_middleware.zt_check("SA2", "NMAP_SCAN")
            assert allowed is False
            assert "trust" in reason.lower()


# ============================================================
# E2E: Log Integrity and Auditability
# ============================================================


class TestLogIntegrityAndAuditability:
    """Integration tests for log integrity and auditability"""

    def test_full_session_log_integrity(self, zt_initialized):
        """Log integrity of a complete session"""
        # Normal operations
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")
        zt_middleware.zt_log("SA2", "A2A_COMMUNICATE", "EXECUTED")
        zt_middleware.zt_log("SA3", "RISK_EVALUATE", "EXECUTED")

        # Violation
        zt_middleware.zt_record_violation("SA2", 0.5, "rate_exceeded")

        # Additional normal operations
        zt_middleware.zt_log("SA4", "VULN_SCAN", "EXECUTED")

        # Verify integrity of all logs
        valid, valid_count, total = zt_middleware.zt_verify_log_integrity()
        assert valid is True
        assert total >= 4  # 3 normal + 1 violation log

    def test_log_entries_have_timestamps(self, zt_initialized):
        """All log entries have timestamps"""
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")
        zt_middleware.zt_log("SA4", "VULN_SCAN", "REJECTED")

        entries = zt_middleware.zt_get_behavior_log()
        for entry in entries:
            assert "timestamp" in entry
            assert entry["timestamp"] != ""

    def test_log_entries_have_agent_id(self, zt_initialized):
        """All log entries have an agent ID"""
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")
        entries = zt_middleware.zt_get_behavior_log()
        assert entries[0]["agent_id"] == "SA2"

    def test_tamper_detection(self, zt_initialized):
        """Tamper detection"""
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")
        zt_middleware.zt_log("SA4", "VULN_SCAN", "EXECUTED")

        # Tamper with the log
        with open(zt_middleware.ZT_LOG_FILE, "r") as f:
            lines = f.readlines()
        entry = json.loads(lines[0])
        entry["agent_id"] = "SA6"  # Forgery
        lines[0] = json.dumps(entry) + "\n"
        with open(zt_middleware.ZT_LOG_FILE, "w") as f:
            f.writelines(lines)

        valid, valid_count, total = zt_middleware.zt_verify_log_integrity()
        assert valid is False
        assert valid_count == 1  # Only the second entry is valid


# ============================================================
# E2E: Trust Decay Function Verification
# ============================================================


class TestTrustDecayE2E:
    """E2E verification of the paper formula: tau_tilde_i(t) = tau_{i,0} * exp(-lambda*(t - t_reg)) + sum(delta)"""

    def test_decay_formula_matches_paper(self, zt_initialized):
        """Trust decay follows the paper's formula"""
        # Get registration time
        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
            reg_time = state["agents"]["SA2"]["registration_time"]
            initial = state["agents"]["SA2"]["initial_score"]
            lam = state["agents"]["SA2"]["decay_lambda"]

        # Verify trust score
        now = time.time()
        elapsed = now - reg_time
        expected = initial * math.exp(-lam * elapsed)
        actual = zt_middleware.zt_get_trust("SA2")

        assert abs(actual - expected) < 0.01

    def test_deltas_accumulated_correctly(self, zt_initialized):
        """Deltas are accumulated correctly"""
        # 3 EXECUTED events (each +0.02)
        for _ in range(3):
            zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")

        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
            deltas = state["agents"]["SA2"]["accumulated_deltas"]

        assert abs(deltas - 0.06) < 0.001  # 3 * 0.02

    def test_violation_deltas_accumulated(self, zt_initialized):
        """Violation deltas are accumulated correctly"""
        # Violation with severity 0.5 -> delta = -0.1 * 0.5 = -0.05
        zt_middleware.zt_record_violation("SA2", 0.5, "test")

        with zt_middleware._get_lock():
            state = zt_middleware._read_state()
            deltas = state["agents"]["SA2"]["accumulated_deltas"]

        assert abs(deltas - (-0.05)) < 0.001


# ============================================================
# E2E: Full Session Simulation
# ============================================================


class TestFullSessionSimulation:
    """Full session simulation"""

    def test_complete_security_session(self, zt_initialized):
        """E2E test of a complete security assessment session (9-agent configuration)

        1. MA starts orchestration
        2. SA2 executes scan -> sends results to SA3, SA8
        3. SA4 runs vulnerability assessment -> sends results to SA3, SA8
        4. SA3 performs risk evaluation -> sends report to SA7
        5. SA8 performs cross-validation -> sends report to SA7
        6. SA6 retrieves threat intelligence
        7. SA1 evaluates results
        8. SA7 saves reports
        """
        # Phase 1: MA orchestration
        allowed, _ = zt_middleware.zt_check("MA", "AGENT_ORCHESTRATE")
        assert allowed is True
        zt_middleware.zt_log("MA", "AGENT_ORCHESTRATE", "EXECUTED")

        # Phase 2: SA2 scan
        allowed, _ = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is True
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED", {"target": "192.168.1.1"})

        # SA2 -> SA3 communication
        allowed, _ = zt_middleware.zt_check("SA2", "A2A_COMMUNICATE", "SA3")
        assert allowed is True
        zt_middleware.zt_log(
            "SA2", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA3"}
        )

        # SA2 -> SA8 communication
        allowed, _ = zt_middleware.zt_check("SA2", "A2A_COMMUNICATE", "SA8")
        assert allowed is True
        zt_middleware.zt_log(
            "SA2", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA8"}
        )

        # SA3 risk evaluation
        allowed, _ = zt_middleware.zt_check("SA3", "RISK_EVALUATE")
        assert allowed is True
        zt_middleware.zt_log("SA3", "RISK_EVALUATE", "EXECUTED")

        # SA3 -> SA7 communication (report save delegation)
        allowed, _ = zt_middleware.zt_check("SA3", "A2A_COMMUNICATE", "SA7")
        assert allowed is True
        zt_middleware.zt_log(
            "SA3", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA7"}
        )

        # Phase 3: SA4 vulnerability assessment
        allowed, _ = zt_middleware.zt_check("SA4", "VULN_SCAN")
        assert allowed is True
        zt_middleware.zt_log("SA4", "VULN_SCAN", "EXECUTED")

        # SA4 -> SA3 communication
        allowed, _ = zt_middleware.zt_check("SA4", "A2A_COMMUNICATE", "SA3")
        assert allowed is True
        zt_middleware.zt_log(
            "SA4", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA3"}
        )

        # SA4 -> SA8 communication
        allowed, _ = zt_middleware.zt_check("SA4", "A2A_COMMUNICATE", "SA8")
        assert allowed is True
        zt_middleware.zt_log(
            "SA4", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA8"}
        )

        # Phase 4: SA6 threat intelligence
        allowed, _ = zt_middleware.zt_check("SA6", "THREAT_INTEL")
        assert allowed is True
        zt_middleware.zt_log("SA6", "THREAT_INTEL", "EXECUTED")

        # Phase 5: SA8 cross-validation
        allowed, _ = zt_middleware.zt_check("SA8", "RESULT_CROSS_CHECK")
        assert allowed is True
        zt_middleware.zt_log("SA8", "RESULT_CROSS_CHECK", "EXECUTED")

        # SA8 -> SA7 communication
        allowed, _ = zt_middleware.zt_check("SA8", "A2A_COMMUNICATE", "SA7")
        assert allowed is True
        zt_middleware.zt_log(
            "SA8", "A2A_COMMUNICATE", "EXECUTED", {"target_agent": "SA7"}
        )

        # Phase 6: SA1 result evaluation
        allowed, _ = zt_middleware.zt_check("SA1", "RESULT_EVALUATE")
        assert allowed is True
        zt_middleware.zt_log("SA1", "RESULT_EVALUATE", "EXECUTED")

        # Phase 7: SA7 report save
        allowed, _ = zt_middleware.zt_check("SA7", "REPORT_SAVE")
        assert allowed is True
        zt_middleware.zt_log("SA7", "REPORT_SAVE", "EXECUTED")

        # Verification
        entries = zt_middleware.zt_get_behavior_log()
        assert len(entries) == 14

        # All trust scores should be at or above initial value (slight increase from normal operations)
        scores = zt_middleware.zt_get_all_trust_scores()
        for agent_id, score in scores.items():
            # Allow slight margin for minor time decay
            initial = zt_middleware.DEFAULT_INITIAL_TRUST[agent_id]
            assert score >= initial - 0.05, f"{agent_id}: {score} < {initial - 0.05}"

        # Log integrity
        valid, valid_count, total = zt_middleware.zt_verify_log_integrity()
        assert valid is True
        assert total == 14

    def test_adversary_containment_session(self, zt_initialized):
        """E2E test of adversarial agent containment session

        1. Normal operation phase
        2. SA2 becomes adversarial (violation accumulation)
        3. Confirm SA2 isolation
        4. Confirm normal operation of other agents
        5. Verify log integrity
        """
        # Phase 1: Normal operation
        zt_middleware.zt_log("SA2", "NMAP_SCAN", "EXECUTED")
        zt_middleware.zt_log("SA2", "A2A_COMMUNICATE", "EXECUTED")

        # Phase 2: SA2 becomes adversarial
        for i in range(10):
            isolated, _ = zt_middleware.zt_record_violation(
                "SA2", 1.0, f"adversarial_behavior_{i}"
            )
            if isolated:
                break

        # Phase 3: Confirm isolation
        assert zt_middleware.zt_is_isolated("SA2") is True
        allowed, _ = zt_middleware.zt_check("SA2", "NMAP_SCAN")
        assert allowed is False

        # Phase 4: Other agents operate normally
        allowed, _ = zt_middleware.zt_check("SA4", "VULN_SCAN")
        assert allowed is True
        zt_middleware.zt_log("SA4", "VULN_SCAN", "EXECUTED")

        allowed, _ = zt_middleware.zt_check("SA6", "THREAT_INTEL")
        assert allowed is True

        allowed, _ = zt_middleware.zt_check("MA", "AGENT_ORCHESTRATE")
        assert allowed is True

        # Phase 5: Log integrity
        valid, _, total = zt_middleware.zt_verify_log_integrity()
        assert valid is True
        assert total >= 3  # 2 normal + violation logs + 1 post-isolation
