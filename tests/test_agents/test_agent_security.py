"""
Unit tests for agent_security.py

Verifies the following components changed in Phase 1-3:
  - TrustScore: registration_time / accumulated_deltas fields added
  - TrustDecayFunction: paper formula tau_tilde_i(t) = tau_{i,0} * exp(-lambda(t - t_reg)) + sum(delta)
  - AgentTrustManager: register_agent / record_verified_action / record_violation / get_trust
  - DamageContainmentEngine: compute_lin_acc / compute_damage_radius (discrete version) / should_isolate
  - ZeroTrustFramework: integration tests

agent_security.py has no external dependencies (Python standard library only),
so it is not affected by the boto3/strands mocks in conftest.py.
"""

import math
import time

import pytest

from agent_security import (
    DEFAULT_COMMUNICATION_GRAPH,
    AgentCapability,
    AgentTrustManager,
    AnomalyDetector,
    BehaviorLogEntry,
    BehaviorLogger,
    CapabilityController,
    DamageContainmentEngine,
    TrustDecayFunction,
    TrustLevel,
    TrustScore,
    ZeroTrustAction,
    ZeroTrustFramework,
    ZeroTrustVerifier,
)

# ============================================================
# Phase 1: TrustScore & TrustDecayFunction Tests
# ============================================================


class TestTrustScore:
    """Tests for the TrustScore data model"""

    def test_default_values(self):
        """Default values are correct"""
        ts = TrustScore()
        assert ts.current_score == 0.5
        assert ts.initial_score == 0.5
        assert ts.decay_lambda == 0.01
        assert ts.accumulated_deltas == 0.0
        assert ts.violation_count == 0
        assert ts.verified_action_count == 0
        assert ts.registration_time > 0

    def test_custom_values(self):
        """Custom values can be set"""
        now = time.time()
        ts = TrustScore(
            current_score=0.8,
            initial_score=0.8,
            decay_lambda=0.02,
            registration_time=now - 100,
            accumulated_deltas=0.1,
        )
        assert ts.initial_score == 0.8
        assert ts.accumulated_deltas == 0.1
        assert ts.registration_time < now

    def test_registration_time_set_on_creation(self):
        """registration_time is automatically set on creation"""
        before = time.time()
        ts = TrustScore()
        after = time.time()
        assert before <= ts.registration_time <= after


class TestTrustDecayFunction:
    """Tests for verifying the TrustDecayFunction paper formula"""

    def test_no_decay_at_registration(self):
        """No decay immediately after registration"""
        now = time.time()
        ts = TrustScore(
            initial_score=0.5,
            registration_time=now,
            accumulated_deltas=0.0,
        )
        result = TrustDecayFunction.compute(ts, now)
        assert abs(result - 0.5) < 1e-6

    def test_decay_over_time(self):
        """Initial trust decays over time"""
        now = time.time()
        ts = TrustScore(
            initial_score=0.5,
            registration_time=now - 100,
            decay_lambda=0.01,
            accumulated_deltas=0.0,
        )
        result = TrustDecayFunction.compute(ts, now)
        expected = 0.5 * math.exp(-0.01 * 100)
        assert abs(result - expected) < 1e-6

    def test_deltas_not_decayed(self):
        """Deltas are added without decay (paper formula)"""
        now = time.time()
        ts = TrustScore(
            initial_score=0.5,
            registration_time=now - 100,
            decay_lambda=0.01,
            accumulated_deltas=0.2,
        )
        result = TrustDecayFunction.compute(ts, now)
        expected = 0.5 * math.exp(-0.01 * 100) + 0.2
        assert abs(result - expected) < 1e-6

    def test_clip_upper_bound(self):
        """Result is clipped to 1.0"""
        now = time.time()
        ts = TrustScore(
            initial_score=0.8,
            registration_time=now,
            accumulated_deltas=0.5,
        )
        result = TrustDecayFunction.compute(ts, now)
        assert result == 1.0

    def test_clip_lower_bound(self):
        """Result is clipped to 0.0"""
        now = time.time()
        ts = TrustScore(
            initial_score=0.5,
            registration_time=now,
            accumulated_deltas=-1.0,
        )
        result = TrustDecayFunction.compute(ts, now)
        assert result == 0.0

    def test_positive_delta(self):
        """Positive delta for verified actions is correct"""
        delta = TrustDecayFunction.compute_delta_for_verified_action("scan_complete")
        assert delta == 0.02
        delta = TrustDecayFunction.compute_delta_for_verified_action("unknown")
        assert delta == 0.01

    def test_violation_delta(self):
        """Negative delta for violations is correct (asymmetric design)"""
        delta = TrustDecayFunction.compute_delta_for_violation(1.0)
        assert delta == -0.1
        delta = TrustDecayFunction.compute_delta_for_violation(0.5)
        assert abs(delta - (-0.05)) < 1e-6
        delta = TrustDecayFunction.compute_delta_for_violation(0.0)
        assert delta == 0.0

    def test_large_elapsed_time(self):
        """Initial trust approaches 0 with very large elapsed time"""
        now = time.time()
        ts = TrustScore(
            initial_score=1.0,
            registration_time=now - 100000,
            decay_lambda=0.01,
            accumulated_deltas=0.0,
        )
        result = TrustDecayFunction.compute(ts, now)
        assert result < 0.001  # 1.0 * exp(-1000) ≈ 0


class TestAgentTrustManager:
    """Tests for AgentTrustManager"""

    def test_register_and_get_trust(self):
        """Agent registration and trust score retrieval"""
        mgr = AgentTrustManager()
        mgr.register_agent("SA2", initial_score=0.5)
        profile = mgr.get_trust("SA2")
        assert profile is not None
        assert abs(profile.current_score - 0.5) < 0.01

    def test_unknown_agent(self):
        """Unregistered agent returns None"""
        mgr = AgentTrustManager()
        assert mgr.get_trust("UNKNOWN") is None

    def test_record_verified_action_increases_trust(self):
        """Trust increases slightly with verified actions"""
        mgr = AgentTrustManager()
        mgr.register_agent("SA2", initial_score=0.5)
        before = mgr.get_trust("SA2").current_score
        mgr.record_verified_action("SA2", "scan_complete")
        after = mgr.get_trust("SA2").current_score
        assert after > before

    def test_record_verified_action_updates_deltas(self):
        """Verified action is added to accumulated_deltas"""
        mgr = AgentTrustManager()
        mgr.register_agent("SA2", initial_score=0.5)
        mgr.record_verified_action("SA2", "scan_complete")
        profile = mgr.get_trust("SA2")
        assert profile.accumulated_deltas > 0

    def test_record_violation_decreases_trust(self):
        """Trust decreases on violation"""
        mgr = AgentTrustManager()
        mgr.register_agent("SA2", initial_score=0.5)
        before = mgr.get_trust("SA2").current_score
        mgr.record_violation("SA2", severity=0.5)
        after = mgr.get_trust("SA2").current_score
        assert after < before

    def test_record_violation_updates_deltas(self):
        """Violation is added to accumulated_deltas"""
        mgr = AgentTrustManager()
        mgr.register_agent("SA2", initial_score=0.5)
        mgr.record_violation("SA2", severity=1.0)
        profile = mgr.get_trust("SA2")
        assert profile.accumulated_deltas < 0

    def test_record_violation_increments_count(self):
        """Violation count increases"""
        mgr = AgentTrustManager()
        mgr.register_agent("SA2")
        mgr.record_violation("SA2", severity=0.5)
        profile = mgr.get_trust("SA2")
        assert profile.violation_count == 1

    def test_get_trust_level(self):
        """Trust level retrieval"""
        mgr = AgentTrustManager()
        mgr.register_agent("SA2", initial_score=0.5)
        level = mgr.get_trust_level("SA2")
        assert level == TrustLevel.MODERATE

    def test_meets_threshold(self):
        """Threshold check"""
        mgr = AgentTrustManager()
        mgr.register_agent("MA", initial_score=0.8)
        assert mgr.meets_threshold("MA", TrustLevel.MODERATE) is True
        assert mgr.meets_threshold("MA", TrustLevel.HIGH) is True

    def test_get_all_profiles(self):
        """Get all profiles"""
        mgr = AgentTrustManager()
        mgr.register_agent("MA", initial_score=0.8)
        mgr.register_agent("SA2", initial_score=0.5)
        profiles = mgr.get_all_profiles()
        assert "MA" in profiles
        assert "SA2" in profiles
        assert profiles["MA"].initial_score == 0.8

    def test_registration_time_persists(self):
        """registration_time persists after registration"""
        mgr = AgentTrustManager()
        before = time.time()
        mgr.register_agent("SA2", initial_score=0.5)
        after = time.time()
        profile = mgr.get_trust("SA2")
        assert before <= profile.registration_time <= after


# ============================================================
# Phase 2: LinAcc Tests
# ============================================================


class TestLinAcc:
    """Tests for DamageContainmentEngine.compute_lin_acc"""

    def _make_log_entry(
        self,
        agent_id: str,
        target: str,
        action: str = "communicate",
    ) -> BehaviorLogEntry:
        """Create a BehaviorLogEntry for testing (MSG/ACCEPTED = conforms to IsAccepted predicate)"""
        return BehaviorLogEntry(
            entry_id=0,
            timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
            agent_id=agent_id,
            action=action,
            target_agent=target,
            capability_used=None,
            payload_hash="",
            log_type="MSG",
            status="ACCEPTED",
            hmac_signature="",
            prev_entry_hash="",
        )

    def test_self_reference(self):
        """LinAcc to self is always True"""
        engine = DamageContainmentEngine()
        assert engine.compute_lin_acc("SA2", "SA2", []) is True

    def test_no_log_entries(self):
        """Unreachable when log is empty"""
        engine = DamageContainmentEngine()
        assert engine.compute_lin_acc("SA2", "SA3", []) is False

    def test_direct_communication(self):
        """Reachable when direct communication exists in log"""
        engine = DamageContainmentEngine()
        log = [self._make_log_entry("SA2", "SA3")]
        assert engine.compute_lin_acc("SA2", "SA3", log) is True

    def test_transitive_communication(self):
        """Transitive communication (chain like SA2->SA3->SA1)"""
        engine = DamageContainmentEngine()
        log = [
            self._make_log_entry("SA2", "SA3"),
            self._make_log_entry("SA3", "SA1"),
        ]
        assert engine.compute_lin_acc("SA2", "SA1", log) is True

    def test_no_path(self):
        """When no path exists"""
        engine = DamageContainmentEngine()
        log = [
            self._make_log_entry("SA2", "SA3"),
            self._make_log_entry("SA4", "SA1"),
        ]
        assert engine.compute_lin_acc("SA2", "SA1", log) is False

    def test_ignores_entries_without_target(self):
        """Entries with target_agent=None are ignored"""
        engine = DamageContainmentEngine()
        log = [
            BehaviorLogEntry(
                entry_id=0,
                timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
                agent_id="SA2",
                action="scan",
                target_agent=None,
                capability_used="NMAP_SCAN",
                payload_hash="",
                hmac_signature="",
                prev_entry_hash="",
            ),
        ]
        assert engine.compute_lin_acc("SA2", "SA3", log) is False

    def test_complex_graph(self):
        """Reachability in a complex graph"""
        engine = DamageContainmentEngine()
        log = [
            self._make_log_entry("MA", "SA2"),
            self._make_log_entry("SA2", "SA3"),
            self._make_log_entry("MA", "SA4"),
            self._make_log_entry("SA4", "SA3"),
        ]
        # MA -> SA2 -> SA3
        assert engine.compute_lin_acc("MA", "SA3", log) is True
        # SA3 -> MA (no reverse path)
        assert engine.compute_lin_acc("SA3", "MA", log) is False

    def test_rejected_messages_excluded(self):
        """REJECTED messages are excluded from the LinAcc reachability graph"""
        engine = DamageContainmentEngine()
        log = [
            BehaviorLogEntry(
                entry_id=0,
                timestamp="",
                agent_id="SA2",
                action="communicate",
                target_agent="SA3",
                capability_used=None,
                payload_hash="",
                log_type="MSG",
                status="REJECTED",
                hmac_signature="",
                prev_entry_hash="",
            ),
        ]
        # REJECTED, so no reachability path from SA2 to SA3
        assert engine.compute_lin_acc("SA2", "SA3", log) is False

    def test_act_entries_excluded(self):
        """ACT type entries (tool execution) are not included in the LinAcc reachability graph"""
        engine = DamageContainmentEngine()
        log = [
            BehaviorLogEntry(
                entry_id=0,
                timestamp="",
                agent_id="SA2",
                action="nmap_scan",
                target_agent="SA3",
                capability_used="NMAP_SCAN",
                payload_hash="",
                log_type="ACT",
                status="EXECUTED",
                hmac_signature="",
                prev_entry_hash="",
            ),
        ]
        assert engine.compute_lin_acc("SA2", "SA3", log) is False


# ============================================================
# Phase 3: Damage Radius Tests
# ============================================================


class TestDamageRadius:
    """Tests for DamageContainmentEngine damage radius"""

    def _make_log_entry(self, agent_id, target):
        return BehaviorLogEntry(
            entry_id=0,
            timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
            agent_id=agent_id,
            action="communicate",
            target_agent=target,
            capability_used=None,
            payload_hash="",
            log_type="MSG",
            status="ACCEPTED",
            hmac_signature="",
            prev_entry_hash="",
        )

    def test_dr_with_log_no_communication(self):
        """DR=0 when log exists but no communication"""
        engine = DamageContainmentEngine(
            communication_graph=DEFAULT_COMMUNICATION_GRAPH,
        )
        dr = engine.compute_damage_radius("SA2", behavior_log=[])
        assert dr == 0

    def test_dr_with_log_direct_communication(self):
        """DR=1 when SA2->SA3 communication exists in log"""
        engine = DamageContainmentEngine(
            communication_graph=DEFAULT_COMMUNICATION_GRAPH,
        )
        log = [self._make_log_entry("SA2", "SA3")]
        dr = engine.compute_damage_radius("SA2", behavior_log=log)
        assert dr == 1

    def test_dr_ma_with_full_communication(self):
        """When MA has communicated with all agents"""
        engine = DamageContainmentEngine(
            communication_graph=DEFAULT_COMMUNICATION_GRAPH,
        )
        log = [
            self._make_log_entry("MA", "SA1"),
            self._make_log_entry("MA", "SA2"),
            self._make_log_entry("MA", "SA4"),
            self._make_log_entry("MA", "SA5"),
            self._make_log_entry("MA", "SA6"),
            self._make_log_entry("SA2", "SA3"),
            self._make_log_entry("SA2", "SA8"),
            self._make_log_entry("SA8", "SA7"),
        ]
        dr = engine.compute_damage_radius("MA", behavior_log=log)
        # MA->SA1, MA->SA2->SA3, MA->SA2->SA8->SA7, MA->SA4, MA->SA5, MA->SA6 = 8
        assert dr == 8

    def test_dr_legacy_fallback(self):
        """Legacy DR is returned when behavior_log=None"""
        engine = DamageContainmentEngine(
            communication_graph=DEFAULT_COMMUNICATION_GRAPH,
        )
        dr = engine.compute_damage_radius("SA2", trust_score=0.3, elapsed_time=10.0)
        assert isinstance(dr, int)
        assert dr >= 0

    def test_dr_isolated_agent_count(self):
        """DR of an isolated agent"""
        engine = DamageContainmentEngine(
            communication_graph={"SA1": set()},
            agent_ids=["SA1"],
        )
        dr = engine.compute_damage_radius("SA1", behavior_log=[])
        assert dr == 0


class TestShouldIsolate:
    """Tests for should_isolate"""

    def test_untrusted_always_isolated(self):
        """UNTRUSTED always recommends isolation"""
        engine = DamageContainmentEngine()
        assert engine.should_isolate("SA2", trust_score=0.0) is True

    def test_high_trust_not_isolated(self):
        """Not isolated with high trust score"""
        engine = DamageContainmentEngine()
        assert engine.should_isolate("SA2", trust_score=0.8, behavior_log=[]) is False

    def test_dr_exceeds_threshold(self):
        """Isolate when DR exceeds threshold"""
        engine = DamageContainmentEngine(
            communication_graph=DEFAULT_COMMUNICATION_GRAPH,
        )
        log = [
            BehaviorLogEntry(
                entry_id=0,
                timestamp="",
                agent_id="MA",
                action="comm",
                target_agent="SA1",
                capability_used=None,
                payload_hash="",
                log_type="MSG",
                status="ACCEPTED",
                hmac_signature="",
                prev_entry_hash="",
            ),
            BehaviorLogEntry(
                entry_id=1,
                timestamp="",
                agent_id="MA",
                action="comm",
                target_agent="SA2",
                capability_used=None,
                payload_hash="",
                log_type="MSG",
                status="ACCEPTED",
                hmac_signature="",
                prev_entry_hash="",
            ),
            BehaviorLogEntry(
                entry_id=2,
                timestamp="",
                agent_id="MA",
                action="comm",
                target_agent="SA4",
                capability_used=None,
                payload_hash="",
                log_type="MSG",
                status="ACCEPTED",
                hmac_signature="",
                prev_entry_hash="",
            ),
            BehaviorLogEntry(
                entry_id=3,
                timestamp="",
                agent_id="SA2",
                action="comm",
                target_agent="SA3",
                capability_used=None,
                payload_hash="",
                log_type="MSG",
                status="ACCEPTED",
                hmac_signature="",
                prev_entry_hash="",
            ),
            BehaviorLogEntry(
                entry_id=4,
                timestamp="",
                agent_id="MA",
                action="comm",
                target_agent="SA6",
                capability_used=None,
                payload_hash="",
                log_type="MSG",
                status="ACCEPTED",
                hmac_signature="",
                prev_entry_hash="",
            ),
        ]
        # MA has DR=5, threshold=2
        result = engine.should_isolate(
            "MA",
            trust_score=0.3,
            dr_threshold=2,
            behavior_log=log,
        )
        assert result is True


# ============================================================
# ZeroTrustFramework Integration Tests
# ============================================================


class TestZeroTrustFramework:
    """Integration tests for ZeroTrustFramework"""

    def _make_fw(self):
        """Initialize the framework and return it with agents already registered"""
        fw = ZeroTrustFramework()
        fw.register_default_agents()
        return fw

    def test_framework_initialization(self):
        """Framework initialization"""
        fw = ZeroTrustFramework()
        assert fw is not None

    def test_registered_agents(self):
        """9 agents are registered"""
        fw = self._make_fw()
        profiles = fw.trust_manager.get_all_profiles()
        assert "MA" in profiles
        assert "SA1" in profiles
        assert "SA2" in profiles
        assert "SA3" in profiles
        assert "SA4" in profiles
        assert "SA5" in profiles
        assert "SA6" in profiles
        assert "SA7" in profiles
        assert "SA8" in profiles
        assert len(profiles) == 9

    def test_initial_trust_scores(self):
        """Initial trust scores are correct"""
        fw = self._make_fw()
        ma_trust = fw.trust_manager.get_trust("MA")
        assert abs(ma_trust.initial_score - 0.8) < 0.01
        sa2_trust = fw.trust_manager.get_trust("SA2")
        assert abs(sa2_trust.initial_score - 0.5) < 0.01

    def test_capability_enforcement(self):
        """Capability control functions correctly"""
        fw = self._make_fw()
        # SA2 should have NMAP_SCAN
        sa2_caps = fw.capability_controller.get_agent_capabilities("SA2")
        assert AgentCapability.NMAP_SCAN in sa2_caps
        # SA2 should NOT have THREAT_INTEL
        assert AgentCapability.THREAT_INTEL not in sa2_caps

    def test_verify_action_flow(self):
        """Action verification flow works correctly"""
        fw = self._make_fw()
        action, reason = fw.verifier.verify_pre_action(
            agent_id="SA2",
            capability=AgentCapability.NMAP_SCAN,
            target_agent=None,
        )
        assert action == ZeroTrustAction.ALLOW

    def test_communication_graph(self):
        """Communication graph is correctly configured"""
        fw = self._make_fw()
        # MA -> SA2 is allowed
        reachable = fw.damage_engine._compute_reachable("MA")
        assert "SA2" in reachable
        assert "SA5" in reachable  # MA -> SA5
        # SA1 cannot reach anyone
        reachable = fw.damage_engine._compute_reachable("SA1")
        assert len(reachable) == 0
        # SA7 is receive-only (no outgoing)
        reachable = fw.damage_engine._compute_reachable("SA7")
        assert len(reachable) == 0

    def test_new_agent_capabilities(self):
        """Capabilities for SA5/SA7/SA8 are correctly configured"""
        fw = self._make_fw()
        sa5_caps = fw.capability_controller.get_agent_capabilities("SA5")
        assert AgentCapability.EVIDENCE_VERIFY in sa5_caps
        assert AgentCapability.LINEAGE_CHECK in sa5_caps
        assert AgentCapability.CERTIFICATE_ASSIST in sa5_caps

        sa7_caps = fw.capability_controller.get_agent_capabilities("SA7")
        assert AgentCapability.REPORT_SAVE in sa7_caps
        assert AgentCapability.ARTIFACT_ARCHIVE in sa7_caps

        sa8_caps = fw.capability_controller.get_agent_capabilities("SA8")
        assert AgentCapability.RESULT_CROSS_CHECK in sa8_caps
        assert AgentCapability.CONFLICT_DETECT in sa8_caps
        assert AgentCapability.A2A_COMMUNICATE in sa8_caps

    def test_privilege_separation(self):
        """MA and SA3 do not have REPORT_SAVE (centralized in SA7)"""
        fw = self._make_fw()
        ma_caps = fw.capability_controller.get_agent_capabilities("MA")
        assert AgentCapability.REPORT_SAVE not in ma_caps
        sa3_caps = fw.capability_controller.get_agent_capabilities("SA3")
        assert AgentCapability.REPORT_SAVE not in sa3_caps


# ============================================================
# BehaviorLogger Tests (LinAcc foundation)
# ============================================================


class TestBehaviorLogger:
    """Tests for BehaviorLogger"""

    def test_log_action(self):
        """Action log recording"""
        logger = BehaviorLogger()
        entry = logger.log_action("SA2", "nmap_scan", target_agent="SA3")
        assert entry.agent_id == "SA2"
        assert entry.target_agent == "SA3"

    def test_hmac_signature(self):
        """HMAC signature is attached"""
        logger = BehaviorLogger()
        entry = logger.log_action("SA2", "nmap_scan")
        assert entry.hmac_signature != ""
        assert len(entry.hmac_signature) == 64  # SHA256 hex

    def test_chain_integrity(self):
        """Chain hash integrity"""
        logger = BehaviorLogger()
        e1 = logger.log_action("SA2", "scan1")
        e2 = logger.log_action("SA2", "scan2")
        # e1's prev_entry_hash is empty (first entry)
        assert e1.prev_entry_hash == ""
        # e2's prev_entry_hash is non-empty (hash of previous entry)
        assert e2.prev_entry_hash != ""
        # Entire chain is verifiable
        valid, count = logger.verify_chain()
        assert valid is True
        assert count == 2

    def test_entries_stored(self):
        """Entries are stored in the internal list"""
        logger = BehaviorLogger()
        logger.log_action("SA2", "scan")
        logger.log_action("SA4", "vuln")
        assert len(logger._entries) == 2
