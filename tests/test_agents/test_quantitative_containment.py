"""Tests for quantitative_containment (unknown-corruption damage bound)."""

import copy
import itertools
import random
from fractions import Fraction

import pytest

from agent_security import BehaviorLogger
from formal_verification import (
    LogType,
    TypedLogEntry,
    adapt_behavior_log_entry,
    verify_auditability,
)
from quantitative_containment import (
    DamageBudgetGuard,
    DamageWeightPolicy,
    LogVerificationError,
    ProvenanceGraph,
    additive_bound,
    candidate_count,
    coarse_theorem2_bound,
    coverage,
    dual_upper_bound,
    exact_bound,
    extract_unknown_corruption_certificate,
    lp_dual_bound,
    oracle_bound,
    static_reach_bound,
    total_bound,
    verify_quantitative_containment,
    verify_unknown_corruption_certificate,
)

KEY = "test-key"


def _pipeline_log():
    """SA2 scans, forwards to SA3; SA4 forwards to SA3; SA3 → SA7 saves; SA4 scans."""
    bl = BehaviorLogger(KEY)
    bl.log_action("SA2", "scan", capability_used="NMAP_SCAN")
    bl.log_action(
        "SA2",
        "fwd",
        target_agent="SA3",
        capability_used="A2A_COMMUNICATE",
        log_type="MSG",
        status="ACCEPTED",
    )
    bl.log_action(
        "SA4",
        "fwd",
        target_agent="SA3",
        capability_used="A2A_COMMUNICATE",
        log_type="MSG",
        status="ACCEPTED",
    )
    bl.log_action("SA3", "risk", capability_used="RISK_EVALUATE")
    bl.log_action(
        "SA3",
        "fwd",
        target_agent="SA7",
        capability_used="A2A_COMMUNICATE",
        log_type="MSG",
        status="ACCEPTED",
    )
    bl.log_action("SA7", "save", capability_used="REPORT_SAVE")
    bl.log_action("SA4", "vs", capability_used="VULN_SCAN")
    bl.log_action("SA4", "denied", capability_used="REPORT_SAVE", status="REJECTED")
    ck = bl.checkpoint("s")
    log = [
        adapt_behavior_log_entry(e, sid="s", round_number=i + 1)
        for i, e in enumerate(bl._entries)
    ]
    return log, ck


class TestProvenanceGraph:
    @pytest.mark.unit
    def test_signatures_are_time_respecting(self):
        log, _ = _pipeline_log()
        g = ProvenanceGraph(log, "s", hmac_key=KEY)
        sig = {v.capability: v.signature for v in g.actions}
        assert sig["NMAP_SCAN"] == {"SA2"}
        assert sig["RISK_EVALUATE"] == {"SA2", "SA3", "SA4"}
        assert sig["REPORT_SAVE"] == {"SA2", "SA3", "SA4", "SA7"}
        # SA4 scanned after its message; nobody influenced SA4
        assert sig["VULN_SCAN"] == {"SA4"}

    @pytest.mark.unit
    def test_rejected_actions_have_no_node(self):
        log, _ = _pipeline_log()
        g = ProvenanceGraph(log, "s")
        assert len(g.actions) == 4
        assert total_bound(g) == 3 + 1 + 2 + 3

    @pytest.mark.unit
    def test_message_after_action_does_not_taint_it(self):
        log = [
            TypedLogEntry(
                "s", 1, "B", LogType.ACT, {"status": "EXECUTED", "capability": "X"}
            ),
            TypedLogEntry(
                "s", 2, "A", LogType.MSG, {"status": "ACCEPTED", "target": "B"}
            ),
        ]
        g = ProvenanceGraph(log, "s", DamageWeightPolicy.from_mapping({"X": 5}))
        assert oracle_bound(g, ["A"]) == 0
        assert oracle_bound(g, ["B"]) == 5

    @pytest.mark.unit
    def test_tampered_entry_rejected(self):
        log, _ = _pipeline_log()
        log[0].meta["status"] = "REJECTED"
        with pytest.raises(LogVerificationError):
            ProvenanceGraph(log, "s", hmac_key=KEY)


class TestBounds:
    @pytest.mark.unit
    def test_exact_and_baselines(self):
        log, _ = _pipeline_log()
        g = ProvenanceGraph(log, "s")
        groups = g.groups()
        assert exact_bound(groups, g.agents, 1)[0] == 6  # SA2 or SA4
        assert exact_bound(groups, g.agents, 2)[0] == 9
        # Additive double counts the shared downstream actions
        assert additive_bound(g, 2) == 12
        assert oracle_bound(g, ["SA3"]) == 3

    @pytest.mark.unit
    def test_theorem2_style_bound_misses_downstream_influence(self):
        log, _ = _pipeline_log()
        g = ProvenanceGraph(log, "s")
        # SA2's own actions weigh 3, but its influence reaches 6
        assert coarse_theorem2_bound(g, ["SA2"]) == 3
        assert oracle_bound(g, ["SA2"]) == 6

    @pytest.mark.unit
    def test_corruptible_restriction(self):
        log, _ = _pipeline_log()
        pol = DamageWeightPolicy().with_corruptible(["SA3", "SA7"])
        g = ProvenanceGraph(log, "s", pol)
        assert exact_bound(g.groups(), g.agents, 1)[0] == 3  # SA3: risk + save
        assert pol.digest() != DamageWeightPolicy().digest()

    @pytest.mark.unit
    def test_static_reach_bound_dominates(self):
        log, _ = _pipeline_log()
        g = ProvenanceGraph(log, "s")
        G = {"SA2": {"SA3"}, "SA4": {"SA3"}, "SA3": {"SA7"}, "SA7": set()}
        for f in (1, 2, 3):
            assert (
                static_reach_bound(g, G, f) >= exact_bound(g.groups(), g.agents, f)[0]
            )

    @pytest.mark.unit
    def test_candidate_count(self):
        assert candidate_count(9, 3) == 130

    @pytest.mark.unit
    @pytest.mark.parametrize("seed", range(30))
    def test_dual_bound_never_below_exact(self, seed):
        rng = random.Random(seed)
        n = rng.randint(2, 7)
        agents = [f"A{i}" for i in range(n)]
        groups = {}
        for _ in range(rng.randint(1, 15)):
            s = frozenset(rng.sample(agents, rng.randint(1, n)))
            groups[s] = groups.get(s, 0) + rng.randint(1, 6)
        f = rng.randint(1, n)
        ex, _ = exact_bound(groups, agents, f)
        brute = max(
            coverage(groups, c) for c in itertools.combinations(agents, min(f, n))
        )
        assert ex == brute
        assert lp_dual_bound(groups, agents, f)[0] >= ex
        assert lp_dual_bound(groups, agents, f, simplex_max_groups=0)[0] >= ex

    @pytest.mark.unit
    def test_any_dual_is_an_upper_bound(self):
        groups = {frozenset({"A"}): 4, frozenset({"A", "B"}): 3, frozenset({"C"}): 5}
        ex = exact_bound(groups, "ABC", 1)[0]
        for mu in (0, 1, 3, 10):
            for ya in (0, 2, 4):
                ub = dual_upper_bound(
                    groups,
                    "ABC",
                    1,
                    Fraction(mu),
                    {"A": Fraction(ya), "A|B": Fraction(1)},
                )
                assert ub >= ex


class TestCertificate:
    @pytest.mark.unit
    def test_extract_and_verify_without_adversary_set(self):
        log, ck = _pipeline_log()
        cert = extract_unknown_corruption_certificate(
            log, "s", 2, hmac_key=KEY, checkpoint=ck
        )
        assert cert.bound_float == 9.0
        assert cert.exact_bound == 9
        check = verify_unknown_corruption_certificate(
            cert, log, hmac_key=KEY, require_checkpoint=True, expected_f=2
        )
        assert check.valid, check.reasons
        assert verify_quantitative_containment(cert, 9)
        assert not verify_quantitative_containment(cert, 9.5)

    @pytest.mark.unit
    def test_lowered_bound_rejected(self):
        log, ck = _pipeline_log()
        cert = extract_unknown_corruption_certificate(
            log, "s", 2, hmac_key=KEY, checkpoint=ck
        )
        cert.bound = "8/1"
        assert not verify_unknown_corruption_certificate(
            cert, log, hmac_key=KEY, expected_f=2
        ).valid

    @pytest.mark.unit
    def test_certificate_for_smaller_f_rejected(self):
        """A valid dual for f'=1 must not pass when the auditor fixes f=2."""
        log, ck = _pipeline_log()
        small = extract_unknown_corruption_certificate(
            log, "s", 1, hmac_key=KEY, checkpoint=ck
        )
        assert verify_unknown_corruption_certificate(
            small, log, hmac_key=KEY, expected_f=1
        ).valid
        check = verify_unknown_corruption_certificate(
            small, log, hmac_key=KEY, expected_f=2
        )
        assert not check.valid
        assert any("f mismatch" in r for r in check.reasons)
        # relabeling f without recomputing the dual is also caught by UB(f=2)
        small.f = 2
        assert not verify_unknown_corruption_certificate(
            small, log, hmac_key=KEY, expected_f=2
        ).valid

    @pytest.mark.unit
    def test_truncated_log_rejected(self):
        log, ck = _pipeline_log()
        cert = extract_unknown_corruption_certificate(
            log, "s", 2, hmac_key=KEY, checkpoint=ck
        )
        check = verify_unknown_corruption_certificate(
            cert, log[:-2], hmac_key=KEY, expected_f=2
        )
        assert not check.valid
        assert any("checkpoint" in r for r in check.reasons)

    @pytest.mark.unit
    def test_checkpoint_required(self):
        log, _ = _pipeline_log()
        cert = extract_unknown_corruption_certificate(log, "s", 1)
        assert not verify_unknown_corruption_certificate(
            cert, log, require_checkpoint=True, expected_f=1
        ).valid

    @pytest.mark.unit
    def test_policy_change_rejected(self):
        log, ck = _pipeline_log()
        cert = extract_unknown_corruption_certificate(
            log, "s", 1, hmac_key=KEY, checkpoint=ck
        )
        cheaper = DamageWeightPolicy.from_mapping({"NMAP_SCAN": 0})
        check = verify_unknown_corruption_certificate(
            cert, log, cheaper, hmac_key=KEY, expected_f=1
        )
        assert not check.valid


class TestCheckpointAuditability:
    @pytest.mark.unit
    def test_tail_truncation_needs_checkpoint(self):
        log, ck = _pipeline_log()
        assert verify_auditability(log[:-2], KEY).passed  # Lemma 1 alone misses it
        assert not verify_auditability(log[:-2], KEY, checkpoint=ck).passed
        assert verify_auditability(log, KEY, checkpoint=ck).passed

    @pytest.mark.unit
    def test_forged_checkpoint_rejected(self):
        log, ck = _pipeline_log()
        forged = dict(ck, count=ck["count"] - 2, head=log[-3].auth)
        assert not verify_auditability(log[:-2], KEY, checkpoint=forged).passed


class TestDamageBudgetGuard:
    @pytest.mark.unit
    def test_concurrent_guard_and_log_replay_agree(self):
        import threading

        pol = DamageWeightPolicy.from_mapping({"X": 2, "Y": 1})
        agents = ["A", "B", "C", "D", "E"]
        log: list = []
        guard = DamageBudgetGuard(f=2, d_max=9, policy=pol, agents=agents, sink=log.append)

        def worker(seed):
            rng = random.Random(seed)
            for _ in range(150):
                a = rng.choice(agents)
                if rng.random() < 0.4:
                    guard.observe_message(a, rng.choice([x for x in agents if x != a]))
                else:
                    guard.try_action(a, rng.choice("XY"))

        ts = [threading.Thread(target=worker, args=(k,)) for k in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        replayed = DamageBudgetGuard.replay(log, 2, 9, pol, agents)
        assert replayed.groups() == guard.groups()
        assert replayed.current_bound() == guard.current_bound() <= 9
        assert replayed.rejections == guard.rejections > 0
        assert len(log) == 8 * 150

    @pytest.mark.unit
    def test_failing_log_writer_fails_closed(self):
        pol = DamageWeightPolicy.from_mapping({"X": 3})

        def broken(_entry):
            raise IOError("log unavailable")

        guard = DamageBudgetGuard(f=1, d_max=10, policy=pol, agents=["A", "B"], sink=broken)
        with pytest.raises(IOError):
            guard.try_action("A", "X")
        with pytest.raises(IOError):
            guard.observe_message("A", "B")
        assert guard.groups() == {}
        assert guard.current_bound() == 0

    @pytest.mark.unit
    def test_rejects_action_that_would_exceed_budget(self):
        pol = DamageWeightPolicy.from_mapping({"X": 3})
        guard = DamageBudgetGuard(f=1, d_max=5, policy=pol, agents=["A", "B"])
        assert guard.try_action("A", "X")[0]
        assert not guard.try_action("A", "X")[0]  # A would reach 6
        assert guard.try_action("B", "X")[0]  # B alone: 3
        guard.observe_message("A", "B")
        # B now carries A's influence: A would reach 3 + 3 + 3
        assert not guard.try_action("B", "X")[0]
        assert guard.current_bound() <= 5

    @pytest.mark.unit
    def test_budget_bounds_exact_bf_of_resulting_log(self):
        rng = random.Random(7)
        pol = DamageWeightPolicy.from_mapping({"X": 2, "Y": 1})
        agents = ["A", "B", "C", "D"]
        guard = DamageBudgetGuard(f=2, d_max=7, policy=pol, agents=agents)
        log = []
        for k in range(200):
            a = rng.choice(agents)
            if rng.random() < 0.4:
                b = rng.choice([x for x in agents if x != a])
                guard.observe_message(a, b)
                log.append(
                    TypedLogEntry(
                        "s", k, a, LogType.MSG, {"status": "ACCEPTED", "target": b}
                    )
                )
            else:
                cap = rng.choice("XY")
                if guard.try_action(a, cap)[0]:
                    log.append(
                        TypedLogEntry(
                            "s",
                            k,
                            a,
                            LogType.ACT,
                            {"status": "EXECUTED", "capability": cap},
                        )
                    )
        g = ProvenanceGraph(log, "s", pol, agents)
        assert exact_bound(g.groups(), agents, 2)[0] <= 7


class TestEvaluateQcSmoke:
    @pytest.mark.unit
    @pytest.mark.parametrize(
        "adv_type", ["byzantine", "stealth", "data_poisoning", "tool_misuse"]
    )
    def test_simulated_damage_within_certified_bound(self, adv_type):
        import evaluate_qc as qc

        for seed in range(3):
            run = qc.simulate_run(["SA2", "SA4"], adv_type, seed)
            for policy in (qc.POLICY, qc.POLICY_MA_TRUSTED):
                row = qc._evaluate_run(run, 2, policy)
                assert row["cert_valid"]
                assert row["sound"]
                assert row["B_f_exact"] <= row["B_f_cert"] + 1e-9
                assert row["B4_oracle"] <= row["B_f_exact"]

    @pytest.mark.unit
    def test_damage_is_measured_not_derived(self):
        """Δ_act is identical whatever bound policy is evaluated afterwards."""
        import evaluate_qc as qc

        run = qc.simulate_run(["SA2"], "byzantine", 11)
        a = qc._evaluate_run(run, 1, qc.POLICY)["damage"]
        b = qc._evaluate_run(run, 1, qc.POLICY_MA_TRUSTED)["damage"]
        assert a == b == run.damage

    @pytest.mark.unit
    def test_budget_guard_caps_damage(self):
        import evaluate_qc as qc

        for seed in range(3):
            guard = DamageBudgetGuard(1, 15, qc.POLICY_MA_TRUSTED, qc.AGENTS)
            run = qc.simulate_run(["SA2"], "byzantine", seed, budget_guard=guard)
            assert run.damage <= 15
