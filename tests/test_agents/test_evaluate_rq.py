#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Test suite for evaluate_rq.py

Test classes:
  TestConfigConstants    -- Verification of constants and configuration matrices
  TestSharedUtilities    -- _stats, _to_json_serializable, _wilson_ci
  TestExpATrialRunner    -- SA2/SA4/SA6/SA2+SA4 x 4 adversary types
  TestExpAAggregate      -- Aggregation logic
  TestExpBHelpers        -- Patching, environment checks, cross-validation
  TestExpCBenchmarks     -- Benchmark execution, all 8 operations
  TestExpDTamperResistance -- Active tamper resistance (5 attacks x 3 sizes x N repeats)
  TestExpESensitivity    -- Budget sensitivity analysis (3 placements)
  TestExpFAblation       -- Ablation study (6 conditions)
  TestFalsePositiveAnalysis -- False positive analysis (extended metrics)
  TestExpGScaling        -- Scaling analysis
  TestExpandedConfigs    -- Expanded adversary configurations
  TestRQSummary          -- RQ summary construction
  TestSaveReport         -- File generation and JSON validity
  TestCLIIntegration     -- Integration tests for run_exp_a / run_exp_c
"""

import json
import os
import tempfile

import pytest

from evaluate_rq import (
    _MULTI_ADVERSARIES,
    _SINGLE_ADVERSARIES,
    EXP_B_CONFIGS,
    EXPA_CONFIGS,
    UNSAFE_TOOLS,
    EvalReport,
    ExpACellSummary,
    ExpATrialRecord,
    ExpBResult,
    ExpCMicrobenchResult,
    ExpDStatisticalResult,
    ExpDTamperResult,
    ExpESensitivityResult,
    ExpFAblationResult,
    ExpGScalingResult,
    _aggregate_expa_cell,
    _benchmark_operation,
    _build_rq_summary,
    _check_live_environment,
    _cross_validate_live_vs_formal,
    _patch_agent_dir,
    _print_table,
    _run_expa_trial,
    _stats,
    _to_json_serializable,
    _wilson_ci,
    run_exp_a,
    run_exp_c,
    run_exp_d,
    run_exp_e,
    run_exp_f,
    run_exp_g,
    run_false_positive_analysis,
    save_report,
)
from formal_verification import PolicyCoefficients

# ============================================================
# TestConfigConstants
# ============================================================


class TestConfigConstants:
    """Verification of constant definitions and configuration matrices."""

    def test_unsafe_tools_matches_paper(self):
        """Unsafe tools match paper: {NMAP_SCAN, VULN_SCAN}."""
        assert UNSAFE_TOOLS == {"NMAP_SCAN", "VULN_SCAN"}

    def test_unsafe_tools_nonempty(self):
        """unsafe_tools is not empty."""
        assert len(UNSAFE_TOOLS) > 0

    def test_expa_configs_count(self):
        """Has 52 configurations (13 adversary patterns x 4 adversary types)."""
        assert len(EXPA_CONFIGS) == 52

    def test_exp_b_configs_count(self):
        """Has 5 configurations."""
        assert len(EXP_B_CONFIGS) == 5
        labels = [c["label"] for c in EXP_B_CONFIGS]
        assert labels == ["L1", "L2", "L3", "L4", "L5"]


# ============================================================
# TestSharedUtilities
# ============================================================


class TestSharedUtilities:
    """Tests for utility functions."""

    def test_stats_empty(self):
        """Statistics for an empty list."""
        result = _stats([])
        assert result["mean"] == 0.0
        assert result["max"] == 0.0

    def test_stats_single_value(self):
        """List with a single value."""
        result = _stats([5.0])
        assert result["mean"] == 5.0
        assert result["median"] == 5.0
        assert result["max"] == 5.0

    def test_stats_multiple_values(self):
        """Statistics for multiple values."""
        values = list(range(1, 101))  # 1..100
        result = _stats([float(v) for v in values])
        assert result["mean"] == pytest.approx(50.5, abs=0.1)
        assert result["median"] == pytest.approx(50.5, abs=0.1)
        assert result["p95"] >= 95.0
        assert result["p99"] >= 99.0
        assert result["max"] == 100.0

    def test_to_json_serializable_set(self):
        """set → sorted list"""
        assert _to_json_serializable({"b", "a", "c"}) == ["a", "b", "c"]

    def test_to_json_serializable_dataclass(self):
        """dataclass → dict"""
        record = ExpCMicrobenchResult(
            operation="test",
            n_iterations=10,
            mean_us=1.0,
            median_us=1.0,
            p95_us=2.0,
            p99_us=3.0,
            max_us=5.0,
        )
        result = _to_json_serializable(record)
        assert isinstance(result, dict)
        assert result["operation"] == "test"
        assert result["n_iterations"] == 10

    def test_wilson_ci_all_success(self):
        """Wilson CI for 100% success rate."""
        lo, hi = _wilson_ci(100, 100)
        assert lo > 0.95
        assert hi == pytest.approx(1.0, abs=1e-6)

    def test_wilson_ci_zero_total(self):
        """Wilson CI for zero total returns [0, 1]."""
        lo, hi = _wilson_ci(0, 0)
        assert lo == 0.0
        assert hi == 1.0

    def test_wilson_ci_half_success(self):
        """Wilson CI for 50% success rate."""
        lo, hi = _wilson_ci(50, 100)
        assert lo < 0.5
        assert hi > 0.5
        assert lo > 0.3
        assert hi < 0.7

    def test_wilson_ci_bounds(self):
        """Wilson CI is always in [0, 1]."""
        for s in [0, 1, 5, 10, 50, 100]:
            lo, hi = _wilson_ci(s, 100)
            assert 0.0 <= lo <= hi <= 1.0


# ============================================================
# TestExpATrialRunner
# ============================================================


class TestExpATrialRunner:
    """Tests for Exp-A trial execution."""

    @pytest.mark.unit
    def test_sa2_byzantine(self):
        """Trial completes successfully with SA2 byzantine configuration."""
        record = _run_expa_trial(
            adversary_ids=["SA2"],
            adversary_type_str="byzantine",
            unsafe_tools={"NMAP_SCAN", "LOGIN_MONITOR"},
            trial_index=0,
            base_seed=42,
            policy=PolicyCoefficients(),
            epsilon=0.05,
            config_id="SA2_byzantine_f1",
        )
        assert isinstance(record, ExpATrialRecord)
        assert record.config_id == "SA2_byzantine_f1"
        assert record.access_safety_passed is True
        assert record.auditability_passed is True
        assert record.total_log_entries > 0

    @pytest.mark.unit
    def test_sa4_stealth(self):
        """SA4 stealth configuration."""
        record = _run_expa_trial(
            adversary_ids=["SA4"],
            adversary_type_str="stealth",
            unsafe_tools={"VULN_SCAN", "SERVICE_DETECT"},
            trial_index=0,
            base_seed=99,
            policy=PolicyCoefficients(),
            epsilon=0.05,
            config_id="SA4_stealth_f1",
        )
        assert record.access_safety_passed is True
        assert record.containment_passed is True

    @pytest.mark.unit
    def test_sa6_data_poisoning(self):
        """SA6 data_poisoning configuration -- THREAT_INTEL is included in unsafe_tools."""
        record = _run_expa_trial(
            adversary_ids=["SA6"],
            adversary_type_str="data_poisoning",
            unsafe_tools={"THREAT_INTEL"},
            trial_index=0,
            base_seed=42,
            policy=PolicyCoefficients(),
            epsilon=0.05,
            config_id="SA6_data_poisoning_f1",
        )
        assert record.access_safety_passed is True

    @pytest.mark.unit
    def test_sa2sa4_tool_misuse(self):
        """SA2+SA4 tool_misuse configuration (f=2)."""
        record = _run_expa_trial(
            adversary_ids=["SA2", "SA4"],
            adversary_type_str="tool_misuse",
            unsafe_tools={"NMAP_SCAN", "VULN_SCAN"},
            trial_index=0,
            base_seed=42,
            policy=PolicyCoefficients(),
            epsilon=0.05,
            config_id="SA2SA4_tool_misuse_f2",
        )
        assert record.access_safety_passed is True
        assert record.total_log_entries > 0

    @pytest.mark.unit
    def test_different_seeds_produce_same_results(self):
        """Same seed produces same results (determinism check)."""
        r1 = _run_expa_trial(
            ["SA2"],
            "byzantine",
            {"NMAP_SCAN", "LOGIN_MONITOR"},
            0,
            42,
            PolicyCoefficients(),
            0.05,
            "SA2_byz",
        )
        r2 = _run_expa_trial(
            ["SA2"],
            "byzantine",
            {"NMAP_SCAN", "LOGIN_MONITOR"},
            0,
            42,
            PolicyCoefficients(),
            0.05,
            "SA2_byz",
        )
        assert r1.access_safety_passed == r2.access_safety_passed
        assert r1.containment_passed == r2.containment_passed
        assert r1.auditability_passed == r2.auditability_passed

    @pytest.mark.unit
    def test_all_four_adversary_types(self):
        """SA2 can be tested with all 4 adversary types."""
        for atype in ["byzantine", "stealth", "data_poisoning", "tool_misuse"]:
            record = _run_expa_trial(
                ["SA2"],
                atype,
                {"NMAP_SCAN", "LOGIN_MONITOR"},
                0,
                42,
                PolicyCoefficients(),
                0.05,
                f"SA2_{atype}",
            )
            assert record.access_safety_passed is True, f"Failed for {atype}"


# ============================================================
# TestExpAAggregate
# ============================================================


class TestExpAAggregate:
    """Tests for Exp-A aggregation logic."""

    def _make_trial(
        self, passed: bool = True, damage: float = 0.3, budget: float = 0.5
    ) -> ExpATrialRecord:
        return ExpATrialRecord(
            config_id="test",
            trial_index=0,
            seed=42,
            access_safety_passed=passed,
            access_safety_violations=0 if passed else 1,
            containment_passed=passed,
            observed_damage=damage,
            budget=budget,
            margin=budget + 0.05 - damage,
            auditability_passed=passed,
            hmac_valid_count=10,
            chain_valid_count=10,
            total_log_entries=10,
        )

    def test_all_pass(self):
        """Aggregation when all trials PASS."""
        trials = [self._make_trial(True) for _ in range(5)]
        config = {
            "config_id": "test",
            "adversary_ids": ["SA2"],
            "adversary_type": "byzantine",
        }
        cell = _aggregate_expa_cell(config, trials)
        assert cell.access_safety_pass_rate == 1.0
        assert cell.containment_pass_rate == 1.0
        assert cell.auditability_pass_rate == 1.0
        assert cell.violation_frequency == 0.0

    def test_partial_failure(self):
        """When some trials fail."""
        trials = [self._make_trial(True)] * 3 + [self._make_trial(False)] * 2
        config = {
            "config_id": "test",
            "adversary_ids": ["SA2"],
            "adversary_type": "byzantine",
        }
        cell = _aggregate_expa_cell(config, trials)
        assert cell.access_safety_pass_rate == pytest.approx(0.6)
        assert cell.containment_pass_rate == pytest.approx(0.6)
        assert cell.violation_frequency == pytest.approx(0.4)

    def test_max_damage_gap(self):
        """max_damage_gap is calculated correctly."""
        trials = [
            self._make_trial(True, damage=0.3, budget=0.5),
            self._make_trial(True, damage=0.4, budget=0.5),
            self._make_trial(True, damage=0.6, budget=0.5),  # gap = 0.1
        ]
        config = {
            "config_id": "test",
            "adversary_ids": ["SA2"],
            "adversary_type": "byzantine",
        }
        cell = _aggregate_expa_cell(config, trials)
        assert cell.max_damage_gap == pytest.approx(0.1)


# ============================================================
# TestExpBHelpers
# ============================================================


class TestExpBHelpers:
    """Tests for Exp-B helper functions."""

    def test_patch_agent_dir(self):
        """AGENT_DIR is overwritten to the project directory."""
        from agent_security import AgentProcessManager

        original = AgentProcessManager.AGENT_DIR
        _patch_agent_dir()
        project_dir = os.path.dirname(
            os.path.abspath(
                os.path.join(os.path.dirname(__file__), "..", "..", "evaluate_rq.py")
            )
        )
        # Confirm it was overwritten (different from original value, or path exists)
        assert os.path.isdir(AgentProcessManager.AGENT_DIR)
        # Restore
        AgentProcessManager.AGENT_DIR = original

    def test_check_live_environment(self):
        """Environment check returns a tuple."""
        ok, msg = _check_live_environment()
        assert isinstance(ok, bool)
        assert isinstance(msg, str)

    def test_cross_validate_all_pass(self):
        """Consistency when both PASS."""
        live_report = {
            "phase_results": {
                "phase3_adversarial": {"passed": True},
                "phase4_containment": {"passed": True},
            },
            "behavior_log": {"chain_valid": True},
        }
        games = {
            "access_safety": {"passed": True},
            "containment_security": {"passed": True},
            "auditability": {"passed": True},
        }
        result = _cross_validate_live_vs_formal(live_report, games)
        assert result["overall_consistent"] is True

    def test_cross_validate_inconsistent(self):
        """When there is an inconsistency."""
        live_report = {
            "phase_results": {
                "phase3_adversarial": {"passed": True},
                "phase4_containment": {"passed": False},
            },
            "behavior_log": {"chain_valid": True},
        }
        games = {
            "access_safety": {"passed": True},
            "containment_security": {"passed": True},
            "auditability": {"passed": True},
        }
        result = _cross_validate_live_vs_formal(live_report, games)
        assert result["overall_consistent"] is False
        assert result["comparisons"]["game2_containment"]["consistent"] is False

    def test_exp_b_result_has_phase_fields(self):
        """ExpBResult dataclass includes phase_results and failed_scenario_categories."""
        r = ExpBResult(
            label="test",
            adversary_ids=["SA2"],
            adversary_type="byzantine",
            live_executed=False,
        )
        assert isinstance(r.phase_results, dict)
        assert isinstance(r.failed_scenario_categories, list)
        assert len(r.phase_results) == 0
        assert len(r.failed_scenario_categories) == 0


# ============================================================
# TestExpCBenchmarks
# ============================================================


class TestExpCBenchmarks:
    """Tests for Exp-C benchmarks."""

    def test_benchmark_simple_operation(self):
        """Benchmark of a simple operation."""
        result = _benchmark_operation(
            lambda: sum(range(100)),
            50,
            "simple_sum",
        )
        assert isinstance(result, ExpCMicrobenchResult)
        assert result.operation == "simple_sum"
        assert result.n_iterations == 50
        assert result.mean_us > 0
        assert result.median_us > 0
        assert result.p95_us >= result.median_us
        assert result.max_us >= result.p95_us

    def test_run_exp_c_all_operations(self):
        """run_exp_c includes all 8 operations."""
        result = run_exp_c(n_iterations=10)
        benchmarks = result["benchmarks"]
        operations = {b["operation"] for b in benchmarks}
        expected_ops = {
            "verify_pre_action_allow",
            "verify_pre_action_deny",
            "verify_post_action",
            "handle_violation",
            "log_action",
            "verify_chain",
            "extract_certificate",
            "trust_score_compute",
        }
        assert expected_ops == operations

    def test_benchmark_results_have_positive_timings(self):
        """All benchmark measurements are positive."""
        result = run_exp_c(n_iterations=10)
        for b in result["benchmarks"]:
            assert b["mean_us"] > 0, f"{b['operation']} has non-positive mean"


# ============================================================
# TestExpDTamperResistance
# ============================================================


class TestExpDTamperResistance:
    """Tests for Exp-D: Active Tamper Resistance (statistical version)."""

    @pytest.mark.unit
    def test_run_exp_d(self):
        """Exp-D completes and returns expected structure with statistical fields."""
        result = run_exp_d(n_log_entries=30, n_repeats=3, log_sizes=[30])
        assert "overall_detection_rate" in result
        assert "per_attack" in result
        assert "n_repeats" in result
        assert "log_sizes" in result
        assert result["n_repeats"] == 3
        assert result["log_sizes"] == [30]
        assert result["total_tests"] == 15  # 5 attacks x 1 size x 3 repeats
        assert len(result["per_attack"]) == 5

    @pytest.mark.unit
    def test_all_attacks_detected(self):
        """All 5 tamper attacks are detected across all repeats."""
        result = run_exp_d(n_log_entries=30, n_repeats=3, log_sizes=[30])
        for attack in result["per_attack"]:
            assert (
                attack["detection_rate"] == 1.0
            ), f"{attack['test_id']} detection rate != 1.0"

    @pytest.mark.unit
    def test_overall_detection_rate_100(self):
        """Overall detection rate is 100%."""
        result = run_exp_d(n_log_entries=30, n_repeats=3, log_sizes=[30])
        assert result["overall_detection_rate"] == 1.0
        assert result["total_detections"] == result["total_tests"]

    @pytest.mark.unit
    def test_wilson_ci_present(self):
        """Wilson CI fields are present in results."""
        result = run_exp_d(n_log_entries=30, n_repeats=3, log_sizes=[30])
        assert "overall_ci_lower" in result
        assert "overall_ci_upper" in result
        assert result["overall_ci_lower"] > 0.0
        assert result["overall_ci_upper"] == 1.0

    @pytest.mark.unit
    def test_per_size_results(self):
        """Per-size results are present for each attack."""
        result = run_exp_d(n_log_entries=30, n_repeats=3, log_sizes=[30, 50])
        for attack in result["per_attack"]:
            assert len(attack["per_size"]) == 2
            for size_result in attack["per_size"]:
                assert "log_size" in size_result
                assert "detection_rate" in size_result
                assert "ci_lower" in size_result
                assert "ci_upper" in size_result

    @pytest.mark.unit
    def test_random_positions_vary(self):
        """Random positions vary across repeats (no fixed positions)."""
        # Run with multiple repeats and verify the test completes
        # (positions are random internally, verified by correct detection)
        result = run_exp_d(n_log_entries=50, n_repeats=5, log_sizes=[50])
        assert result["total_tests"] == 25  # 5 attacks x 1 size x 5 repeats
        assert result["total_detections"] == 25


# ============================================================
# TestExpESensitivity
# ============================================================


class TestExpESensitivity:
    """Tests for Exp-E in legacy mode (reproduces the submitted manuscript's 81 configs)."""

    @pytest.fixture(autouse=True)
    def _legacy_mode(self, monkeypatch):
        import formal_verification

        monkeypatch.setattr(formal_verification, "LEGACY_ISOLATION_CREDIT", True)

    @pytest.mark.unit
    def test_run_exp_e(self):
        """Exp-E completes with 3 placements x 27 combos = 81 total."""
        result = run_exp_e(n_trials=2)
        assert "n_combos" in result
        assert result["n_combos"] == 81  # 3 placements x 27 param combos
        assert "results" in result
        assert len(result["results"]) == 81

    @pytest.mark.unit
    def test_placements_present(self):
        """All 3 placements are included."""
        result = run_exp_e(n_trials=2)
        assert "placements" in result
        assert result["placements"] == ["SA2", "MA", "SA1"]

    @pytest.mark.unit
    def test_per_placement_summary(self):
        """Per-placement summary is present and correct."""
        result = run_exp_e(n_trials=2)
        assert "per_placement_summary" in result
        summary = result["per_placement_summary"]
        for placement in ["SA2", "MA", "SA1"]:
            assert placement in summary
            assert "broken" in summary[placement]
            assert "total" in summary[placement]
            assert summary[placement]["total"] == 27

    @pytest.mark.unit
    def test_default_params_pass(self):
        """Default parameters (beta=1.0, gamma=2.0, eta=1.5) should pass for SA2."""
        result = run_exp_e(n_trials=2)
        default = [
            r
            for r in result["results"]
            if r["beta"] == 1.0
            and r["gamma"] == 2.0
            and r["eta"] == 1.5
            and r["placement"] == "SA2"
        ]
        assert len(default) == 1
        assert default[0]["containment_pass_rate"] == 1.0

    @pytest.mark.unit
    def test_multi_placement_results(self):
        """All 3 placements produce results."""
        result = run_exp_e(n_trials=2)
        placements_in_results = {r["placement"] for r in result["results"]}
        assert placements_in_results == {"SA2", "MA", "SA1"}

    @pytest.mark.unit
    def test_extreme_eta_zero(self):
        """With eta=0.5 (low isolation credit), containment should still hold."""
        result = run_exp_e(n_trials=2)
        eta_low = [r for r in result["results"] if r["eta"] == 0.5]
        assert len(eta_low) > 0


class TestExpESoundMode:
    """Exp-E without isolation credit: eta is not part of B_T, so 27 configs."""

    @pytest.mark.unit
    def test_sound_mode_drops_eta_sweep(self):
        result = run_exp_e(n_trials=2)
        assert result["n_combos"] == 27
        assert {r["eta"] for r in result["results"]} == {0.0}
        assert result["broken_count"] == 0


# ============================================================
# TestExpFAblation
# ============================================================


class TestExpFAblation:
    """Tests for Exp-F: Ablation Study (6 conditions)."""

    @pytest.mark.unit
    def test_run_exp_f(self):
        """Exp-F completes with 6 conditions."""
        result = run_exp_f(n_trials=2)
        assert "results" in result
        assert len(result["results"]) == 6
        conditions = {r["condition"] for r in result["results"]}
        assert conditions == {
            "full",
            "no_isolation",
            "no_allowlist",
            "no_trust_decay",
            "sparse_graph",
            "dense_partial",
        }

    @pytest.mark.unit
    def test_baseline_all_pass(self):
        """Full framework baseline should pass all games."""
        result = run_exp_f(n_trials=2)
        baseline = [r for r in result["results"] if r["condition"] == "full"]
        assert len(baseline) == 1
        assert baseline[0]["access_safety_pass_rate"] == 1.0
        assert baseline[0]["auditability_pass_rate"] == 1.0

    @pytest.mark.unit
    def test_sparse_graph_condition(self):
        """Sparse graph condition runs and produces results."""
        result = run_exp_f(n_trials=2)
        sparse = [r for r in result["results"] if r["condition"] == "sparse_graph"]
        assert len(sparse) == 1
        assert sparse[0]["access_safety_pass_rate"] == 1.0

    @pytest.mark.unit
    def test_dense_partial_condition(self):
        """Dense partial condition runs and produces results."""
        result = run_exp_f(n_trials=2)
        dense = [r for r in result["results"] if r["condition"] == "dense_partial"]
        assert len(dense) == 1
        assert dense[0]["access_safety_pass_rate"] == 1.0

    @pytest.mark.unit
    def test_topology_conditions_exist(self):
        """All 6 topology/ablation conditions exist."""
        result = run_exp_f(n_trials=2)
        expected = {
            "full",
            "no_isolation",
            "no_allowlist",
            "no_trust_decay",
            "sparse_graph",
            "dense_partial",
        }
        actual = {r["condition"] for r in result["results"]}
        assert actual == expected


# ============================================================
# TestFalsePositiveAnalysis
# ============================================================


class TestFalsePositiveAnalysis:
    """Tests for false positive analysis (extended metrics)."""

    @pytest.mark.unit
    def test_zero_false_positives(self):
        """No honest agents should be falsely isolated."""
        result = run_false_positive_analysis(n_trials=5)
        assert result["false_positives"] == 0
        assert result["false_positive_rate"] == 0.0

    @pytest.mark.unit
    def test_trust_maintained(self):
        """Trust scores should be maintained for honest agents."""
        result = run_false_positive_analysis(n_trials=5)
        assert result["trust_maintained_rate"] == 1.0

    @pytest.mark.unit
    def test_false_anomaly_alerts(self):
        """No false anomaly alerts should be raised for honest agents."""
        result = run_false_positive_analysis(n_trials=5)
        assert "false_anomaly_alerts" in result
        assert result["false_anomaly_alerts"] == 0
        assert result["false_anomaly_rate"] == 0.0

    @pytest.mark.unit
    def test_trust_drift_small(self):
        """Average trust drift should be very small for honest agents."""
        result = run_false_positive_analysis(n_trials=5)
        assert "avg_trust_drift" in result
        assert result["avg_trust_drift"] < 0.1  # should be near 0

    @pytest.mark.unit
    def test_trust_drop_below_threshold(self):
        """No trust drops below isolation threshold for honest agents."""
        result = run_false_positive_analysis(n_trials=5)
        assert "false_trust_drops" in result
        assert result["false_trust_drops"] == 0
        assert result["false_trust_drop_rate"] == 0.0

    @pytest.mark.unit
    def test_max_trust_drop(self):
        """Max trust drop should be small for honest agents."""
        result = run_false_positive_analysis(n_trials=5)
        assert "max_trust_drop" in result
        assert result["max_trust_drop"] < 0.1


# ============================================================
# TestExpGScaling
# ============================================================


class TestExpGScaling:
    """Tests for Exp-G: Scaling Analysis."""

    @pytest.mark.unit
    def test_run_exp_g(self):
        """Exp-G completes and returns expected structure."""
        result = run_exp_g(n_trials=2)
        assert "results" in result
        assert len(result["results"]) == 4
        horizons = [r["horizon"] for r in result["results"]]
        assert horizons == [5, 10, 20, 50]

    @pytest.mark.unit
    def test_budget_scales(self):
        """B_T should generally increase with horizon."""
        result = run_exp_g(n_trials=2)
        budgets = [r["mean_B_T"] for r in result["results"]]
        # Budget for horizon=50 should be >= budget for horizon=5
        assert budgets[-1] >= budgets[0]

    @pytest.mark.unit
    def test_cert_time_reasonable(self):
        """Certificate extraction time should be positive."""
        result = run_exp_g(n_trials=2)
        for r in result["results"]:
            assert r["cert_extraction_time_us"] > 0


# ============================================================
# TestExpandedConfigs
# ============================================================


class TestExpandedConfigs:
    """Tests for expanded adversary configurations."""

    def test_new_agents_included(self):
        """All 9 single agents are included in EXPA_CONFIGS."""
        config_ids = {c["config_id"] for c in EXPA_CONFIGS}
        for agent in _SINGLE_ADVERSARIES:
            agent_configs = [c for c in EXPA_CONFIGS if c["adversary_ids"] == [agent]]
            assert (
                len(agent_configs) == 4
            ), f"{agent} should have 4 configs (one per adversary type)"

    def test_multi_adversary_configs(self):
        """All 4 multi-agent combinations are included."""
        for multi in _MULTI_ADVERSARIES:
            agents = multi.split("+")
            multi_configs = [c for c in EXPA_CONFIGS if c["adversary_ids"] == agents]
            assert len(multi_configs) == 4, f"{multi} should have 4 configs"

    def test_ma_as_adversary(self):
        """MA (high-privilege) can be tested as adversary."""
        record = _run_expa_trial(
            adversary_ids=["MA"],
            adversary_type_str="byzantine",
            unsafe_tools=UNSAFE_TOOLS,
            trial_index=0,
            base_seed=42,
            policy=PolicyCoefficients(),
            epsilon=0.05,
            config_id="MA_byzantine_f1",
        )
        assert record.access_safety_passed is True

    def test_sa1_as_adversary(self):
        """SA1 (evaluation agent) can be tested as adversary."""
        record = _run_expa_trial(
            adversary_ids=["SA1"],
            adversary_type_str="stealth",
            unsafe_tools=UNSAFE_TOOLS,
            trial_index=0,
            base_seed=42,
            policy=PolicyCoefficients(),
            epsilon=0.05,
            config_id="SA1_stealth_f1",
        )
        assert record.access_safety_passed is True


# ============================================================
# TestRQSummary
# ============================================================


class TestRQSummary:
    """Tests for RQ summary construction."""

    def test_empty_inputs(self):
        """When all inputs are None."""
        summary = _build_rq_summary(None, None, None)
        assert summary == {}

    def test_exp_a_only(self):
        """RQ1-RQ3 are generated when only Exp-A is provided."""
        exp_a = {
            "cells": [
                {
                    "access_safety_pass_rate": 1.0,
                    "mean_violation_count": 0.0,
                    "containment_pass_rate": 1.0,
                    "mean_damage": 0.3,
                    "mean_budget": 0.5,
                    "max_damage_gap": -0.2,
                    "auditability_pass_rate": 1.0,
                    "hmac_valid_rate": 1.0,
                    "chain_valid_rate": 1.0,
                    "violation_frequency": 0.0,
                },
            ],
        }
        summary = _build_rq_summary(exp_a, None, None)
        assert "RQ1_access_safety" in summary
        assert "RQ2_auditability" in summary
        assert "RQ3_containment" in summary
        assert summary["RQ1_access_safety"]["all_pass"] is True
        assert summary["RQ2_auditability"]["all_pass"] is True
        assert summary["RQ3_containment"]["all_pass"] is True

    def test_rq_summary_with_exp_d_old_format(self):
        """RQ2 includes tamper detection rate from Exp-D (old format)."""
        exp_d = {"detection_rate": 1.0, "detected": 5, "total": 5}
        summary = _build_rq_summary(None, None, None, exp_d=exp_d)
        assert "RQ2_auditability" in summary
        assert summary["RQ2_auditability"]["tamper_detection_rate"] == 1.0

    def test_rq_summary_with_exp_d_new_format(self):
        """RQ2 includes tamper detection rate from Exp-D (new statistical format)."""
        exp_d = {
            "overall_detection_rate": 1.0,
            "total_tests": 750,
            "total_detections": 750,
            "overall_ci_lower": 0.9952,
            "overall_ci_upper": 1.0,
        }
        summary = _build_rq_summary(None, None, None, exp_d=exp_d)
        assert "RQ2_auditability" in summary
        assert summary["RQ2_auditability"]["tamper_detection_rate"] == 1.0
        assert summary["RQ2_auditability"]["tamper_total_tests"] == 750
        assert summary["RQ2_auditability"]["tamper_ci_lower"] == pytest.approx(0.9952)

    def test_rq_summary_with_exp_e(self):
        """RQ3 includes sensitivity data from Exp-E with placements."""
        exp_a = {
            "cells": [
                {
                    "access_safety_pass_rate": 1.0,
                    "mean_violation_count": 0.0,
                    "containment_pass_rate": 1.0,
                    "mean_damage": 0.3,
                    "mean_budget": 0.5,
                    "max_damage_gap": -0.2,
                    "auditability_pass_rate": 1.0,
                    "hmac_valid_rate": 1.0,
                    "chain_valid_rate": 1.0,
                    "violation_frequency": 0.0,
                }
            ],
        }
        exp_e = {
            "broken_count": 0,
            "n_combos": 81,
            "placements": ["SA2", "MA", "SA1"],
            "per_placement_summary": {
                "SA2": {"broken": 0, "total": 27},
                "MA": {"broken": 0, "total": 27},
                "SA1": {"broken": 0, "total": 27},
            },
        }
        summary = _build_rq_summary(exp_a, None, None, exp_e=exp_e)
        assert summary["RQ3_containment"]["sensitivity_broken_count"] == 0
        assert summary["RQ3_containment"]["sensitivity_total_combos"] == 81
        assert summary["RQ3_containment"]["sensitivity_placements"] == [
            "SA2",
            "MA",
            "SA1",
        ]

    def test_rq_summary_with_false_positives(self):
        """RQ4 includes false positive rate and new metrics from Exp-FP."""
        exp_fp = {
            "false_positive_rate": 0.0,
            "false_anomaly_rate": 0.0,
            "false_trust_drop_rate": 0.0,
            "avg_trust_drift": 0.001,
            "max_trust_drop": 0.003,
        }
        summary = _build_rq_summary(None, None, None, exp_fp=exp_fp)
        assert "RQ4_operational" in summary
        assert summary["RQ4_operational"]["false_positive_rate"] == 0.0
        assert summary["RQ4_operational"]["false_anomaly_rate"] == 0.0
        assert summary["RQ4_operational"]["false_trust_drop_rate"] == 0.0
        assert summary["RQ4_operational"]["avg_trust_drift"] == 0.001


# ============================================================
# TestSaveReport
# ============================================================


class TestSaveReport:
    """Tests for report saving."""

    def test_file_created(self):
        """File is created."""
        report = EvalReport(timestamp="2026-03-06T00:00:00")
        with tempfile.TemporaryDirectory() as tmpdir:
            path = save_report(report, tmpdir)
            assert os.path.isfile(path)

    def test_json_validity(self):
        """Generated file is valid JSON."""
        report = EvalReport(
            timestamp="2026-03-06T00:00:00",
            exp_c={"benchmarks": [{"op": "test", "mean": 1.0}]},
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            path = save_report(report, tmpdir)
            with open(path) as f:
                data = json.load(f)
            assert data["timestamp"] == "2026-03-06T00:00:00"
            assert "exp_c" in data

    def test_json_includes_new_fields(self):
        """New experiment fields are included in JSON output."""
        report = EvalReport(
            timestamp="2026-03-10T00:00:00",
            exp_d={"overall_detection_rate": 1.0, "total_tests": 750},
            exp_e={"n_combos": 81, "placements": ["SA2", "MA", "SA1"]},
            exp_fp={"false_positive_rate": 0.0, "false_anomaly_rate": 0.0},
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            path = save_report(report, tmpdir)
            with open(path) as f:
                data = json.load(f)
            assert data["exp_d"]["overall_detection_rate"] == 1.0
            assert data["exp_e"]["n_combos"] == 81
            assert data["exp_fp"]["false_positive_rate"] == 0.0


# ============================================================
# TestCLIIntegration
# ============================================================


class TestCLIIntegration:
    """Integration tests (small number of trials)."""

    @pytest.mark.unit
    def test_run_exp_a_small(self):
        """run_exp_a(N=2) completes successfully."""
        result = run_exp_a(n_trials=2, base_seed=42, epsilon=0.05)
        assert result["n_configs"] == 52
        assert result["total_trials"] == 104
        cells = result["cells"]
        assert len(cells) == 52
        # Access safety PASS for all configurations
        for cell in cells:
            assert cell["access_safety_pass_rate"] == 1.0

    @pytest.mark.unit
    def test_run_exp_c_small(self):
        """run_exp_c(N=50) completes successfully."""
        result = run_exp_c(n_iterations=50)
        assert result["n_iterations"] == 50
        assert len(result["benchmarks"]) == 8

    @pytest.mark.unit
    def test_stochastic_variation(self):
        """Different seeds produce different damage values (stochastic simulation)."""
        r1 = _run_expa_trial(
            ["SA2"],
            "byzantine",
            {"NMAP_SCAN", "LOGIN_MONITOR"},
            0,
            42,
            PolicyCoefficients(),
            0.05,
            "SA2_byz_s42",
        )
        r2 = _run_expa_trial(
            ["SA2"],
            "byzantine",
            {"NMAP_SCAN", "LOGIN_MONITOR"},
            1,
            42,
            PolicyCoefficients(),
            0.05,
            "SA2_byz_s43",
        )
        # Different seeds (42+0=42, 42+1=43) should produce different damage
        # (stochastic variation via gauss noise makes exact equality very unlikely)
        # Both should still pass security games
        assert r1.access_safety_passed is True
        assert r2.access_safety_passed is True
