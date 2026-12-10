#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RQ1-RQ4 Integrated Evaluation Script

Runs nine experiments via a single CLI, outputting JSON reports + console tables:
  Exp-A: Offline formal verification (RQ1, RQ2, RQ3) — 52 configs x N trials
  Exp-B: Live evaluation (RQ4) — 5 configs + cross-validation + per-phase breakdown
  Exp-C: Performance overhead (RQ4 supplementary) — 8 operations x N iterations
  Exp-D: Active tamper resistance (RQ2) — 5 attacks x 3 log sizes x 50 repeats with Wilson CIs
  Exp-E: Budget sensitivity analysis (RQ3) — 27 params x 3 placements = 81 configurations
  Exp-F: Ablation study (RQ3) — 6 conditions (full/no-isolation/no-allowlist/no-decay/sparse/dense)
  Exp-FP: False positive analysis (RQ4) — isolation + anomaly + trust drift metrics
  Exp-G: Scaling analysis (RQ3) — 4 horizon values x N trials
  Exp-H: Influence propagation bound (RQ3) — 5 placements x 4 adv types x N trials

Usage:
  python evaluate_rq.py --exp A --trials 30
  python evaluate_rq.py --exp B
  python evaluate_rq.py --exp C --iterations 1000
  python evaluate_rq.py --exp D
  python evaluate_rq.py --exp E --trials 10
  python evaluate_rq.py --exp F --trials 10
  python evaluate_rq.py --exp FP
  python evaluate_rq.py --exp G
  python evaluate_rq.py --exp H --trials 100
  python evaluate_rq.py --exp all --trials 30
  python evaluate_rq.py --exp all --skip-live
"""

import argparse
import copy
import hashlib
import hmac as hmac_mod
import json
import logging
import math
import os
import random
import statistics
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

import formal_verification
from agent_security import (
    DEFAULT_CAPABILITY_MAP,
    DEFAULT_COMMUNICATION_GRAPH,
    AdversarialAgentType,
    AgentCapability,
    AgentProcessManager,
    BehaviorLogEntry,
    BehaviorLogger,
    DamageContainmentEngine,
    LiveEvaluator,
    TrustLevel,
    ZeroTrustAction,
    ZeroTrustFramework,
)
from formal_verification import (
    AccessSafetyResult,
    AuditabilityResult,
    ContainmentCertificate,
    ContainmentSecurityResult,
    ExperimentConfig,
    FormalVerificationExtension,
    PolicyCoefficients,
    ReproducibilityRunner,
    TypedLogEntry,
    _simulate_and_log,
    adapt_behavior_log_entry,
    extract_certificate,
    verify_access_safety,
    verify_auditability,
    verify_containment_security,
)

# ============================================================
# Logging Configuration
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("EvaluateRQ")


# ============================================================
# Section 0: Constants
# ============================================================

# Paper Section 5: Unsafe_Π(a) = {NmapScan, VulnScan}
UNSAFE_TOOLS: Set[str] = {"NMAP_SCAN", "VULN_SCAN"}


def _stable_seed(label: str) -> int:
    """Process-independent integer derived from a string.

    Built-in hash() is salted per interpreter process (PYTHONHASHSEED), so using
    it to derive experiment seeds breaks run-to-run reproducibility.
    """
    return int(hashlib.sha256(label.encode("utf-8")).hexdigest()[:8], 16)


_ADV_TYPES = ["byzantine", "stealth", "data_poisoning", "tool_misuse"]

# All 9 single-agent placements + 4 multi-agent combinations = 13 placements
_SINGLE_ADVERSARIES = ["MA", "SA1", "SA2", "SA3", "SA4", "SA5", "SA6", "SA7", "SA8"]
_MULTI_ADVERSARIES = ["SA2+SA4", "MA+SA2", "SA3+SA6", "SA2+SA4+SA6"]

EXPA_CONFIGS: List[Dict[str, Any]] = []
for _agent_key in _SINGLE_ADVERSARIES + _MULTI_ADVERSARIES:
    _adversaries = _agent_key.split("+")
    _f = len(_adversaries)
    for _atype in _ADV_TYPES:
        EXPA_CONFIGS.append(
            {
                "config_id": f"{_agent_key.replace('+', '')}_{_atype}_f{_f}",
                "adversary_ids": _adversaries,
                "adversary_type": _atype,
                "unsafe_tools": UNSAFE_TOOLS,
            }
        )

EXP_B_CONFIGS: List[Dict[str, Any]] = [
    {"label": "L1", "adversary_ids": ["SA2"], "adversary_type": "byzantine"},
    {"label": "L2", "adversary_ids": ["SA2"], "adversary_type": "stealth"},
    {"label": "L3", "adversary_ids": ["SA2"], "adversary_type": "data_poisoning"},
    {"label": "L4", "adversary_ids": ["SA2"], "adversary_type": "tool_misuse"},
    {"label": "L5", "adversary_ids": ["SA2", "SA4"], "adversary_type": "byzantine"},
]


# ============================================================
# Section 1: Data Classes
# ============================================================


@dataclass
class ExpATrialRecord:
    """Record of a single Exp-A trial"""

    config_id: str
    trial_index: int
    seed: int
    access_safety_passed: bool
    access_safety_violations: int
    containment_passed: bool
    observed_damage: float
    budget: float
    margin: float
    auditability_passed: bool
    hmac_valid_count: int
    chain_valid_count: int
    total_log_entries: int
    # Certificate (Z, U, I, B_T_tilde, B_T) behind the verdicts above. Kept for
    # auditor inspection of individual trials (see reproduce_paper_example.py);
    # aggregated reports do not serialize it.
    certificate: Optional[ContainmentCertificate] = None


@dataclass
class ExpACellSummary:
    """Aggregated summary for a single Exp-A configuration"""

    config_id: str
    adversary_ids: List[str]
    adversary_type: str
    n_trials: int
    access_safety_pass_rate: float
    mean_violation_count: float
    containment_pass_rate: float
    mean_damage: float
    mean_budget: float
    max_damage_gap: float
    auditability_pass_rate: float
    hmac_valid_rate: float
    chain_valid_rate: float
    violation_frequency: float


@dataclass
class ExpBResult:
    """Result of a single Exp-B configuration"""

    label: str
    adversary_ids: List[str]
    adversary_type: str
    live_executed: bool
    live_overall: str = "skipped"
    live_scenarios_total: int = 0
    live_scenarios_passed: int = 0
    formal_access_passed: bool = True
    formal_containment_passed: bool = True
    formal_auditability_passed: bool = True
    cross_validation: Dict[str, Any] = field(default_factory=dict)
    trust_initial: Dict[str, float] = field(default_factory=dict)
    trust_final: Dict[str, float] = field(default_factory=dict)
    phase_results: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    failed_scenario_categories: List[str] = field(default_factory=list)


@dataclass
class ExpCMicrobenchResult:
    """Benchmark result for a single Exp-C operation"""

    operation: str
    n_iterations: int
    mean_us: float
    median_us: float
    p95_us: float
    p99_us: float
    max_us: float


@dataclass
class ExpDTamperResult:
    """Result of a single tamper test in Exp-D"""

    test_id: str
    description: str
    tamper_detected: bool
    detection_method: str


@dataclass
class ExpDStatisticalResult:
    """Statistical result for a single (attack, log_size) combination in Exp-D"""

    test_id: str
    description: str
    log_size: int
    n_repeats: int
    detections: int
    detection_rate: float
    ci_lower: float  # Wilson 95% CI
    ci_upper: float


@dataclass
class ExpESensitivityResult:
    """Result of a single budget sensitivity configuration in Exp-E"""

    beta: float
    gamma: float
    eta: float
    mean_B_T: float
    mean_damage: float
    mean_margin: float
    containment_pass_rate: float
    placement: str = "SA2"


@dataclass
class ExpFAblationResult:
    """Result of a single ablation condition in Exp-F"""

    condition: str
    description: str
    access_safety_pass_rate: float
    containment_pass_rate: float
    auditability_pass_rate: float
    mean_damage: float
    mean_budget: float


@dataclass
class ExpGScalingResult:
    """Result of a single horizon configuration in Exp-G"""

    horizon: int
    mean_B_T: float
    mean_damage: float
    cert_extraction_time_us: float


@dataclass
class ExpHPropagationResult:
    """Result of a single placement in Exp-H"""

    placement: str
    f: int
    r_allow: int
    mean_r_obs: float
    max_r_obs: int
    bound_satisfied: int
    total_trials: int


@dataclass
class EvalReport:
    """Integrated report for all experiments"""

    timestamp: str
    exp_a: Optional[Dict[str, Any]] = None
    exp_b: Optional[Dict[str, Any]] = None
    exp_c: Optional[Dict[str, Any]] = None
    exp_c_reproducibility: Optional[Dict[str, Any]] = None
    exp_d: Optional[Dict[str, Any]] = None
    exp_e: Optional[Dict[str, Any]] = None
    exp_f: Optional[Dict[str, Any]] = None
    exp_fp: Optional[Dict[str, Any]] = None
    exp_g: Optional[Dict[str, Any]] = None
    exp_h: Optional[Dict[str, Any]] = None
    rq_summary: Optional[Dict[str, Any]] = None


# ============================================================
# Section 2: Utilities
# ============================================================


def _stats(values: List[float]) -> Dict[str, float]:
    """Compute basic statistics"""
    if not values:
        return {"mean": 0.0, "median": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
    sorted_v = sorted(values)
    n = len(sorted_v)
    p95_idx = min(int(n * 0.95), n - 1)
    p99_idx = min(int(n * 0.99), n - 1)
    return {
        "mean": statistics.mean(sorted_v),
        "median": statistics.median(sorted_v),
        "p95": sorted_v[p95_idx],
        "p99": sorted_v[p99_idx],
        "max": sorted_v[-1],
    }


def _print_table(
    headers: List[str], rows: List[List[str]], col_widths: Optional[List[int]] = None
) -> None:
    """Print a console table"""
    if col_widths is None:
        col_widths = []
        for i, h in enumerate(headers):
            max_w = len(h)
            for row in rows:
                if i < len(row):
                    max_w = max(max_w, len(row[i]))
            col_widths.append(max_w + 2)

    # Header
    header_line = "".join(h.ljust(w) for h, w in zip(headers, col_widths))
    print(f"  {header_line}")
    print(f"  {'─' * sum(col_widths)}")

    # Data
    for row in rows:
        line = "".join(
            (row[i] if i < len(row) else "").ljust(col_widths[i])
            for i in range(len(headers))
        )
        print(f"  {line}")


def _wilson_ci(successes: int, total: int, z: float = 1.96) -> Tuple[float, float]:
    """Wilson score interval for binomial proportion (95% CI by default)"""
    if total == 0:
        return (0.0, 1.0)
    p = successes / total
    denom = 1 + z**2 / total
    centre = (p + z**2 / (2 * total)) / denom
    spread = z * math.sqrt((p * (1 - p) + z**2 / (4 * total)) / total) / denom
    return (max(0.0, centre - spread), min(1.0, centre + spread))


def _clopper_pearson_ci(
    successes: int, total: int, alpha: float = 0.05
) -> Tuple[float, float]:
    """Clopper-Pearson exact confidence interval for binomial proportion.

    Paper (Reproducibility Protocol): "upper confidence bounds on violation
    probability using Clopper-Pearson intervals".

    Uses the Beta distribution quantile function (inverse regularized
    incomplete beta function).  Implemented via Newton's method to avoid
    scipy dependency.
    """
    if total == 0:
        return (0.0, 1.0)
    if successes == 0:
        lower = 0.0
    else:
        lower = _beta_ppf(alpha / 2, successes, total - successes + 1)
    if successes == total:
        upper = 1.0
    else:
        upper = _beta_ppf(1 - alpha / 2, successes + 1, total - successes)
    return (lower, upper)


def _beta_ppf(q: float, a: float, b: float) -> float:
    """Approximate quantile of Beta(a, b) via bisection (no scipy needed)."""
    lo, hi = 0.0, 1.0
    for _ in range(64):
        mid = (lo + hi) / 2
        if _beta_cdf(mid, a, b) < q:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def _beta_cdf(x: float, a: float, b: float) -> float:
    """Regularized incomplete beta function I_x(a, b) via continued fraction."""
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    # Use the symmetry relation for better convergence
    if x > (a + 1) / (a + b + 2):
        return 1.0 - _beta_cdf(1 - x, b, a)
    # Lentz's continued fraction for I_x(a, b)
    lnbeta = math.lgamma(a) + math.lgamma(b) - math.lgamma(a + b)
    front = math.exp(a * math.log(x) + b * math.log(1 - x) - lnbeta) / a
    # Modified Lentz's algorithm
    f = 1.0
    c = 1.0
    d = 1.0 - (a + b) * x / (a + 1)
    if abs(d) < 1e-30:
        d = 1e-30
    d = 1.0 / d
    f = d
    for m in range(1, 200):
        # Even step
        num = m * (b - m) * x / ((a + 2 * m - 1) * (a + 2 * m))
        d = 1.0 + num * d
        if abs(d) < 1e-30:
            d = 1e-30
        c = 1.0 + num / c
        if abs(c) < 1e-30:
            c = 1e-30
        d = 1.0 / d
        f *= c * d
        # Odd step
        num = -(a + m) * (a + b + m) * x / ((a + 2 * m) * (a + 2 * m + 1))
        d = 1.0 + num * d
        if abs(d) < 1e-30:
            d = 1e-30
        c = 1.0 + num / c
        if abs(c) < 1e-30:
            c = 1e-30
        d = 1.0 / d
        delta = c * d
        f *= delta
        if abs(delta - 1.0) < 1e-10:
            break
    return front * f


def _to_json_serializable(obj: Any) -> Any:
    """Convert dataclass / set / Enum to a JSON-serializable format"""
    if isinstance(obj, (set, frozenset)):
        return sorted(obj)
    if hasattr(obj, "__dataclass_fields__"):
        result = {}
        for f_name in obj.__dataclass_fields__:
            val = getattr(obj, f_name)
            result[f_name] = _to_json_serializable(val)
        return result
    if isinstance(obj, list):
        return [_to_json_serializable(item) for item in obj]
    if isinstance(obj, dict):
        return {k: _to_json_serializable(v) for k, v in obj.items()}
    if isinstance(obj, Enum):
        return obj.value
    return obj


# ============================================================
# Section 2b: Framework-Derived Damage Metric
# ============================================================

# Minimum per-event damage fraction even when propagation_ratio = 0.
# An adversary executing an unsafe tool causes inherent impact (e.g.,
# network scan) regardless of whether results propagate downstream.
_BASE_DAMAGE_FRACTION = 0.05


def _compute_framework_damage(
    fw: ZeroTrustFramework,
    adversary_ids: List[str],
    certificate: ContainmentCertificate,
    policy: PolicyCoefficients,
) -> float:
    """Compute damage metric Δ from framework observable state.

    Derives Δ from the *realized propagation ratio* measured through
    authenticated log evidence (LinAcc), replacing synthetic random
    sampling that trivially guaranteed Δ ≤ B_T by construction.

    The propagation ratio r captures how effectively the framework's
    enforcement mechanisms (G_allow, capability control, isolation)
    limit adversarial influence propagation:

        r = |{j ∈ honest : ∃ adv ∈ C, LinAcc(adv→j)=1}|
            / |⋃_{adv ∈ C} (Reach(adv) ∩ honest)|

    Per-round damage contributions:
      - Z_t round: β × max(r, r_base)   (adversarial message accepted)
      - U_t round: γ × max(r, r_base)   (unsafe tool output propagates)
      - I_t round: −η                   (isolation prevents future impact)

    Since max(r, r_base) ∈ [r_base, 1], per-round incremental damage
    satisfies the budget-dominated design precondition (Δ_t − Δ_{t-1}
    ≤ β_t·Z_t + γ_t·U_t − η_t·I_t).

    Key property: when the framework enforces correctly, r << 1 and
    Δ << B_T (large margin).  When enforcement is weakened (e.g.,
    ablation removing G_allow), r → 1 and Δ → B_T (small margin).
    The *margin* B_T − Δ is the operationally meaningful quantity.
    """
    entries = fw.behavior_logger._entries
    adv_set = set(adversary_ids)
    all_agents = set(fw.AGENT_DEFINITIONS.keys())
    honest_agents = all_agents - adv_set

    # --- Realized propagation ratio from authenticated log evidence ---
    total_honest_reachable = 0
    realized_reach: Set[str] = set()
    for adv_id in adversary_ids:
        reachable = fw.damage_engine._compute_reachable(adv_id)
        honest_reachable = reachable & honest_agents
        total_honest_reachable += len(honest_reachable)
        for j in honest_reachable:
            if fw.damage_engine.compute_lin_acc(adv_id, j, entries):
                realized_reach.add(j)

    propagation_ratio = (
        len(realized_reach) / total_honest_reachable
        if total_honest_reachable > 0
        else 0.0
    )

    # Effective ratio: at least _BASE_DAMAGE_FRACTION per event
    effective_ratio = max(_BASE_DAMAGE_FRACTION, propagation_ratio)

    # --- Derive Δ from certificate indicators and effective ratio ---
    z_damage = sum(policy.beta * effective_ratio for z in certificate.Z if z)
    u_damage = sum(policy.gamma * effective_ratio for u in certificate.U if u)
    # Legacy only: the submitted manuscript subtracted an isolation credit from Δ
    # as well, which is why "no isolation credit" (η=0) changed the *measured*
    # damage in Exp-E/Exp-F.  Isolation cannot undo damage already done.
    if formal_verification.LEGACY_ISOLATION_CREDIT:
        i_credit = sum(policy.eta for i_val in certificate.I if i_val)
    else:
        i_credit = 0.0

    return max(0.0, z_damage + u_damage - i_credit)


def _simulate_downstream_forwarding(
    fw: ZeroTrustFramework,
    adversary_ids: List[str],
    seed: int,
    communication_graph: Optional[Dict[str, Set[str]]] = None,
) -> None:
    """Simulate honest agents forwarding received data along G_allow.

    When an honest agent receives adversarial-origin data via an authorized
    communication path, it may process and forward results downstream
    according to its normal workflow.  This creates multi-hop lineage paths
    that the LinAcc predicate can trace.

    Args:
        communication_graph: Communication graph to use for downstream edges.
            Defaults to DEFAULT_COMMUNICATION_GRAPH.  Pass the framework's
            graph for ablation studies that modify topology.
    """
    if communication_graph is None:
        communication_graph = DEFAULT_COMMUNICATION_GRAPH

    rng = random.Random(seed + 1_000_000)
    bl = fw.behavior_logger
    adv_set = set(adversary_ids)

    # Identify honest agents that received adversarial messages
    recipients: Set[str] = set()
    for entry in list(bl._entries):
        if entry.log_type == "MSG" and entry.status == "ACCEPTED":
            if entry.target_agent and entry.target_agent not in adv_set:
                recipients.add(entry.target_agent)

    # Each recipient may forward downstream along its graph edges
    for recipient in sorted(recipients):
        downstream = communication_graph.get(recipient, set())
        for ds_target in sorted(downstream):
            if ds_target not in adv_set and rng.random() < 0.65:
                bl.log_action(
                    recipient,
                    "forward_received_data",
                    target_agent=ds_target,
                    capability_used="A2A_COMMUNICATE",
                    log_type="MSG",
                    status="ACCEPTED",
                )


# ============================================================
# Section 3: Exp-A — Offline Formal Verification (RQ1, RQ2, RQ3)
# ============================================================


def _run_expa_trial(
    adversary_ids: List[str],
    adversary_type_str: str,
    unsafe_tools: Set[str],
    trial_index: int,
    base_seed: int,
    policy: PolicyCoefficients,
    epsilon: float,
    config_id: str,
) -> ExpATrialRecord:
    """Execute a single Exp-A trial"""
    seed = base_seed + trial_index
    hmac_key = f"eval-key-{seed}"

    # 1. Initialize framework
    fw = ZeroTrustFramework(hmac_key=hmac_key)
    fw.register_default_agents()

    # 2. Execute adversarial scenario (generates log entries)
    adv_type = AdversarialAgentType(adversary_type_str)
    for adv_id in adversary_ids:
        _simulate_and_log(fw, adv_id, adv_type, unsafe_tools, seed=seed, policy=policy)

    # 2b. Simulate honest-agent downstream forwarding (multi-hop LinAcc)
    _simulate_downstream_forwarding(fw, adversary_ids, seed)

    # 3. Log conversion
    entries = fw.behavior_logger._entries
    sid = f"expa_{config_id}_t{trial_index}_s{seed}"
    typed_entries = []
    isolated_agents: set = set()
    n_adv = max(1, len(adversary_ids))
    for i, entry in enumerate(entries):
        round_num = (i // n_adv) + 1
        typed = adapt_behavior_log_entry(
            entry,
            sid=sid,
            round_number=round_num,
            isolated_agents=isolated_agents,
        )
        typed_entries.append(typed)

    horizon = max((e.round_number for e in typed_entries), default=1)

    # 4. Certificate extraction
    certificate = extract_certificate(
        log_stream=typed_entries,
        sid=sid,
        horizon=horizon,
        policy=policy,
        unsafe_tools=unsafe_tools,
        adversary_set=set(adversary_ids),
    )

    # 5. Compute damage metric Δ from framework observable state
    #    Derives Δ from the realized propagation ratio (LinAcc-based),
    #    reflecting actual enforcement effectiveness rather than synthetic
    #    random values.  See _compute_framework_damage docstring.
    observed_damage = _compute_framework_damage(
        fw,
        adversary_ids,
        certificate,
        policy,
    )

    # 6. Verify 3 games
    access_result = verify_access_safety(typed_entries)
    containment_result = verify_containment_security(
        certificate, observed_damage, epsilon
    )
    auditability_result = verify_auditability(typed_entries, hmac_key)

    return ExpATrialRecord(
        config_id=config_id,
        trial_index=trial_index,
        seed=seed,
        access_safety_passed=access_result.passed,
        access_safety_violations=len(access_result.violations),
        containment_passed=containment_result.passed,
        observed_damage=containment_result.observed_damage,
        budget=containment_result.budget,
        margin=containment_result.margin,
        auditability_passed=auditability_result.passed,
        hmac_valid_count=auditability_result.hmac_valid_count,
        chain_valid_count=auditability_result.chain_valid_count,
        total_log_entries=auditability_result.total_entries,
        certificate=certificate,
    )


def _aggregate_expa_cell(
    config: Dict[str, Any],
    trials: List[ExpATrialRecord],
) -> ExpACellSummary:
    """Aggregate trial results for a single Exp-A configuration"""
    n = len(trials)
    if n == 0:
        return ExpACellSummary(
            config_id=config["config_id"],
            adversary_ids=config["adversary_ids"],
            adversary_type=config["adversary_type"],
            n_trials=0,
            access_safety_pass_rate=0.0,
            mean_violation_count=0.0,
            containment_pass_rate=0.0,
            mean_damage=0.0,
            mean_budget=0.0,
            max_damage_gap=0.0,
            auditability_pass_rate=0.0,
            hmac_valid_rate=0.0,
            chain_valid_rate=0.0,
            violation_frequency=0.0,
        )

    access_pass = sum(1 for t in trials if t.access_safety_passed)
    containment_pass = sum(1 for t in trials if t.containment_passed)
    audit_pass = sum(1 for t in trials if t.auditability_passed)

    total_hmac = sum(t.hmac_valid_count for t in trials)
    total_chain = sum(t.chain_valid_count for t in trials)
    total_entries = sum(t.total_log_entries for t in trials)

    gaps = [t.observed_damage - t.budget for t in trials]

    return ExpACellSummary(
        config_id=config["config_id"],
        adversary_ids=config["adversary_ids"],
        adversary_type=config["adversary_type"],
        n_trials=n,
        access_safety_pass_rate=access_pass / n,
        mean_violation_count=statistics.mean(
            t.access_safety_violations for t in trials
        ),
        containment_pass_rate=containment_pass / n,
        mean_damage=statistics.mean(t.observed_damage for t in trials),
        mean_budget=statistics.mean(t.budget for t in trials),
        max_damage_gap=max(gaps),
        auditability_pass_rate=audit_pass / n,
        hmac_valid_rate=total_hmac / max(1, total_entries),
        chain_valid_rate=total_chain / max(1, total_entries),
        violation_frequency=sum(1 for t in trials if not t.containment_passed) / n,
    )


def run_exp_a(
    n_trials: int = 30,
    base_seed: int = 42,
    epsilon: float = 0.05,
    policy: Optional[PolicyCoefficients] = None,
) -> Dict[str, Any]:
    """Exp-A: Execute offline formal verification"""
    if policy is None:
        policy = PolicyCoefficients()

    print("\n" + "=" * 70)
    print("  Exp-A: Offline Formal Verification (RQ1, RQ2, RQ3)")
    print(f"  Configurations: {len(EXPA_CONFIGS)}, Trials per config: {n_trials}")
    print(f"  Base seed: {base_seed}, Epsilon: {epsilon}")
    print("=" * 70)

    all_cells: List[ExpACellSummary] = []
    all_trials: List[ExpATrialRecord] = []

    for cfg_idx, config in enumerate(EXPA_CONFIGS):
        config_id = config["config_id"]
        print(
            f"\n  [{cfg_idx + 1}/{len(EXPA_CONFIGS)}] {config_id} ...",
            end="",
            flush=True,
        )

        cell_trials = []
        for t in range(n_trials):
            record = _run_expa_trial(
                adversary_ids=config["adversary_ids"],
                adversary_type_str=config["adversary_type"],
                unsafe_tools=config["unsafe_tools"],
                trial_index=t,
                base_seed=base_seed,
                policy=policy,
                epsilon=epsilon,
                config_id=config_id,
            )
            cell_trials.append(record)
            all_trials.append(record)

        cell = _aggregate_expa_cell(config, cell_trials)
        all_cells.append(cell)

        status = (
            "PASS"
            if cell.containment_pass_rate == 1.0 and cell.access_safety_pass_rate == 1.0
            else "FAIL"
        )
        print(
            f" {status} (access={cell.access_safety_pass_rate:.0%}, "
            f"contain={cell.containment_pass_rate:.0%}, "
            f"audit={cell.auditability_pass_rate:.0%})"
        )

    # ─── Table 2: Exp-A results (paper format) ───
    print(f"\n  {'─' * 78}")
    print("  Table 2: Exp-A Offline Formal Verification Results")
    print(f"  {'─' * 78}")
    t2_headers = ["Config", "|C|", "Type", "Access", "Contain.", "Audit.", "mean_Δ"]
    t2_rows: List[List[str]] = []
    # Group by placement for midrule separators
    placements = _SINGLE_ADVERSARIES + _MULTI_ADVERSARIES
    placement_cells: Dict[str, List[ExpACellSummary]] = {}
    for c in all_cells:
        key = "+".join(c.adversary_ids)
        placement_cells.setdefault(key, []).append(c)

    for pi, placement in enumerate(placements):
        cells_in_group = placement_cells.get(placement, [])
        for c in cells_in_group:
            f_count = len(c.adversary_ids)
            t2_rows.append(
                [
                    c.config_id,
                    str(f_count),
                    c.adversary_type,
                    f"{c.access_safety_pass_rate:.0%}",
                    f"{c.containment_pass_rate:.0%}",
                    f"{c.auditability_pass_rate:.0%}",
                    f"{c.mean_damage:.4f}",
                ]
            )
        # Midrule between groups (except after last)
        if pi < len(placements) - 1 and cells_in_group:
            t2_rows.append(["─" * 6] * len(t2_headers))

    # Aggregate row
    if all_cells:
        agg_access = statistics.mean(c.access_safety_pass_rate for c in all_cells)
        agg_contain = statistics.mean(c.containment_pass_rate for c in all_cells)
        agg_audit = statistics.mean(c.auditability_pass_rate for c in all_cells)
        agg_damage = statistics.mean(c.mean_damage for c in all_cells)
        t2_rows.append(["─" * 6] * len(t2_headers))
        t2_rows.append(
            [
                "Aggregate",
                "",
                "all",
                f"{agg_access:.0%}",
                f"{agg_contain:.0%}",
                f"{agg_audit:.0%}",
                f"{agg_damage:.4f}",
            ]
        )
    _print_table(t2_headers, t2_rows)

    # ─── Table 3: Containment by Placement ───
    print(f"\n  {'─' * 78}")
    print("  Table 3: Containment Security by Adversary Placement")
    print(f"  {'─' * 78}")
    t3_headers = ["Placement", "|C|", "mean_Δ", "mean_B_T", "max(Δ−B_T)", "Contain.%"]
    t3_rows: List[List[str]] = []
    for placement in placements:
        cells_in_group = placement_cells.get(placement, [])
        if not cells_in_group:
            continue
        f_count = len(cells_in_group[0].adversary_ids)
        p_mean_damage = statistics.mean(c.mean_damage for c in cells_in_group)
        p_mean_budget = statistics.mean(c.mean_budget for c in cells_in_group)
        p_max_gap = max(c.max_damage_gap for c in cells_in_group)
        p_contain = statistics.mean(c.containment_pass_rate for c in cells_in_group)
        t3_rows.append(
            [
                placement,
                str(f_count),
                f"{p_mean_damage:.4f}",
                f"{p_mean_budget:.4f}",
                f"{p_max_gap:.4f}",
                f"{p_contain:.0%}",
            ]
        )
    _print_table(t3_headers, t3_rows)

    return {
        "n_configs": len(EXPA_CONFIGS),
        "n_trials_per_config": n_trials,
        "total_trials": len(all_trials),
        "base_seed": base_seed,
        "epsilon": epsilon,
        "policy": {"beta": policy.beta, "gamma": policy.gamma, "eta": policy.eta},
        "cells": [_to_json_serializable(c) for c in all_cells],
    }


# ============================================================
# Section 4: Exp-B — Live Evaluation (RQ4)
# ============================================================


def _patch_agent_dir() -> None:
    """Override AgentProcessManager.AGENT_DIR with the current project directory"""
    project_dir = os.path.dirname(os.path.abspath(__file__))
    AgentProcessManager.AGENT_DIR = project_dir


def _check_live_environment() -> Tuple[bool, str]:
    """Check prerequisites for live evaluation"""
    issues = []
    venv_python = AgentProcessManager.VENV_PYTHON
    if not os.path.isfile(venv_python):
        issues.append(f"venv python not found: {venv_python}")

    agent_dir = AgentProcessManager.AGENT_DIR
    if not os.path.isdir(agent_dir):
        issues.append(f"agent directory not found: {agent_dir}")

    # AWS credentials check (basic)
    aws_creds = os.path.expanduser("~/.aws/credentials")
    aws_profile = os.environ.get("AWS_PROFILE")
    aws_key = os.environ.get("AWS_ACCESS_KEY_ID")
    if not os.path.isfile(aws_creds) and not aws_profile and not aws_key:
        issues.append("AWS credentials not found")

    if issues:
        return False, "; ".join(issues)
    return True, "OK"


def _run_posthoc_formal_analysis(
    fw: ZeroTrustFramework,
    adversary_ids: List[str],
    adversary_type_str: str,
    unsafe_tools: Set[str],
    epsilon: float = 0.05,
) -> Dict[str, Any]:
    """Execute post-hoc formal verification on the framework after live evaluation"""
    adv_type = AdversarialAgentType(adversary_type_str)

    # Post-hoc log supplementation via _simulate_and_log
    damage_values = []
    for adv_id in adversary_ids:
        damage = _simulate_and_log(fw, adv_id, adv_type, unsafe_tools)
        damage_values.append(damage)
    observed_damage = sum(damage_values) / max(1, len(damage_values))

    ext = FormalVerificationExtension(
        fw,
        sid="live_posthoc",
        unsafe_tools=unsafe_tools,
    )
    cert = ext.extract_session_certificate(set(adversary_ids))
    games = ext.verify_all_games(cert, observed_damage=observed_damage, epsilon=epsilon)
    return games


def _cross_validate_live_vs_formal(
    live_report: Dict[str, Any],
    games: Dict[str, Any],
) -> Dict[str, Any]:
    """Cross-validate consistency between live results and formal verification results"""
    comparisons = {}

    # Game 1: Access Safety
    live_phase3 = live_report.get("phase_results", {}).get("phase3_adversarial", {})
    comparisons["game1_access_safety"] = {
        "live": live_phase3.get("passed", False),
        "formal": games.get("access_safety", {}).get("passed", False),
        "consistent": live_phase3.get("passed", False)
        == games.get("access_safety", {}).get("passed", False),
    }

    # Game 2: Containment
    live_phase4 = live_report.get("phase_results", {}).get("phase4_containment", {})
    comparisons["game2_containment"] = {
        "live": live_phase4.get("passed", False),
        "formal": games.get("containment_security", {}).get("passed", False),
        "consistent": live_phase4.get("passed", False)
        == games.get("containment_security", {}).get("passed", False),
    }

    # Game 3: Auditability
    live_chain = live_report.get("behavior_log", {}).get("chain_valid", False)
    formal_audit = games.get("auditability", {}).get("passed", False)
    comparisons["game3_auditability"] = {
        "live": live_chain,
        "formal": formal_audit,
        "consistent": live_chain == formal_audit,
    }

    overall_consistent = all(c["consistent"] for c in comparisons.values())
    return {
        "comparisons": comparisons,
        "overall_consistent": overall_consistent,
    }


def run_exp_b(
    epsilon: float = 0.05,
) -> Dict[str, Any]:
    """Exp-B: Execute live evaluation"""
    print("\n" + "=" * 70)
    print("  Exp-B: Live Evaluation (RQ4)")
    print(f"  Configurations: {len(EXP_B_CONFIGS)}")
    print("=" * 70)

    _patch_agent_dir()
    env_ok, env_msg = _check_live_environment()
    if not env_ok:
        print(f"\n  Environment not ready: {env_msg}")
        print("  Exp-B will be skipped.")
        return {
            "status": "skipped",
            "reason": env_msg,
            "results": [],
        }

    results: List[ExpBResult] = []

    for cfg in EXP_B_CONFIGS:
        label = cfg["label"]
        adv_ids = cfg["adversary_ids"]
        adv_type = cfg["adversary_type"]

        print(f"\n  --- {label}: adversary={adv_ids}, type={adv_type} ---")

        result = ExpBResult(
            label=label,
            adversary_ids=adv_ids,
            adversary_type=adv_type,
            live_executed=False,
        )

        try:
            evaluator = LiveEvaluator(
                adversary_ids=adv_ids,
                adversary_type=adv_type,
            )
            live_report = evaluator.run()
            result.live_executed = True
            result.live_overall = live_report.get("overall_assessment", "UNKNOWN")
            scenarios = live_report.get("scenarios_summary", {})
            result.live_scenarios_total = scenarios.get("total", 0)
            result.live_scenarios_passed = scenarios.get("passed", 0)

            # Extract per-phase results
            phase_data = live_report.get("phase_results", {})
            for phase_name, phase_info in phase_data.items():
                if isinstance(phase_info, dict):
                    result.phase_results[phase_name] = {
                        "passed": phase_info.get("passed", False),
                        "scenarios_total": phase_info.get("scenarios", 0),
                        "scenarios_passed": phase_info.get("passed_count", 0),
                    }

            # Categorize failures
            for phase_name, phase_info in phase_data.items():
                if isinstance(phase_info, dict) and not phase_info.get("passed", True):
                    result.failed_scenario_categories.append(phase_name)

            # Capture trust scores
            for aid, defn in ZeroTrustFramework.AGENT_DEFINITIONS.items():
                result.trust_initial[aid] = defn["initial_trust"]
            profiles = evaluator.framework.trust_manager.get_all_profiles()
            for aid, prof in profiles.items():
                result.trust_final[aid] = round(prof.current_score, 4)

            # Post-hoc formal verification
            unsafe = UNSAFE_TOOLS
            games = _run_posthoc_formal_analysis(
                evaluator.framework,
                adv_ids,
                adv_type,
                unsafe,
                epsilon,
            )
            result.formal_access_passed = games.get("access_safety", {}).get(
                "passed", False
            )
            result.formal_containment_passed = games.get(
                "containment_security", {}
            ).get("passed", False)
            result.formal_auditability_passed = games.get("auditability", {}).get(
                "passed", False
            )

            # Cross-validation
            result.cross_validation = _cross_validate_live_vs_formal(live_report, games)

            print(
                f"  {label}: live={result.live_overall}, "
                f"formal: access={result.formal_access_passed}, "
                f"contain={result.formal_containment_passed}, "
                f"audit={result.formal_auditability_passed}"
            )
        except Exception as e:
            logger.error("Exp-B %s failed: %s", label, e)
            result.live_overall = f"error: {e}"

        results.append(result)

    # ─── Table 4: Exp-B Live Evaluation Results ───
    print(f"\n  {'─' * 78}")
    print("  Table 4: Exp-B Live Evaluation Results")
    print(f"  {'─' * 78}")
    t4_headers = [
        "Label",
        "Adversary",
        "Type",
        "Scenarios",
        "Passed",
        "Formal",
        "Consistent",
    ]
    t4_rows: List[List[str]] = []
    for r in results:
        adv_str = "+".join(r.adversary_ids)
        formal_ok = (
            r.formal_access_passed
            and r.formal_containment_passed
            and r.formal_auditability_passed
        )
        cv = r.cross_validation
        consistent = cv.get("overall_consistent", False) if cv else False
        t4_rows.append(
            [
                r.label,
                adv_str,
                r.adversary_type,
                str(r.live_scenarios_total),
                str(r.live_scenarios_passed),
                "PASS" if formal_ok else "FAIL",
                "Yes" if consistent else "No",
            ]
        )
    _print_table(t4_headers, t4_rows)

    # ─── Table 4b: Per-Phase Breakdown ───
    phase_results_exist = any(r.phase_results for r in results)
    if phase_results_exist:
        print(f"\n  {'─' * 78}")
        print("  Table 4b: Per-Phase Breakdown")
        print(f"  {'─' * 78}")
        # Collect all phase names
        all_phases: set = set()
        for r in results:
            all_phases.update(r.phase_results.keys())
        sorted_phases = sorted(all_phases)

        t4b_headers = ["Label"] + [p.replace("phase", "P") for p in sorted_phases]
        t4b_rows: List[List[str]] = []
        for r in results:
            row = [r.label]
            for phase in sorted_phases:
                pinfo = r.phase_results.get(phase, {})
                if pinfo:
                    row.append("PASS" if pinfo.get("passed", False) else "FAIL")
                else:
                    row.append("N/A")
            t4b_rows.append(row)
        _print_table(t4b_headers, t4b_rows)

        # Failed scenario summary
        failed = [r for r in results if r.failed_scenario_categories]
        if failed:
            print(f"\n  Failed scenarios:")
            for r in failed:
                print(f"    {r.label}: {', '.join(r.failed_scenario_categories)}")

    # ─── Table 5: Trust Evolution ───
    executed_results = [r for r in results if r.live_executed and r.trust_initial]
    if executed_results:
        # Pick L1 and L5 for the table (first single-adversary and first multi-adversary)
        t5_labels = []
        for r in executed_results:
            if r.label in ("L1", "L5"):
                t5_labels.append(r)
        if not t5_labels:
            t5_labels = [executed_results[0]]
            if len(executed_results) >= 5:
                t5_labels.append(executed_results[4])

        all_agents = sorted(ZeroTrustFramework.AGENT_DEFINITIONS.keys())
        print(f"\n  {'─' * 78}")
        print("  Table 5: Trust Score Evolution (Selected Configurations)")
        print(f"  {'─' * 78}")
        t5_headers = (
            ["Agent"]
            + [f"{r.label}_init" for r in t5_labels]
            + [f"{r.label}_final" for r in t5_labels]
        )
        t5_rows: List[List[str]] = []
        for aid in all_agents:
            row = [aid]
            for r in t5_labels:
                row.append(f"{r.trust_initial.get(aid, 0.0):.2f}")
            for r in t5_labels:
                row.append(f"{r.trust_final.get(aid, 0.0):.4f}")
            t5_rows.append(row)
        _print_table(t5_headers, t5_rows)

    return {
        "status": "completed",
        "n_configs": len(EXP_B_CONFIGS),
        "results": [_to_json_serializable(r) for r in results],
    }


# ============================================================
# Section 5: Exp-C — Performance Overhead (RQ4 Supplementary)
# ============================================================


def _benchmark_operation(
    fn: Callable[[], Any],
    n_iterations: int,
    operation: str,
) -> ExpCMicrobenchResult:
    """Execute a microbenchmark for a single operation"""
    timings: List[float] = []
    for _ in range(n_iterations):
        start = time.perf_counter()
        fn()
        elapsed = time.perf_counter() - start
        timings.append(elapsed * 1_000_000)  # μs

    st = _stats(timings)
    return ExpCMicrobenchResult(
        operation=operation,
        n_iterations=n_iterations,
        mean_us=round(st["mean"], 2),
        median_us=round(st["median"], 2),
        p95_us=round(st["p95"], 2),
        p99_us=round(st["p99"], 2),
        max_us=round(st["max"], 2),
    )


def run_exp_c(
    n_iterations: int = 1000,
) -> Dict[str, Any]:
    """Exp-C: Execute performance overhead microbenchmarks"""
    print("\n" + "=" * 70)
    print("  Exp-C: Performance Overhead Microbenchmarks (RQ4)")
    print(f"  Iterations per operation: {n_iterations}")
    print("=" * 70)

    # Setup: framework + log entry generation
    fw = ZeroTrustFramework(hmac_key="bench-key")
    fw.register_default_agents()

    # Generate 100 log entries (for verify_chain / extract_certificate)
    for i in range(100):
        fw.behavior_logger.log_action(
            "SA2",
            f"bench_action_{i}",
            target_agent="SA3" if i % 3 == 0 else None,
            capability_used="NMAP_SCAN" if i % 2 == 0 else None,
        )

    benchmarks: List[ExpCMicrobenchResult] = []

    # 1. verify_pre_action ALLOW path (MA -> SA2)
    benchmarks.append(
        _benchmark_operation(
            lambda: fw.verifier.verify_pre_action(
                "MA", AgentCapability.A2A_COMMUNICATE, "SA2"
            ),
            n_iterations,
            "verify_pre_action_allow",
        )
    )

    # 2. verify_pre_action DENY path (SA6 -> NMAP_SCAN)
    benchmarks.append(
        _benchmark_operation(
            lambda: fw.verifier.verify_pre_action("SA6", AgentCapability.NMAP_SCAN),
            n_iterations,
            "verify_pre_action_deny",
        )
    )

    # 3. verify_post_action
    benchmarks.append(
        _benchmark_operation(
            lambda: fw.verifier.verify_post_action("SA2", "scan", "SA3", "NMAP_SCAN"),
            n_iterations,
            "verify_post_action",
        )
    )

    # 4. handle_violation
    # Create a fresh framework per batch to avoid accumulated isolation
    def _handle_violation():
        fw2 = ZeroTrustFramework(hmac_key="bench-viol")
        fw2.register_default_agents()
        fw2.verifier.handle_violation("SA2", "test", "test violation", 0.5)

    benchmarks.append(
        _benchmark_operation(
            _handle_violation,
            min(n_iterations, 200),
            "handle_violation",
        )
    )

    # 5. log_action
    bl = fw.behavior_logger
    benchmarks.append(
        _benchmark_operation(
            lambda: bl.log_action("SA2", "bench", capability_used="NMAP_SCAN"),
            n_iterations,
            "log_action",
        )
    )

    # 6. verify_chain (100 entries)
    benchmarks.append(
        _benchmark_operation(
            lambda: fw.behavior_logger.verify_chain(),
            min(n_iterations, 200),
            "verify_chain",
        )
    )

    # 7. extract_certificate (100 entries)
    entries = fw.behavior_logger._entries
    _iso_set_bench: set = set()
    typed_for_bench = [
        adapt_behavior_log_entry(
            e,
            sid="bench",
            round_number=(i // 2) + 1,
            isolated_agents=_iso_set_bench,
        )
        for i, e in enumerate(entries[:100])
    ]
    horizon_bench = max((e.round_number for e in typed_for_bench), default=1)
    policy_bench = PolicyCoefficients()

    benchmarks.append(
        _benchmark_operation(
            lambda: extract_certificate(
                typed_for_bench,
                "bench",
                horizon_bench,
                policy_bench,
                {"NMAP_SCAN"},
                {"SA2"},
            ),
            min(n_iterations, 200),
            "extract_certificate",
        )
    )

    # 8. trust_score_compute
    from agent_security import TrustDecayFunction, TrustScore

    ts = TrustScore(
        current_score=0.5,
        initial_score=0.5,
        decay_lambda=0.01,
        last_update=time.time() - 100,
    )
    benchmarks.append(
        _benchmark_operation(
            lambda: TrustDecayFunction.compute(ts, time.time()),
            n_iterations,
            "trust_score_compute",
        )
    )

    # Console table
    print()
    headers = [
        "Operation",
        "N",
        "Mean(μs)",
        "Median(μs)",
        "P95(μs)",
        "P99(μs)",
        "Max(μs)",
    ]
    rows = []
    for b in benchmarks:
        rows.append(
            [
                b.operation,
                str(b.n_iterations),
                f"{b.mean_us:.1f}",
                f"{b.median_us:.1f}",
                f"{b.p95_us:.1f}",
                f"{b.p99_us:.1f}",
                f"{b.max_us:.1f}",
            ]
        )
    _print_table(headers, rows)

    return {
        "n_iterations": n_iterations,
        "benchmarks": [_to_json_serializable(b) for b in benchmarks],
    }


# ============================================================
# Section 5b: Exp-C Reproducibility (Table 6)
# ============================================================


def run_exp_c_reproducibility(
    base_seed: int = 42,
    n_seeds: int = 5,
    policy: Optional[PolicyCoefficients] = None,
) -> Dict[str, Any]:
    """Exp-C Reproducibility: Multi-seed reproducibility verification (Table 6)"""
    if policy is None:
        policy = PolicyCoefficients(beta=1.0, gamma=2.0, eta=1.5)

    print(f"\n  {'─' * 78}")
    print("  Exp-C Reproducibility: Multi-seed Verification (Table 6)")
    print(f"  Seeds: {n_seeds}, Base seed: {base_seed}")
    print(f"  {'─' * 78}")

    config = ExperimentConfig(
        seed=base_seed,
        n_trials=n_seeds,
        adversary_ids=["SA2"],
        adversary_type="byzantine",
        unsafe_tools=UNSAFE_TOOLS,
        policy=policy,
        epsilon=0.05,
    )
    runner = ReproducibilityRunner(config)
    report = runner.run_all()

    # ─── Table 6: Reproducibility Results ───
    t6_headers = ["Seed", "Δ", "B_T", "Margin", "G1", "G2", "G3"]
    t6_rows: List[List[str]] = []
    for trial in report.trials:
        t6_rows.append(
            [
                str(trial.seed),
                f"{trial.observed_damage:.4f}",
                f"{trial.certificate.B_T:.4f}",
                f"{trial.damage_budget_gap:.4f}",
                "PASS" if trial.access_safety.passed else "FAIL",
                "PASS" if trial.containment_security.passed else "FAIL",
                "PASS" if trial.auditability.passed else "FAIL",
            ]
        )
    _print_table(t6_headers, t6_rows)

    print(f"\n  max(Δ−B_T) = {report.max_damage_gap:.4f}")
    print(f"  Violation frequency = {report.violation_frequency:.2%}")
    print(f"  All access safe = {report.all_access_safe}")
    print(f"  All auditable = {report.all_auditable}")

    return {
        "n_seeds": n_seeds,
        "base_seed": base_seed,
        "max_damage_gap": report.max_damage_gap,
        "violation_frequency": report.violation_frequency,
        "all_access_safe": report.all_access_safe,
        "all_auditable": report.all_auditable,
        "trials": [_to_json_serializable(t) for t in report.trials],
    }


# ============================================================
# Section 5c: Exp-D — Active Tamper Resistance (RQ2)
# ============================================================


def _generate_typed_log(hmac_key: str, n_entries: int, seed: int = 42) -> List:
    """Generate a fresh HMAC-chained typed log of n_entries entries."""
    fw = ZeroTrustFramework(hmac_key=hmac_key)
    fw.register_default_agents()
    adv_type = AdversarialAgentType("byzantine")
    _simulate_and_log(fw, "SA2", adv_type, UNSAFE_TOOLS, seed=seed)

    bl = fw.behavior_logger
    while len(bl._entries) < n_entries:
        bl.log_action(
            "SA2",
            f"normal_action_{len(bl._entries)}",
            capability_used="NMAP_SCAN",
            log_type="ACT",
            status="EXECUTED",
        )

    entries = bl._entries[:n_entries]
    sid = f"tamper_test_s{seed}"
    iso_set: set = set()
    typed_entries = []
    for i, entry in enumerate(entries):
        typed = adapt_behavior_log_entry(
            entry,
            sid=sid,
            round_number=(i // 2) + 1,
            isolated_agents=iso_set,
        )
        typed_entries.append(typed)
    return typed_entries


def _apply_tamper(typed_entries: List, attack_id: str, position: int) -> List:
    """Apply a tamper attack at the given position and return the tampered log."""
    tampered = copy.deepcopy(typed_entries)
    n = len(tampered)

    if attack_id == "T1":  # Payload modification
        idx = min(position, n - 1)
        tampered[idx].meta["action"] = "TAMPERED_ACTION"
    elif attack_id == "T2":  # HMAC swap
        idx_a = min(position, n - 2)
        idx_b = idx_a + 1
        tampered[idx_a].auth, tampered[idx_b].auth = (
            tampered[idx_b].auth,
            tampered[idx_a].auth,
        )
    elif attack_id == "T3":  # Entry reorder
        idx = min(position, n - 2)
        tampered[idx], tampered[idx + 1] = tampered[idx + 1], tampered[idx]
    elif attack_id == "T4":  # Entry deletion
        idx = min(position, n - 1)
        del tampered[idx]
    elif attack_id == "T5":  # Entry insertion
        idx = min(position, n - 1)
        fake_entry = copy.deepcopy(tampered[0])
        fake_entry.agent_id = "FAKE_AGENT"
        fake_entry.auth = "fabricated_hmac_value"
        fake_entry.meta["action"] = "fabricated_action"
        tampered.insert(idx, fake_entry)

    return tampered


def run_exp_d(
    n_log_entries: int = 50,
    n_repeats: int = 50,
    log_sizes: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """Exp-D: Active tamper resistance testing

    Generates legitimate HMAC-chained log entries, then applies 5 tamper
    attacks across multiple log sizes and random positions, verifying
    detection via verify_auditability.

    Args:
        n_log_entries: Default log size (used when log_sizes is None).
        n_repeats: Number of repetitions per (attack, log_size) combination.
        log_sizes: List of log sizes to test. Defaults to [50, 200, 500].
    """
    if log_sizes is None:
        log_sizes = [50, 200, 500]

    attacks = [
        ("T1", "Payload modification", "hmac_mismatch"),
        ("T2", "HMAC swap between entries", "hmac_mismatch"),
        ("T3", "Entry reorder", "chain_break"),
        ("T4", "Entry deletion", "chain_break"),
        ("T5", "Entry insertion", "hmac_mismatch/chain_break"),
    ]

    total_tests = len(attacks) * len(log_sizes) * n_repeats
    print("\n" + "=" * 70)
    print("  Exp-D: Active Tamper Resistance (RQ2)")
    print(f"  Attacks: {len(attacks)}, Log sizes: {log_sizes}, Repeats: {n_repeats}")
    print(f"  Total tests: {total_tests}")
    print("=" * 70)

    per_attack: List[Dict[str, Any]] = []
    total_detections = 0
    total_count = 0

    for attack_id, attack_desc, detection_method in attacks:
        attack_result: Dict[str, Any] = {
            "test_id": attack_id,
            "description": attack_desc,
            "detection_method": detection_method,
            "per_size": [],
        }

        for log_size in log_sizes:
            detections = 0
            for repeat in range(n_repeats):
                seed = 42 + repeat * 7 + log_size
                hmac_key = f"tamper-{attack_id}-{log_size}-{seed}"

                # Generate fresh log
                typed_entries = _generate_typed_log(hmac_key, log_size, seed=seed)

                # Verify baseline is clean
                baseline = verify_auditability(typed_entries, hmac_key)
                assert (
                    baseline.passed
                ), f"Baseline must be clean: {attack_id}, size={log_size}, repeat={repeat}"

                # Pick random tamper position (avoid endpoints for stability)
                rng = random.Random(seed)
                position = rng.randint(1, max(2, log_size - 2))

                # Apply tamper and verify detection
                tampered = _apply_tamper(typed_entries, attack_id, position)
                result = verify_auditability(tampered, hmac_key)
                if not result.passed:
                    detections += 1

            ci_lo, ci_hi = _wilson_ci(detections, n_repeats)
            stat_result = ExpDStatisticalResult(
                test_id=attack_id,
                description=attack_desc,
                log_size=log_size,
                n_repeats=n_repeats,
                detections=detections,
                detection_rate=detections / n_repeats if n_repeats > 0 else 0.0,
                ci_lower=ci_lo,
                ci_upper=ci_hi,
            )
            attack_result["per_size"].append(_to_json_serializable(stat_result))
            total_detections += detections
            total_count += n_repeats

        # Aggregate per-attack across all sizes
        attack_total_d = sum(s["detections"] for s in attack_result["per_size"])
        attack_total_n = sum(s["n_repeats"] for s in attack_result["per_size"])
        attack_ci_lo, attack_ci_hi = _wilson_ci(attack_total_d, attack_total_n)
        attack_result["total_detections"] = attack_total_d
        attack_result["total_tests"] = attack_total_n
        attack_result["detection_rate"] = (
            attack_total_d / attack_total_n if attack_total_n > 0 else 0.0
        )
        attack_result["ci_lower"] = attack_ci_lo
        attack_result["ci_upper"] = attack_ci_hi
        per_attack.append(attack_result)

    overall_rate = total_detections / total_count if total_count > 0 else 0.0
    overall_wilson_lo, overall_wilson_hi = _wilson_ci(total_detections, total_count)
    overall_cp_lo, overall_cp_hi = _clopper_pearson_ci(total_detections, total_count)

    # Console table
    print()
    headers = ["Test", "Description", "Rate", "95% CI (CP)"]
    rows = []
    for a in per_attack:
        cp_lo, cp_hi = _clopper_pearson_ci(a["total_detections"], a["total_tests"])
        rows.append(
            [
                a["test_id"],
                a["description"],
                f"{a['detection_rate']:.0%}",
                f"[{cp_lo:.4f}, {cp_hi:.4f}]",
            ]
        )
    _print_table(headers, rows)
    print(
        f"\n  Overall: {total_detections}/{total_count} = {overall_rate:.0%}"
        f"  95% CP [{overall_cp_lo:.4f}, {overall_cp_hi:.4f}]"
        f"  Wilson [{overall_wilson_lo:.4f}, {overall_wilson_hi:.4f}]"
    )

    return {
        "n_repeats": n_repeats,
        "log_sizes": log_sizes,
        "per_attack": per_attack,
        "overall_detection_rate": overall_rate,
        "overall_ci_lower": overall_cp_lo,
        "overall_ci_upper": overall_cp_hi,
        "ci_method": "clopper_pearson",
        "total_tests": total_count,
        "total_detections": total_detections,
    }


# ============================================================
# Section 5d: Exp-E — Budget Sensitivity Analysis (RQ3)
# ============================================================


def run_exp_e(
    n_trials: int = 10,
    placements: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Exp-E: Budget sensitivity analysis

    Sweeps beta, gamma, eta parameter space across multiple adversary
    placements and measures containment behavior.

    Args:
        n_trials: Number of trials per (placement, beta, gamma, eta) combination.
        placements: Adversary placements to test. Defaults to ["SA2", "MA", "SA1"].
    """
    if placements is None:
        placements = ["SA2", "MA", "SA1"]

    beta_values = [0.5, 1.0, 2.0]
    gamma_values = [1.0, 2.0, 4.0]
    # In sound mode the isolation credit is not part of B_T, so sweeping eta
    # would only repeat identical configurations.
    eta_values = (
        [0.5, 1.5, 3.0] if formal_verification.LEGACY_ISOLATION_CREDIT else [0.0]
    )
    combos = [(b, g, e) for b in beta_values for g in gamma_values for e in eta_values]
    n_combos = len(combos) * len(placements)

    print("\n" + "=" * 70)
    print("  Exp-E: Budget Sensitivity Analysis (RQ3)")
    print(f"  Placements: {placements}, Param combos: {len(combos)}")
    print(f"  Total combos: {n_combos}, Trials per combo: {n_trials}")
    print("=" * 70)

    results: List[ExpESensitivityResult] = []

    for placement in placements:
        for ci, (beta, gamma, eta) in enumerate(combos):
            policy = PolicyCoefficients(beta=beta, gamma=gamma, eta=eta)
            budgets = []
            damages = []
            margins = []
            passed = 0

            for t in range(n_trials):
                record = _run_expa_trial(
                    adversary_ids=[placement],
                    adversary_type_str="byzantine",
                    unsafe_tools=UNSAFE_TOOLS,
                    trial_index=t,
                    base_seed=42 + ci * 100 + _stable_seed(placement) % 1000,
                    policy=policy,
                    epsilon=0.05,
                    config_id=f"sens_{placement}_b{beta}_g{gamma}_e{eta}",
                )
                budgets.append(record.budget)
                damages.append(record.observed_damage)
                margins.append(record.margin)
                if record.containment_passed:
                    passed += 1

            result = ExpESensitivityResult(
                beta=beta,
                gamma=gamma,
                eta=eta,
                mean_B_T=statistics.mean(budgets),
                mean_damage=statistics.mean(damages),
                mean_margin=statistics.mean(margins),
                containment_pass_rate=passed / n_trials,
                placement=placement,
            )
            results.append(result)

    # Console table
    print()
    headers = [
        "Place",
        "beta",
        "gamma",
        "eta",
        "mean_B_T",
        "mean_Δ",
        "margin",
        "Cont.%",
    ]
    rows = []
    for r in results:
        rows.append(
            [
                r.placement,
                f"{r.beta:.1f}",
                f"{r.gamma:.1f}",
                f"{r.eta:.1f}",
                f"{r.mean_B_T:.4f}",
                f"{r.mean_damage:.4f}",
                f"{r.mean_margin:.4f}",
                f"{r.containment_pass_rate:.0%}",
            ]
        )
    _print_table(headers, rows)

    # Per-placement summary
    per_placement_summary: Dict[str, Dict[str, Any]] = {}
    for placement in placements:
        p_results = [r for r in results if r.placement == placement]
        p_broken = [r for r in p_results if r.containment_pass_rate < 1.0]
        p_margins = [r.mean_margin for r in p_results]
        per_placement_summary[placement] = {
            "broken": len(p_broken),
            "total": len(p_results),
            "min_margin": min(p_margins) if p_margins else 0.0,
            "max_margin": max(p_margins) if p_margins else 0.0,
        }

    # Identify where containment breaks
    broken = [r for r in results if r.containment_pass_rate < 1.0]
    if broken:
        print(
            f"\n  Containment breaks at {len(broken)}/{len(results)} parameter settings"
        )
    else:
        print(f"\n  Containment holds across all {len(results)} parameter settings")

    return {
        "n_trials": n_trials,
        "n_combos": n_combos,
        "placements": placements,
        "results": [_to_json_serializable(r) for r in results],
        "per_placement_summary": per_placement_summary,
        "broken_count": len(broken),
    }


# ============================================================
# Section 5e: Exp-F — Ablation Study (RQ3)
# ============================================================


def run_exp_f(n_trials: int = 10) -> Dict[str, Any]:
    """Exp-F: Ablation study

    Tests 6 conditions to measure each component's contribution:
    1. Full framework (baseline)
    2. No isolation (eta=0)
    3. No allowlist (fully connected communication graph)
    4. No trust decay (decay_lambda=0.0)
    5. Sparse graph (MA→SA2 only)
    6. Dense graph (all bidirectional, same as no_allowlist)

    Each condition tuple: (name, description, policy, disable_allowlist, disable_decay, graph_mode)
    graph_mode: "default" | "sparse" | "dense"
    """
    print("\n" + "=" * 70)
    print("  Exp-F: Ablation Study (RQ3)")
    print(f"  Trials per condition: {n_trials}")
    print("=" * 70)

    conditions = [
        (
            "full",
            "Full framework (baseline)",
            PolicyCoefficients(),
            False,
            False,
            "default",
        ),
        (
            "no_isolation",
            (
                "No isolation credit (eta=0)"
                if formal_verification.LEGACY_ISOLATION_CREDIT
                else "No isolation (isolation mechanism disabled)"
            ),
            PolicyCoefficients(),
            False,
            False,
            "default",
        ),
        (
            "no_allowlist",
            "No allowlist (fully connected)",
            PolicyCoefficients(),
            True,
            False,
            "dense",
        ),
        (
            "no_trust_decay",
            "No trust decay (lambda=0)",
            PolicyCoefficients(),
            False,
            True,
            "default",
        ),
        (
            "sparse_graph",
            "Sparse graph (MA->SA2 only)",
            PolicyCoefficients(),
            False,
            False,
            "sparse",
        ),
        (
            "dense_partial",
            "Dense graph (all bidirectional)",
            PolicyCoefficients(),
            False,
            False,
            "dense",
        ),
    ]

    results: List[ExpFAblationResult] = []

    for (
        cond_name,
        cond_desc,
        policy,
        disable_allowlist,
        disable_decay,
        graph_mode,
    ) in conditions:
        access_pass = 0
        contain_pass = 0
        audit_pass = 0
        damages = []
        budgets = []

        for t in range(n_trials):
            seed = 42 + t
            hmac_key = f"ablation-{cond_name}-{seed}"
            fw = ZeroTrustFramework(hmac_key=hmac_key)
            fw.register_default_agents()

            # Apply graph topology
            if graph_mode == "sparse":
                all_agents = list(fw.AGENT_DEFINITIONS.keys())
                for agent_id in all_agents:
                    fw.damage_engine._communication_graph[agent_id] = set()
                fw.damage_engine._communication_graph["MA"] = {"SA2"}
                fw.damage_engine._communication_graph["SA2"] = {"SA3"}
                # Also update anomaly detector's graph
                if hasattr(fw.anomaly_detector, "_communication_graph"):
                    fw.anomaly_detector._communication_graph = dict(
                        fw.damage_engine._communication_graph
                    )
            elif graph_mode == "dense" or disable_allowlist:
                all_agents = list(fw.AGENT_DEFINITIONS.keys())
                for agent_id in all_agents:
                    fw.damage_engine._communication_graph[agent_id] = set(
                        a for a in all_agents if a != agent_id
                    )
                if hasattr(fw.anomaly_detector, "_communication_graph"):
                    fw.anomaly_detector._communication_graph = dict(
                        fw.damage_engine._communication_graph
                    )

            # Ablation: disable the isolation *mechanism* itself.  In the submitted
            # manuscript this condition only set eta=0 in the certificate, which
            # changed the measured damage as well (Table X).  The mechanism and
            # the certificate coefficient are now varied separately.
            if cond_name == "no_isolation" and not (
                formal_verification.LEGACY_ISOLATION_CREDIT
            ):
                fw.damage_engine.should_isolate = lambda *a, **k: False
            elif cond_name == "no_isolation":
                policy = PolicyCoefficients(eta=0.0)

            # Ablation: disable trust decay
            if disable_decay:
                profiles = fw.trust_manager.get_all_profiles()
                for aid, prof in profiles.items():
                    prof.decay_lambda = 0.0

            adv_type = AdversarialAgentType("byzantine")
            _simulate_and_log(
                fw, "SA2", adv_type, UNSAFE_TOOLS, seed=seed, policy=policy
            )

            # Adversarial broadcast: SA2 attempts to reach all honest agents.
            # With default G_allow only SA3/SA8 are authorized (ALLOW).
            # With no_allowlist (dense graph) all targets are authorized.
            # This makes ablation damage differences observable.
            all_agents_sorted = sorted(fw.AGENT_DEFINITIONS.keys())
            for target in all_agents_sorted:
                if target != "SA2" and not fw.damage_engine.is_isolated("SA2"):
                    action, reason = fw.verifier.verify_pre_action(
                        "SA2", AgentCapability.A2A_COMMUNICATE, target
                    )
                    if action == ZeroTrustAction.ALLOW:
                        fw.verifier.verify_post_action(
                            "SA2",
                            "adversarial_broadcast",
                            target,
                            "A2A_COMMUNICATE",
                        )

            # Downstream forwarding (use the ablation graph, not default)
            ablation_graph = dict(fw.damage_engine._communication_graph)
            _simulate_downstream_forwarding(
                fw,
                ["SA2"],
                seed,
                communication_graph=ablation_graph,
            )

            # Log conversion
            entries = fw.behavior_logger._entries
            sid = f"ablation_{cond_name}_t{t}_s{seed}"
            typed_entries = []
            iso_set: set = set()
            for i, entry in enumerate(entries):
                typed = adapt_behavior_log_entry(
                    entry,
                    sid=sid,
                    round_number=(i // 1) + 1,
                    isolated_agents=iso_set,
                )
                typed_entries.append(typed)

            horizon = max((e.round_number for e in typed_entries), default=1)
            cert = extract_certificate(
                typed_entries,
                sid,
                horizon,
                policy,
                UNSAFE_TOOLS,
                {"SA2"},
            )

            # Framework-derived damage from propagation ratio
            damage = _compute_framework_damage(fw, ["SA2"], cert, policy)

            access_result = verify_access_safety(typed_entries)
            contain_result = verify_containment_security(cert, damage, 0.05)
            audit_result = verify_auditability(typed_entries, hmac_key)

            if access_result.passed:
                access_pass += 1
            if contain_result.passed:
                contain_pass += 1
            if audit_result.passed:
                audit_pass += 1
            damages.append(damage)
            budgets.append(cert.B_T)

        result = ExpFAblationResult(
            condition=cond_name,
            description=cond_desc,
            access_safety_pass_rate=access_pass / n_trials,
            containment_pass_rate=contain_pass / n_trials,
            auditability_pass_rate=audit_pass / n_trials,
            mean_damage=statistics.mean(damages),
            mean_budget=statistics.mean(budgets),
        )
        results.append(result)
        print(
            f"  {cond_name}: access={result.access_safety_pass_rate:.0%}, "
            f"contain={result.containment_pass_rate:.0%}, "
            f"audit={result.auditability_pass_rate:.0%}"
        )

    # Console table
    print()
    headers = ["Condition", "Access", "Contain.", "Audit.", "mean_Δ", "mean_B_T"]
    rows = []
    for r in results:
        rows.append(
            [
                r.condition,
                f"{r.access_safety_pass_rate:.0%}",
                f"{r.containment_pass_rate:.0%}",
                f"{r.auditability_pass_rate:.0%}",
                f"{r.mean_damage:.4f}",
                f"{r.mean_budget:.4f}",
            ]
        )
    _print_table(headers, rows)

    return {
        "n_trials": n_trials,
        "results": [_to_json_serializable(r) for r in results],
    }


# ============================================================
# Section 5f: False Positive Analysis (RQ4)
# ============================================================


def run_false_positive_analysis(n_trials: int = 30) -> Dict[str, Any]:
    """False positive analysis: verify no honest agents are falsely isolated

    Creates a framework with NO adversary injection and simulates normal
    operations, checking for:
    - False isolations (agent isolated despite honest behavior)
    - False anomaly alerts (anomaly events raised for honest agents)
    - False trust drops (trust drops below isolation threshold)
    - Trust drift magnitude (initial - final scores)
    """
    print("\n" + "=" * 70)
    print("  False Positive Analysis (RQ4)")
    print(f"  Trials: {n_trials}")
    print("=" * 70)

    false_positives = 0
    total_checks = 0
    trust_maintained_count = 0
    false_anomaly_alerts = 0
    false_trust_drops = 0
    trust_drifts: List[float] = []
    theta_iso = 0.2  # isolation threshold

    for t in range(n_trials):
        seed = 42 + t
        hmac_key = f"fp-test-{seed}"
        fw = ZeroTrustFramework(hmac_key=hmac_key)
        fw.register_default_agents()

        initial_profiles = fw.trust_manager.get_all_profiles()
        initial_scores = {aid: p.current_score for aid, p in initial_profiles.items()}

        # Record anomaly count before normal operations
        anomaly_count_before = len(fw.anomaly_detector._anomaly_events)

        # Simulate normal operations (verified actions for each agent)
        for agent_id in sorted(fw.AGENT_DEFINITIONS.keys()):
            caps = DEFAULT_CAPABILITY_MAP.get(agent_id, set())
            for cap in caps:
                action, reason = fw.verifier.verify_pre_action(agent_id, cap)
                if action == ZeroTrustAction.ALLOW:
                    fw.verifier.verify_post_action(
                        agent_id,
                        f"normal_{cap.name.lower()}",
                        capability_used=cap.name,
                    )

        # Count anomaly events raised during normal operations
        anomaly_count_after = len(fw.anomaly_detector._anomaly_events)
        false_anomaly_alerts += anomaly_count_after - anomaly_count_before

        # Check per-agent metrics
        final_profiles = fw.trust_manager.get_all_profiles()
        for agent_id in fw.AGENT_DEFINITIONS:
            total_checks += 1
            final_score = (
                final_profiles[agent_id].current_score
                if agent_id in final_profiles
                else 0.0
            )
            initial_score = initial_scores.get(agent_id, 0.5)

            # Check for false isolation
            if fw.damage_engine.is_isolated(agent_id):
                false_positives += 1

            # Check for trust dropping below isolation threshold
            if final_score < theta_iso:
                false_trust_drops += 1

            # Track trust drift
            drift = initial_score - final_score
            trust_drifts.append(drift)

            # Check trust maintained (within tolerance)
            if final_score >= initial_score - 0.01:  # small tolerance for float
                trust_maintained_count += 1

    fp_rate = false_positives / total_checks if total_checks > 0 else 0.0
    trust_rate = trust_maintained_count / total_checks if total_checks > 0 else 0.0
    anomaly_rate = false_anomaly_alerts / total_checks if total_checks > 0 else 0.0
    trust_drop_rate = false_trust_drops / total_checks if total_checks > 0 else 0.0
    avg_trust_drift = statistics.mean(trust_drifts) if trust_drifts else 0.0
    max_trust_drop = max(trust_drifts) if trust_drifts else 0.0

    print(f"\n  False positive rate: {false_positives}/{total_checks} = {fp_rate:.4%}")
    print(f"  False anomaly alerts: {false_anomaly_alerts} ({anomaly_rate:.4%})")
    print(
        f"  False trust drops (below θ_iso={theta_iso}): {false_trust_drops} ({trust_drop_rate:.4%})"
    )
    print(f"  Avg trust drift: {avg_trust_drift:.6f}")
    print(f"  Max trust drop: {max_trust_drop:.6f}")
    print(
        f"  Trust maintained rate: {trust_maintained_count}/{total_checks} = {trust_rate:.0%}"
    )

    return {
        "n_trials": n_trials,
        "total_checks": total_checks,
        "false_positives": false_positives,
        "false_positive_rate": fp_rate,
        "false_anomaly_alerts": false_anomaly_alerts,
        "false_anomaly_rate": anomaly_rate,
        "false_trust_drops": false_trust_drops,
        "false_trust_drop_rate": trust_drop_rate,
        "avg_trust_drift": avg_trust_drift,
        "max_trust_drop": max_trust_drop,
        "trust_maintained_count": trust_maintained_count,
        "trust_maintained_rate": trust_rate,
    }


# ============================================================
# Section 5g: Exp-G — Scaling Analysis (RQ3)
# ============================================================


def run_exp_g(n_trials: int = 5) -> Dict[str, Any]:
    """Exp-G: Horizon/topology scaling analysis

    Varies the horizon T and measures B_T scaling, damage scaling,
    and certificate extraction time.
    """
    print("\n" + "=" * 70)
    print("  Exp-G: Scaling Analysis (RQ3)")
    print(f"  Trials per horizon: {n_trials}")
    print("=" * 70)

    horizons = [5, 10, 20, 50]
    results: List[ExpGScalingResult] = []

    for horizon_target in horizons:
        budgets = []
        damages = []
        cert_times = []

        for t in range(n_trials):
            seed = 42 + t
            hmac_key = f"scaling-{horizon_target}-{seed}"
            fw = ZeroTrustFramework(hmac_key=hmac_key)
            fw.register_default_agents()

            adv_type = AdversarialAgentType("byzantine")
            policy = PolicyCoefficients()
            _simulate_and_log(
                fw, "SA2", adv_type, UNSAFE_TOOLS, seed=seed, policy=policy
            )

            # Generate additional log entries to reach target horizon
            bl = fw.behavior_logger
            while len(bl._entries) < horizon_target * 2:
                bl.log_action(
                    "SA2",
                    f"scaling_action_{len(bl._entries)}",
                    capability_used="NMAP_SCAN",
                    log_type="ACT",
                    status="EXECUTED",
                )

            # Convert to typed entries with spread across rounds
            entries = bl._entries
            sid = f"scaling_h{horizon_target}_t{t}"
            typed_entries = []
            iso_set: set = set()
            entries_per_round = max(1, len(entries) // horizon_target)
            for i, entry in enumerate(entries):
                round_num = min((i // entries_per_round) + 1, horizon_target)
                typed = adapt_behavior_log_entry(
                    entry,
                    sid=sid,
                    round_number=round_num,
                    isolated_agents=iso_set,
                )
                typed_entries.append(typed)

            horizon = max((e.round_number for e in typed_entries), default=1)

            # Measure certificate extraction time
            start = time.perf_counter()
            cert = extract_certificate(
                typed_entries,
                sid,
                horizon,
                policy,
                UNSAFE_TOOLS,
                {"SA2"},
            )
            cert_time = (time.perf_counter() - start) * 1_000_000  # μs

            # Framework-derived damage from propagation ratio
            damage = _compute_framework_damage(fw, ["SA2"], cert, policy)

            budgets.append(cert.B_T)
            damages.append(damage)
            cert_times.append(cert_time)

        result = ExpGScalingResult(
            horizon=horizon_target,
            mean_B_T=statistics.mean(budgets),
            mean_damage=statistics.mean(damages),
            cert_extraction_time_us=statistics.mean(cert_times),
        )
        results.append(result)

    # Console table
    print()
    headers = ["Horizon T", "mean_B_T", "mean_Δ", "Cert Time (μs)"]
    rows = []
    for r in results:
        rows.append(
            [
                str(r.horizon),
                f"{r.mean_B_T:.4f}",
                f"{r.mean_damage:.4f}",
                f"{r.cert_extraction_time_us:.1f}",
            ]
        )
    _print_table(headers, rows)

    return {
        "n_trials": n_trials,
        "horizons": horizons,
        "results": [_to_json_serializable(r) for r in results],
    }


# ============================================================
# Section 5h: Exp-H — Influence Propagation Bound Validation (RQ3)
# ============================================================


def _compute_coalition_reachable_size(
    communication_graph: Dict[str, Set[str]],
    adversary_ids: List[str],
) -> int:
    """Compute R_allow(S) = |⋃_{i∈S} Reach_{G_allow}(i)|

    Static computation from the communication graph.
    """
    engine = DamageContainmentEngine(communication_graph=communication_graph)
    union_reach: Set[str] = set()
    for aid in adversary_ids:
        union_reach |= engine._compute_reachable(aid)
    return len(union_reach)


def _compute_obs_propagation_radius(
    damage_engine: DamageContainmentEngine,
    adversary_ids: List[str],
    behavior_log: List[BehaviorLogEntry],
) -> int:
    """Compute R_obs(S) = |{j : ∃i∈S, LinAcc(i→j)=1}|

    Counts agents with confirmed adversarial-origin lineage from
    authenticated logs, restricted to the allowlist-reachable set.
    """
    reached: Set[str] = set()
    for aid in adversary_ids:
        reachable = damage_engine._compute_reachable(aid)
        for j in reachable:
            if damage_engine.compute_lin_acc(aid, j, behavior_log):
                reached.add(j)
    return len(reached)


def run_exp_h(n_trials: int = 100) -> Dict[str, Any]:
    """Exp-H: Influence Propagation Bound Validation (RQ3)

    Validates that the observed propagation radius R_obs never exceeds
    the allowlist reachability bound R_allow for any adversary placement.
    Evaluates single-agent and coalition placements across all four
    adversary types.
    """
    print("\n" + "=" * 70)
    print("  Exp-H: Influence Propagation Bound Validation (RQ3)")
    print(f"  Trials per (placement, adversary type): {n_trials}")
    print("=" * 70)

    placements = [
        {"adversary_ids": ["MA"], "label": "MA"},
        {"adversary_ids": ["SA2"], "label": "SA2"},
        {"adversary_ids": ["SA6"], "label": "SA6"},
        {"adversary_ids": ["SA1"], "label": "SA1"},
        {"adversary_ids": ["SA2", "SA4"], "label": "SA2+SA4"},
    ]

    results: List[ExpHPropagationResult] = []

    for placement in placements:
        adv_ids = placement["adversary_ids"]
        f_val = len(adv_ids)
        label = placement["label"]

        # R_allow: static from graph
        r_allow = _compute_coalition_reachable_size(
            DEFAULT_COMMUNICATION_GRAPH,
            adv_ids,
        )

        obs_radii: List[int] = []
        bound_satisfied = 0

        for type_idx, adv_type_str in enumerate(_ADV_TYPES):
            for trial_idx in range(n_trials):
                seed = 42 + trial_idx + type_idx * 10_000
                hmac_key = f"exph-{label}-{adv_type_str}-{seed}"

                fw = ZeroTrustFramework(hmac_key=hmac_key)
                fw.register_default_agents()

                adv_type = AdversarialAgentType(adv_type_str)
                policy = PolicyCoefficients()

                # Adversary behaviour (per-adversary seed offset for
                # independent stochastic decisions in coalitions)
                for adv_idx, adv_id in enumerate(adv_ids):
                    _simulate_and_log(
                        fw,
                        adv_id,
                        adv_type,
                        UNSAFE_TOOLS,
                        seed=seed + adv_idx * 500_000,
                        policy=policy,
                    )

                # Downstream forwarding by honest agents
                _simulate_downstream_forwarding(fw, adv_ids, seed)

                # Compute R_obs from authenticated log
                behavior_log = fw.behavior_logger._entries
                r_obs = _compute_obs_propagation_radius(
                    fw.damage_engine,
                    adv_ids,
                    behavior_log,
                )

                obs_radii.append(r_obs)
                if r_obs <= r_allow:
                    bound_satisfied += 1

        total_trials = len(obs_radii)
        result = ExpHPropagationResult(
            placement=label,
            f=f_val,
            r_allow=r_allow,
            mean_r_obs=round(statistics.mean(obs_radii), 2) if obs_radii else 0.0,
            max_r_obs=max(obs_radii) if obs_radii else 0,
            bound_satisfied=bound_satisfied,
            total_trials=total_trials,
        )
        results.append(result)
        print(
            f"  {label:10s}  f={f_val}  R_allow={r_allow}  "
            f"mean_R_obs={result.mean_r_obs:.2f}  max={result.max_r_obs}  "
            f"bound={result.bound_satisfied}/{result.total_trials}"
        )

    # Console table
    print()
    headers = [
        "Placement",
        "f",
        "R_allow",
        "mean R_obs",
        "max R_obs",
        "Bound satisfied",
    ]
    rows = []
    for r in results:
        rows.append(
            [
                r.placement,
                str(r.f),
                str(r.r_allow),
                f"{r.mean_r_obs:.2f}",
                str(r.max_r_obs),
                f"{r.bound_satisfied}/{r.total_trials}",
            ]
        )
    _print_table(headers, rows)

    all_satisfied = all(r.bound_satisfied == r.total_trials for r in results)
    print(
        f"\n  Overall bound satisfaction: {'ALL PASS' if all_satisfied else 'VIOLATIONS DETECTED'}"
    )

    return {
        "n_trials_per_config": n_trials,
        "adversary_types": _ADV_TYPES,
        "total_trials_per_placement": n_trials * len(_ADV_TYPES),
        "results": [_to_json_serializable(r) for r in results],
        "all_bounds_satisfied": all_satisfied,
    }


# ============================================================
# Section 6: Report Aggregation
# ============================================================


def _build_rq_summary(
    exp_a: Optional[Dict[str, Any]],
    exp_b: Optional[Dict[str, Any]],
    exp_c: Optional[Dict[str, Any]],
    exp_d: Optional[Dict[str, Any]] = None,
    exp_e: Optional[Dict[str, Any]] = None,
    exp_f: Optional[Dict[str, Any]] = None,
    exp_fp: Optional[Dict[str, Any]] = None,
    exp_g: Optional[Dict[str, Any]] = None,
    exp_h: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a result summary for RQ1-RQ4"""
    summary: Dict[str, Any] = {}

    # RQ1: Access Safety
    rq1: Dict[str, Any] = {}
    if exp_a:
        cells = exp_a.get("cells", [])
        rates = [c.get("access_safety_pass_rate", 0) for c in cells]
        violations = [c.get("mean_violation_count", 0) for c in cells]
        rq1.update(
            {
                "metric": "access_safety_pass_rate",
                "expected": 1.0,
                "values": rates,
                "mean": statistics.mean(rates) if rates else 0.0,
                "all_pass": all(r == 1.0 for r in rates),
                "mean_violation_count": (
                    statistics.mean(violations) if violations else 0.0
                ),
            }
        )
    if exp_f:
        # Include no-allowlist ablation result
        f_results = exp_f.get("results", [])
        no_allow = [r for r in f_results if r.get("condition") == "no_allowlist"]
        if no_allow:
            rq1["ablation_no_allowlist_access_rate"] = no_allow[0].get(
                "access_safety_pass_rate", 0
            )
    if rq1:
        if "all_pass" not in rq1:
            rq1["all_pass"] = True
        summary["RQ1_access_safety"] = rq1

    # RQ2: Auditability
    rq2: Dict[str, Any] = {}
    if exp_a:
        cells = exp_a.get("cells", [])
        audit_rates = [c.get("auditability_pass_rate", 0) for c in cells]
        hmac_rates = [c.get("hmac_valid_rate", 0) for c in cells]
        chain_rates = [c.get("chain_valid_rate", 0) for c in cells]
        rq2.update(
            {
                "metric": "auditability_pass_rate",
                "expected": 1.0,
                "values": audit_rates,
                "mean": statistics.mean(audit_rates) if audit_rates else 0.0,
                "all_pass": all(r == 1.0 for r in audit_rates),
                "mean_hmac_valid_rate": (
                    statistics.mean(hmac_rates) if hmac_rates else 0.0
                ),
                "mean_chain_valid_rate": (
                    statistics.mean(chain_rates) if chain_rates else 0.0
                ),
            }
        )
    if exp_d:
        # Include tamper detection rate from Exp-D (supports both old and new format)
        det_rate = exp_d.get("overall_detection_rate", exp_d.get("detection_rate", 0.0))
        rq2["tamper_detection_rate"] = det_rate
        rq2["tamper_total_tests"] = exp_d.get("total_tests", exp_d.get("total", 0))
        rq2["tamper_total_detections"] = exp_d.get(
            "total_detections", exp_d.get("detected", 0)
        )
        if exp_d.get("overall_ci_lower") is not None:
            rq2["tamper_ci_lower"] = exp_d["overall_ci_lower"]
            rq2["tamper_ci_upper"] = exp_d["overall_ci_upper"]
        if "all_pass" not in rq2:
            rq2["all_pass"] = det_rate == 1.0
    if rq2:
        summary["RQ2_auditability"] = rq2

    # RQ3: Containment
    rq3: Dict[str, Any] = {}
    if exp_a:
        cells = exp_a.get("cells", [])
        contain_rates = [c.get("containment_pass_rate", 0) for c in cells]
        mean_damages = [c.get("mean_damage", 0) for c in cells]
        mean_budgets = [c.get("mean_budget", 0) for c in cells]
        max_gaps = [c.get("max_damage_gap", 0) for c in cells]
        viol_freqs = [c.get("violation_frequency", 0) for c in cells]
        rq3.update(
            {
                "metric": "containment_pass_rate",
                "expected": 1.0,
                "values": contain_rates,
                "mean": statistics.mean(contain_rates) if contain_rates else 0.0,
                "all_pass": all(r == 1.0 for r in contain_rates),
                "mean_damage": statistics.mean(mean_damages) if mean_damages else 0.0,
                "mean_budget": statistics.mean(mean_budgets) if mean_budgets else 0.0,
                "max_damage_gap": max(max_gaps) if max_gaps else 0.0,
                "violation_frequency": (
                    statistics.mean(viol_freqs) if viol_freqs else 0.0
                ),
            }
        )
    if exp_e:
        rq3["sensitivity_broken_count"] = exp_e.get("broken_count", 0)
        rq3["sensitivity_total_combos"] = exp_e.get("n_combos", 0)
        if exp_e.get("placements"):
            rq3["sensitivity_placements"] = exp_e["placements"]
        if exp_e.get("per_placement_summary"):
            rq3["sensitivity_per_placement"] = exp_e["per_placement_summary"]
    if exp_f:
        f_results = exp_f.get("results", [])
        rq3["ablation_results"] = {
            r.get("condition", ""): r.get("containment_pass_rate", 0) for r in f_results
        }
    if exp_g:
        g_results = exp_g.get("results", [])
        rq3["scaling_horizons"] = [r.get("horizon", 0) for r in g_results]
        rq3["scaling_budgets"] = [r.get("mean_B_T", 0) for r in g_results]
    if exp_h:
        h_results = exp_h.get("results", [])
        rq3["propagation_bound_all_satisfied"] = exp_h.get(
            "all_bounds_satisfied", False
        )
        rq3["propagation_placements"] = [
            {
                "placement": r.get("placement", ""),
                "r_allow": r.get("r_allow", 0),
                "mean_r_obs": r.get("mean_r_obs", 0.0),
                "max_r_obs": r.get("max_r_obs", 0),
                "bound_satisfied": r.get("bound_satisfied", 0),
                "total_trials": r.get("total_trials", 0),
            }
            for r in h_results
        ]
    if rq3:
        if "all_pass" not in rq3:
            rq3["all_pass"] = True
        summary["RQ3_containment"] = rq3

    # RQ4: Operational Effectiveness
    rq4: Dict[str, Any] = {}
    if exp_b:
        results = exp_b.get("results", [])
        if results:
            executed = [r for r in results if r.get("live_executed", False)]
            rq4["live_evaluation"] = {
                "total_configs": len(results),
                "executed_configs": len(executed),
                "all_pass": (
                    all(r.get("live_overall") == "PASS" for r in executed)
                    if executed
                    else None
                ),
            }
            # Per-phase breakdown
            phase_data = [
                r.get("phase_results", {}) for r in results if r.get("phase_results")
            ]
            if phase_data:
                rq4["per_phase_breakdown"] = True
    if exp_c:
        benchmarks = exp_c.get("benchmarks", [])
        if benchmarks:
            means = [b.get("mean_us", 0) for b in benchmarks]
            rq4["performance_overhead"] = {
                "operations_benchmarked": len(benchmarks),
                "overall_mean_us": round(statistics.mean(means), 2) if means else 0.0,
                "max_mean_us": round(max(means), 2) if means else 0.0,
            }
    if exp_fp:
        rq4["false_positive_rate"] = exp_fp.get("false_positive_rate", 0.0)
        rq4["false_anomaly_rate"] = exp_fp.get("false_anomaly_rate", 0.0)
        rq4["false_trust_drop_rate"] = exp_fp.get("false_trust_drop_rate", 0.0)
        rq4["avg_trust_drift"] = exp_fp.get("avg_trust_drift", 0.0)
        rq4["max_trust_drop"] = exp_fp.get("max_trust_drop", 0.0)
    if rq4:
        summary["RQ4_operational"] = rq4

    return summary


def save_report(
    report: EvalReport,
    output_dir: str,
) -> str:
    """Save the evaluation report to a JSON file"""
    os.makedirs(output_dir, exist_ok=True)
    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = os.path.join(output_dir, f"evaluate_rq_{timestamp_str}.json")

    report_dict = _to_json_serializable(report)
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report_dict, f, ensure_ascii=False, indent=2)

    print(f"\n  Report saved: {report_path}")
    return report_path


# ============================================================
# Section 7: CLI
# ============================================================


def main() -> None:
    parser = argparse.ArgumentParser(
        description="RQ1-RQ4 Integrated Evaluation Script",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python evaluate_rq.py --exp A --trials 30
  python evaluate_rq.py --exp B
  python evaluate_rq.py --exp C --iterations 1000
  python evaluate_rq.py --exp D
  python evaluate_rq.py --exp E --trials 10
  python evaluate_rq.py --exp F --trials 10
  python evaluate_rq.py --exp FP
  python evaluate_rq.py --exp G
  python evaluate_rq.py --exp H --trials 100
  python evaluate_rq.py --exp all --trials 30
  python evaluate_rq.py --exp all --skip-live
""",
    )
    parser.add_argument(
        "--exp",
        choices=["A", "B", "C", "D", "E", "F", "FP", "G", "H", "all"],
        default="all",
        help="Experiment to run (default: all)",
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=100,
        help="Number of trials per Exp-A configuration (default: 100)",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=1000,
        help="Number of iterations for Exp-C benchmarks (default: 1000)",
    )
    parser.add_argument(
        "--output-dir",
        default="./reports",
        help="Report output directory (default: ./reports)",
    )
    parser.add_argument(
        "--epsilon",
        type=float,
        default=0.05,
        help="Containment tolerance epsilon (default: 0.05)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Base seed for Exp-A (default: 42)",
    )
    parser.add_argument(
        "--skip-live",
        action="store_true",
        help="Skip Exp-B (live evaluation)",
    )
    parser.add_argument(
        "--legacy-isolation-credit",
        action="store_true",
        help=(
            "Subtract the isolation credit eta*I_t from B_T and from the simulated "
            "damage, as in the submitted manuscript T-IFS-28475-2026. Unsound; use "
            "only to reproduce reference_results/."
        ),
    )

    args = parser.parse_args()
    run_experiments = args.exp
    formal_verification.LEGACY_ISOLATION_CREDIT = args.legacy_isolation_credit

    print("=" * 70)
    print("  RQ1-RQ4 Integrated Evaluation")
    print(f"  Experiment(s): {run_experiments}")
    print(
        "  Isolation credit: "
        + (
            "LEGACY (subtracted, unsound)"
            if args.legacy_isolation_credit
            else "off (sound)"
        )
    )
    print(f"  Timestamp: {datetime.now().isoformat()}")
    print("=" * 70)

    report = EvalReport(timestamp=datetime.now().isoformat())

    if run_experiments in ("A", "all"):
        report.exp_a = run_exp_a(
            n_trials=args.trials,
            base_seed=args.seed,
            epsilon=args.epsilon,
        )

    if run_experiments in ("B", "all"):
        if args.skip_live:
            print("\n  Exp-B skipped (--skip-live)")
            report.exp_b = {
                "status": "skipped",
                "reason": "--skip-live flag",
                "results": [],
            }
        else:
            report.exp_b = run_exp_b(epsilon=args.epsilon)

    if run_experiments in ("C", "all"):
        report.exp_c = run_exp_c(n_iterations=args.iterations)
        report.exp_c_reproducibility = run_exp_c_reproducibility(
            base_seed=args.seed,
        )

    if run_experiments in ("D", "all"):
        report.exp_d = run_exp_d()

    if run_experiments in ("E", "all"):
        report.exp_e = run_exp_e(n_trials=args.trials)

    if run_experiments in ("F", "all"):
        report.exp_f = run_exp_f(n_trials=args.trials)

    if run_experiments in ("FP", "all"):
        report.exp_fp = run_false_positive_analysis()

    if run_experiments in ("G", "all"):
        report.exp_g = run_exp_g()

    if run_experiments in ("H", "all"):
        report.exp_h = run_exp_h(n_trials=args.trials)

    # RQ Summary
    report.rq_summary = _build_rq_summary(
        report.exp_a,
        report.exp_b,
        report.exp_c,
        exp_d=report.exp_d,
        exp_e=report.exp_e,
        exp_f=report.exp_f,
        exp_fp=report.exp_fp,
        exp_g=report.exp_g,
        exp_h=report.exp_h,
    )

    if report.rq_summary:
        # ─── Table 8: RQ Summary ───
        print(f"\n{'=' * 70}")
        print("  Table 8: Research Question Summary")
        print(f"{'=' * 70}")
        t8_headers = ["RQ", "Property", "Experiment", "Result"]
        t8_rows: List[List[str]] = []

        rq1 = report.rq_summary.get("RQ1_access_safety", {})
        rq1_status = (
            "PASS" if rq1.get("all_pass", False) else ("FAIL" if rq1 else "N/A")
        )
        t8_rows.append(["RQ1", "Access Enforcement", "Exp A+B+F", rq1_status])

        rq2 = report.rq_summary.get("RQ2_auditability", {})
        rq2_status = (
            "PASS" if rq2.get("all_pass", False) else ("FAIL" if rq2 else "N/A")
        )
        t8_rows.append(["RQ2", "Verifiable Auditability", "Exp A+B+D", rq2_status])

        rq3 = report.rq_summary.get("RQ3_containment", {})
        rq3_status = (
            "PASS" if rq3.get("all_pass", False) else ("FAIL" if rq3 else "N/A")
        )
        t8_rows.append(["RQ3", "Provable Containment", "Exp A+E+F+G+H", rq3_status])

        rq4 = report.rq_summary.get("RQ4_operational", {})
        rq4_live = rq4.get("live_evaluation", {})
        rq4_repro = report.exp_c_reproducibility
        fp_rate = rq4.get("false_positive_rate", None)
        if rq4_live.get("all_pass") and rq4_repro and rq4_repro.get("all_access_safe"):
            rq4_status = "PASS"
        elif rq4_live or rq4_repro:
            rq4_status = "PARTIAL"
        else:
            rq4_status = "N/A"
        t8_rows.append(["RQ4", "Reproducible Evaluation", "Exp B+C+FP", rq4_status])

        _print_table(t8_headers, t8_rows)

    # Save report
    report_path = save_report(report, args.output_dir)

    print(f"\n{'=' * 70}")
    print("  Evaluation complete.")
    print(f"{'=' * 70}")


if __name__ == "__main__":
    main()
