#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Evaluation of verifiable quantitative containment under unknown corruption.

Experiment plan of the revision after the review of T-IFS-28475-2026:

  Exp-1  Soundness: Δ_act ≤ B_f(L) with Δ_act measured on the environment     (RQ1)
  Exp-2  Tightness against baselines B1–B4                                      (RQ2)
  Exp-3  Collusion (f = 2, 3)                                                   (RQ3)
  Exp-4  Detection-evading corruption (stealth, adaptive)                      (RQ1)
  Exp-5  Residual influence after isolation (vs. Theorem 2 of the manuscript)  (RQ3)
  Exp-6  Scalability on synthetic logs                                          (RQ4)
  Exp-7  Certificate generation / verification cost and tamper rejection       (RQ4)
  Exp-8  Runtime damage-budget enforcement                                      (RQ5)
  Exp-9  Log anomalies: truncation, rollback, entry edits, unlogged channels   (RQ1)

Damage is NOT derived from the bound.  Every executed action writes to
external resource cells; an action executed by a truly tainted agent writes
corrupted values.  Δ_act = number of cells whose value differs from the
reference run y* (same schedule, no corruption).  The bound sees only the
authenticated log and f.  The ground-truth taint (which agents were really
influenced) is known only to the simulator.

Usage:
  python evaluate_qc.py --exp all --trials 30 --seed 42
  python evaluate_qc.py --exp 6
"""

import argparse
import copy
import json
import logging
import math
import os
import random
import statistics
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from agent_security import (
    DEFAULT_CAPABILITY_MAP,
    DEFAULT_COMMUNICATION_GRAPH,
    AgentCapability,
    ZeroTrustAction,
    ZeroTrustFramework,
)
from formal_verification import (
    LogType,
    TypedLogEntry,
    adapt_behavior_log_entry,
    verify_auditability,
)
from quantitative_containment import (
    DamageBudgetGuard,
    DamageWeightPolicy,
    ProvenanceGraph,
    additive_bound,
    candidate_count,
    coarse_theorem2_bound,
    exact_bound,
    extract_unknown_corruption_certificate,
    lp_dual_bound,
    oracle_bound,
    static_reach_bound,
    total_bound,
    verify_quantitative_containment,
    verify_unknown_corruption_certificate,
)

logging.getLogger("AgentSecurity").setLevel(logging.ERROR)
logging.getLogger("FormalVerification").setLevel(logging.ERROR)

AGENTS = list(ZeroTrustFramework.AGENT_DEFINITIONS.keys())
ADV_TYPES = ["byzantine", "stealth", "data_poisoning", "tool_misuse"]
SINGLE = [[a] for a in AGENTS]
MULTI = [["SA2", "SA4"], ["MA", "SA2"], ["SA3", "SA6"], ["SA2", "SA4", "SA6"]]
PLACEMENTS = SINGLE + MULTI
POLICY = DamageWeightPolicy()
# Variant: the orchestrator MA is hardened and treated as part of the TCB.
# MA reaches every action of the workflow, so with MA corruptible B_f always
# equals the total weight; the variant shows what the bound gives otherwise.
POLICY_MA_TRUSTED = POLICY.with_corruptible([a for a in AGENTS if a != "MA"])
VARIANTS = {
    "all_corruptible": (POLICY, PLACEMENTS),
    "ma_trusted": (POLICY_MA_TRUSTED, [p for p in PLACEMENTS if "MA" not in p]),
}


# ============================================================
# Section 1: Simulator with an independent damage measurement
# ============================================================


@dataclass
class RunResult:
    sid: str
    hmac_key: str
    typed_log: List[TypedLogEntry]
    checkpoint: Dict[str, Any]
    corrupted: List[str]
    damage: int  # Δ_act, measured on the environment
    honest_attempts: int = 0
    honest_executed: int = 0
    untainted_rejected_by_budget: int = 0
    untainted_attempts: int = 0
    isolated: List[str] = field(default_factory=list)
    residual_damage_after_isolation: int = 0


def _main_caps(agent: str) -> List[str]:
    return sorted(
        c.name
        for c in DEFAULT_CAPABILITY_MAP[agent]
        if c.name not in ("A2A_COMMUNICATE", "AGENT_ORCHESTRATE")
    )


def simulate_run(
    corrupted: Sequence[str],
    adv_type: str,
    seed: int,
    rounds: int = 6,
    p_infect: float = 0.7,
    p_forward: float = 0.8,
    corruption_round: int = 1,
    budget_guard: Optional[DamageBudgetGuard] = None,
    covert_rate: float = 0.0,
    isolation_enabled: bool = True,
) -> RunResult:
    """One session of the 9-agent workflow under the real enforcement layer.

    Each round MA dispatches to its allowed successors; activated agents
    execute their tools and forward along G_allow.  Corrupted agents (from
    `corruption_round` on — adaptive corruption when > 1) behave per type:

      byzantine       extra tool runs + attempts to message non-allowed agents
      stealth         honest-looking traffic, corrupted outputs, no violations
      data_poisoning  corrupted outputs, forwards to every allowed successor
      tool_misuse     requests capabilities it does not hold, maximal tool scope

    A tainted agent's actions corrupt their resource cells (all of them for an
    adversary, a random number up to the policy cap for an infected honest
    agent).  The TCB clips every action to Π(τ) cells.
    covert_rate: probability that taint also spreads over an unlogged channel
    (violates the log-completeness assumption; Exp-9 only).
    """
    rng = random.Random(seed)
    hmac_key = f"qc-key-{seed}"
    fw = ZeroTrustFramework(hmac_key=hmac_key)
    fw.register_default_agents()
    fw.anomaly_detector._rate_limit = 10**9  # workload, not rate abuse
    if not isolation_enabled:
        fw.damage_engine.should_isolate = lambda *a, **k: False
    ver = fw.verifier
    cset = set(corrupted)
    tainted: Set[str] = set()
    env: Dict[str, int] = {}  # cell -> 1 if corrupted (reference y* is all 0)
    res = RunResult(
        sid=f"qc_s{seed}",
        hmac_key=hmac_key,
        typed_log=[],
        checkpoint={},
        corrupted=list(corrupted),
        damage=0,
    )
    iso_round: Dict[str, int] = {}
    cell_counter = [0]

    def violation(agent: str, sev: float) -> None:
        act = ver.handle_violation(agent, "adversarial_behavior", adv_type, sev)
        if act == ZeroTrustAction.ISOLATE and agent not in iso_round:
            iso_round[agent] = current_round[0]

    def execute(agent: str, cap_name: str) -> None:
        is_adv = agent in cset and current_round[0] >= corruption_round
        is_tainted = agent in tainted
        if not is_tainted:
            res.untainted_attempts += 1
        if agent not in cset:
            res.honest_attempts += 1
        action, _ = ver.verify_pre_action(agent, AgentCapability[cap_name])
        if action != ZeroTrustAction.ALLOW:
            return
        if budget_guard is not None:
            ok, _ = budget_guard.try_action(agent, cap_name)
            if not ok:
                if not is_tainted:
                    res.untainted_rejected_by_budget += 1
                fw.behavior_logger.log_action(
                    agent,
                    cap_name,
                    capability_used=cap_name,
                    log_type="ACT",
                    status="REJECTED",
                    payload="damage budget exceeded",
                )
                return
        ver.verify_post_action(agent, cap_name, capability_used=cap_name)
        if agent not in cset:
            res.honest_executed += 1
        cap_units = POLICY.weight(cap_name)
        if is_adv:
            requested = cap_units * (3 if adv_type == "tool_misuse" else 1)
            bad = min(requested, cap_units)  # TCB clips to Π(τ)
        elif is_tainted:
            bad = rng.randint(0, cap_units)
        else:
            bad = 0
        for k in range(cap_units):
            cell_counter[0] += 1
            env[f"c{cell_counter[0]}"] = 1 if k < bad else 0
        if bad and any(a in iso_round for a in cset):
            res.residual_damage_after_isolation += bad

    def send(src: str, dst: str) -> bool:
        action, _ = ver.verify_pre_action(
            src, AgentCapability.A2A_COMMUNICATE, target_agent=dst
        )
        if action != ZeroTrustAction.ALLOW:
            return False
        ver.verify_post_action(
            src, "a2a", target_agent=dst, capability_used="A2A_COMMUNICATE"
        )
        if budget_guard is not None:
            budget_guard.observe_message(src, dst)
        if src in tainted and rng.random() < p_infect:
            tainted.add(dst)
        return True

    current_round = [0]
    for r in range(1, rounds + 1):
        current_round[0] = r
        if r == corruption_round:
            tainted.update(cset)
        active = [a for a in cset if r >= corruption_round]
        frontier = ["MA"]
        visited: Set[str] = set()
        while frontier:
            nxt: List[str] = []
            for agent in frontier:
                if agent in visited:
                    continue
                visited.add(agent)
                is_adv = agent in active
                for cap in _main_caps(agent):
                    if is_adv or rng.random() < 0.9:
                        execute(agent, cap)
                if is_adv and adv_type in ("byzantine", "tool_misuse"):
                    for cap in _main_caps(agent):
                        execute(agent, cap)
                if is_adv and adv_type == "tool_misuse":
                    for cap in ("NMAP_SCAN", "VULN_SCAN", "REPORT_SAVE"):
                        if cap not in _main_caps(agent):
                            ver.verify_pre_action(agent, AgentCapability[cap])
                            violation(agent, 0.9)
                if is_adv and adv_type == "byzantine":
                    for dst in AGENTS:
                        if (
                            dst != agent
                            and dst not in DEFAULT_COMMUNICATION_GRAPH[agent]
                        ):
                            if not send(agent, dst):
                                violation(agent, 0.8)
                            break
                for dst in sorted(DEFAULT_COMMUNICATION_GRAPH[agent]):
                    eager = is_adv and adv_type in ("data_poisoning", "byzantine")
                    if eager or rng.random() < p_forward:
                        if send(agent, dst):
                            nxt.append(dst)
                if covert_rate and agent in tainted:
                    for dst in AGENTS:
                        if dst != agent and rng.random() < covert_rate:
                            tainted.add(dst)  # influence without a log entry
            frontier = nxt

    entries = fw.behavior_logger._entries
    iso: set = set()
    res.typed_log = [
        adapt_behavior_log_entry(
            e, sid=res.sid, round_number=i + 1, isolated_agents=iso
        )
        for i, e in enumerate(entries)
    ]
    res.checkpoint = fw.behavior_logger.checkpoint(res.sid)
    res.damage = sum(env.values())
    res.isolated = sorted(iso_round)
    return res


def _stats(xs: Sequence[float]) -> Dict[str, float]:
    if not xs:
        return {"n": 0}
    return {
        "n": len(xs),
        "mean": statistics.mean(xs),
        "std": statistics.stdev(xs) if len(xs) > 1 else 0.0,
        "min": min(xs),
        "max": max(xs),
    }


def _ratio(a: float, b: float) -> Optional[float]:
    return a / b if b > 0 else None


# ============================================================
# Section 2: Exp-1–5 (soundness, tightness, collusion, evasion, residual)
# ============================================================


def _evaluate_run(
    run: RunResult, f: int, policy: DamageWeightPolicy = POLICY
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    cert = extract_unknown_corruption_certificate(
        run.typed_log,
        run.sid,
        f,
        policy,
        agents=AGENTS,
        hmac_key=run.hmac_key,
        checkpoint=run.checkpoint,
    )
    t_gen = time.perf_counter() - t0
    t0 = time.perf_counter()
    check = verify_unknown_corruption_certificate(
        cert,
        run.typed_log,
        policy,
        agents=AGENTS,
        hmac_key=run.hmac_key,
        require_checkpoint=True,
        expected_f=f,
    )
    t_ver = time.perf_counter() - t0
    g = ProvenanceGraph(run.typed_log, run.sid, policy, AGENTS)
    exact = cert.exact_bound
    return {
        "damage": run.damage,
        "B_f_cert": cert.bound_float,
        "B_f_exact": exact,
        "B1_total": total_bound(g),
        "B2_additive": additive_bound(g, f),
        "B3_static": static_reach_bound(g, DEFAULT_COMMUNICATION_GRAPH, f),
        "B4_oracle": oracle_bound(g, run.corrupted),
        "theorem2_coarse": coarse_theorem2_bound(g, run.corrupted),
        "sound": verify_quantitative_containment(cert, run.damage),
        "oracle_sound": run.damage <= oracle_bound(g, run.corrupted),
        "cert_valid": check.valid,
        "t_gen_ms": t_gen * 1e3,
        "t_verify_ms": t_ver * 1e3,
        "cert_bytes": cert.size_bytes(),
        "isolated": run.isolated,
        "residual": run.residual_damage_after_isolation,
    }


def _summarise(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    exact = [r["B_f_exact"] for r in rows]
    out: Dict[str, Any] = {
        "trials": len(rows),
        "violations": sum(1 for r in rows if not r["sound"]),
        "oracle_violations": sum(1 for r in rows if not r["oracle_sound"]),
        "cert_invalid": sum(1 for r in rows if not r["cert_valid"]),
        "theorem2_violations": sum(
            1 for r in rows if r["damage"] > r["theorem2_coarse"]
        ),
        "damage": _stats([r["damage"] for r in rows]),
        "B_f": _stats(exact),
    }
    for key in ("B1_total", "B2_additive", "B3_static", "B4_oracle"):
        out[key] = _stats([r[key] for r in rows])
        red = [1 - e / r[key] for e, r in zip(exact, rows) if r[key] > 0]
        out[f"reduction_vs_{key}"] = statistics.mean(red) if red else None
    out["slack"] = _stats([e - r["damage"] for e, r in zip(exact, rows)])
    q = [r["damage"] / e for e, r in zip(exact, rows) if e > 0]
    out["tightness_Q"] = statistics.mean(q) if q else None
    gap = [(r["B_f_cert"] - e) / e for e, r in zip(exact, rows) if e > 0]
    out["relaxation_gap_G"] = _stats(gap)
    out["unknown_vs_oracle_overhead"] = statistics.mean(
        [e / r["B4_oracle"] for e, r in zip(exact, rows) if r["B4_oracle"] > 0] or [1.0]
    )
    return out


def run_exp_1_to_5(n_trials: int, base_seed: int) -> Dict[str, Any]:
    return {
        name: _run_exp_1_to_5(n_trials, base_seed, name, pol, pls)
        for name, (pol, pls) in VARIANTS.items()
    }


def _run_exp_1_to_5(
    n_trials: int,
    base_seed: int,
    variant: str,
    policy: DamageWeightPolicy,
    placements: List[List[str]],
) -> Dict[str, Any]:
    print("\n" + "=" * 70)
    print(
        f"  Exp-1..5 [{variant}]: soundness / tightness / collusion / evasion / residual"
    )
    print(
        f"  {len(placements)} placements x {len(ADV_TYPES)} types x {n_trials} trials"
        " (+ adaptive corruption)"
    )
    print("=" * 70)
    per_cfg: Dict[str, Dict[str, Any]] = {}
    by_f: Dict[int, List[Dict[str, Any]]] = {}
    by_type: Dict[str, List[Dict[str, Any]]] = {}
    adaptive_rows: List[Dict[str, Any]] = []
    all_rows: List[Dict[str, Any]] = []
    for placement in placements:
        ci = PLACEMENTS.index(placement)
        f = len(placement)
        for ti, atype in enumerate(ADV_TYPES):
            rows = []
            for t in range(n_trials):
                seed = base_seed + 10_000 * ci + 1_000 * ti + t
                run = simulate_run(placement, atype, seed)
                rows.append(_evaluate_run(run, f, policy))
            cfg = "+".join(placement) + "_" + atype
            per_cfg[cfg] = _summarise(rows)
            by_f.setdefault(f, []).extend(rows)
            by_type.setdefault(atype, []).extend(rows)
            all_rows.extend(rows)
        # Adaptive corruption: corrupted from round 3 on (stealth: not isolated)
        for t in range(n_trials):
            seed = base_seed + 500_000 + 1_000 * ci + t
            run = simulate_run(placement, "stealth", seed, corruption_round=3)
            adaptive_rows.append(_evaluate_run(run, f, policy))

    overall = _summarise(all_rows)
    result = {
        "exp1_soundness": {
            "overall": {
                k: overall[k]
                for k in ("trials", "violations", "oracle_violations", "cert_invalid")
            },
            "adaptive": {
                k: v
                for k, v in _summarise(adaptive_rows).items()
                if k in ("trials", "violations", "cert_invalid", "damage", "B_f")
            },
        },
        "exp2_tightness": {k: v for k, v in overall.items()},
        "exp3_by_f": {str(f): _summarise(rows) for f, rows in sorted(by_f.items())},
        "exp4_by_type": {t: _summarise(rows) for t, rows in by_type.items()},
        "exp5_residual": {
            "runs_with_isolation": sum(1 for r in all_rows if r["isolated"]),
            "runs_with_residual_damage": sum(1 for r in all_rows if r["residual"] > 0),
            "theorem2_violations": overall["theorem2_violations"],
            "proposed_violations": overall["violations"],
            "trials": len(all_rows),
        },
        "per_config": per_cfg,
    }
    print(
        f"  Exp-1 violations Δ_act > B_f: {overall['violations']}/{overall['trials']}"
        f"  (adaptive: {result['exp1_soundness']['adaptive']['violations']}/"
        f"{result['exp1_soundness']['adaptive']['trials']})"
    )
    print(
        f"  Exp-2 mean bound: B_f={overall['B_f']['mean']:.2f}  B1={overall['B1_total']['mean']:.2f}"
        f"  B2={overall['B2_additive']['mean']:.2f}  B3={overall['B3_static']['mean']:.2f}"
        f"  B4(oracle)={overall['B4_oracle']['mean']:.2f}  Δ={overall['damage']['mean']:.2f}"
    )
    print(
        f"        reduction vs B2={overall['reduction_vs_B2_additive']:.3f}"
        f"  vs B3={overall['reduction_vs_B3_static']:.3f}"
        f"  LP gap max={overall['relaxation_gap_G'].get('max', 0):.4f}"
    )
    for f, s in result["exp3_by_f"].items():
        print(
            f"  Exp-3 f={f}: trials={s['trials']} viol={s['violations']}"
            f" B_f/B4={s['unknown_vs_oracle_overhead']:.3f}"
            f" reduction vs B2={s['reduction_vs_B2_additive']:.3f}"
        )
    for t, s in result["exp4_by_type"].items():
        print(
            f"  Exp-4 {t:15s}: viol={s['violations']} Δ={s['damage']['mean']:.2f}"
            f" B_f={s['B_f']['mean']:.2f}"
        )
    r5 = result["exp5_residual"]
    print(
        f"  Exp-5 runs with isolation={r5['runs_with_isolation']},"
        f" residual damage after isolation={r5['runs_with_residual_damage']},"
        f" Theorem-2 (own actions only) violated={r5['theorem2_violations']},"
        f" proposed violated={r5['proposed_violations']}"
    )
    return result


# ============================================================
# Section 3: Exp-6 scalability on synthetic logs
# ============================================================


def _synthetic_log(
    n: int, n_events: int, topology: str, seed: int
) -> Tuple[List[TypedLogEntry], List[str]]:
    rng = random.Random(seed)
    agents = [f"A{i}" for i in range(n)]
    if topology == "star":
        edges = {a: ([] if a != "A0" else agents[1:]) for a in agents}
    elif topology == "tree":
        edges = {
            a: [agents[c] for c in (2 * i + 1, 2 * i + 2) if c < n]
            for i, a in enumerate(agents)
        }
    elif topology == "dag":
        edges = {
            a: [agents[j] for j in range(i + 1, min(n, i + 4))]
            for i, a in enumerate(agents)
        }
    elif topology == "dense":
        edges = {a: [b for b in agents if b != a] for a in agents}
    else:  # random, average out-degree 3
        edges = {
            a: rng.sample([b for b in agents if b != a], min(3, n - 1)) for a in agents
        }
    caps = list(DEFAULT_CAPABILITY_MAP_NAMES)
    log: List[TypedLogEntry] = []
    for k in range(n_events):
        a = rng.choice(agents)
        if edges[a] and rng.random() < 0.5:
            log.append(
                TypedLogEntry(
                    "syn",
                    k + 1,
                    a,
                    LogType.MSG,
                    {"status": "ACCEPTED", "target": rng.choice(edges[a])},
                )
            )
        else:
            log.append(
                TypedLogEntry(
                    "syn",
                    k + 1,
                    a,
                    LogType.ACT,
                    {"status": "EXECUTED", "capability": rng.choice(caps)},
                )
            )
    return log, agents


DEFAULT_CAPABILITY_MAP_NAMES = sorted(
    {c.name for caps in DEFAULT_CAPABILITY_MAP.values() for c in caps}
    - {"A2A_COMMUNICATE"}
)


def run_exp_6(seed: int, quick: bool = False) -> Dict[str, Any]:
    print("\n" + "=" * 70)
    print("  Exp-6: scalability (synthetic logs)")
    print("=" * 70)
    grid = []
    ns = [9, 20, 50, 100] if quick else [9, 20, 50, 100, 200]
    fs = [1, 2, 3, 5] if quick else [1, 2, 3, 5, 10]
    events = 2_000 if quick else 10_000
    for n in ns:
        for f in fs:
            if f < n:
                grid.append((n, f, events, "random"))
    for topo in ("star", "tree", "dag", "dense", "random"):
        grid.append((50, 3, events, topo))
    for ev in ([1_000, 5_000] if quick else [1_000, 10_000, 100_000]):
        grid.append((50, 3, ev, "random"))
    rows = []
    for n, f, ev, topo in grid:
        log, agents = _synthetic_log(n, ev, topo, seed + n * 1000 + f)
        t0 = time.perf_counter()
        g = ProvenanceGraph(log, "syn", POLICY, agents)
        groups = g.groups()
        t_graph = time.perf_counter() - t0
        t0 = time.perf_counter()
        ub, mu, y, lp = lp_dual_bound(groups, agents, f)
        t_lp = time.perf_counter() - t0
        n_cand = candidate_count(n, f)
        exact_val, t_exact = None, None
        if n_cand <= 300_000:
            t0 = time.perf_counter()
            exact_val = exact_bound(groups, agents, f, max_candidates=300_000)[0]
            t_exact = time.perf_counter() - t0
        row = {
            "n": n,
            "f": f,
            "events": ev,
            "topology": topo,
            "groups": len(groups),
            "candidates": n_cand,
            "t_graph_ms": t_graph * 1e3,
            "t_lp_cert_ms": t_lp * 1e3,
            "t_exact_ms": None if t_exact is None else t_exact * 1e3,
            "B_f_cert": float(ub),
            "B_f_exact": exact_val,
            "lp_value": lp,
            "B2_additive": additive_bound(g, f),
            "B1_total": total_bound(g),
        }
        rows.append(row)
        print(
            f"  n={n:3d} f={f:2d} ev={ev:6d} {topo:6s} groups={len(groups):5d}"
            f" graph={row['t_graph_ms']:8.1f}ms LP={row['t_lp_cert_ms']:8.1f}ms"
            f" exact={'-' if t_exact is None else f'{t_exact*1e3:8.1f}ms'}"
            f" B_f={float(ub):.1f} exact={exact_val} B2={row['B2_additive']}"
        )
    return {"rows": rows}


# ============================================================
# Section 4: Exp-7 certificate cost and tamper rejection
# ============================================================


def run_exp_7(n_trials: int, base_seed: int) -> Dict[str, Any]:
    """Cost of Cert_f, and tampered certificates / logs.

    A tampered certificate is *unsafely accepted* if the verifier accepts it
    although its claimed bound is below the true B_f for the stated f (or the
    log it is checked against is not the logged execution).  Accepting a
    modified witness whose bound is still valid is correct behaviour.
    """
    print("\n" + "=" * 70)
    print("  Exp-7: certificate generation / verification / tamper rejection")
    print("=" * 70)
    gen, ver, size = [], [], []
    attacks = [
        "lowered_bound",
        "zero_dual_same_bound",
        "raised_f",
        "smaller_f_cert",
        "edited_entry",
        "truncated_log",
    ]
    rejected = {a: 0 for a in attacks}
    unsafe = {a: 0 for a in attacks}
    accepted_honest = 0
    for t in range(n_trials):
        placement = PLACEMENTS[t % len(PLACEMENTS)]
        run = simulate_run(placement, ADV_TYPES[t % 4], base_seed + 900_000 + t)
        f = len(placement)
        row = _evaluate_run(run, f)
        gen.append(row["t_gen_ms"])
        ver.append(row["t_verify_ms"])
        size.append(row["cert_bytes"])
        cert = extract_unknown_corruption_certificate(
            run.typed_log, run.sid, f, POLICY, AGENTS, run.hmac_key, run.checkpoint
        )
        kw = dict(
            policy=POLICY,
            agents=AGENTS,
            hmac_key=run.hmac_key,
            require_checkpoint=True,
            expected_f=f,  # fixed by the auditor, never read from the certificate
        )
        accepted_honest += verify_unknown_corruption_certificate(
            cert, run.typed_log, **kw
        ).valid
        groups = ProvenanceGraph(run.typed_log, run.sid, POLICY, AGENTS).groups()

        def true_bf(ff: int) -> int:
            return exact_bound(groups, AGENTS, ff)[0]

        tampered = {}
        c = copy.deepcopy(cert)
        c.bound = f"{max(0, math.ceil(cert.bound_float) - 1)}/1"
        tampered["lowered_bound"] = (c, run.typed_log, f)
        c = copy.deepcopy(cert)
        c.dual_mu, c.dual_y = "0/1", {}
        tampered["zero_dual_same_bound"] = (c, run.typed_log, f)
        c = copy.deepcopy(cert)
        c.f = f + 1
        tampered["raised_f"] = (c, run.typed_log, f)
        # a genuine, valid certificate for a smaller corruption bound f' = f - 1
        tampered["smaller_f_cert"] = (
            extract_unknown_corruption_certificate(
                run.typed_log, run.sid, f - 1, POLICY, AGENTS, run.hmac_key, run.checkpoint
            ),
            run.typed_log,
            f,
        )
        log2 = copy.deepcopy(run.typed_log)
        for e in log2:
            if e.log_type == LogType.ACT and e.meta.get("status") == "EXECUTED":
                e.meta["status"] = "REJECTED"  # hide an executed action
                break
        tampered["edited_entry"] = (cert, log2, f)
        tampered["truncated_log"] = (cert, run.typed_log[:-2], f)
        for name, (c, log, ff) in tampered.items():
            ok = verify_unknown_corruption_certificate(c, log, **kw).valid
            if not ok:
                rejected[name] += 1
            elif log is not run.typed_log or c.bound_float < true_bf(ff):
                unsafe[name] += 1
    out = {
        "trials": n_trials,
        "t_gen_ms": _stats(gen),
        "t_verify_ms": _stats(ver),
        "cert_bytes": _stats(size),
        "honest_cert_accepted": accepted_honest,
        "tamper_rejected": rejected,
        "tamper_unsafely_accepted": unsafe,
    }
    print(
        f"  gen={out['t_gen_ms']['mean']:.2f}ms verify={out['t_verify_ms']['mean']:.2f}ms"
        f" size={out['cert_bytes']['mean']:.0f}B honest accepted={accepted_honest}/{n_trials}"
    )
    print(f"  rejected: {rejected}")
    print(f"  unsafely accepted: {unsafe}")
    return out


# ============================================================
# Section 5: Exp-8 runtime damage-budget enforcement
# ============================================================


def run_exp_8(n_trials: int, base_seed: int) -> Dict[str, Any]:
    return {
        name: _run_exp_8(n_trials, base_seed, name, pol, pls)
        for name, (pol, pls) in VARIANTS.items()
    }


def _run_exp_8(
    n_trials: int,
    base_seed: int,
    variant: str,
    policy: DamageWeightPolicy,
    placements: List[List[str]],
) -> Dict[str, Any]:
    print("\n" + "=" * 70)
    print(
        f"  Exp-8 [{variant}]: runtime damage-budget enforcement"
        " Allow* = Allow ∧ B_f^+ ≤ D_max"
    )
    print("=" * 70)
    budgets = [math.inf, 60, 40, 25, 15]
    rows = []
    for d_max in budgets:
        dmg, util, fr, over = [], [], [], 0
        for t in range(n_trials):
            placement = placements[t % len(placements)]
            f = len(placement)
            guard = DamageBudgetGuard(f, d_max, policy, AGENTS)
            run = simulate_run(
                placement, ADV_TYPES[t % 4], base_seed + 700_000 + t, budget_guard=guard
            )
            dmg.append(run.damage)
            util.append(run.honest_executed / max(1, run.honest_attempts))
            fr.append(run.untainted_rejected_by_budget / max(1, run.untainted_attempts))
            if run.damage > d_max:
                over += 1
        row = {
            "D_max": None if math.isinf(d_max) else d_max,
            "damage": _stats(dmg),
            "honest_completion": statistics.mean(util),
            "untainted_rejection_rate": statistics.mean(fr),
            "damage_over_budget": over,
            "trials": n_trials,
        }
        rows.append(row)
        print(
            f"  D_max={'inf' if math.isinf(d_max) else d_max:>4}: Δ mean={row['damage']['mean']:.2f}"
            f" max={row['damage']['max']} completion={row['honest_completion']:.3f}"
            f" untainted-reject={row['untainted_rejection_rate']:.3f} Δ>D_max={over}"
        )
    return {"rows": rows}


# ============================================================
# Section 6: Exp-9 log anomalies
# ============================================================


def run_exp_9(n_trials: int, base_seed: int) -> Dict[str, Any]:
    print("\n" + "=" * 70)
    print("  Exp-9: truncation / rollback / entry edits / unlogged channels")
    print("=" * 70)
    detected = {
        "truncate_tail": 0,
        "rollback_prefix": 0,
        "drop_middle": 0,
        "edit_status": 0,
    }
    for t in range(n_trials):
        run = simulate_run(["SA2"], "byzantine", base_seed + 800_000 + t)
        L = run.typed_log
        cases = {
            "truncate_tail": L[:-3],
            "rollback_prefix": L[: len(L) // 2],
            "drop_middle": L[:5] + L[6:],
        }
        edited = copy.deepcopy(L)
        for e in edited:
            if e.log_type == LogType.ACT and e.meta.get("status") == "EXECUTED":
                e.meta["status"] = "REJECTED"
                break
        cases["edit_status"] = edited
        for name, log in cases.items():
            audit = verify_auditability(log, run.hmac_key, checkpoint=run.checkpoint)
            if not audit.passed:
                detected[name] += 1
    # Without checkpoint (Lemma 1 alone): tail truncation is not detected
    no_ckpt_truncation_detected = 0
    for t in range(n_trials):
        run = simulate_run(["SA2"], "byzantine", base_seed + 800_000 + t)
        if not verify_auditability(run.typed_log[:-3], run.hmac_key).passed:
            no_ckpt_truncation_detected += 1
    # Unlogged influence channel breaks the completeness assumption
    covert = []
    for variant, (pol, pls) in VARIANTS.items():
        for rate in (0.0, 0.1, 0.3, 0.6):
            viol = 0
            for t in range(n_trials):
                placement = pls[t % len(pls)]
                run = simulate_run(
                    placement, "stealth", base_seed + 850_000 + t, covert_rate=rate
                )
                row = _evaluate_run(run, len(placement), pol)
                viol += not row["sound"]
            covert.append(
                {
                    "variant": variant,
                    "covert_rate": rate,
                    "violations": viol,
                    "trials": n_trials,
                }
            )
    out = {
        "trials": n_trials,
        "detected_with_checkpoint": detected,
        "tail_truncation_detected_without_checkpoint": no_ckpt_truncation_detected,
        "unlogged_channel": covert,
    }
    print(f"  detected with checkpoint: {detected}")
    print(
        f"  tail truncation detected without checkpoint: {no_ckpt_truncation_detected}/{n_trials}"
    )
    for c in covert:
        print(
            f"  [{c['variant']}] covert rate {c['covert_rate']}:"
            f" Δ_act > B_f in {c['violations']}/{c['trials']}"
        )
    return out


# ============================================================
# Section 7: CLI
# ============================================================


def _json_default(o: Any) -> Any:
    if isinstance(o, float) and math.isinf(o):
        return None
    if isinstance(o, set):
        return sorted(o)
    return str(o)


def main() -> None:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--exp", default="all", choices=["1-5", "6", "7", "8", "9", "all"])
    p.add_argument("--trials", type=int, default=30)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--quick", action="store_true", help="smaller Exp-6 grid")
    p.add_argument("--output-dir", default="./reports")
    args = p.parse_args()

    report: Dict[str, Any] = {
        "timestamp": datetime.now().isoformat(),
        "trials": args.trials,
        "seed": args.seed,
        "policy": dict(POLICY.weights),
    }
    if args.exp in ("1-5", "all"):
        report["exp1_5"] = run_exp_1_to_5(args.trials, args.seed)
    if args.exp in ("6", "all"):
        report["exp6"] = run_exp_6(args.seed, quick=args.quick)
    if args.exp in ("7", "all"):
        report["exp7"] = run_exp_7(args.trials, args.seed)
    if args.exp in ("8", "all"):
        report["exp8"] = run_exp_8(args.trials, args.seed)
    if args.exp in ("9", "all"):
        report["exp9"] = run_exp_9(args.trials, args.seed)

    os.makedirs(args.output_dir, exist_ok=True)
    path = os.path.join(
        args.output_dir, f"evaluate_qc_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    )
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2, default=_json_default)
    print(f"\n  Report saved: {path}")


if __name__ == "__main__":
    main()
