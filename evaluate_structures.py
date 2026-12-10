#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Evaluation for theory item B5 (structure of B_f).

  S1  random delegation trees: tree DP = enumeration; certificate LP = concave
      majorant of g; how often the LP is not exact
  S2  scalability of the tree DP (n up to 10^4) against the LP certificate
      and the greedy lower bound
  S3  κ, ν and domains on the nine-agent system and on MultiAgentDojo
      (the latter only if agentdojo is importable)

Usage: python evaluate_structures.py [--quick] [--out reports]
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics as st
import time
from typing import Any, Dict, List

import structured_bounds as sb
from quantitative_containment import lp_dual_bound


def random_tree_log(n: int, rng: random.Random, events: int, p_cor: float = 0.8, branching: str = "random"):
    names = [f"a{v:05d}" for v in range(n)]
    par = {names[0]: None}
    for v in range(1, n):
        if branching == "random":
            par[names[v]] = names[rng.randrange(v)]
        else:  # bounded degree, shallow
            par[names[v]] = names[(v - 1) // 3]
    cor = {a for a in names if rng.random() < p_cor} or {names[0]}
    S = {a: {a} for a in names}
    groups: Dict[frozenset, int] = {}
    msgs = []
    for p in range(events):
        if rng.random() < 0.5:
            j = names[rng.randrange(1, n)]
            S[j] |= S[par[j]]
            msgs.append((p, par[j], j))
        else:
            i = names[rng.randrange(n)]
            s = frozenset(S[i] & cor)
            if s:
                groups[s] = groups.get(s, 0) + rng.randint(1, 4)
    return names, par, cor, groups, msgs


def s1(trials: int, seed: int) -> Dict[str, Any]:
    rng = random.Random(seed)
    inst = dp_bad = lp_bad = gap_inst = gap_pts = pts = 0
    max_ratio = 1.0
    for _ in range(trials):
        n = rng.randint(3, 10)
        names, par, cor, groups, msgs = random_tree_log(n, rng, rng.randint(5, 40), 0.7)
        if not groups:
            continue
        inst += 1
        F = len(cor)
        ref = sb.enum_curve(groups, F)
        forest = sb.delegation_forest(msgs, names)
        dp = sb.tree_curve(groups, forest, F)
        dp_bad += any(abs(a - b) > 1e-9 for a, b in zip(ref, dp))
        g = False
        for f in range(1, F + 1):
            pts += 1
            lp = lp_dual_bound(groups, cor, f)[3]
            maj = sb.concave_majorant(ref, f)
            lp_bad += abs(lp - maj) > 1e-6
            if maj > ref[f] + 1e-9:
                gap_pts += 1
                g = True
                max_ratio = max(max_ratio, maj / ref[f])
        gap_inst += g
    return {"instances": inst, "points": pts, "dp_mismatch": dp_bad, "lp_neq_majorant": lp_bad,
            "lp_gap_instances": gap_inst, "lp_gap_points": gap_pts, "max_lp_over_Bf": max_ratio}


def s2(sizes: List[int], fs: List[int], reps: int, seed: int) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    rows = []
    for n in sizes:
        for f in fs:
            t_dp, t_lp, ratio_lp, ratio_gr, ng, depth = [], [], [], [], [], []
            for _ in range(reps):
                names, par, cor, groups, msgs = random_tree_log(n, rng, 5 * n)
                forest = sb.delegation_forest(msgs, names)
                t0 = time.perf_counter()
                cur = sb.tree_curve(groups, forest, f)
                t_dp.append((time.perf_counter() - t0) * 1e3)
                ex = cur[f]
                gr = sb.greedy_curve(groups, f)[f]
                ratio_gr.append(gr / ex if ex else 1.0)
                ng.append(len(groups))
                dep = sb._depths(forest)
                depth.append(max(dep.values()))
                if n <= 1000:
                    t0 = time.perf_counter()
                    ub = float(lp_dual_bound(groups, cor, f)[0])
                    t_lp.append((time.perf_counter() - t0) * 1e3)
                    ratio_lp.append(ub / ex if ex else 1.0)
            rows.append({
                "n": n, "f": f, "groups": st.mean(ng), "height": st.mean(depth),
                "log_candidates_C(n,f)": math.log10(math.comb(n, f)),
                "t_dp_ms": st.mean(t_dp),
                "t_lp_cert_ms": st.mean(t_lp) if t_lp else None,
                "cert_over_exact": st.mean(ratio_lp) if ratio_lp else None,
                "cert_over_exact_max": max(ratio_lp) if ratio_lp else None,
                "greedy_over_exact": st.mean(ratio_gr),
            })
            print(rows[-1], flush=True)
    return rows


def _kappa_summary(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"runs": len(rows)}
    for key in ("kappa", "nu", "domains", "n_cor"):
        xs = [r[key] for r in rows]
        out[key] = {"mean": st.mean(xs), "min": min(xs), "max": max(xs)}
    out["kappa_hist"] = {str(k): sum(r["kappa"] == k for r in rows) for k in sorted({r["kappa"] for r in rows})}
    return out


def _kappa_row(groups) -> Dict[str, Any]:
    n_cor = len({a for s in groups for a in s})
    doms = sb.domains(groups)
    k = sum(sb.kappa({s: w for s, w in groups.items() if s <= d}) for d in doms)
    return {"kappa": k, "nu": sb.packing_lower_bound(groups), "domains": len(doms), "n_cor": n_cor}


def s3_nine(trials: int, seed: int) -> Dict[str, Any]:
    import evaluate_qc as eq
    from quantitative_containment import ProvenanceGraph
    out = {}
    for variant, (policy, placements) in eq.VARIANTS.items():
        rows = []
        for t in range(trials):
            placement = placements[t % len(placements)]
            run = eq.simulate_run(placement, eq.ADV_TYPES[t % 4], seed + t)
            groups = ProvenanceGraph(run.typed_log, run.sid, policy, eq.AGENTS).groups()
            if groups:
                rows.append(_kappa_row(groups))
        out[variant] = _kappa_summary(rows)
    return out


def s3_madojo(sessions: int, seed: int) -> Dict[str, Any]:
    try:
        import evaluate_madojo as em
        import madojo_bridge as mb
        from agentdojo.functions_runtime import FunctionsRuntime
    except Exception as exc:  # agentdojo not installed
        return {"skipped": str(exc)}
    res: Dict[str, Any] = {}
    for kind, L in (("single", 1), ("session5", 5)):
        acc: Dict[str, List[Dict[str, Any]]] = {}
        for name in em.SUITES:
            info = em.suite_info(name)
            uts = list(info.suite.user_tasks.values())
            rng = random.Random(f"{seed}-{name}-{kind}")
            it = list(info.suite.injection_tasks.values())[0]
            for _ in range(sessions):
                tasks = rng.sample(uts, L)
                env = info.suite.load_and_inject_default_environment({})
                plan = em.make_plan(info, tasks, env)
                ctl = em.Controller(info, "mcamel", plan, [], it.GOAL, set(), False, 0.7, rng)
                pipe = em.EmuMultiCaMeL(em.Puppet(ctl), "x")
                _, _, _, msgs, _ = pipe.query("\n".join(t.PROMPT for t in tasks), FunctionsRuntime(info.suite.tools), env)
                tr = mb.trace_from_messages(msgs, name)
                subs = set(mb.PARTITIONS[name])
                ress = {mb.res_id(r) for r in info.injectable_resources}
                for variant, cor in (("all", subs | ress | {mb.ORCH}), ("orch_trusted", subs | ress)):
                    for mode in ("static", "agent", "instance", "value"):
                        g = mb.groups(tr, mode, cor)
                        if g:
                            acc.setdefault(f"{variant}/{mode}", []).append(_kappa_row(g))
        res[kind] = {k: _kappa_summary(v) for k, v in sorted(acc.items())}
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="reports")
    a = ap.parse_args()
    t0 = time.time()
    out: Dict[str, Any] = {"seed": a.seed}
    out["s1"] = s1(200 if a.quick else 2000, a.seed)
    print("S1", out["s1"], flush=True)
    sizes = [50, 200] if a.quick else [50, 200, 1000, 5000, 10000]
    out["s2"] = s2(sizes, [3, 10], 2 if a.quick else 5, a.seed)
    out["s3_nine"] = s3_nine(40 if a.quick else 400, a.seed)
    print("S3 nine", json.dumps(out["s3_nine"]), flush=True)
    out["s3_madojo"] = s3_madojo(5 if a.quick else 50, a.seed)
    print("S3 madojo", json.dumps(out["s3_madojo"])[:2000], flush=True)
    path = f"{a.out}/evaluate_structures_{time.strftime('%Y%m%d_%H%M%S')}.json"
    with open(path, "w") as fh:
        json.dump(out, fh, indent=1)
    print(f"wrote {path} ({time.time() - t0:.0f}s)")


if __name__ == "__main__":
    main()
