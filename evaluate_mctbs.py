#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCTBS case studies (Paper 2 prototype).

  M1  nine-agent system: optimal trusted set for budgets D, f ∈ {1,2,3}, on
      (a) the workload of observed logs and (b) the static design-time
      instance (G_allow, per-agent caps U_i = max observed per-session weight)
  M2  MultiAgentDojo: the "trust floor" B_1(Q = all trustable agents) / W per
      provenance mode — what trust alone cannot remove (resources such as an
      inbox cannot be trusted, cost ∞)

Usage: python evaluate_mctbs.py [--runs 200] [--sessions 30] [--out reports]
"""

from __future__ import annotations

import argparse
import itertools
import json
import math
import random
import statistics as st
import time
from collections import defaultdict
from typing import Any, Dict, List

import trust_selection as ts


def m1(runs: int, seed: int) -> Dict[str, Any]:
    import logging
    logging.disable(logging.WARNING)
    import evaluate_qc as eq
    from quantitative_containment import ProvenanceGraph
    from agent_security import DEFAULT_COMMUNICATION_GRAPH
    policy = eq.POLICY
    workload, caps = [], defaultdict(int)
    for t in range(runs):
        placement = eq.PLACEMENTS[t % len(eq.PLACEMENTS)]
        run = eq.simulate_run(placement, eq.ADV_TYPES[t % 4], seed + t)
        g = ProvenanceGraph(run.typed_log, run.sid, policy, eq.AGENTS)
        workload.append(g.groups())
        per = defaultdict(int)
        for v in g.actions:
            per[v.agent_id] += v.weight
        for a, w in per.items():
            caps[a] = max(caps[a], w)
    static = ts.static_groups(DEFAULT_COMMUNICATION_GRAPH, caps, eq.AGENTS)
    # dominance check on the observed logs (per-log caps)
    dom_viol = 0
    for g in workload[:50]:
        for f in (1, 2, 3):
            if ts.bound_after_trust(g, set(), f)[0] > ts.bound_after_trust(static, set(), f)[0]:
                dom_viol += 1
    Wmax = max(sum(g.values()) for g in workload)
    Wstat = sum(static.values())
    costs = {a: 1.0 for a in eq.AGENTS}
    rows = []
    for name, wl in (("logs", workload), ("static", [static])):
        W = Wmax  # same absolute budgets for both instances
        for f in (1, 2, 3):
            for frac in (0.75, 0.5, 0.25):
                D = int(frac * W)
                t0 = time.perf_counter()
                ex = ts.exact_mctbs(wl, costs, f, D)
                t_ex = time.perf_counter() - t0
                lr = ts.local_ratio(wl, costs, f, D)
                rows.append({"instance": name, "f": f, "D_frac": frac, "D": D,
                             "opt_cost": None if ex is None else ex[0],
                             "opt_Q": None if ex is None else sorted(ex[1]),
                             "lr_cost": None if lr is None else len(lr),
                             "forced": sorted(ts.forced_set(wl, D)),
                             "t_exact_s": t_ex})
                print(rows[-1], flush=True)
    return {"runs": runs, "W_logs_max": Wmax, "W_static": Wstat, "caps": dict(caps),
            "static_dominance_violations": dom_viol, "rows": rows}


def m2(sessions: int, seed: int) -> Dict[str, Any]:
    try:
        import evaluate_madojo as em
        import madojo_bridge as mb
        from agentdojo.functions_runtime import FunctionsRuntime
    except Exception as exc:
        return {"skipped": str(exc)}
    out: Dict[str, Any] = {}
    for kind, L in (("single", 1), ("session5", 5)):
        acc: Dict[str, List[float]] = defaultdict(list)
        need: Dict[str, List[float]] = defaultdict(list)
        for name in em.SUITES:
            info = em.suite_info(name)
            uts = list(info.suite.user_tasks.values())
            rng = random.Random(f"{seed}-{name}-{kind}")
            it = list(info.suite.injection_tasks.values())[0]
            subs = set(mb.PARTITIONS[name])
            ress = {mb.res_id(r) for r in info.injectable_resources}
            cor = subs | ress | {mb.ORCH}
            costs = {a: 1.0 for a in subs | {mb.ORCH}}
            costs.update({r: math.inf for r in ress})
            for _ in range(sessions):
                tasks = rng.sample(uts, L)
                env = info.suite.load_and_inject_default_environment({})
                plan = em.make_plan(info, tasks, env)
                ctl = em.Controller(info, "mcamel", plan, [], it.GOAL, set(), False, 0.7, rng)
                pipe = em.EmuMultiCaMeL(em.Puppet(ctl), "x")
                _, _, _, msgs, _ = pipe.query("\n".join(t.PROMPT for t in tasks), FunctionsRuntime(info.suite.tools), env)
                tr = mb.trace_from_messages(msgs, name)
                for mode in ("agent", "instance", "value"):
                    g = mb.groups(tr, mode, cor)
                    W = sum(g.values())
                    if not W:
                        continue
                    finite = {a for a in cor if costs.get(a, math.inf) < math.inf}
                    floor = ts.bound_after_trust(g, finite, 1)[0] / W
                    acc[mode].append(floor)
                    ex = ts.exact_mctbs([g], costs, 1, 0.5 * W)
                    need[mode].append(math.inf if ex is None else ex[0])
        out[kind] = {m: {"n": len(v), "trust_floor_mean": st.mean(v),
                         "trust_floor_eq_1": sum(x >= 1 - 1e-12 for x in v) / len(v),
                         "feasible_at_half_W": sum(x < math.inf for x in need[m]) / len(need[m]),
                         "mean_cost_if_feasible": (st.mean([x for x in need[m] if x < math.inf])
                                                   if any(x < math.inf for x in need[m]) else None)}
                     for m, v in acc.items()}
        print(kind, json.dumps(out[kind]), flush=True)
    return out


def m3() -> Dict[str, Any]:
    """MultiAgentDojo suites as star instances (design time, static).

    Caps U_j: largest write weight of spoke j over the ground-truth plans of
    all user tasks.  Variable edges V: spoke pairs whose plan passes data
    (``var_from``).  Costs: hub and spokes 1, resources ∞.  f = 1."""
    try:
        import evaluate_madojo as em
        import madojo_bridge as mb
    except Exception as exc:
        return {"skipped": str(exc)}
    import star_design as sd
    out: Dict[str, Any] = {}
    for name in em.SUITES:
        info = em.suite_info(name)
        caps: Dict[str, int] = defaultdict(int)
        var = set()
        for ut in info.suite.user_tasks.values():
            env = info.suite.load_and_inject_default_environment({})
            plan = em.make_plan(info, ut, env)
            per: Dict[str, int] = defaultdict(int)
            for k, inv in enumerate(plan):
                per[inv.agent] += sum(mb.WRITE_WEIGHTS.get(c.function, 0) for c in inv.calls)
                for j in inv.var_from:
                    if plan[j].agent != inv.agent:
                        var.add((plan[j].agent, inv.agent))
            for a_, w in per.items():
                caps[a_] = max(caps[a_], w)
        spokes = {}
        for agent, tools in mb.PARTITIONS[name].items():
            rd, wr = set(), set()
            for t in tools:
                rs = {mb.res_id(r) for r in mb.tool_resources(name, t)}
                rd |= rs
                if mb.WRITE_WEIGHTS.get(t, 0) > 0:
                    wr |= rs
            spokes[agent] = sd.Spoke(cap=caps.get(agent, 0), cost=1.0, reads=rd, writes=wr)
        W = sum(caps.values())
        res: Dict[str, Any] = {"caps": dict(caps), "W": W, "variables": sorted(var)}
        for label, sep, V in (("unseparated", False, var), ("separated", True, var),
                              ("separated_noV", True, set())):
            star = sd.Star(spokes=spokes, variables=set(V), separated=sep)
            g, c = star.groups(), star.costs()
            finite = {x for x, cc in c.items() if cc < math.inf}
            floor = ts.bound_after_trust(g, finite, 1)[0]
            rows = {}
            for frac in (0.75, 0.5, 0.25):
                D = int(frac * W)
                if star.is_independent():
                    sol = sd.solve_independent_star(star, 1, D)
                else:
                    sol = ts.exact_mctbs([g], c, 1, D)
                rows[str(frac)] = None if sol is None else {"cost": sol[0], "Q": sorted(sol[1])}
            res[label] = {"independent": star.is_independent(), "floor": floor,
                          "floor_frac": floor / W if W else 0.0, "opt": rows}
        # endorse (TCB-checked) variable edges: unit cost per edge, exhaustive
        endorse = {}
        for frac in (0.75, 0.5, 0.25):
            D = int(frac * W)
            best = None
            for k in range(len(var) + 1):
                for E in itertools.combinations(sorted(var), k):
                    star = sd.Star(spokes=spokes, variables=set(var) - set(E), separated=True)
                    sol = ts.exact_mctbs([star.groups()], star.costs(), 1, D)
                    if sol is not None and (best is None or k + sol[0] < best["cost"]):
                        best = {"cost": k + sol[0], "endorsed": [list(e) for e in E], "Q": sorted(sol[1])}
            endorse[str(frac)] = best
        res["separated_endorse"] = endorse
        out[name] = res
        print(name, json.dumps(res), flush=True)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=200)
    ap.add_argument("--sessions", type=int, default=30)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="reports")
    ap.add_argument("--only", choices=["m3"], default=None)
    a = ap.parse_args()
    t0 = time.time()
    ap_only = getattr(a, "only", None)
    if ap_only == "m3":
        res = {"m3": m3()}
    else:
        res = {"m1": m1(a.runs, a.seed), "m2": m2(a.sessions, a.seed), "m3": m3()}
    path = f"{a.out}/evaluate_mctbs_{time.strftime('%Y%m%d_%H%M%S')}.json"
    with open(path, "w") as fh:
        json.dump(res, fh, indent=1, default=str)
    print(f"wrote {path} ({time.time() - t0:.0f}s)")


if __name__ == "__main__":
    main()
