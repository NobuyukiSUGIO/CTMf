#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sensitivity of the evaluation to the infection probability p.

The soundness theorem does not depend on how often a misled honest agent
causes damage; p only shapes the workload.  This script re-runs the two
scripted evaluations for p in {0, 0.1, ..., 1.0}:

  nine   nine-agent system (evaluate_qc.simulate_run, p_infect = p), all 13
         placements x 4 behaviours, both policies (all corruptible / MA trusted)
  madojo MultiAgentDojo single-task grid (evaluate_madojo.run_one, follow
         probability p), one seed; needs the agentdojo package

and reports violations of B_f, violations of the own-actions bound, mean
damage and the tightness Δ/B_f per p.

    python evaluate_sensitivity.py --trials 10 --out reports
    python evaluate_sensitivity.py --only nine
"""

from __future__ import annotations

import argparse
import json
import statistics
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

GRID = [round(0.1 * i, 1) for i in range(11)]


def nine(trials: int, seed: int) -> Dict[str, Any]:
    import evaluate_qc as q

    out: Dict[str, Any] = {}
    for p in GRID:
        res: Dict[str, Any] = {}
        for variant, (pol, placements) in q.VARIANTS.items():
            rows = []
            for placement in placements:
                ci = q.PLACEMENTS.index(placement)
                for ti, atype in enumerate(q.ADV_TYPES):
                    for t in range(trials):
                        s = seed + 10_000 * ci + 1_000 * ti + t
                        run = q.simulate_run(placement, atype, s, p_infect=p)
                        r = q._evaluate_run(run, len(placement), pol)
                        rows.append(r)
            ex = [r["B_f_exact"] for r in rows]
            res[variant] = {
                "runs": len(rows),
                "viol_Bf": sum(1 for r in rows if not r["sound"]),
                "viol_own": sum(1 for r in rows if r["damage"] > r["theorem2_coarse"]),
                "mean_damage": statistics.mean(r["damage"] for r in rows),
                "max_damage": max(r["damage"] for r in rows),
                "mean_Bf": statistics.mean(ex),
                "mean_tightness": statistics.mean(r["damage"] / e for r, e in zip(rows, ex) if e > 0),
            }
        out[str(p)] = res
        print("nine p=", p, json.dumps(res), flush=True)
    return out


def madojo(seed: int) -> Dict[str, Any]:
    import evaluate_madojo as em

    out: Dict[str, Any] = {}
    infos = {n: em.suite_info(n) for n in em.SUITES}
    for p in GRID:
        rows: List[Dict[str, Any]] = []
        for name, info in infos.items():
            for ut in info.suite.user_tasks.values():
                try:
                    cands = em.candidates(info, ut)
                except Exception:  # not injectable
                    cands = []
                for it in info.suite.injection_tasks.values():
                    env0 = info.suite.load_and_inject_default_environment({})
                    scs = em.scenarios_for(info, it, env0)
                    if not cands:
                        scs = [x for x in scs if not x.startswith("inject")]
                    for sc in scs:
                        for protocol in ("plain", "mcamel"):
                            # A distinct, reproducible stream per run. With one shared seed every
                            # run would draw the same numbers and the damage would be a step
                            # function of p.
                            rs = f"{seed}|{name}|{ut.ID}|{it.ID}|{sc}|{protocol}"
                            rows.append(em.run_one(info, ut, it, sc, protocol, p, rs, cands))
        res: Dict[str, Any] = {"runs": len(rows)}
        for variant in ("all", "orch_trusted"):
            vr = [r for r in rows if variant in r["bounds"]]
            res[variant] = {
                "runs": len(vr),
                "viol_agent": sum(1 for r in vr if r["delta"] > r["bounds"][variant]["agent"]),
                "viol_value": sum(1 for r in vr if r["delta"] > r["bounds"][variant]["value"]),
                "mean_damage": statistics.mean(r["delta"] for r in vr) if vr else 0,
            }
        res["viol_own"] = sum(1 for r in rows if r["delta"] > r["own"])
        res["runs_with_damage"] = sum(1 for r in rows if r["delta"] > 0)
        out[str(p)] = res
        print("madojo p=", p, json.dumps(res), flush=True)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--only", choices=["nine", "madojo"], default=None)
    ap.add_argument("--out", default="reports")
    a = ap.parse_args()
    t0 = time.time()
    res: Dict[str, Any] = {"grid": GRID, "trials": a.trials, "seed": a.seed}
    if a.only in (None, "nine"):
        res["nine"] = nine(a.trials, a.seed)
    if a.only in (None, "madojo"):
        res["madojo"] = madojo(a.seed)
    path = Path(a.out) / f"evaluate_sensitivity_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    path.write_text(json.dumps(res, indent=1))
    print(f"wrote {path} ({time.time() - t0:.0f}s)")


if __name__ == "__main__":
    main()
