#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Minimum-Cost Trusted Boundary Selection (MCTBS) — Paper 2 prototype.

Instance: corruptible agents A_Π with costs c_j ∈ R≥0 ∪ {∞} (∞: cannot be moved
into the TCB, e.g. an e-mail inbox), a workload of logs given by their
signature groups {s: W_s}, f and a damage budget D.
Trusting Q removes Q from A_Π; signatures of the remaining agents are
unchanged, so

    B_f(Q; L) = max{ B(C; L) : C ⊆ A_Π \\ Q, |C| ≤ f }.

MCTBS:  min Σ_{j∈Q} c_j   s.t.  B_f(Q; L) ≤ D  for every L in the workload.

Equivalently Q must hit every *violator*: a set C with |C| ≤ f and B(C;L) > D.

  forced_set      agents with W(R_j) > D (in every feasible Q)
  find_violator   exact oracle (enumeration, or the tree DP for forests)
  local_ratio     f-approximation (Bar-Yehuda–Even local ratio on violators)
  exact_mctbs     exact by lazy constraint generation + branch and bound
  static_groups   design-time instance from G_allow and per-agent caps U_i
"""

from __future__ import annotations

import itertools
import math
from typing import Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

Groups = Mapping[FrozenSet[str], int]
INF = math.inf


def coverage(groups: Groups, c: Iterable[str]) -> int:
    cs = set(c)
    return sum(w for s, w in groups.items() if s & cs)


def reach_weight(groups: Groups) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for s, w in groups.items():
        for a in s:
            out[a] = out.get(a, 0) + w
    return out


def bound_after_trust(groups: Groups, trusted: Iterable[str], f: int) -> Tuple[int, Tuple[str, ...]]:
    """B_f(Q; L) by enumeration over C ⊆ A_Π \\ Q, |C| = min(f, ·)."""
    q = set(trusted)
    agents = sorted({a for s in groups for a in s} - q)
    k = min(f, len(agents))
    best, arg = 0, tuple()
    items = list(groups.items())
    for comb in itertools.combinations(agents, k):
        cs = set(comb)
        v = sum(w for s, w in items if s & cs)
        if v > best:
            best, arg = v, comb
    return best, arg


def forced_set(workload: Sequence[Groups], D: float) -> Set[str]:
    out: Set[str] = set()
    for g in workload:
        out |= {a for a, w in reach_weight(g).items() if w > D}
    return out


def find_violator(workload: Sequence[Groups], trusted: Iterable[str], f: int, D: float,
                  oracle: Optional[Callable[[Groups, Set[str], int], Tuple[int, Tuple[str, ...]]]] = None
                  ) -> Optional[Tuple[str, ...]]:
    """A set C, |C| ≤ f, C ∩ Q = ∅, with B(C;L) > D for some L; None if Q is feasible.

    Returns a *minimal* violator (no proper subset violates), which only helps
    the approximation."""
    q = set(trusted)
    oracle = oracle or (lambda g, qq, ff: bound_after_trust(g, qq, ff))
    for g in workload:
        val, arg = oracle(g, q, f)
        if val > D:
            c = sorted(arg)  # deterministic shrink order
            changed = True
            while changed:  # shrink to a minimal violator
                changed = False
                for a in list(c):
                    rest = [b for b in c if b != a]
                    if coverage(g, rest) > D:
                        c = rest
                        changed = True
                        break
            return tuple(sorted(c))
    return None


def local_ratio(workload: Sequence[Groups], costs: Mapping[str, float], f: int, D: float,
                oracle=None) -> Optional[Set[str]]:
    """f-approximation.  Returns Q, or None if infeasible (a violator consists
    of agents with infinite cost only)."""
    res = {a: float(costs.get(a, 1.0)) for g in workload for s in g for a in s}
    q: Set[str] = set()
    while True:
        v = find_violator(workload, q, f, D, oracle)
        if v is None:
            break
        finite = [a for a in v if res[a] < INF]
        if not finite:
            return None
        eps = min(res[a] for a in finite)
        for a in finite:
            res[a] -= eps
            if res[a] <= 1e-12:
                q.add(a)
    # reverse-delete: drop agents not needed for feasibility (keeps ratio f)
    for a in sorted(q, key=lambda x: (-float(costs.get(x, 1.0)), x)):  # ties by name
        if find_violator(workload, q - {a}, f, D, oracle) is None:
            q.discard(a)
    return q


def _min_hitting_set(sets: List[FrozenSet[str]], costs: Mapping[str, float],
                     base: Set[str]) -> Optional[Tuple[float, Set[str]]]:
    """Exact weighted hitting set by branch and bound (small instances)."""
    best: List = [INF, None]

    def rec(idx_sets: List[FrozenSet[str]], chosen: Set[str], cost: float) -> None:
        if cost >= best[0]:
            return
        open_sets = [s for s in idx_sets if not (s & chosen)]
        if not open_sets:
            best[0], best[1] = cost, set(chosen)
            return
        s = min(open_sets, key=len)
        for a in sorted(s, key=lambda x: (costs.get(x, 1.0), x)):
            ca = float(costs.get(a, 1.0))
            if ca == INF:
                continue
            chosen.add(a)
            rec(open_sets, chosen, cost + ca)
            chosen.discard(a)

    rec(sets, set(base), sum(float(costs.get(a, 1.0)) for a in base))
    return None if best[1] is None else (best[0], best[1])


def exact_mctbs(workload: Sequence[Groups], costs: Mapping[str, float], f: int, D: float,
                oracle=None, max_rounds: int = 10_000) -> Optional[Tuple[float, Set[str]]]:
    """Exact optimum by lazy generation of violators (cutting planes on the
    hitting-set formulation).  Exponential in the worst case."""
    forced = forced_set(workload, D)
    if any(float(costs.get(a, 1.0)) == INF for a in forced):
        return None
    cuts: List[FrozenSet[str]] = []
    q = set(forced)
    for _ in range(max_rounds):
        v = find_violator(workload, q, f, D, oracle)
        if v is None:
            return sum(float(costs.get(a, 1.0)) for a in q), q
        cuts.append(frozenset(v))
        sol = _min_hitting_set(cuts, costs, forced)
        if sol is None:
            return None
        q = sol[1]
    raise RuntimeError("too many rounds")


def static_groups(comm_graph: Mapping[str, Iterable[str]], caps: Mapping[str, int],
                  corruptible: Iterable[str]) -> Dict[FrozenSet[str], int]:
    """Design-time instance: agent i contributes its cap U_i with signature
    (static ancestors of i, including i) ∩ A_Π.  For every execution in which
    agent i executes actions of total weight ≤ U_i over allowed edges,
    B(C; L) ≤ B(C; static) for all C (static reach contains time-respecting
    reach), so a Q feasible for the static instance is feasible for all of them."""
    cor = set(corruptible)
    nodes = set(comm_graph) | {b for v in comm_graph.values() for b in v} | set(caps)
    preds: Dict[str, Set[str]] = {a: set() for a in nodes}
    for a, outs in comm_graph.items():
        for b in outs:
            preds[b].add(a)
    out: Dict[FrozenSet[str], int] = {}
    for i in nodes:
        if caps.get(i, 0) <= 0:
            continue
        seen, stack = {i}, [i]
        while stack:
            v = stack.pop()
            for p in preds[v]:
                if p not in seen:
                    seen.add(p)
                    stack.append(p)
        s = frozenset(seen & cor)
        if s:
            out[s] = out.get(s, 0) + caps[i]
    return out


def vertex_cover_instance(n: int, edges: Iterable[Tuple[int, int]], f: int = 2
                          ) -> Tuple[Dict[FrozenSet[str], int], Dict[str, float], int]:
    """The reduction of the NP-hardness proof: feasible Q ⟺ vertex covers of G
    (dummies z_k have infinite cost)."""
    E = {frozenset(e) for e in edges}
    V = [f"v{i}" for i in range(n)]
    M = n
    groups: Dict[FrozenSet[str], int] = {}
    nondeg = {v: 0 for v in V}
    for i, j in itertools.combinations(range(n), 2):
        if frozenset((i, j)) not in E:
            groups[frozenset((V[i], V[j]))] = 1
            nondeg[V[i]] += 1
            nondeg[V[j]] += 1
    for v in V:
        groups[frozenset((v,))] = M - nondeg[v]
    costs: Dict[str, float] = {v: 1.0 for v in V}
    for k in range(f - 2):
        z = f"z{k}"
        groups[frozenset((z,))] = M
        costs[z] = INF
    D = f * M - 1
    return groups, costs, D
