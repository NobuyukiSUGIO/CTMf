#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCTBS-F on hub-and-spoke (star) systems.

Star instance: hub o, spokes a_j with cap U_j (max damage weight per session)
and cost c_j, resources r with cost (∞ = cannot be trusted), read sets Rd(j),
write sets Wr(j), variable edges V ⊆ spokes × spokes, and a flag `separated`
(channel separation at the hub, multi-CaMeL style).

Static influence graph G_σ (design-time, dominates every execution):
  o → a_j                       task edge (always)
  a_j → o                       results (only if NOT separated)
  r → a_j for r ∈ Rd(j);  a_j → r for r ∈ Wr(j);  a_i → a_j for (i,j) ∈ V
Group of spoke j: static ancestors of a_j (incl. a_j) ∩ A_Π, weight U_j.

Independent separated star: separated, V = ∅, every resource read by a spoke
is touched (read or written) by no other spoke.  Then (Theorem "independent
star") MCTBS is the TOP-f KNAPSACK problem solved below.
"""

from __future__ import annotations

import itertools
import math
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

import trust_selection as ts

INF = math.inf
HUB = "orchestrator"


@dataclass
class Spoke:
    cap: int
    cost: float = 1.0
    reads: Set[str] = field(default_factory=set)
    writes: Set[str] = field(default_factory=set)


@dataclass
class Star:
    spokes: Dict[str, Spoke]
    resource_cost: Dict[str, float] = field(default_factory=dict)  # default ∞
    variables: Set[Tuple[str, str]] = field(default_factory=set)
    separated: bool = True
    hub_cost: float = 1.0
    trusted_by_default: Set[str] = field(default_factory=set)  # not in A_Π

    def resources(self) -> Set[str]:
        out: Set[str] = set()
        for s in self.spokes.values():
            out |= s.reads | s.writes
        return out

    def costs(self) -> Dict[str, float]:
        c = {HUB: self.hub_cost}
        c.update({a: s.cost for a, s in self.spokes.items()})
        c.update({r: self.resource_cost.get(r, INF) for r in self.resources()})
        return c

    def corruptible(self) -> Set[str]:
        return ({HUB} | set(self.spokes) | self.resources()) - self.trusted_by_default

    def graph(self) -> Dict[str, Set[str]]:
        g: Dict[str, Set[str]] = {HUB: set()}
        for a, s in self.spokes.items():
            g[HUB].add(a)
            g.setdefault(a, set())
            if not self.separated:
                g[a].add(HUB)
            for r in s.reads:
                g.setdefault(r, set()).add(a)
            for r in s.writes:
                g[a].add(r)
        for i, j in self.variables:
            g.setdefault(i, set()).add(j)
        return g

    def groups(self) -> Dict[FrozenSet[str], int]:
        caps = {a: s.cap for a, s in self.spokes.items()}
        return ts.static_groups(self.graph(), caps, self.corruptible())

    def is_independent(self) -> bool:
        if not self.separated or self.variables:
            return False
        for a, s in self.spokes.items():
            for r in s.reads:
                for b, t in self.spokes.items():
                    if b != a and r in (t.reads | t.writes):
                        return False
        return True


# ------------------------------------------------------------------
# TOP-f KNAPSACK
# ------------------------------------------------------------------
# Items j with value U_j and removal cost C_j (∞: cannot be removed).
# Remove R ⊆ items, minimising C(R), so that the sum of the f largest values
# among the kept items is at most D.

def _sorted_items(values: Mapping[str, int]) -> List[str]:
    return sorted(values, key=lambda j: (-values[j], j))


def topf_feasible(values: Mapping[str, int], removed: Iterable[str], f: int, D: float) -> bool:
    rem = set(removed)
    kept = sorted((values[j] for j in values if j not in rem), reverse=True)
    return sum(kept[:f]) <= D


def topf_greedy_unit(values: Mapping[str, int], costs: Mapping[str, float], f: int, D: float
                     ) -> Optional[Set[str]]:
    """Exact when all finite costs are equal: remove the largest removable items."""
    removed: Set[str] = set()
    for j in _sorted_items(values):
        if topf_feasible(values, removed, f, D):
            return removed
        if costs.get(j, 1.0) < INF:
            removed.add(j)
    return removed if topf_feasible(values, removed, f, D) else None


def topf_dp(values: Mapping[str, int], costs: Mapping[str, float], f: int, D: int
            ) -> Optional[Tuple[float, Set[str]]]:
    """Exact pseudo-polynomial DP, O(m · f · D) states.

    Items are scanned in non-increasing value order.  State (k, s): k kept so
    far (k < f), s their value sum.  Once f items are kept, every later item
    is smaller and can be kept for free."""
    order = _sorted_items(values)
    # dp[(k, s)] = (cost, removed-set as tuple of indices)
    dp: Dict[Tuple[int, int], Tuple[float, Tuple[int, ...]]] = {(0, 0): (0.0, ())}
    best: Optional[Tuple[float, Tuple[int, ...]]] = None
    for idx, j in enumerate(order):
        u, c = values[j], float(costs.get(j, 1.0))
        new: Dict[Tuple[int, int], Tuple[float, Tuple[int, ...]]] = {}

        def put(key, val):
            if key not in new or val[0] < new[key][0]:
                new[key] = val

        for (k, s), (cost, rem) in dp.items():
            if s + u <= D:  # keep j
                if k + 1 == f:
                    if best is None or cost < best[0]:
                        best = (cost, rem)
                else:
                    put((k + 1, s + u), (cost, rem))
            if c < INF:  # remove j
                put((k, s), (cost + c, rem + (idx,)))
        dp = new
    for (k, s), val in dp.items():  # fewer than f items kept overall
        if best is None or val[0] < best[0]:
            best = val
    if best is None:
        return None
    return best[0], {order[i] for i in best[1]}


def topf_enum_fixed_f(values: Mapping[str, int], costs: Mapping[str, float], f: int, D: float
                      ) -> Optional[Tuple[float, Set[str]]]:
    """Exact in O(m^{f+1}) for fixed f: guess the set S of the f largest kept
    items; every removable item ranked above min(S) outside S is removed."""
    order = _sorted_items(values)
    pos = {j: i for i, j in enumerate(order)}
    best: Optional[Tuple[float, Set[str]]] = None
    m = len(order)
    for size in range(0, min(f, m) + 1):
        for S in itertools.combinations(range(m), size):
            if sum(values[order[i]] for i in S) > D:
                continue
            last = S[-1] if S else -1
            # if fewer than f kept, everything not in S must be removed
            limit = last if size == f else m - 1
            Sset = set(S)
            rem = {order[i] for i in range(limit + 1) if i not in Sset}
            cost = sum(float(costs.get(j, 1.0)) for j in rem)
            if cost < INF and (best is None or cost < best[0]):
                best = (cost, rem)
    return best


def solve_independent_star(star: Star, f: int, D: int) -> Optional[Tuple[float, Set[str]]]:
    """Optimal trusted set for an independent separated star (exact DP).

    The hub lies in every group: it must be trusted unless all caps fit in D.
    Spoke j's group {a_j} ∪ (corruptible resources it reads) is removed only by
    trusting all its members, at cost C_j; partial trust is useless because no
    other group contains them."""
    assert star.is_independent()
    cor = star.corruptible()
    costs = star.costs()
    W = sum(s.cap for s in star.spokes.values() if s.cap > 0)
    base: Set[str] = set()
    base_cost = 0.0
    if HUB in cor and W > D:
        if costs[HUB] == INF:
            return None
        base, base_cost = {HUB}, costs[HUB]
    values, C, members = {}, {}, {}
    for a, s in star.spokes.items():
        if s.cap <= 0:
            continue
        mem = ({a} | s.reads | s.writes) & cor
        mem -= {HUB}
        if not mem and HUB not in cor:
            continue
        values[a] = s.cap
        members[a] = mem
        C[a] = sum(costs.get(x, INF) for x in mem)
    if not values:
        return base_cost, base
    sol = topf_dp(values, C, f, D)
    if sol is None:
        return None
    q = set(base)
    for a in sol[1]:
        q |= members[a]
    return base_cost + sol[0], q


def vertex_cover_star(n: int, edges: Iterable[Tuple[int, int]], f: int = 2) -> Tuple[Star, int]:
    """Separated star with variable edges realizing the vertex-cover reduction:
    vertex spokes v_i (cost 1, cap p_v), a trusted aggregator spoke per
    non-edge receiving variables from both endpoints (cap 1), and f−2 dummy
    spokes of cost ∞ (cap M).  Feasible trusted sets ⟺ vertex covers ∪ {hub}."""
    E = {frozenset(e) for e in edges}
    M = n
    spokes: Dict[str, Spoke] = {}
    var: Set[Tuple[str, str]] = set()
    nondeg = {i: 0 for i in range(n)}
    trusted: Set[str] = set()
    for i, j in itertools.combinations(range(n), 2):
        if frozenset((i, j)) not in E:
            h = f"h{i}_{j}"
            spokes[h] = Spoke(cap=1, cost=INF)
            trusted.add(h)
            var |= {(f"v{i}", h), (f"v{j}", h)}
            nondeg[i] += 1
            nondeg[j] += 1
    for i in range(n):
        spokes[f"v{i}"] = Spoke(cap=M - nondeg[i], cost=1.0)
    for k in range(f - 2):
        spokes[f"z{k}"] = Spoke(cap=M, cost=INF)
    star = Star(spokes=spokes, variables=var, separated=True, hub_cost=0.0,
                trusted_by_default=trusted)
    return star, f * M - 1
