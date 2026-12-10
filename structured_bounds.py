#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Structure of the worst-case damage bound B_f (theory item B5).

All functions work on signature groups {s: W_s} with s ⊆ A_Π (corruptible
agents), as produced by ProvenanceGraph.groups() or madojo_bridge.groups().
g(k) = B_k denotes the coverage curve, B_k = max_{|C|≤k} Σ_{s∩C≠∅} W_s.

  kappa                 κ(L) = min{|C| : B(C) = W_total}; B_f = W_total ⇔ f ≥ κ
  domains / decomposed  signatures that never cross a domain decompose B_f
                        into a knapsack over per-domain curves
  delegation_forest     detects logs whose accepted messages all go from a
                        fixed parent to its child (tree-structured delegation)
  tree_curve            exact g(0..F) on such logs by dynamic programming,
                        O(n · h · F^2) for n agents, height h
  concave_majorant      ĝ(f); for tree logs the LP of the certificate equals
                        ĝ(f) (Theorem "LP value on delegation trees")
"""

from __future__ import annotations

import itertools
from collections import defaultdict
from typing import Dict, FrozenSet, Hashable, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

Groups = Mapping[FrozenSet[str], int]
NEG = float("-inf")


# ------------------------------------------------------------------
# Coverage curve, κ and the concave majorant
# ------------------------------------------------------------------

def coverage_value(groups: Groups, corrupted: Iterable[str]) -> int:
    c = set(corrupted)
    return sum(w for s, w in groups.items() if s & c)


def enum_curve(groups: Groups, fmax: int, max_candidates: int = 2_000_000) -> List[int]:
    """g(0..fmax) by enumeration (reference implementation)."""
    agents = sorted({a for s in groups for a in s})
    items = list(groups.items())
    out = [0]
    for k in range(1, fmax + 1):
        if k > len(agents):
            out.append(out[-1])
            continue
        n_c = 1
        for i in range(k):
            n_c = n_c * (len(agents) - i) // (i + 1)
        if n_c > max_candidates:
            raise ValueError(f"enumeration of C({len(agents)},{k}) exceeds limit")
        best = 0
        for comb in itertools.combinations(agents, k):
            cs = set(comb)
            best = max(best, sum(w for s, w in items if s & cs))
        out.append(best)
    return out


def kappa(groups: Groups, curve: Optional[Sequence[int]] = None) -> int:
    """κ(L): least number of corruptible agents whose reaches cover every
    action of positive weight (0 if there is none).  B_f = W_total iff f ≥ κ.

    General case: minimum hitting set, NP-hard; computed from `curve` if given,
    else by enumeration with increasing k."""
    total = sum(w for w in groups.values() if w > 0)
    if total == 0:
        return 0
    if curve is not None:
        for k, v in enumerate(curve):
            if v >= total:
                return k
        raise ValueError("curve does not reach W_total; extend it")
    agents = sorted({a for s in groups for a in s})
    pos = [s for s, w in groups.items() if w > 0]
    for k in range(1, len(agents) + 1):
        for comb in itertools.combinations(agents, k):
            cs = set(comb)
            if all(s & cs for s in pos):
                return k
    raise AssertionError("unreachable: all agents cover every group")


def packing_lower_bound(groups: Groups) -> int:
    """ν: size of a greedy family of pairwise disjoint positive signatures
    (smallest first).  κ ≥ ν for every log."""
    used: Set[str] = set()
    nu = 0
    for s in sorted((s for s, w in groups.items() if w > 0), key=lambda s: (len(s), sorted(s))):
        if not (s & used):
            used |= s
            nu += 1
    return nu


def concave_majorant(curve: Sequence[float], f: int) -> float:
    """Least concave majorant of k ↦ curve[k] (k = 0..len-1) evaluated at f."""
    best = float(curve[f])
    for a in range(0, f):
        for b in range(f + 1, len(curve)):
            best = max(best, curve[a] + (curve[b] - curve[a]) * (f - a) / (b - a))
    return best


# ------------------------------------------------------------------
# Domain decomposition
# ------------------------------------------------------------------

def domains(groups: Groups) -> List[Set[str]]:
    """Connected components of the corruptible agents, two agents being
    connected when some signature contains both.  Every signature lies in
    exactly one domain."""
    parent: Dict[str, str] = {}

    def find(a: str) -> str:
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a

    for s in groups:
        for a in s:
            parent.setdefault(a, a)
        it = iter(s)
        first = next(it, None)
        for a in it:
            ra, rb = find(first), find(a)
            if ra != rb:
                parent[ra] = rb
    comp: Dict[str, Set[str]] = defaultdict(set)
    for a in parent:
        comp[find(a)].add(a)
    return sorted(comp.values(), key=lambda c: sorted(c))


def merge_curves(curves: Sequence[Sequence[float]], fmax: int) -> List[float]:
    """(max,+) convolution: out[k] = max Σ_t curves[t][k_t] over Σ k_t ≤ k."""
    out: List[float] = [0.0] * (fmax + 1)
    for c in curves:
        new = [NEG] * (fmax + 1)
        for k in range(fmax + 1):
            if out[k] == NEG:
                continue
            for j in range(0, min(len(c) - 1, fmax - k) + 1):
                v = out[k] + c[j]
                if v > new[k + j]:
                    new[k + j] = v
        for k in range(1, fmax + 1):  # monotone (|C| ≤ k)
            new[k] = max(new[k], new[k - 1])
        out = new
    return out


def decomposed_curve(groups: Groups, fmax: int, solver=enum_curve) -> List[float]:
    """g(0..fmax) = knapsack over the per-domain curves (exact)."""
    curves = []
    for d in domains(groups):
        sub = {s: w for s, w in groups.items() if s <= d}
        curves.append(solver(sub, min(fmax, len(d))))
    return merge_curves(curves, fmax)


# ------------------------------------------------------------------
# Tree-structured delegation
# ------------------------------------------------------------------

def delegation_forest(messages: Iterable[Tuple[int, str, str]],
                      agents: Iterable[str] = ()) -> Optional[Dict[str, Optional[str]]]:
    """Return parent map if every accepted message (p, i, j) goes from one
    fixed sender parent(j) to j and the parent relation is acyclic; else None."""
    par: Dict[str, Optional[str]] = {a: None for a in agents}
    for _, i, j in messages:
        par.setdefault(i, None)
        if par.get(j) is None:
            par[j] = i
        elif par[j] != i:
            return None
    for a in par:  # acyclicity
        seen = set()
        v: Optional[str] = a
        while v is not None:
            if v in seen:
                return None
            seen.add(v)
            v = par[v]
    return par


def _depths(par: Mapping[str, Optional[str]]) -> Dict[str, int]:
    dep: Dict[str, int] = {}
    for v in par:
        path: List[str] = []
        u: Optional[str] = v
        while u is not None and u not in dep:
            path.append(u)
            u = par[u]
        base = -1 if u is None else dep[u]
        for k, x in enumerate(reversed(path), 1):
            dep[x] = base + k
    return dep


def tree_curve(groups: Groups, par: Mapping[str, Optional[str]], fmax: int) -> List[float]:
    """Exact g(0..fmax) for a log on a delegation forest `par`.

    On such a log every signature is the set of corruptible agents on a
    vertical path (Lemma "vertical signatures"): s is hit by C iff the deepest
    chosen ancestor-or-self of bottom(s) is not above top(s).

    F_x[d][k]: best hit weight of groups whose bottom lies in subtree(x), using
    k chosen agents in subtree(x), when the deepest chosen strict ancestor of x
    has depth d (d = -1: none).
    """
    par = dict(par)
    for s in groups:
        for a in s:
            par.setdefault(a, None)
    dep = _depths(par)
    children: Dict[str, List[str]] = defaultdict(list)
    for v, p in par.items():
        if p is not None:
            children[p].append(v)
    cor = {a for s in groups for a in s}
    # attach groups: bottom = deepest member, threshold = depth(top)
    at: Dict[str, List[Tuple[int, float]]] = defaultdict(list)
    for s, w in groups.items():
        bottom = max(s, key=lambda a: dep[a])
        top = min(s, key=lambda a: dep[a])
        chain, v = [], bottom
        while v is not None and dep[v] >= dep[top]:
            chain.append(v)
            v = par[v]
        if top not in chain or {a for a in chain if a in cor} != set(s):
            raise ValueError(f"signature {sorted(s)} is not vertical in the forest")
        at[bottom].append((dep[top], float(w)))

    # post-order without recursion
    order: List[str] = []
    stack = [v for v, p in par.items() if p is None]
    while stack:
        v = stack.pop()
        order.append(v)
        stack.extend(children[v])
    F: Dict[str, Dict[int, List[float]]] = {}
    for x in reversed(order):
        dx = dep[x]
        own = sorted(at[x])
        own_all = sum(w for _, w in own)

        def own_at(d: int) -> float:
            return sum(w for t, w in own if t <= d)

        def merged(d: int) -> List[float]:
            return merge_curves([F[c][d] for c in children[x]], fmax) if children[x] else [0.0] * (fmax + 1)

        choose: Optional[List[float]] = None
        if x in cor:
            m = merged(dx)
            choose = [NEG] + [own_all + m[k - 1] for k in range(1, fmax + 1)]
        tab: Dict[int, List[float]] = {}
        for d in range(-1, dx):
            m = merged(d)
            o = own_at(d)
            row = [o + m[k] for k in range(fmax + 1)]
            if choose is not None:
                row = [max(a, b) for a, b in zip(row, choose)]
            tab[d] = row
        F[x] = tab
        for c in children[x]:
            del F[c]
    roots = [v for v, p in par.items() if p is None]
    return merge_curves([F[r][-1] for r in roots], fmax)


def is_path_order(groups: Groups, order: Sequence[str]) -> bool:
    """True if every signature is contiguous among the corruptible agents in
    `order` (pipeline logs); then the certificate LP is exact."""
    cor = [a for a in order if any(a in s for s in groups)]
    pos = {a: i for i, a in enumerate(cor)}
    for s in groups:
        idx = sorted(pos[a] for a in s)
        if idx[-1] - idx[0] + 1 != len(idx):
            return False
    return True


def greedy_curve(groups: Groups, fmax: int) -> List[int]:
    """Greedy lower bounds F(S_0..S_fmax) (≥ (1−1/e)·g(k))."""
    remaining = dict(groups)
    out, val = [0], 0
    for _ in range(fmax):
        gain: Dict[str, int] = defaultdict(int)
        for s, w in remaining.items():
            for a in s:
                gain[a] += w
        if not gain:
            out.append(val)
            continue
        a = max(sorted(gain), key=lambda x: gain[x])
        val += gain[a]
        remaining = {s: w for s, w in remaining.items() if a not in s}
        out.append(val)
    return out
