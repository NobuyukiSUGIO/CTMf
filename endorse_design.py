#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Endorsement and cap allocation (MCTBS-F, design levers after Section "Hub-and-Spoke").

Instance (domain graph after the hub is trusted and channels are separated):
  * domains v with cap options opts[v] = [(U, cost), ...]  (choose one;
    the cost is the utility lost by lowering the cap, 0 for U = U^max);
  * variable edges (u, v, c): domain u passes a value to domain v; endorsing
    the edge (a TCB check on the value) costs c (∞: cannot be endorsed) and
    removes it.
Damage of corrupting a set S of ≤ f domains: the caps of every domain reachable
from S through the non-endorsed edges.  Constraint: B_f ≤ D.
Goal: minimise endorsement cost + cap cost.

Solvers:
  brute_force            exhaustive (tests)
  outforest_unit_greedy  f=1, out-forest, unit edge costs, fixed caps (Kundu–Misra)
  outforest_dp           f=1, out-forest, any costs, cap options: pseudo-poly
  intree_dp              f=1, in-forest; fixed caps: O(n·h) states; options: pseudo-poly
  outforest_topf_dp      any f, out-forest: threshold reformulation, pseudo-poly
  dag_vc_instance        unit-cost DAG instance whose optimum is a minimum vertex cover
"""

from __future__ import annotations

import itertools
import math
from functools import lru_cache
from typing import Dict, Hashable, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

INF = math.inf
Node = Hashable
Edge = Tuple[Node, Node, float]
Opts = Mapping[Node, Sequence[Tuple[int, float]]]


# ------------------------------------------------------------------
# evaluation
# ------------------------------------------------------------------

def _succ(nodes: Iterable[Node], edges: Iterable[Tuple[Node, Node]]) -> Dict[Node, List[Node]]:
    s: Dict[Node, List[Node]] = {v: [] for v in nodes}
    for u, v in edges:
        s[u].append(v)
    return s


def reach(nodes: Sequence[Node], kept: Iterable[Tuple[Node, Node]]) -> Dict[Node, Set[Node]]:
    s = _succ(nodes, kept)
    out: Dict[Node, Set[Node]] = {}
    for v in nodes:
        seen, stack = {v}, [v]
        while stack:
            x = stack.pop()
            for y in s[x]:
                if y not in seen:
                    seen.add(y)
                    stack.append(y)
        out[v] = seen
    return out


def damage(nodes: Sequence[Node], kept: Iterable[Tuple[Node, Node]],
           caps: Mapping[Node, int], f: int) -> int:
    """B_f: max over ≤ f domains of the caps they reach (exhaustive in f)."""
    r = reach(nodes, kept)
    best = 0
    for S in itertools.combinations(nodes, min(f, len(nodes))):
        u: Set[Node] = set()
        for v in S:
            u |= r[v]
        best = max(best, sum(caps[x] for x in u))
    return best


def brute_force(nodes: Sequence[Node], edges: Sequence[Edge], opts: Opts, D: int, f: int = 1
                ) -> Optional[Tuple[float, Set[Tuple[Node, Node]], Dict[Node, int]]]:
    best = None
    cuttable = [e for e in edges if e[2] < INF]
    fixed = [(u, v) for u, v, c in edges if c == INF]
    for k in range(len(cuttable) + 1):
        for cut in itertools.combinations(cuttable, k):
            ce = sum(c for _, _, c in cut)
            if best is not None and ce >= best[0]:
                continue
            cutset = {(u, v) for u, v, _ in cut}
            kept = fixed + [(u, v) for u, v, _ in cuttable if (u, v) not in cutset]
            for choice in itertools.product(*(opts[v] for v in nodes)):
                cost = ce + sum(c for _, c in choice)
                if best is not None and cost >= best[0]:
                    continue
                caps = {v: U for v, (U, _) in zip(nodes, choice)}
                if damage(nodes, kept, caps, f) <= D:
                    best = (cost, cutset, caps)
    return best


# ------------------------------------------------------------------
# forests
# ------------------------------------------------------------------

def _out_children(nodes, edges) -> Tuple[Dict[Node, List[Tuple[Node, float]]], List[Node]]:
    ch: Dict[Node, List[Tuple[Node, float]]] = {v: [] for v in nodes}
    indeg = {v: 0 for v in nodes}
    for u, v, c in edges:
        ch[u].append((v, c))
        indeg[v] += 1
    if any(d > 1 for d in indeg.values()):
        raise ValueError("not an out-forest")
    roots = [v for v in nodes if indeg[v] == 0]
    return ch, roots


def _postorder(roots, ch) -> List[Node]:
    order: List[Node] = []
    stack = [(r, False) for r in roots]
    while stack:
        v, done = stack.pop()
        if done:
            order.append(v)
        else:
            stack.append((v, True))
            stack.extend((c, False) for c, _ in ch[v])
    return order


def outforest_unit_greedy(nodes, edges, caps: Mapping[Node, int], D: int
                          ) -> Optional[Tuple[int, Set[Tuple[Node, Node]]]]:
    """Kundu–Misra: bottom-up, cut the heaviest residual children until the
    residual weight of v is ≤ D.  Optimal for unit costs (f = 1, fixed caps)."""
    if any(caps[v] > D for v in nodes):
        return None
    ch, roots = _out_children(nodes, edges)
    res: Dict[Node, int] = {}
    cut: Set[Tuple[Node, Node]] = set()
    for v in _postorder(roots, ch):
        kids = sorted(((res[c], c) for c, _ in ch[v]), key=lambda t: -t[0])
        tot = caps[v] + sum(r for r, _ in kids)
        for r, c in kids:
            if tot <= D:
                break
            cut.add((v, c))
            tot -= r
        res[v] = tot
    return len(cut), cut


def outforest_dp(nodes, edges, opts: Opts, D: int) -> Optional[float]:
    """f = 1 on an out-forest: B_1 ≤ D ⟺ every component of the kept forest
    weighs ≤ D.  dp[v][x] = min cost in subtree(v) with open component weight x.
    Merging a child is a (min,+) knapsack step: O(n·k·D²)."""
    ch, roots = _out_children(nodes, edges)
    dp: Dict[Node, Dict[int, float]] = {}
    for v in _postorder(roots, ch):
        cur: Dict[int, float] = {}
        for U, c in opts[v]:
            if U <= D and c < cur.get(U, INF):
                cur[U] = c
        for cnode, ce in ch[v]:
            child = dp.pop(cnode)
            closed = min(child.values(), default=INF) + ce
            nxt: Dict[int, float] = {}
            for x, cx in cur.items():
                if closed < INF:  # endorse the edge
                    if cx + closed < nxt.get(x, INF):
                        nxt[x] = cx + closed
                for y, cy in child.items():  # keep the edge
                    if x + y <= D and cx + cy < nxt.get(x + y, INF):
                        nxt[x + y] = cx + cy
            cur = nxt
        dp[v] = cur
    total = 0.0
    for r in roots:
        total += min(dp[r].values(), default=INF)
    return None if total == INF else total


def intree_dp(nodes, edges, opts: Opts, D: int) -> Optional[float]:
    """f = 1 on an in-forest (out-degree ≤ 1, aggregation trees): the damage of
    v is the weight of the kept path from v towards its sink.  Top-down DP
    over (v, x) with x the damage of v's successor if the edge is kept.  With
    fixed caps x is the weight of a segment ending at an ancestor, so there
    are O(n·h) states; with cap options the DP is pseudo-polynomial."""
    succ: Dict[Node, Tuple[Node, float]] = {}
    preds: Dict[Node, List[Node]] = {v: [] for v in nodes}
    for u, v, c in edges:
        if u in succ:
            raise ValueError("not an in-forest")
        succ[u] = (v, c)
        preds[v].append(u)
    roots = [v for v in nodes if v not in succ]

    import sys
    sys.setrecursionlimit(max(10000, 4 * len(nodes)))

    @lru_cache(maxsize=None)
    def solve(v, x):  # x = damage of succ(v) if edge kept, None for sinks
        best = INF
        for U, c in opts[v]:
            if U > D or c >= best:
                continue
            ce = succ[v][1] if v in succ else 0.0
            # endorse (or sink): own damage = U
            cand = c + ce + sum(solve(p, U) for p in preds[v]) if ce < INF else INF
            if x is not None and U + x <= D:
                cand = min(cand, c + sum(solve(p, U + x) for p in preds[v]))
            best = min(best, cand)
        return best

    total = sum(solve(r, None) for r in roots)
    solve.cache_clear()
    return None if total == INF else total


def outforest_topf_dp(nodes, edges, opts: Opts, D: int, f: int) -> Optional[float]:
    """Any f on an out-forest.  The kept forest's components C are disjoint
    and each is dominated by its root, so B_f = sum of the f heaviest
    component weights = min_t [ f·t + Σ_C (w_C − t)^+ ].  For every integer
    t ≤ D/f, a tree DP over (open weight x, closed excess e ≤ D − f·t)
    minimises the cost: pseudo-polynomial, O(D/f · n · k · D⁴) worst case."""
    ch, roots = _out_children(nodes, edges)
    order = _postorder(roots, ch)
    best = INF
    for t in range(0, D // f + 1):
        E = D - f * t
        dp: Dict[Node, Dict[Tuple[int, int], float]] = {}
        for v in order:
            cur: Dict[Tuple[int, int], float] = {}
            for U, c in opts[v]:
                if U <= D and c < cur.get((U, 0), INF):
                    cur[(U, 0)] = c
            for cnode, ce in ch[v]:
                child = dp.pop(cnode)
                closed: Dict[int, float] = {}
                if ce < INF:
                    for (y, ey), cy in child.items():
                        e = ey + max(0, y - t)
                        if e <= E and cy + ce < closed.get(e, INF):
                            closed[e] = cy + ce
                nxt: Dict[Tuple[int, int], float] = {}
                for (x, ex), cx in cur.items():
                    for e, cc in closed.items():
                        k = (x, ex + e)
                        if ex + e <= E and cx + cc < nxt.get(k, INF):
                            nxt[k] = cx + cc
                    for (y, ey), cy in child.items():
                        k = (x + y, ex + ey)
                        if x + y <= D and ex + ey <= E and cx + cy < nxt.get(k, INF):
                            nxt[k] = cx + cy
                cur = nxt
            dp[v] = cur
        # close the roots and combine them (knapsack on the excess)
        tot: Dict[int, float] = {0: 0.0}
        for r in roots:
            closed_r: Dict[int, float] = {}
            for (x, ex), cx in dp[r].items():
                e = ex + max(0, x - t)
                if e <= E and cx < closed_r.get(e, INF):
                    closed_r[e] = cx
            nt: Dict[int, float] = {}
            for a, ca in tot.items():
                for b, cb in closed_r.items():
                    if a + b <= E and ca + cb < nt.get(a + b, INF):
                        nt[a + b] = ca + cb
            tot = nt
        best = min(best, min(tot.values(), default=INF))
    return None if best == INF else best


# ------------------------------------------------------------------
# hardness gadget
# ------------------------------------------------------------------

def dag_vc_instance(n: int, gedges: Iterable[Tuple[int, int]], k: Optional[int] = None
                    ) -> Tuple[List[Node], List[Edge], Dict[Node, List[Tuple[int, float]]], int]:
    """Unit-cost DAG of depth 3 (paths t_e → p → m_u → h_u) whose optimal
    endorsement cost equals the minimum vertex cover of G = ([n], gedges).

    h_u has cap M, every other domain cap 1; k = n+1 parallel relays make
    separating t_e from m_u cost more than any cover."""
    gedges = [tuple(sorted(e)) for e in gedges]
    k = n + 1 if k is None else k
    M = 2 * k + 4
    nodes: List[Node] = []
    edges: List[Edge] = []
    caps: Dict[Node, int] = {}
    for u in range(n):
        nodes += [f"m{u}", f"h{u}"]
        caps[f"m{u}"], caps[f"h{u}"] = 1, M
        edges.append((f"m{u}", f"h{u}", 1.0))
    for a, b in gedges:
        t = f"t{a}_{b}"
        nodes.append(t)
        caps[t] = 1
        for u in (a, b):
            for i in range(k):
                p = f"p{a}_{b}_{u}_{i}"
                nodes.append(p)
                caps[p] = 1
                edges += [(t, p, 1.0), (p, f"m{u}", 1.0)]
    D = M + 2 * k + 3  # < 2M: no reach set may contain two heavy domains
    opts = {v: [(caps[v], 0.0)] for v in nodes}
    return nodes, edges, opts, D


def min_vertex_cover(n: int, gedges: Iterable[Tuple[int, int]]) -> int:
    gedges = list(gedges)
    for s in range(n + 1):
        for S in itertools.combinations(range(n), s):
            Ss = set(S)
            if all(a in Ss or b in Ss for a, b in gedges):
                return s
    return n


def min_unit_endorsement(nodes, edges, caps: Mapping[Node, int], D: int, f: int = 1,
                         max_size: Optional[int] = None) -> Optional[Tuple[int, Set[Tuple[Node, Node]]]]:
    """Exact for unit costs and fixed caps: smallest endorsed set, by
    increasing size (exhaustive; small optima only)."""
    pairs = [(u, v) for u, v, c in edges if c < INF]
    fixed = [(u, v) for u, v, c in edges if c == INF]
    top = len(pairs) if max_size is None else max_size
    for k in range(top + 1):
        for cut in itertools.combinations(pairs, k):
            cs = set(cut)
            kept = fixed + [e for e in pairs if e not in cs]
            if damage(nodes, kept, caps, f) <= D:
                return k, cs
    return None
