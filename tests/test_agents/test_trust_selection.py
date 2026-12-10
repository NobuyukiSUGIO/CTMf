"""Tests for trust_selection (MCTBS, Paper 2 prototype)."""

import itertools
import math
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

import trust_selection as ts  # noqa: E402

fs = frozenset


def _min_vc(n, E):
    for k in range(n + 1):
        for Q in itertools.combinations(range(n), k):
            if all(i in Q or j in Q for i, j in E):
                return k


def test_reduction_feasible_iff_vertex_cover():
    rng = random.Random(1)
    for _ in range(40):
        n, f = rng.randint(2, 6), rng.choice([2, 3])
        E = [e for e in itertools.combinations(range(n), 2) if rng.random() < 0.4]
        g, c, D = ts.vertex_cover_instance(n, E, f)
        for k in range(n + 1):
            for Q in itertools.combinations(range(n), k):
                feas = ts.bound_after_trust(g, {f"v{i}" for i in Q}, f)[0] <= D
                assert feas == all(i in Q or j in Q for i, j in E)
        ex = ts.exact_mctbs([g], c, f, D)
        assert ex is not None and ex[0] == _min_vc(n, E)


def test_local_ratio_within_f_and_exact_matches_bruteforce():
    rng = random.Random(3)
    for _ in range(80):
        agents = [f"a{i}" for i in range(rng.randint(3, 7))]
        g = {}
        for _ in range(rng.randint(2, 8)):
            s = fs(rng.sample(agents, rng.randint(1, 3)))
            g[s] = g.get(s, 0) + rng.randint(1, 5)
        f, D = rng.randint(1, 3), rng.randint(0, sum(g.values()))
        c = {a: rng.choice([1, 2, 3, math.inf]) for a in agents}
        best = None
        for k in range(len(agents) + 1):
            for Q in itertools.combinations(agents, k):
                cost = sum(c[a] for a in Q)
                if cost < math.inf and ts.bound_after_trust(g, Q, f)[0] <= D:
                    best = cost if best is None else min(best, cost)
        ex = ts.exact_mctbs([g], c, f, D)
        lr = ts.local_ratio([g], c, f, D)
        assert (ex is None) == (best is None)
        if best is not None:
            assert ex[0] == best
            assert ts.find_violator([g], lr, f, D) is None
            assert sum(c[a] for a in lr) <= f * best + 1e-9


def test_forced_set_and_f1():
    g = {fs("a"): 5, fs("ab"): 3, fs("c"): 2}
    assert ts.forced_set([g], 4) == {"a"}
    assert ts.exact_mctbs([g], {"a": 1, "b": 1, "c": 1}, 1, 4) == (1.0, {"a"})
    assert ts.exact_mctbs([g], {"a": math.inf, "b": 1, "c": 1}, 1, 4) is None


def test_static_instance_dominates():
    graph = {"m": ["x", "y"], "x": ["z"], "y": ["z"]}
    caps = {"x": 2, "y": 3, "z": 4}
    st = ts.static_groups(graph, caps, {"m", "x", "y", "z"})
    assert st == {fs("mx"): 2, fs("my"): 3, fs("mxyz"): 4}
    # a log consistent with the graph and caps
    log = {fs("mx"): 2, fs("my"): 1, fs("mxz"): 4}
    for f in (1, 2, 3):
        for C in itertools.combinations("mxyz", f):
            assert ts.coverage(log, C) <= ts.coverage(st, C)
