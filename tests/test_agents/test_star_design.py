"""Tests for star_design (MCTBS-F on hub-and-spoke systems)."""

import itertools
import math
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

import star_design as sd  # noqa: E402
import trust_selection as ts  # noqa: E402

INF = math.inf


def _brute(values, costs, f, D):
    best = None
    for k in range(len(values) + 1):
        for R in itertools.combinations(values, k):
            c = sum(costs[j] for j in R)
            if c < INF and sd.topf_feasible(values, R, f, D):
                best = c if best is None else min(best, c)
    return best


def test_topf_solvers_match_bruteforce():
    rng = random.Random(5)
    for _ in range(200):
        m = rng.randint(1, 6)
        values = {f"j{i}": rng.randint(0, 9) for i in range(m)}
        costs = {j: rng.choice([1, 2, 5, INF]) for j in values}
        f, D = rng.randint(1, m + 1), rng.randint(0, sum(values.values()))
        b = _brute(values, costs, f, D)
        for sol in (sd.topf_dp(values, costs, f, D), sd.topf_enum_fixed_f(values, costs, f, D)):
            assert (sol is None) == (b is None)
            if b is not None:
                assert sol[0] == b
        unit = {j: (1.0 if c < INF else INF) for j, c in costs.items()}
        g, bu = sd.topf_greedy_unit(values, unit, f, D), _brute(values, unit, f, D)
        assert (g is None) == (bu is None)
        if g is not None:
            assert len(g) == bu


def test_independent_star_matches_generic_solver():
    rng = random.Random(6)
    for _ in range(120):
        m = rng.randint(1, 5)
        spokes = {}
        for i in range(m):
            reads = {f"r{i}"} if rng.random() < 0.5 else set()
            spokes[f"a{i}"] = sd.Spoke(cap=rng.randint(0, 6), cost=rng.choice([1, 2, 3]), reads=reads,
                                       writes=set(reads) if rng.random() < 0.5 else set())
        star = sd.Star(spokes=spokes, resource_cost={f"r{i}": rng.choice([INF, 2]) for i in range(m)},
                       hub_cost=rng.choice([1, INF]))
        assert star.is_independent()
        f = rng.randint(1, 3)
        D = rng.randint(0, sum(s.cap for s in spokes.values()))
        a = sd.solve_independent_star(star, f, D)
        g = star.groups()
        e = ts.exact_mctbs([g], star.costs(), f, D) if g else (0.0, set())
        assert (a is None) == (e is None)
        if a is not None:
            assert a[0] == e[0]
            assert ts.bound_after_trust(g, a[1], f)[0] <= D


def test_vertex_cover_star():
    star, D = sd.vertex_cover_star(4, [(0, 1), (1, 2), (2, 3)], 2)  # path P4: VC = 2
    assert not star.is_independent()
    assert ts.exact_mctbs([star.groups()], star.costs(), 2, D)[0] == 2


def test_relaying_hub_floor_is_total():
    spokes = {"a": sd.Spoke(cap=3, reads={"inbox"}), "b": sd.Spoke(cap=4), "c": sd.Spoke(cap=2)}
    star = sd.Star(spokes=spokes, separated=False)
    finite = {x for x, c in star.costs().items() if c < INF}
    assert ts.bound_after_trust(star.groups(), finite, 1)[0] == 9
    sep = sd.Star(spokes=spokes, separated=True)
    finite = {x for x, c in sep.costs().items() if c < INF}
    assert ts.bound_after_trust(sep.groups(), finite, 1)[0] == 3
