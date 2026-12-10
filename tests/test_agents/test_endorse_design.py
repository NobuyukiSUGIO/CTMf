"""Tests for endorse_design (endorsement and cap allocation)."""

import math
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

import endorse_design as ed  # noqa: E402

INF = math.inf


def _instance(rng, n, multi, unit):
    nodes = list(range(n))
    pe = [(rng.randrange(v), v) for v in range(1, n) if rng.random() < 0.85]
    edges = [(u, v, 1.0 if unit else float(rng.randint(1, 5))) for u, v in pe]
    opts = {}
    for v in nodes:
        U = rng.randint(1, 6)
        opts[v] = [(U, 0.0)]
        if multi:
            opts[v].append((rng.randint(0, U - 1), float(rng.randint(1, 4))))
    return nodes, edges, opts


def _val(sol):
    return None if sol is None else sol[0]


def test_forest_dps_match_bruteforce():
    rng = random.Random(11)
    for it in range(120):
        nodes, edges, opts = _instance(rng, rng.randint(1, 6), it % 2 == 0, it % 3 == 0)
        D = rng.randint(4, 14)
        assert ed.outforest_dp(nodes, edges, opts, D) == _val(ed.brute_force(nodes, edges, opts, D))
        rev = [(v, u, c) for u, v, c in edges]
        assert ed.intree_dp(nodes, rev, opts, D) == _val(ed.brute_force(nodes, rev, opts, D))


def test_kundu_misra_greedy_optimal_for_unit_costs():
    rng = random.Random(12)
    for _ in range(60):
        nodes, edges, opts = _instance(rng, rng.randint(1, 7), False, True)
        caps = {v: opts[v][0][0] for v in nodes}
        D = rng.randint(6, 14)
        g = ed.outforest_unit_greedy(nodes, edges, caps, D)
        assert (None if g is None else float(g[0])) == _val(ed.brute_force(nodes, edges, opts, D))


def test_topf_dp_matches_bruteforce():
    rng = random.Random(13)
    for it in range(60):
        nodes, edges, opts = _instance(rng, rng.randint(1, 5), it % 2 == 0, False)
        f, D = rng.randint(1, 3), rng.randint(4, 18)
        assert ed.outforest_topf_dp(nodes, edges, opts, D, f) == \
            _val(ed.brute_force(nodes, edges, opts, D, f))


def test_dag_gadget_equals_vertex_cover():
    for n, ge in [(3, [(0, 1), (1, 2), (0, 2)]), (4, [(0, 1), (1, 2), (2, 3)])]:
        nodes, edges, opts, D = ed.dag_vc_instance(n, ge)
        caps = {v: o[0][0] for v, o in opts.items()}
        vc = ed.min_vertex_cover(n, ge)
        assert ed.min_unit_endorsement(nodes, edges, caps, D, max_size=vc - 1) is None
        assert ed.min_unit_endorsement(nodes, edges, caps, D, max_size=vc)[0] == vc
