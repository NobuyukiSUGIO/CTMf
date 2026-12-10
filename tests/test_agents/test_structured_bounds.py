"""Tests for structured_bounds (theory item B5)."""

import os
import random
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

import structured_bounds as sb  # noqa: E402
from quantitative_containment import lp_dual_bound  # noqa: E402

fs = frozenset


def _random_tree_log(rng, n, p_cor=0.7):
    names = [f"a{v:02d}" for v in range(n)]
    par = {names[0]: None}
    for v in range(1, n):
        par[names[v]] = names[rng.randrange(v)] if rng.random() < 0.85 else None
    cor = {a for a in names if rng.random() < p_cor} or {names[0]}
    S = {a: {a} for a in names}
    groups, msgs = {}, []
    for p in range(rng.randint(5, 40)):
        children = [a for a in names if par[a]]
        if rng.random() < 0.5 and children:
            j = rng.choice(children)
            S[j] |= S[par[j]]
            msgs.append((p, par[j], j))
        else:
            s = fs(S[rng.choice(names)] & cor)
            if s:
                groups[s] = groups.get(s, 0) + rng.randint(1, 4)
    return names, cor, groups, msgs


def test_tree_dp_matches_enumeration():
    rng = random.Random(11)
    checked = 0
    for _ in range(150):
        names, cor, groups, msgs = _random_tree_log(rng, rng.randint(2, 9))
        if not groups:
            continue
        forest = sb.delegation_forest(msgs, names)
        assert forest is not None
        F = len(cor)
        assert sb.tree_curve(groups, forest, F) == pytest.approx(sb.enum_curve(groups, F))
        assert sb.decomposed_curve(groups, F) == pytest.approx(sb.enum_curve(groups, F))
        checked += 1
    assert checked > 100


def test_lp_value_is_concave_majorant_on_trees():
    rng = random.Random(5)
    for _ in range(60):
        names, cor, groups, msgs = _random_tree_log(rng, rng.randint(3, 8))
        if not groups:
            continue
        g = sb.enum_curve(groups, len(cor))
        for f in range(1, len(cor) + 1):
            lp = lp_dual_bound(groups, cor, f)[3]
            assert lp == pytest.approx(sb.concave_majorant(g, f), abs=1e-6)


def test_tree_counterexample_lp_not_exact():
    # r -> a -> {b, c}; the paper's example
    par = {"r": None, "a": "r", "b": "a", "c": "a"}
    groups = {fs("ab"): 2, fs("ac"): 1, fs("c"): 1, fs("ar"): 1, fs("r"): 1, fs("b"): 1}
    g = sb.tree_curve(groups, par, 4)
    assert g == [0, 4, 5, 7, 7]
    assert sb.concave_majorant(g, 2) == pytest.approx(5.5)
    assert lp_dual_bound(groups, set("rabc"), 2)[3] == pytest.approx(5.5)
    assert sb.kappa(groups) == 3


def test_path_logs_lp_exact():
    rng = random.Random(2)
    for _ in range(60):
        n = rng.randint(3, 8)
        names = [f"p{v}" for v in range(n)]
        cor = {a for a in names if rng.random() < 0.7} or {names[0]}
        S = {a: {a} for a in names}
        groups = {}
        for _ in range(rng.randint(5, 30)):
            if rng.random() < 0.5:
                i = rng.randrange(n - 1)
                src, dst = (i, i + 1) if rng.random() < 0.5 else (i + 1, i)
                S[names[dst]] |= S[names[src]]
            else:
                s = fs(S[rng.choice(names)] & cor)
                if s:
                    groups[s] = groups.get(s, 0) + rng.randint(1, 4)
        if not groups:
            continue
        assert sb.is_path_order(groups, names)
        g = sb.enum_curve(groups, len(cor))
        for f in range(1, len(cor) + 1):
            assert lp_dual_bound(groups, cor, f)[3] == pytest.approx(g[f], abs=1e-6)


def test_delegation_forest_rejects_non_trees():
    assert sb.delegation_forest([(0, "a", "c"), (1, "b", "c")]) is None
    assert sb.delegation_forest([(0, "a", "b"), (1, "b", "a")]) is None
    assert sb.delegation_forest([(0, "a", "b"), (1, "a", "b")]) == {"a": None, "b": "a"}


def test_non_vertical_signature_raises():
    par = {"r": None, "a": "r", "b": "r"}
    with pytest.raises(ValueError):
        sb.tree_curve({fs("ab"): 1}, par, 2)
    par2 = {"r": None, "a": "r", "b": "a"}
    with pytest.raises(ValueError):  # gap: r and b without a, all corruptible
        sb.tree_curve({fs("rb"): 1, fs("a"): 1}, par2, 2)


def test_kappa_root_dominance_and_domains():
    root = {fs({"r", "x"}): 3, fs({"r", "y"}): 2, fs({"r"}): 1}
    assert sb.kappa(root) == 1
    assert sb.enum_curve(root, 3) == [0, 6, 6, 6]
    split = {fs({"x"}): 3, fs({"y", "z"}): 2, fs({"z"}): 4, fs({"u"}): 1}
    assert [sorted(d) for d in sb.domains(split)] == [["u"], ["x"], ["y", "z"]]
    assert sb.kappa(split) == 3
    assert sb.packing_lower_bound(split) == 3
    assert sb.decomposed_curve(split, 3) == [0, 6, 9, 10]
    assert sb.enum_curve(split, 3) == [0, 6, 9, 10]


def test_kappa_at_least_packing():
    rng = random.Random(9)
    for _ in range(100):
        agents = list("abcdef")
        groups = {}
        for _ in range(rng.randint(1, 6)):
            s = fs(rng.sample(agents, rng.randint(1, 3)))
            groups[s] = groups.get(s, 0) + 1
        assert sb.kappa(groups) >= sb.packing_lower_bound(groups)
        g = sb.enum_curve(groups, 6)
        k = sb.kappa(groups)
        assert g[k] == sum(groups.values()) and (k == 0 or g[k - 1] < g[k])


def test_greedy_is_lower_bound():
    rng = random.Random(4)
    for _ in range(50):
        names, cor, groups, msgs = _random_tree_log(rng, rng.randint(3, 8))
        if not groups:
            continue
        F = len(cor)
        ex, gr = sb.enum_curve(groups, F), sb.greedy_curve(groups, F)
        assert all(a <= b for a, b in zip(gr, ex))
