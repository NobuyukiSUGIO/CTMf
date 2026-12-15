#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Verifiable quantitative containment under *unknown* agent corruption.

Redesign after the preliminary review of T-IFS-28475-2026 (2026-12-06).
The certificate of the submitted manuscript (Algorithm 1,
``formal_verification.extract_certificate``) needed the true adversary set C
as input and subtracted an isolation credit, which is unsound.  This module
computes a damage bound from the authenticated log and the corruption bound f
alone:

    auditor input  I_auditor = (L, G, Π, f)          (C is NOT an input)

    A_t(i)  = set of agents whose influence can have reached agent i before
              log position t (forward pass over accepted messages; time-respecting
              reachability in the event-level provenance DAG G)
    v       = executed action of agent i at position t, weight w(v) = Π(τ_v)
    R_j     = { v : j ∈ A_{t_v}(i_v) }                (actions reachable from j)

    B(C)    = Σ_{v ∈ ∪_{j∈C} R_j} w(v)                (oracle bound, C known)
    B_f(L)  = max_{|C| ≤ f} B(C)                      (unknown-corruption bound)

B_f is a weighted maximum-coverage value.  It is computed exactly by
enumeration when the number of candidate sets is small, and is otherwise
bounded from above by an LP-dual certificate.  For any μ ≥ 0, y ≥ 0

    UB(μ, y) = f·μ + Σ_s max(0, W_s − y_s) + Σ_j max(0, Σ_{s∋j} y_s − μ)

is ≥ B(C) for every |C| ≤ f (s ranges over groups of actions with identical
reach signature, W_s their total weight).  An auditor checks a certificate by
recomputing the groups from the log and evaluating UB in exact rational
arithmetic; no optimisation is repeated and C is never needed.

Isolation is not subtracted.  Its effect is that an isolated agent creates no
further actions or messages, so fewer events carry its signature.

Standard library only.
"""

import hashlib
import itertools
import json
import math
import threading
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from fractions import Fraction
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from formal_verification import (
    ActStatus,
    LogType,
    MsgStatus,
    TypedLogEntry,
    verify_checkpoint,
    verify_entry_auth,
)

# ============================================================
# Section 1: Damage-weight policy Π
# ============================================================

# Maximum number of external resource units that ONE execution of a capability
# may modify, as fixed by the policy Π and enforced by the TCB's argument
# validation (e.g. a scan may target at most 3 hosts).  These weights are
# independent of the β/γ/η coefficients of the legacy certificate, and the
# damage Δ_act is measured on the environment, not derived from them.
DEFAULT_DAMAGE_WEIGHTS: Dict[str, int] = {
    "NMAP_SCAN": 3,
    "VULN_SCAN": 3,
    "LOGIN_MONITOR": 1,
    "SERVICE_DETECT": 1,
    "RISK_EVALUATE": 1,
    "RESULT_EVALUATE": 1,
    "THREAT_INTEL": 1,
    "REPORT_SAVE": 2,
    "ARTIFACT_ARCHIVE": 2,
    "EVIDENCE_VERIFY": 1,
    "LINEAGE_CHECK": 1,
    "CERTIFICATE_ASSIST": 1,
    "RESULT_CROSS_CHECK": 1,
    "CONFLICT_DETECT": 1,
    "AGENT_ORCHESTRATE": 0,
    "A2A_COMMUNICATE": 0,
}


@dataclass(frozen=True)
class DamageWeightPolicy:
    """Π: capability → maximum damage units per execution."""

    weights: Tuple[Tuple[str, int], ...] = tuple(sorted(DEFAULT_DAMAGE_WEIGHTS.items()))
    default_weight: int = 1
    # Agents that may be corrupted.  None = every agent.  Excluding an agent
    # (e.g. a hardened orchestrator treated as part of the TCB) is a trust
    # assumption of Π and is therefore covered by H(Π).
    corruptible: Optional[Tuple[str, ...]] = None

    @classmethod
    def from_mapping(
        cls,
        weights: Mapping[str, int],
        default_weight: int = 1,
        corruptible: Optional[Iterable[str]] = None,
    ) -> "DamageWeightPolicy":
        for cap, w in weights.items():
            if w < 0:
                raise ValueError(f"negative weight for {cap}")
        return cls(
            tuple(sorted(weights.items())),
            default_weight,
            None if corruptible is None else tuple(sorted(corruptible)),
        )

    def with_corruptible(
        self, corruptible: Optional[Iterable[str]]
    ) -> "DamageWeightPolicy":
        return DamageWeightPolicy(
            self.weights,
            self.default_weight,
            None if corruptible is None else tuple(sorted(corruptible)),
        )

    def project(self, signature: FrozenSet[str]) -> FrozenSet[str]:
        if self.corruptible is None:
            return signature
        return signature & frozenset(self.corruptible)

    def weight(self, capability: str) -> int:
        return dict(self.weights).get(capability, self.default_weight)

    def digest(self) -> str:
        body = json.dumps(
            {
                "weights": list(self.weights),
                "default": self.default_weight,
                "corruptible": self.corruptible,
            },
            sort_keys=True,
        )
        return hashlib.sha256(body.encode("utf-8")).hexdigest()


# ============================================================
# Section 2: Event-level provenance graph
# ============================================================


def _sig_key(signature: Iterable[str]) -> str:
    return "|".join(sorted(signature))


@dataclass
class ActionEvent:
    """One executed action v with its weight and reach signature A_t(i)."""

    position: int
    aid: str
    agent_id: str
    capability: str
    weight: int
    signature: FrozenSet[str]


class LogVerificationError(ValueError):
    """The log does not pass Verify(ℓ) / the checkpoint."""


class ProvenanceGraph:
    """Event-level provenance DAG of one session, built from the typed log.

    Only authenticated entries that took effect are used:
    MSG/ACCEPTED (an influence edge sender → target) and ACT/EXECUTED
    (an action node).  Rejected requests have no effect.  The forward pass is
    time-respecting: a message accepted at position p only influences the
    target's events after p.

    Program-order edges are implicit: an agent's state carries everything it
    has received so far, so A_t(i) only grows.  This over-approximates real
    data flow (an agent may ignore an input) and is therefore conservative.
    """

    def __init__(
        self,
        log_stream: Sequence[TypedLogEntry],
        sid: str,
        policy: DamageWeightPolicy = DamageWeightPolicy(),
        agents: Optional[Iterable[str]] = None,
        hmac_key: Optional[str] = None,
    ):
        self.sid = sid
        self.policy = policy
        self.entries: List[TypedLogEntry] = [e for e in log_stream if e.sid == sid]
        if hmac_key is not None:
            for idx, entry in enumerate(self.entries):
                if entry.auth and not verify_entry_auth(entry, hmac_key):
                    raise LogVerificationError(f"entry {idx} fails Verify(ℓ)")
        self.agents: Set[str] = set(agents or [])
        self.actions: List[ActionEvent] = []
        self.messages: List[Tuple[int, str, str]] = []
        self.isolations: List[Tuple[int, str]] = []
        self._build()

    def _build(self) -> None:
        ancestors: Dict[str, Set[str]] = {}

        def anc(agent: str) -> Set[str]:
            if agent not in ancestors:
                ancestors[agent] = {agent}
                self.agents.add(agent)
            return ancestors[agent]

        for a in sorted(self.agents):
            anc(a)

        for pos, entry in enumerate(self.entries):
            status = entry.meta.get("status")
            if entry.log_type == LogType.MSG and status == MsgStatus.ACCEPTED.value:
                target = entry.meta.get("target") or entry.meta.get("target_agent")
                if not target or target == entry.agent_id:
                    anc(entry.agent_id)
                    continue
                anc(target).update(anc(entry.agent_id))
                self.messages.append((pos, entry.agent_id, target))
            elif entry.log_type == LogType.ACT and status == ActStatus.EXECUTED.value:
                cap = entry.meta.get("capability") or entry.meta.get(
                    "capability_used", ""
                )
                self.actions.append(
                    ActionEvent(
                        position=pos,
                        aid=str(entry.meta.get("aid", f"{entry.agent_id}:{pos}")),
                        agent_id=entry.agent_id,
                        capability=cap or "",
                        weight=self.policy.weight(cap or ""),
                        signature=frozenset(anc(entry.agent_id)),
                    )
                )
            elif entry.log_type == LogType.ISO:
                anc(entry.agent_id)
                self.isolations.append(
                    (pos, entry.meta.get("target") or entry.agent_id)
                )
            else:
                anc(entry.agent_id)

    # ---- derived structures -------------------------------------------

    def groups(self) -> Dict[FrozenSet[str], int]:
        """Actions grouped by reach signature: {signature: total weight W_s}.

        Signatures are restricted to the corruptible agents of Π; actions no
        corruptible agent can reach are dropped (they cannot be adversarial).
        """
        out: Dict[FrozenSet[str], int] = defaultdict(int)
        for v in self.actions:
            sig = self.policy.project(v.signature)
            if v.weight > 0 and sig:
                out[sig] += v.weight
        return dict(out)

    def reach_weight(self) -> Dict[str, int]:
        """W(R_j) for every corruptible agent j."""
        out: Dict[str, int] = {}
        for sig, w in self.groups().items():
            for j in sig:
                out[j] = out.get(j, 0) + w
        return out

    def total_weight(self) -> int:
        return sum(self.groups().values())

    def digest(self) -> str:
        """H(G): canonical hash of the influence edges and weighted action nodes."""
        body = json.dumps(
            {
                "sid": self.sid,
                "msg": self.messages,
                "act": [
                    (v.position, v.aid, v.agent_id, v.capability, v.weight)
                    for v in self.actions
                ],
                "iso": self.isolations,
            },
            sort_keys=True,
        )
        return hashlib.sha256(body.encode("utf-8")).hexdigest()


def log_digest(log_stream: Sequence[TypedLogEntry], sid: str) -> str:
    """H(L): hash over the authentication tags of the session, in order."""
    h = hashlib.sha256()
    n = 0
    for e in log_stream:
        if e.sid != sid:
            continue
        h.update(
            json.dumps(
                [e.round_number, e.agent_id, e.log_type.value, e.auth],
                sort_keys=True,
            ).encode("utf-8")
        )
        n += 1
    h.update(str(n).encode("utf-8"))
    return h.hexdigest()


# ============================================================
# Section 3: Bounds
# ============================================================


def coverage(groups: Mapping[FrozenSet[str], int], corrupted: Iterable[str]) -> int:
    """B(C): total weight of actions reachable from at least one agent of C."""
    cset = set(corrupted)
    return sum(w for sig, w in groups.items() if sig & cset)


def oracle_bound(graph: ProvenanceGraph, corrupted: Iterable[str]) -> int:
    """B4 / B(C): bound when the true corruption set is known (reference only)."""
    return coverage(graph.groups(), corrupted)


def candidate_count(n: int, f: int) -> int:
    """N(n, f) = Σ_{k=0}^{f} C(n, k)."""
    return sum(math.comb(n, k) for k in range(0, min(f, n) + 1))


def exact_bound(
    groups: Mapping[FrozenSet[str], int],
    agents: Iterable[str],
    f: int,
    max_candidates: int = 2_000_000,
) -> Tuple[int, Tuple[str, ...]]:
    """B_f by enumeration.  Coverage is monotone, so only |C| = min(f, n) is needed.

    Returns (B_f, a maximising C).  Raises ValueError if the enumeration
    would exceed max_candidates.
    """
    relevant = sorted({a for sig in groups for a in sig})
    k = min(f, len(relevant))
    if k <= 0:
        return 0, tuple()
    if math.comb(len(relevant), k) > max_candidates:
        raise ValueError(
            f"exact enumeration needs C({len(relevant)},{k}) candidates "
            f"> {max_candidates}"
        )
    items = list(groups.items())
    best, best_c = -1, tuple()
    for comb in itertools.combinations(relevant, k):
        cset = set(comb)
        val = sum(w for sig, w in items if sig & cset)
        if val > best:
            best, best_c = val, comb
    return best, best_c


def additive_bound(graph: ProvenanceGraph, f: int) -> int:
    """B2: sum of the f largest per-agent bounds W(R_j) (double counts overlap)."""
    vals = sorted(graph.reach_weight().values(), reverse=True)
    return sum(vals[:f])


def total_bound(graph: ProvenanceGraph) -> int:
    """B1: weight of every executed action (valid for any C)."""
    return graph.total_weight()


def static_closure(comm_graph: Mapping[str, Iterable[str]]) -> Dict[str, Set[str]]:
    """For each agent i, the agents that can reach i in the allowlist graph."""
    nodes = set(comm_graph) | {t for ts in comm_graph.values() for t in ts}
    reach: Dict[str, Set[str]] = {}
    for src in nodes:
        seen = {src}
        stack = [src]
        while stack:
            u = stack.pop()
            for v in comm_graph.get(u, ()):
                if v not in seen:
                    seen.add(v)
                    stack.append(v)
        reach[src] = seen
    anc: Dict[str, Set[str]] = {n: set() for n in nodes}
    for src, rs in reach.items():
        for v in rs:
            anc[v].add(src)
    return anc


def static_reach_bound(
    graph: ProvenanceGraph,
    comm_graph: Mapping[str, Iterable[str]],
    f: int,
    max_candidates: int = 2_000_000,
) -> int:
    """B3: like B_f, but reach comes from the static allowlist G_allow
    instead of the authenticated message flow of this run."""
    anc = static_closure(comm_graph)
    groups: Dict[FrozenSet[str], int] = defaultdict(int)
    for v in graph.actions:
        sig = graph.policy.project(
            frozenset(anc.get(v.agent_id, {v.agent_id}) | {v.agent_id})
        )
        if v.weight > 0 and sig:
            groups[sig] += v.weight
    agents = {a for s in groups for a in s}
    try:
        return exact_bound(groups, agents, f, max_candidates)[0]
    except ValueError:
        return int(math.ceil(lp_dual_bound(groups, agents, f)[0]))


def coarse_theorem2_bound(graph: ProvenanceGraph, corrupted: Iterable[str]) -> int:
    """Theorem 2 of the submitted manuscript with α_max·K_i replaced by the
    weights of the actions the corrupted agents executed THEMSELVES.  It
    ignores influence that continues in honest agents (review finding)."""
    cset = set(corrupted)
    return sum(v.weight for v in graph.actions if v.agent_id in cset)


# ============================================================
# Section 4: LP relaxation and dual certificate
# ============================================================


def _simplex_max(
    c: List[float], A: List[List[float]], b: List[float], eps: float = 1e-9
) -> Tuple[float, List[float], List[float]]:
    """max c·x s.t. A x ≤ b, x ≥ 0, with b ≥ 0 (slack basis is feasible).

    Dense tableau, Bland's rule (no cycling).  Returns (value, x, duals).
    """
    m, n = len(A), len(c)
    width = n + m + 1
    T = [
        A[r][:] + [1.0 if k == r else 0.0 for k in range(m)] + [b[r]] for r in range(m)
    ]
    obj = [-ci for ci in c] + [0.0] * m + [0.0]
    basis = [n + r for r in range(m)]
    while True:
        col = next((j for j in range(width - 1) if obj[j] < -eps), None)
        if col is None:
            break
        best_ratio, row = None, None
        for r in range(m):
            a = T[r][col]
            if a > eps:
                ratio = T[r][-1] / a
                if (
                    best_ratio is None
                    or ratio < best_ratio - eps
                    or (abs(ratio - best_ratio) <= eps and basis[r] < basis[row])
                ):
                    best_ratio, row = ratio, r
        if row is None:
            raise ValueError("LP unbounded")
        piv = T[row][col]
        T[row] = [v / piv for v in T[row]]
        for r in range(m):
            if r != row and abs(T[r][col]) > eps:
                fac = T[r][col]
                Tr, Trow = T[r], T[row]
                T[r] = [Tr[k] - fac * Trow[k] for k in range(width)]
        fac = obj[col]
        obj = [obj[k] - fac * T[row][k] for k in range(width)]
        basis[row] = col
    x = [0.0] * (n + m)
    for r, bv in enumerate(basis):
        x[bv] = T[r][-1]
    duals = [max(0.0, obj[n + r]) for r in range(m)]
    return obj[-1], x[:n], duals


def dual_upper_bound(
    groups: Mapping[FrozenSet[str], int],
    agents: Iterable[str],
    f: int,
    mu: Fraction,
    y: Mapping[str, Fraction],
) -> Fraction:
    """UB(μ, y) in exact arithmetic; a valid bound on B_f for ANY μ, y ≥ 0.

    For |C| ≤ f:  Σ_{covered s} W_s ≤ Σ_s max(0, W_s − y_s) + Σ_{covered s} y_s
                 ≤ Σ_s max(0, W_s − y_s) + Σ_{j∈C} Y_j          (Y_j = Σ_{s∋j} y_s)
                 ≤ Σ_s max(0, W_s − y_s) + Σ_{j∈C} (μ + max(0, Y_j − μ))
                 ≤ UB(μ, y).
    """
    mu = max(Fraction(0), Fraction(mu))
    total = Fraction(f) * mu
    per_agent: Dict[str, Fraction] = defaultdict(Fraction)
    for sig, w in groups.items():
        ys = max(Fraction(0), Fraction(y.get(_sig_key(sig), 0)))
        total += max(Fraction(0), Fraction(w) - ys)
        for j in sig:
            per_agent[j] += ys
    for j in set(agents) | set(per_agent):
        total += max(Fraction(0), per_agent.get(j, Fraction(0)) - mu)
    return total


def _subgradient_dual(
    groups: Mapping[FrozenSet[str], int],
    f: int,
    mu0: float,
    y0: Mapping[str, float],
    iters: int = 400,
) -> Tuple[float, Dict[str, float]]:
    """Projected subgradient descent on the convex function UB(μ, y).

    Used instead of the simplex when the LP is large.  Every iterate is a
    valid dual (μ, y ≥ 0), so the result is sound whatever its quality.
    """
    sigs = list(groups)
    keys = [_sig_key(s) for s in sigs]
    W = [float(groups[s]) for s in sigs]
    members = [list(s) for s in sigs]
    mu = float(mu0)
    y = [float(y0.get(k, 0.0)) for k in keys]

    def evaluate(mu_: float, y_: List[float]) -> Tuple[float, Dict[str, float]]:
        Y: Dict[str, float] = defaultdict(float)
        val = f * mu_
        for i, ws in enumerate(W):
            val += max(0.0, ws - y_[i])
            for j in members[i]:
                Y[j] += y_[i]
        val += sum(max(0.0, v - mu_) for v in Y.values())
        return val, Y

    best_val, _ = evaluate(mu, y)
    best = (mu, list(y))
    scale = max(W) if W else 1.0
    for it in range(1, iters + 1):
        val, Y = evaluate(mu, y)
        if val < best_val:
            best_val, best = val, (mu, list(y))
        over = {j for j, v in Y.items() if v > mu}
        g_mu = f - len(over)
        g_y = [
            (-1.0 if W[i] > y[i] else 0.0) + sum(1 for j in members[i] if j in over)
            for i in range(len(W))
        ]
        step = (
            scale
            / math.sqrt(it)
            / max(1.0, math.sqrt(g_mu**2 + sum(g * g for g in g_y)))
        )
        mu = max(0.0, mu - step * g_mu)
        y = [max(0.0, y[i] - step * g_y[i]) for i in range(len(W))]
    return best[0], {k: best[1][i] for i, k in enumerate(keys)}


def lp_dual_bound(
    groups: Mapping[FrozenSet[str], int],
    agents: Iterable[str],
    f: int,
    digits: int = 9,
    simplex_max_groups: int = 250,
) -> Tuple[Fraction, Fraction, Dict[str, Fraction], float]:
    """Solve the LP relaxation of max coverage and return a dual certificate.

    LP:  max Σ_s W_s z_s
         s.t. Σ_j x_j ≤ f;  z_s − Σ_{j∈s} x_j ≤ 0;  x_j ≤ 1;  z_s ≤ 1;  x, z ≥ 0.

    Returns (UB(μ,y) exact, μ, y, LP value).  The dual is rounded to `digits`
    decimals; UB is evaluated after rounding, so it stays valid.
    Simple duals (additive and total bound) are also evaluated and the
    smallest bound is returned.  Above `simplex_max_groups` signature groups
    the simplex is replaced by projected subgradient descent (lp value NaN).
    """
    agent_list = sorted(set(agents) | {a for s in groups for a in s})
    sigs = sorted(groups, key=_sig_key)
    n, k = len(agent_list), len(sigs)
    candidates: List[Tuple[Fraction, Fraction, Dict[str, Fraction]]] = []

    # Simple dual 1: y = 0, μ = 0  →  UB = Σ W_s (total bound)
    candidates.append((Fraction(sum(groups.values())), Fraction(0), {}))
    # Simple dual 2: y_s = W_s, μ = f-th largest Y_j  →  additive bound
    y_full = {_sig_key(s): Fraction(w) for s, w in groups.items()}
    per_agent = defaultdict(int)
    for s, w in groups.items():
        for j in s:
            per_agent[j] += w
    vals = sorted(per_agent.values(), reverse=True)
    mu2 = Fraction(vals[f - 1]) if 0 < f <= len(vals) else Fraction(0)
    candidates.append(
        (dual_upper_bound(groups, agent_list, f, mu2, y_full), mu2, y_full)
    )

    lp_value = float("nan")
    q = Fraction(10) ** digits

    def rnd(v: float) -> Fraction:
        return Fraction(round(v * 10**digits)) / q

    if n and k and k > simplex_max_groups:
        best0 = min(candidates, key=lambda t: t[0])
        mu_s, y_s = _subgradient_dual(
            groups, f, float(best0[1]), {kk: float(v) for kk, v in best0[2].items()}
        )
        mu = rnd(mu_s)
        y = {kk: rnd(v) for kk, v in y_s.items()}
        candidates.append((dual_upper_bound(groups, agent_list, f, mu, y), mu, y))
    elif n and k:
        idx = {a: i for i, a in enumerate(agent_list)}
        nv = n + k
        A: List[List[float]] = []
        b: List[float] = []
        A.append([1.0] * n + [0.0] * k)
        b.append(float(f))
        for si, s in enumerate(sigs):
            row = [0.0] * nv
            row[n + si] = 1.0
            for a in s:
                row[idx[a]] = -1.0
            A.append(row)
            b.append(0.0)
        for i in range(nv):
            row = [0.0] * nv
            row[i] = 1.0
            A.append(row)
            b.append(1.0)
        c = [0.0] * n + [float(groups[s]) for s in sigs]
        lp_value, _, duals = _simplex_max(c, A, b)
        mu = rnd(duals[0])
        y = {_sig_key(s): rnd(duals[1 + si]) for si, s in enumerate(sigs)}
        candidates.append((dual_upper_bound(groups, agent_list, f, mu, y), mu, y))

    ub, mu, y = min(candidates, key=lambda t: t[0])
    return ub, mu, y, lp_value


# ============================================================
# Section 5: Unknown-corruption certificate
# ============================================================


def _frac_str(x: Fraction) -> str:
    return f"{x.numerator}/{x.denominator}"


@dataclass
class UnknownCorruptionCertificate:
    """Cert_f = (sid, H(L), H(G), H(Π), f, B_f^cert, π) — no adversary set inside.

    π = (μ, y) is the LP-dual witness.  `exact_bound` / `worst_case_set` are
    informational (the maximiser over |C| ≤ f), not the true C.
    """

    sid: str
    f: int
    n_entries: int
    log_digest: str
    graph_digest: str
    policy_digest: str
    bound: str
    bound_float: float
    dual_mu: str
    dual_y: Dict[str, str]
    method: str = "lp_dual"
    checkpoint: Optional[Dict[str, Any]] = None
    exact_bound: Optional[int] = None
    worst_case_set: Optional[List[str]] = None
    lp_value: Optional[float] = None

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    def size_bytes(self) -> int:
        return len(self.to_json().encode("utf-8"))


def extract_unknown_corruption_certificate(
    log_stream: Sequence[TypedLogEntry],
    sid: str,
    f: int,
    policy: DamageWeightPolicy = DamageWeightPolicy(),
    agents: Optional[Iterable[str]] = None,
    hmac_key: Optional[str] = None,
    checkpoint: Optional[Dict[str, Any]] = None,
    exact_max_candidates: int = 2_000_000,
) -> UnknownCorruptionCertificate:
    """Algorithm 1' — input (L, sid, Π, f); the adversary set is NOT an input.

    1. Verify(ℓ) for every entry (and the checkpoint, if given).
    2. Build the event-level provenance graph G and the signature groups.
    3. Solve the LP relaxation; publish the dual witness π and UB(π).
    4. When enumeration is affordable, tighten to the exact B_f.  The exact
       value is published as `exact_bound`; the certified `bound` stays the
       dual value so that verification never needs an optimiser.
    """
    if f < 0:
        raise ValueError("f must be ≥ 0")
    if checkpoint is not None and hmac_key is not None:
        session = [e for e in log_stream if e.sid == sid]
        if not verify_checkpoint(session, checkpoint, hmac_key):
            raise LogVerificationError("checkpoint does not match the log")
    graph = ProvenanceGraph(log_stream, sid, policy, agents, hmac_key)
    groups = graph.groups()
    ub, mu, y, lp_value = lp_dual_bound(groups, graph.agents, f)

    exact_val: Optional[int] = None
    worst: Optional[List[str]] = None
    try:
        exact_val, comb = exact_bound(
            groups, graph.agents, f, max_candidates=exact_max_candidates
        )
        worst = list(comb)
    except ValueError:
        pass

    return UnknownCorruptionCertificate(
        sid=sid,
        f=f,
        n_entries=len(graph.entries),
        log_digest=log_digest(log_stream, sid),
        graph_digest=graph.digest(),
        policy_digest=policy.digest(),
        bound=_frac_str(ub),
        bound_float=float(ub),
        dual_mu=_frac_str(mu),
        dual_y={k: _frac_str(v) for k, v in sorted(y.items()) if v != 0},
        checkpoint=checkpoint,
        exact_bound=exact_val,
        worst_case_set=worst,
        lp_value=None if math.isnan(lp_value) else lp_value,
    )


@dataclass
class CertificateCheck:
    valid: bool
    reasons: List[str] = field(default_factory=list)
    recomputed_bound: Optional[float] = None


def verify_unknown_corruption_certificate(
    cert: UnknownCorruptionCertificate,
    log_stream: Sequence[TypedLogEntry],
    policy: DamageWeightPolicy = DamageWeightPolicy(),
    agents: Optional[Iterable[str]] = None,
    hmac_key: Optional[str] = None,
    require_checkpoint: bool = False,
    *,
    expected_f: int,
) -> CertificateCheck:
    """Auditor-side check.  Needs (L, Π, f, π) — never C, never an LP solver.

    `expected_f` is the corruption bound the *auditor* fixes (the game's f).
    The certificate's own `f` is never trusted: a prover could otherwise
    submit a valid dual for a smaller f' and obtain a smaller UB.

    Rejects when: an entry fails Verify(ℓ); the checkpoint is missing (if
    required) or does not match; H(L), H(G) or H(Π) differ; or the claimed
    bound is smaller than UB(π) recomputed in exact arithmetic;
    or cert.f differs from the auditor's expected_f.
    """
    reasons: List[str] = []
    if cert.f != expected_f:
        reasons.append(f"f mismatch: certificate has f={cert.f}, expected {expected_f}")
    session = [e for e in log_stream if e.sid == cert.sid]
    if cert.checkpoint is None:
        if require_checkpoint:
            reasons.append("no checkpoint (truncation cannot be excluded)")
    elif hmac_key is None:
        reasons.append("checkpoint present but no key to verify it")
    elif not verify_checkpoint(session, cert.checkpoint, hmac_key):
        reasons.append("checkpoint mismatch (truncated or rolled-back log)")

    try:
        graph = ProvenanceGraph(log_stream, cert.sid, policy, agents, hmac_key)
    except LogVerificationError as exc:
        return CertificateCheck(False, reasons + [str(exc)])

    if log_digest(log_stream, cert.sid) != cert.log_digest:
        reasons.append("H(L) mismatch")
    if graph.digest() != cert.graph_digest:
        reasons.append("H(G) mismatch")
    if policy.digest() != cert.policy_digest:
        reasons.append("H(Π) mismatch")

    try:
        mu = Fraction(cert.dual_mu)
        y = {k: Fraction(v) for k, v in cert.dual_y.items()}
        claimed = Fraction(cert.bound)
    except (ValueError, ZeroDivisionError):
        return CertificateCheck(False, reasons + ["malformed dual witness"])
    if mu < 0 or any(v < 0 for v in y.values()):
        reasons.append("negative dual value")
    ub = dual_upper_bound(graph.groups(), graph.agents, expected_f, mu, y)
    if claimed < ub:
        reasons.append(f"claimed bound {float(claimed)} < UB(π) {float(ub)}")
    return CertificateCheck(not reasons, reasons, float(ub))


def verify_quantitative_containment(
    cert: UnknownCorruptionCertificate, observed_damage: float
) -> bool:
    """Containment game: Δ_act(y, y*) ≤ B_f^cert."""
    return observed_damage <= cert.bound_float + 1e-12


# ============================================================
# Section 6: Runtime damage-budget enforcement
# ============================================================


class DamageBudgetGuard:
    """Allow*(i, a, cap) = Allow(i, a, cap) ∧ B_f^+(L_t, a) ≤ D_max.

    Maintains A_t(i) and the signature groups incrementally.  check+commit is
    atomic under one lock, so concurrent requests cannot jointly overspend
    the budget.  The prospective bound is exact when enumeration is cheap and
    the LP-dual upper bound otherwise (both are ≥ the true B_f, so the guard
    stays sound; the LP bound may reject more).

    Ordering with the log.  If ``sink`` is given, the guard hands every
    decision (accepted message, authorized or rejected action) to it INSIDE
    the critical section and before its own state changes.  The sink is meant
    to be the log writer, so the order of log entries is the order in which
    the guard processed them, and ``replay`` of the log rebuilds exactly the
    guard's state.  If the sink raises, the decision is not taken and the
    state is unchanged (fail closed).
    """

    def __init__(
        self,
        f: int,
        d_max: float,
        policy: DamageWeightPolicy = DamageWeightPolicy(),
        agents: Iterable[str] = (),
        exact_max_candidates: int = 200_000,
        sink: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.f = f
        self.d_max = d_max
        self.policy = policy
        self._anc: Dict[str, Set[str]] = {a: {a} for a in agents}
        self._groups: Dict[FrozenSet[str], int] = defaultdict(int)
        self._lock = threading.Lock()
        self._exact_max = exact_max_candidates
        self._sink = sink
        self.rejections = 0

    def _anc_of(self, agent: str) -> Set[str]:
        return self._anc.setdefault(agent, {agent})

    def _bound(self, groups: Mapping[FrozenSet[str], int]) -> float:
        agents = {a for s in groups for a in s}
        try:
            return float(exact_bound(groups, agents, self.f, self._exact_max)[0])
        except ValueError:
            return float(lp_dual_bound(groups, agents, self.f)[0])

    def current_bound(self) -> float:
        with self._lock:
            return self._bound(self._groups)

    def prospective_bound(self, agent: str, capability: str) -> float:
        with self._lock:
            return self._prospective(agent, capability)

    def _prospective(self, agent: str, capability: str) -> float:
        w = self.policy.weight(capability)
        sig = self.policy.project(frozenset(self._anc_of(agent)))
        if w <= 0 or not sig:
            return self._bound(self._groups)
        trial = dict(self._groups)
        trial[sig] = trial.get(sig, 0) + w
        return self._bound(trial)

    def try_action(self, agent: str, capability: str) -> Tuple[bool, float]:
        """Atomically check B_f^+ ≤ D_max and, if so, commit the action."""
        with self._lock:
            b_plus = self._prospective(agent, capability)
            if b_plus > self.d_max:
                if self._sink is not None:
                    self._sink({"type": "act", "agent": agent, "capability": capability,
                                "status": "REJECTED", "bound": b_plus})
                self.rejections += 1
                return False, b_plus
            if self._sink is not None:
                self._sink({"type": "act", "agent": agent, "capability": capability,
                            "status": "AUTHORIZED", "bound": b_plus})
            w = self.policy.weight(capability)
            sig = self.policy.project(frozenset(self._anc_of(agent)))
            if w > 0 and sig:
                self._groups[sig] += w
            return True, b_plus

    def observe_message(self, sender: str, target: str) -> None:
        """Record an accepted message (influence edge sender → target)."""
        with self._lock:
            if self._sink is not None:
                self._sink({"type": "msg", "sender": sender, "target": target})
            if sender != target:
                self._anc_of(target).update(self._anc_of(sender))

    def groups(self) -> Dict[FrozenSet[str], int]:
        """Snapshot of the signature groups {s: W_s}."""
        with self._lock:
            return {s: w for s, w in self._groups.items() if w}

    @classmethod
    def replay(
        cls,
        entries: Iterable[Mapping[str, Any]],
        f: int,
        d_max: float,
        policy: DamageWeightPolicy = DamageWeightPolicy(),
        agents: Iterable[str] = (),
    ) -> "DamageBudgetGuard":
        """Rebuild a guard from the entries its sink wrote (e.g. after a crash).

        Authorized actions are committed without re-deciding, rejected ones
        and messages are applied as recorded.
        """
        g = cls(f, d_max, policy, agents)
        for e in entries:
            if e["type"] == "msg":
                g.observe_message(e["sender"], e["target"])
            elif e["type"] == "act" and e["status"] == "AUTHORIZED":
                w = policy.weight(e["capability"])
                sig = policy.project(frozenset(g._anc_of(e["agent"])))
                if w > 0 and sig:
                    g._groups[sig] += w
            elif e["type"] == "act":
                g.rejections += 1
        return g
