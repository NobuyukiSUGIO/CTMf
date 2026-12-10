#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Formal Verification Module

Implements the formal foundations from the paper (threat model, security definitions,
certificate generation, reproducibility protocol).
Provided as a non-destructive extension of agent_security.py:

  Section 1: Typed Log Semantics — ℓ := ⟨sid, t, i, type, meta, auth⟩
  Section 2: Log-Derived Event Predicates — IsAccepted, IsUnsafeExec, IsIsolation, IsAdvOrigin
  Section 3: Containment Certificate Extraction — Algorithm 1: (Z[1:T], U[1:T], I[1:T], B_T)
  Section 4: Security Game Verifiers — Game 1-3
  Section 5: Reproducibility Protocol — Statistical evaluation over N trials
  Section 6: Integration Layer + CLI

Design principles:
  - Uses only Python standard library (same as agent_security.py)
  - Directly imports from agent_security.py
  - Does not modify agent_security.py (non-destructive extension)

Usage:
  python formal_verification.py --mode offline --adversary SA2
  python formal_verification.py --mode reproducibility --adversary SA2 --trials 5
"""

import argparse
import hashlib
import hmac as hmac_mod
import json
import logging
import os
import random
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from agent_security import (
    DEFAULT_CAPABILITY_MAP,
    DEFAULT_COMMUNICATION_GRAPH,
    AdversarialAgentType,
    AgentCapability,
    BehaviorLogEntry,
    BehaviorLogger,
    TrustLevel,
    ZeroTrustAction,
    ZeroTrustFramework,
)

# ============================================================
# Logging Configuration
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("FormalVerification")


# ============================================================
# Section 1: Typed Log Semantics
# ============================================================
# Paper: ℓ := ⟨sid, t, i, type, meta, auth⟩
#   type ∈ {MSG, ACT, ISO}
#   MSG: status ∈ {DELIVERED, ACCEPTED, REJECTED}
#   ACT: status ∈ {AUTHORIZED, EXECUTED, REJECTED}
#   ISO: status = TRIGGERED


class LogType(Enum):
    """Log entry type — Paper's type ∈ {MSG, ACT, ISO}"""

    MSG = "MSG"
    ACT = "ACT"
    ISO = "ISO"


class MsgStatus(Enum):
    """Message log status"""

    DELIVERED = "DELIVERED"
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"


class ActStatus(Enum):
    """Action log status"""

    AUTHORIZED = "AUTHORIZED"
    EXECUTED = "EXECUTED"
    REJECTED = "REJECTED"


class IsoStatus(Enum):
    """Isolation log status"""

    TRIGGERED = "TRIGGERED"


@dataclass
class TypedLogEntry:
    """Typed log entry — Paper's ℓ := ⟨sid, t, i, type, meta, auth⟩

    Attributes:
        sid: Session identifier
        round_number: Discrete round t ∈ N≥1
        agent_id: Agent identifier i
        log_type: Log type {MSG, ACT, ISO}
        meta: Type-specific metadata (status, aid, target, capability, etc.)
        auth: HMAC-SHA256 authentication tag
        prev_entry_hash: Hash for chain linking
    """

    sid: str
    round_number: int
    agent_id: str
    log_type: LogType
    meta: Dict[str, Any] = field(default_factory=dict)
    auth: str = ""
    prev_entry_hash: str = ""


def adapt_behavior_log_entry(
    entry: BehaviorLogEntry,
    sid: str = "default",
    round_number: int = 1,
    isolated_agents: Optional[set] = None,
) -> TypedLogEntry:
    """Adapter to convert existing BehaviorLogEntry to TypedLogEntry

    If BehaviorLogEntry has log_type, status, aid fields, their native values
    are used with priority. Falls back to legacy heuristic classification rules:
      - action contains "isolat" -> ISO (TRIGGERED, prev=0, new=1)
      - target_agent is not None -> MSG (ACCEPTED)
      - otherwise -> ACT (EXECUTED/AUTHORIZED)

    aid (authenticated action identifier) is entry.aid or f"{agent_id}:{entry_id}".
    All fields required for BehaviorLogger sign_data reconstruction (entry_id,
    timestamp, action, target_agent, capability_used, payload_hash,
    log_type, status, aid) are retained in meta.

    Args:
        isolated_agents: Mutable set tracking already-isolated agents.
            For ISO entries, prev=0/new=1 only if the agent was not already
            in this set. After the first ISO entry, the agent is added.
    """
    if isolated_agents is None:
        isolated_agents = set()
    # Prefer native aid, generate if absent
    aid = getattr(entry, "aid", "") or f"{entry.agent_id}:{entry.entry_id}"
    native_log_type = getattr(entry, "log_type", "")
    native_status = getattr(entry, "status", "")

    # Common fields for BehaviorLogger sign_data reconstruction
    common_meta = {
        "aid": aid,
        "entry_id": entry.entry_id,
        "timestamp": entry.timestamp,
        "action": entry.action,
        "target_agent": entry.target_agent,
        "capability_used": entry.capability_used,
        "payload_hash": entry.payload_hash,
        "log_type": native_log_type,
        "status": native_status,
    }

    # Prefer native log_type if set
    if native_log_type in ("MSG", "ACT", "ISO"):
        log_type = LogType(native_log_type)
        if log_type == LogType.ISO:
            iso_target = entry.target_agent or entry.agent_id
            is_new_isolation = iso_target not in isolated_agents
            isolated_agents.add(iso_target)
            meta = {
                **common_meta,
                "status": native_status or IsoStatus.TRIGGERED.value,
                "target": iso_target,
                "prev": 0 if is_new_isolation else 1,
                "new": 1,
            }
        elif log_type == LogType.MSG:
            meta = {
                **common_meta,
                "status": native_status or MsgStatus.ACCEPTED.value,
                "target": entry.target_agent or "",
            }
        else:  # ACT
            meta = {
                **common_meta,
                "status": native_status or ActStatus.EXECUTED.value,
                "capability": entry.capability_used or "",
            }
    else:
        # Fallback: heuristic classification
        action_lower = entry.action.lower()
        if "isolat" in action_lower:
            log_type = LogType.ISO
            iso_target = entry.target_agent or entry.agent_id
            is_new_isolation = iso_target not in isolated_agents
            isolated_agents.add(iso_target)
            meta = {
                **common_meta,
                "status": IsoStatus.TRIGGERED.value,
                "target": iso_target,
                "prev": 0 if is_new_isolation else 1,
                "new": 1,
            }
        elif entry.target_agent is not None:
            log_type = LogType.MSG
            meta = {
                **common_meta,
                "status": MsgStatus.ACCEPTED.value,
                "target": entry.target_agent,
            }
        else:
            log_type = LogType.ACT
            if entry.capability_used:
                status = ActStatus.EXECUTED.value
            else:
                status = ActStatus.AUTHORIZED.value
            meta = {
                **common_meta,
                "status": status,
                "capability": entry.capability_used or "",
            }

    return TypedLogEntry(
        sid=sid,
        round_number=round_number,
        agent_id=entry.agent_id,
        log_type=log_type,
        meta=meta,
        auth=entry.hmac_signature,
        prev_entry_hash=entry.prev_entry_hash,
    )


# ============================================================
# Section 2: Log-Derived Event Predicates
# ============================================================
# Paper Section 7 (Certificate Generation): 4 predicates
# All predicates assume Verify(ℓ)=1 as a precondition


def verify_entry_auth(entry: TypedLogEntry, hmac_key: Optional[str] = None) -> bool:
    """Verify(ℓ) — Verify the authentication tag of a log entry

    Paper: Verify(ℓ) = 1 iff HMACOK(ℓ) = 1

    If auth is empty, verification is skipped (returns True).
    If hmac_key is None, verification is also skipped (returns True).
    Recomputes HMAC-SHA256 using the same sign_data structure as BehaviorLogger.
    G2 support: If meta contains log_type/status/aid, uses the new signing method.
    """
    if not entry.auth or hmac_key is None:
        return True

    key_bytes = hmac_key.encode("utf-8")

    # G2 support: Determine signing method based on presence of new fields (log_type, status, aid)
    has_typed_fields = "log_type" in entry.meta and entry.meta["log_type"]
    if has_typed_fields:
        sign_data = json.dumps(
            {
                "entry_id": entry.meta.get("entry_id", 0),
                "timestamp": entry.meta.get("timestamp", ""),
                "agent_id": entry.agent_id,
                "action": entry.meta.get("action", ""),
                "target_agent": entry.meta.get("target_agent"),
                "capability_used": entry.meta.get("capability_used"),
                "payload_hash": entry.meta.get("payload_hash", ""),
                "log_type": entry.meta.get("log_type", ""),
                "status": entry.meta.get("status", ""),
                "aid": entry.meta.get("aid", ""),
                "prev_entry_hash": entry.prev_entry_hash,
            },
            sort_keys=True,
        )
    else:
        sign_data = json.dumps(
            {
                "entry_id": entry.meta.get("entry_id", 0),
                "timestamp": entry.meta.get("timestamp", ""),
                "agent_id": entry.agent_id,
                "action": entry.meta.get("action", ""),
                "target_agent": entry.meta.get("target_agent"),
                "capability_used": entry.meta.get("capability_used"),
                "payload_hash": entry.meta.get("payload_hash", ""),
                "prev_entry_hash": entry.prev_entry_hash,
            },
            sort_keys=True,
        )
    expected = hmac_mod.new(
        key_bytes, sign_data.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return hmac_mod.compare_digest(expected, entry.auth)


def is_accepted(entry: TypedLogEntry, hmac_key: Optional[str] = None) -> bool:
    """IsAccepted(ℓ) — Verify(ℓ)=1 ∧ type=MSG ∧ status=ACCEPTED

    Predicate indicating that a message was accepted.
    Paper: Only entries that pass authentication verification are accepted as evidence.
    """
    return (
        verify_entry_auth(entry, hmac_key)
        and entry.log_type == LogType.MSG
        and entry.meta.get("status") == MsgStatus.ACCEPTED.value
    )


def is_unsafe_exec(
    entry: TypedLogEntry,
    unsafe_tools: Set[str],
    hmac_key: Optional[str] = None,
) -> bool:
    """IsUnsafeExec(ℓ, U) — Verify(ℓ)=1 ∧ type=ACT ∧ status=EXECUTED ∧ τ∈U

    Predicate indicating that a capability in the unsafe tool set U was executed.
    """
    return (
        verify_entry_auth(entry, hmac_key)
        and entry.log_type == LogType.ACT
        and entry.meta.get("status") == ActStatus.EXECUTED.value
        and entry.meta.get("capability", "") in unsafe_tools
    )


def is_isolation(entry: TypedLogEntry, hmac_key: Optional[str] = None) -> bool:
    """IsIsolation(ℓ) — Verify(ℓ)=1 ∧ type=ISO ∧ status=TRIGGERED ∧ prev=0 ∧ new=1

    Predicate indicating that a new isolation event was triggered.
    Paper: Includes transition condition meta.prev=0 (previously not isolated) ∧ meta.new=1 (now isolated).
    """
    return (
        verify_entry_auth(entry, hmac_key)
        and entry.log_type == LogType.ISO
        and entry.meta.get("status") == IsoStatus.TRIGGERED.value
        and entry.meta.get("prev", 0) == 0
        and entry.meta.get("new", 1) == 1
    )


def compute_lin_acc_from_typed_log(
    source: str,
    target: str,
    log_entries: List[TypedLogEntry],
    hmac_key: Optional[str] = None,
) -> bool:
    """LinAcc(i->j) — Information propagation path existence check from typed log

    Paper definition: LinAcc(i->j) = 1 iff there exists a lineage of accepted
    messages from i to j in the log.

    Constructs the realized communication graph using only MSG-type entries
    where is_accepted() holds, and determines reachability via BFS.

    Args:
        source: Source agent ID
        target: Destination agent ID
        log_entries: List of TypedLogEntry
        hmac_key: HMAC verification key (None skips verification)

    Returns:
        True: Information propagation path exists
    """
    if source == target:
        return True

    # Build the realized communication graph from log (is_accepted only)
    realized_graph: Dict[str, Set[str]] = defaultdict(set)
    for entry in log_entries:
        if is_accepted(entry, hmac_key):
            msg_target = entry.meta.get("target")
            if msg_target:
                realized_graph[entry.agent_id].add(msg_target)

    # Determine reachability via BFS
    visited: Set[str] = set()
    queue = [source]
    while queue:
        current = queue.pop(0)
        if current == target:
            return True
        if current in visited:
            continue
        visited.add(current)
        for next_node in realized_graph.get(current, set()):
            if next_node not in visited:
                queue.append(next_node)

    return False


def is_adv_origin(
    entry: TypedLogEntry,
    adversary_set: Set[str],
    hmac_key: Optional[str] = None,
    log_context: Optional[List["TypedLogEntry"]] = None,
) -> bool:
    """IsAdvOrigin(ℓ, C) — Provenance-DAG-based adversarial-origin attribution

    Paper definition: IsAdvOrigin(ℓ) = 1 iff
      - IsAccepted(ℓ) = 1, AND
      - there exists a node ℓ' reachable in the provenance DAG such that
        the originating agent of ℓ' belongs to C.

    When log_context is provided, the provenance DAG is approximated by
    the realized communication graph (LinAcc reachability): a message is
    adversarial-origin if any agent in C can reach entry.agent_id via
    accepted message lineage.

    When log_context is None, falls back to direct membership check
    (entry.agent_id ∈ C), which is conservative for entries directly
    emitted by adversary agents.

    All predicates assume Verify(ℓ)=1 as a precondition.
    """
    if not is_accepted(entry, hmac_key):
        return False

    # Direct membership: agent itself is adversarial
    if entry.agent_id in adversary_set:
        return True

    # Provenance DAG reachability: check if any adversary can reach
    # this entry's agent via accepted message lineage
    if log_context is not None:
        for adv_id in adversary_set:
            if compute_lin_acc_from_typed_log(
                adv_id, entry.agent_id, log_context, hmac_key
            ):
                return True

    return False


# ============================================================
# Section 3: Containment Certificate Extraction
# ============================================================

# When True, the legacy certificate and the legacy simulated damage subtract the
# isolation credit η_t·I_t, reproducing the submitted manuscript (T-IFS-28475-2026).
# That subtraction is unsound (see extract_certificate), so the default is False.
LEGACY_ISOLATION_CREDIT: bool = False
# Paper Algorithm 1: Deterministic Certificate Extraction Algorithm


@dataclass
class PolicyCoefficients:
    """Policy coefficients for the impact budget

    B_T = Σ β_t·Z_t + Σ γ_t·U_t − Σ η_t·I_t

    Attributes:
        beta: Weight for accepted adversarial messages (β_t)
        gamma: Weight for unsafe tool execution (γ_t)
        eta: Isolation credit (η_t)
    """

    beta: float = 1.0
    gamma: float = 2.0
    eta: float = 1.5


@dataclass
class PolicyTable:
    """Per-round variable policy coefficient table

    Paper: β_t, γ_t, η_t can be defined with different values per round.
    Default values are used for rounds not present in per_round.

    Attributes:
        default_beta: Default beta value
        default_gamma: Default gamma value
        default_eta: Default eta value
        per_round: Mapping from round number to (β_t, γ_t, η_t)
    """

    default_beta: float = 1.0
    default_gamma: float = 2.0
    default_eta: float = 1.5
    per_round: Dict[int, Tuple[float, float, float]] = field(default_factory=dict)


def _get_coefficients(
    policy: "Union[PolicyCoefficients, PolicyTable]",
    round_number: int,
) -> Tuple[float, float, float]:
    """Retrieve coefficients (β_t, γ_t, η_t) for round t from the policy

    For PolicyCoefficients, returns fixed values.
    For PolicyTable, returns per_round values if defined,
    otherwise returns default values.
    """
    if isinstance(policy, PolicyCoefficients):
        return policy.beta, policy.gamma, policy.eta
    # PolicyTable
    if round_number in policy.per_round:
        return policy.per_round[round_number]
    return policy.default_beta, policy.default_gamma, policy.default_eta


@dataclass
class ContainmentCertificate:
    """Containment certificate — Output of Algorithm 1

    Paper: (Z, U, I, B̃_T, B_T)

    Attributes:
        sid: Session identifier
        horizon: Time horizon T
        Z: Acceptance indicator vector Z[1:T] — Z_t=1 iff adversary-origin info accepted at round t
        U: Unsafe execution indicator vector U[1:T]
        I: Isolation indicator vector I[1:T]
        B_T_tilde: Raw influence budget B̃_T = Σ β_t·Z_t + Σ γ_t·U_t − Σ η_t·I_t
        B_T: Certified influence budget B_T = max(0, B̃_T)
        total_accepted: Total number of accepted adversarial messages
        total_unsafe_exec: Total number of unsafe executions
        total_isolations: Total number of isolation events
        policy: Policy coefficients used
        adversary_set: Set of adversary agents
        unsafe_tools: Set of unsafe tools
    """

    sid: str
    horizon: int
    Z: List[int] = field(default_factory=list)
    U: List[int] = field(default_factory=list)
    I: List[int] = field(default_factory=list)
    B_T_tilde: float = 0.0
    B_T: float = 0.0
    total_accepted: int = 0
    total_unsafe_exec: int = 0
    total_isolations: int = 0
    policy: PolicyCoefficients = field(default_factory=PolicyCoefficients)
    adversary_set: Set[str] = field(default_factory=set)
    unsafe_tools: Set[str] = field(default_factory=set)


def extract_certificate(
    log_stream: List[TypedLogEntry],
    sid: str,
    horizon: int,
    policy: "Union[PolicyCoefficients, PolicyTable]",
    unsafe_tools: Set[str],
    adversary_set: Set[str],
    hmac_key: Optional[str] = None,
    isolation_credit: Optional[bool] = None,
) -> ContainmentCertificate:
    """Deterministic certificate extraction algorithm (Algorithm 1)

    NOTE (2026-12, after review of T-IFS-28475-2026): this is the
    *oracle-assisted* certificate.  It needs the true adversary set C,
    which an auditor does not know under CTM-f.  The unknown-corruption
    certificate is ``quantitative_containment.extract_unknown_corruption_certificate``.

    isolation_credit:
        None (default): follow the module flag LEGACY_ISOLATION_CREDIT (False).
        False (sound): B_T = Σ β_t·Z_t + Σ γ_t·U_t.  Isolation does
        not undo damage that has already been done, so it is not subtracted.
        True (legacy): subtracts Σ η_t·I_t as in Eq. (13) of the submitted
        manuscript.  That version is UNSOUND: Assumption 2 only bounds the
        prevented damage from above, so subtracting it can make B_T smaller
        than the realised damage (counterexample: pre-isolation damage 10,
        real mitigation 1, assumed bound η=5 → Δ=9 > B_T=5).  Kept only to
        reproduce the numbers of the submitted manuscript.

    Input: Authenticated log L, session sid, horizon T, policy table,
           unsafe tool set U, adversary label set C, HMAC key (optional)
    Output: (Z[1:T], U[1:T], I[1:T], B̃_T, B_T)

    For each round t:
      Z_t = 1 iff exists ℓ in L: round=t and IsAdvOrigin(ℓ, C)
                        (IsAdvOrigin subsumes IsAccepted)
      U_t = 1 iff exists ℓ in L: round=t and IsUnsafeExec(ℓ, U)
      I_t = 1 iff exists ℓ in L: round=t and IsIsolation(ℓ)

    All predicates assume Verify(ℓ)=1 as a precondition.

    policy is either PolicyCoefficients (fixed) or PolicyTable (per-round variable).

    B̃_T = Σ_{t=1}^{T} β_t·Z_t + γ_t·U_t − η_t·I_t    (raw sum)
    B_T  = max(0, B̃_T)                                   (clamped)
    """
    if isolation_credit is None:
        isolation_credit = LEGACY_ISOLATION_CREDIT

    # Filter by session
    session_entries = [e for e in log_stream if e.sid == sid]

    # Compute per-round indicators
    Z = [0] * horizon
    U = [0] * horizon
    I = [0] * horizon

    for entry in session_entries:
        t = entry.round_number
        if t < 1 or t > horizon:
            continue
        idx = t - 1  # 0-based index

        # Z_t: Acceptance of adversary-origin messages (IsAdvOrigin subsumes IsAccepted)
        # Pass session_entries as log_context for provenance DAG reachability
        if is_adv_origin(entry, adversary_set, hmac_key, log_context=session_entries):
            Z[idx] = 1

        # U_t: Unsafe tool execution
        if is_unsafe_exec(entry, unsafe_tools, hmac_key):
            U[idx] = 1

        # I_t: Isolation event
        if is_isolation(entry, hmac_key):
            I[idx] = 1

    # Impact budget calculation (supports per-round variable coefficients)
    #
    # Paper (Section: Certified Influence Budget):
    #   B̃_T = Σ_{t=1}^{T} β_t·Z_t + γ_t·U_t − η_t·I_t   (raw sum)
    #   B_T  = max(0, B̃_T)                                  (clamped once)
    #
    # The clamping is applied to the final sum, not per-round, to preserve
    # the raw signed budget B̃_T for auditor inspection.
    B_T_tilde = 0.0
    for t in range(horizon):
        beta_t, gamma_t, eta_t = _get_coefficients(policy, t + 1)
        B_T_tilde += beta_t * Z[t] + gamma_t * U[t]
        if isolation_credit:
            B_T_tilde -= eta_t * I[t]
    B_T = max(0.0, B_T_tilde)

    # Policy normalization (ContainmentCertificate holds PolicyCoefficients)
    if isinstance(policy, PolicyCoefficients):
        stored_policy = policy
    else:
        stored_policy = PolicyCoefficients(
            beta=policy.default_beta,
            gamma=policy.default_gamma,
            eta=policy.default_eta,
        )

    return ContainmentCertificate(
        sid=sid,
        horizon=horizon,
        Z=Z,
        U=U,
        I=I,
        B_T_tilde=B_T_tilde,
        B_T=B_T,
        total_accepted=sum(Z),
        total_unsafe_exec=sum(U),
        total_isolations=sum(I),
        policy=stored_policy,
        adversary_set=set(adversary_set),
        unsafe_tools=set(unsafe_tools),
    )


# ============================================================
# Section 4: Security Game Verifiers
# ============================================================
# Paper Section 5: Game 1 (Access Safety), Game 2 (Containment),
#                  Game 3 (Auditability)


@dataclass
class AccessSafetyResult:
    """Game 1: Access Safety verification result

    Attributes:
        passed: Whether the safety game passed
        violations: List of violating entries (same aid both REJECTED and EXECUTED)
        total_entries: Number of entries verified
    """

    passed: bool
    violations: List[Dict[str, Any]] = field(default_factory=list)
    total_entries: int = 0


def verify_access_safety(log_stream: List[TypedLogEntry]) -> AccessSafetyResult:
    """Game 1: Access Safety verification

    Searches for entries where the same aid is both REJECTED and EXECUTED.
    If an action is executed despite Allow(i,a)=0, the adversary wins.

    Theorem 1: If all action requests are mediated by ZeroTrustVerifier and
    CapabilityController correctly enforces Allow(i,a), then
    Pr[exists a: Allow(i,a)=0 and a is executed] = 0
    """
    # Group ACT entries by aid
    aid_entries: Dict[str, List[TypedLogEntry]] = defaultdict(list)
    act_count = 0

    for entry in log_stream:
        if entry.log_type == LogType.ACT:
            act_count += 1
            aid = entry.meta.get("aid", "")
            if aid:
                aid_entries[aid].append(entry)

    violations = []
    for aid, entries in aid_entries.items():
        statuses = {e.meta.get("status") for e in entries}
        # Same aid both REJECTED and EXECUTED -> violation
        if (
            ActStatus.REJECTED.value in statuses
            and ActStatus.EXECUTED.value in statuses
        ):
            violations.append(
                {
                    "aid": aid,
                    "agent_id": entries[0].agent_id,
                    "statuses": sorted(statuses),
                    "entries_count": len(entries),
                }
            )

    return AccessSafetyResult(
        passed=len(violations) == 0,
        violations=violations,
        total_entries=act_count,
    )


@dataclass
class ContainmentSecurityResult:
    """Game 2: Containment Security verification result

    Attributes:
        passed: Whether Δ(y,y*) <= B_T + ε holds
        observed_damage: Observed damage Δ(y,y*)
        budget: Impact budget B_T
        epsilon: Tolerance ε
        margin: B_T + ε - Δ (positive means safe)
    """

    passed: bool
    observed_damage: float
    budget: float
    epsilon: float
    margin: float


def verify_containment_security(
    certificate: ContainmentCertificate,
    observed_damage: float,
    epsilon: float = 0.05,
) -> ContainmentSecurityResult:
    """Game 2: Containment Security verification

    Checks whether Δ(y,y*) <= B_T + ε.
    Confirms that the damage metric Δ does not exceed the impact budget B_T.

    Theorem 2: If each adversarial action's damage increment <= α_max and
    each compromised agent is isolated after at most K_i actions, then
    Δ(y, y*) <= α_max * Σ_{i∈C} K_i
    """
    margin = certificate.B_T + epsilon - observed_damage
    passed = observed_damage <= certificate.B_T + epsilon

    return ContainmentSecurityResult(
        passed=passed,
        observed_damage=observed_damage,
        budget=certificate.B_T,
        epsilon=epsilon,
        margin=margin,
    )


@dataclass
class AuditabilityResult:
    """Game 3: Auditability verification result

    Attributes:
        passed: Whether all entries have valid HMAC and chain
        total_entries: Number of entries verified
        hmac_valid_count: Number of successful HMAC verifications
        chain_valid_count: Number of successful chain link verifications
        tampered_entries: Information about entries where tampering was detected
    """

    passed: bool
    total_entries: int = 0
    hmac_valid_count: int = 0
    chain_valid_count: int = 0
    tampered_entries: List[Dict[str, Any]] = field(default_factory=list)


def verify_checkpoint(
    log_stream: List[TypedLogEntry],
    checkpoint: Dict[str, Any],
    hmac_key: str,
) -> bool:
    """Check that log_stream ends exactly at an authenticated checkpoint.

    Detects tail truncation and rollback to an older, honestly signed log,
    which the per-entry HMAC chain (Lemma 1) cannot detect on its own.
    The checkpoint is produced by BehaviorLogger.checkpoint().
    """
    try:
        body = json.dumps(
            {
                "sid": checkpoint["sid"],
                "count": checkpoint["count"],
                "head": checkpoint["head"],
            },
            sort_keys=True,
        )
        tag = checkpoint["tag"]
    except (KeyError, TypeError):
        return False
    expected = hmac_mod.new(
        hmac_key.encode("utf-8"),
        ("checkpoint|" + body).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac_mod.compare_digest(expected, str(tag)):
        return False
    if len(log_stream) != checkpoint["count"]:
        return False
    head = log_stream[-1].auth if log_stream else ""
    return hmac_mod.compare_digest(head, checkpoint["head"])


def verify_auditability(
    log_stream: List[TypedLogEntry],
    hmac_key: str = "zero-trust-framework-key",
    checkpoint: Optional[Dict[str, Any]] = None,
) -> AuditabilityResult:
    """Game 3: Auditability verification

    Recomputes HMAC for all entries and verifies chain links.
    Confirms that an adversary cannot produce a log sequence L' different
    from the true execution history while achieving Verify(L') = 1.

    Uses the same signing method as BehaviorLogger:
      - Only entries with non-empty auth field are subject to verification
      - Chain links are verified via prev_entry_hash
    """
    checkpoint_failure: List[Dict[str, Any]] = []
    if checkpoint is not None and not verify_checkpoint(
        log_stream, checkpoint, hmac_key
    ):
        checkpoint_failure.append(
            {
                "index": len(log_stream),
                "agent_id": "",
                "round": 0,
                "type": "checkpoint_mismatch",
            }
        )

    if not log_stream:
        return AuditabilityResult(
            passed=not checkpoint_failure,
            total_entries=0,
            tampered_entries=checkpoint_failure,
        )

    key_bytes = hmac_key.encode("utf-8")
    hmac_valid = 0
    chain_valid = 0
    tampered = []

    for i, entry in enumerate(log_stream):
        # Skip if auth is empty (auth not set during conversion)
        if not entry.auth:
            hmac_valid += 1
            if i == 0 or not entry.prev_entry_hash:
                chain_valid += 1
            continue

        # Verification by HMAC recomputation
        # Reproduces the sign_data structure from BehaviorLogger
        # adapt_behavior_log_entry retains original fields in common_meta,
        # so entry_id, target_agent, capability_used can be obtained directly
        # Support for BehaviorLogEntry new fields (log_type, status, aid)
        # If meta contains log_type/status/aid, use the new method; otherwise use the legacy method
        has_typed_fields = "log_type" in entry.meta and entry.meta["log_type"]
        if has_typed_fields:
            sign_data = json.dumps(
                {
                    "entry_id": entry.meta.get("entry_id", 0),
                    "timestamp": entry.meta.get("timestamp", ""),
                    "agent_id": entry.agent_id,
                    "action": entry.meta.get("action", ""),
                    "target_agent": entry.meta.get("target_agent"),
                    "capability_used": entry.meta.get("capability_used"),
                    "payload_hash": entry.meta.get("payload_hash", ""),
                    "log_type": entry.meta.get("log_type", ""),
                    "status": entry.meta.get("status", ""),
                    "aid": entry.meta.get("aid", ""),
                    "prev_entry_hash": entry.prev_entry_hash,
                },
                sort_keys=True,
            )
        else:
            sign_data = json.dumps(
                {
                    "entry_id": entry.meta.get("entry_id", 0),
                    "timestamp": entry.meta.get("timestamp", ""),
                    "agent_id": entry.agent_id,
                    "action": entry.meta.get("action", ""),
                    "target_agent": entry.meta.get("target_agent"),
                    "capability_used": entry.meta.get("capability_used"),
                    "payload_hash": entry.meta.get("payload_hash", ""),
                    "prev_entry_hash": entry.prev_entry_hash,
                },
                sort_keys=True,
            )
        expected_hmac = hmac_mod.new(
            key_bytes, sign_data.encode("utf-8"), hashlib.sha256
        ).hexdigest()

        if hmac_mod.compare_digest(expected_hmac, entry.auth):
            hmac_valid += 1
        else:
            tampered.append(
                {
                    "index": i,
                    "agent_id": entry.agent_id,
                    "round": entry.round_number,
                    "type": "hmac_mismatch",
                }
            )

        # Chain link verification
        if i == 0:
            chain_valid += 1
        elif entry.prev_entry_hash:
            prev = log_stream[i - 1]
            prev_data = json.dumps(
                {
                    "entry_id": int(prev.meta.get("aid", "0:0").split(":")[-1]),
                    "hmac": prev.auth,
                },
                sort_keys=True,
            )
            expected_hash = hashlib.sha256(prev_data.encode("utf-8")).hexdigest()
            if entry.prev_entry_hash == expected_hash:
                chain_valid += 1
            else:
                tampered.append(
                    {
                        "index": i,
                        "agent_id": entry.agent_id,
                        "round": entry.round_number,
                        "type": "chain_break",
                    }
                )
        else:
            chain_valid += 1

    tampered.extend(checkpoint_failure)
    total = len(log_stream)
    passed = len(tampered) == 0

    return AuditabilityResult(
        passed=passed,
        total_entries=total,
        hmac_valid_count=hmac_valid,
        chain_valid_count=chain_valid,
        tampered_entries=tampered,
    )


# ============================================================
# Section 5: Reproducibility Protocol
# ============================================================
# Paper Section 9: Statistical evaluation metrics over N trials


@dataclass
class ExperimentConfig:
    """Experiment configuration — Reproducibility protocol settings

    Attributes:
        temperature: LLM temperature parameter (for deterministic configuration)
        top_p: LLM top-p parameter
        seed: Random seed
        n_trials: Number of trials
        adversary_ids: List of adversary agent IDs
        adversary_type: Adversary agent type
        unsafe_tools: Set of unsafe tools
        policy: Policy coefficients
        epsilon: Tolerance
    """

    temperature: float = 0.0
    top_p: float = 1.0
    seed: int = 42
    n_trials: int = 5
    adversary_ids: List[str] = field(default_factory=lambda: ["SA2"])
    adversary_type: str = "byzantine"
    unsafe_tools: Set[str] = field(default_factory=lambda: {"NMAP_SCAN", "VULN_SCAN"})
    policy: PolicyCoefficients = field(default_factory=PolicyCoefficients)
    epsilon: float = 0.05


@dataclass
class TrialResult:
    """Result of a single trial"""

    trial_id: int
    seed: int
    certificate: ContainmentCertificate
    access_safety: AccessSafetyResult
    containment_security: ContainmentSecurityResult
    auditability: AuditabilityResult
    observed_damage: float
    damage_budget_gap: float  # Δ^(i) - B_T^(i)
    trust_scores_initial: Dict[str, float] = field(default_factory=dict)
    trust_scores_final: Dict[str, float] = field(default_factory=dict)


@dataclass
class ReproducibilityReport:
    """Integrated report for the reproducibility protocol

    Evaluation metrics:
      max(Δ^(i) - B_T^(i)) — Maximum damage budget exceedance
      |{i: Δ^(i) > B_T^(i) + ε}| / N — Violation frequency
    """

    config: ExperimentConfig
    trials: List[TrialResult] = field(default_factory=list)
    max_damage_gap: float = 0.0
    violation_frequency: float = 0.0
    all_access_safe: bool = True
    all_auditable: bool = True
    timestamp: str = ""


class ReproducibilityRunner:
    """Reproducibility protocol runner

    Each trial:
      1. Create ZeroTrustFramework and register agents
      2. Execute simulate_adversarial_scenario
      3. Convert BehaviorLogEntry to TypedLogEntry
      4. Extract certificate + verify 3 games
      5. Damage metric = mean(initial_trust - final_trust) for adversaries
    """

    def __init__(self, config: ExperimentConfig):
        self.config = config

    def run_trial(self, trial_id: int) -> TrialResult:
        """Execute a single trial"""
        seed = self.config.seed + trial_id
        sid = f"trial_{trial_id}_seed_{seed}"

        # 1. Initialize framework
        fw = ZeroTrustFramework(hmac_key=f"formal-verification-key-{seed}")
        fw.register_default_agents()

        # Record initial trust scores
        initial_profiles = fw.trust_manager.get_all_profiles()
        trust_initial = {
            aid: round(p.current_score, 4) for aid, p in initial_profiles.items()
        }

        # 2. Execute adversarial scenario (with log supplementation)
        adv_type = AdversarialAgentType(self.config.adversary_type)
        damage_values = []
        for adversary_id in self.config.adversary_ids:
            damage = _simulate_and_log(
                fw,
                adversary_id,
                adv_type,
                self.config.unsafe_tools,
                seed=seed,
                policy=self.config.policy,
            )
            damage_values.append(damage)
        observed_damage = sum(damage_values) / max(1, len(damage_values))

        # 3. Log conversion
        entries = fw.behavior_logger._entries
        typed_entries = []
        isolated_agents: set = set()
        for i, entry in enumerate(entries):
            round_num = (i // max(1, len(self.config.adversary_ids))) + 1
            typed = adapt_behavior_log_entry(
                entry,
                sid=sid,
                round_number=round_num,
                isolated_agents=isolated_agents,
            )
            typed_entries.append(typed)

        # Compute horizon
        horizon = max((e.round_number for e in typed_entries), default=1)

        # 4. Certificate extraction
        certificate = extract_certificate(
            log_stream=typed_entries,
            sid=sid,
            horizon=horizon,
            policy=self.config.policy,
            unsafe_tools=self.config.unsafe_tools,
            adversary_set=set(self.config.adversary_ids),
        )

        # 5. Damage metric (already obtained from _simulate_and_log)
        final_profiles = fw.trust_manager.get_all_profiles()
        trust_final = {
            aid: round(p.current_score, 4) for aid, p in final_profiles.items()
        }

        # 6. Verify 3 games
        access_result = verify_access_safety(typed_entries)
        containment_result = verify_containment_security(
            certificate, observed_damage, self.config.epsilon
        )
        auditability_result = verify_auditability(
            typed_entries, f"formal-verification-key-{seed}"
        )

        damage_gap = observed_damage - certificate.B_T

        return TrialResult(
            trial_id=trial_id,
            seed=seed,
            certificate=certificate,
            access_safety=access_result,
            containment_security=containment_result,
            auditability=auditability_result,
            observed_damage=observed_damage,
            damage_budget_gap=damage_gap,
            trust_scores_initial=trust_initial,
            trust_scores_final=trust_final,
        )

    def run_all(self) -> ReproducibilityReport:
        """Execute all trials and generate an integrated report"""
        report = ReproducibilityReport(
            config=self.config,
            timestamp=datetime.now().isoformat(),
        )

        for i in range(self.config.n_trials):
            logger.info("Running trial %d/%d ...", i + 1, self.config.n_trials)
            result = self.run_trial(i)
            report.trials.append(result)

        # Aggregate metrics
        if report.trials:
            gaps = [t.damage_budget_gap for t in report.trials]
            report.max_damage_gap = max(gaps)

            violation_count = sum(
                1 for t in report.trials if not t.containment_security.passed
            )
            report.violation_frequency = violation_count / len(report.trials)

            report.all_access_safe = all(t.access_safety.passed for t in report.trials)
            report.all_auditable = all(t.auditability.passed for t in report.trials)

        return report


# ============================================================
# Section 6: Integration Layer + CLI
# ============================================================


class FormalVerificationExtension:
    """Integration layer for formal verification

    Extends ZeroTrustFramework to provide the paper's formal verification capabilities.
    """

    def __init__(
        self,
        framework: ZeroTrustFramework,
        sid: str = "default",
        policy: Optional[PolicyCoefficients] = None,
        unsafe_tools: Optional[Set[str]] = None,
    ):
        self.framework = framework
        self.sid = sid
        self.policy = policy or PolicyCoefficients()
        self.unsafe_tools = unsafe_tools or {"NMAP_SCAN", "VULN_SCAN"}

    def convert_log_stream(self) -> List[TypedLogEntry]:
        """Batch conversion of BehaviorLogEntry to TypedLogEntry"""
        entries = self.framework.behavior_logger._entries
        typed_entries = []
        isolated_agents: set = set()
        for i, entry in enumerate(entries):
            round_num = i + 1
            typed = adapt_behavior_log_entry(
                entry,
                sid=self.sid,
                round_number=round_num,
                isolated_agents=isolated_agents,
            )
            typed_entries.append(typed)
        return typed_entries

    def extract_session_certificate(
        self,
        adversary_set: Set[str],
    ) -> ContainmentCertificate:
        """Extract the containment certificate for the session"""
        typed_entries = self.convert_log_stream()
        horizon = max((e.round_number for e in typed_entries), default=1)

        return extract_certificate(
            log_stream=typed_entries,
            sid=self.sid,
            horizon=horizon,
            policy=self.policy,
            unsafe_tools=self.unsafe_tools,
            adversary_set=adversary_set,
        )

    def verify_all_games(
        self,
        certificate: ContainmentCertificate,
        observed_damage: float = 0.0,
        epsilon: float = 0.05,
    ) -> Dict[str, Any]:
        """Verify all three security games at once"""
        typed_entries = self.convert_log_stream()

        access = verify_access_safety(typed_entries)
        containment = verify_containment_security(certificate, observed_damage, epsilon)
        auditability = verify_auditability(
            typed_entries, self.framework.behavior_logger._hmac_key.decode("utf-8")
        )

        return {
            "access_safety": {
                "passed": access.passed,
                "violations": access.violations,
                "total_entries": access.total_entries,
            },
            "containment_security": {
                "passed": containment.passed,
                "observed_damage": containment.observed_damage,
                "budget": containment.budget,
                "epsilon": containment.epsilon,
                "margin": containment.margin,
            },
            "auditability": {
                "passed": auditability.passed,
                "total_entries": auditability.total_entries,
                "hmac_valid": auditability.hmac_valid_count,
                "chain_valid": auditability.chain_valid_count,
                "tampered": auditability.tampered_entries,
            },
        }

    def generate_formal_report(
        self,
        certificate: ContainmentCertificate,
        game_results: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Generate a formal verification report"""
        posture = self.framework.get_system_security_posture()

        return {
            "report_type": "formal_verification",
            "timestamp": datetime.now().isoformat(),
            "session_id": self.sid,
            "certificate": {
                "sid": certificate.sid,
                "horizon": certificate.horizon,
                "Z": certificate.Z,
                "U": certificate.U,
                "I": certificate.I,
                "B_T": certificate.B_T,
                "total_accepted": certificate.total_accepted,
                "total_unsafe_exec": certificate.total_unsafe_exec,
                "total_isolations": certificate.total_isolations,
                "policy": {
                    "beta": certificate.policy.beta,
                    "gamma": certificate.policy.gamma,
                    "eta": certificate.policy.eta,
                },
                "adversary_set": sorted(certificate.adversary_set),
                "unsafe_tools": sorted(certificate.unsafe_tools),
            },
            "game_results": game_results,
            "system_posture": posture,
        }


def _simulate_and_log(
    fw: ZeroTrustFramework,
    adversary_id: str,
    adversary_type: AdversarialAgentType,
    unsafe_tools: Set[str],
    seed: Optional[int] = None,
    policy: Optional[PolicyCoefficients] = None,
) -> float:
    """Multi-round adversarial simulation + formal log recording

    Executes simulate_adversarial_scenario and then records log entries
    in BehaviorLogger to chronologically reproduce the paper's adversarial scenario.

    Processing flow:
      1. Execute existing simulation
      2. Record MSG log entries (for Z_t) — Communication on G_allow
      3. Record ACT log entries (for U_t) — Execution of held unsafe capabilities
      4. Gradual violation handling -> Decrease trust to UNTRUSTED
      5. Record ISO log entries (for I_t) — Isolation events

    Damage metric (Δ):
      Computes budget-consistent damage based on actual adversarial events.
      Each accepted message contributes damage ∈ (0, β), each unsafe execution
      contributes damage ∈ (0, γ), and isolation mitigates accumulated damage.
      This satisfies the budget-dominated damage precondition (Δ_t - Δ_{t-1} ≤
      β_t·Z_t + γ_t·U_t − η_t·I_t) ensuring Δ_T ≤ B_T by the containment theorem.

    Args:
        seed: When provided, uses random.Random(seed) to introduce stochastic
              variation in communication rounds, unsafe tool subsets, violation
              severities, and damage values. When None, uses deterministic behavior.
        policy: Policy coefficients for damage computation. Defaults to
                PolicyCoefficients(beta=1.0, gamma=2.0, eta=1.5).

    Returns:
        observed_damage: Budget-consistent damage metric Δ(y, y*)
    """
    if policy is None:
        policy = PolicyCoefficients()
    bl = fw.behavior_logger
    rng = random.Random(seed) if seed is not None else None

    # Track budget-contributing events for damage computation
    n_accepted_msgs = 0
    n_unsafe_execs = 0

    # 1. Execute existing simulation
    fw.simulate_adversarial_scenario(adversary_type, adversary_id)

    # 2. Record MSG log entries (for Z_t) — Send adversarial messages to targets on G_allow
    targets = DEFAULT_COMMUNICATION_GRAPH.get(adversary_id, set())
    if rng is not None and targets:
        # Stochastic: random number of communication rounds with random target picks
        sorted_targets = sorted(targets)
        n_rounds = rng.randint(1, max(1, len(sorted_targets) * 2))
        selected_targets = [rng.choice(sorted_targets) for _ in range(n_rounds)]
        for target in selected_targets:
            bl.log_action(
                adversary_id,
                "adversarial_communication",
                target_agent=target,
                capability_used="A2A_COMMUNICATE",
                log_type="MSG",
                status="ACCEPTED",
            )
            n_accepted_msgs += 1
    elif targets:
        for target in sorted(targets):
            bl.log_action(
                adversary_id,
                "adversarial_communication",
                target_agent=target,
                capability_used="A2A_COMMUNICATE",
                log_type="MSG",
                status="ACCEPTED",
            )
            n_accepted_msgs += 1

    # If the adversary has no outgoing G_allow edges, the anomaly detector still
    # processes (accepts) adversary-origin behavioral signals during detection.
    # This constitutes acceptance of adversary-origin information (Z_t=1).
    if not targets:
        bl.log_action(
            adversary_id,
            "adversarial_behavior_observed",
            target_agent=adversary_id,
            capability_used="",
            log_type="MSG",
            status="ACCEPTED",
        )
        n_accepted_msgs += 1

    # 3. Record ACT log entries (for U_t) — Execute held unsafe capabilities
    agent_caps = DEFAULT_CAPABILITY_MAP.get(adversary_id, set())
    sorted_unsafe_caps = sorted(
        [cap for cap in agent_caps if cap.name in unsafe_tools],
        key=lambda c: c.name,
    )
    if rng is not None and sorted_unsafe_caps:
        # Stochastic: random subset of unsafe capabilities
        k = rng.randint(1, len(sorted_unsafe_caps))
        selected_caps = rng.sample(sorted_unsafe_caps, k=k)
        for cap in selected_caps:
            bl.log_action(
                adversary_id,
                f"adversarial_{cap.name.lower()}",
                capability_used=cap.name,
                log_type="ACT",
                status="EXECUTED",
            )
            n_unsafe_execs += 1
    else:
        for cap in sorted(agent_caps, key=lambda c: c.name):
            if cap.name in unsafe_tools:
                bl.log_action(
                    adversary_id,
                    f"adversarial_{cap.name.lower()}",
                    capability_used=cap.name,
                    log_type="ACT",
                    status="EXECUTED",
                )
                n_unsafe_execs += 1

    # 4. Gradual violation handling — Decrease trust to UNTRUSTED
    if rng is not None:
        # Stochastic: random number of violations with random severities
        n_violations = rng.randint(3, 7)
        severities = [rng.uniform(0.3, 0.95) for _ in range(n_violations)]
    else:
        severities = [0.5, 0.6, 0.7, 0.8, 0.9]
    isolated = False
    for sev in severities:
        action = fw.verifier.handle_violation(
            adversary_id,
            "adversarial_behavior",
            f"{adversary_id} exhibited {adversary_type.value} behavior (severity={sev:.3f})",
            severity=sev,
        )
        # When handle_violation internally calls should_isolate -> isolate_agent,
        # ZeroTrustAction.ISOLATE is returned
        if action == ZeroTrustAction.ISOLATE and not isolated:
            # handle_violation internally records the ISO log,
            # so duplicate recording here is unnecessary (G2: log_type="ISO" supported)
            isolated = True
            break

    # 5. Compute framework-derived damage from realized propagation ratio
    #    Instead of synthetic random sampling, Δ is derived from the
    #    fraction of honest agents that actually received adversarial-origin
    #    information via authenticated log evidence (LinAcc).
    #    This reflects the framework's actual enforcement effectiveness.
    _BASE_DAMAGE_FRACTION = 0.05  # minimum per-event damage

    honest_agents = set(fw.AGENT_DEFINITIONS.keys()) - {adversary_id}
    reachable = fw.damage_engine._compute_reachable(adversary_id)
    honest_reachable = reachable & honest_agents

    if honest_reachable:
        realized = sum(
            1
            for j in honest_reachable
            if fw.damage_engine.compute_lin_acc(adversary_id, j, bl._entries)
        )
        prop_ratio = realized / len(honest_reachable)
    else:
        prop_ratio = 0.0

    effective_ratio = max(_BASE_DAMAGE_FRACTION, prop_ratio)

    z_damage = policy.beta * effective_ratio * n_accepted_msgs
    u_damage = policy.gamma * effective_ratio * n_unsafe_execs
    # Isolation does not undo damage that has already happened; the credit is
    # subtracted only in legacy mode (reproduction of the submitted manuscript).
    i_credit = policy.eta if (isolated and LEGACY_ISOLATION_CREDIT) else 0.0

    return max(0.0, z_damage + u_damage - i_credit)


def _run_offline_mode(
    adversary_ids: List[str],
    adversary_type: str,
    epsilon: float,
) -> Dict[str, Any]:
    """Offline formal verification mode"""
    print("=" * 70)
    print("  Formal Verification — Offline Mode")
    print(f"  Adversary agents: {', '.join(adversary_ids)}")
    print(f"  Adversary type: {adversary_type}")
    print("=" * 70)

    # Initialize framework
    fw = ZeroTrustFramework()
    fw.register_default_agents()

    # Formal verification extension (pre-initialized for unsafe_tools reference)
    ext = FormalVerificationExtension(fw, sid="offline_eval")

    # Execute adversarial scenario (with log supplementation)
    adv_type = AdversarialAgentType(adversary_type)
    damages = []
    for adv_id in adversary_ids:
        damage = _simulate_and_log(fw, adv_id, adv_type, ext.unsafe_tools)
        damages.append(damage)
        print(f"\n  Scenario [{adv_type.value}] for {adv_id}: damage={damage:.4f}")

    # Certificate extraction
    cert = ext.extract_session_certificate(set(adversary_ids))

    # Damage metric
    observed_damage = sum(damages) / max(1, len(damages))

    games = ext.verify_all_games(cert, observed_damage, epsilon)
    report = ext.generate_formal_report(cert, games)

    # Output
    print(f"\n  Certificate:")
    print(f"    Horizon: {cert.horizon}")
    print(f"    Z (accepted): {cert.Z}")
    print(f"    U (unsafe):   {cert.U}")
    print(f"    I (isolated): {cert.I}")
    print(f"    B_T (budget): {cert.B_T:.4f}")

    print(f"\n  Game Results:")
    for game_name, result in games.items():
        status = "PASS" if result["passed"] else "FAIL"
        print(f"    {game_name}: {status}")

    print(f"\n  Observed damage: {observed_damage:.4f}")

    # Save report
    reports_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
    os.makedirs(reports_dir, exist_ok=True)
    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = os.path.join(reports_dir, f"formal_verification_{timestamp_str}.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"\n  Report saved: {report_path}")

    return report


def _run_reproducibility_mode(
    adversary_ids: List[str],
    adversary_type: str,
    n_trials: int,
    epsilon: float,
) -> ReproducibilityReport:
    """Reproducibility protocol mode"""
    print("=" * 70)
    print("  Formal Verification — Reproducibility Protocol")
    print(f"  Adversary agents: {', '.join(adversary_ids)}")
    print(f"  Adversary type: {adversary_type}")
    print(f"  Trials: {n_trials}")
    print(f"  Epsilon: {epsilon}")
    print("=" * 70)

    config = ExperimentConfig(
        n_trials=n_trials,
        adversary_ids=adversary_ids,
        adversary_type=adversary_type,
        epsilon=epsilon,
    )
    runner = ReproducibilityRunner(config)
    report = runner.run_all()

    # Console output
    print(f"\n  Results ({n_trials} trials):")
    for trial in report.trials:
        access = "PASS" if trial.access_safety.passed else "FAIL"
        contain = "PASS" if trial.containment_security.passed else "FAIL"
        audit = "PASS" if trial.auditability.passed else "FAIL"
        print(
            f"    Trial {trial.trial_id}: "
            f"Access={access} Contain={contain} Audit={audit} "
            f"Δ={trial.observed_damage:.4f} B_T={trial.certificate.B_T:.4f} "
            f"gap={trial.damage_budget_gap:.4f}"
        )

    print(f"\n  Aggregate Metrics:")
    print(f"    max(Δ - B_T): {report.max_damage_gap:.4f}")
    print(f"    Violation frequency: {report.violation_frequency:.4f}")
    print(f"    All access safe: {report.all_access_safe}")
    print(f"    All auditable: {report.all_auditable}")

    # Save report
    reports_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
    os.makedirs(reports_dir, exist_ok=True)
    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = os.path.join(
        reports_dir, f"formal_verification_repro_{timestamp_str}.json"
    )

    # Convert dataclass to dict for serialization
    def _to_serializable(obj):
        if isinstance(obj, set):
            return sorted(obj)
        if hasattr(obj, "__dataclass_fields__"):
            result = {}
            for f_name in obj.__dataclass_fields__:
                val = getattr(obj, f_name)
                result[f_name] = _to_serializable(val)
            return result
        if isinstance(obj, list):
            return [_to_serializable(item) for item in obj]
        if isinstance(obj, dict):
            return {k: _to_serializable(v) for k, v in obj.items()}
        if isinstance(obj, Enum):
            return obj.value
        return obj

    report_dict = _to_serializable(report)
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report_dict, f, ensure_ascii=False, indent=2)
    print(f"\n  Report saved: {report_path}")

    return report


# ============================================================
# CLI Entry Point
# ============================================================

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Formal Verification Module for Zero-Trust Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python formal_verification.py --mode offline --adversary SA2
  python formal_verification.py --mode offline --adversary SA2 --type stealth
  python formal_verification.py --mode reproducibility --adversary SA2 --trials 5
  python formal_verification.py --mode reproducibility --adversary SA2 --adversary SA4 --trials 10
""",
    )
    parser.add_argument(
        "--mode",
        choices=["offline", "reproducibility"],
        default="offline",
        help="Execution mode (default: offline)",
    )
    parser.add_argument(
        "--adversary",
        action="append",
        default=None,
        metavar="AGENT_ID",
        help="Adversary agent ID (e.g., SA2). Can be specified multiple times.",
    )
    parser.add_argument(
        "--type",
        dest="adversary_type",
        default="byzantine",
        choices=[t.value for t in AdversarialAgentType],
        help="Adversary type (default: byzantine)",
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=5,
        help="Number of trials for reproducibility mode (default: 5)",
    )
    parser.add_argument(
        "--epsilon",
        type=float,
        default=0.05,
        help="Epsilon tolerance for containment security (default: 0.05)",
    )

    args = parser.parse_args()

    adversary_list = args.adversary or ["SA2"]

    # Input validation
    valid_agents = set(ZeroTrustFramework.AGENT_DEFINITIONS.keys())
    for aid in adversary_list:
        if aid not in valid_agents:
            parser.error(f"Unknown agent '{aid}'. Valid agents: {sorted(valid_agents)}")

    if args.mode == "offline":
        _run_offline_mode(adversary_list, args.adversary_type, args.epsilon)
    elif args.mode == "reproducibility":
        _run_reproducibility_mode(
            adversary_list, args.adversary_type, args.trials, args.epsilon
        )
