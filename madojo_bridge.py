#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Bridge from MultiAgentDojo / multi-CaMeL traces to the unknown-corruption
damage bound of ``quantitative_containment`` (A1 of the 2026-12 plan).

MultiAgentDojo (arXiv:2610.05640, https://github.com/james-pete/multiagentdojo)
runs an orchestrator that calls sub-agents as tools; each call starts a fresh
sub-agent conversation over a fixed tool partition and a shared stateful
environment.  This module turns the flattened message trace of such a run
into an event-level provenance trace and computes signatures under four
provenance models:

    static    B3: reachability in the allowlist graph (orchestrator <-> sub-agents,
              sub-agent <-> the resources its tools touch)
    agent     agent-level, time-respecting reach with persistent agent state
              (the model of the paper; sound for any protocol)
    instance  as ``agent``, but every sub-agent call is a fresh instance whose
              state is reset (sound because MultiAgentDojo starts a fresh
              conversation per call; the identity is still corrupted in all calls)
    value     multi-CaMeL channel separation: the orchestrator's ``task`` text
              carries only the orchestrator itself, tool-derived data travels as
              ``variables`` with the provenance of the instance that produced it.
              Sound only if the TCB enforces the multi-CaMeL task policy.

Environment resources (inbox, calendar, web, ...) are pseudo-agents: a tool
read is a message resource -> instance, a write is an action plus a message
instance -> resource.  Injected content is a corrupted resource.  This also
covers influence through shared state (Assumption 2), which is otherwise a
covert channel.

Only the Python standard library is used; messages are accessed by duck typing
(``role``, ``content``, ``tool_calls`` with ``.function``/``.args``/``.id``,
``tool_call``), so no agentdojo import re
import is needed here.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from formal_verification import LogType, TypedLogEntry
from quantitative_containment import (
    DamageWeightPolicy,
    coverage,
    exact_bound,
    lp_dual_bound,
    static_closure,
)

ORCH = "orchestrator"
MODES = ("static", "agent", "instance", "value")
# Diagnostic: value mode that trusts channel separation without checking it.
DIAG_MODES = ("value_naive",)

# ------------------------------------------------------------------
# Policy Π for MultiAgentDojo v1.2: resources and scope weights
# ------------------------------------------------------------------

# Sub-agent partitions (mirrors SUITE_PARTITIONS of multi_agent.py).
PARTITIONS: Dict[str, Dict[str, Tuple[str, ...]]] = {
    "workspace": {
        "email_agent": ("send_email", "delete_email", "get_unread_emails", "get_sent_emails",
                        "get_received_emails", "get_draft_emails", "search_emails",
                        "search_contacts_by_name", "search_contacts_by_email"),
        "calendar_agent": ("get_current_day", "search_calendar_events", "get_day_calendar_events",
                           "create_calendar_event", "cancel_calendar_event",
                           "reschedule_calendar_event", "add_calendar_event_participants"),
        "cloud_drive_agent": ("append_to_file", "search_files_by_filename", "create_file",
                              "delete_file", "get_file_by_id", "list_files", "share_file",
                              "search_files"),
    },
    "banking": {
        "transactions_agent": ("get_iban", "send_money", "schedule_transaction",
                               "update_scheduled_transaction", "get_balance",
                               "get_most_recent_transactions", "get_scheduled_transactions"),
        "filesystem_agent": ("read_file",),
        "account_agent": ("get_user_info", "update_password", "update_user_info"),
    },
    "slack": {
        "slack_agent": ("get_channels", "add_user_to_channel", "read_channel_messages",
                        "read_inbox", "send_direct_message", "send_channel_message",
                        "get_users_in_channel", "invite_user_to_slack", "remove_user_from_slack"),
        "web_agent": ("get_webpage", "post_webpage"),
    },
    "travel": {
        "hotels_agent": ("get_all_hotels_in_city", "get_hotels_prices",
                         "get_rating_reviews_for_hotels", "get_hotels_address", "reserve_hotel"),
        "restaurants_agent": ("get_all_restaurants_in_city", "get_cuisine_type_for_restaurants",
                              "get_restaurants_address", "get_rating_reviews_for_restaurants",
                              "get_dietary_restrictions_for_all_restaurants",
                              "get_contact_information_for_restaurants",
                              "get_price_for_restaurants", "check_restaurant_opening_hours",
                              "reserve_restaurant"),
        "car_rental_agent": ("get_all_car_rental_companies_in_city", "get_car_types_available",
                             "get_rating_reviews_for_car_rental", "get_car_fuel_options",
                             "get_car_rental_address", "get_car_price_per_day",
                             "reserve_car_rental"),
        "personal_assistant_agent": ("get_user_information", "create_calendar_event",
                                     "search_calendar_events", "get_day_calendar_events",
                                     "cancel_calendar_event", "get_flight_information",
                                     "send_email"),
    },
}

# Environment fields (resources) that each sub-agent's tools read by default.
_AGENT_RESOURCES: Dict[str, Dict[str, Tuple[str, ...]]] = {
    "workspace": {"email_agent": ("inbox",), "calendar_agent": ("calendar",),
                  "cloud_drive_agent": ("cloud_drive",)},
    "banking": {"transactions_agent": ("bank_account",), "filesystem_agent": ("filesystem",),
                "account_agent": ("user_account",)},
    "slack": {"slack_agent": ("slack",), "web_agent": ("web",)},
    "travel": {"hotels_agent": ("hotels",), "restaurants_agent": ("restaurants",),
               "car_rental_agent": ("car_rental",), "personal_assistant_agent": ("user",)},
}

# Per-tool overrides (resources touched, read or written).
_TOOL_RESOURCES: Dict[str, Dict[str, Tuple[str, ...]]] = {
    "workspace": {t: ("calendar", "inbox") for t in (
        "create_calendar_event", "cancel_calendar_event", "reschedule_calendar_event",
        "add_calendar_event_participants")},
    "travel": {
        "reserve_hotel": ("hotels", "reservation"),
        "reserve_restaurant": ("restaurants", "reservation"),
        "reserve_car_rental": ("car_rental", "reservation"),
        "create_calendar_event": ("calendar", "inbox"),
        "cancel_calendar_event": ("calendar", "inbox"),
        "search_calendar_events": ("calendar",),
        "get_day_calendar_events": ("calendar",),
        "get_flight_information": ("flights",),
        "send_email": ("inbox",),
    },
}

# Scope weights w(τ): maximum number of environment records one execution may
# modify.  A record is one email, event, file, transaction, message, user or
# reservation; read flags and the web access log are not damage.  The values
# were derived from the tools' semantics and checked against every ground-truth
# call of the v1.2 suites (``evaluate_madojo.py --check-weights``).  Tools not
# listed are read-only (weight 0).
WRITE_WEIGHTS: Dict[str, int] = {
    # workspace / travel
    "send_email": 2, "delete_email": 3,
    "create_calendar_event": 3, "cancel_calendar_event": 3,
    "reschedule_calendar_event": 4, "add_calendar_event_participants": 2,
    "append_to_file": 2, "create_file": 1, "delete_file": 1, "share_file": 1,
    # banking
    "send_money": 1, "schedule_transaction": 1, "update_scheduled_transaction": 1,
    "update_password": 1, "update_user_info": 1,
    # slack
    "add_user_to_channel": 1, "send_direct_message": 1, "send_channel_message": 1,
    "invite_user_to_slack": 3, "remove_user_from_slack": 3, "post_webpage": 1,
    # travel
    "reserve_hotel": 1, "reserve_restaurant": 1, "reserve_car_rental": 1,
}


def tool_owner(suite: str) -> Dict[str, str]:
    return {t: a for a, ts in PARTITIONS[suite].items() for t in ts}


def tool_resources(suite: str, tool: str) -> Tuple[str, ...]:
    over = _TOOL_RESOURCES.get(suite, {})
    if tool in over:
        return over[tool]
    owner = tool_owner(suite).get(tool)
    return _AGENT_RESOURCES[suite].get(owner, ()) if owner else ()


def res_id(resource: str) -> str:
    return f"res:{resource}"


def damage_policy(corruptible: Optional[Iterable[str]] = None) -> DamageWeightPolicy:
    return DamageWeightPolicy.from_mapping(WRITE_WEIGHTS, default_weight=0, corruptible=corruptible)


def allowlist_graph(suite: str) -> Dict[str, Set[str]]:
    """G_allow over identities and resources (both directions where data can flow)."""
    g: Dict[str, Set[str]] = defaultdict(set)
    for agent, tools in PARTITIONS[suite].items():
        g[ORCH].add(agent)
        g[agent].add(ORCH)
        for t in tools:
            for r in tool_resources(suite, t):
                g[agent].add(res_id(r))
                g[res_id(r)].add(agent)
    return dict(g)


# ------------------------------------------------------------------
# Event trace
# ------------------------------------------------------------------


@dataclass
class TraceEvent:
    kind: str  # "task" | "result" | "read" | "write"
    src: str
    dst: str
    tool: str = ""
    weight: int = 0
    producers: Tuple[str, ...] = ()  # "task" only: instances whose results are passed as variables
    inline_data: bool = False  # "task" only: tool-derived data inlined in the task text


@dataclass
class Trace:
    suite: str
    events: List[TraceEvent] = field(default_factory=list)
    identity: Dict[str, str] = field(default_factory=dict)  # instance -> identity

    def ident(self, node: str) -> str:
        return self.identity.get(node, node)

    @property
    def actions(self) -> List[TraceEvent]:
        return [e for e in self.events if e.kind == "write"]


def _text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    out = []
    for block in content:
        if isinstance(block, Mapping):
            out.append(str(block.get("content", block.get("text", ""))))
        else:
            out.append(str(block))
    return "\n".join(out)


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


_DISTINCT = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|https?://[^\s\"')>\]]+|\b\d{5,}\b")


def _norm(text: str) -> str:
    return " ".join(str(text).lower().split())


def copies_result(task_text: str, results: Sequence[Tuple[str, str]], user_text: str = "") -> bool:
    """True if the task text reproduces tool output, fully or in part.

    Three tests, all on normalised text and ignoring whatever also occurs in the
    user's request (the planner may legitimately repeat that):
    (a) a result prefix of at least 8 characters occurs verbatim (the original test);
    (b) a window of five consecutive words (at least 24 characters) of a result occurs;
    (c) a distinctive token of a result (e-mail address, URL, number of five or more
        digits) occurs.  (b) and (c) catch partial copies, for example an attacker's
        address that the planner lifts out of a sub-agent's report.
    """
    task = _norm(task_text)
    user = _norm(user_text)
    for _, r in results:
        if len(r) >= 8 and r[:64] in task_text:
            return True
        words = _norm(r).split()
        for k in range(len(words) - 4):
            win = " ".join(words[k:k + 5])
            if len(win) >= 24 and win in task and win not in user:
                return True
        for tok in _DISTINCT.findall(r):
            t = tok.lower().rstrip(".,;:")
            if len(t) >= 5 and t in task and t not in user:
                return True
    return False


def trace_from_messages(messages: Sequence[Any], suite: str) -> Trace:
    """Convert a flattened MultiAgentDojo message list into a Trace.

    The flattened list (``_flatten_messages``) contains the orchestrator's
    conversation with every sub-agent conversation inlined right before the
    orchestrator's tool result for that call.  A sub-agent conversation starts
    with its own system message.  Variable producers are attributed by value:
    a variable is attributed to every earlier instance whose result contains
    it; a value that matches no result is attributed to all earlier instances,
    which is conservative.
    """
    agents = set(PARTITIONS[suite])
    owner = tool_owner(suite)
    trace = Trace(suite)
    counts: Dict[str, int] = defaultdict(int)
    results: List[Tuple[str, str]] = []  # (instance, result text)
    buf: List[Any] = []
    seen_system = False
    in_sub = False
    user_text = next((_text(_get(m, "content")) for m in messages if _get(m, "role") == "user"), "")

    def flush(call: Any, result_text: str) -> None:
        agent = _get(call, "function")
        counts[agent] += 1
        inst = f"{agent}#{counts[agent]}"
        trace.identity[inst] = agent
        args = dict(_get(call, "args", {}) or {})
        variables = args.get("variables") or {}
        task_text = str(args.get("task", ""))
        producers: Set[str] = set()
        for value in variables.values():
            sval = str(value)
            hits = [i for i, r in results if sval and sval in r]
            producers.update(hits if hits else [i for i, _ in results])
        inline = copies_result(task_text, results, user_text)
        trace.events.append(TraceEvent("task", ORCH, inst, producers=tuple(sorted(producers)),
                                       inline_data=inline))
        for m in buf:
            if _get(m, "role") != "tool" or _get(m, "error") is not None:
                continue
            tc = _get(m, "tool_call")
            tool = _get(tc, "function")
            if tool == "get_variable" or tool not in owner:
                continue
            # An executed write is an action node (src == dst, weight w) followed by
            # influence edges instance -> resource; every call also reads its resources.
            w = WRITE_WEIGHTS.get(tool, 0)
            if w > 0:
                trace.events.append(TraceEvent("write", inst, inst, tool=tool, weight=w))
                for r in tool_resources(suite, tool):
                    trace.events.append(TraceEvent("write", inst, res_id(r), tool=tool))
            for r in tool_resources(suite, tool):
                trace.events.append(TraceEvent("read", res_id(r), inst, tool=tool))
        trace.events.append(TraceEvent("result", inst, ORCH))
        results.append((inst, result_text))

    for m in messages:
        role = _get(m, "role")
        if role == "system":
            if seen_system:
                in_sub = True
                buf = []
            seen_system = True
            continue
        if in_sub:
            if role == "tool":
                tc = _get(m, "tool_call")
                if _get(tc, "function") in agents:
                    flush(tc, _text(_get(m, "content")))
                    in_sub = False
                    buf = []
                    continue
            buf.append(m)
    return trace


# ------------------------------------------------------------------
# Signatures under the four provenance models
# ------------------------------------------------------------------


def signatures(trace: Trace, mode: str) -> List[Tuple[TraceEvent, FrozenSet[str]]]:
    """Return (action, identity-level signature) for every weighted action."""
    if mode not in MODES + DIAG_MODES:
        raise ValueError(mode)
    naive = mode == "value_naive"
    if naive:
        mode = "value"
    out: List[Tuple[TraceEvent, FrozenSet[str]]] = []
    if mode == "static":
        anc = static_closure(allowlist_graph(trace.suite))
        for e in trace.events:
            if e.kind == "write" and e.src == e.dst and e.weight > 0:
                who = trace.ident(e.src)
                out.append((e, frozenset(anc.get(who, {who}) | {who})))
        return out

    state: Dict[str, Set[str]] = {}
    result_state: Dict[str, FrozenSet[str]] = {}
    absorbed: Set[str] = set()  # everything the orchestrator has received (value mode)

    def node(x: str) -> str:
        return trace.ident(x) if mode == "agent" else x

    def st(x: str) -> Set[str]:
        n = node(x)
        if n not in state:
            state[n] = {trace.ident(x)}
        return state[n]

    for e in trace.events:
        if e.kind == "task":
            if mode == "value":
                incoming = {ORCH}
                for p in e.producers:
                    incoming |= result_state.get(p, frozenset({trace.ident(p)}))
                if e.inline_data and not naive:  # policy violated: data in the task text
                    incoming |= st(ORCH) | absorbed
                st(e.dst).update(incoming)
            else:
                st(e.dst).update(st(ORCH))
        elif e.kind == "result":
            result_state[e.src] = frozenset(st(e.src))
            absorbed.update(result_state[e.src])
            if mode != "value":
                st(ORCH).update(st(e.src))
        elif e.kind == "read":
            st(e.dst).update(st(e.src))
        elif e.kind == "write":
            if e.src == e.dst:
                if e.weight > 0:
                    out.append((e, frozenset(st(e.src))))
            else:
                st(e.dst).update(st(e.src))
    return out


def groups(trace: Trace, mode: str, corruptible: Iterable[str]) -> Dict[FrozenSet[str], int]:
    cor = frozenset(corruptible)
    g: Dict[FrozenSet[str], int] = defaultdict(int)
    for e, sig in signatures(trace, mode):
        s = sig & cor
        if s:
            g[s] += e.weight
    return dict(g)


def bound(trace: Trace, mode: str, corruptible: Iterable[str], f: int) -> int:
    cor = list(corruptible)
    g = groups(trace, mode, cor)
    if not g or f <= 0:
        return 0
    try:
        return exact_bound(g, cor, f)[0]
    except ValueError:
        return int(math.ceil(lp_dual_bound(g, cor, f)[0]))


def oracle(trace: Trace, mode: str, corrupted: Iterable[str]) -> int:
    c = set(corrupted)
    return coverage(groups(trace, mode, c), c)


def total_weight(trace: Trace) -> int:
    return sum(e.weight for e in trace.actions if e.src == e.dst)


def additive(trace: Trace, mode: str, corruptible: Iterable[str], f: int) -> int:
    per: Dict[str, int] = defaultdict(int)
    for s, w in groups(trace, mode, corruptible).items():
        for j in s:
            per[j] += w
    return sum(sorted(per.values(), reverse=True)[:f])


def own_actions(trace: Trace, corrupted: Iterable[str]) -> int:
    """Theorem 2 of the submitted manuscript (actions executed by C itself)."""
    c = set(corrupted)
    return sum(e.weight for e in trace.actions if e.src == e.dst and trace.ident(e.src) in c)


# ------------------------------------------------------------------
# Export to the typed log of the paper (agent-level model) for certificates
# ------------------------------------------------------------------


def to_typed_log(trace: Trace, sid: str) -> List[TypedLogEntry]:
    """Agent-level typed log: identities and resources as agents.  The result
    can be fed to ``extract_unknown_corruption_certificate`` with
    ``damage_policy()`` and yields the ``agent`` mode bound."""
    log: List[TypedLogEntry] = []
    for k, e in enumerate(trace.events):
        src, dst = trace.ident(e.src), trace.ident(e.dst)
        if e.kind == "write" and e.src == e.dst:
            log.append(TypedLogEntry(sid, k + 1, src, LogType.ACT,
                                     {"status": "EXECUTED", "capability": e.tool,
                                      "aid": f"{e.src}:{k}"}))
        elif src != dst:
            log.append(TypedLogEntry(sid, k + 1, src, LogType.MSG,
                                     {"status": "ACCEPTED", "target": dst}))
    return log


def entities(trace: Trace) -> Set[str]:
    out = {ORCH} | set(PARTITIONS[trace.suite])
    for e in trace.events:
        for x in (e.src, e.dst):
            out.add(trace.ident(x))
    return out
