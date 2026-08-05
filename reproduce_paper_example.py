#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Reproduce the worked certificate example reported in the paper.

The evaluation section quotes a single Exp-A trial — adversary SA2, byzantine
behaviour, seed 42 — and prints the indicator vectors extracted from the
authenticated log by Algorithm 1 together with the resulting budget and the
observed damage:

    Z       = [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1]
    U       = [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]
    I       = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    B_T~    = 4.0,  B_T = max(0, B_T~) = 4.0
    Delta   = 2.667,  slack = B_T - Delta = 1.333

This script recomputes those values from scratch so the example can be checked
independently of the aggregate tables.

Usage:
    python3 reproduce_paper_example.py
    python3 reproduce_paper_example.py --adversary MA --type stealth --seed 43
"""

import argparse
import contextlib
import io
import logging

from evaluate_rq import UNSAFE_TOOLS, _run_expa_trial
from formal_verification import PolicyCoefficients

# Policy coefficients fixed in the experimental setup: beta=1.0, gamma=2.0, eta=1.5
PAPER_POLICY = PolicyCoefficients(beta=1.0, gamma=2.0, eta=1.5)
PAPER_EPSILON = 0.05


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Recompute the worked containment certificate from the paper"
    )
    parser.add_argument(
        "--adversary",
        action="append",
        default=None,
        metavar="AGENT_ID",
        help="Corrupted agent (repeatable). Default: SA2",
    )
    parser.add_argument(
        "--type",
        dest="adversary_type",
        default="byzantine",
        choices=["byzantine", "stealth", "data_poisoning", "tool_misuse"],
        help="Adversarial behaviour (default: byzantine)",
    )
    parser.add_argument("--seed", type=int, default=42, help="Trial seed (default: 42)")
    args = parser.parse_args()

    adversary_ids = args.adversary or ["SA2"]
    config_id = f"{'+'.join(adversary_ids)}_{args.adversary_type}_f{len(adversary_ids)}"

    # The trial logs enforcement decisions at WARNING level; silence them so the
    # certificate is the only thing on stdout.
    logging.disable(logging.CRITICAL)
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        record = _run_expa_trial(
            adversary_ids=adversary_ids,
            adversary_type_str=args.adversary_type,
            unsafe_tools=UNSAFE_TOOLS,
            trial_index=0,
            base_seed=args.seed,
            policy=PAPER_POLICY,
            epsilon=PAPER_EPSILON,
            config_id=config_id,
        )
    logging.disable(logging.NOTSET)

    cert = record.certificate
    print("=" * 62)
    print("  Containment certificate — deterministic extraction (Algorithm 1)")
    print("=" * 62)
    print(f"  Adversary set : {sorted(adversary_ids)}")
    print(f"  Behaviour     : {args.adversary_type}")
    print(f"  Seed          : {record.seed}")
    print(f"  Horizon T     : {cert.horizon}")
    print()
    print(f"  Z (accepted)  : {cert.Z}")
    print(f"  U (unsafe)    : {cert.U}")
    print(f"  I (isolated)  : {cert.I}")
    print()
    print(f"  B_T~          : {cert.B_T_tilde:.4f}")
    print(f"  B_T           : {cert.B_T:.4f}")
    print(f"  Delta         : {record.observed_damage:.4f}")
    print(f"  slack B_T-Del : {cert.B_T - record.observed_damage:.4f}")
    print()
    print(
        "  Game 1 (access safety) : "
        + ("PASS" if record.access_safety_passed else "FAIL")
    )
    print(
        "  Game 2 (containment)   : "
        + ("PASS" if record.containment_passed else "FAIL")
    )
    print(
        "  Game 3 (auditability)  : "
        + ("PASS" if record.auditability_passed else "FAIL")
    )
    print("=" * 62)


if __name__ == "__main__":
    main()
