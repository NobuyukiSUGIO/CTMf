# Results for the 2026-12 revision

The numbers reported in the revised Paper 1 (`paper/20261208`) and the Paper 2 notes (`paper/paper2_MCTBS`) come from the files below. `reports/` is git-ignored, so the source JSON files are archived here, gzip-compressed (`gzip -9n`). Decompress them with `gunzip -k <file>.json.gz`. The SHA-256 is that of the decompressed JSON.

| File | Command (run from the repository root) | Used for | SHA-256 (decompressed) |
|---|---|---|---|
| `evaluate_qc_20261208_163509.json.gz` | `python evaluate_qc.py --trials 30 --seed 42` | Paper 1: Exp 1–9 on the nine-agent system (soundness, tightness, guard, refinements) | `82941adefc833b0ffa62aff6b435bf2eff6c5f4877375659eed43d96e53bed48` |
| `evaluate_madojo_20261209_175328.json.gz` | `python evaluate_madojo.py` (single-task grid, 12,960 executions) | Paper 1: MultiAgentDojo case study, Table `tab:madojo` | `2cbee7edb4070d335c747c4c848805b22a8fb4485a7a884735d88381cce1d992` |
| `evaluate_madojo_20261209_175802.json.gz` | `python evaluate_madojo.py --sessions 100 --session-len 5 --no-single` (4,988 executions) | Paper 1: MultiAgentDojo five-task sessions | `8b92ef2a321a9e0d4f03dce390c6be35a22f09b976837b17e738a69fbd798c16` |
| `evaluate_structures_20261210_081930.json.gz` | `python evaluate_structures.py` (seed 42) | Paper 1: Section on κ and tractable structures (S1–S3) | `9b6a489c3ecc4a57944a3526c33510aa7d6eb76c62497ab1640a193bcbac36c1` |
| `evaluate_mctbs_20261210_151117.json.gz` | `python evaluate_mctbs.py --runs 400 --sessions 50` | Paper 2: M1 (nine-agent), M2 (MultiAgentDojo trust floor), M3 (stars) | `8edbd71e48472f30137f1ebee77d11e89b51c68a367274dfbd3071a89e2160e3` |

## Environment

- Python 3.12.3.
- `evaluate_madojo.py`, and the M2 and M3 parts of `evaluate_mctbs.py`, need `agentdojo` from MultiAgentDojo (github.com/james-pete/multiagentdojo, commit `e71647382155dc6949d6ccf9a9d7ec7cf429b856`, installed with `pip install -e ".[camel]"`; it reports agentdojo 0.1.35). Without it, M2 is recorded as skipped.
- No LLM is called. MultiAgentDojo is driven by scripted puppets.

## Reproduction check (2026-12-10)

Every file was regenerated from the committed code, and the results were compared after removing timing fields.

- `evaluate_qc`, `evaluate_structures` and `evaluate_madojo` (sessions) reproduce exactly.
- `evaluate_madojo` (single tasks) reproduces all 12,960 runs exactly. All summary values present in the archived file are equal. The current code writes the summary under `single/...` keys, adds a `session_len` field to each run, and adds two reduction ratios (`red_value_vs_instance`, `red_instance_vs_agent`). The archived file, produced before those were added, lacks them.
- `evaluate_mctbs`: the first run (`..._085656`, M1/M2 only, and `..._091117`, M3 only) depended on Python's string-hash seed through tie-breaking. Its costs were unaffected, but one local-ratio cost (static, f=3, D=0.75W) was 5 or 6 depending on the seed. The tie-breaking in `trust_selection.py` is now by name, and the archived `..._151117` is deterministic. All costs and M2/M3 values equal those of the first run. Only the choice among equally cheap optimal sets differs, and the papers do not report those sets.
