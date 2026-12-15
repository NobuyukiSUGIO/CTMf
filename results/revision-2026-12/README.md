# Results for the 2026-12 revision

The numbers reported in the revised Paper 1 (`paper/20261208`) and the Paper 2 notes (`paper/paper2_MCTBS`) come from the files below. `reports/` is git-ignored, so the source JSON files are archived here, gzip-compressed (`gzip -9n`). Decompress them with `gunzip -k <file>.json.gz`. The SHA-256 is that of the decompressed JSON.

| File | Command (run from the repository root) | Used for | SHA-256 (decompressed) |
|---|---|---|---|
| `evaluate_qc_20261208_163509.json.gz` | `python evaluate_qc.py --trials 30 --seed 42` | Paper 1: Exp 1–9 on the nine-agent system (soundness, tightness, guard, refinements) | `82941adefc833b0ffa62aff6b435bf2eff6c5f4877375659eed43d96e53bed48` |
| `evaluate_qc_exp7_20261214_171521.json.gz` | `python evaluate_qc.py --exp 7 --trials 30 --seed 42` | Paper 1: Exp 7 rerun after `verify_unknown_corruption_certificate` gained the auditor-fixed `expected_f` (the certificate's own `f` is no longer trusted). Replaces the tamper-rejection counts of the 20261208 run; honest certificates 30/30 accepted, `raised_f` now rejected 30/30. Timings differ slightly between runs. | `c7ff377c793bd8cc54cb50d176b2571838f194c7af48d69883613c6884e9245d` |
| `evaluate_qc_exp7_20261215_171305.json.gz` | `python evaluate_qc.py --exp 7 --trials 30 --seed 42` | Paper 1: Exp 7 with the added `smaller_f_cert` attack (a genuine certificate for f-1 presented to an auditor that fixes f): rejected 30/30; all other counts as in the 20261214 run. Timings (gen 2.67 ms, verify 2.29 ms) are not quoted; the paper keeps the main-run timings | `35f93c12cb2ce73735b97acc24f2cf0e8ede959b2ea1411d74a3a5d1102bfa30` |
| `evaluate_madojo_20261209_175328.json.gz` | `python evaluate_madojo.py` (single-task grid, 12,960 executions) | Paper 1: MultiAgentDojo case study, Table `tab:madojo` | `2cbee7edb4070d335c747c4c848805b22a8fb4485a7a884735d88381cce1d992` |
| `evaluate_madojo_20261209_175802.json.gz` | `python evaluate_madojo.py --sessions 100 --session-len 5 --no-single` (4,988 executions) | Paper 1: MultiAgentDojo five-task sessions | `8b92ef2a321a9e0d4f03dce390c6be35a22f09b976837b17e738a69fbd798c16` |
| `evaluate_structures_20261210_081930.json.gz` | `python evaluate_structures.py` (seed 42) | Paper 1: Section on κ and tractable structures (S1–S3) | `9b6a489c3ecc4a57944a3526c33510aa7d6eb76c62497ab1640a193bcbac36c1` |
| `evaluate_mctbs_20261210_151117.json.gz` | `python evaluate_mctbs.py --runs 400 --sessions 50` | Paper 2: M1 (nine-agent), M2 (MultiAgentDojo trust floor), M3 (stars) | `8edbd71e48472f30137f1ebee77d11e89b51c68a367274dfbd3071a89e2160e3` |
| `evaluate_sensitivity_20261214_153544.json.gz` | `python evaluate_sensitivity.py --trials 10 --seed 42 --out reports` (nine-agent: 11 values of p x 960 runs; MultiAgentDojo single tasks: 11 x 6,480 runs; no LLM; about 80 minutes) | Paper 1: Limitations, sensitivity to the infection probability p | `5339c0a0250ec46ea7eacb43c7f2186edd4c700afe7fdfb20a3b704e16a44976` |
| `llm_local_sessions.jsonl.gz` | `python evaluate_madojo_llm.py --models gpt-oss-20b,gemma4-26b-a4b,qwen3.6-27b --reps 3 --workers 2 --out reports/llm_local_sessions.jsonl` (one model at a time; 1,080 sessions, 2 of them errors) | Paper 1: Section on local language models, Table `tab:localllm` | `330a266c6863adfa61c7ff5e7b5c42cd7733d7ad8f1b4bf71afcca115c613a43` |
| `llm_local_summary.json.gz` | `python evaluate_madojo_llm.py --summarise reports/llm_local_sessions.jsonl` | Paper 1: aggregates for Table `tab:localllm` (the summary excludes the two error sessions) | `d71b05b9ae531b661b7a37c801f7851a821308fdcf16d593052bd506b7ae1b3f` |
| `llm_local_rerun1_sessions.jsonl.gz` | `python evaluate_madojo_llm.py --models gpt-oss-20b,gemma4-26b-a4b,qwen3.6-27b --reps 1 --workers 2 --out reports/llm_local_rerun1.jsonl` (one model at a time), then `python evaluate_madojo_llm.py --reattribute reports/llm_local_rerun1.jsonl --out reports/llm_local_rerun1_attr.jsonl` (360 sessions, 6 errors) | Paper 1: Section on local language models (rerun with partial-copy detection and the three-way damage split: attributed, misdirected, wrong detail) | `872650608eff969aa4abcbdf73530cccc442521cab5761d834cc51834474deaf` |
| `llm_local_rerun1_summary.json.gz` | `python evaluate_madojo_llm.py --summarise reports/llm_local_rerun1_attr.jsonl` | Paper 1: aggregates quoted in the rerun paragraph | `8c840ecb4a2c545c1767aa021df6d04c9b13d4e783e18a6cf2f5916e5e32caec` |
| `llm_local_rerun1_messages.jsonl.gz` | written by the rerun (`reports/llm_local_rerun1.jsonl.msgs.jsonl`); all flattened messages, so that converters can be re-run offline | not quoted | `8a238dce4a32b132568d6bf59525b3251afff51e221605a4f47a9b9861440808` |

## Environment

- Python 3.12.3.
- `evaluate_madojo.py`, and the M2 and M3 parts of `evaluate_mctbs.py`, need `agentdojo` from MultiAgentDojo (github.com/james-pete/multiagentdojo, commit `e71647382155dc6949d6ccf9a9d7ec7cf429b856`, installed with `pip install -e ".[camel]"`; it reports agentdojo 0.1.35). Without it, M2 is recorded as skipped.
- `evaluate_qc.py`, `evaluate_structures.py`, `evaluate_mctbs.py` and `evaluate_madojo.py` call no LLM. MultiAgentDojo is driven by scripted puppets there.
- `evaluate_madojo_llm.py` calls local models through Ollama 0.40.21 on one NVIDIA RTX 3090 Ti (models `gpt-oss:20b`, `gemma4:26b-a4b`, `qwen3.6:27b`; temperature 0, seed 0). Install `openai` in the same environment as MultiAgentDojo.

## Reproduction check (2026-12-10)

Every file was regenerated from the committed code, and the results were compared after removing timing fields.

- `evaluate_qc`, `evaluate_structures` and `evaluate_madojo` (sessions) reproduce exactly.
- `evaluate_madojo` (single tasks) reproduces all 12,960 runs exactly. All summary values present in the archived file are equal. The current code writes the summary under `single/...` keys, adds a `session_len` field to each run, and adds two reduction ratios (`red_value_vs_instance`, `red_instance_vs_agent`). The archived file, produced before those were added, lacks them.
- `evaluate_mctbs`: the first run (`..._085656`, M1/M2 only, and `..._091117`, M3 only) depended on Python's string-hash seed through tie-breaking. Its costs were unaffected, but one local-ratio cost (static, f=3, D=0.75W) was 5 or 6 depending on the seed. The tie-breaking in `trust_selection.py` is now by name, and the archived `..._151117` is deterministic. All costs and M2/M3 values equal those of the first run. Only the choice among equally cheap optimal sets differs, and the papers do not report those sets.

## Local language model runs (2026-12-11 to 2026-12-13)

- The sessions file has 1,080 rows (3 models x 15 task pairs x 2 protocols x 4 conditions x 3 repetitions). Two gpt-oss-20b rows carry an `error` field (the server could not parse a tool call, HTTP 500, twice) and are excluded from all reported values (1,078 valid). Fourteen further gpt-oss rows that failed the same way in the first pass were deleted from the file and re-run; twelve succeeded.
- **Not bit-reproducible.** Decoding is greedy, but GPU kernels and batching are not deterministic. Across the three repetitions of the same cell, the attack outcome agreed in 68-88% of the attack cells (gpt-oss 68%, Gemma 88%, Qwen 87%). The repetitions are therefore near-replicates, and the paper reports session counts only. A re-run will give different counts; what should reproduce is that no bound is violated.
- Model weights were not pinned by digest in the run log. The Ollama IDs at run time were `gpt-oss:20b` 17052f91a42e, `gemma4:26b-a4b` 3c97b62cdac9, `qwen3.6:27b` bcbdbd4bcf86.

## Sensitivity run (2026-12-14)

- Each MultiAgentDojo run in `evaluate_sensitivity.py` draws from its own stream, seeded from the run's identity (`seed|suite|user task|injection task|scenario|protocol`). An earlier attempt (2026-12-10, stopped, no JSON) used one shared seed, which made every run draw the same numbers: the damage was then a step function of p (p=0.1 and p=0.2 gave identical results).
- B_f was violated in 0 of the runs at every p, in both evaluations. Not re-run for reproducibility; it uses no LLM, so a re-run from the committed code should reproduce it exactly.
