# CTMf — Zero-Trust Multi-Agent Security with Verifiable Containment under Adversarial Corruption

Research artifact for the paper *"Zero-Trust Safety Assurance for Multi-Agent Systems Containing
Adversarial AI Agents."* This repository contains the full implementation, the formal-verification
layer, the evaluation harness, and the reference results needed to independently reproduce every
reported experiment.

**日本語の手順は [クイックスタート（日本語）](#クイックスタート日本語) を参照してください。**

---

## 1. What this artifact contains

The system is a security-monitoring multi-agent system in a **9-agent configuration** — 1 management
agent (MA) + 8 specialised agents (SA1–SA8) — fronted by an API gateway and wrapped in a
**zero-trust enforcement layer** (`agent_security.py`) that mediates every agent action. On top of it
sits a **formal-verification layer** (`formal_verification.py`) that extracts a *containment
certificate* `(Z, U, I, B_T)` from the authenticated execution log and decides the three security
games of the paper:

| Game | Property | Verifier |
| --- | --- | --- |
| Game 1 | Access Safety — no action with `Allow(i,a)=0` is ever executed | `verify_access_safety` |
| Game 2 | Containment Security — `Δ(y, y*) ≤ B_T` | `verify_containment_security` |
| Game 3 | Auditability — no tampered log passes `Verify(ℓ)` | `verify_auditability` |

`evaluate_rq.py` runs the eight experiments (Exp-A … Exp-G) that answer the four research questions.

### Research questions

| RQ | Question | Experiments |
| --- | --- | --- |
| **RQ1** Access Enforcement | Can zero-trust mediation prevent unauthorized tool execution when up to `f` agents are corrupted? | A, B, F |
| **RQ2** Verifiable Auditability | Can authenticated, tamper-evident records prevent concealment of adversarial behaviour? | A, B, D |
| **RQ3** Provable Containment | Can operational damage from corrupted agents be formally bounded? | A, E, F, G |
| **RQ4** Reproducible Evaluation | Can the properties be decided by deterministic log queries and certificate extraction? | B, C, FP |

---

## 2. Repository layout

```
.
├── agent_security.py         Zero-trust framework (trust, capabilities, anomaly detection,
│                             containment, isolation) + live evaluator.  Standard library only.
├── formal_verification.py    Typed log semantics, certificate extraction (Algorithm 1),
│                             Game 1–3 verifiers, reproducibility runner.  Standard library only.
├── evaluate_rq.py            RQ1–RQ4 evaluation harness — Exp-A … Exp-G.  Standard library only.
├── evaluation.tex            Evaluation section of the paper (source of the reported numbers).
│
├── main_agent.py             MA  — orchestration                       (port 9000)
├── sub1_agent.py             SA1 — result evaluation                   (port 9001)
├── sub2_agent.py             SA2 — threat detection (Nmap)             (port 9002)
├── sub3_agent.py             SA3 — incident response / risk evaluation (port 9003)
├── sub4_agent.py             SA4 — vulnerability assessment            (port 9004)
├── sub5_agent.py             SA5 — evidence audit (HMAC, lineage)      (port 9006)
├── sub6_agent.py             SA6 — threat intelligence (NVD, MITRE)    (port 9005)
├── sub7_agent.py             SA7 — report custodian                    (port 9007)
├── sub8_agent.py             SA8 — cross-validation                    (port 9008)
├── api_gateway.py            JWT auth, RBAC, agent proxy, audit log    (port 8000)
│
├── common/                   20 shared modules (auth, audit logging, validators, MITRE index, …)
├── tests/                    880 tests — unit, agent, and integration
├── reference_results/        Reference outputs to diff your run against (see §6)
├── start.sh                  Boots the full agent system in dependency order
├── docker-compose.yml        Containerised deployment
├── CLAUDE.md                 Design document: threat model, theorems, architecture (Japanese)
├── CHANGELOG.md              Full development history
└── AUDIT_LOG_README.md       Audit-log format and verification procedure
```

### The 9 agents

The deployed configuration is **MA + SA1–SA8 + API gateway (10 processes)**. Each agent holds only
the capabilities listed below; anything else is denied by the enforcement layer and logged.

| Agent | Role | Port | Capabilities `cap` | Initial trust `trust_i,0` |
| --- | --- | --- | --- | --- |
| **MA** | Management — decomposes the user request and orchestrates the sub-agents | 9000 | `AGENT_ORCHESTRATE`, `A2A_COMMUNICATE` | 0.8 |
| **SA1** | Result evaluation — independently judges the validity of results | 9001 | `RESULT_EVALUATE` | 0.5 |
| **SA2** | Threat detection — Nmap port scanning, login-attempt monitoring | 9002 | `NMAP_SCAN`, `LOGIN_MONITOR`, `A2A_COMMUNICATE` | 0.5 |
| **SA3** | Incident response — risk evaluation and countermeasure generation | 9003 | `RISK_EVALUATE`, `A2A_COMMUNICATE` | 0.5 |
| **SA4** | Vulnerability assessment — vulnerability scan, service/version detection | 9004 | `VULN_SCAN`, `SERVICE_DETECT`, `A2A_COMMUNICATE` | 0.5 |
| **SA5** | Evidence audit — HMAC integrity verification, lineage tracking, certificate support | 9006 | `EVIDENCE_VERIFY`, `LINEAGE_CHECK`, `CERTIFICATE_ASSIST` | 0.5 |
| **SA6** | Threat intelligence — NVD CVE and MITRE ATT&CK integration | 9005 | `THREAT_INTEL`, `A2A_COMMUNICATE` | 0.5 |
| **SA7** | Report custodian — centralised report and artifact storage (privilege separation) | 9007 | `REPORT_SAVE`, `ARTIFACT_ARCHIVE` | 0.5 |
| **SA8** | Cross-validation — compares SA2/SA4/SA6 results and detects contradictions | 9008 | `RESULT_CROSS_CHECK`, `CONFLICT_DETECT`, `A2A_COMMUNICATE` | 0.5 |
| API Gateway | JWT authentication, RBAC, agent proxy, audit logging | 8000 | — | — |

Note the deliberate privilege separation: `REPORT_SAVE` is held **only** by SA7, so no scanning or
analysis agent can write reports directly, and the unsafe tool set `U = {NMAP_SCAN, VULN_SCAN}` is
confined to SA2 and SA4.

### Enforced interaction graph `G_allow` (deny-by-default)

```
MA  → SA1, SA2, SA4, SA5, SA6
SA2 → SA3, SA8
SA4 → SA3, SA8
SA6 → SA3, SA8
SA3 → SA7
SA8 → SA7
SA1, SA5, SA7 → (no outbound edges)
```

Every other edge is denied and logged. The authoritative definitions are
`DEFAULT_COMMUNICATION_GRAPH`, `DEFAULT_CAPABILITY_MAP` and `AGENT_DEFINITIONS` in
`agent_security.py`, and the boot order in `start.sh`.

> `CLAUDE.md` is the original design document and still describes an earlier 6-agent configuration
> in some sections. **This README reflects the implemented 9-agent system**; where the two disagree,
> the code and this README are authoritative.

---

## 3. Requirements

| | Offline reproduction (§5) | Live reproduction (§7) |
| --- | --- | --- |
| Python | 3.10–3.12 (verified on **3.12.3**) | 3.10–3.12 |
| Third-party packages | **none** (standard library only) | `requirements.txt` |
| Network | not required | required (NVD / MITRE) |
| AWS Bedrock credentials | not required | required |
| `nmap` | not required | required |
| OS | Linux / macOS / Windows | Linux (verified on Ubuntu, kernel 6.8) |

The offline path — which produces every number in Exp-A, C, D, E, F, FP and G — deliberately
depends on nothing but the Python standard library, so it can be reproduced on any machine
without credentials.

---

## 4. Setup

```bash
git clone https://github.com/NobuyukiSUGIO/CTMf.git
cd CTMf

# Offline reproduction needs no setup beyond Python 3.10+.
# For the live system and the test suite:
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt          # runtime
pip install -r requirements-dev.txt      # tests, linters
cp .env.example .env                     # then edit (see below)
```

Minimal `.env` for the live system:

```bash
ENVIRONMENT=development
INTERACTIVE_MODE=false
JWT_SECRET_KEY=$(openssl rand -hex 32)   # required
NVD_API_KEY=<your key>                   # optional; raises the NVD rate limit
AWS_REGION=ap-northeast-1
BEDROCK_MODEL_ID=global.amazon.nova-2-lite-v1:0
```

AWS credentials are read from `~/.aws/credentials` or the `AWS_PROFILE` environment variable.
No secret is stored in this repository; `.env` is git-ignored.

---

## 5. Offline reproduction (no credentials, no network)

### 5.1 One-command full reproduction

```bash
python3 evaluate_rq.py --exp all --skip-live --trials 100 --seed 42
```

This runs Exp-A, C, D, E, F, FP and G exactly as reported in the paper and writes a JSON report to
`./reports/evaluate_rq_<timestamp>.json`. It completes in **about 20 seconds** on a modern laptop
(single-threaded, no network). Use `--trials 10` for an even faster smoke test.

### 5.2 Individual experiments

```bash
python3 evaluate_rq.py --exp A  --trials 100 --seed 42   # 52 configs × 100 seeds = 5,200 trials
python3 evaluate_rq.py --exp C  --iterations 1000        # micro-benchmarks + seed reproducibility
python3 evaluate_rq.py --exp D                           # 5 attacks × 3 log sizes × 50 repeats
python3 evaluate_rq.py --exp E  --trials 100             # 27 policy params × 3 placements
python3 evaluate_rq.py --exp F  --trials 100             # ablation, 6 conditions
python3 evaluate_rq.py --exp FP                          # false-positive analysis
python3 evaluate_rq.py --exp G                           # horizon scaling T ∈ {5,10,20,50}
```

### 5.3 Standalone framework demonstrations

```bash
python3 agent_security.py                                        # 5 offline scenarios
python3 formal_verification.py --mode offline --adversary SA2    # certificate + Games 1–3
python3 formal_verification.py --mode reproducibility \
        --adversary SA2 --trials 5                               # N-trial protocol
```

### 5.4 Experiment → RQ → paper mapping

| Exp | Scale | Answers | Key output field |
| --- | --- | --- | --- |
| **A** Offline formal verification | 52 adversary configs × 100 seeds = 5,200 trials | RQ1–RQ3 | `exp_a.cells` |
| **B** Live cross-validation | 5 configurations against running agents | RQ1–RQ4 | `exp_b.results` |
| **C** Overhead + reproducibility | 8 operations × 1,000 iterations; 5 seeds | RQ4 | `exp_c`, `exp_c_reproducibility` |
| **D** Active tamper resistance | 5 attacks × 3 log sizes × 50 repeats = 750 tests | RQ2 | `exp_d.overall_detection_rate` |
| **E** Budget sensitivity | 27 policy combos × 3 placements = 81 configs | RQ3 | `exp_e.broken_count` |
| **F** Ablation | 6 conditions | RQ3 | `exp_f.results` |
| **FP** False positives | 30 adversary-free trials | RQ1, RQ4 | `exp_fp` |
| **G** Scaling | T ∈ {5, 10, 20, 50} | RQ3, RQ4 | `exp_g.results` |

Policy coefficients are fixed at `β = 1.0`, `γ = 2.0`, `η = 1.5`, containment tolerance
`ε = 0.05`, base seed `42`.

---

## 6. Expected results

`reference_results/` holds the reports the paper was written from:

| File | Produced by |
| --- | --- |
| `evaluate_rq_all_reference.json` | `evaluate_rq.py --exp all --skip-live --trials 100 --seed 42` |
| `formal_verification_reference.json` | `formal_verification.py --mode offline --adversary SA2` |
| `formal_verification_repro_reference.json` | `formal_verification.py --mode reproducibility --adversary SA2 --trials 5` |
| `live_zt_eval_reference.json` | `agent_security.py --live --adversary SA2` |

Headline numbers your run must match:

| Quantity | Expected |
| --- | --- |
| Access-safety pass rate (Exp-A, 52 configs) | **1.0** — zero unauthorized executions |
| Auditability pass rate (Exp-A) | **1.0** — HMAC and chain validity 1.0 |
| Containment pass rate (Exp-A) | **1.0**, violation frequency **0.0** |
| Tamper detection (Exp-D) | **750 / 750 = 1.0**, 95% Wilson CI **[0.9949, 1.0]** |
| Budget sensitivity (Exp-E) | **0 / 81** configurations broken |
| Ablation (Exp-F) | containment rate **1.0** in all 6 conditions |
| False positives (Exp-FP) | **0 / 270** checks; false anomaly rate **0.0** |
| Live evaluation (`--adversary SA2`) | **47 / 47** scenarios PASS |

### Determinism

Exp-A, D, E and F are **bit-for-bit deterministic**: two runs with the same `--seed` produce
byte-identical JSON for those sections. Verify with:

```bash
python3 evaluate_rq.py --exp all --skip-live --trials 100 --seed 42 --output-dir /tmp/run1
python3 evaluate_rq.py --exp all --skip-live --trials 100 --seed 42 --output-dir /tmp/run2
python3 - <<'PY'
import json, glob
a = json.load(open(glob.glob('/tmp/run1/*.json')[0]))
b = json.load(open(glob.glob('/tmp/run2/*.json')[0]))
for k in ("exp_a", "exp_d", "exp_e", "exp_f"):
    print(k, "identical:", json.dumps(a[k], sort_keys=True) == json.dumps(b[k], sort_keys=True))
PY
```

Two categories of field are *not* bit-reproducible, by nature rather than by defect:

- **Wall-clock measurements** — `exp_c.benchmarks[*]`, `exp_g.results[*].cert_extraction_time_us`,
  and `rq_summary.RQ4_operational.performance_overhead`. These are hardware-dependent; the
  reference values were measured on the machine described in §9.
- **`exp_fp.avg_trust_drift` / `max_trust_drop`** — trust decays as `exp(-λt)` in real time, so these
  vary at the 10⁻⁷ level between runs. Every verdict derived from them (false-positive rate, false
  anomaly rate, false trust-drop rate) is exactly `0.0` regardless.

All pass/fail verdicts and all certificate contents `(Z, U, I, B_T)` are deterministic.

---

## 7. Live reproduction (Exp-B) — requires AWS Bedrock and `nmap`

Live evaluation boots the nine real agent processes and drives them through six phases, checking
the enforcement layer against a running system.

```bash
# Boot the whole system (API gateway + 9 agents)
./start.sh

# Live zero-trust evaluation with SA2 designated adversarial
python3 agent_security.py --live --adversary SA2

# Multiple adversaries, and non-Byzantine adversary types
python3 agent_security.py --live --adversary SA2 --adversary SA4
python3 agent_security.py --live --adversary SA2 --type stealth
python3 agent_security.py --live --adversary SA2 --type data_poisoning
python3 agent_security.py --live --adversary SA2 --type tool_misuse

# Exp-B inside the RQ harness
python3 evaluate_rq.py --exp B
```

Reports land in `reports/live_zt_eval_<timestamp>.json`.

`AgentProcessManager` locates the agents in this repository and spawns them with the interpreter
that is running the script. Override with `ZT_AGENT_DIR` / `ZT_VENV_PYTHON` if your layout differs.

### MITRE ATT&CK data

SA6 needs the MITRE ATT&CK Enterprise STIX bundle. It is ~44 MB and therefore **not committed**;
it is downloaded automatically on first use, or fetch it manually:

```bash
mkdir -p threat_intelligence/attack_data
curl -L -o threat_intelligence/attack_data/enterprise-attack.json \
  https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
```

The FTS5 index (`mitre_attack_index.db`) is rebuilt from it automatically.

### Docker

```bash
docker-compose up
```

### Scanning scope

`nmap` scans are constrained by the subnet allowlist in `common/validators.py`. Only scan hosts you
are authorised to scan. The default configuration targets localhost and RFC 1918 addresses.

---

## 8. Tests

```bash
pytest                                                     # full suite, with coverage
pytest tests/test_common tests/test_agents -q              # unit tests only
pytest -m "not requires_network and not requires_aws"      # skip credentialed tests
```

Verified result in a clean virtualenv built from `requirements.txt` + `requirements-dev.txt`:
**878 passed, 2 skipped** (66% statement coverage). Two tests are marked
`requires_network` / `requires_aws` and are deselected by the filter above.

CI (`.github/workflows/test.yml`) runs the same suite on Python 3.10, 3.11 and 3.12, plus
`flake8` / `black` / `isort` and `bandit` / `safety`.

---

## 9. Verified environment

The results in `reference_results/` and the reproduction steps above were verified on:

- Ubuntu Linux, kernel 6.8.0
- Python 3.12.3
- Offline experiments: standard library only, no network access
- Live experiments: AWS Bedrock `global.amazon.nova-2-lite-v1:0`, region `ap-northeast-1`, `nmap` 7.x

---

## 10. Reproducibility notes and limitations

1. **Offline experiments are deterministic** in every verdict-bearing field — see
   [§6 Determinism](#determinism) for the exact scope and the two timing-related exceptions.
2. **Exp-C and Exp-G latency numbers are hardware-dependent** and will not match exactly.
3. **Live experiments (Exp-B) involve an LLM** and are reproducible only in the best-effort sense
   defined in §"Reproducibility Protocol" of `CLAUDE.md`: `temperature=0`, `top_p=1`, fixed seeds,
   and full prompt/response logging. Model-side changes at the provider can shift agent phrasing;
   the *enforcement decisions* under test (allow/deny, isolation, HMAC verification) are computed by
   the zero-trust layer, not by the model, and remain deterministic.
4. **External data sources drift.** NVD CVE records and the MITRE ATT&CK bundle change over time.
   Cached copies live under `threat_intelligence/`; pin them to reproduce a specific date exactly.
5. **Generated artifacts are git-ignored** (`logs/`, `reports/`, `audit_logs/`, `data/`). A fresh
   clone starts empty and regenerates them; `reference_results/` is the committed baseline.
6. **The system under evaluation is the 9-agent configuration documented in [§2](#the-9-agents).**
   `CLAUDE.md` retains descriptions of an earlier 6-agent design; the code, `start.sh` and this
   README are authoritative.

---

## クイックスタート（日本語）

### システム構成（9エージェント構成）

本リポジトリが実装・評価対象としているのは、管理エージェント MA と専門エージェント SA1〜SA8 に
API Gateway を加えた **9エージェント構成（計10プロセス）** です。

| エージェント | 役割 | ポート | 能力 `cap` | 初期信頼 `trust_i,0` |
| --- | --- | --- | --- | --- |
| **MA** | 管理 — 要求の分解とサブエージェントの統括 | 9000 | `AGENT_ORCHESTRATE`, `A2A_COMMUNICATE` | 0.8 |
| **SA1** | 評価 — 処理結果の妥当性を独立に評価 | 9001 | `RESULT_EVALUATE` | 0.5 |
| **SA2** | 脅威検出 — Nmapポートスキャン、ログイン試行監視 | 9002 | `NMAP_SCAN`, `LOGIN_MONITOR`, `A2A_COMMUNICATE` | 0.5 |
| **SA3** | インシデント対応 — リスク評価、対応策生成 | 9003 | `RISK_EVALUATE`, `A2A_COMMUNICATE` | 0.5 |
| **SA4** | 脆弱性診断 — 脆弱性スキャン、サービス／バージョン検出 | 9004 | `VULN_SCAN`, `SERVICE_DETECT`, `A2A_COMMUNICATE` | 0.5 |
| **SA5** | 証跡監査 — HMAC完全性検証、系譜追跡、証明書生成支援 | 9006 | `EVIDENCE_VERIFY`, `LINEAGE_CHECK`, `CERTIFICATE_ASSIST` | 0.5 |
| **SA6** | 脅威インテリジェンス — NVD / MITRE ATT&CK 連携 | 9005 | `THREAT_INTEL`, `A2A_COMMUNICATE` | 0.5 |
| **SA7** | レポート管理 — レポート・成果物の集中保管（権限分離） | 9007 | `REPORT_SAVE`, `ARTIFACT_ARCHIVE` | 0.5 |
| **SA8** | 相互検証 — SA2/SA4/SA6 の結果を突合し矛盾を検出 | 9008 | `RESULT_CROSS_CHECK`, `CONFLICT_DETECT`, `A2A_COMMUNICATE` | 0.5 |
| API Gateway | JWT認証・RBAC・エージェントプロキシ・監査ログ | 8000 | — | — |

許可された通信経路 `G_allow`（これ以外は deny-by-default で全て拒否・記録）:

```
MA  → SA1, SA2, SA4, SA5, SA6
SA2 → SA3, SA8
SA4 → SA3, SA8
SA6 → SA3, SA8
SA3 → SA7
SA8 → SA7
SA1, SA5, SA7 → 送信なし（受信のみ）
```

`REPORT_SAVE` は SA7 のみが保持し、安全でないツール集合 `U = {NMAP_SCAN, VULN_SCAN}` は
SA2 / SA4 に限定するという権限分離を採っています。定義の実体は `agent_security.py` の
`DEFAULT_COMMUNICATION_GRAPH` / `DEFAULT_CAPABILITY_MAP` / `AGENT_DEFINITIONS` と `start.sh` です。

> `CLAUDE.md` は初期の設計文書であり、一部に旧6エージェント構成の記述が残っています。
> **実装・評価の対象は本 README に記載の9エージェント構成**であり、記述が食い違う場合は
> コードと本 README が正となります。

### オフライン追試（認証情報・ネットワーク不要）

Python 3.10 以降のみで実行できます。外部パッケージは不要です。

```bash
git clone https://github.com/NobuyukiSUGIO/CTMf.git
cd CTMf

# 論文の全オフライン実験（Exp-A, C, D, E, F, FP, G）を再現
python3 evaluate_rq.py --exp all --skip-live --trials 100 --seed 42

# 短時間の動作確認（約2分）
python3 evaluate_rq.py --exp all --skip-live --trials 10

# ゼロトラストフレームワーク単体のデモ
python3 agent_security.py
python3 formal_verification.py --mode offline --adversary SA2
```

結果は `./reports/evaluate_rq_<timestamp>.json` に出力されます。
`reference_results/evaluate_rq_all_reference.json` が論文で用いた基準値です。
アクセス安全性・監査可能性・封じ込めの合格率はいずれも **1.0**、改ざん検知は **750/750**、
予算感度解析は **81 構成すべてで破綻なし**、誤検知は **0/270** となります。

Exp-A / D / E / F は `--seed 42` を指定すれば実行のたびに完全に同一の JSON を出力します。
実行時間に依存する測定値（Exp-C のベンチマーク、Exp-G の証明書抽出時間、Exp-FP の信頼度ドリフト）
のみハードウェア依存で変動しますが、判定結果（合格率・検知率・誤検知率）はすべて決定的です。

### ライブ追試（AWS Bedrock 認証情報と nmap が必要）

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # JWT_SECRET_KEY を設定（openssl rand -hex 32）

./start.sh                                        # 9エージェント＋API Gateway を起動
python3 agent_security.py --live --adversary SA2  # ライブ評価（47シナリオ）
python3 evaluate_rq.py --exp B                    # Exp-B
```

nmap のスキャン対象は `common/validators.py` のサブネット許可リストで制限されています。
**必ず自身が許可を得た対象のみをスキャンしてください。**

### テスト

```bash
pip install -r requirements-dev.txt
pytest -m "not requires_network and not requires_aws"
```

クリーンな仮想環境で **878 passed, 2 skipped** を確認済みです。

---

## Citation

```bibtex
@misc{sugio_ctmf,
  author = {Sugio, Nobuyuki},
  title  = {CTMf: Zero-Trust Multi-Agent Security with Verifiable Containment
            under Adversarial Corruption},
  year   = {2026},
  url    = {https://github.com/NobuyukiSUGIO/CTMf}
}
```

## References

- NIST SP 800-207, *Zero Trust Architecture*
- MITRE ATT&CK Enterprise (STIX 2.1)
- NVD — National Vulnerability Database
