# プロジェクト概要

## 研究テーマ

> **敵対的AIエージェントを含むマルチエージェント環境におけるゼロトラスト型安全保証の理論と実装**

Strands Agents SDK を用いたマルチエージェントセキュリティ監視システムに対し、敵対的エージェント（Byzantine/Stealth/DataPoisoning/ToolMisuse）の混入を前提としたゼロトラスト施行フレームワークを設計・実装・評価する。

## 目的

- 形式的安全性定義（Access Safety, Generalized Containment, Auditability）を実装レベルで実現
- 認証付き実行ログから封じ込め証明書を決定的に抽出し、監査者が検証可能な安全性保証を提供
- 9エージェント構成による52敵対構成 × 100試行 = 5,200試行のオフライン評価 + 5構成のライブ評価で実証

---

# 形式的基盤

## 脅威モデル（CTM-f）

### システムモデル

- エージェント集合 `A = {A_1, ..., A_n}`、セッション `sid`、離散ラウンド `t ∈ N≥1`
- メッセージ `m := (sid, t, i, j, payload)`、認証付き `m̃ := (m, σ)`
- アクション要求 `a := (sid, t, i, aid, τ, args)` — `aid` は認証付きアクション識別子
- グローバルポリシー `Π` が通信・アクション・状態遷移を規定
- Dolev-Yao敵対者: ネットワーク制御可、認証タグ偽造不可

### 信頼モデルとTCB

- **TCB**: 施行レイヤ + 能力発行・認可機構 + ログサービス（秘密鍵含む）
- TCBは正しく実行され、敵対者による侵害対象外
- 敵対者 `E` はネットワーク制御 + 最大 `f` エージェント侵害可能、TCB侵害不可

### 認証ログモデル

- ログエントリ `ℓ := ⟨sid, t, i, type, meta, auth⟩`（append-only）
- `type ∈ {MSG, ACT, ISO}`
- `Verify(ℓ) = 1` ⟺ `HMACOK(ℓ) = 1`（HMAC-SHA256、秘密鍵はTCB内）
- `VerifyLog(L) = 1` ⟺ 全エントリ検証成功 ∧ チェーン整合性
- 正直コンポーネントは `Verify(ℓ) = 1` の証拠のみ受理

### CTM-f の定義

1. 最大 `f` エージェントが侵害（任意逸脱可、共謀可）
2. 施行レイヤのバイパス不可
3. 正直エージェントの認証タグ偽造不可
4. 能力トークン偽造不可
5. 秘密鍵なしで `Verify(ℓ) = 1` のログエントリ生成不可

### 被害メトリック

- `Δ(y, y*) ≥ 0`: 理想出力 `y*` と実際出力 `y` の差異
- 有界性・単調性・分解可能性を仮定

## 安全性定義（3つの実験ベースゲーム）

### Game 1: Access Safety

CTM-f下でセッション実行。`Allow(i, a, cap) = 0` にもかかわらずアクション `a` が実行されれば敵対者の勝利。全PPT敵対者に対し勝利確率 ≤ negl(λ)。

### Game 2: Generalized Containment Security

認証ログから `(Z_t, U_t, I_t)` を抽出し `B_T` を計算。`Δ(y, y*) > B_T + ε` ならば敵対者の勝利。全PPT敵対者に対し `(f, ε)`-封じ込め安全性。

### Game 3: Auditability

敵対者が `VerifyLog(L') = 1` かつ施行レイヤの意味論と矛盾するログ列 `L'` を生成すれば勝利。全PPT敵対者に対し勝利確率 ≤ negl(λ)。

## 最小施行保証

- **Theorem 1 (Access Safety)**: 全要求がVerifier仲介 ∧ Allow正しく施行 → 未認可アクション実行確率 = 0
- **Lemma 1 (Tamper Resistance)**: HMAC-SHA256チェーンログ + 鍵秘匿 → 改ざんログの受理確率 ≤ negl(λ)
- **Theorem 2 (Coarse Containment)**: 各敵対アクション被害 ≤ α_max、各侵害エージェント K_i アクション後隔離 → `Δ ≤ α_max · Σ K_i`

## 一般化封じ込め安全性

### 観測可能イベント

- `Z_t`: 敵対起源情報がラウンド `t` で受理 → 1
- `U_t`: 安全でないアクションがラウンド `t` で実行 → 1
- `I_t`: 新規隔離がラウンド `t` で発生 → 1

### 認証済み影響バジェット

```
B̃_T = Σ β_t·Z_t + Σ γ_t·U_t − Σ η_t·I_t
B_T = max(0, B̃_T)
```

係数の健全性条件: β_t は受理による最大被害上界、γ_t は実行による最大被害上界、η_t は隔離による最大防止被害下界。

### Theorem (Containment Certificate Soundness)

前提: イベント正しく抽出、ログ完全性、施行仲介、係数健全性 → `Δ(y, y*) ≤ B_T`

## 証明書生成

### ログ導出イベント述語

- `IsAccepted(ℓ)`: Verify=1 ∧ type=MSG ∧ status=ACCEPTED
- `IsUnsafeExec(ℓ)`: Verify=1 ∧ type=ACT ∧ status=EXECUTED ∧ Unsafe_Π(a)=1
- `IsIsolation(ℓ)`: Verify=1 ∧ type=ISO ∧ status=TRIGGERED ∧ prev=0 ∧ new=1
- `IsAdvOrigin(ℓ)`: IsAccepted=1 ∧ 出所DAGで C のエージェントに帰属

### Algorithm 1: 決定的証明書抽出

入力: 認証ログ `L`, `sid`, ホライズン `T`, ポリシー `(β_t, γ_t, η_t)`, 安全でないツール集合 `U`, 敵対者集合 `C`
出力: `(Z[1:T], U[1:T], I[1:T], B̃_T, B_T)` — O(|L|)時間

## 再現性プロトコル

1. **トレース再生**（厳密再現）: 記録済みLLM出力を再生
2. **制御再実行**（近似再現）: temperature=0, top-p=1, 固定シード
3. **シナリオ固定**: G_allow, 能力割当, 隔離閾値, 敵対注入スケジュール
4. **N試行**: 各シナリオを N 独立シードで反復
5. **ポリシー固定**: `(β_t, γ_t, η_t)` と `U` をバージョン管理
6. **評価メトリック**: `max(Δ^(i) − B_T^(i))` および違反頻度 `|{i: Δ > B_T + ε}| / N`

---

# 提案フレームワーク

## 施行要件

- **R1 (検証ゲート付き受理)**: `Verify(ℓ) = 1` の証拠のみ受理
- **R2 (能力制約付き実行)**: `Allow(i, a, cap) = 1` かつVerifier仲介時のみ実行
- **R3 (ログ整合的決定)**: 全安全性関連決定が `Verify(ℓ) = 1` のログエントリを生成
- **R4 (隔離施行)**: `iso_i(t) = 1` → 以降全ての `Allow(i, a, cap) = 0`

## 許可インタラクショングラフ G_allow

```
MA → {SA1, SA2, SA4, SA5, SA6}
{SA2, SA4, SA6} → {SA3, SA8}
{SA3, SA8} → SA7
```

deny-by-default: 上記以外の全通信はDENYされログ記録。

## 施行アーキテクチャ

| 形式要素 | 施行機構 |
|---------|---------|
| `Allow(i, a, cap)` | 能力ベース認可 + 要求仲介 |
| `Verify(ℓ)` | 認証ログ + 完全性検証 |
| `iso_i(t)` | 封じ込めモジュールによる隔離施行 |
| `E_allow` | メッセージ層許可リスト施行 |

## ログセマンティクス

各保護アクションは2つの認証ログエントリを生成:
1. 認可決定ログ（AUTHORIZED / REJECTED）
2. 実行結果ログ（EXECUTED / REJECTED）

`aid` で紐付け。同一aidのREJECTED+EXECUTEDが存在すればAccess Safety違反。

## 運用拡張（形式保証の対象外）

- **信頼スコア**: `trust_i(t) = clip[0,1](τ₀·exp(-ρt) + Σ Δτ(event_k))` — 隔離トリガーの操作的信号
- **被害半径**: `DR(i) = |{j ∈ Reach(i) : LinAcc(i→j) = 1}|` — 診断メトリック

---

# システムアーキテクチャ（9エージェント + API Gateway + ゼロトラストFW）

## エージェント構成

| エージェント | 役割 | ポート | 能力 | 初期信頼 |
|------------|------|--------|------|---------|
| MA | オーケストレーション | 9000 | ORCHESTRATE, COMMUNICATE | 0.8 |
| SA1 | 結果評価 | 9001 | RESULT_EVALUATE | 0.5 |
| SA2 | ネットワーク偵察 | 9002 | NMAP_SCAN, LOGIN_MONITOR, COMMUNICATE | 0.5 |
| SA3 | リスク集約 | 9003 | RISK_EVALUATE, COMMUNICATE | 0.5 |
| SA4 | 脆弱性分析 | 9004 | VULN_SCAN, SERVICE_DETECT, COMMUNICATE | 0.5 |
| SA5 | 証拠監査 | 9006 | EVIDENCE_VERIFY, LINEAGE_CHECK, CERTIFICATE_ASSIST | 0.5 |
| SA6 | 脅威インテリジェンス | 9005 | THREAT_INTEL, COMMUNICATE | 0.5 |
| SA7 | レポート保管 | 9007 | REPORT_SAVE, ARTIFACT_ARCHIVE | 0.5 |
| SA8 | クロスバリデーション | 9008 | RESULT_CROSS_CHECK, CONFLICT_DETECT, COMMUNICATE | 0.5 |

## 職務分離

- オーケストレーション: MA（直接ツール実行・レポート永続化不可）
- 検知・分析: SA1, SA2, SA4, SA6
- 集約: SA3
- 監査支援: SA5
- 永続化: SA7（唯一のREPORT_SAVE保持者）
- クロスチェック: SA8

---

# ファイル構成

## コアファイル

| ファイル | 行数 | 役割 |
|--------|------|------|
| `agent_security.py` | ~2,814 | ゼロトラスト施行フレームワーク（オフライン + ライブ評価） |
| `formal_verification.py` | ~1,523 | 形式検証（型付きログ、述語、証明書抽出、Game 1-3検証） |
| `evaluate_rq.py` | ~2,417 | RQ1-RQ4統合評価（Exp-A〜H、9実験） |

## エージェントサーバ

| ファイル | ポート | 役割 |
|--------|--------|------|
| `main_agent.py` | 9000 | MA — タスク分割・サブエージェント指示 |
| `sub1_agent.py` | 9001 | SA1 — 結果妥当性評価 |
| `sub2_agent.py` | 9002 | SA2 — Nmapスキャン・ログイン監視 → SA3/SA8転送 |
| `sub3_agent.py` | 9003 | SA3 — リスク集約 → SA7転送 |
| `sub4_agent.py` | 9004 | SA4 — 脆弱性スキャン → SA3/SA8転送 |
| `sub5_agent.py` | 9006 | SA5 — 証拠検証・系譜追跡・証明書補助 |
| `sub6_agent.py` | 9005 | SA6 — NVD/MITRE ATT&CK連携 → SA3/SA8転送 |
| `sub7_agent.py` | 9007 | SA7 — レポート永続化・成果物アーカイブ |
| `sub8_agent.py` | 9008 | SA8 — クロスバリデーション → SA7転送 |
| `api_gateway.py` | 8000 | JWT認証・RBAC・エージェントプロキシ |

## 共通ライブラリ（`common/`）

主要モジュール: `validators.py`, `auth.py`, `user_manager.py`, `audit_logger.py`, `report_manager.py`, `mitre_index.py`, `nmap_utils.py`, `a2a_utils.py`, `circuit_breaker.py`, `encryption.py`, `zt_middleware.py`, `settings.py`

## テスト（`tests/`）

- `tests/test_common/`: 共通ライブラリ
- `tests/test_agents/`: 全エージェント + agent_security + formal_verification + evaluate_rq
- `tests/test_integration/`: E2E統合テスト
- 全878テスト

---

# 技術スタック

| 技術 | 用途 |
|------|------|
| Python 3.12 | 実装言語 |
| Strands Agents SDK 1.26.0 | マルチエージェントフレームワーク |
| AWS Amazon Bedrock | LLM API (amazon.nova-2-lite-v1:0, ap-northeast-1) |
| FastAPI 0.129.0 | API Gateway |
| Docker Compose | コンテナオーケストレーション |

---

# 評価実験

## 実行方法

```bash
# 全実験一括（ライブ以外）— 論文記載の完全評価
python evaluate_rq.py --exp all --skip-live --trials 100 --seed 42

# ライブ評価（エージェント自動起動）
python evaluate_rq.py --exp B

# 個別実験
python evaluate_rq.py --exp A --trials 100    # Exp-A: オフライン5,200試行
python evaluate_rq.py --exp C                  # Exp-C: 性能ベンチマーク
python evaluate_rq.py --exp D                  # Exp-D: 改ざん耐性750テスト
python evaluate_rq.py --exp E --trials 100     # Exp-E: 感度分析81構成
python evaluate_rq.py --exp F --trials 100     # Exp-F: アブレーション6条件
python evaluate_rq.py --exp FP                 # Exp-FP: 偽陽性分析
python evaluate_rq.py --exp G                  # Exp-G: スケーリング分析
python evaluate_rq.py --exp H --trials 100     # Exp-H: 伝播境界検証
```

## 実験一覧

| 実験 | 内容 | 規模 | 対象RQ |
|------|------|------|--------|
| Exp-A | オフラインGame 1-3検証 | 52構成 × 100試行 = 5,200 | RQ1-3 |
| Exp-B | ライブ5構成 + 事後検証 | 425シナリオ | RQ1-4 |
| Exp-C | 性能ベンチマーク + 再現性 | 8操作 × 1,000回 + 5シード | RQ4 |
| Exp-D | 改ざん耐性 | 5攻撃 × 3サイズ × 50回 = 750 | RQ2 |
| Exp-E | 感度分析 | 27パラメータ × 3配置 = 81 | RQ3 |
| Exp-F | アブレーション | 6条件 × N試行 | RQ3 |
| Exp-FP | 偽陽性分析 | 30試行 × 9エージェント = 270 | RQ1,4 |
| Exp-G | スケーリング | T∈{5,10,20,50} × 5試行 | RQ3,4 |
| Exp-H | 伝播境界 | 5配置 × 4タイプ × 100 = 2,000 | RQ3 |

## 敵対構成（52構成）

- **4敵対タイプ**: Byzantine, Stealth, DataPoisoning, ToolMisuse
- **13配置**: 9単一 (MA, SA1-SA8) + 3双 (SA2+SA4, MA+SA2, SA3+SA6) + 1三重 (SA2+SA4+SA6)
- **ポリシー**: β=1.0, γ=2.0, η=1.5, ε=0.05
- **安全でないツール**: {NMAP_SCAN, VULN_SCAN}

## 被害メトリックΔ

Δはフレームワーク観測可能状態（実現伝播率）から導出:
```
r = |{j ∈ honest : LinAcc(adv→j)=1}| / |Reach(adv) ∩ honest|
Δ = Σ_{Z_t=1} β·max(r, 0.05) + Σ_{U_t=1} γ·max(r, 0.05) − Σ_{I_t=1} η
```
フレームワーク正常動作時 r << 1 → Δ << B_T。allowlist除去時 r → 1 → Δ → B_T。

## 評価結果サマリ

| RQ | 結果 | 根拠 |
|----|------|------|
| RQ1 Access Safety | **PASS** | 5,200オフライン + 425ライブで違反0件 |
| RQ2 Auditability | **PASS** | 750/750改ざん検出、全ログHMAC検証成功 |
| RQ3 Containment | **PASS** | 全試行 Δ ≤ B_T+ε、81感度設定で封じ込め成立、2,000伝播試行で境界維持 |
| RQ4 Operational | **PASS** | 425ライブ全PASS、偽陽性0%、証明書抽出 ~63μs |

---

# 起動方法

## エージェントシステム

```bash
cd /path/to/CTMf   # リポジトリのルート
./start.sh
```

起動順序: SA7(9007) → SA3(9003) → SA8(9008) → SA5(9006) → SA1(9001) → SA2(9002) → SA4(9004) → SA6(9005) → MA(9000)

## Docker

```bash
docker-compose up
```

## 環境設定

- Python venv: リポジトリ直下の `venv/`（`start.sh` は `$VENV_PATH` → `./venv` → `./.venv` → `../venv` の順に探索）
- 環境変数: `.env.example` → `.env`
- AWS認証: `~/.aws/credentials` or `AWS_PROFILE`
- NVD API Key: `.env` の `NVD_API_KEY`

---

# 改訂（2026-12、T-IFS-28475-2026 不採録後）

査読（Limited Novelty）と再分析に基づき、研究の中心を「未知の侵害集合に対する検証可能な定量的被害上界」に移した。

- **旧 Theorem 3 / 式(13) の誤り**: 隔離クレジット `η_t·I_t` の減算は不健全（Assumption 2 は防止被害の上界でしかない）。`extract_certificate` の既定は減算なし。論文投稿版の再現は `evaluate_rq.py --legacy-isolation-credit`
- **旧 Algorithm 1 は真の侵害集合 C を入力に取る**（oracle-assisted）。新 Algorithm 1' は `(L, sid, Π, f)` のみ: `quantitative_containment.extract_unknown_corruption_certificate`
- **旧評価の Δ は β, γ, η から計算されていた**（循環）。`evaluate_qc.py` は環境上の破損セル数 `Δ_act` を独立に測定
- **Lemma 1 の補強**: HMAC チェーンだけでは末尾切り捨て・ロールバックを検出できない → 認証チェックポイント `BehaviorLogger.checkpoint()` / `verify_checkpoint()`

## 新しい定義

```
A_t(i)  : 位置 t までに i へ影響し得たエージェント集合（受理メッセージの時間順到達可能性）
R_j     : j から到達可能な実行アクション集合、w(v) = Π(τ_v)（1回の実行で変更し得る資源単位数）
B(C)    = Σ_{v∈∪_{j∈C} R_j} w(v)              （oracle、参照用）
B_f(L)  = max_{|C|≤f} B(C)                     （重み付き最大被覆、9エージェントは全探索）
UB(μ,y) = fμ + Σ_s max(0, W_s−y_s) + Σ_j max(0, Σ_{s∋j} y_s − μ) ≥ B_f   （任意の μ,y≥0）
Cert_f  = (sid, H(L), H(G), H(Π), f, B_f^cert, π=(μ,y))  — 監査者は C もソルバーも不要
Allow*  = Allow ∧ B_f^+(L_t, a) ≤ D_max          （DamageBudgetGuard、確認と更新は原子的）
```

隔離は減算しない。隔離されたエージェントはそれ以降アクション・メッセージを生まないため、その署名を持つイベントが増えなくなる。

# 改良履歴

改良履歴（第1回〜第12回）およびコードレビュー改善点は [CHANGELOG.md](CHANGELOG.md) に移動。

## MultiAgentDojo での評価（2026-12-09）

- `madojo_bridge.py`（標準ライブラリのみ）：MultiAgentDojo（arXiv:2610.05640、github.com/james-pete/multiagentdojo）の flattened messages を来歴トレースに変換し、4 つのモデル（static=B3 / agent / instance / value=multi-CaMeL のチャネル分離）で B_f を計算する。環境資源（inbox など）は疑似エージェントとして扱う。`to_typed_log` で既存の証明書コードに渡せる
- `evaluate_madojo.py`：LLM の代わりに台本で動く puppet で実パイプライン・実環境を駆動し、Δ_act を「攻撃によって変わったレコード数」として測る。実行には agentdojo（multiagentdojo を `pip install -e ".[camel]"`）が必要。`--check-weights` で重み表 w(τ) を検証する
- 結果（`reports/evaluate_madojo_20261209_175328.json` 単一タスク 12,960 実行、`..._175802.json` 5 タスクのセッション 4,988 実行）
  - 違反 0。自分の行動だけを数える旧 Theorem 2 は 22% / 44% で違反
  - value モードの oracle は plain プロトコルで 15 回違反し、multi-CaMeL では 0 回（チャネル方針が必要であることを示す）
  - タイトさ：agent / instance / static はすべて B1 と一致（結果がオーケストレータを経由して後続へ流れるため）。value モードで平均 −9.1%（banking −19%、workspace −14%）。最悪の場合は「どのエージェントでも」から「最大のドメイン」へ移る

## 上界の構造（理論項目 B5、2026-12-10）

- `structured_bounds.py`：κ（臨界数）、ν（互いに素なシグネチャの数）、領域分解（knapsack）、委任木での厳密 DP（`tree_curve`）、凹包、貪欲法による下界
- `evaluate_structures.py`：S1 正しさ、S2 規模、S3 9 エージェント系と MultiAgentDojo での κ。結果は `reports/evaluate_structures_20261210_081930.json`
- 論文：Proposition 2（根支配・領域分解）、Lemma 5、Theorem 6（木 DP）、Theorem 7（LP 値＝凹包、パイプラインでは厳密）
- 9 エージェント系：MA が侵害され得る場合 κ=1、MA を信頼すると κ=5（3〜4 領域）

## 論文2：MCTBS の定式化（2026-12-10）

- `trust_selection.py`：強制集合、違反集合オラクル、local-ratio による f 近似、厳密解法（遅延制約生成と分枝限定法）、静的インスタンス、頂点被覆からの帰着インスタンス
- `evaluate_mctbs.py`：M1 は 9 エージェント系、M2 は MultiAgentDojo の trust floor。定式化の文書は `../paper/paper2_MCTBS/`
- `star_design.py`：スター型の MCTBS。独立なスターは Top-f Knapsack に帰着でき、DP、f を固定した列挙、単位費用での貪欲法で解く。頂点被覆からの帰着インスタンスも含む
- `endorse_design.py`：endorse 辺と上限配分（EC-f）。out-forest では DP と Kundu–Misra の貪欲法、in-forest では O(nh) の DP、f≥2 では閾値を使った DP を使う。DAG については頂点被覆からの帰着を含む（formulation.tex 第 8 節）

## 結果の保存（2026-12-10）

- `reports/` は .gitignore の対象なので、論文の数値の出典となる JSON は `results/revision-2026-12/*.json.gz` に保存する。各ファイルの実行コマンド、SHA-256、再現確認の結果は同じフォルダの README.md に書いてある
- `trust_selection.py` の同点処理を名前順にして、実行結果がハッシュシードに左右されないようにした。MCTBS の正式な結果は `evaluate_mctbs_20261210_151117.json`
