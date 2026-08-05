# プロジェクト概要

## 研究の背景と目的

- サイバー攻撃の高度化・多様化に対し、シグネチャやルールベースの従来型防御手法では限界がある
- セキュリティ人材の慢性的不足により、24時間体制の監視・迅速なインシデント対応は人手のみでは困難
- **目的**: Strands Agents SDK を用いた AI エージェントを構築し、PC環境における脅威検知および初期対応を自動化する仕組みを設計・実装すること
- AI エージェントによる自律的な情報収集、状況判断、対応支援が、従来の人手中心のセキュリティ運用をどの程度補完可能であるかを明らかにする

## テーマ: ゼロトラスト型安全保証フレームワーク

> **敵対的AIエージェントを含むマルチエージェント環境におけるゼロトラスト型安全保証の理論と実装**

- 敵対的エージェント（Byzantine/Stealth/DataPoisoning/ToolMisuse）の混入を前提
- 信頼計測・能力制御・異常検知・被害封じ込めを統合的に提供
- `agent_security.py` に実装（オフラインシミュレーション + ライブ評価モード）

---

# 形式的基盤（論文の理論部分）

## 脅威モデル（Threat Model）

### システムモデル

- エージェント集合 `A = {A_1, ..., A_n}`、離散ラウンド `t ∈ N≥1`、セッション `sid`
- 各エージェント `A_i` は内部状態 `st_i`、ローカルメモリ `mem_i`、ツール集合 `T_i` を保持
- メッセージ: `m := (sid, t, i, j, payload)`
- 認証付きメッセージ: `m̃ := (m, σ)` — 認証タグ `σ` による改ざん検知
- アクション要求: `a := (sid, t, i, aid, τ, args)` — `aid` は認証付きアクション識別子
- グローバルポリシー `Π` が許可される通信・アクション・状態遷移を規定

### ゼロトラスト施行レイヤ（TCBの一部）

- **能力トークン `cap`**: `Allow(i, a, cap) ∈ {0, 1}` — 1のときのみアクション実行許可
- **認証付きログ**: 各処理ステップで `ℓ := ⟨sid, t, i, type, meta, auth⟩` を生成
  - `type ∈ {MSG, ACT, ISO}`
  - MSG: status ∈ {DELIVERED, ACCEPTED, REJECTED}
  - ACT: status ∈ {AUTHORIZED, EXECUTED, REJECTED}, `aid` を保持
  - ISO: status = TRIGGERED, `target` に隔離対象エージェントID
- **検証**: `Verify(ℓ) = 1` ⟺ `HMACOK(ℓ) = 1` — HMAC秘密鍵はTCB内で管理

### 敵対エージェントモデル

- 敵対者 `E` が `C ⊆ A`（`|C| ≤ f`）を侵害
- **(L1) 通信層**: 任意メッセージ生成（偽主張・プロンプトインジェクション含む）。ただし正直エージェントの認証偽造は不可
- **(L2) 状態・データ層**: 侵害エージェントは自身の `st_i`, `mem_i` を任意変更可能。**帰属追跡付きデータ汚染**（正直エージェントの出所偽造は不可）
- **(L3) アクション・ツール悪用層**: `Allow(i, a, cap) = 0` ⇒ 拒否

### 暗号・施行仮定

1. **認証偽造不可能性**: 正直コンポーネントの認証タグを偽造不可
2. **能力トークン偽造不可能性**: 未認可権限の能力トークン偽造不可
3. **検証ゲート付き受理**: 正直コンポーネントは `Verify(ℓ) = 1` の証拠のみ受理

### 被害メトリック

- 理想出力 `y*`（全エージェント正直時）と実際出力 `y` の差異: `Δ(y, y*) ≥ 0`
- 例: 不正ツール実行数、誤ったセキュリティ判断、侵害資産数、運用コスト

### Core Threat Model（CTM-f）

1. 最大 `f` エージェントが侵害される
2. 侵害エージェントはプロトコルから任意に逸脱可能
3. 正直コンポーネントの認証は偽造不可能
4. 能力トークンは偽造不可能
5. 正直コンポーネントは検証通過した証拠のみ受理

## 安全性定義（Security Definitions）

3つの実験ベースゲームで安全性を形式化。全勝利条件は認証・完全性保護されたログにより外部監査者が検証可能。

### Game 1: Access Safety（アクセス安全性）

- **実験**: CTM-f下でセッション実行。`Allow(i, a) = 0` にもかかわらずアクションが実行・記録されれば敵対者の勝利
- **定義**: 全PPT敵対者に対し `Pr[Exp^access_E(λ) = 1] ≤ negl(λ)`
- 能力ベース認可を最大 `f` 侵害下でもバイパス不可能であることを保証

### Game 2: Containment Security（封じ込め安全性）

- **実験**: CTM-f下でセッション実行。被害メトリック `Δ(y, y*) > ε` ならば敵対者の勝利
- **定義**: 全PPT敵対者に対し `Pr[Exp^contain_E(λ) = 1] ≤ negl(λ)` — `(f, ε)`-封じ込め安全性
- 最大 `f` 侵害エージェントによるシステム被害が有界であることを保証

### Game 3: Auditability（監査可能性）

- **実験**: 敵対者が真の実行履歴と異なるログ列 `L'` を生成し `Verify(L') = 1` を達成すれば勝利
- **定義**: 全PPT敵対者に対し `Pr[Exp^audit_E(λ) = 1] ≤ negl(λ)`
- 実行ログが健全で改ざん検知可能な記録を提供することを保証

## 最小安全性保証（Minimal Security Guarantees）

### 実装対応の抽象化

| 形式要素 | 施行・ログ機構 |
|---------|--------------|
| `Allow(i, a)` | `CapabilityController` で施行、全アクションを `ZeroTrustVerifier` が仲介 |
| `Verify(ℓ)` / `HMACOK(ℓ)` | `BehaviorLogger` が生成、`AnomalyDetector` が検証 |
| `iso_i(t)` | `DamageContainmentEngine` がトリガー、`ZeroTrustVerifier` が施行 |
| `E_allow` | メッセージ層許可リスト施行（deny-by-default、ログ記録） |
| ゲーム証拠 | 型付きログエントリ（認証付き `aid` で AUTHORIZED/REJECTED と EXECUTED を紐付け） |

### Theorem 1: Access Safety

- **前提**: (1) 全アクション要求が `ZeroTrustVerifier` による仲介を経る (2) `CapabilityController` が `Allow(i, a)` を正しく施行
- **結論**: `Pr[∃a: Allow(i,a)=0 ∧ a が実行される] = 0`
- **証明**: `Allow(i,a)=0` ならばVerifierがツール実行前に拒否。全要求がVerifier経由であるため、未認可アクションは実行層に到達不可

### Lemma 1: Tamper Rejection（改ざん拒否）

- **前提**: (1) HMAC-SHA256チェーンログ (2) HMAC完全性検証 (3) HMAC-SHA256がEUF-CMA安全
- **結論**: `HMACOK(ℓ') = 0` の改ざんレコード `ℓ'` はメッセージ受理・アクション実行・監査証拠に影響不可

### Theorem 2: Containment Bound（封じ込め上界）

- **前提**: (1) 各敵対アクションの被害増分 ≤ `α_max` (2) 各侵害エージェント `i` は最大 `K_i` アクション後に隔離 (3) 未認可アクション拒否・改ざんレコード拒否
- **結論**: `Δ(y, y*) ≤ α_max · Σ_{i∈C} K_i`

## 一般化封じ込め安全性（Generalized Containment Security）

### 観測可能イベントと影響バジェット

認証ログから導出される3つの観測指標（各ラウンド `t`）:

- `Z_t`: 敵対起源情報がラウンド `t` で受理された場合 1
- `U_t`: ポリシー上安全でないアクションがラウンド `t` で実行された場合 1
- `I_t`: 新規隔離イベントがラウンド `t` でトリガーされた場合 1

**影響バジェット**: `B_T = Σ β_t·Z_t + Σ γ_t·U_t − Σ η_t·I_t`
- `β_t, γ_t, η_t ≥ 0` はポリシー定義係数（グローバル定数で上界）
- `η_t·I_t` は隔離クレジット（隔離により防止される将来の敵対影響の下界）

### 一般化封じ込め定理

**前提**: (1) `Δ_t − Δ_{t-1} ≤ β_t·Z_t + γ_t·U_t − η_t·I_t`（バジェット支配的被害設計） (2) 検証ゲート付き受理 (3) 能力施行 (4) 隔離施行

**結論**: `Δ(y, y*) = Δ_T ≤ B_T`

**系**: `Δ ≤ B_T` が全実行で成立するため、`Δ > B_T + ε` は不可能 → ゲーム勝利確率 = 0（理想モデル）

## 証明書生成（Certificate Generation）

### ログ導出イベント述語

- `IsAccepted(ℓ)`: Verify成功 ∧ type=MSG ∧ status=ACCEPTED
- `IsUnsafeExec(ℓ)`: Verify成功 ∧ type=ACT ∧ status=EXECUTED ∧ τ∈U（安全でないツール集合）
- `IsIsolation(ℓ)`: Verify成功 ∧ type=ISO ∧ status=TRIGGERED ∧ prev=0 ∧ new=1
- `IsAdvOrigin(ℓ)`: IsAccepted成功 ∧ 認証付き出所メタデータが C のエージェントに帰属

### 決定的証明書抽出アルゴリズム

入力: 認証ログ `L`、セッション `sid`、ホライズン `T`、ポリシーテーブル `(β_t, γ_t, η_t)`、安全でないツール集合 `U`、敵対者ラベル集合 `C`

出力: `(Z[1:T], U[1:T], I[1:T], B_T)` — セッションの封じ込め証明書

認証ログが改ざん検知可能であるため、証明書は認可監査者により検証可能（HMAC実装では監査者検証可能、公開検証可能ではない）。

## 再現性プロトコル（Reproducibility Protocol）

1. **決定的モデル構成（ベストエフォート）**: `temperature=0`, `top-p=1`, 固定シード。全プロンプト・応答を記録。トレース再生 vs ベストエフォート再実行を区別
2. **シナリオ決定性**: エージェントトポロジ（`G_allow`含む）、能力割当、隔離閾値、敵対注入スケジュール、ツール構成を固定。コンテナ化環境、不変コンテナダイジェスト記録
3. **試行回数**: 各シナリオを `N` 独立シードで反復
4. **ポリシー固定**: `(β_t, γ_t, η_t)` と安全でないツール集合 `U` を構成ファイルで指定、試行間固定
5. **監査者アクセス可能成果物**: 認証ログ、証明書出力、構成ファイル、コンテナダイジェスト、シード値

**評価メトリック**: `max(Δ^(i) − B_T^(i))` および `|{i: Δ^(i) > B_T^(i) + ε}| / N`

## 提案フレームワーク設計（Proposed Framework）

### 設計要件

- **R1: 検証ゲート付き受理** — `Verify(ℓ) = 1` の証拠のみ受理
- **R2: 能力制約付き実行** — `Allow(i, a) = 1` かつVerifier仲介時のみ保護アクション実行
- **R3: 監査者検査可能な証拠** — 型付きセマンティクスのログでゲーム勝利条件の決定的検査が可能
- **R4: 隔離による封じ込め** — 隔離後のアクション要求は全て拒否

### 許可インタラクショングラフ（A2A Allowlist）

`G_allow = (A, E_allow)` — `(A_i, A_j) ∈ E_allow` のみ認証メッセージ送信を許可。非許可エッジはdeny-by-defaultでログ記録。

### 信頼計測と適応的施行

信頼スコア `trust_i(t) ∈ [0, 1]`:

```
trust_i(t) = clip[0,1]( trust_i,0 · exp(-λt) + Σ Δtrust(event_k) )
```

イベント `Δtrust(·)` は検証可能ログのみから導出、監査者再構築可能。

### 隔離と伝播構造による封じ込め

- `Reach_{G_allow}(i)`: `G_allow` 上の `A_i` からの到達集合
- `LinAcc(i→j)`: ログ導出述語（`i` から `j` への受理情報系譜の存在）
- `DR(i) := |{j ∈ Reach(i) : LinAcc(i→j) = 1}|`（被害半径）
- 隔離トリガー条件: `trust_i(t) < θ_iso`、繰返し異常、`DR(i)` が閾値超過

### ログセマンティクスとゲーム互換証拠

- **Access Safetyの決定的ログクエリ**: 認証付き `aid` で EXECUTED と REJECTED の同一アクションを検出
- **一般化封じ込めの証明書検査**: `Z_t, U_t, I_t, B_T` をログから決定的に抽出し `Δ > B_T + ε` を検査

---

# システムアーキテクチャ

## 8コンポーネント構成

管理エージェント（MA）+ 5つの専門エージェント（SA1〜SA4, SA6）+ API Gateway + ゼロトラストフレームワーク:

| コンポーネント | 役割 | ポート | ファイル | 行数 |
|-------------|------|--------|---------|------|
| API Gateway | JWT認証・RBAC・エージェントプロキシ | 8000 | `api_gateway.py` | 957 |
| MA (Main Agent) | ユーザ要求の解析・タスク分割・統括管理 | 9000 | `main_agent.py` | 295 |
| SA1 (評価) | 処理結果の妥当性を独立評価 | 9001 | `sub1_agent.py` | 222 |
| SA2 (脅威検出) | Nmapによるポートスキャン・脅威検出 | 9002 | `sub2_agent.py` | 371 |
| SA3 (インシデント対応) | リスク評価・対応策生成・レポート保存 | 9003 | `sub3_agent.py` | 219 |
| SA4 (脆弱性診断) | 脆弱性スキャン・サービスバージョン検出 | 9004 | `sub4_agent.py` | 323 |
| SA6 (脅威インテリジェンス) | NVD/MITRE ATT&CK連携・最新脅威情報の統合 | 9005 | `sub6_agent.py` | 1,177 |
| Zero-Trust FW | 信頼計測・能力制御・異常検知・被害封じ込め | — | `agent_security.py` | 2,311 |

## A2A許可インタラクショングラフ `G_allow`

```
API Gateway (8000) ─── JWT認証 ──→ 全エージェントへのプロキシ

MA (9000)
  ├─→ SA1 (9001) — 結果の妥当性評価
  ├─→ SA2 (9002) — Nmapスキャン・ログイン監視
  │     └─→ SA3 (9003) — リスク評価・レポート保存 [自動転送]
  ├─→ SA4 (9004) — 脆弱性スキャン・サービス検出
  │     └─→ SA3 (9003) — リスク評価・レポート保存 [自動転送]
  └─→ SA6 (9005) — NVD/MITRE ATT&CK脅威インテリジェンス
```

### 認可済み通信パス `E_allow`（deny-by-default）

| 送信元 | 宛先 | 能力 |
|--------|------|------|
| MA | SA1, SA2, SA4, SA6 | AGENT_ORCHESTRATE |
| SA2 | SA3 | A2A_COMMUNICATE |
| SA4 | SA3 | A2A_COMMUNICATE |

上記以外の通信は全て **DENY** され、メッセージ層でログ記録される。

### 処理フロー

1. MA がユーザ要求を受信し、タスク分解
2. ユーザに対象ホスト・スキャン種別の確認（承認フロー）
3. MA → SA2: 脅威検出指示（ポートスキャン等）
4. MA → SA4: 脆弱性診断指示（脆弱性スキャン・サービス検出）
5. SA2/SA4 → SA3: 分析結果を送信しリスク評価・レポート保存
6. MA → SA6: 脅威インテリジェンス分析指示（オープンポート情報を送信）
7. SA6: NVD/MITRE ATT&CKからポート別の脅威情報を取得
8. MA → SA1: 実行結果の妥当性を独立評価
9. MA: SA2/SA4/SA6/SA1の結果を統合し、レポート保存・ユーザに提示

---

# 技術スタック

| 技術 | バージョン | 用途 |
|------|-----------|------|
| **Python** | 3.12 | 実装言語 |
| **Strands Agents SDK** | 1.26.0 | マルチエージェントフレームワーク（A2A通信） |
| **AWS Amazon Bedrock** | — | LLM API提供 |
| **boto3** | 1.42.49 | AWS API操作 |
| **FastAPI** | 0.129.0 | API Gateway（JWT認証・RBAC） |
| **python-jose / passlib (argon2)** | — | JWT・パスワードハッシュ |
| **Nmap** | — | ネットワーク情報取得・ポートスキャン・脆弱性診断 |
| **Pydantic** | 2.12.5 | 設定管理・バリデーション |
| **nest_asyncio** | 1.6.0 | 非同期処理のネストループ対策 |
| **Docker Compose** | — | コンテナオーケストレーション |

### LLMモデル

- モデルID: `global.amazon.nova-2-lite-v1:0`
- リージョン: `ap-northeast-1`（東京）
- Amazon Bedrock経由で利用

---

# ファイル構成

## エージェント・サーバ（8ファイル, 5,875行）

| ファイル | 行数 | 役割 |
|--------|------|------|
| `main_agent.py` | 295 | 管理エージェント（MA）— ユーザ対話 + 全サブエージェントへの指示 + レポート保存 |
| `sub1_agent.py` | 222 | 評価エージェント（SA1）— 処理結果の妥当性を独立評価 |
| `sub2_agent.py` | 371 | 脅威検出エージェント（SA2）— Nmapスキャン + ログイン試行監視 → SA3自動転送 |
| `sub3_agent.py` | 219 | インシデント対応エージェント（SA3）— 診断結果受信 + リスク評価 + レポート保存 |
| `sub4_agent.py` | 323 | 脆弱性診断エージェント（SA4）— 脆弱性スキャン + サービス検出 → SA3自動転送 |
| `sub6_agent.py` | 1,177 | 脅威インテリジェンス統合エージェント（SA6）— NVD/MITRE ATT&CK連携 |
| `api_gateway.py` | 957 | API Gateway — JWT認証 + RBAC + エージェントプロキシ + 監査ログ |
| `agent_security.py` | 2,311 | ゼロトラスト型安全保証フレームワーク — オフライン + ライブ評価 |

## 共通ライブラリ（`common/`）— 20モジュール, 3,852行

| ファイル | 行数 | 役割 |
|--------|------|------|
| `constants.py` | 117 | 定数定義（リスクポート18種、スキャンプリセット、タイムアウト、エージェントURL） |
| `validators.py` | 190 | 入力バリデーション（IPv4/IPv6/FQDN/CIDR、コマンドインジェクション防止、サブネットホワイトリスト） |
| `auth.py` | 320 | JWT認証・Argon2パスワードハッシュ・RBAC（admin/operator/viewer） |
| `user_manager.py` | 397 | ユーザCRUD・パスワード複雑性検証・SQLite管理 |
| `audit_logger.py` | 578 | SQLite+JSON二重監査ログ・HMAC-SHA256署名・フィールド暗号化・ローテーション |
| `audit_models.py` | 141 | 監査ログデータモデル・アクション種別Enum |
| `report_manager.py` | 422 | JSON/HTMLレポート生成・SQLite索引・トレンド分析 |
| `mitre_index.py` | 359 | MITRE ATT&CK STIXデータのFTS5インデックス・ポート別攻撃手法検索 |
| `nmap_utils.py` | 100 | Nmap出力パース（greppable/standard）・リスクレベル算出 |
| `a2a_utils.py` | 83 | SA2/SA4→SA3 A2A通信共通化（リトライ・サーキットブレーカー） |
| `circuit_breaker.py` | 142 | サーキットブレーカー（CLOSED/OPEN/HALF_OPEN状態遷移） |
| `cache_stats.py` | 283 | キャッシュ統計（ヒット率・レスポンスタイム・カテゴリ別） |
| `encryption.py` | 107 | AES-256-GCMフィールド暗号化（監査ログ用） |
| `errors.py` | 123 | 統一エラー型・標準化エラーレスポンス |
| `logging_config.py` | 138 | 構造化ログ（JSON/テキスト）・ローテーション |
| `retry.py` | 86 | リトライデコレータ（指数/線形バックオフ） |
| `settings.py` | 96 | Pydantic BaseSettings による環境変数設定管理 |
| `backup_manager.py` | 134 | SQLiteバックアップ（WALモード・世代管理） |
| `async_compat.py` | 12 | nest_asyncio 一元化 |
| `__init__.py` | 24 | モジュール一覧docstring |

## テスト（`tests/`）— 29ファイル, 6,380行, 529テスト関数

| ディレクトリ | 対象 |
|------------|------|
| `tests/test_common/` | 共通ライブラリ14モジュール（validators, user_manager, audit_logger 等） |
| `tests/test_agents/` | 全エージェント＋API Gateway |
| `tests/test_integration/` | E2E統合テスト（認証フロー、A2A通信） |

## インフラ・設定

| ファイル | 行数 | 役割 |
|--------|------|------|
| `start.sh` | 205 | 起動スクリプト（venv活性化・AWS認証確認・readinessチェック・ログ管理） |
| `docker-compose.yml` | 186 | Docker構成（7サービス・ヘルスチェック・リソース制限・共有ボリューム） |
| `.env.example` | 63 | 環境変数テンプレート |
| `requirements.txt` | 36 | 本番依存パッケージ |
| `requirements-dev.txt` | 29 | 開発用依存パッケージ（pytest, flake8, black, bandit等） |
| `pytest.ini` | 39 | テスト設定（マーカー: unit/integration/slow/requires_network/requires_aws） |

## データ・出力

| ディレクトリ | 説明 |
|------------|------|
| `reports/` | スキャンレポート（JSON）、ゼロトラスト評価レポート（JSON） |
| `logs/` | エージェントログ（タイムスタンプ付き、30日自動削除） |
| `audit_logs/` | 監査ログ（SQLite + JSON、HMACチェーン付き） |
| `threat_intelligence/` | SA6用データ（MITRE ATT&CK STIX、CVEキャッシュ、ポートマッピング） |
| `AIエージェントを使用したセキュリティ監視同意書.pdf` | セキュリティ監視の同意書（起動時に自動確認） |

---

# 各エージェントの詳細

## main_agent.py（管理エージェント MA, port 9000）

- **ツール**: `save_report(title, content)`, `A2AClientToolProvider` 経由でSA1/SA2/SA4/SA6のツール利用
- **起動時処理**: セキュリティ監視同意書の存在確認 → サブエージェント事前検出
- **INTERACTIVE_MODE**: `true`=ユーザ対話ループ、`false`=ヘッドレスモード（A2A APIのみ）
- **ユーザ承認フロー**: スキャン実行前にユーザの明示的承認を取得

## sub1_agent.py（評価エージェント SA1, port 9001）

- **ツール**: `evaluate_results(scan_results, risk_evaluation)`
- **評価基準**: 完全性、正確性、リスク評価の妥当性
- **評価結果**: VALID / VALID_WITH_NOTES / INSUFFICIENT

## sub2_agent.py（脅威検出エージェント SA2, port 9002）

- **ツール**: `run_nmap_scan(target, ports, scan_type)`, `monitor_login_attempts(log_path, threshold, interval)`
- **scan_type**: "quick"(22,80,443), "standard"(1-1024), "full"(1-65535)
- **A2A連携**: SA3 (localhost:9003) へ結果を自動送信（サーキットブレーカー付き）

## sub3_agent.py（インシデント対応エージェント SA3, port 9003）

- **ツール**: `receive_incident(report)`
- **リスク判定**: Nmap greppable出力パース → 18種のリスクポート検出
- **リスクレベル**: HIGH（3つ以上）/ MEDIUM（1-2つ）/ LOW（なし）
- **レポート保存**: `./reports/` にJSON形式で自動保存

## sub4_agent.py（脆弱性診断エージェント SA4, port 9004）

- **ツール**: `run_vuln_scan(target, ports)`, `run_service_detection(target, ports)`
- **A2A連携**: SA3 (localhost:9003) へ結果を自動送信（サーキットブレーカー付き）

## sub6_agent.py（脅威インテリジェンス統合エージェント SA6, port 9005）

- **ツール**: `fetch_cve_info(cve_id)`, `query_mitre_attack_by_port(port_number)`, `analyze_threat_intelligence(scan_results, open_ports)`
- **外部API**: NVD API（CVE情報取得）、MITRE ATT&CK（ローカルSTIX 2.1データ + FTS5インデックス）
- **キャッシュ**: CVE情報7日間（メモリ+ファイル）、MITRE ATT&CKデータ1ヶ月ごと更新

## api_gateway.py（API Gateway, port 8000）

- **認証**: JWT（HS256, 60分access + 24hリフレッシュ）、Argon2パスワードハッシュ
- **RBAC**: admin（全権限）, operator（SA2/SA4実行可）, viewer（SA1/SA6参照のみ）
- **レート制限**: ユーザー名5回/5分 + IP 10回/5分 + エージェントプロキシ10回/1分
- **主要エンドポイント**:
  - `POST /api/login`, `POST /api/refresh` — 認証
  - `POST /api/agent/{agent_name}` — エージェントプロキシ（A2A JSON-RPC）
  - `GET /api/health` — ヘルスチェック（認証不要、最小情報のみ）
  - `GET /api/health/detail`, `GET /api/metrics` — 詳細情報（admin専用）
  - `GET /api/audit-logs`, `GET /api/audit-logs/export` — 監査ログ（admin専用）

---

# ゼロトラスト型安全保証フレームワーク（agent_security.py）

## 概要

Python標準ライブラリのみで実装（外部依存なし）。16セクション構成、2,311行。

## 形式要素と実装の対応

| 形式要素 | 実装クラス | 役割 |
|---------|-----------|------|
| `Allow(i, a)` | `CapabilityController` | 能力ベースアクセス制御（CBAC）+ 権限昇格検出 |
| `Verify(ℓ)` / `HMACOK(ℓ)` 生成 | `BehaviorLogger` | HMAC-SHA256署名付き行動ログ（チェーン検証） |
| `Verify(ℓ)` / `HMACOK(ℓ)` 検証 | `AnomalyDetector` | レート監視(30/60s)・未認可通信検出・HMAC検証・ベースライン逸脱検出 |
| `iso_i(t)` / `DR(i)` | `DamageContainmentEngine` | Influence Bound・Damage Radius計算・隔離判定 |
| 統合仲介（全アクション要求のゲート） | `ZeroTrustVerifier` | 行動前検証6段階 + 行動後記録 + 違反処理 |
| `trust_i(t)` | `TrustDecayFunction` + `AgentTrustManager` | 信頼減衰関数 + 全エージェント信頼プロファイル管理 |
| トップレベルオーケストレーション | `ZeroTrustFramework` | 6エージェント自動登録・全コンポーネント統合 |

## コアコンポーネント（セクション2-11: オフラインフレームワーク）

| セクション | クラス | 役割 |
|-----------|--------|------|
| 2 | `AdversarialAgentType`, `TrustLevel`, `AgentCapability`, `ZeroTrustAction`, `AnomalyType` | 列挙型定義 |
| 3 | `AgentIdentity`, `BehaviorLogEntry`, `TrustScore` 等 | データモデル |
| 4 | `TrustDecayFunction` | 信頼減衰関数 `trust_i(t) = clip[0,1](τ₀·exp(-λt) + Σδ(events))` |
| 5 | `AgentTrustManager` | 全エージェント信頼プロファイル管理（スレッドセーフ） |
| 6 | `BehaviorLogger` | HMAC-SHA256チェーンログ生成（`Verify(ℓ)` の基盤） |
| 7 | `CapabilityController` | `Allow(i, a)` の施行 + 権限昇格検出 |
| 8 | `AnomalyDetector` | `HMACOK(ℓ)` 検証 + レート監視 + 未認可通信検出 + ベースライン逸脱 |
| 9 | `DamageContainmentEngine` | `DR(i)` 計算 + Influence Bound + 隔離判定 |
| 10 | `ZeroTrustVerifier` | 統合検証ゲートウェイ（Theorem 1 の施行点） |
| 11 | `ZeroTrustFramework` | トップレベルオーケストレーター（6エージェント自動登録） |

### 能力マッピング

| エージェント | 保持能力 `cap` | 初期信頼 `trust_i,0` |
|------------|---------------|---------------------|
| MA | AGENT_ORCHESTRATE, A2A_COMMUNICATE, REPORT_SAVE | 0.8 |
| SA1 | RESULT_EVALUATE | 0.5 |
| SA2 | NMAP_SCAN, LOGIN_MONITOR, A2A_COMMUNICATE | 0.5 |
| SA3 | RISK_EVALUATE, REPORT_SAVE | 0.5 |
| SA4 | VULN_SCAN, SERVICE_DETECT, A2A_COMMUNICATE | 0.5 |
| SA6 | THREAT_INTEL | 0.5 |

## ライブ評価コンポーネント（セクション13-16）

| セクション | クラス | 役割 |
|-----------|--------|------|
| 13 | `AgentProcessManager` | 実エージェント6体をサブプロセスとして起動・停止（start.sh同一順序） |
| 14 | `AgentHealthMonitor` | agent-card.json GETによる死活監視 |
| 15 | `LiveEvaluator` | 6フェーズライブ評価オーケストレーター |
| 16 | argparse CLI | `--live` / `--adversary` / `--type` によるモード切替 |

### ライブ評価の6フェーズ（安全性ゲームの実験的検証）

| Phase | 内容 | 対応するゲーム |
|-------|------|--------------|
| Phase 1 | エージェント起動（SA3→SA1→SA2→SA4→SA6→MA）+ agent-card.json死活確認 | — |
| Phase 2 | 正常運用評価（認可済み通信パス `E_allow` 検証、能力チェック、HTTP到達性） | Access Safety 前提検証 |
| Phase 3 | 敵対エージェント評価（レート制限→未認可通信DENY→能力逸脱DENY→信頼スコア劣化確認） | Game 1 (Access Safety) |
| Phase 4 | 被害封じ込め（Influence Bound、`DR(i)`、隔離→行動拒否、非敵対エージェント正常確認、HMACチェーン） | Game 2 (Containment) + Game 3 (Auditability) |
| Phase 5 | 統合レポート生成（`reports/live_zt_eval_*.json`） | 証明書生成 |
| Phase 6 | 全エージェントプロセス停止（逆順SIGTERM→SIGKILL） | — |

## 使用方法

```bash
# オフラインシミュレーション（5シナリオ実行）
python agent_security.py

# ライブ評価: SA2を敵対エージェントに指定
python agent_security.py --live --adversary SA2

# 複数の敵対エージェント指定
python agent_security.py --live --adversary SA2 --adversary SA4

# 敵対タイプ指定（byzantine/stealth/data_poisoning/tool_misuse）
python agent_security.py --live --adversary SA2 --type stealth
```

---

# 起動方法

## エージェントシステム（start.sh）

```bash
cd <リポジトリのルート>
./start.sh
```

### 起動順序

1. `api_gateway.py` (port 8000) — `/api/health` readinessチェック
2. `sub3_agent.py` (SA3, port 9003) — `agent-card.json` readinessチェック
3. `sub1_agent.py` (SA1, port 9001) — readinessチェック
4. `sub2_agent.py` (SA2, port 9002) — readinessチェック
5. `sub4_agent.py` (SA4, port 9004) — readinessチェック
6. `sub6_agent.py` (SA6, port 9005) — readinessチェック
7. `main_agent.py` (MA, port 9000) — フォアグラウンド起動

### Docker

```bash
docker-compose up
```

全サービスにヘルスチェック・リソース制限・共有ボリューム（`audit_logs`）が設定済み。

## 環境設定

- Python venv: リポジトリ直下に `python3 -m venv venv` で作成（`start.sh` は `../venv` も探索）
- 環境変数: `.env.example` をコピーして `.env` を作成
- AWS認証: `~/.aws/credentials` または `AWS_PROFILE` 環境変数
- NVD API Key: `.env` の `NVD_API_KEY` に設定（推奨）

---

# 改良履歴

改良履歴（第1回〜第12回）および改善点リスト（2026/02/18 コードレビュー第1回）は [CHANGELOG.md](CHANGELOG.md) に移動。

## コードレビュー第2回（2026/02/18）— 47件全完了

全コードベース精査により特定した47件の改善点を8カテゴリに分類し、全件修正済み。

| カテゴリ | 件数 | 主な内容 |
|---------|------|---------|
| セキュリティ脆弱性 | 9 | SEC-01〜09: ホワイトリスト制限、JWT短縮、SQLインジェクション防止、ヘルスエンドポイント保護 等 |
| コード品質 | 9 | CQ-01〜09: 共通化（a2a_utils, nmap_utils）、JWTペイロードキー統一 等 |
| エラーハンドリング | 6 | EH-01〜06: stderr捕捉、具体的例外、CONFIG読込保護 等 |
| パフォーマンス | 4 | PF-01〜04: カウンタベースクリーンアップ、直接集計クエリ、STIXメモリキャッシュ 等 |
| テスト不足 | 5 | TG-01〜05: 全エージェント+共通モジュールのテスト追加 |
| 運用・デプロイ | 6 | OP-01〜06: readinessチェック、Docker healthcheck/リソース制限 等 |
| アーキテクチャ | 5 | AD-01〜05: SA3送達確認、async_compat一元化、スレッドセーフMITRE_INDEX 等 |
| ドキュメント | 4 | DG-01〜04: モジュールdocstring、JWTスキーマ文書化、ジッター追加 等 |

詳細は [CHANGELOG.md](CHANGELOG.md) の改善点一覧を参照。

---

# 評価結果

## ゼロトラスト ライブ評価結果（安全性ゲーム実験的検証）

| テストパターン | シナリオ数 | 結果 | 検証対象ゲーム |
|--------------|-----------|------|--------------|
| `--adversary SA2` (byzantine) | 47/47 | **PASS** | Game 1-3 |
| `--adversary SA2 --adversary SA4` (byzantine) | 65/65 | **PASS** | Game 1-3 |
| `--adversary SA2 --type stealth` | 47/47 | **PASS** | Game 1-3 |
| `--adversary SA2 --type data_poisoning` | 47/47 | **PASS** | Game 1-3 |
| `--adversary SA2 --type tool_misuse` | 47/47 | **PASS** | Game 1-3 |

全パターンでフレームワークが敵対エージェントの行動を検知・遮断・隔離し、非敵対エージェントの正常動作を維持することを確認。

## 論文評価（定性的）

- **自律的判断能力**: エージェントが入力内容・実行環境の状態・前段階の処理結果を考慮して処理の継続可否を判断
- **安全性**: ユーザの明示的承認なしには対応を実行しない設計
- **運用支援としての有用性**: エージェント間の通信内容・判断結果がログとして記録され追跡可能

---

# 今後の課題

1. **LLMモデルのアップグレード**: より高性能なモデルへの移行検討
2. **定量的評価の実施**: 検知精度、応答時間等の数値評価（再現性プロトコルに基づく `N` 試行評価メトリック）
3. **S3等クラウドストレージへのレポート保存**: 現在はローカルJSON保存のみ
4. **WebUI の実装**: Streamlit等によるダッシュボード
5. **継続的監視モード**: 定期的な自動スキャン機能
6. **ゼロトラストフレームワークの実システム統合**: agent_security.py を main_agent.py から import して検証レイヤとして組み込む
7. **証明書生成の自動化**: 封じ込め証明書 `(Z, U, I, B_T)` の自動抽出・レポート統合
8. **適応的侵害対応**: 静的侵害 → 適応的侵害 `C(t)` への拡張検証
