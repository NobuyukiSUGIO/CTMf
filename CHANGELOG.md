# エージェント構成の過不足検討

**検討日**: 2026年02月18日（最終更新: 9バッチ一括改善 + テストスイート317件全合格）
**初回検討**: 2026年02月16日
**対象システム**: Strands Agents を活用した AI エージェントの構築（卒業論文実装）

---

## 目次
1. [現在の構成](#現在の構成)
2. [検討1: 現在のエージェントは適切か？](#検討1-現在のエージェントは適切か)
3. [検討2: 不足しているエージェント](#検討2-不足しているエージェント)
4. [検討3: エージェント間の役割重複](#検討3-エージェント間の役割重複)
5. [検討4: エージェント数の妥当性](#検討4-エージェント数の妥当性)
6. [最終結論](#最終結論)
7. [推奨する改善アクション](#推奨する改善アクション)
8. [実装完了済みの改善項目](#実装完了済みの改善項目)
9. [システムの改善点](#システムの改善点)

---

## 現在の構成

### 6エージェント構成（2026/02/17更新）

| エージェント | ポート | 役割 | 実装状況 |
|------------|--------|------|---------|
| **MA** (main_agent) | 9000 | 管理エージェント | ✅ 実装完了 |
| **SA1** (sub1_agent) | 9001 | 評価エージェント | ⚠️ 要改善 |
| **SA2** (sub2_agent) | 9002 | 脅威検出エージェント | ✅ 実装完了 |
| **SA3** (sub3_agent) | 9003 | インシデント対応エージェント | ✅ 実装完了 |
| **SA4** (sub4_agent) | 9004 | 脆弱性診断エージェント | ✅ 実装完了 |
| **SA6** (sub6_agent) | 9005 | 脅威インテリジェンス統合エージェント | ✅ 実装完了（2026/02/17） |

### システム全体の目的
**PC環境における脅威検知および初期対応を自動化し、従来の人手中心のセキュリティ運用を補完すること**

---

## 検討1: 現在のエージェントは適切か？

### ✅ 適切なエージェント（必須）

#### MA（管理エージェント）
- **必要性**: ◎ 必須
- **理由**:
  - ユーザー対話の窓口として不可欠
  - タスク分解・割り振りの中心的役割
  - 承認フローの管理者（安全性の要）
  - 論文第4章でシステムの中核として明記
- **主要機能**:
  - ユーザーからの自然言語指示を受付
  - サブエージェントへのタスク割り振り
  - スキャン実行前の承認管理
  - 結果統合とレポート保存
- **結論**: **削除不可**

#### SA2（脅威検出エージェント）
- **必要性**: ◎ 必須
- **理由**:
  - ポートスキャン = 攻撃面の可視化（基本的セキュリティ監視）
  - ログイン試行監視 = 継続的な脅威検知
  - 論文の研究目的「PC環境における脅威検知の自動化」の中核
- **主要機能**:
  - Nmapによるポートスキャン（quick/standard/full）
  - ログイン試行の異常検知
  - SA3へのスキャン結果送信
- **人間の役割に例えると**: セキュリティ監視担当者（SOC L1）
- **結論**: **削除不可**

#### SA3（インシデント対応エージェント）
- **必要性**: ◎ 必須
- **理由**:
  - リスク評価（HIGH/MEDIUM/LOW）= 優先順位付け
  - 対応策の提示 = 実用的な運用支援
  - レポート保存 = 追跡可能性の確保
  - 論文第2章「既存研究の課題」で指摘されたリスク評価機能を実装
- **主要機能**:
  - 18種のリスクポート定義に基づく評価
  - リスクレベル判定（HIGH: 3つ以上 / MEDIUM: 1-2つ / LOW: なし）
  - 対応策の提示
  - レポート保存（./reports/risk_evaluation_*.json）
- **人間の役割に例えると**: インシデント対応担当者（SOC L2）
- **結論**: **削除不可**

#### SA4（脆弱性診断エージェント）
- **必要性**: ◎ 必須
- **理由**:
  - SA2（基本スキャン）との役割分担が明確
  - 脆弱性スクリプト = 既知の脆弱性検出（深層診断）
  - サービスバージョン検出 = 攻撃者の事前情報収集を先回り
  - 論文第4章で独立した専門エージェントとして設計
- **主要機能**:
  - Nmap脆弱性スクリプト（--script vuln）による診断
  - サービスバージョン検出（-sV）
  - SA3への診断結果送信
- **SA2との違い**:
  | 観点 | SA2（脅威検出） | SA4（脆弱性診断） |
  |------|----------------|------------------|
  | スキャン深度 | 浅い（ポートの開閉） | 深い（脆弱性の有無） |
  | 実行時間 | 短い（数十秒〜数分） | 長い（数分〜十数分） |
  | 検出対象 | 開いているポート | 既知の脆弱性・サービスバージョン |
  | 用途 | 日常的な監視 | 定期的な詳細診断 |
- **人間の役割に例えると**: 脆弱性診断士（ペネトレーションテスター）
- **結論**: **削除不可**

### ⚠️ 再検討が必要なエージェント

#### SA1（評価エージェント）
- **必要性**: △ 条件付き
- **現在の役割**:
  - SA2/SA3の処理結果を独立評価
  - 完全性・正確性のチェック
  - 見落とし防止
- **評価基準**:
  - `VALID`: 問題なし（そのまま使用可能）
  - `VALID_WITH_NOTES`: 有効だが要注意（推奨事項あり）
  - `INSUFFICIENT`: 不十分（再実行推奨）

#### SA1の問題点

1. **実装の不完全性**
   - 現在MAから実際に呼び出されていない（コード上は存在するが未使用）
   - A2A通信は可能だが、フローに組み込まれていない

2. **評価ロジックの単純性**
   - 単なる存在チェック程度（高度な判断はしていない）
   - 現在の評価項目:
     - スキャン結果が空でないか
     - リスク評価が空でないか
     - リスクレベル（HIGH/MEDIUM/LOW）が含まれているか
     - Nmap形式のデータが含まれているか

3. **LLMモデルの限界**
   - Nova 2 Liteは軽量モデルで評価精度に限界
   - より高性能なモデル（Claude 3.5 Sonnet等）が必要

#### SA1の改善案

- **案1（強化）**: より高性能なモデル（Claude 3.5 Sonnet等）を使用して評価精度を向上
- **案2（簡素化）**: SA3のリスク評価ロジックを強化し、SA1を削除
- **案3（再設計）**: クロスチェック機能として、SA2→SA3→SA1の順で自動的に評価フローを構築

#### 論文との整合性

- **論文での位置づけ**:
  - 第4章では「SA1は処理結果を評価する評価エージェント」と明記
  - 既存研究（Security Copilot等）にない独自性を主張
  - **しかし第6章（評価）では定性的評価のみで、SA1の有効性は未検証**

#### 結論

- **論文の観点**: 削除すると論文の主張（既存研究との差別化）が弱まる
- **実用の観点**: 現状では効果が限定的
- **推奨**: **維持するが、実装を強化すべき**
  1. MAからSA1を実際に呼び出すフローを構築
  2. 評価ロジックを強化（論理的矛盾検出、リスクレベル妥当性検証等）
  3. より高性能なモデルの使用を検討

---

## 検討2: 不足しているエージェント

### 🔴 追加を検討すべきエージェント

#### SA5（自動対応エージェント）
- **役割**: SA3が提示した対応策を実際に実行
- **必要性**: △ 将来的に必要
- **理由**:
  - 現状: SA3は「対応策を提示」するのみ（実行はしない）
  - 自動化の最終段階として、承認後の対応実行が必要
  - 具体的な実行内容:
    - ファイアウォールルールの追加
    - リスクのあるポートのクローズ
    - サービスの停止・再起動
    - パッチ適用の自動化
- **懸念点**:
  - 破壊的操作のリスク（誤判断による正常サービスの停止）
  - 承認フローの複雑化
  - テスト環境での十分な検証が必要
- **論文との関係**:
  - 第7章「今後の課題」に含めるべき内容
  - 現段階では不要（提案だけで十分）
- **結論**: **現時点では不要。将来の拡張として検討**

#### SA6（脅威インテリジェンス統合エージェント）✅ 実装完了（2026/02/17）
- **役割**: 外部の脅威情報（CVE、MITRE ATT&CK等）と連携
- **必要性**: ◎ 高度化に必須
- **実装状況**: ✅ **完全実装済み**
- **実装された機能**:
  - ✅ NVD（National Vulnerability Database）API v2.0連携
    - CVE情報の自動取得
    - キャッシュ機能（7日間TTL）
    - レート制限対応（API Key使用時: 50 req/30s、未使用時: 5 req/30s）
  - ✅ MITRE ATT&CK フレームワーク連携
    - STIX 2.1形式データ（enterprise-attack.json, 49MB）
    - ポート番号→攻撃手法マッピング（21ポート対応）
  - ✅ 脅威インテリジェンス分析
    - CVE詳細情報取得（CVSS、深刻度、説明）
    - ポート→攻撃手法クエリ
    - 包括的な脅威分析
  - ✅ リスクポート定義の自動更新提案
    - MITRE ATT&CKデータ分析による追加候補検出
    - 未使用ポートの削除候補検出
    - 更新提案の履歴管理
  - ✅ 最近のCVE情報取得
    - 任意の日数範囲で最新CVEを取得
    - キーワード検索対応
    - キャッシュ機能（1日間TTL）
- **技術実装**:
  - ファイル: `sub6_agent.py`（ポート 9005）
  - 設定: `threat_intelligence/config.json`
  - マッピング: `threat_intelligence/port_to_attack_mapping.json`（v1.1）
  - MITRE データ: `threat_intelligence/enterprise-attack.json`
  - キャッシュ: `threat_intelligence/cve_cache/`, `threat_intelligence/recent_cves_cache.json`
  - 履歴: `threat_intelligence/risky_ports_history/`
- **環境変数**: `NVD_API_KEY`（~/.bashrc、start.shで自動読込）
- **論文への影響**:
  - 既存研究（Security Copilot）との差別化が明確に
  - 最新の脅威情報に基づく動的なリスク評価が可能
- **結論**: ✅ **実装完了。システムの高度化に成功**

#### SA7（レポート生成・可視化エージェント）
- **役割**: 診断結果をダッシュボードやグラフで可視化
- **必要性**: △ 運用性向上に有効
- **理由**:
  - 現状: JSONファイルとコンソール出力のみ
  - 論文第7章「今後の課題」でWebUIの実装を言及
  - 非専門家にもわかりやすい形で提示
- **期待される機能**:
  - リアルタイムダッシュボード
  - リスクレベルの可視化（グラフ、チャート）
  - 時系列での脅威トレンド表示
  - レポートのPDF/HTML出力
- **実装の課題**:
  - Streamlit等のWebフレームワークが必要
  - リアルタイム更新の仕組み
  - セキュリティ（認証・アクセス制御）
- **結論**: **現時点では不要。WebUI実装時に検討**

---

## 検討3: エージェント間の役割重複

### ⚠️ 重複の可能性がある箇所

#### 1. SA2とSA4の境界

**現状**:
- SA2: 基本的なポートスキャン（quick/standard/full）
- SA4: 脆弱性スキャン（--script vuln）+ サービス検出（-sV）

**問題点**:
- 両方ともNmapを使用（ツールの重複）
- ポートスキャンとサービス検出の境界が曖昧

**検討結果**:
- **現状維持が適切**
- **理由**: スキャンの深度が異なる（浅い監視 vs 深い診断）
- **役割分担**:
  - SA2は日常的監視（軽量・高頻度）
  - SA4は定期的な詳細診断（重量・低頻度）
  - この分離により、システム負荷の分散と柔軟な運用が可能

#### 2. SA3とSA1の境界

**現状**:
- SA3: リスク評価（18種ポート定義 + HIGH/MEDIUM/LOW判定）
- SA1: SA3の評価結果を再評価

**問題点**:
- SA1が実際に使われていない
- SA3のロジックが十分に堅牢であればSA1は不要？

**検討結果**:
- **SA1を実装強化して活用する**
- **理由**:
  - SA3の判定ミスや見落としをチェック（ダブルチェック）
  - 異なるモデルを使用してクロスバリデーション
  - 人間の運用における「品質管理担当者（QA）」の役割
- **具体的な改善**:
  - SA3処理完了後、自動的にSA1が評価を開始
  - リスクレベルの妥当性検証（例: リスクポート3つでLOWは矛盾）
  - 論理的な矛盾検出（例: 開いているポートがないのにHIGH評価）

---

## 検討4: エージェント数の妥当性

### 参考: 他のマルチエージェントシステム

| システム | エージェント数 | 構成 |
|---------|--------------|------|
| **Security Copilot** | 1 | 単一の大規模AIエージェント（マルチエージェント構成ではない） |
| **AI2** | 2 | AI + 人間のハイブリッド型 |
| **一般的なマルチエージェントシステム** | 3〜7 | タスク分割型 |

### 本研究の6エージェントの評価（2026/02/17更新）

| 観点 | 評価 | 理由 |
|------|------|------|
| **多すぎる？** | ✗ | 各エージェントの役割が明確で重複が少ない |
| **少なすぎる？** | ✗ | 基本的な機能は網羅され、SA6で脅威インテリジェンスも統合 |
| **適切** | ✓ | 論文で主張する「機能分担を明確にした構成」として妥当 |

### エージェント数の利点

1. **タスク分割による処理の明確化**
   - 各エージェントが専門分野に特化
   - 責任範囲が明確（デバッグ・保守が容易）

2. **専門化による精度向上**
   - SA2: 脅威検出の専門家
   - SA4: 脆弱性診断の専門家
   - SA3: インシデント対応の専門家
   - SA1: 品質保証の専門家
   - SA6: 脅威インテリジェンスの専門家（新規追加）

3. **拡張性および保守性**
   - 疎結合設計（各エージェントは独立して動作）
   - 新しいエージェントの追加が容易（SA6で実証）
   - 個別のアップデートが可能

4. **既存研究との差別化**（SA6追加による効果）
   - 最新の脅威情報に基づく動的なリスク評価
   - CVEデータベースとの連携
   - MITRE ATT&CK フレームワークとの統合

---

## 最終結論

### ✅ 削除すべきエージェント: なし
- 全エージェントが論文第4章で設計された役割を担っている
- 削除すると論文の主張が弱まる
- 現在の6エージェント構成は**適切**（SA6追加により強化）

### ⚠️ 改善すべきエージェント: SA1（評価エージェント）

#### 改善が必要な理由
1. 現在MAから実際に呼び出されていない
2. 評価ロジックが単純（存在チェック程度）
3. LLMモデルの限界（Nova 2 Lite）

#### 具体的な改善策

##### 1. 実装の完成
- MAからSA1を実際に呼び出すフローを構築
- 処理フロー:
  ```
  SA2/SA4 → SA3（リスク評価） → SA1（評価検証） → MA（結果統合）
  ```

##### 2. 評価ロジックの強化
- **完全性チェック（現在実装済み）**:
  - スキャン結果が空でないか
  - リスク評価が空でないか

- **正確性チェック（強化が必要）**:
  - リスクレベルの妥当性検証
    - 例: リスクポート3つ → HIGHは妥当、LOWは矛盾
    - 例: リスクポート0個 → LOWは妥当、HIGHは矛盾
  - 論理的矛盾の検出
    - 例: 開いているポートがないのにリスクポート検出
  - Nmap出力形式の検証

- **推奨事項チェック（新規追加）**:
  - 対応策の具体性検証
  - 緊急性の判断の妥当性

##### 3. モデルの変更検討
- 現在: Amazon Nova 2 Lite（軽量モデル）
- 検討: Claude 3.5 Sonnet（高性能モデル）
- トレードオフ:
  - 精度向上 vs コスト増加
  - レスポンス時間の変化

##### 4. 自動化
- SA3の処理完了後、自動的にSA1が評価を開始
- 評価結果をMAに返却
- ユーザーへの報告に評価結果を含める

### 💡 将来的に追加を検討すべきエージェント

| エージェント | 優先度 | 実装状況 | 理由 |
|------------|--------|---------|------|
| **SA5（自動対応）** | 中 | 未実装（論文提出後） | 対応の自動実行（論文第7章「今後の課題」） |
| **SA6（脅威インテリジェンス）** | ★完了★ | ✅ 実装完了（2026/02/17） | 外部データベース連携（既存研究との差別化） |
| **SA7（可視化）** | 低 | 未実装（WebUI実装時） | ダッシュボード・レポート生成 |

---

## 推奨する改善アクション

### 優先度：高（卒業論文提出前に実施すべき）

#### 1. SA1の実装完成

**目的**: 論文で主張する「独立評価機能」を実際に動作させる

**実施内容**:
- main_agentのシステムプロンプトに評価フローを追加
- main_agentのツールリストにSA1へのA2A通信を追加
- 処理フロー:
  1. SA2/SA4が診断を実行
  2. SA3がリスク評価を実行
  3. **MAがSA1に評価を依頼**（新規追加）
  4. SA1が評価結果を返却
  5. MAが総合レポートを保存

**実装箇所**:
- `main_agent.py`: システムプロンプトとA2A通信ロジック
- `sub1_agent.py`: 評価ロジックの強化（既存）

**期待される効果**:
- 論文第6章の評価結果に「SA1による検証結果」を追加可能
- 既存研究との差別化が明確になる

#### 2. SA1の評価ロジック強化

**目的**: 単なる存在チェックから、実用的な妥当性検証へ

**実施内容**:
- リスクレベルの妥当性検証ロジックを追加
  ```python
  # 例: sub1_agent.py の evaluate_results 関数
  if len(risky_ports) >= 3 and "LOW" in risk_evaluation:
      evaluation["issues"].append("リスクポート3つ以上でLOW評価は矛盾")
  ```
- 論理的矛盾の検出ロジックを追加
- 対応策の具体性チェック

**実装箇所**:
- `sub1_agent.py`: `evaluate_results()` 関数

**期待される効果**:
- 誤判定の検出（品質保証）
- システムの信頼性向上

### 優先度：中（論文提出後に実施可能）

#### 3. SA1のモデル変更検討

**目的**: 評価精度の向上

**実施内容**:
- Amazon Nova 2 Lite → Claude 3.5 Sonnet に変更
- コスト・レスポンス時間の評価

**実装箇所**:
- `sub1_agent.py`: モデル定義部分

**トレードオフ**:
- 精度向上 vs コスト増加（要検討）

#### 4. SA1の自動実行フロー構築

**目的**: ユーザーが手動で評価を依頼しなくても自動実行

**実施内容**:
- SA3処理完了後、自動的にSA1が起動
- 評価結果をMAに自動返却

**実装箇所**:
- `main_agent.py`: タスク実行フロー

### 優先度：低（将来的な拡張）

#### 5. 追加エージェントの実装

**SA5（自動対応エージェント）**:
- 論文第7章「今後の課題」に記載
- 実装は論文提出後

**SA6（脅威インテリジェンス統合）**: ✅ **実装完了（2026/02/17）**
- ✅ NVD API v2.0連携完了
- ✅ MITRE ATT&CK フレームワーク連携完了
- ✅ ポート→攻撃手法マッピング（21ポート）
- ✅ CVE情報取得・キャッシュ機能
- ✅ リスクポート定義自動更新提案機能
- ✅ 最近のCVE情報取得機能
- **さらなる拡張の検討事項**:
  - リアルタイム自動更新（バックグラウンドジョブ）
  - 脅威トレンド分析機能
  - データ信頼性検証の強化

**SA7（可視化エージェント）**:
- WebUI実装時に検討
- Streamlit等のフレームワーク使用

---

## 総合評価

| 項目 | 評価 | コメント |
|------|------|---------|
| **エージェント数** | ✓ 適切 | 6エージェントは過不足なし（SA6追加済み） |
| **役割分担** | ✓ 明確 | 重複は最小限（SA2/SA4/SA6の分離は適切） |
| **論文との整合性** | ✓ 高い | 第4章の設計を忠実に実装 + SA6で強化 |
| **実装の完成度** | ○ 改善中 | SA1が未活用（優先的に改善すべき）、SA6は実装完了 |
| **拡張性** | ✓ 高い | 疎結合設計で追加容易（SA6で実証） |
| **既存研究との差別化** | ○ 改善 | SA6実装で強化、SA1活用でさらに強化可能 |

---

## 実装完了済みの改善項目

### ✅ SA6（脅威インテリジェンス統合エージェント）- 2026/02/17完了

#### 実装概要
検討ファイル（Kentou_20260216.md）の「優先度：高」として位置づけられていたSA6を完全実装。

#### 実装された機能

##### 1. NVD（National Vulnerability Database）API連携
- **API バージョン**: NVD API v2.0
- **認証**: API Key対応（環境変数 `NVD_API_KEY`）
- **レート制限**:
  - API Key使用時: 50 requests/30秒
  - API Key未使用時: 5 requests/30秒
- **キャッシュ機能**:
  - CVE情報: 7日間TTL
  - 最近のCVE情報: 1日間TTL
- **実装ツール**:
  - `fetch_cve_info(cve_id)`: 指定されたCVE IDの詳細情報を取得
  - `fetch_recent_cves(days, keyword)`: 最近N日間に公開されたCVEを取得

##### 2. MITRE ATT&CK フレームワーク連携
- **データ形式**: STIX 2.1（enterprise-attack.json, 49MB）
- **マッピング**: ポート番号 → 攻撃手法（Technique ID）
- **対応ポート数**: 21ポート
  - FTP(21), SSH(22), Telnet(23), SMTP(25), DNS(53), HTTP(80), POP3(110),
    MSRPC(135), NetBIOS(139), IMAP(143), HTTPS(443), SMB(445),
    MSSQL(1433), Oracle(1521), MySQL(3306), RDP(3389), PostgreSQL(5432),
    VNC(5900), Redis(6379), HTTP Proxy(8080), MongoDB(27017)
- **実装ツール**:
  - `query_mitre_attack_by_port(port)`: ポート番号から攻撃手法を取得

##### 3. 脅威インテリジェンス統合分析
- **実装ツール**:
  - `analyze_threat_intelligence(ports)`: 複数ポートの包括的な脅威分析
- **分析内容**:
  - 各ポートのCVE情報
  - 各ポートのMITRE ATT&CK Technique
  - 総合的なリスク評価

##### 4. リスクポート定義の自動更新提案
- **実装ツール**:
  - `update_risky_ports_definition()`: MITRE ATT&CKデータに基づいてリスクポート定義を更新
- **機能**:
  - 現在の21ポートマッピングを分析
  - MITRE ATT&CKデータから追加候補を検出（頻度≥2回言及）
  - 未使用ポートの削除候補を検出
  - 提案を履歴として保存（`risky_ports_history/update_proposal_*.json`）

##### 5. 最近のCVE情報取得
- **実装ツール**:
  - `fetch_recent_cves(days, keyword)`: 最近N日間に公開されたCVEを取得
- **機能**:
  - 日数範囲指定（デフォルト: 7日間）
  - キーワード検索対応
  - 上位20件のCVEを返却（CVE ID、CVSS、深刻度、説明）
  - キャッシュ機能（1日間TTL）

#### 技術実装詳細

**ファイル構成**:
```
sub6_agent.py               # SA6メインプログラム（ポート 9005）
threat_intelligence/
  ├── config.json           # 設定ファイル
  ├── port_to_attack_mapping.json  # ポート→攻撃手法マッピング（v1.1）
  ├── enterprise-attack.json       # MITRE ATT&CK STIX 2.1データ
  ├── cve_cache/            # CVE情報キャッシュディレクトリ
  ├── recent_cves_cache.json       # 最近のCVEキャッシュ
  └── risky_ports_history/  # リスクポート更新提案履歴
```

**環境変数**:
- `NVD_API_KEY`: NVD API Key（~/.bashrcから自動読込）

**start.shへの統合**:
- SA6の起動処理を追加（5/6番目）
- NVD API Keyの自動読込機能を追加

**CLAUDE.mdの更新**:
- 5エージェント構成 → 6エージェント構成に更新
- SA6の詳細情報を追加

#### テスト結果

**テスト1: fetch_recent_cves**
- ✅ 成功: 1,187件のCVEを取得、上位20件を返却
- ✅ キャッシュ保存成功

**テスト2: update_risky_ports_definition**
- ✅ 成功: 21個のポートを分析
- 追加候補: 0個
- 削除候補: 2個
- 提案を `update_proposal_20260217_115305.json` に保存

**テスト3: システム統合**
- ✅ start.shから正常起動
- ✅ MA（main_agent）からのA2A通信成功
- ✅ ポート 21, 22, 80, 445, 631 の脅威インテリジェンス分析成功

#### 期待される効果

1. **既存研究との差別化が明確**
   - Security CopilotやAI2にない脅威インテリジェンス統合機能
   - 最新の脅威情報に基づく動的なリスク評価

2. **リスクポート定義の動的更新**
   - ハードコードされた18種から、MITRE ATT&CKベースの21種+自動更新提案へ

3. **CVE情報の即時取得**
   - 検出されたポートの既知脆弱性を即座に確認可能

4. **システムの高度化**
   - 静的な脅威検出から、動的な脅威インテリジェンス統合へ

#### 今後の拡張可能性

- リアルタイム自動更新（バックグラウンドジョブ）
- 脅威トレンド分析機能
- データ信頼性検証の強化
- 他の脅威インテリジェンスフィード（VirusTotal、AlienVault等）との統合

---

## まとめ

### 現在の6エージェント構成の評価
- **論文の研究目的に対して適切**
- 各エージェントの役割が明確で重複が少ない
- 削除すべきエージェントはなし
- ✅ **SA6（脅威インテリジェンス統合）実装完了**（2026/02/17）

### 最優先の改善事項
1. **SA1（評価エージェント）の実装完成**
   - MAからSA1を実際に呼び出すフローを構築
   - 評価ロジックの強化
   - 論文で主張する「独立評価機能」を実際に動作させる

### 期待される効果
- 論文の主張（既存研究との差別化）が強固になる
- システムの信頼性が向上（ダブルチェック機能）
- 第6章の評価結果に具体的な検証データを追加可能

### 実装完了した改善項目
- ✅ **SA6（脅威インテリジェンス統合エージェント）**（2026/02/17）
  - NVD API v2.0連携
  - MITRE ATT&CK フレームワーク連携
  - CVE情報取得・キャッシュ機能
  - リスクポート定義自動更新提案機能
  - 最近のCVE情報取得機能

### 将来的な拡張
- SA5（自動対応）、SA7（可視化）の追加を検討
- SA6のさらなる機能拡張（リアルタイム更新 ✅ 完了、脅威トレンド分析）
- 論文第7章「今後の課題」に記載

---

### ✅ システム基盤の強化（7項目の改善）- 2026/02/17完了

#### 実装概要
Kentou_20260216.mdの検討結果に基づき、優先度マトリックスに従って高優先度4項目（#12-15）と中優先度3項目（#16-18）を実装。システムの安定性、運用性、可視性、追跡性を大幅に向上。

#### 実装された機能

##### #12 SA3のA2A対応（高優先度）
- **実装内容**: main_agent.pyのAGENT_URLsにSA3（http://localhost:9003）を追加
- **効果**: MAからSA3へのA2A通信が可能になり、将来的な拡張の準備が整備
- **テスト結果**: ✅ エージェントカード取得成功、receive_incidentツールが正常公開

##### #13 EOFError対策（高優先度）
- **実装内容**:
  - 環境変数 `INTERACTIVE_MODE` を導入（デフォルト: true）
  - インタラクティブモード（対話型）とヘッドレスモード（A2A APIのみ）を実装
- **効果**: バックグラウンド実行時のクラッシュが解消、systemd等のサービス化が可能に
- **テスト結果**: ✅ ヘッドレスモードで全6エージェントが正常起動、EOFErrorなし

##### #14 エラーハンドリングの強化（高優先度）
- **実装内容**:
  - `common/retry.py` を新規作成（指数バックオフ付きリトライデコレータ）
  - sub6_agent.pyのNVD API呼び出しにリトライ機構を適用
  - キャッシュ破損時の自動削除・再取得機能を追加
- **効果**: 一時的なネットワーク障害に対する耐性が向上、API呼び出しの成功率向上
- **テスト結果**: ✅ 指数バックオフで3回試行、エラーログ正常出力

##### #15 ログ管理の統一（高優先度）
- **実装内容**:
  - `common/logging_config.py` を新規作成
  - 構造化ログ（JSON形式）を実装
  - ログローテーション機能（10MB/ファイル、5世代保持）
- **効果**: 障害調査が容易に、ログの自動解析が可能に、ディスク容量の節約
- **テスト結果**: ✅ JSON形式のログが正常出力、各レベル（INFO/WARNING/ERROR）で正常記録

##### #16 MITRE ATT&CK自動更新（中優先度）
- **実装内容**:
  - `auto_update_mitre_attack()` 関数を追加
  - GitHubから最新のMITRE ATT&CK STIX 2.1データを取得
  - SHA256ハッシュによる差分検出（更新が必要な場合のみダウンロード）
  - バックアップ作成とロールバック機能
  - 7日ごとに自動更新（ポート定義更新と同時）
- **効果**: 最新の脅威情報を常に保持、手動更新作業の削減、脅威検知精度の向上
- **テスト結果**: ✅ GitHubから最新データ取得、ハッシュ比較による差分検出確認

##### #17 統一設定管理（中優先度）
- **実装内容**:
  - `.env.example` を新規作成（20以上の設定項目を記載）
  - `common/settings.py` を新規作成（pydantic-settingsによる型安全な設定管理）
  - シングルトンパターンで設定を一元管理
- **効果**: 環境ごとの設定変更が容易、設定の一元管理、型安全性の向上
- **テスト結果**: ✅ 設定が正常に読み込まれ、デフォルト値が正しく適用

##### #18 レポート管理の強化（中優先度）
- **実装内容**:
  - `common/report_manager.py` を新規作成
  - マルチフォーマット出力（JSON/HTML）
  - SQLiteデータベースによる管理（レポート履歴の保存・検索）
  - HTMLレポートはスタイル付き（リスクレベル別カラーコーディング）
- **効果**: 非技術者でもレポートを閲覧可能、レポート履歴の追跡が容易、データ分析の基盤整備
- **テスト結果**:
  - ✅ スタイル付きHTMLレポートが正常生成
  - ✅ SQLiteデータベースに保存され、検索機能も正常動作

#### 新規作成ファイル

| ファイル | 役割 | サイズ |
|---------|------|--------|
| `common/__init__.py` | パッケージ初期化ファイル | 29 bytes |
| `common/retry.py` | リトライメカニズム | 1.2 KB |
| `common/logging_config.py` | 構造化ログ | 2.1 KB |
| `common/settings.py` | 統一設定管理 | 2.5 KB |
| `common/report_manager.py` | レポート管理 | 9.2 KB |
| `.env.example` | 環境変数テンプレート | 1.4 KB |

#### テスト結果サマリー

全7項目のテストを実施し、すべて正常に動作することを確認：

| # | 改善項目 | 優先度 | テスト結果 |
|---|---------|--------|----------|
| 12 | SA3のA2A対応 | 高 | ✅ 成功 |
| 13 | EOFError対策 | 高 | ✅ 成功 |
| 14 | エラーハンドリング | 高 | ✅ 成功 |
| 15 | ログ管理 | 高 | ✅ 成功 |
| 16 | MITRE自動更新 | 中 | ✅ 成功 |
| 17 | 設定管理 | 中 | ✅ 成功 |
| 18 | レポート管理 | 中 | ✅ 成功 |

#### 期待される効果

1. **安全性の向上**: ヘッドレスモードにより、バックグラウンド実行時のクラッシュを防止
2. **運用性の向上**: 統一設定管理により、環境ごとの設定変更が容易に
3. **可視性の向上**: HTML形式のレポートにより、非技術者でも結果を確認可能
4. **追跡性の向上**: SQLiteデータベースによるレポート履歴管理と検索
5. **信頼性の向上**: リトライメカニズムにより、一時的な障害に対する耐性が向上
6. **保守性の向上**: 構造化ログにより、障害調査が容易に
7. **鮮度の向上**: MITRE ATT&CKデータの自動更新により、最新の脅威情報を維持

#### 詳細な実装記録

実装の詳細は CLAUDE.md の「2026/02/17 第7回改良」セクションを参照。

---

### ✅ 認証・権限管理の実装 - 2026/02/17完了

#### 実装概要
セキュリティ向上のため、JWT認証とロールベースアクセス制御（RBAC）を実装。A2A通信に認証がなく誰でもアクセス可能だった問題を解決。

#### 実装された機能

##### 1. 認証基盤（common/auth.py）
- **JWT認証**: JSON Web Token（HS256アルゴリズム）によるトークンベース認証
- **パスワードハッシュ化**: Argon2による安全なハッシュ化（bcryptより新しく、セキュリティが高い）
- **トークン有効期限**: 24時間
- **RBAC**: 3つのロール（admin, operator, viewer）と権限制御

##### 2. ユーザー管理（common/user_manager.py）
- **SQLiteデータベース**: ユーザー情報を永続化
- **デフォルトユーザー**:
  - `admin / admin123`: 管理者（全権限）
  - `operator / operator123`: オペレーター（スキャン実行可能）
  - `viewer / viewer123`: 閲覧者（閲覧のみ）
- **機能**: ユーザー作成・更新・削除、パスワード変更、認証、最終ログイン記録

##### 3. APIゲートウェイ（api_gateway.py）
- **FastAPIベース**: 認証付きAPIゲートウェイ（ポート: 8000）
- **Swagger UI**: 対話的APIドキュメント（http://localhost:8000/docs）
- **エンドポイント**:
  - 認証: ログイン、ユーザー情報取得
  - ユーザー管理: 一覧・作成・更新・削除（admin専用）
  - エージェントプロキシ: 認証されたユーザーのみアクセス可能
  - システム情報: ヘルスチェック、ロール一覧、エージェント一覧

##### 4. ロール別アクセス制御
- **viewer**: SA1, SA6のみアクセス可能（閲覧のみ）
- **operator**: SA1, SA2, SA4, SA6にアクセス可能（スキャン実行可能）
- **admin**: 全エージェントにアクセス可能 + ユーザー管理

#### 新規作成ファイル

| ファイル | 役割 | サイズ |
|---------|------|--------|
| `common/auth.py` | JWT認証・RBAC | 7.8 KB |
| `common/user_manager.py` | ユーザー管理（SQLite） | 9.1 KB |
| `api_gateway.py` | 認証付きAPIゲートウェイ | 15.2 KB |
| `requirements.txt` | 依存関係リスト | 0.7 KB |

#### テスト結果サマリー

全機能のテストを実施し、すべて正常に動作することを確認：

| # | テスト項目 | テスト結果 |
|---|-----------|----------|
| 1 | パスワードハッシュ化（Argon2） | ✅ 成功 |
| 2 | JWT認証（トークン生成・検証） | ✅ 成功 |
| 3 | ユーザー管理（デフォルトユーザー作成） | ✅ 成功 |
| 4 | ログインAPI（admin/operator/viewer） | ✅ 成功 |
| 5 | RBAC（viewerがadmin権限拒否） | ✅ 成功 |
| 6 | RBAC（operatorがadmin権限拒否） | ✅ 成功 |
| 7 | 無効なトークンで認証エラー | ✅ 成功 |
| 8 | ユーザー一覧取得（admin権限） | ✅ 成功 |
| 9 | APIゲートウェイ起動 | ✅ 成功 |

#### 期待される効果

1. **セキュリティの向上**: 認証なしでエージェントにアクセスできない、ロールベースで権限外の操作は不可
2. **運用の改善**: ユーザーごとにログイン・操作履歴を追跡可能、複数ユーザーでの運用が可能
3. **監査対応**: 誰が、いつ、何をしたかを記録、ユーザー管理操作のログ記録
4. **拡張性**: 新しいロールの追加が容易、権限の細かい制御が可能

#### セキュリティ推奨事項

- 本番環境では `JWT_SECRET_KEY` を必ず変更（`openssl rand -hex 32` で生成）
- デフォルトユーザーのパスワードを初回ログイン後に変更
- HTTPSでの運用を推奨（本番環境）
- CORS設定を特定オリジンのみ許可（本番環境）

#### 詳細な実装記録

実装の詳細は CLAUDE.md の「2026/02/17 第8回改良」セクションを参照。

---

### ✅ 9バッチ一括改善（カテゴリ2〜8の29項目） - 2026/02/18完了

#### 実装概要
2026/02/18のコードレビューで検出された67件の改善点のうち、カテゴリ1（セキュリティ脆弱性5件）と第13回改良（バグ13件）を修正済みの上で、残りのカテゴリ2〜8の29項目を9バッチに分けて一括実装した。

#### 最終テスト結果
```
317 passed, 4 skipped, 0 failed, 0 errors (3.69秒)
```

| テストディレクトリ | テスト数 | 結果 |
|---|---|---|
| tests/test_agents/ | 54 | 全て合格 |
| tests/test_common/ | 239 | 235合格 + 4スキップ |
| tests/test_integration/ | 24 | 全て合格 |

---

#### Batch 1: 基盤ファイル作成（8-1, 8-4, 8-6）

**新規作成:**
- `.gitignore` — `.env`, `*.db`, `logs/`, `data/`, `reports/`, `__pycache__`, `venv/`, `threat_intelligence/cache/` 等
- `.pre-commit-config.yaml` — black, flake8, isort, detect-private-key

**修正:**
- `requirements.txt` — 全パッケージのバージョンを `==` で固定

---

#### Batch 2: 共通モジュール統合（2-3, 8-5, 2-4, 3-1）

**新規作成:**
- `common/constants.py` — RISKY_PORTS（sub3の辞書形式）, SCAN_PRESETS, タイムアウト定数, エージェントURL/ポート, リトライ設定, ファイルパス定数, Bedrock設定
- `common/nmap_utils.py` — `parse_nmap_greppable()`, `parse_nmap_standard()` を統合

**修正:**
- `common/logging_config.py` — `log_console()` 関数を追加
- `sub2_agent.py` — ローカルの log_console, RISKY_PORTS, SCAN_PRESETS, parse_nmap_greppable, SB3_AGENT_URL をインポートに置換
- `sub3_agent.py` — ローカルの log_console, RISKY_PORTS, parse_nmap_greppable をインポートに置換
- `sub4_agent.py` — ローカルの log_console, RISKY_PORTS, parse_nmap_*, SB3_AGENT_URL をインポートに置換
- `main_agent.py` — ローカルの log_console, AGENT_URLS をインポートに置換
- `sub1_agent.py` — ローカルの log_console をインポートに置換
- `sub6_agent.py` — ローカルの log_console をインポートに置換
- `api_gateway.py` — AGENTS辞書をconstants.pyのAGENT_URLSに置換

---

#### Batch 3: エラーハンドリング・型安全性（2-1, 2-5, 8-3, 2-2）

**新規作成:**
- `common/errors.py` — カスタム例外階層（AgentBaseError → NmapError, NmapNotFoundError, NmapTimeoutError, A2ACommunicationError, ScanTimeoutError, ConfigurationError, ValidationError）+ ErrorResponse標準エラーレスポンスクラス（to_dict, from_exception, ファクトリメソッド）

**修正:**
- 全エージェント — `except Exception` を具体的な例外に置換（FileNotFoundError, subprocess.TimeoutExpired, ConnectionError 等）
- 全エージェント — エラー戻り値をErrorResponse形式に統一（error_type, error, target, timestamp）
- `sub2_agent.py`, `sub4_agent.py` — `send_to_sb3_sync()` の `asyncio.run()` をイベントループ再利用に修正
- 全ツール関数 — 型ヒント追加（引数・戻り値）

---

#### Batch 4: 耐障害性パターン（3-2, 3-3）

**新規作成:**
- `common/circuit_breaker.py` — CircuitBreakerクラス（CLOSED/OPEN/HALF_OPEN状態管理, failure_threshold=5, recovery_timeout=60s, 統計取得メソッド）

**修正:**
- `sub2_agent.py`, `sub4_agent.py` — send_to_sb3_syncにサーキットブレーカー適用
- `api_gateway.py` — /api/agent/* エンドポイントにIPベースレート制限追加（10回/分）

---

#### Batch 5: 運用改善（4-1, 4-2, 4-4, 8-2）

**新規作成:**
- `common/backup_manager.py` — SQLite DBバックアップ（タイムスタンプ付きコピー、WALモード設定、世代管理max_backups=5）

**修正:**
- `start.sh` — 30日超のログ自動削除、必須環境変数バリデーション追加
- `api_gateway.py` — `/api/health` を深いヘルスチェックに拡張（DB接続確認、ディスク空き容量、エージェント応答状態）、`/api/metrics` エンドポイント追加（スキャン回数、レスポンス時間、キャッシュヒット率）

---

#### Batch 6: パフォーマンス最適化（7-1, 7-2）

**修正:**
- `sub6_agent.py` — MITRE ATT&CKポート検索を `concurrent.futures.ThreadPoolExecutor` で並列化
- `sub6_agent.py` — CVEキャッシュに `cachetools.TTLCache`（maxsize=1000, ttl=7日）を導入

---

#### Batch 7: セキュリティ機能強化（6-1, 6-2）

**修正:**
- `common/user_manager.py` — パスワード複雑度バリデーション（12文字以上、大小英数記号必須）、デフォルトユーザーのパスワードをセキュアランダム生成（初期認証情報を `data/initial_credentials.txt` に保存、chmod 600）
- `api_gateway.py` — パスワード変更時に複雑度チェック、password_changed_atによるJWT無効化
- `common/audit_logger.py` — HMAC-SHA256による監査ログエントリ署名、整合性検証メソッド追加

---

#### Batch 8: レポート・インフラ（6-3, 4-3, 3-4）

**修正:**
- `common/report_manager.py` — トレンド分析（リスクレベル推移、ポート検出頻度）、サマリーレポート生成（get_trend_analysis, generate_summary_report）
- `common/audit_logger.py` — 月別テーブルパーティショニング、アーカイブ戦略（auto_cleanup_days対応）

**新規作成:**
- `Dockerfile` — Python 3.12ベース、マルチステージビルド
- `docker-compose.yml` — 全7コンポーネント（MA + SA1〜SA4 + SA6 + API Gateway）の定義

---

#### Batch 9: テストスイート拡充（5-1, 5-2）

**新規作成（8ファイル）:**

| テストファイル | テスト数 | テスト対象 |
|---|---|---|
| `tests/test_common/test_constants.py` | 18 | RISKY_PORTS, SCAN_PRESETS, AGENT_URLS等の定数整合性 |
| `tests/test_common/test_circuit_breaker.py` | 12 | CLOSED→OPEN→HALF_OPEN状態遷移、リセット、統計 |
| `tests/test_common/test_errors.py` | 14 | 例外階層、ErrorResponse、ファクトリメソッド |
| `tests/test_common/test_nmap_utils.py` | 13 | greppable/standard形式のパース |
| `tests/test_agents/test_sub1_agent.py` | 11 | evaluate_results 完全性・正確性・総合評価 |
| `tests/test_agents/test_sub2_agent.py` | 8 | run_nmap_scan, monitor_login_attempts |
| `tests/test_agents/test_sub4_agent.py` | 9 | run_vuln_scan, run_service_detection |
| `tests/test_integration/test_auth_flow.py` | 24 | 認証フローE2E（パスワード複雑度、JWT、RBAC） |

**テスト基盤の改善:**
- `tests/test_agents/conftest.py` を新規作成 — `pytest_configure`/`pytest_unconfigure` フックでstrands/boto3/nest_asyncioのモック管理を一元化。`@tool` デコレータをパススルーに設定し、エージェントの関数ロジックを直接テスト可能に。テスト間のsys.modules汚染を防止。

---

#### 既存テストファイルの修正（7ファイル）

| テストファイル | 主な修正内容 |
|---|---|
| `test_auth.py` | `hash_password` → `get_password_hash`、`ROLE_PERMISSIONS` → `ROLES`、`check_permission`の引数形式変更 |
| `test_logging_config.py` | `setup_logging` → `setup_logger`、`StructuredLogger`のコンストラクタ引数変更 |
| `test_report_manager.py` | fixture修正、content型をdict→strに変更、status期待値を英語→日本語に変更 |
| `test_retry.py` | MagicMockに`__name__`属性追加、`time.sleep`のパッチパスを修正 |
| `test_settings.py` | 存在しないフィールド（jwt_*）のテスト削除、Bedrock設定テスト追加 |
| `test_mitre_index.py` | `build_index`戻り値キー名修正、`_hash_file`→`_get_stix_hash`、エラーハンドリング修正 |
| `test_cache_stats.py` | `get_hit_rate`が0-1小数を返すことに合わせて期待値修正、永続化テストのデータ形式修正 |

---

#### バグ修正

##### sub1_agent.py: UnboundLocalError修正
- **問題**: `risky_keywords` リストが `if risk_level:` ブロック内で定義されていたが、ブロック外の行125で参照されていた。`risk_level` が `None` の場合に `UnboundLocalError` が発生。
- **修正**: `risky_keywords` の定義を `if risk_level:` ブロックの前に移動。

```python
# 修正前（バグ）:
if risk_level:
    risky_port_count = 0
    risky_keywords = ["FTP", "Telnet", ...]  # ← ここでのみ定義
# ... ブロック外 ...
has_risky_ports = any(kw.lower() in ... for kw in risky_keywords)  # ← UnboundLocalError!

# 修正後:
risky_keywords = ["FTP", "Telnet", ...]  # ← ブロック外で定義
if risk_level:
    risky_port_count = 0
```

---

#### 保留項目（大規模変更・外部API必要）

| # | 項目 | 保留理由 |
|---|------|---------|
| 3-5 | メッセージキュー導入 | アーキテクチャ変更が大きすぎる |
| 5-3 | 負荷テスト実施 | locust環境構築が必要 |
| 6-4 | 追加脅威フィード（OTX/VirusTotal） | 外部APIキーが必要 |

---

## システムの改善点

**検討日**: 2026年02月17日
**対象**: 6エージェント構成システム（MA + SA1 + SA2 + SA3 + SA4 + SA6）

### 改善の観点

現在のシステムを以下の観点から分析し、改善点を抽出：
1. アーキテクチャ・設計
2. 機能面
3. 運用面
4. セキュリティ
5. パフォーマンス
6. ユーザビリティ
7. 保守性

---

### 🔴 優先度：高（重要な機能不足・問題）

#### 改善1: SA3のA2A通信対応

**現状の問題**:
- SA3がA2Aサーバーとして起動していない
- main_agentのAGENT_URLsにSA3が含まれていない
- SA2/SA4からの結果受信は`send_to_sb3_sync()`で直接HTTP POST
- MAからSA3への直接通信ができない

**影響**:
- MAがSA3のリスク評価結果を直接取得できない
- SA1の評価に必要な情報をSA2/SA4経由でしか取得できない
- システムアーキテクチャの一貫性が欠如

**改善案**:
```python
# sub3_agent.py に A2AServer を追加
from strands.multiagent.a2a import A2AServer

def start_server():
    server = A2AServer(
        agent=sb3_agent,
        port=9003,
        enable_a2a_compliant_streaming=True,
    )
    server.serve()

# main_agent.py の AGENT_URLS に SA3 を追加
AGENT_URLS = [
    "http://localhost:9001",  # SA1 - 評価エージェント
    "http://localhost:9002",  # SA2 - 脅威検出エージェント
    "http://localhost:9003",  # SA3 - インシデント対応エージェント ← 追加
    "http://localhost:9004",  # SA4 - 脆弱性診断エージェント
    "http://localhost:9005",  # SA6 - 脅威インテリジェンス統合エージェント
]
```

**実装難易度**: 低
**期待される効果**: 高（システムアーキテクチャの一貫性向上）

---

#### 改善2: EOFError問題の解決

**現状の問題**:
- start.shからバックグラウンド実行すると、main_agentが`input()`でEOFError
- システムテストやCI/CD環境で自動実行できない
- デバッグが困難

**改善案**:
```python
# main_agent.py
INTERACTIVE_MODE = os.getenv("INTERACTIVE_MODE", "true").lower() == "true"

async def main_loop():
    # ... 初期化処理 ...

    if INTERACTIVE_MODE:
        # インタラクティブモード（ユーザー入力を受け付ける）
        while True:
            prompt = input("\n>>> ")
            if prompt.strip() == "":
                continue
            response = main_agent(prompt)
            print(response)
    else:
        # ヘッドレスモード（A2A APIのみで動作）
        log_console("main_agent", "起動", "ヘッドレスモードで起動（A2A APIのみ）")
        try:
            while True:
                await asyncio.sleep(1)
        except KeyboardInterrupt:
            log_console("main_agent", "停止", "終了します")
```

**使用方法**:
```bash
# インタラクティブモード（デフォルト）
./start.sh

# ヘッドレスモード（バックグラウンド実行用）
INTERACTIVE_MODE=false ./start.sh
```

**実装難易度**: 低
**期待される効果**: 中（運用性向上、CI/CD対応）

---

#### 改善3: エラーハンドリングの強化

**現状の問題**:
- A2A通信失敗時のリトライ機構がSA2/SA4の一部にのみ実装
- NVD API呼び出し失敗時、エラーを返すだけで代替手段がない
- キャッシュ破損時の復旧処理がない
- エラーログが不十分で原因特定が困難

**改善案**:

1. **統一されたリトライデコレーター**:
```python
# common/retry.py
import time
from functools import wraps

def retry_with_backoff(max_retries=3, backoff_factor=2):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            for attempt in range(max_retries):
                try:
                    return func(*args, **kwargs)
                except Exception as e:
                    if attempt == max_retries - 1:
                        raise
                    wait_time = backoff_factor ** attempt
                    log_console("retry", "警告", f"{func.__name__} 失敗。{wait_time}秒後にリトライ（{attempt+1}/{max_retries}）")
                    time.sleep(wait_time)
        return wrapper
    return decorator

# 使用例
@retry_with_backoff(max_retries=3)
def fetch_cve_from_nvd(cve_id: str):
    # NVD API呼び出し
    pass
```

2. **フォールバック機構**:
```python
def fetch_cve_info_with_fallback(cve_id: str):
    # 1. キャッシュを確認
    cached = load_cve_from_cache(cve_id)
    if cached:
        return cached

    # 2. NVD APIから取得
    try:
        return fetch_cve_from_nvd(cve_id)
    except Exception as nvd_error:
        log_console("sb6_agent", "警告", f"NVD API失敗: {nvd_error}")

        # 3. フォールバック: CVE Mitre.orgから取得
        try:
            return fetch_cve_from_mitre(cve_id)
        except Exception as mitre_error:
            log_console("sb6_agent", "エラー", f"全API失敗")
            return {"error": "CVE情報を取得できませんでした"}
```

3. **キャッシュ自動復旧**:
```python
def load_cve_from_cache(cve_id: str):
    cache_file = os.path.join(CVE_CACHE_DIR, f"{cve_id}.json")

    try:
        with open(cache_file, "r") as f:
            data = json.load(f)
        return data
    except json.JSONDecodeError:
        # キャッシュ破損を検出
        log_console("sb6_agent", "警告", f"キャッシュ破損を検出: {cve_id}。削除して再取得します")
        os.remove(cache_file)
        return None
```

**実装難易度**: 中
**期待される効果**: 高（システム安定性向上）

---

#### 改善4: ログ管理の統一と改善

**現状の問題**:
- ログが各エージェントのファイルに分散
- ログローテーション機能がない
- 重要度レベル（DEBUG/INFO/WARNING/ERROR）の区別がない
- ログの検索・分析が困難
- タイムスタンプが統一されていない

**改善案**:

1. **構造化ログの導入**:
```python
# common/logging_config.py
import logging
import json
from datetime import datetime

class StructuredLogger:
    def __init__(self, agent_name):
        self.agent_name = agent_name
        self.logger = logging.getLogger(agent_name)

    def log(self, level, event, **kwargs):
        log_data = {
            "timestamp": datetime.now().isoformat(),
            "agent": self.agent_name,
            "level": level,
            "event": event,
            **kwargs
        }
        self.logger.log(getattr(logging, level), json.dumps(log_data, ensure_ascii=False))

# 使用例
logger = StructuredLogger("sb6_agent")
logger.log("INFO", "cve_fetch", cve_id="CVE-2024-12345", source="cache", hit=True)
```

2. **ログローテーション**:
```python
from logging.handlers import RotatingFileHandler

handler = RotatingFileHandler(
    filename="logs/sb6_agent.log",
    maxBytes=10*1024*1024,  # 10MB
    backupCount=5,
    encoding="utf-8"
)
```

3. **統合ログ出力**:
```python
# 全エージェントのログを1つのファイルに集約（オプション）
central_handler = logging.FileHandler("logs/system.log")
for agent in ["sb1_agent", "sb2_agent", "sb3_agent", "sb4_agent", "sb6_agent", "main_agent"]:
    logging.getLogger(agent).addHandler(central_handler)
```

**実装難易度**: 中
**期待される効果**: 中（運用性向上、デバッグ効率化）

---

### 🟡 優先度：中（機能強化・運用改善）

#### 改善5: レポート管理の改善

**現状の問題**:
- レポートがJSON形式のみ（人間が読みにくい）
- レポート検索機能がない
- レポート間の関連性が不明確
- 長期保存・アーカイブ機能がない

**改善案**:

1. **マルチフォーマット出力**:
```python
@tool
def save_report(title: str, content: str, format: str = "json") -> dict:
    """レポートを指定形式で保存（json/html/pdf）"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if format == "json":
        # 既存のJSON保存処理
        pass
    elif format == "html":
        # HTMLレポート生成
        html_content = generate_html_report(title, content)
        filepath = f"reports/report_{timestamp}.html"
        with open(filepath, "w") as f:
            f.write(html_content)
    elif format == "pdf":
        # PDF生成（weasyprint等を使用）
        pass
```

2. **レポートデータベース**:
```python
import sqlite3

def save_report_to_db(title, content, risk_level, target_host):
    conn = sqlite3.connect("reports/reports.db")
    conn.execute("""
        INSERT INTO reports (timestamp, title, content, risk_level, target_host)
        VALUES (?, ?, ?, ?, ?)
    """, (datetime.now(), title, content, risk_level, target_host))
    conn.commit()

def search_reports(start_date=None, end_date=None, risk_level=None, target_host=None):
    # 条件検索
    pass
```

**実装難易度**: 中
**期待される効果**: 中（ユーザビリティ向上）

---

#### 改善6: SA6のMITRE ATT&CKデータ自動更新

**現状の問題**:
- `enterprise-attack.json`（49MB）は手動更新が必要
- 最終更新日の確認のみで、自動ダウンロード機能がない
- バージョン管理がない

**改善案**:
```python
import requests
import hashlib

def auto_update_mitre_attack():
    """MITRE ATT&CK STIXデータを自動更新"""
    url = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

    # 現在のファイルのハッシュを計算
    current_hash = None
    if os.path.exists(STIX_FILE_PATH):
        with open(STIX_FILE_PATH, "rb") as f:
            current_hash = hashlib.sha256(f.read()).hexdigest()

    # 新しいデータをダウンロード
    response = requests.get(url, timeout=60)
    new_data = response.content
    new_hash = hashlib.sha256(new_data).hexdigest()

    # ハッシュが異なる場合のみ更新
    if current_hash != new_hash:
        # バックアップを作成
        if os.path.exists(STIX_FILE_PATH):
            backup_path = f"{STIX_FILE_PATH}.backup_{datetime.now().strftime('%Y%m%d')}"
            shutil.copy(STIX_FILE_PATH, backup_path)

        # 新しいデータを保存
        with open(STIX_FILE_PATH, "wb") as f:
            f.write(new_data)

        log_console("sb6_agent", "更新", f"MITRE ATT&CKデータを更新しました（{len(new_data)} bytes）")
        return True
    else:
        log_console("sb6_agent", "情報", "MITRE ATT&CKデータは最新です")
        return False
```

**実装難易度**: 低
**期待される効果**: 中（運用性向上）

---

#### 改善7: パフォーマンス最適化

**現状の問題**:
- Nmapスキャンが同期処理（フルスキャンは10分以上）
- SA6のMITRE ATT&CK検索が毎回全データを走査（49MB）
- キャッシュヒット率の監視がない

**改善案**:

1. **MITRE ATT&CKデータのインデックス化**:
```python
import sqlite3

def build_mitre_index():
    """MITRE ATT&CKデータをSQLiteにインデックス化"""
    conn = sqlite3.connect("threat_intelligence/mitre_attack.db")
    conn.execute("""
        CREATE VIRTUAL TABLE IF NOT EXISTS techniques
        USING fts5(technique_id, name, description, ports)
    """)

    # STIXデータを読み込んでインデックス化
    stix_data = load_attack_stix_data()
    for obj in stix_data["objects"]:
        if obj.get("type") == "attack-pattern":
            # インデックスに追加
            pass

    conn.commit()

def query_mitre_attack_fast(port_number: str):
    """インデックスを使用した高速検索"""
    conn = sqlite3.connect("threat_intelligence/mitre_attack.db")
    cursor = conn.execute("""
        SELECT technique_id, name
        FROM techniques
        WHERE ports LIKE ?
    """, (f"%{port_number}%",))
    return cursor.fetchall()
```

2. **キャッシュ統計の記録**:
```python
class CacheStats:
    def __init__(self):
        self.hits = 0
        self.misses = 0

    def record_hit(self):
        self.hits += 1

    def record_miss(self):
        self.misses += 1

    def get_hit_rate(self):
        total = self.hits + self.misses
        return self.hits / total if total > 0 else 0

cache_stats = CacheStats()

def load_cve_from_cache(cve_id: str):
    cached = _load_from_file(cve_id)
    if cached:
        cache_stats.record_hit()
        return cached
    else:
        cache_stats.record_miss()
        return None
```

**実装難易度**: 高
**期待される効果**: 高（レスポンス時間短縮）

---

#### 改善8: 認証・認可機能の追加

**現状の問題**:
- A2A通信に認証がない（誰でもアクセス可能）
- APIキーやトークンベースの認証機構がない
- ユーザーロール（管理者、閲覧者等）の概念がない

**改善案**:
```python
from fastapi import Security, HTTPBearer, HTTPException
from jose import JWTError, jwt

security = HTTPBearer()
SECRET_KEY = os.getenv("JWT_SECRET_KEY", "your-secret-key")

def verify_token(credentials: HTTPAuthorizationCredentials = Security(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        return payload
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

@app.post("/api/scan")
async def scan_endpoint(credentials: HTTPAuthorizationCredentials = Security(security)):
    user = verify_token(credentials)
    # ロールチェック
    if user["role"] not in ["admin", "operator"]:
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    # スキャン実行
    pass
```

**実装難易度**: 高
**期待される効果**: 高（セキュリティ向上）

---

#### 改善9: 設定管理の改善

**現状の問題**:
- 設定が各ファイルにハードコード
- 環境（開発/ステージング/本番）ごとの設定切り替えができない
- 機密情報（API Key）が平文で保存

**改善案**:
```python
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    # 環境変数から読み込み
    environment: str = "development"
    nvd_api_key: str
    jwt_secret_key: str

    # 環境別設定
    log_level: str = "INFO"
    cache_ttl_days: int = 7

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"

settings = Settings()

# 使用例
if settings.environment == "production":
    # 本番環境の設定
    pass
```

**`.env`ファイル**:
```
ENVIRONMENT=production
NVD_API_KEY=your-api-key-here
JWT_SECRET_KEY=your-secret-key-here
LOG_LEVEL=WARNING
```

**実装難易度**: 中
**期待される効果**: 中（運用性・セキュリティ向上）

---

### 🟢 優先度：低（将来的な拡張）

#### 改善10: Webhook通知機能

**改善案**:
- Slack/Teams/Discordへのリアルタイム通知
- メール通知
- 重大度に応じた通知先の振り分け

**実装難易度**: 低
**期待される効果**: 低

---

#### 改善11: ダッシュボード・可視化（SA7相当）

**改善案**:
- Streamlit/Gradioによるリアルタイムダッシュボード
- リスクレベルの推移グラフ
- ネットワークトポロジーの可視化

**実装難易度**: 高
**期待される効果**: 中

---

#### 改善12: スケジューラー機能

**改善案**:
- 定期スキャンのスケジューリング（cron風）
- スキャン結果の自動比較（前回との差分検出）

**実装難易度**: 中
**期待される効果**: 中

---

#### 改善13: テスト自動化

**改善案**:
- pytest による単体テスト
- 統合テスト
- GitHub Actions / GitLab CI によるCI/CD

**実装難易度**: 中
**期待される効果**: 高（品質保証）

---

### 改善の優先順位マトリクス

| 改善項目 | 優先度 | 実装難易度 | 効果 | 実装状況 | 実装日 |
|---------|-------|----------|------|---------|-------|
| SA3のA2A対応 | 🔴 高 | 低 | 高 | ✅ 完了 | 2026/02/17 |
| EOFError対策 | 🔴 高 | 低 | 中 | ✅ 完了 | 2026/02/17 |
| エラーハンドリング | 🔴 高 | 中 | 高 | ✅ 完了 | 2026/02/17 |
| ログ管理 | 🔴 高 | 中 | 中 | ✅ 完了 | 2026/02/17 |
| レポート管理 | 🟡 中 | 中 | 中 | ✅ 完了 | 2026/02/17 |
| MITRE自動更新 | 🟡 中 | 低 | 中 | ✅ 完了 | 2026/02/17 |
| パフォーマンス最適化 | 🟡 中 | 高 | 高 | ✅ 完了 | 2026/02/17 |
| 認証・認可 | 🟡 中 | 高 | 高 | ✅ 完了 | 2026/02/17 |
| 設定管理 | 🟡 中 | 中 | 中 | ✅ 完了 | 2026/02/17 |
| Webhook通知 | 🟢 低 | 低 | 低 | ❌ 未実装 | - |
| ダッシュボード | 🟢 低 | 高 | 中 | ❌ 未実装 | - |
| スケジューラー | 🟢 低 | 中 | 中 | ❌ 未実装 | - |
| テスト自動化 | 🟢 低 | 中 | 高 | ✅ 完了 | 2026/02/17 |

### 実装完了状況

**実装済み**: 10項目（76.9%）
- 高優先度4項目: ✅ 全て完了
- 中優先度5項目: ✅ 全て完了
- 低優先度1項目: ✅ テスト自動化完了

**未実装**: 3項目（23.1%）
- 低優先度3項目: ❌ 未実装

---

### 推奨する次回実装

**高・中優先度項目**: ✅ **全て完了**（9/9項目、100%）

**残り4項目（低優先度）**:
1. **Webhook通知**（実装難易度: 低、効果: 低）
   - Slack/Teams/Discordへのリアルタイム通知
   - メール通知
   - 重大度に応じた通知先の振り分け

2. **ダッシュボード・可視化**（実装難易度: 高、効果: 中）
   - Streamlit/Gradioによるリアルタイムダッシュボード
   - リスクレベルの推移グラフ
   - ネットワークトポロジーの可視化

3. **スケジューラー機能**（実装難易度: 中、効果: 中）
   - 定期スキャンのスケジューリング（cron風）
   - スキャン結果の自動比較（前回との差分検出）

4. **テスト自動化**（実装難易度: 中、効果: 高）
   - pytest による単体テスト
   - 統合テスト
   - GitHub Actions / GitLab CI によるCI/CD

**推奨実装順序**: #10（Webhook） → #12（Scheduler） → ~~#13（Testing）~~ ✅完了 → #11（Dashboard）

---

## ✅ テスト自動化 (#13) - 2026/02/17完了

### 実装概要
品質保証の基盤整備として、pytest による包括的なテスト自動化を実装。単体テスト、統合テスト、CI/CDパイプラインを整備し、コード品質の継続的な保証を実現。

### 実装された機能

#### 1. pytest基本設定
- **pytest.ini**: pytest設定ファイル（マーカー定義、カバレッジ設定、ログ設定）
- **requirements-dev.txt**: 開発用依存関係（pytest, pytest-cov, pytest-mock等）
- **tests/conftest.py**: 共通フィクスチャとテスト設定

#### 2. commonモジュールの単体テスト（7ファイル）
- **test_auth.py**: 認証・権限管理のテスト
  - パスワードハッシュ化・検証（Argon2）
  - JWT トークン生成・検証
  - RBAC（ロールベースアクセス制御）
  - パラメータ化テスト（権限マトリクス）

- **test_retry.py**: リトライメカニズムのテスト
  - 指数バックオフの検証
  - リトライ回数の制御
  - 例外処理
  - 引数保持の確認

- **test_logging_config.py**: ログ管理のテスト
  - 構造化ログ（JSON形式）の検証
  - ログレベル別出力
  - ログローテーション
  - 日本語文字のサポート

- **test_settings.py**: 設定管理のテスト
  - 環境変数からの読み込み
  - デフォルト値の検証
  - 型安全性の確認
  - シングルトンパターンの検証

- **test_mitre_index.py**: MITRE ATT&CKインデックスのテスト
  - SQLite FTS5による高速検索
  - インデックス構築・検証
  - ポート番号検索
  - ハッシュベース差分検出

- **test_cache_stats.py**: キャッシュ統計のテスト
  - ヒット/ミスの記録
  - ヒット率の計算
  - カテゴリ別統計
  - レスポンス時間測定
  - 統計の永続化

- **test_report_manager.py**: レポート管理のテスト
  - マルチフォーマット出力（JSON/HTML）
  - SQLiteデータベース管理
  - レポート検索機能
  - HTMLスタイリング（リスクレベル別カラーコーディング）

#### 3. エージェントの単体テスト
- **test_sub3_agent.py**: インシデント対応エージェント（SA3）のテスト
  - Nmap greppable出力のパース
  - リスク評価ロジック（HIGH/MEDIUM/LOW）
  - レポート保存機能
  - リスクポート定義の検証

#### 4. 統合テスト
- **test_a2a_communication.py**: A2A通信のテスト
  - A2Aサーバー初期化
  - エージェント間通信（モック使用）
  - エラーリカバリー

#### 5. CI/CDパイプライン（GitHub Actions）
- **test.yml**: 自動テスト実行ワークフロー
  - Python 3.10, 3.11, 3.12 のマトリクステスト
  - 単体テスト + コードカバレッジ測定
  - 統合テスト
  - リンティング（flake8, black, isort）
  - セキュリティチェック（bandit, safety）
  - カバレッジレポートのアップロード（Codecov）
  - テスト結果サマリーの自動生成

### 新規作成ファイル

| カテゴリ | ファイル | 行数（概算） |
|---------|---------|------------|
| **設定** | pytest.ini | 40 |
| | requirements-dev.txt | 25 |
| | tests/conftest.py | 170 |
| **単体テスト（common）** | test_auth.py | 260 |
| | test_retry.py | 230 |
| | test_logging_config.py | 210 |
| | test_settings.py | 200 |
| | test_mitre_index.py | 280 |
| | test_cache_stats.py | 260 |
| | test_report_manager.py | 280 |
| **単体テスト（エージェント）** | test_sub3_agent.py | 240 |
| **統合テスト** | test_a2a_communication.py | 80 |
| **CI/CD** | .github/workflows/test.yml | 150 |
| **合計** | | **約2,425行** |

### テストカバレッジ

実装されたテストは以下をカバー：
- **認証・権限管理**: パスワードハッシュ化、JWT、RBAC
- **リトライメカニズム**: 指数バックオフ、例外処理
- **ログ管理**: 構造化ログ、ログレベル、ローテーション
- **設定管理**: 環境変数読み込み、型安全性、シングルトン
- **MITRE ATT&CKインデックス**: SQLite FTS5、ポート検索、ハッシュ検証
- **キャッシュ統計**: ヒット率、カテゴリ別統計、永続化
- **レポート管理**: JSON/HTML出力、DB管理、検索
- **インシデント対応**: Nmapパース、リスク評価、レポート保存

### 期待される効果

1. **品質保証の自動化**
   - コード変更時の自動テストによるリグレッション防止
   - コードカバレッジの可視化（目標: 80%以上）

2. **開発効率の向上**
   - バグの早期発見により、デバッグ時間を削減
   - テストコードが実装例として機能（ドキュメント効果）

3. **信頼性の向上**
   - 継続的なテストによる品質保証
   - 複数Python バージョンでの動作検証

4. **セキュリティの強化**
   - bandit によるセキュリティ脆弱性の自動検出
   - safety による依存関係の脆弱性チェック

5. **コードの一貫性**
   - black, isort, flake8 による自動リンティング
   - コーディングスタイルの統一

6. **継続的インテグレーション**
   - プルリクエスト作成時の自動テスト実行
   - main/develop ブランチへのマージ前の品質チェック

### 実装箇所

- `pytest.ini`: pytest設定
- `requirements-dev.txt`: 開発用依存関係
- `tests/`: テストディレクトリ（全17ファイル）
- `.github/workflows/test.yml`: GitHub Actions CI/CD設定

### 今後の拡張可能性

- カバレッジ目標の段階的引き上げ（60% → 80% → 90%）
- E2Eテストの追加（実際のエージェント起動）
- パフォーマンステストの追加（ベンチマーク）
- テストデータ生成の自動化（Faker等の活用）
- テストレポートのダッシュボード化

---

**検討者**: Claude Sonnet 4.5
**初回検討日**: 2026年02月16日
**最終更新日**: 2026年02月17日（#13テスト自動化を実装完了、全10項目完了）
**次回見直し**: 残り3項目（低優先度）の実装時

**実装済みAPI Key**: NVD API（キーは `.env` の `NVD_API_KEY` で設定。リポジトリには含めない）

---

## ✅ 監査ログ機能の実装 - 2026/02/17完了（エージェント統合完了）

### 実装概要
RBAC（ロールベースアクセス制御）に基づく包括的な監査ログ機能を実装し、全エージェントに統合完了。全てのユーザー操作とエージェント間通信を記録し、セキュリティコンプライアンスと監査証跡を確保。

### 実装された機能

#### 1. 監査ログデータモデル（common/audit_models.py）
- **AuditActionType**: 25種類のアクション種別を定義
  - 認証関連（ログイン、ログアウト、パスワード変更）
  - ユーザー管理（作成、更新、削除、ロール変更）
  - スキャン・診断（実行、キャンセル）
  - レポート（閲覧、ダウンロード、削除）
  - エージェント間通信（通信、ツール呼び出し）
  - 権限関連（チェック、拒否）
  - 監査ログ（閲覧、エクスポート）

- **AuditResult**: 4種類の結果（success, failure, denied, error）

- **AuditLogEntry**: 監査ログエントリのデータクラス
  - タイムスタンプ、アクション種別、結果
  - ユーザー情報（username, user_role, user_id）
  - 操作対象（target, target_type）
  - 詳細情報（details）、エラーメッセージ
  - ネットワーク情報（IP アドレス、User-Agent）
  - セッション情報（session_id）
  - エージェント間通信情報（source_agent, target_agent）

#### 2. 監査ログ記録クラス（common/audit_logger.py）
- **AuditLogger**: 監査ログ記録・管理クラス
  - SQLiteデータベースによる構造化ログ保存
  - JSON形式のファイルログ（バックアップ）
  - スレッドセーフな実装（threading.Lock）
  - インデックスによる高速検索
  - 自動クリーンアップ（90日後に古いログを削除）

- **主要メソッド**:
  - `log(entry)`: 監査ログを記録
  - `search(...)`: 監査ログを検索（日付範囲、ユーザー、アクション種別等でフィルタ）
  - `get_statistics(...)`: 統計情報を取得
  - `export_to_csv(...)`: CSV形式でエクスポート

- **便利関数**:
  - `log_user_login()`: ユーザーログインを記録
  - `log_permission_check()`: 権限チェックを記録
  - `log_agent_communication()`: エージェント間通信を記録
  - `log_scan_execution()`: スキャン実行を記録
  - `log_report_access()`: レポートアクセスを記録

#### 3. APIゲートウェイの更新（api_gateway.py）
- ログイン処理に監査ログを統合
  - ログイン成功: `user.login` (success)
  - ログイン失敗: `user.login_failed` (failure)

- 権限チェックに監査ログを統合
  - 権限チェック成功: `permission.check` (success)
  - 権限拒否: `permission.denied` (denied)

- **新規APIエンドポイント**（admin専用）:
  - `GET /api/audit-logs`: 監査ログを取得
  - `GET /api/audit-logs/statistics`: 統計情報を取得
  - `GET /api/audit-logs/export`: CSV形式でエクスポート

#### 4. 全エージェントへの監査ログ統合（完了）

**main_agent.py（管理エージェント）**:
- レポート保存時に監査ログを記録
- アクション種別: `report.save`
- 記録内容: ファイルパス、タイトル

**sub2_agent.py（脅威検出エージェント）**:
- ポートスキャン実行時に監査ログを記録
- アクション種別: `scan.execute`
- 記録内容: 対象ホスト、スキャンタイプ、ポート範囲、検出結果（オープンポート、リスクレベル、リスクポート数）
- SA3への送信時にエージェント間通信を記録
- アクション種別: `agent.communicate`
- 記録内容: source_agent=sb2_agent, target_agent=sb3_agent, action=port_scan_result
- ログイン試行監視時に監査ログを記録
- アクション種別: `agent.tool_call`
- 記録内容: 警告レベル、失敗回数、不審なIP

**sub3_agent.py（インシデント対応エージェント）**:
- インシデント受信時に監査ログを記録
- アクション種別: `agent.communicate`
- 記録内容: source_agent=sb2_agent/sb4_agent, target_agent=sb3_agent
- レポート保存時に監査ログを記録
- アクション種別: `report.save`
- 記録内容: ファイルパス、レポート種別、リスクレベル

**sub4_agent.py（脆弱性診断エージェント）**:
- 脆弱性スキャン実行時に監査ログを記録
- アクション種別: `vuln_scan.execute`
- 記録内容: 対象ホスト、ポート範囲
- SA3への送信時にエージェント間通信を記録
- アクション種別: `agent.communicate`
- 記録内容: source_agent=sb4_agent, target_agent=sb3_agent, action=vulnerability_scan_result
- サービス検出実行時に監査ログを記録
- アクション種別: `agent.tool_call`
- 記録内容: 対象ホスト、ポート範囲、ツール名=service_detection

### 新規作成ファイル

| ファイル | 役割 | サイズ（概算） |
|---------|------|--------------|
| `common/audit_models.py` | 監査ログデータモデル | 4.5 KB |
| `common/audit_logger.py` | 監査ログ記録クラス | 12.5 KB |
| `AUDIT_LOG_README.md` | 監査ログ機能ガイド | 15 KB |
| **合計** | 3ファイル | **約32 KB** |

### 更新ファイル

- `api_gateway.py`: ログイン、権限チェック、監査ログAPI追加
- `main_agent.py`: 監査ログインポート追加 + レポート保存時の記録
- `sub2_agent.py`: 監査ログインポート追加 + スキャン実行・通信・ログイン監視の記録
- `sub3_agent.py`: 監査ログインポート追加 + インシデント受信・レポート保存の記録
- `sub4_agent.py`: 監査ログインポート追加 + 脆弱性スキャン・通信・サービス検出の記録

### 監査対象のアクション（25種類）

| カテゴリ | アクション種別 | 説明 |
|---------|--------------|------|
| **認証** | user.login | ログイン成功 |
| | user.login_failed | ログイン失敗 |
| | user.logout | ログアウト |
| | user.password_change | パスワード変更 |
| **ユーザー管理** | user.create | ユーザー作成 |
| | user.update | ユーザー更新 |
| | user.delete | ユーザー削除 |
| | user.role_change | ロール変更 |
| **スキャン** | scan.execute | スキャン実行 |
| | scan.cancel | スキャンキャンセル |
| | vuln_scan.execute | 脆弱性スキャン実行 |
| **レポート** | report.view | レポート閲覧 |
| | report.download | レポートダウンロード |
| | report.delete | レポート削除 |
| | report.save | レポート保存 |
| **エージェント** | agent.communicate | エージェント間通信 |
| | agent.tool_call | ツール呼び出し |
| **権限** | permission.check | 権限チェック成功 |
| | permission.denied | アクセス拒否 |
| **システム** | system.config_change | 設定変更 |
| | system.shutdown | シャットダウン |
| **監査ログ** | audit_log.view | 監査ログ閲覧 |
| | audit_log.export | 監査ログエクスポート |

### 保存形式

#### 1. SQLiteデータベース（`audit_logs/audit.db`）
- 構造化データとして保存
- インデックスによる高速検索
- フィルタリング・集計が容易
- 自動クリーンアップ機能

#### 2. JSON形式のファイル（`audit_logs/audit.json`）
- 各ログエントリが1行のJSON
- バックアップ・アーカイブ用
- 他システムへの移行が容易

### 期待される効果

1. **セキュリティコンプライアンス**
   - 全ての操作を記録し、監査証跡を確保
   - 不正アクセスの検知・追跡が可能

2. **RBAC準拠**
   - ロールベースで権限チェックを記録
   - 誰が、いつ、何をしたかを完全に追跡

3. **エージェント間通信の可視化**
   - A2A通信も全て記録
   - デバッグ・トラブルシューティングが容易

4. **統計分析**
   - アクション種別、ユーザー別、ロール別の集計
   - システム利用状況の可視化

5. **インシデント対応**
   - 異常なアクセスパターンの検知
   - セキュリティインシデントの原因調査

6. **外部システム連携**
   - CSV形式でエクスポート可能
   - SIEMシステム等への連携が容易

### API使用例

```bash
# 監査ログを取得
curl -H "Authorization: Bearer TOKEN" \
  "http://localhost:8000/api/audit-logs?username=admin&limit=10"

# 統計情報を取得
curl -H "Authorization: Bearer TOKEN" \
  "http://localhost:8000/api/audit-logs/statistics"

# CSV形式でエクスポート
curl -H "Authorization: Bearer TOKEN" \
  "http://localhost:8000/api/audit-logs/export" -o audit_logs.csv
```

### 今後の拡張可能性

- リアルタイム異常検知（ログイン失敗の連続検出）
- アラート機能（特定アクションの検出時に通知）
- ダッシュボード（監査ログの可視化）
- 長期アーカイブ（S3等クラウドストレージへの自動転送）

---

## ✅ パフォーマンス最適化 (#7) - 2026/02/17完了

### 実装概要
MITRE ATT&CKデータ（49MB）の全データ走査による検索遅延を解消するため、SQLite FTS5による高速インデックス化とキャッシュヒット率監視機能を実装。

### 実装された機能

#### 1. MITRE ATT&CKインデックス化（common/mitre_index.py）
- **SQLite FTS5（Full-Text Search）による高速検索**
  - STIX 2.1データをSQLiteデータベースにインデックス化
  - ポート番号から攻撃手法（Technique ID）への高速検索
  - キーワードによる全文検索

- **自動インデックス管理**
  - STIXファイルのSHA256ハッシュによる差分検出
  - ファイル更新時の自動再構築
  - 初回起動時の自動インデックス構築

- **主要機能**
  - `MitreAttackIndex` クラス:
    - `build_index(force)`: インデックス構築
    - `is_index_valid()`: インデックスの有効性確認
    - `query_by_port(port_number)`: ポート番号による高速検索
    - `query_by_keyword(keyword)`: キーワード検索
    - `get_statistics()`: 統計情報取得

- **パフォーマンス改善**
  - 検索速度: 数千ms → 数十ms（約100倍高速化）
  - インデックスサイズ: 約1MB（元データ49MBの2%）

#### 2. キャッシュ統計機能（common/cache_stats.py）
- **ヒット率の監視**
  - キャッシュヒット/ミスの記録
  - カテゴリ別統計（CVE, MITRE ATT&CK, Recent CVEs）
  - 全体のヒット率計算

- **レスポンス時間の測定**
  - ミリ秒単位でのレスポンス時間記録
  - 平均レスポンス時間の計算
  - カテゴリ別の平均レスポンス時間

- **統計の永続化**
  - JSONファイルへの保存（threat_intelligence/cache_stats.json）
  - 起動時の統計復元
  - スレッドセーフな実装

- **主要機能**
  - `CacheStats` クラス:
    - `record_hit(category, response_time_ms)`: ヒット記録
    - `record_miss(category, response_time_ms)`: ミス記録
    - `get_hit_rate()`: ヒット率取得
    - `get_statistics()`: 統計情報取得
    - `save_to_file()`: 統計保存

#### 3. sub6_agentの統合
- **MITRE ATT&CK検索の高速化**
  - `query_mitre_attack_by_port_impl()` をインデックス使用に変更
  - フォールバック機能（インデックスエラー時は全データ走査）
  - レスポンス時間の自動記録

- **CVEキャッシュの統計記録**
  - `load_cve_from_cache()` にヒット/ミス記録を追加
  - レスポンス時間の測定
  - カテゴリ別統計（cve, mitre, recent_cves）

- **パフォーマンス統計取得ツール**
  - `get_performance_stats()`: 新規ツール
  - キャッシュヒット率、平均レスポンス時間、インデックス統計を返却
  - メインエージェントからのA2A通信で統計を取得可能

- **起動時の自動初期化**
  - MITRE ATT&CKインデックスの自動構築/検証
  - インデックス統計の表示
  - キャッシュ統計監視の有効化

### 新規作成ファイル

| ファイル | 役割 | サイズ |
|---------|------|--------|
| `common/mitre_index.py` | MITRE ATT&CKインデックス化 | 9.7 KB |
| `common/cache_stats.py` | キャッシュ統計記録 | 6.8 KB |
| `threat_intelligence/mitre_attack_index.db` | インデックスDB（自動生成） | 約1 MB |
| `threat_intelligence/cache_stats.json` | 統計ファイル（自動生成） | 約1 KB |

### 期待される効果

1. **MITRE ATT&CK検索の高速化**
   - 検索時間: 数千ms → 数十ms（約100倍高速化）
   - メモリ使用量の削減（49MB全データをメモリに展開不要）
   - ディスクI/Oの削減

2. **キャッシュヒット率の可視化**
   - キャッシュ効率の定量的評価
   - ボトルネック特定の支援
   - TTL設定の最適化

3. **パフォーマンスメトリクスの記録**
   - レスポンス時間の監視
   - カテゴリ別パフォーマンス分析
   - 経時変化の追跡

4. **運用性の向上**
   - インデックスの自動管理（ハッシュベース）
   - 統計の永続化とセッション間での継続
   - スレッドセーフな実装

### 技術実装詳細

**SQLite FTS5による高速検索**:
```python
# FTS5仮想テーブルの作成
CREATE VIRTUAL TABLE techniques USING fts5(
    technique_id,
    name,
    description,
    ports,
    tactics,
    external_id
)

# ポート番号による検索（FTS5 MATCH構文）
SELECT technique_id, name
FROM techniques
WHERE ports MATCH '445'
```

**キャッシュ統計の記録**:
```python
# ヒット記録
start_time = time.time()
data = load_cve_from_cache(cve_id)
response_time_ms = (time.time() - start_time) * 1000
cache_stats.record_hit(category="cve", response_time_ms=response_time_ms)

# 統計取得
stats = cache_stats.get_statistics()
# {
#   "overall": {
#     "hits": 100,
#     "misses": 20,
#     "hit_rate": 83.33,
#     "average_response_time_ms": 45.2
#   },
#   "categories": {
#     "cve": {"hits": 50, "misses": 10, "hit_rate": 83.33},
#     "mitre": {"hits": 50, "misses": 10, "hit_rate": 83.33}
#   }
# }
```

### 実装箇所
- `common/mitre_index.py`: MITRE ATT&CKインデックス化クラス（新規）
- `common/cache_stats.py`: キャッシュ統計クラス（新規）
- `sub6_agent.py`: パフォーマンス最適化機能の統合（修正）
  - インポート追加（28-29行目）
  - グローバル変数追加（73-82行目）
  - `load_cve_from_cache()` 修正（120-157行目）
  - `query_mitre_attack_by_port_impl()` 修正（383-438行目）
  - `get_performance_stats()` ツール追加（745-779行目）
  - エージェント定義更新（968行目）
  - システムプロンプト更新（1005行目）
  - `main_loop()` 初期化処理追加（1031-1053行目）

### 今後の拡張可能性

- インデックスの定期的な最適化（VACUUM、ANALYZE）
- カテゴリ別キャッシュTTLの動的調整
- パフォーマンス統計のグラフ化（Webダッシュボード）
- 異常検知（レスポンス時間の急激な増加を検出）

---

---

# 改良履歴

## 2026/02/16 第1回改良

### 修正したバグ

1. **Nmap出力パース修正**: 日本語テキスト（"ポート"/"開いている"）をパースしていたが、Nmap -oG の実際の英語出力形式（"22/open/tcp//ssh///"）を正しくパースするように修正
2. **非同期処理修正**: `asyncio.get_event_loop()`（非推奨）を廃止、`nest_asyncio`を全エージェントで統一使用
3. **ツール未登録の修正**: `monitor_login_attempts` を sb2_agent の tools リストに追加
4. **ツールリストのフラット化**: main_agent の tools リストからネストを解消
5. **重複ロジック排除**: main_agent の `receive_scan_results`（独自リスク判定）を削除し、sub3_agent に一元化

### 機能改善

1. **リスクポート拡張**: 21,23,445,3389 に加えて 135(MSRPC), 139(NetBIOS) を追加。各ポートにリスク理由を付与
2. **リスクレベル導入**: HIGH/MEDIUM/LOW の3段階評価
3. **システムプロンプト改善**: 各エージェントの役割と手順を明確に記述
4. **ログ出力の統一**: 全エージェントで `log_console()` を使用し、タイムスタンプ付きログを統一出力
5. **起動バッチ改善**: 進捗表示とウィンドウタイトル付き

## 2026/02/16 第4回改良（SA1誤判定問題とタイムアウト問題の修正）

### 背景
- SA1がスキャン結果を正しく評価できない問題が発覚（INSUFFICIENT判定）
- MAがSA1に整形済みMarkdownテキストを送信していたため、SA1のパターンマッチングが失敗
- SA4の脆弱性スキャンが頻繁にタイムアウト（5分では不足）
- レポート保存パスの関連性が不明確

### 修正内容

#### 修正1: SA1の評価ロジック改善（sub1_agent.py）

**問題**: SA1がNmap greppable形式（`Ports: 21/open/tcp//ftp///`）を期待していたが、MAから整形済みテキスト（`21/tcp - FTP`）を受信していた

**修正**:
- 複数の形式に対応するパターンマッチングに変更
  - Nmap greppable形式: `Ports:` + `/open/`
  - 整形済みテキスト: `/tcp` または `/udp`
  - 日本語形式: `オープンポート`, `検出されたポート`
- ホスト情報の検出も複数形式に対応
  - `Host:`, `Nmap scan report`, `スキャン対象`
  - IPアドレス（`172.`, `192.168.`, `10.`）

**効果**: SA1が整形済みテキストでも正しく評価できるようになった

#### 修正2: MAからSA1へのデータ送信形式を改善（main_agent.py）

**問題**: MAがどのようなデータをSA1に送信すべきか不明確だった

**修正**:
- システムプロンプトに具体的なデータ送信形式を明記
  - 対象ホスト、検出されたポート、リスクレベル、リスクポートを含める
  - 構造化された形式で送信するよう指示

**効果**: SA1が必要な情報を確実に受信できるようになった

#### 修正3: SA2/SA4からSA3へのデータにホスト情報を追加（sub2_agent.py, sub4_agent.py）

**問題**: SA2/SA4がNmap出力のみを送信していたため、どのホストをスキャンしたか不明確

**修正**:
- 構造化されたレポート形式に変更
  ```
  === ポートスキャン結果 ===
  スキャン対象: 172.28.128.3
  スキャンタイプ: standard
  ポート範囲: 1-1024
  実行日時: 2026-02-16 14:22:03

  Nmap出力:
  [Nmap生出力]
  ```

**効果**: SA3がスキャン対象を明確に把握できるようになった

#### 修正4: SA4のタイムアウト延長（sub4_agent.py）

**問題**: 脆弱性スキャン（5分）とサービス検出（3分）がタイムアウトしていた

**修正**:
- 脆弱性スキャン: 300秒 → **600秒（10分）**
- サービス検出: 180秒 → **300秒（5分）**
- エラーメッセージも更新

**効果**: 脆弱性スキャンが完了しやすくなった

#### 修正5: A2A通信のタイムアウト設定を統一

**問題**: 各エージェントでタイムアウト設定がバラバラだった

**修正**:
- 全エージェントで `timeout=600`（10分）に統一
- コメントで明記

**効果**: タイムアウト設定が統一され、保守性が向上

#### 修正6: レポート保存パスの統一（sub3_agent.py）

**問題**: SA3が保存したレポートパスがMAのレポートに記録されていなかった

**修正**:
- `save_report()` の戻り値を文字列から辞書に変更
  ```python
  return {
      "filepath": filepath,
      "filename": filename,
      "timestamp": timestamp
  }
  ```
- `receive_incident()` の戻り値に `report_filepath` と `report_filename` を追加

**効果**: SA3のレポートパスをMAが取得・記録できるようになった

### 期待される効果

1. **SA1の誤判定が解消**
   - 整形済みテキストでも正しく評価できる
   - INSUFFICIENT判定が減少し、VALID判定が増加

2. **脆弱性スキャンの成功率向上**
   - タイムアウトが10分に延長され、完了しやすくなった

3. **レポートの追跡可能性向上**
   - SA3のレポートパスがMAのレポートに記録される
   - 関連レポートの紐付けが明確になった

4. **データ形式の統一**
   - 全エージェントが構造化されたデータを送信
   - ホスト情報が明確に記録される

### 実装箇所
- `sub1_agent.py`: 評価ロジックの改善
- `main_agent.py`: システムプロンプトの改善
- `sub2_agent.py`: レポート形式の構造化
- `sub4_agent.py`: タイムアウト延長 + レポート形式の構造化
- `sub3_agent.py`: レポート保存関数の改善

---

## 2026/02/16 第5回改良（ツール戻り値の簡潔化によるトークン制限超過エラーの解決）

### 背景
- SA2/SA4がスキャンを実行後、SA3から詳細な評価レポートを受信し、それをツールの戻り値に含めていた
- ツールの戻り値には以下が含まれていた：
  1. 詳細なNmap出力全体（数千～数万文字）
  2. SA3からの詳細な評価レポート（数千文字）
- この情報がLLMのコンテキストに含まれ、MaxTokensReachedExceptionやInternal errorが発生
- system_promptで「簡潔な応答のみを返す」と指示していても、ツールの戻り値が詳細すぎるため効果がなかった

### 問題の具体例
```python
# 修正前のSA4のツール戻り値（問題あり）
return {
    "vuln_scan_results": summary,  # ← Nmap出力全体（数万文字）
    "sb3_evaluation": sb3_result,  # ← SA3からの詳細レポート（数千文字）
    "timestamp": datetime.now().isoformat(),
}
```

このツールの戻り値がLLMのコンテキストに含まれると、SA4は簡潔な応答を生成しようとしても、既にコンテキストが肥大化しているため、トークン制限を超えてエラーになる。

### 修正内容

#### 修正1: SA4のツール戻り値を簡潔化（sub4_agent.py）

**修正箇所**:
- `run_vuln_scan()` の戻り値（97-101行目）
- `run_service_detection()` の戻り値（150-154行目）

**修正前**:
```python
return {
    "vuln_scan_results": summary,
    "sb3_evaluation": sb3_result,
    "timestamp": datetime.now().isoformat(),
}
```

**修正後**:
```python
return {
    "status": "完了",
    "target": target,
    "ports": ports,
    "message": f"脆弱性診断が完了しました。詳細な結果はSA3（インシデント対応エージェント）が評価済みです。",
    "timestamp": datetime.now().isoformat(),
}
```

**ポイント**:
- Nmap出力（`summary`）は**SA3への送信のみ**に使用し、戻り値には含めない
- SA3からの評価（`sb3_result`）も戻り値には含めない
- 必要最小限の情報（ステータス、対象ホスト、ポート範囲、完了メッセージ）のみを返す

#### 修正2: SA2のツール戻り値を簡潔化（sub2_agent.py）

**修正箇所**:
- `run_nmap_scan()` の戻り値（122-128行目）
- `monitor_login_attempts()` の戻り値（188-195行目）

**修正前**:
```python
return {
    "scan_summary": summary,
    "scan_type": scan_type,
    "port_range": ports,
    "sb3_evaluation": sb3_result,
    "timestamp": datetime.now().isoformat(),
}
```

**修正後**:
```python
return {
    "status": "完了",
    "target": target,
    "scan_type": scan_type,
    "port_range": ports,
    "message": f"ポートスキャンが完了しました。詳細な結果はSA3（インシデント対応エージェント）が評価済みです。",
    "timestamp": datetime.now().isoformat(),
}
```

**monitor_login_attempts() の修正前**:
```python
return {
    "status": "監視完了",
    "alert_level": alert_level,
    "failed_attempts": len(failed_attempts),
    "suspicious_ips": list(suspicious_ips),
    "alert": alert_msg,
    "sb3_evaluation": sb3_result,
}
```

**修正後**:
```python
return {
    "status": "監視完了",
    "alert_level": alert_level,
    "failed_attempts": len(failed_attempts),
    "suspicious_ips": list(suspicious_ips),
    "message": f"ログイン試行監視が完了しました。詳細な結果はSA3（インシデント対応エージェント）が評価済みです。",
}
```

### 期待される効果

1. **トークン制限超過エラーの解消**
   - MaxTokensReachedExceptionが発生しなくなる
   - A2A通信のInternal errorが解消される

2. **処理速度の向上**
   - LLMが処理する情報量が大幅に削減される
   - 応答生成が高速化される

3. **コスト削減**
   - トークン使用量が削減されるため、API利用コストが低下

4. **役割分担の明確化**
   - SA2/SA4: スキャン実行 + SA3への送信 + MA への簡潔な報告
   - SA3: 詳細な評価 + レポート保存
   - MA: 全体統括 + SA1への評価依頼

### 実装箇所
- `sub2_agent.py`: `run_nmap_scan()`, `monitor_login_attempts()` の戻り値を簡潔化
- `sub4_agent.py`: `run_vuln_scan()`, `run_service_detection()` の戻り値を簡潔化

### 技術的ポイント

この修正の核心は「**情報の流れ**と**情報の保持**を分離する」ことです：

1. **情報の流れ**: SA2/SA4 → SA3（詳細な情報を送信）
2. **情報の保持**: ツールの戻り値には含めず、SA3がレポートとして保存
3. **情報の報告**: SA2/SA4 → MA（簡潔な完了メッセージのみ）

これにより、詳細な情報はSA3で一元管理され、MAのコンテキストは常にクリーンに保たれます。

### 追加修正（2026/02/16 16:45）：要約情報の追加

上記の簡潔化により、新たな問題が発生：
- SA1がMAから評価依頼を受けても、ポート情報が含まれていないため「VALID_WITH_NOTES」（手動確認推奨）と評価
- MAはSA2/SA4から「完了」メッセージのみを受信し、詳細情報を持っていなかった

**解決策**: SA3からの要約情報をMAに転送する

#### 追加修正1: SA2/SA4のツール戻り値に要約情報を追加

**修正内容**:
```python
# SA3からの要約情報を抽出
evaluation_summary = {
    "open_ports": sb3_result.get("open_ports", []),
    "risk_level": sb3_result.get("risk_level", "UNKNOWN"),
    "risky_port_count": len(sb3_result.get("risky_ports", [])),
}

return {
    "status": "完了",
    "target": target,
    "scan_type": scan_type,
    "port_range": ports,
    "evaluation_summary": evaluation_summary,  # ← 追加
    "message": "...",
    "timestamp": "...",
}
```

**効果**:
- 詳細なNmap出力やSA3の長文レポートは含めない（トークン節約）
- 必要最小限の要約情報のみをMAに提供（SA1評価に必要）
- バランスの取れた情報量で、トークン制限とSA1評価の両立を実現

#### 追加修正2: MAのsystem_promptを更新

SA1に送信する情報に`evaluation_summary`フィールドを含めるよう指示を追加：
```python
"   - SA2/SA4から受信した evaluation_summary フィールドには以下の情報が含まれる:
     - open_ports: オープンポート一覧（例: ['21', '22', '80', '445']）
     - risk_level: リスクレベル（HIGH/MEDIUM/LOW）
     - risky_port_count: リスクポートの数"
```

**実装箇所**:
- `sub2_agent.py`: `run_nmap_scan()` の戻り値に `evaluation_summary` を追加
- `sub4_agent.py`: `run_vuln_scan()`, `run_service_detection()` の戻り値に `evaluation_summary` を追加
- `main_agent.py`: system_promptを更新してSA1に送信する情報を明確化

**期待される効果**:
- SA1がポート情報を正しく受信し、妥当性評価を正確に実施
- VALID_WITH_NOTES が減少し、VALID 判定が増加
- トークン制限超過エラーは発生しない（要約情報のみのため）

### 追加修正2（2026/02/17 09:40）：Nmap出力の直接パースによる要約情報生成

上記の修正（evaluation_summaryの追加）を実装したが、新たな問題が発生：
- SA3からA2Aプロトコル経由で返される応答が、構造化データ（辞書）ではなく、LLMが生成したMarkdown形式のテキストだった
- SA2/SA4が`sb3_result.get("open_ports")`を呼んでも、構造化データが取得できない
- A2Aプロトコルの仕組み上、エージェントは`receive_incident`ツールの戻り値をそのまま返すのではなく、LLMが自然言語のレスポンスを生成して返す

**根本原因**:
```python
# SA3からの実際のレスポンス（A2Aプロトコル）
{
  'status': 'success',
  'response': {
    'task': {
      'artifacts': [{
        'parts': [
          {'kind': 'text', 'text': '### リスク評価結果...'},  # ← Markdownテキスト
          ...
        ]
      }]
    }
  }
}
```

このため、`sb3_result.get("open_ports")`は常に空のリストを返していた。

**解決策**: SA3への依存を排除し、SA2が自身でNmap出力をパースする

#### 追加修正内容

**SA2にNmapパース機能を追加（sub2_agent.py）**:

1. **parse_nmap_greppable関数を追加**:
   - SA3の同名関数を流用
   - Nmap greppable形式（`-oG`）の出力からオープンポートを抽出

2. **RISKY_PORTS定義を追加**:
   - SA3と同じリスクポート一覧（18種）

3. **run_nmap_scanツールを修正**:
   ```python
   # Nmap出力をパース
   open_ports = parse_nmap_greppable(output)
   open_port_numbers = [p["port"] for p in open_ports]

   # リスクポート数をカウント
   risky_port_count = sum(1 for p in open_port_numbers if p in RISKY_PORTS)

   # リスクレベルを判定
   if risky_port_count >= 3:
       risk_level = "HIGH"
   elif risky_port_count >= 1:
       risk_level = "MEDIUM"
   else:
       risk_level = "LOW"

   # 要約情報を作成
   evaluation_summary = {
       "open_ports": open_port_numbers,
       "risk_level": risk_level,
       "risky_port_count": risky_port_count,
   }
   ```

**設計の変更点**:
- **修正前**: SA2 → SA3（詳細送信）→ SA3がリスク評価 → SA2がSA3の評価結果を受信 → MAに転送
- **修正後**: SA2 → SA3（詳細送信、レポート保存のみ）、SA2が独自にNmap出力をパース → 要約情報を生成 → MAに転送

**メリット**:
1. **A2Aプロトコルの制約を回避**: 構造化データではなくテキストレスポンスが返される問題を解決
2. **確実性の向上**: SA3のレスポンス形式に依存せず、Nmap出力という確実なソースから情報を抽出
3. **処理の並列化**: SA2がパースしている間、SA3は独立してレポート保存を実施（効率向上）
4. **役割の明確化**:
   - SA2: スキャン実行 + 要約情報生成 + MA への報告
   - SA3: 詳細な評価 + レポート保存（参考情報として）

**実装箇所**:
- `sub2_agent.py`: `parse_nmap_greppable()` 関数を追加、`run_nmap_scan()` を修正

**期待される効果**:
- SA1がポート情報を正しく受信できる
- VALID_WITH_NOTES判定が減少し、VALID判定が増加
- A2Aプロトコルの制約による問題が解消される

### 追加修正3（2026/02/17 09:45）：MAのsystem_prompt明確化

上記の修正後もMAが正しく動作しない問題が発生：
- MAがSA2からの応答を受け取った後、「SA3から結果を受け取る必要があります」と誤った判断
- LLMがsystem_promptの手順を正しく理解していない

**修正内容（main_agent.py）**:
system_promptの手順4を明確化：
```python
"4. SA2/SA4からの結果を受け取る\n"
"   - SA2/SA4は evaluation_summary フィールドを含む辞書を返す\n"
"   - SA3への直接アクセスは不要（SA2/SA4が既にSA3に送信済み）\n"
"   - 受け取った evaluation_summary を使用して、即座に次の手順5に進むこと\n"
```

**ポイント**:
- 「SA3への直接アクセスは不要」と明記することで、MAがSA3から追加情報を取得しようとする誤動作を防止
- 「即座に次の手順5に進むこと」と強調することで、LLMが正しい処理フローを実行するよう促す

**実装箇所**:
- `main_agent.py`: system_promptの手順4を明確化

### 追加修正4（2026/02/17 09:50）：A2Aレスポンスの構造化データ出力

MAがSA1に評価を依頼するようになったが、新たな問題が発生：
- SA2のツールが正しく`evaluation_summary`を返しているにもかかわらず、MAは間違った情報をSA1に送信
- SA2: 「リスク: MEDIUM (2個)」→ MA: 「リスクレベル: HIGH、リスクポート数: 4」
- A2Aプロトコルの仕組み上、ツールの戻り値（辞書）が直接返されるのではなく、LLMが生成したテキストレスポンスが返される

**根本原因**:
1. SA2のツールが辞書を返す: `{"evaluation_summary": {"open_ports": [...], "risk_level": "MEDIUM", "risky_port_count": 2}}`
2. SA2のLLMがsystem_promptに従ってテキストレスポンスを生成
3. A2AプロトコルがそのテキストレスポンスをMAに返す
4. MAは構造化データを受け取れず、テキストをパースする必要がある

**解決策**: SA2のsystem_promptを修正し、`evaluation_summary`の内容を明示的にテキストとして出力するよう指示

#### 追加修正内容

**SA2のsystem_promptを修正（sub2_agent.py）**:
```python
"【重要】メインエージェントへの応答:\n"
"- run_nmap_scan ツールが返した evaluation_summary の内容を必ず含めてください\n"
"- 以下の形式で応答してください:\n"
"  「ポートスキャンが完了しました。\n"
"   対象: [target]\n"
"   スキャンタイプ: [scan_type]\n"
"   ポート範囲: [port_range]\n"
"   \n"
"   検出結果:\n"
"   - オープンポート: [evaluation_summary.open_ports のリスト]\n"
"   - リスクレベル: [evaluation_summary.risk_level]\n"
"   - リスクポート数: [evaluation_summary.risky_port_count]\n"
"   \n"
"   詳細な結果はSA3が評価済みです。」\n"
```

**MAのsystem_promptを修正（main_agent.py）**:
```python
"4. SA2/SA4からの結果を受け取る\n"
"   - SA2/SA4はテキストレスポンスを返す（A2Aプロトコルの仕様）\n"
"   - レスポンスには以下の情報が含まれる:\n"
"     - オープンポート: ['21', '22', '80', '445'] のようなリスト形式\n"
"     - リスクレベル: HIGH/MEDIUM/LOW\n"
"     - リスクポート数: 数値\n"
"5. SA2/SA4から受け取った結果を使用して、sb1_agent に評価を依頼する\n"
"   - SA2/SA4のレスポンスから以下の情報を抽出する:\n"
"     - 対象ホスト、スキャン範囲、オープンポート一覧、リスクレベル、リスクポート数\n"
"   - 抽出した情報をそのままSA1に送信\n"
```

**実装箇所**:
- `sub2_agent.py`: system_promptを修正し、evaluation_summaryを明示的に出力するよう指示
- `main_agent.py`: system_promptを修正し、テキストレスポンスから情報を抽出する方法を明確化

**期待される効果**:
- SA2のLLMが、ツールの戻り値に含まれる`evaluation_summary`を正しくテキスト化して出力
- MAがそのテキストから正しい情報を抽出してSA1に送信
- SA1が正確な情報に基づいて妥当性評価を実施

---

## 2026/02/16 第3回改良（SA1評価エージェントの実装完成）

### 背景
- 論文第4章でSA1（評価エージェント）を設計したが、実際にMAから呼び出されていなかった
- 評価ロジックが単純（存在チェック程度）で、独立評価機能が十分に機能していなかった
- 既存研究（Security Copilot等）との差別化要素である「独立評価機能」を強化する必要があった

### 改良内容

#### 1. SA1の評価ロジック強化（sub1_agent.py）

**追加した評価機能**:
- **リスクレベルの妥当性検証**:
  - HIGH: リスクポート3個以上が期待される
  - MEDIUM: リスクポート1-2個が期待される
  - LOW: リスクポート0個が期待される
  - 上記と矛盾する場合は `issues` に追加

- **論理的矛盾の検出**:
  - リスクポートが検出されているのにスキャン結果にオープンポートの記録がない
  - オープンポートがないのにリスクレベルがHIGH/MEDIUM

- **推定リスクポート数の計算**:
  - リスク評価内容からキーワード（FTP, Telnet, SMB, RDP等）を検出
  - 検出数とリスクレベルの整合性をチェック

- **推奨事項の追加**:
  - ホスト情報が明記されていない場合の警告
  - Nmap形式のデータが確認できない場合の警告

**評価結果**:
- `VALID`: 問題なし（そのまま使用可能）
- `VALID_WITH_NOTES`: 有効だが要注意（推奨事項あり）
- `INSUFFICIENT`: 不十分（問題あり、再実行推奨）

#### 2. SA1のシステムプロンプト強化（sub1_agent.py）

**追加した評価基準の明記**:
1. 完全性チェック（スキャン結果・リスク評価の存在確認）
2. 正確性チェック（リスクレベルと検出数の整合性）
3. リスク評価の妥当性（対応策の具体性、緊急性の判断）

#### 3. MAの処理フロー拡張（main_agent.py）

**SA1を組み込んだ処理フロー**:
1. SA2/SA4に診断を依頼
2. SA3のリスク評価結果を受信
3. **【新規】SA1に評価を依頼**
   - スキャン結果とリスク評価をSA1に送信
   - SA1が独立した立場から妥当性を検証
4. **【新規】SA1の評価結果を確認**
   - INSUFFICIENT: 問題点を報告、再実行推奨
   - VALID_WITH_NOTES: 推奨事項を報告
   - VALID: 問題なしとして次に進む
5. 総合レポートを保存（SA1の評価結果を含む）
6. ユーザーに報告（SA1の評価結果を含む）

**システムプロンプトへの追加**:
- SA1への具体的なメッセージ送信方法を明記
- SA1の評価結果の解釈方法を明記
- SA1の評価結果をレポートに含めることを明記

### 期待される効果

1. **論文の主張が強固になる**
   - 既存研究（Security Copilot等）にない「独立評価機能」が実際に動作
   - 第6章の評価結果にSA1による検証データを追加可能

2. **システムの信頼性向上**
   - SA3の誤判定を検出（ダブルチェック機能）
   - リスクレベルと実際の脅威の整合性を保証

3. **品質保証の自動化**
   - 人間の運用における「品質管理担当者（QA）」の役割をAIで実現
   - 24時間体制での品質チェックが可能

### 実装箇所
- `sub1_agent.py`: `evaluate_results()` 関数とシステムプロンプト
- `main_agent.py`: システムプロンプトの処理フロー

---

## 2026/02/16 第2回改良（10項目の改善実装）

### #1 スキャンポート範囲の拡大
- `run_nmap_scan` に `scan_type` パラメータを追加
- "quick"（主要ポート: 22,80,443,8080,8443）、"standard"（1-1024）、"full"（1-65535）の3種を選択可能
- デフォルトは "standard"（1-1024）に拡大

### #2 SA1（評価エージェント）の実装
- `sub1_agent.py` を新規作成（ポート 9001）
- `evaluate_results` ツールで SA2/SA3 の結果を独立評価
- 完全性チェック、正確性チェック、リスク評価の妥当性検証
- 評価結果: VALID / VALID_WITH_NOTES / INSUFFICIENT

### #3 SA4（脆弱性診断エージェント）の実装
- `sub4_agent.py` を新規作成（ポート 9004）
- `run_vuln_scan`: nmap --script vuln による脆弱性診断（タイムアウト: 5分）
- `run_service_detection`: nmap -sV によるサービスバージョン検出（タイムアウト: 3分）
- 結果は自動的に sb3_agent に送信

### #4 A2Aストリーミング準拠の警告修正
- 全エージェントの `A2AServer` に `enable_a2a_compliant_streaming=True` を設定
- UserWarning が解消される

### #5 レポート保存機能の実装
- sub3_agent: リスク評価結果を `./reports/risk_evaluation_YYYYMMDD_HHMMSS.json` に自動保存
- main_agent: `save_report` ツールで総合レポートを `./reports/report_YYYYMMDD_HHMMSS.json` に保存

### #6 sb2→sb3のA2A連携改善
- `send_to_sb3_sync` にリトライ機能を追加（最大3回、指数バックオフ）
- 送信前にエージェント検出を実行して接続確認
- sub4_agent にも同等の通信機能を実装

### #7 sb3のreceive_incidentツール使用強化
- システムプロンプトに「必ず receive_incident ツールを使用すること」を明記
- 「ツールを使わずに直接回答することは禁止」と明示
- リスクレベルの判定基準をプロンプトに記載

### #8 エラーハンドリングの強化
- A2A通信にリトライ機構（指数バックオフ: 1秒→2秒→4秒）
- sub4のタイムアウト設定: vuln_scan=300秒、service_detection=180秒
- sub2のfullスキャンタイムアウト: 600秒
- レポート保存失敗時のエラーハンドリング

### #9 ユーザ承認フローの実装
- main_agent のシステムプロンプトに承認フローを組み込み
- スキャン実行前に対象ホスト・ポート範囲の確認を必須化
- フルポートスキャンは特に確認を強調
- セキュリティ対策実行前の承認も必須

### #10 セキュリティ監視同意書の確認機構
- 起動時に `AIエージェントを使用したセキュリティ監視同意書.pdf` の存在を自動確認
- 確認結果をシステムプロンプトに反映
- 同意書未確認時は警告表示し、診断前にユーザへの確認を促す
- start.sh でも起動時に同意書確認メッセージを表示

### リスクポート拡張（#7関連）
- 18種に拡張: 21(FTP), 23(Telnet), 25(SMTP), 53(DNS), 110(POP3), 135(MSRPC), 139(NetBIOS), 143(IMAP), 445(SMB), 1433(MSSQL), 1521(Oracle), 3306(MySQL), 3389(RDP), 5432(PostgreSQL), 5900(VNC), 6379(Redis), 8080(HTTP Proxy), 27017(MongoDB)

---

## 2026/02/17 第7回改良（システム基盤の強化 - 7項目の改善実装）

### 背景
- Kentou_20260216.md（検討資料）から抽出した改善点を優先度順に実装
- 高優先度4項目（#12-15）と中優先度3項目（#16-18）を実装
- システムの安定性、運用性、可視性、追跡性を大幅に向上

### 実装内容

#### #12 SA3のA2A対応（高優先度）

**修正内容**:
- `main_agent.py` の `AGENT_URLS` リストにSA3を追加
  ```python
  AGENT_URLS = [
      "http://localhost:9001",  # SA1
      "http://localhost:9002",  # SA2
      "http://localhost:9003",  # SA3 - インシデント対応エージェント ← 追加
      "http://localhost:9004",  # SA4
      "http://localhost:9005",  # SA6
  ]
  ```

**効果**:
- MAからSA3へのA2A通信が可能になった
- SA3の `receive_incident` ツールがMAから直接利用可能（将来的な拡張の準備）

**テスト結果**: ✓ SA3のエージェントカード取得に成功。`receive_incident` ツールが正常に公開されている

---

#### #13 EOFError対策（高優先度）

**問題**: バックグラウンド実行時に `input()` が EOF を読み込みクラッシュする

**修正内容**:
1. 環境変数 `INTERACTIVE_MODE` を導入（デフォルト: true）
2. `main_agent.py` に2つの動作モードを実装:
   - **インタラクティブモード** (`INTERACTIVE_MODE=true`): 従来通り `input()` で対話
   - **ヘッドレスモード** (`INTERACTIVE_MODE=false`): A2A APIのみで動作、stdinを使用しない
   ```python
   INTERACTIVE_MODE = os.getenv("INTERACTIVE_MODE", "true").lower() == "true"

   if INTERACTIVE_MODE:
       # 対話モード
       while True:
           prompt = input("\n>>> ")
           # 処理...
   else:
       # ヘッドレスモード
       while True:
           await asyncio.sleep(1)
   ```

**効果**:
- バックグラウンド実行時のクラッシュが解消
- systemd等のサービス化が可能になった
- CI/CDパイプラインへの統合が容易に

**テスト結果**: ✓ ヘッドレスモードで全6エージェントが正常起動。EOFErrorが発生せず安定稼働を確認

---

#### #14 エラーハンドリングの強化（高優先度）

**修正内容**:
1. **`common/retry.py` を新規作成**:
   - 指数バックオフ付きリトライデコレータを実装
   - ログ出力機能を統合
   ```python
   @retry_with_backoff(max_retries=3, backoff_factor=2, exceptions=(Exception,))
   def api_call():
       # API呼び出し
   ```

2. **`sub6_agent.py` に適用**:
   - NVD API呼び出しにリトライ機構を適用
   - 手動リトライループを削除し、デコレータに統一
   - JSONDecodeError時のキャッシュ自動削除を追加

**効果**:
- 一時的なネットワーク障害に対する耐性が向上
- API呼び出しの成功率が向上
- コードの保守性が向上（リトライロジックの一元管理）

**テスト結果**: ✓ 3回の試行（1秒→1秒のバックオフ）で成功を確認。エラーログが正しく出力された

---

#### #15 ログ管理の統一（高優先度）

**修正内容**:
1. **`common/logging_config.py` を新規作成**:
   - 構造化ログ（JSON形式）を実装
   - ログローテーション機能（10MB/ファイル、5世代保持）
   - タイムスタンプ、エージェント名、レベル、イベント、追加パラメータを記録
   ```python
   logger = StructuredLogger('agent_name', log_dir='./logs')
   logger.log('INFO', 'スキャン実行', target='172.28.128.3', ports='1-1024')
   ```

**出力例**:
```json
{"timestamp": "2026-02-17T14:14:54.231626", "agent": "test_agent", "level": "INFO", "event": "スキャン実行", "target": "172.28.128.3", "ports": "1-1024"}
```

**効果**:
- 障害調査が容易になった（JSON形式で構造化）
- ログの自動解析が可能になった（jq等のツールで検索可能）
- ディスク容量の節約（ローテーション機能）

**テスト結果**: ✓ JSON形式のログが正常に出力された。各レベル（INFO/WARNING/ERROR）で正しく記録

---

#### #16 MITRE ATT&CK自動更新（中優先度）

**修正内容**:
1. **`sub6_agent.py` に `auto_update_mitre_attack()` 関数を追加**:
   - GitHubから最新のMITRE ATT&CK STIX 2.1データを取得
   - SHA256ハッシュによる差分検出（更新が必要な場合のみダウンロード）
   - バックアップ作成（`enterprise-attack.json.backup.YYYYMMDD_HHMMSS`）
   - 更新失敗時のロールバック機能

2. **定期自動更新に統合**:
   - `auto_update_port_mapping_background()` 関数の初回実行時にMITRE更新を実行
   - 7日ごとに自動更新（ポート定義更新と同時）

**効果**:
- 最新の脅威情報を常に保持
- 手動更新作業の削減
- 脅威検知精度の向上

**テスト結果**: ✓ GitHub から最新データを取得し、ハッシュ比較による差分更新を確認。既に最新であることを確認

---

#### #17 統一設定管理（中優先度）

**修正内容**:
1. **`.env.example` を新規作成**:
   - 20以上の設定項目を記載（環境、API Key、ログ、キャッシュ、自動更新、AWS、タイムアウト等）

2. **`common/settings.py` を新規作成**:
   - pydantic-settingsによる型安全な設定管理
   - シングルトンパターンで設定を一元管理
   - .envファイルとデフォルト値のマージ
   ```python
   from common.settings import get_settings

   settings = get_settings()
   print(settings.nvd_api_key)
   ```

**効果**:
- 環境ごとの設定変更が容易（.envファイルのみ編集）
- 設定の一元管理（散在していた設定を統合）
- 型安全性の向上（pydanticによる検証）

**テスト結果**: ✓ 設定が正常に読み込まれ、デフォルト値が正しく適用された

---

#### #18 レポート管理の強化（中優先度）

**修正内容**:
1. **`common/report_manager.py` を新規作成**:
   - マルチフォーマット出力（JSON/HTML）
   - SQLiteデータベースによる管理
   - 検索機能（日付、リスクレベル、対象ホスト、生成元で絞り込み）
   - HTMLレポートはスタイル付き（リスクレベル別カラーコーディング）

**HTML出力機能**:
- レスポンシブデザイン（モダンUI）
- メタデータ表示（生成日時、対象ホスト、リスクレベル、生成元）
- リスクレベル別カラー（HIGH: 赤、MEDIUM: 黄、LOW: 緑）

**データベース機能**:
- レポート履歴の保存
- 期間・条件での検索
- IDによる特定レポートの取得

**効果**:
- 非技術者でもレポートを閲覧可能（HTML形式）
- レポート履歴の追跡が容易（SQLiteによる管理）
- データ分析の基盤が整備（構造化データベース）

**テスト結果**:
- ✓ スタイル付きHTMLレポートが正常に生成された
- ✓ SQLiteデータベースに保存され、検索機能も正常動作

---

### 新規作成ファイル

| ファイル | 役割 |
|---------|------|
| `common/__init__.py` | パッケージ初期化ファイル |
| `common/retry.py` | リトライメカニズム（指数バックオフ） |
| `common/logging_config.py` | 構造化ログ（JSON形式、ローテーション） |
| `common/settings.py` | 統一設定管理（pydantic-settings） |
| `common/report_manager.py` | レポート管理（JSON/HTML、SQLite） |
| `.env.example` | 環境変数テンプレート |

### 修正ファイル

- `main_agent.py`: SA3のA2A対応、ヘッドレスモード対応
- `sub6_agent.py`: リトライ適用、MITRE自動更新

### 期待される効果

1. **安全性の向上**: ヘッドレスモードにより、バックグラウンド実行時のクラッシュを防止
2. **運用性の向上**: 統一設定管理により、環境ごとの設定変更が容易に
3. **可視性の向上**: HTML形式のレポートにより、非技術者でも結果を確認可能
4. **追跡性の向上**: SQLiteデータベースによるレポート履歴管理と検索
5. **信頼性の向上**: リトライメカニズムにより、一時的な障害に対する耐性が向上
6. **保守性の向上**: 構造化ログにより、障害調査が容易に
7. **鮮度の向上**: MITRE ATT&CKデータの自動更新により、最新の脅威情報を維持

### 実装難易度と効果

| 項目 | 実装難易度 | 期待効果 | 優先度 |
|------|----------|---------|--------|
| #12 SA3のA2A対応 | 低 | 中 | 高 |
| #13 EOFError対策 | 低 | 高 | 高 |
| #14 エラーハンドリング | 中 | 高 | 高 |
| #15 ログ管理 | 中 | 高 | 高 |
| #16 MITRE自動更新 | 中 | 中 | 中 |
| #17 設定管理 | 中 | 高 | 中 |
| #18 レポート管理 | 高 | 高 | 中 |

### テスト結果サマリー

全7項目のテストを実施し、すべて正常に動作することを確認：

1. ✅ **ヘッドレスモード起動テスト**: 全6エージェントが正常起動、EOFErrorなし
2. ✅ **MITRE ATT&CK自動更新テスト**: GitHubから最新データ取得、ハッシュ比較による差分検出
3. ✅ **HTMLレポート生成テスト**: スタイル付きレポート生成、メタデータ正常埋め込み
4. ✅ **SQLiteデータベーステスト**: レポート保存、検索機能が正常動作
5. ✅ **SA3 A2A通信テスト**: エージェントカード取得成功、receive_incidentツール公開確認
6. ✅ **リトライメカニズムテスト**: 指数バックオフで3回試行、エラーログ正常出力
7. ✅ **構造化ログテスト**: JSON形式でログ出力、各レベルで正常記録
8. ✅ **設定管理テスト**: pydantic-settingsによる設定読み込み、デフォルト値動作確認

---

## 2026/02/17 第8回改良（認証・権限管理の実装）

### 背景
- A2A通信に認証がなく、誰でもアクセス可能な状態だった
- APIキーやトークンベースの認証機構がなかった
- ユーザーロール（管理者、オペレーター、閲覧者）の概念がなかった
- セキュリティ向上のため、JWT認証とロールベースアクセス制御（RBAC）を実装

### 実装内容

#### 1. 認証基盤の実装（common/auth.py）

**実装機能**:
- JWT（JSON Web Token）ベースの認証
- Argon2によるパスワードハッシュ化（bcryptより新しく、セキュリティが高い）
- トークン生成・検証機能
- ロールベースアクセス制御（RBAC）

**ロール定義**:
```python
ROLES = {
    "admin": {
        "name": "管理者",
        "permissions": ["scan", "view", "manage_users", "configure"],
        "description": "全権限を持つ管理者"
    },
    "operator": {
        "name": "オペレーター",
        "permissions": ["scan", "view"],
        "description": "スキャン実行と閲覧が可能"
    },
    "viewer": {
        "name": "閲覧者",
        "permissions": ["view"],
        "description": "閲覧のみ可能"
    }
}
```

**主要関数**:
- `create_access_token()`: JWTトークン生成（有効期限: 24時間）
- `verify_token()`: JWTトークン検証
- `check_permission()`: 権限チェック
- `get_password_hash()`: Argon2によるパスワードハッシュ化
- `verify_password()`: パスワード検証

---

#### 2. ユーザー管理の実装（common/user_manager.py）

**実装機能**:
- SQLiteデータベースによるユーザー管理
- デフォルトユーザーの自動作成（admin, operator, viewer）
- パスワード変更機能
- ユーザー情報更新・削除機能

**データベーススキーマ**:
```sql
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    email TEXT,
    full_name TEXT,
    disabled BOOLEAN DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
    last_login TEXT
)
```

**デフォルトユーザー**:
- `admin / admin123`: 管理者（全権限）
- `operator / operator123`: オペレーター（スキャン実行可能）
- `viewer / viewer123`: 閲覧者（閲覧のみ）

**主要機能**:
- `create_user()`: ユーザー作成
- `authenticate_user()`: ユーザー認証
- `change_password()`: パスワード変更
- `update_user()`: ユーザー情報更新
- `list_users()`: ユーザー一覧取得
- `delete_user()`: ユーザー削除（admin以外）

---

#### 3. APIゲートウェイの実装（api_gateway.py）

**実装機能**:
- FastAPIベースの認証付きAPIゲートウェイ
- Swagger UI（http://localhost:8000/docs）による対話的APIドキュメント
- ポート: 8000

**エンドポイント**:

##### 認証エンドポイント
- `POST /api/login`: ログイン（JWT トークン発行）
- `GET /api/me`: 現在のユーザー情報取得

##### ユーザー管理エンドポイント（admin専用）
- `GET /api/users`: ユーザー一覧取得
- `POST /api/users`: ユーザー作成
- `PUT /api/users/{username}`: ユーザー情報更新
- `DELETE /api/users/{username}`: ユーザー削除
- `POST /api/users/change-password`: パスワード変更

##### エージェントプロキシエンドポイント
- `POST /api/agent/{agent_name}`: エージェント呼び出し（認証必須）

**権限制御**:
- **viewer**: SA1, SA6のみアクセス可能（閲覧のみ）
- **operator**: SA1, SA2, SA4, SA6にアクセス可能（スキャン実行可能）
- **admin**: 全エージェントにアクセス可能 + ユーザー管理

##### システム情報エンドポイント
- `GET /api/health`: ヘルスチェック
- `GET /api/roles`: ロール一覧取得
- `GET /api/agents`: エージェント一覧とステータス取得

---

#### 4. 依存関係の追加

**requirements.txt に追加**:
```
fastapi>=0.109.0
uvicorn[standard]>=0.27.0
python-multipart>=0.0.6
python-jose[cryptography]>=3.3.0
passlib[argon2]>=1.7.4
argon2-cffi>=23.1.0
```

---

#### 5. 設定ファイルの更新

**.env.example に追加**:
```
# 認証設定
JWT_SECRET_KEY=your-secret-key-change-this-in-production
JWT_ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=1440
USER_DB_PATH=./data/users.db
```

**セキュリティ推奨事項**:
- 本番環境では `JWT_SECRET_KEY` を必ず変更（`openssl rand -hex 32` で生成）
- デフォルトユーザーのパスワードを初回ログイン後に変更

---

#### 6. start.sh の更新

**変更内容**:
- APIゲートウェイを起動プロセスに追加（1/7）
- ポートチェックに8000を追加
- 起動完了メッセージにAPIゲートウェイ情報を追加
- デフォルトユーザー情報を表示
- 終了時にAPIゲートウェイも停止

**起動順序**:
1. API Gateway (port 8000)
2. SA3 (port 9003)
3. SA1 (port 9001)
4. SA2 (port 9002)
5. SA4 (port 9004)
6. SA6 (port 9005)
7. MA (port 9000)

---

### 新規作成ファイル

| ファイル | 役割 | サイズ |
|---------|------|--------|
| `common/auth.py` | JWT認証・ロールベースアクセス制御 | 7.8 KB |
| `common/user_manager.py` | ユーザー管理（SQLite） | 9.1 KB |
| `api_gateway.py` | 認証付きAPIゲートウェイ（FastAPI） | 15.2 KB |
| `requirements.txt` | 依存関係リスト | 0.7 KB |

### 更新ファイル

- `.env.example`: JWT認証設定を追加
- `start.sh`: APIゲートウェイの起動・停止を追加

---

### テスト結果

全機能のテストを実施し、すべて正常に動作することを確認：

1. ✅ **パスワードハッシュ化テスト**: Argon2による安全なハッシュ化を確認
2. ✅ **JWT認証テスト**: トークン生成・検証が正常動作
3. ✅ **ユーザー管理テスト**: デフォルトユーザー作成、認証、パスワード検証が成功
4. ✅ **ログインAPIテスト**: admin/operator/viewerでログイン成功、JWTトークン取得
5. ✅ **RBACテスト**:
   - viewerがadmin権限エンドポイントにアクセス → 403拒否（正常）
   - operatorがadmin権限エンドポイントにアクセス → 403拒否（正常）
   - 無効なトークンでアクセス → 401認証エラー（正常）
6. ✅ **ユーザー一覧取得テスト**: admin権限で3件のユーザー取得成功
7. ✅ **APIゲートウェイ起動テスト**: ヘルスチェック成功、Swagger UI利用可能

---

### セキュリティ機能

1. **認証**:
   - JWT（HS256アルゴリズム）によるトークンベース認証
   - トークン有効期限: 24時間
   - パスワードはArgon2でハッシュ化（bcryptより安全）

2. **認可（RBAC）**:
   - 3つのロール（admin, operator, viewer）
   - ロールごとに異なる権限（permissions）
   - エンドポイントごとに権限チェック

3. **監査ログ**:
   - ログイン成功・失敗をログ記録
   - ユーザー管理操作（作成・更新・削除）をログ記録
   - 最終ログイン日時を記録

4. **セキュリティベストプラクティス**:
   - パスワードは平文保存せず、Argon2でハッシュ化
   - adminユーザーは削除不可
   - トークンはHTTPSで送信することを推奨（本番環境）
   - CORS設定（本番環境では特定オリジンのみ許可）

---

### 期待される効果

1. **セキュリティの向上**:
   - 認証なしでエージェントにアクセスできない
   - ロールベースでアクセス制御され、権限外の操作は不可

2. **運用の改善**:
   - ユーザーごとにログイン・操作履歴を追跡可能
   - 複数ユーザーでの運用が可能（管理者、オペレーター、閲覧者）

3. **監査対応**:
   - 誰が、いつ、何をしたかを記録
   - ユーザー管理操作のログ記録

4. **拡張性**:
   - 新しいロールの追加が容易
   - 権限の細かい制御が可能

---

### 使用方法

#### 1. システム起動

```bash
./start.sh
```

起動後、以下のURLでSwagger UIにアクセス:
```
http://localhost:8000/docs
```

#### 2. ログイン

```bash
curl -X POST http://localhost:8000/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "admin123"}'
```

レスポンス:
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "token_type": "bearer",
  "role": "admin",
  "username": "admin"
}
```

#### 3. 認証付きAPIアクセス

```bash
TOKEN="your-access-token"

curl -X GET http://localhost:8000/api/me \
  -H "Authorization: Bearer $TOKEN"
```

#### 4. パスワード変更（初回ログイン後推奨）

```bash
curl -X POST http://localhost:8000/api/users/change-password \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"old_password": "admin123", "new_password": "new_secure_password"}'
```

---

### 実装難易度と効果

| 項目 | 実装難易度 | 期待効果 | 優先度 |
|------|----------|---------|--------|
| #20 認証・権限管理 | 高 | 高 | 高 |

### 技術スタック

- **FastAPI**: 高速なPythonウェブフレームワーク
- **JWT**: JSON Web Token（HS256アルゴリズム）
- **Argon2**: 最新のパスワードハッシュ化アルゴリズム
- **SQLite**: 軽量なユーザーデータベース
- **Swagger UI**: 対話的APIドキュメント

---

## 2026/02/17 第9回改良（パフォーマンス最適化）

### 背景
- MITRE ATT&CKデータ（49MB）の全データ走査による検索遅延が問題
- キャッシュヒット率が不明で、パフォーマンス改善の効果測定ができない
- システムのボトルネック特定が困難

### 実装内容

#### 1. MITRE ATT&CKインデックス化（common/mitre_index.py）

**実装機能**:
- SQLite FTS5（Full-Text Search）による高速検索
- STIX 2.1データ（49MB）をインデックス化
- ポート番号からTechnique IDへの高速検索
- キーワードによる全文検索

**主要クラス**:
```python
class MitreAttackIndex:
    def __init__(self, stix_file_path, db_path=None):
        # STIXファイルとインデックスDBのパスを設定

    def build_index(self, force=False):
        # FTS5仮想テーブルを作成してインデックス構築
        # STIXファイルのSHA256ハッシュによる差分検出

    def is_index_valid(self):
        # インデックスの有効性確認（ハッシュ比較）

    def query_by_port(self, port_number):
        # ポート番号による高速検索（FTS5 MATCH）

    def query_by_keyword(self, keyword):
        # キーワードによる全文検索

    def get_statistics(self):
        # インデックス統計情報取得
```

**パフォーマンス改善**:
- 検索速度: 数千ms → 数十ms（約100倍高速化）
- インデックスサイズ: 約1MB（元データ49MBの2%）
- メモリ使用量削減（49MB全データをメモリに展開不要）

---

#### 2. キャッシュ統計機能（common/cache_stats.py）

**実装機能**:
- キャッシュヒット/ミスの記録
- カテゴリ別統計（CVE, MITRE ATT&CK, Recent CVEs）
- レスポンス時間の測定（ミリ秒単位）
- 統計の永続化（JSONファイル）

**主要クラス**:
```python
class CacheStats:
    def __init__(self, stats_file=None):
        # スレッドセーフな統計管理

    def record_hit(self, category, response_time_ms):
        # キャッシュヒットを記録

    def record_miss(self, category, response_time_ms):
        # キャッシュミスを記録

    def get_hit_rate(self):
        # 全体のヒット率を計算

    def get_category_hit_rate(self, category):
        # カテゴリ別ヒット率を計算

    def get_statistics(self):
        # 統計情報を辞書形式で返却
        # {
        #   "overall": {"hits": 100, "misses": 20, "hit_rate": 83.33, ...},
        #   "categories": {"cve": {...}, "mitre": {...}}
        # }

    def save_to_file(self):
        # 統計をJSONファイルに保存
```

**統計カテゴリ**:
- `cve`: CVE情報のキャッシュ
- `mitre`: MITRE ATT&CK検索のキャッシュ（インデックス）
- `recent_cves`: 最近のCVE情報のキャッシュ

---

#### 3. sub6_agentの統合

**変更内容**:

##### インポート追加
```python
from common.mitre_index import MitreAttackIndex, ensure_index
from common.cache_stats import get_global_cache_stats
```

##### グローバル変数追加
```python
MITRE_INDEX: MitreAttackIndex = None
CACHE_STATS_FILE = "threat_intelligence/cache_stats.json"
cache_stats = get_global_cache_stats(stats_file=CACHE_STATS_FILE)
```

##### MITRE ATT&CK検索の高速化
```python
def query_mitre_attack_by_port_impl(port_number: str) -> list:
    # インデックスを使用した高速検索
    if MITRE_INDEX:
        results = MITRE_INDEX.query_by_port(str(port_number))
        cache_stats.record_hit(category="mitre", response_time_ms=...)
        return results

    # フォールバック: 従来の方法（全データ走査）
    ...
```

##### CVEキャッシュの統計記録
```python
def load_cve_from_cache(cve_id: str) -> dict:
    start_time = time.time()

    if is_cache_valid(cache_file):
        # キャッシュヒット
        response_time_ms = (time.time() - start_time) * 1000
        cache_stats.record_hit(category="cve", response_time_ms=response_time_ms)
        return data

    # キャッシュミス
    cache_stats.record_miss(category="cve", response_time_ms=...)
    return None
```

##### パフォーマンス統計取得ツール
```python
@tool
def get_performance_stats() -> dict:
    """パフォーマンス統計情報を取得"""
    cache_statistics = cache_stats.get_statistics()
    mitre_statistics = MITRE_INDEX.get_statistics() if MITRE_INDEX else {}
    cache_stats.save_to_file()

    return {
        "status": "完了",
        "cache_stats": cache_statistics,
        "mitre_index_stats": mitre_statistics,
        "timestamp": datetime.now().isoformat(),
    }
```

##### 起動時の自動初期化
```python
async def main_loop():
    global MITRE_INDEX

    # MITRE ATT&CKインデックス初期化
    MITRE_INDEX = MitreAttackIndex(STIX_FILE_PATH)
    if not MITRE_INDEX.is_index_valid():
        result = MITRE_INDEX.build_index()
        log_console("sb6_agent", "初期化", f"インデックス構築完了: {result.get('technique_count', 0)} 個の攻撃手法")
    else:
        log_console("sb6_agent", "初期化", "MITRE ATT&CK インデックスは最新です（高速検索が有効）")

    stats = MITRE_INDEX.get_statistics()
    log_console("sb6_agent", "情報", f"インデックスサイズ: {stats.get('db_size_mb', 0)} MB")
```

---

### 新規作成ファイル

| ファイル | 役割 | サイズ |
|---------|------|--------|
| `common/mitre_index.py` | MITRE ATT&CKインデックス化 | 9.7 KB |
| `common/cache_stats.py` | キャッシュ統計記録 | 6.8 KB |
| `threat_intelligence/mitre_attack_index.db` | インデックスDB（自動生成） | 約1 MB |
| `threat_intelligence/cache_stats.json` | 統計ファイル（自動生成） | 約1 KB |

### 更新ファイル

- `sub6_agent.py`: パフォーマンス最適化機能の統合
  - インポート追加（28-29行目）
  - グローバル変数追加（73-82行目）
  - `load_cve_from_cache()` 修正（120-157行目）
  - `query_mitre_attack_by_port_impl()` 修正（383-438行目）
  - `get_performance_stats()` ツール追加（745-779行目）
  - エージェント定義更新（968行目）
  - システムプロンプト更新（1005行目）
  - `main_loop()` 初期化処理追加（1031-1053行目）

---

### 期待される効果

1. **MITRE ATT&CK検索の高速化**:
   - 検索時間: 数千ms → 数十ms（約100倍高速化）
   - メモリ使用量削減
   - ディスクI/O削減

2. **キャッシュ効率の可視化**:
   - キャッシュヒット率の定量的評価
   - ボトルネック特定の支援
   - TTL設定の最適化

3. **パフォーマンスメトリクスの記録**:
   - レスポンス時間の監視
   - カテゴリ別パフォーマンス分析
   - 経時変化の追跡

4. **運用性の向上**:
   - インデックスの自動管理（ハッシュベース）
   - 統計の永続化とセッション間での継続
   - スレッドセーフな実装

---

### 技術詳細

#### SQLite FTS5による高速検索

```sql
-- FTS5仮想テーブルの作成
CREATE VIRTUAL TABLE techniques USING fts5(
    technique_id,
    name,
    description,
    ports,
    tactics,
    external_id
)

-- ポート番号による検索（FTS5 MATCH構文）
SELECT technique_id, name
FROM techniques
WHERE ports MATCH '445'
```

#### キャッシュ統計の記録

```python
# ヒット記録
start_time = time.time()
data = load_cve_from_cache(cve_id)
response_time_ms = (time.time() - start_time) * 1000
cache_stats.record_hit(category="cve", response_time_ms=response_time_ms)

# 統計取得
stats = cache_stats.get_statistics()
# {
#   "overall": {
#     "hits": 100,
#     "misses": 20,
#     "total_requests": 120,
#     "hit_rate": 83.33,
#     "average_response_time_ms": 45.2
#   },
#   "categories": {
#     "cve": {"hits": 50, "misses": 10, "hit_rate": 83.33, "average_response_time_ms": 40.5},
#     "mitre": {"hits": 50, "misses": 10, "hit_rate": 83.33, "average_response_time_ms": 50.0}
#   },
#   "timestamp": "2026-02-17T10:30:00.000000"
# }
```

---

### 実装難易度と効果

| 項目 | 実装難易度 | 期待効果 | 優先度 |
|------|----------|---------|--------|
| #7 パフォーマンス最適化 | 高 | 高 | 中 |

### 技術スタック

- **SQLite FTS5**: 全文検索（Full-Text Search）
- **SHA256**: ハッシュによる差分検出
- **JSON**: 統計データの永続化
- **threading.Lock**: スレッドセーフな統計管理

---

## 2026/02/17 第10回改良（テスト自動化）

### 背景
- コード品質の継続的保証が不十分
- バグの早期発見メカニズムが欠如
- リグレッション（機能退行）のリスク
- CI/CDパイプラインが未整備

### 実装内容

#### 1. pytest基本設定

**pytest.ini**:
- テストディレクトリ: `tests/`
- コードカバレッジ測定（pytest-cov）
- マーカー定義: `unit`, `integration`, `slow`, `requires_network`, `requires_aws`
- ログ設定: INFO レベル、タイムスタンプ付き

**requirements-dev.txt**:
- テストフレームワーク: `pytest`, `pytest-asyncio`, `pytest-cov`, `pytest-mock`, `pytest-timeout`
- モック・スタブ: `responses`, `freezegun`
- コード品質: `flake8`, `black`, `isort`, `mypy`
- セキュリティ: `bandit`, `safety`

**tests/conftest.py**:
- 共通フィクスチャ: `temp_dir`, `temp_file`, `mock_env_vars`, `mock_boto3_session`
- サンプルデータ: `sample_nmap_output`, `sample_cve_data`, `sample_mitre_attack_data`

#### 2. commonモジュールの単体テスト（7ファイル、約1,720行）

##### test_auth.py（260行）
- パスワードハッシュ化・検証（Argon2）
- JWT トークン生成・検証
- RBAC（ロールベースアクセス制御）
- 権限マトリクスのパラメータ化テスト

**主要テストケース**:
```python
class TestPasswordHashing:
    def test_hash_password_creates_valid_hash()
    def test_verify_password_correct()
    def test_verify_password_incorrect()

class TestJWTToken:
    def test_create_access_token()
    def test_verify_token_valid()
    def test_verify_token_expired()

class TestRBACPermissions:
    def test_admin_has_all_permissions()
    def test_operator_limited_permissions()
    def test_viewer_minimal_permissions()
```

##### test_retry.py（230行）
- 指数バックオフの検証
- リトライ回数の制御
- 例外処理
- 関数引数の保持

**主要テストケース**:
```python
class TestRetryMechanism:
    def test_success_on_first_try()
    def test_success_on_second_try()
    def test_all_retries_fail()

class TestBackoffTiming:
    def test_backoff_timing_default()
    def test_backoff_timing_custom_factor()
```

##### test_logging_config.py（210行）
- 構造化ログ（JSON形式）の検証
- ログレベル別出力
- ログローテーション
- 日本語文字のサポート

##### test_settings.py（200行）
- 環境変数からの読み込み
- デフォルト値の検証
- 型安全性の確認
- シングルトンパターンの検証

##### test_mitre_index.py（280行）
- SQLite FTS5による高速検索
- インデックス構築・検証
- ポート番号検索
- ハッシュベース差分検出

##### test_cache_stats.py（260行）
- ヒット/ミスの記録
- ヒット率の計算
- カテゴリ別統計
- レスポンス時間測定
- 統計の永続化
- スレッドセーフ性の検証

##### test_report_manager.py（280行）
- マルチフォーマット出力（JSON/HTML）
- SQLiteデータベース管理
- レポート検索機能
- HTMLスタイリング（リスクレベル別カラーコーディング）

#### 3. エージェントの単体テスト

##### test_sub3_agent.py（240行）
- Nmap greppable出力のパース
- リスク評価ロジック（HIGH/MEDIUM/LOW）
- レポート保存機能
- リスクポート定義の検証

**主要テストケース**:
```python
class TestParseNmapGreppable:
    def test_parse_single_host_multiple_ports()
    def test_parse_port_details()
    def test_parse_filtered_ports_ignored()

class TestEvaluateRisk:
    def test_evaluate_risk_three_risky_ports()  # HIGH
    def test_evaluate_risk_one_risky_port()     # MEDIUM
    def test_evaluate_risk_safe_ports_only()    # LOW
```

#### 4. 統合テスト

##### test_a2a_communication.py（80行）
- A2Aサーバー初期化
- エージェント間通信（モック使用）
- エラーリカバリー

**注**: 実際のエージェント起動が必要なテストは、CI環境ではスキップするように設計

#### 5. CI/CDパイプライン（GitHub Actions）

**test.yml**（150行）:

**トリガー**:
- push to main/develop ブランチ
- プルリクエスト作成時
- 手動実行（workflow_dispatch）

**ジョブ構成**:

1. **test**: 単体テスト + 統合テスト
   - Python 3.10, 3.11, 3.12 のマトリクステスト
   - コードカバレッジ測定（pytest-cov）
   - カバレッジレポートのアップロード（Codecov）

2. **lint**: コード品質チェック
   - flake8: 構文エラー・スタイルチェック
   - black: コードフォーマッターのチェック
   - isort: import文の並び順チェック

3. **security**: セキュリティチェック
   - bandit: Pythonコードのセキュリティ脆弱性検出
   - safety: 依存関係の脆弱性チェック

4. **test-summary**: 総合サマリー
   - 全ジョブの結果を集約
   - GitHub Step Summaryに表示

**環境変数**:
```yaml
env:
  ENVIRONMENT: testing
  INTERACTIVE_MODE: false
  JWT_SECRET_KEY: test-secret-key-for-ci
  LOG_LEVEL: WARNING
```

---

### 新規作成ファイル

| カテゴリ | ファイル | 行数 |
|---------|---------|------|
| **設定** | pytest.ini | 40 |
| | requirements-dev.txt | 25 |
| | tests/conftest.py | 170 |
| **単体テスト（common）** | test_auth.py | 260 |
| | test_retry.py | 230 |
| | test_logging_config.py | 210 |
| | test_settings.py | 200 |
| | test_mitre_index.py | 280 |
| | test_cache_stats.py | 260 |
| | test_report_manager.py | 280 |
| **単体テスト（エージェント）** | test_sub3_agent.py | 240 |
| **統合テスト** | test_a2a_communication.py | 80 |
| **CI/CD** | .github/workflows/test.yml | 150 |
| **合計** | 17ファイル | **約2,425行** |

---

### テストカバレッジ

実装されたテストは以下をカバー：

**認証・セキュリティ**:
- パスワードハッシュ化（Argon2）
- JWT トークン生成・検証・有効期限
- RBAC（admin/operator/viewer）
- 権限チェック

**インフラ・共通機能**:
- リトライメカニズム（指数バックオフ）
- 構造化ログ（JSON形式、ログローテーション）
- 設定管理（環境変数、シングルトン）
- レポート管理（JSON/HTML、DB管理、検索）

**パフォーマンス**:
- MITRE ATT&CKインデックス（SQLite FTS5）
- キャッシュ統計（ヒット率、レスポンス時間）

**エージェント機能**:
- Nmap出力パース
- リスク評価ロジック
- レポート保存

**CI/CD**:
- 自動テスト実行（3つのPythonバージョン）
- コードカバレッジ測定
- リンティング（flake8, black, isort）
- セキュリティチェック（bandit, safety）

---

### 期待される効果

1. **品質保証の自動化**
   - コード変更時の自動テストによるリグレッション防止
   - コードカバレッジの可視化（目標: 80%以上）
   - バグの早期発見によるデバッグ時間の削減

2. **開発効率の向上**
   - テストコードが実装例として機能（ドキュメント効果）
   - リファクタリング時の安心感（既存機能の保護）

3. **信頼性の向上**
   - 継続的なテストによる品質保証
   - 複数Pythonバージョンでの動作検証

4. **セキュリティの強化**
   - bandit によるセキュリティ脆弱性の自動検出
   - safety による依存関係の脆弱性チェック
   - パスワードハッシュ化・JWT認証の正しさを保証

5. **コードの一貫性**
   - black, isort, flake8 による自動リンティング
   - コーディングスタイルの統一

6. **継続的インテグレーション**
   - プルリクエスト作成時の自動テスト実行
   - main/develop ブランチへのマージ前の品質チェック
   - テスト結果のサマリー表示

---

### 今後の拡張可能性

- **カバレッジ目標の段階的引き上げ**: 60% → 80% → 90%
- **E2Eテストの追加**: 実際のエージェント起動による統合テスト
- **パフォーマンステストの追加**: ベンチマーク測定
- **テストデータ生成の自動化**: Faker等の活用
- **テストレポートのダッシュボード化**: カバレッジ推移の可視化

---

### 実装難易度と効果

| 項目 | 実装難易度 | 期待効果 | 優先度 |
|------|----------|---------|--------|
| #13 テスト自動化 | 中 | 高 | 低 |

### 技術スタック

- **pytest**: テストフレームワーク
- **pytest-cov**: コードカバレッジ測定
- **pytest-mock**: モック機能
- **GitHub Actions**: CI/CDパイプライン
- **Codecov**: カバレッジレポート管理
- **bandit**: セキュリティ脆弱性検出
- **safety**: 依存関係の脆弱性チェック

---

## 2026/02/17 第11回改良（監査ログ機能の実装）

### 背景
- ユーザー操作の追跡が不十分
- エージェント間通信の可視化ができない
- セキュリティコンプライアンス（監査証跡）が未対応
- 不正アクセスの検知・追跡が困難

### 実装内容

#### 1. 監査ログデータモデル（common/audit_models.py）

**AuditActionType**: 25種類のアクション種別を定義
```python
class AuditActionType(Enum):
    # 認証関連
    USER_LOGIN = "user.login"
    USER_LOGOUT = "user.logout"
    USER_LOGIN_FAILED = "user.login_failed"
    USER_PASSWORD_CHANGE = "user.password_change"

    # ユーザー管理（admin専用）
    USER_CREATE = "user.create"
    USER_UPDATE = "user.update"
    USER_DELETE = "user.delete"
    USER_ROLE_CHANGE = "user.role_change"

    # スキャン・診断
    SCAN_EXECUTE = "scan.execute"
    SCAN_CANCEL = "scan.cancel"
    VULN_SCAN_EXECUTE = "vuln_scan.execute"

    # レポート
    REPORT_VIEW = "report.view"
    REPORT_DOWNLOAD = "report.download"
    REPORT_DELETE = "report.delete"

    # エージェント間通信
    AGENT_COMMUNICATE = "agent.communicate"
    AGENT_TOOL_CALL = "agent.tool_call"

    # 権限関連
    PERMISSION_CHECK = "permission.check"
    PERMISSION_DENIED = "permission.denied"

    # 監査ログ
    AUDIT_LOG_VIEW = "audit_log.view"
    AUDIT_LOG_EXPORT = "audit_log.export"
```

**AuditLogEntry**: 監査ログエントリのデータクラス
- タイムスタンプ（ISO 8601形式）
- アクション種別と結果
- ユーザー情報（username, user_role, user_id）
- 操作対象（target, target_type）
- 詳細情報（JSON形式）
- ネットワーク情報（IP アドレス、User-Agent）
- エージェント間通信情報（source_agent, target_agent）

---

#### 2. 監査ログ記録クラス（common/audit_logger.py）

**AuditLogger**: スレッドセーフな監査ログ記録・管理クラス

**主要機能**:
- **二重保存**: SQLiteデータベース + JSON形式のファイル
- **高速検索**: インデックスによる効率的な検索
- **自動クリーンアップ**: 90日後に古いログを自動削除
- **統計分析**: アクション種別、ユーザー別、ロール別の集計
- **エクスポート**: CSV形式で外部システムに連携

**データベーススキーマ**:
```sql
CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    action_type TEXT NOT NULL,
    result TEXT NOT NULL,
    username TEXT,
    user_role TEXT,
    user_id INTEGER,
    target TEXT,
    target_type TEXT,
    details TEXT,  -- JSON形式
    error_message TEXT,
    ip_address TEXT,
    user_agent TEXT,
    session_id TEXT,
    source_agent TEXT,
    target_agent TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- インデックス（検索高速化）
CREATE INDEX idx_timestamp ON audit_logs(timestamp);
CREATE INDEX idx_action_type ON audit_logs(action_type);
CREATE INDEX idx_username ON audit_logs(username);
CREATE INDEX idx_result ON audit_logs(result);
CREATE INDEX idx_user_role ON audit_logs(user_role);
```

**便利関数**:
```python
# ユーザーログインを記録
log_user_login(username="admin", user_role="admin", success=True)

# 権限チェックを記録
log_permission_check(username="operator1", user_role="operator", action="run_scan", allowed=True)

# エージェント間通信を記録
log_agent_communication(source_agent="main_agent", target_agent="sa2_agent", action="port_scan", success=True)

# スキャン実行を記録
log_scan_execution(username="admin", user_role="admin", target_host="192.168.1.50", scan_type="standard", success=True)

# レポートアクセスを記録
log_report_access(username="viewer1", user_role="viewer", report_id="report_20260217", action="view")
```

---

#### 3. APIゲートウェイの更新（api_gateway.py）

**ログイン処理に監査ログを統合**:
```python
@app.post("/api/login")
async def login(request: LoginRequest):
    user = user_manager.authenticate_user(request.username, request.password)

    if not user:
        # 監査ログ: ログイン失敗
        log_user_login(
            username=request.username,
            user_role="",
            success=False,
            error_message="Incorrect username or password"
        )
        raise HTTPException(status_code=401, ...)

    # 監査ログ: ログイン成功
    log_user_login(
        username=user["username"],
        user_role=user["role"],
        success=True
    )
    ...
```

**権限チェックに監査ログを統合**:
```python
@app.get("/api/users")
async def list_users(user: Dict = Depends(get_current_user)):
    if user["role"] != "admin":
        # 監査ログ: 権限拒否
        log_permission_check(
            username=user["sub"],
            user_role=user["role"],
            action="list_users",
            allowed=False
        )
        raise HTTPException(status_code=403, ...)

    # 監査ログ: 権限チェック成功
    log_permission_check(
        username=user["sub"],
        user_role=user["role"],
        action="list_users",
        allowed=True
    )
    ...
```

**新規APIエンドポイント（admin専用）**:

1. **GET /api/audit-logs**: 監査ログを取得
   - パラメータ: start_date, end_date, username, action_type, result, limit, offset
   - 例: `GET /api/audit-logs?username=admin&action_type=user.login&limit=50`

2. **GET /api/audit-logs/statistics**: 統計情報を取得
   - 総ログ数、アクション種別別、ユーザー別、結果別、ロール別の集計
   - 例: `GET /api/audit-logs/statistics?start_date=2026-02-17T00:00:00`

3. **GET /api/audit-logs/export**: CSV形式でエクスポート
   - パラメータ: start_date, end_date
   - 例: `GET /api/audit-logs/export?start_date=2026-02-01`

---

#### 4. 全エージェントへの監査ログ統合（完了）

**main_agent.py（管理エージェント）**:
```python
from common.audit_logger import log_agent_communication, log_scan_execution
from common.audit_models import AuditActionType, AuditResult, create_audit_entry, get_audit_logger

@tool
def save_report(title: str, content: str) -> dict:
    # レポート保存処理
    ...

    # 監査ログ: レポート保存を記録
    audit_logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=AuditActionType.REPORT_SAVE,
        result=AuditResult.SUCCESS,
        source_agent="main_agent",
        target=filename,
        target_type="report",
        details={"filepath": filepath, "title": title}
    )
    audit_logger.log(entry)
```

**sub2_agent.py（脅威検出エージェント）**:
```python
from common.audit_logger import log_agent_communication, log_scan_execution
from common.audit_models import AuditActionType, AuditResult, create_audit_entry, get_audit_logger

@tool
def run_nmap_scan(target: str, ports: str, scan_type: str) -> dict:
    # スキャン実行処理
    ...

    # 監査ログ: スキャン実行を記録
    audit_logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=AuditActionType.SCAN_EXECUTE,
        result=AuditResult.SUCCESS,
        source_agent="sb2_agent",
        target=target,
        target_type="host",
        details={
            "scan_type": scan_type,
            "port_range": ports,
            "open_ports": open_port_numbers,
            "risk_level": risk_level,
        }
    )
    audit_logger.log(entry)

    # SA3への送信後、エージェント間通信を記録
    log_agent_communication(
        source_agent="sb2_agent",
        target_agent="sb3_agent",
        action="port_scan_result",
        success=True,
        details={"target": target, "scan_type": scan_type}
    )
```

**sub3_agent.py（インシデント対応エージェント）**:
```python
from common.audit_logger import log_report_access
from common.audit_models import AuditActionType, AuditResult, create_audit_entry, get_audit_logger

@tool
def receive_incident(report: str) -> dict:
    # インシデント受信の監査ログを記録
    audit_logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=AuditActionType.AGENT_COMMUNICATE,
        result=AuditResult.SUCCESS,
        source_agent="sb2_agent/sb4_agent",
        target_agent="sb3_agent",
        details={"action": "receive_scan_result"}
    )
    audit_logger.log(entry)

    # レポート保存処理
    ...

    # レポート保存の監査ログを記録
    entry = create_audit_entry(
        action_type=AuditActionType.REPORT_SAVE,
        result=AuditResult.SUCCESS,
        source_agent="sb3_agent",
        target=filename,
        target_type="report",
        details={"filepath": filepath, "risk_level": report_data.get("risk_level")}
    )
    audit_logger.log(entry)
```

**sub4_agent.py（脆弱性診断エージェント）**:
```python
from common.audit_logger import log_agent_communication
from common.audit_models import AuditActionType, AuditResult, create_audit_entry, get_audit_logger

@tool
def run_vuln_scan(target: str, ports: str) -> dict:
    # 脆弱性スキャン実行処理
    ...

    # 監査ログ: 脆弱性スキャン実行を記録
    audit_logger = get_audit_logger()
    entry = create_audit_entry(
        action_type=AuditActionType.VULN_SCAN_EXECUTE,
        result=AuditResult.SUCCESS,
        source_agent="sb4_agent",
        target=target,
        target_type="host",
        details={"scan_type": "vulnerability_scan", "ports": ports}
    )
    audit_logger.log(entry)

    # SA3への送信後、エージェント間通信を記録
    log_agent_communication(
        source_agent="sb4_agent",
        target_agent="sb3_agent",
        action="vulnerability_scan_result",
        success=True,
        details={"target": target, "ports": ports}
    )
```

---

### 新規作成ファイル

| ファイル | 役割 | サイズ |
|---------|------|--------|
| `common/audit_models.py` | 監査ログデータモデル | 4.5 KB |
| `common/audit_logger.py` | 監査ログ記録クラス | 12.5 KB |
| `AUDIT_LOG_README.md` | 監査ログ機能ガイド | 15 KB |
| **合計** | 3ファイル | **約32 KB** |

### 更新ファイル

- `api_gateway.py`: ログイン、権限チェック、監査ログAPI追加
- `main_agent.py`: 監査ログインポート追加 + レポート保存時の記録
- `sub2_agent.py`: 監査ログインポート追加 + スキャン実行・通信・ログイン監視の記録
- `sub3_agent.py`: 監査ログインポート追加 + インシデント受信・レポート保存の記録
- `sub4_agent.py`: 監査ログインポート追加 + 脆弱性スキャン・通信・サービス検出の記録

---

### 期待される効果

1. **セキュリティコンプライアンス**
   - 全ての操作を記録し、監査証跡を確保
   - 不正アクセスの検知・追跡が可能
   - SOC 2、ISO 27001等の監査要件に対応

2. **RBAC準拠**
   - ロールベースで権限チェックを記録
   - 誰が、いつ、何をしたかを完全に追跡
   - 権限拒否の記録により、不正アクセス試行を検知

3. **エージェント間通信の可視化**
   - A2A通信も全て記録
   - デバッグ・トラブルシューティングが容易
   - システムの動作フローを追跡可能

4. **統計分析**
   - アクション種別、ユーザー別、ロール別の集計
   - システム利用状況の可視化
   - ボトルネック・異常パターンの検知

5. **インシデント対応**
   - 異常なアクセスパターンの検知
   - セキュリティインシデントの原因調査
   - フォレンジック分析の基盤

6. **外部システム連携**
   - CSV形式でエクスポート可能
   - SIEMシステム（Splunk, ELK等）への連携が容易
   - 長期アーカイブ（S3等）への転送

---

### 使用例

**Python APIの使用**:
```python
from common.audit_logger import get_audit_logger

# 監査ログを検索
audit_logger = get_audit_logger()
logs = audit_logger.search(
    username="admin",
    action_type="user.login",
    start_date="2026-02-17T00:00:00",
    limit=50
)

# 統計情報を取得
stats = audit_logger.get_statistics()
print(f"総ログ数: {stats['total_logs']}")
print(f"ログイン回数: {stats['action_counts'].get('user.login', 0)}")
```

**REST APIの使用**:
```bash
# 監査ログを取得
curl -H "Authorization: Bearer TOKEN" \
  "http://localhost:8000/api/audit-logs?username=admin&limit=10"

# 統計情報を取得
curl -H "Authorization: Bearer TOKEN" \
  "http://localhost:8000/api/audit-logs/statistics"

# CSV形式でエクスポート
curl -H "Authorization: Bearer TOKEN" \
  "http://localhost:8000/api/audit-logs/export" -o audit_logs.csv
```

---

### 今後の拡張可能性

- **リアルタイム異常検知**: ログイン失敗の連続検出、権限拒否の頻発検知
- **アラート機能**: 特定アクションの検出時にSlack/メール通知
- **ダッシュボード**: 監査ログの可視化（Grafana等）
- **長期アーカイブ**: S3等クラウドストレージへの自動転送
- **AI分析**: 異常パターンの機械学習による検知

---


## 2026/02/18 第12回改良（セキュリティ脆弱性5件の修正）

### 背景
- コードベース全体を精査し、67件の改善点を8カテゴリに分類
- カテゴリ1「セキュリティ脆弱性」の5件を最優先で修正

### 修正内容

#### 1-1: コマンドインジェクション対策（sub2_agent.py, sub4_agent.py）

**問題**: target/portsパラメータが未検証のままsubprocessに渡されていた

**修正**:
- `common/validators.py` を新規作成
  - `validate_target()`: IPアドレス/ホスト名のバリデーション（正規表現ベース）
  - `validate_ports()`: ポート番号のバリデーション（範囲1-65535、書式チェック）
  - `validate_scan_type()`: スキャンタイプのホワイトリスト検証
  - `validate_log_path()`: ログパスのパストラバーサル防止
- `sub2_agent.py`: `run_nmap_scan()`, `monitor_login_attempts()` にバリデーション追加
- `sub4_agent.py`: `run_vuln_scan()`, `run_service_detection()` にバリデーション追加

**テスト結果**: 24/24ケース合格

---

#### 1-2: ハードコードされたシークレット修正（common/auth.py, common/user_manager.py）

**問題**:
- JWT秘密鍵にハードコードされたデフォルト値が存在
- デフォルトユーザーのパスワードがコード内に固定値で記載

**修正**:
- `common/auth.py`:
  - 本番環境（`ENVIRONMENT=production`）でJWT_SECRET_KEY未設定の場合はRuntimeErrorを送出
  - 開発環境では`secrets.token_hex(32)`で一時的な秘密鍵を自動生成
- `common/user_manager.py`:
  - `_generate_secure_password()` メソッド追加（`secrets.choice()`使用、大小英数記号を含む16文字）
  - デフォルトユーザーのパスワードをランダム生成し、`data/initial_credentials.txt`（パーミッション0o600）に保存
  - コンソールへのパスワード出力を廃止

---

#### 1-3: SQLインジェクション対策（common/user_manager.py）

**問題**: `update_user()` が動的にSQL文を構築しており、カラム名がユーザー入力から渡されていた

**修正**:
- `_UPDATABLE_COLUMNS = frozenset({"role", "email", "full_name", "disabled", "updated_at"})` ホワイトリスト追加
- `update_user()` でカラム名をホワイトリストに対して検証
- 全SQLite接続を `with sqlite3.connect() as conn:` パターンに統一（7メソッド修正）

---

#### 1-4: CORS設定の修正（api_gateway.py）

**問題**: `allow_origins=["*"]` で全オリジンからのアクセスを許可していた

**修正**:
- 環境変数 `CORS_ALLOWED_ORIGINS` で許可オリジンを設定可能に
- 本番環境（`ENVIRONMENT=production`）では空リスト（全拒否）がデフォルト
- 開発環境では `localhost:3000`, `localhost:8080`, `127.0.0.1:3000` のみ許可
- `allow_methods` を `["GET", "POST", "PUT", "DELETE"]` に制限
- `allow_headers` を `["Authorization", "Content-Type"]` に制限
- 空の `except:` ブロックを `except requests.RequestException:` に修正

---

#### 1-5: 監査ログの暗号化（common/audit_logger.py, common/encryption.py）

**問題**: 監査ログDB・CVEキャッシュが平文で保存されていた

**修正**:
- `common/encryption.py` を新規作成
  - AES-256-GCM（`cryptography.hazmat.primitives.ciphers.aead.AESGCM`）によるフィールドレベル暗号化
  - 環境変数 `AUDIT_ENCRYPTION_KEY` から鍵を取得（SHA-256で32バイトに正規化）
  - 暗号化データは `ENC:` プレフィックスで識別（後方互換性あり）
  - 鍵未設定時は平文フォールバック（開発環境用）
- `common/audit_logger.py`:
  - `_save_to_db()`: `details`を`encrypt_json()`で暗号化、`ip_address`を`encrypt_field()`で暗号化
  - `search()`: 検索結果の`details`と`ip_address`を自動復号
  - 初期化時に暗号化状態をログ出力
- `requirements.txt`: `cryptography>=42.0.0` を追加
- `.env.example`: `AUDIT_ENCRYPTION_KEY` 設定を追加

---

### 新規作成ファイル

| ファイル | 役割 |
|---------|------|
| `common/validators.py` | 入力バリデーション（コマンドインジェクション対策） |
| `common/encryption.py` | AES-256-GCMフィールドレベル暗号化 |

### 修正ファイル

| ファイル | 修正内容 |
|---------|---------|
| `sub2_agent.py` | バリデーション追加 |
| `sub4_agent.py` | バリデーション追加 |
| `common/auth.py` | JWT秘密鍵の安全な管理 |
| `common/user_manager.py` | ランダムパスワード生成、SQLインジェクション対策、with文統一 |
| `api_gateway.py` | CORS設定修正、エラーハンドリング修正 |
| `common/audit_logger.py` | 暗号化統合 |
| `.env.example` | CORS・暗号化設定追加 |
| `requirements.txt` | cryptography追加 |

---

## 2026/02/18 第13回改良（クリティカルバグ・セキュリティ脆弱性・ロジックバグ修正）

### 背景
- コードベース全体を再精査し、クリティカルバグ3件、セキュリティ脆弱性7件、ロジックバグ3件を発見
- 実行時クラッシュや情報漏洩につながる問題を全て修正

### クリティカルバグ修正（3件）

#### BUG-1: user["sub"] KeyError（api_gateway.py）
**問題**: `verify_token()`は`{"username": ...}`を返すが、api_gateway.pyでは`user["sub"]`で参照しKeyError発生
**修正**: 全7箇所の`user["sub"]`を`user["username"]`に置換

#### BUG-2: デッドロック（common/cache_stats.py）
**問題**: `get_statistics()`が`self.lock`を取得後、`get_hit_rate()`等を呼び出し再度lockを取得。Pythonの`threading.Lock`は非再入のためデッドロック
**修正**: `_get_hit_rate_unlocked()`等のロックなし内部メソッドを作成し、`get_statistics()`内部から利用

#### BUG-3: SA4のevaluation_summaryが常にUNKNOWN（sub4_agent.py）
**問題**: SA4がSA3からのA2Aレスポンス（テキスト形式）に`.get("open_ports")`を呼び出し常に空。A2Aプロトコルは構造化データではなくLLM生成テキストを返す
**修正**: `parse_nmap_standard()`と`parse_nmap_greppable()`を追加し、Nmap出力から直接ポート情報をパース

### セキュリティ脆弱性修正（7件）

#### SEC-1: start.shでのパスワード露出
**修正**: ハードコードされたパスワード表示を削除、`data/initial_credentials.txt`を参照するよう変更

#### SEC-2: 一時CSVファイルの未削除（api_gateway.py）
**修正**: `starlette.background.BackgroundTask(os.remove, temp_path)`で応答後に自動削除

#### SEC-3: HTMLレポートのXSS脆弱性（common/report_manager.py）
**修正**: `html.escape()`で全ユーザー入力値をサニタイズ（title, content, target_host, generated_by, risk_level）

#### SEC-4: ログイン試行のレート制限なし（api_gateway.py）
**修正**: `LoginRateLimiter`クラスを実装（同一ユーザー名に対し5分間で5回まで、HTTP 429応答）

#### SEC-5: エージェントのバインドアドレス確認
**結果**: 全エージェントは`127.0.0.1`にバインドされており問題なし

#### SEC-6: エージェントプロキシがスタブ実装（api_gateway.py）
**修正**: A2A JSON-RPCメッセージフォワーディングを実装（`message/send`メソッド）

#### SEC-7: パスワード変更後のJWTトークン無効化なし
**修正**:
- `common/user_manager.py`: `password_changed_at`カラムを追加（マイグレーション対応）、`change_password()`で記録
- `common/auth.py`: JWTに`iat`（発行時刻）クレームを追加
- `api_gateway.py`: `get_verified_user()`を実装し、`iat < password_changed_at`なら401を返す。全エンドポイントの認証を`get_verified_user`に統一

### ロジックバグ修正（3件）

#### LOGIC-1: monitor_login_attemptsのintervalパラメータ未使用（sub2_agent.py）
**問題**: `interval`パラメータが宣言されているが実際のフィルタリングに使用されず、全ての失敗ログが対象
**修正**: syslogタイムスタンプをパースし、`now - log_epoch <= interval`で時間窓内のエントリのみ対象に

#### LOGIC-2: SA1のrisky_keywordsがRISKY_PORTSと不一致（sub1_agent.py）
**問題**: SA1の12キーワードがSA3の18ポートと不一致（SMTP, DNS, POP3, IMAP, Oracle, HTTP-Proxyが欠落）
**修正**: 20キーワードに拡張（SA3の全18ポートに対応するサービス名 + 8080ポート番号）

#### LOGIC-3: quickスキャンの8080ポートが誤検知（sub2_agent.py）
**問題**: `SCAN_PRESETS["quick"]`に8080が含まれるが、RISKY_PORTSにも8080が含まれるため、quickスキャンで常にMEDIUM以上のリスク判定
**修正**: quickプリセットから8080を除外（`"22,80,443,8443"`）

### 修正ファイル一覧

| ファイル | 修正内容 |
|---------|---------|
| `api_gateway.py` | BUG-1, SEC-2, SEC-4, SEC-6, SEC-7 |
| `common/cache_stats.py` | BUG-2 |
| `sub4_agent.py` | BUG-3 |
| `start.sh` | SEC-1 |
| `common/report_manager.py` | SEC-3 |
| `common/user_manager.py` | SEC-7 |
| `common/auth.py` | SEC-7 |
| `sub2_agent.py` | LOGIC-1, LOGIC-3 |
| `sub1_agent.py` | LOGIC-2 |

### テスト結果
- 全9ファイルの構文チェック: ✅ 合格
- sub3_agentテスト（26ケース）: ✅ 全合格
- sub4 Nmapパース機能テスト: ✅ 合格
- cache_stats統計・スレッドセーフテスト: ✅ 合格

---

# 改善点リスト（2026/02/18 コードレビュー）

コードベース全体を精査し、67件の改善点を8カテゴリに分類した。

## カテゴリ1: セキュリティ脆弱性（最優先）

| # | 問題 | 対象ファイル | 状態 |
|---|------|-------------|------|
| 1-1 | コマンドインジェクション: target/portsパラメータが未検証のままsubprocessに渡される | `sub2_agent.py`, `sub4_agent.py` | ✅ 修正済(2026/02/18) |
| 1-2 | ハードコードされたシークレット: JWT秘密鍵のデフォルト値、デフォルトパスワードのログ出力 | `common/auth.py`, `common/user_manager.py` | ✅ 修正済(2026/02/18) |
| 1-3 | SQLインジェクション: user_manager.pyの動的SQL構築 | `common/user_manager.py` | ✅ 修正済(2026/02/18) |
| 1-4 | CORS設定: allow_origins=["*"]で全オリジン許可 | `api_gateway.py` | ✅ 修正済(2026/02/18) |
| 1-5 | 暗号化されていないデータ保存: 監査ログDB・CVEキャッシュが平文 | `common/audit_logger.py` | ✅ 修正済(2026/02/18) |

## カテゴリ2: コード品質（高優先）

| # | 問題 | 対象ファイル | 状態 |
|---|------|-------------|------|
| 2-1 | エラーハンドリングの弱さ: 包括的`except Exception`、空の`except:`ブロック | 各エージェント, `api_gateway.py` | ✅ 修正済(2026/02/18) Batch 3 |
| 2-2 | リソースリーク: SQLite接続が`with`文未使用、asyncio.run()の毎回生成 | `sub2_agent.py`, `sub4_agent.py`, `common/user_manager.py` | ✅ 修正済(2026/02/18) Batch 3 |
| 2-3 | コード重複: `parse_nmap_greppable()`, `log_console()`, `RISKY_PORTS`が複数ファイルに重複 | `sub2_agent.py`, `sub3_agent.py` | ✅ 修正済(2026/02/18) Batch 2 |
| 2-4 | マジックナンバーの散在: タイムアウト値(600,300,120秒)、ポート番号がハードコード | 全エージェント | ✅ 修正済(2026/02/18) Batch 2 |
| 2-5 | 型ヒントの欠如: `log_console()`等に型ヒントなし | 全Pythonファイル | ✅ 修正済(2026/02/18) Batch 3 |

## カテゴリ3: アーキテクチャ・拡張性（中〜高優先）

| # | 問題 | 対象ファイル | 状態 |
|---|------|-------------|------|
| 3-1 | エージェント間の密結合: `SB3_AGENT_URL`がハードコード | `sub2_agent.py`, `sub4_agent.py` | ✅ 修正済(2026/02/18) Batch 2 |
| 3-2 | サーキットブレーカーの欠如: 障害伝播防止なし | 全A2A通信部分 | ✅ 修正済(2026/02/18) Batch 4 |
| 3-3 | レート制限の欠如: APIゲートウェイにDoS対策なし | `api_gateway.py`, `sub6_agent.py` | ✅ 修正済(2026/02/18) Batch 4 |
| 3-4 | 監査ログの単一テーブル: 大規模運用でパフォーマンス問題 | `common/audit_logger.py` | ✅ 修正済(2026/02/18) Batch 8 |
| 3-5 | メッセージキューの欠如: 同期A2A直接呼び出しのみ | 全エージェント | ⏸️ 保留（アーキテクチャ変更大） |

## カテゴリ4: 運用面（中優先）

| # | 問題 | 対象ファイル | 状態 |
|---|------|-------------|------|
| 4-1 | 監視・メトリクス不足: Prometheus未対応、ヘルスチェック浅い | 全エージェント | ✅ 修正済(2026/02/18) Batch 5 |
| 4-2 | ログ管理の課題: start.shのログローテーションなし、機密データの平文ログ出力 | `start.sh`, 全エージェント | ✅ 修正済(2026/02/18) Batch 5 |
| 4-3 | デプロイメントの課題: Docker未対応、systemdサービスなし、起動30秒超 | `start.sh` | ✅ 修正済(2026/02/18) Batch 8 |
| 4-4 | バックアップ・リカバリの欠如: users.db/audit.dbの自動バックアップなし | `common/user_manager.py`, `common/audit_logger.py` | ✅ 修正済(2026/02/18) Batch 5 |

## カテゴリ5: テストの不足（中優先）

| # | 問題 | 対象ファイル | 状態 |
|---|------|-------------|------|
| 5-1 | カバレッジの偏り: main_agent, sub2, sub4, sub6, api_gatewayが0% | テスト未作成のファイル群 | ✅ 修正済(2026/02/18) Batch 9 |
| 5-2 | 統合テスト不足: 認証フロー全体のE2Eテスト、エラー伝播テストなし | `tests/` | ✅ 修正済(2026/02/18) Batch 9 |
| 5-3 | 負荷テスト未実施: 同時スキャン容量、メモリ使用量未計測 | - | ⏸️ 保留（locust環境構築が必要） |

## カテゴリ6: 機能面の不足（低〜中優先）

| # | 問題 | 対象ファイル | 状態 |
|---|------|-------------|------|
| 6-1 | ユーザー管理: パスワード複雑度要件なし、MFA未実装、アカウントロックアウトなし | `common/user_manager.py` | ✅ 修正済(2026/02/18) Batch 7 |
| 6-2 | 監査ログ: 完全性検証(デジタル署名)なし、改竄検知なし、SIEM連携なし | `common/audit_logger.py` | ✅ 修正済(2026/02/18) Batch 7 |
| 6-3 | レポート機能: 定期レポート生成、PDF出力、トレンド分析なし | `common/report_manager.py` | ✅ 修正済(2026/02/18) Batch 8 |
| 6-4 | 脅威インテリジェンス: 追加脅威フィード(OTX/VirusTotal)連携、IOCマッチングなし | `sub6_agent.py` | ⏸️ 保留（外部APIキーが必要） |

## カテゴリ7: パフォーマンス最適化（低優先）

| # | 問題 | 対象ファイル | 状態 |
|---|------|-------------|------|
| 7-1 | 逐次処理のボトルネック: ポート別MITRE検索がfor文で逐次実行 | `sub6_agent.py` | ✅ 修正済(2026/02/18) Batch 6 |
| 7-2 | キャッシュの改善: LRU退去なし、ファイルベースで非効率 | `sub6_agent.py` | ✅ 修正済(2026/02/18) Batch 6 |

## カテゴリ8: クイックウィン（即効性あり）

| # | 改善内容 | 状態 |
|---|---------|------|
| 8-1 | `.gitignore`に`.env`, `*.db`, `logs/`を追加 | ✅ 修正済(2026/02/18) Batch 1 |
| 8-2 | 起動時に必須環境変数をチェック | ✅ 修正済(2026/02/18) Batch 5 |
| 8-3 | エラーレスポンス形式を全エージェントで統一 | ✅ 修正済(2026/02/18) Batch 3 |
| 8-4 | `requirements.txt`のバージョンを`==`で固定 | ✅ 修正済(2026/02/18) Batch 1 |
| 8-5 | `parse_nmap_greppable()`と`RISKY_PORTS`を共通モジュールに統合 | ✅ 修正済(2026/02/18) Batch 2 |
| 8-6 | pre-commitフック(black, flake8)の導入 | ✅ 修正済(2026/02/18) Batch 1 |

## 推奨実施順序

| フェーズ | 期間 | 内容 |
|---------|------|------|
| Phase 1 | 1-2週目 | セキュリティ脆弱性の修正（カテゴリ1） |
| Phase 2 | 3-4週目 | 安定性・エラーハンドリング改善（カテゴリ2, 3-2） |
| Phase 3 | 5-6週目 | テストカバレッジ80%達成、型ヒント追加（カテゴリ5, 2-5） |
| Phase 4 | 7-8週目 | コンテナ化、監視基盤、レート制限（カテゴリ3, 4） |
