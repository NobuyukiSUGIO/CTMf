# 監査ログ機能ガイド

## 概要

RBAC（ロールベースアクセス制御）に基づく包括的な監査ログ機能を実装しています。
全てのユーザー操作とエージェント間通信を記録し、監査可能な状態を実現します。

---

## 監査対象のアクション

### 認証関連
- `user.login`: ユーザーログイン成功
- `user.login_failed`: ユーザーログイン失敗
- `user.logout`: ユーザーログアウト
- `user.password_change`: パスワード変更

### ユーザー管理（admin専用）
- `user.create`: ユーザー作成
- `user.update`: ユーザー情報更新
- `user.delete`: ユーザー削除
- `user.role_change`: ユーザーロール変更

### スキャン・診断
- `scan.execute`: ポートスキャン実行
- `scan.cancel`: スキャンキャンセル
- `vuln_scan.execute`: 脆弱性スキャン実行

### レポート
- `report.view`: レポート閲覧
- `report.download`: レポートダウンロード
- `report.delete`: レポート削除

### エージェント間通信
- `agent.communicate`: エージェント間通信
- `agent.tool_call`: エージェントツール呼び出し

### 権限関連
- `permission.check`: 権限チェック成功
- `permission.denied`: 権限チェック失敗（アクセス拒否）

### 監査ログ
- `audit_log.view`: 監査ログ閲覧
- `audit_log.export`: 監査ログエクスポート

---

## 監査ログのデータ構造

各監査ログエントリには以下の情報が含まれます：

```json
{
  "id": 1,
  "timestamp": "2026-02-17T15:30:00.123456",
  "action_type": "user.login",
  "result": "success",
  "username": "admin",
  "user_role": "admin",
  "user_id": 1,
  "target": null,
  "target_type": null,
  "details": null,
  "error_message": null,
  "ip_address": "192.168.1.100",
  "user_agent": "Mozilla/5.0...",
  "session_id": "abc123...",
  "source_agent": null,
  "target_agent": null,
  "created_at": "2026-02-17 15:30:00"
}
```

### 主要フィールド

| フィールド | 説明 | 例 |
|-----------|------|-----|
| `timestamp` | アクション発生日時（ISO 8601形式） | `2026-02-17T15:30:00` |
| `action_type` | アクション種別 | `user.login`, `scan.execute` |
| `result` | 実行結果 | `success`, `failure`, `denied`, `error` |
| `username` | ユーザー名 | `admin`, `operator1` |
| `user_role` | ユーザーロール | `admin`, `operator`, `viewer` |
| `target` | 操作対象 | `192.168.1.100`, `report_123` |
| `target_type` | 対象の種別 | `host`, `report`, `user` |
| `details` | 詳細情報（JSON形式） | `{"scan_type": "standard"}` |
| `source_agent` | 送信元エージェント（A2A通信） | `main_agent`, `sa2_agent` |
| `target_agent` | 送信先エージェント（A2A通信） | `sa3_agent`, `sa6_agent` |

---

## 保存方法

監査ログは2つの形式で保存されます：

### 1. SQLiteデータベース（検索用）
- **パス**: `audit_logs/audit.db`
- **特徴**:
  - 構造化データとして保存
  - 高速な検索が可能
  - インデックスによる最適化
  - 自動クリーンアップ（デフォルト: 90日後に削除）

### 2. JSON形式のファイル（バックアップ用）
- **パス**: `audit_logs/audit.json`
- **特徴**:
  - 各ログエントリが1行のJSON
  - バックアップ・アーカイブ用
  - 他システムへの移行が容易

---

## API使用方法

### 1. 監査ログを取得

**エンドポイント**: `GET /api/audit-logs`

**権限**: admin専用

**パラメータ**:
- `start_date` (任意): 開始日時（ISO 8601形式）
- `end_date` (任意): 終了日時（ISO 8601形式）
- `username` (任意): ユーザー名でフィルタ
- `action_type` (任意): アクション種別でフィルタ
- `result` (任意): 結果でフィルタ (`success`, `failure`, `denied`, `error`)
- `limit` (任意): 取得件数（デフォルト: 100）
- `offset` (任意): オフセット（デフォルト: 0）

**リクエスト例**:
```bash
# 全ての監査ログを取得
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:8000/api/audit-logs"

# 特定ユーザーのログインログを取得
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:8000/api/audit-logs?username=operator1&action_type=user.login"

# 失敗したアクションのみ取得
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:8000/api/audit-logs?result=failure"

# 日付範囲を指定して取得
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:8000/api/audit-logs?start_date=2026-02-17T00:00:00&end_date=2026-02-17T23:59:59"
```

**レスポンス例**:
```json
{
  "logs": [
    {
      "id": 1,
      "timestamp": "2026-02-17T15:30:00",
      "action_type": "user.login",
      "result": "success",
      "username": "admin",
      "user_role": "admin",
      ...
    }
  ],
  "count": 1,
  "limit": 100,
  "offset": 0
}
```

---

### 2. 統計情報を取得

**エンドポイント**: `GET /api/audit-logs/statistics`

**権限**: admin専用

**パラメータ**:
- `start_date` (任意): 開始日時
- `end_date` (任意): 終了日時

**リクエスト例**:
```bash
# 全期間の統計を取得
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:8000/api/audit-logs/statistics"

# 今日の統計を取得
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:8000/api/audit-logs/statistics?start_date=2026-02-17T00:00:00"
```

**レスポンス例**:
```json
{
  "total_logs": 1234,
  "action_counts": {
    "user.login": 450,
    "scan.execute": 320,
    "report.view": 280,
    ...
  },
  "user_counts": {
    "admin": 600,
    "operator1": 400,
    "viewer1": 234
  },
  "result_counts": {
    "success": 1100,
    "failure": 100,
    "denied": 30,
    "error": 4
  },
  "role_counts": {
    "admin": 600,
    "operator": 500,
    "viewer": 134
  }
}
```

---

### 3. CSVエクスポート

**エンドポイント**: `GET /api/audit-logs/export`

**権限**: admin専用

**パラメータ**:
- `start_date` (任意): 開始日時
- `end_date` (任意): 終了日時

**リクエスト例**:
```bash
# 全ての監査ログをCSVでエクスポート
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:8000/api/audit-logs/export" \
  -o audit_logs.csv

# 特定期間のログをエクスポート
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:8000/api/audit-logs/export?start_date=2026-02-01&end_date=2026-02-17" \
  -o audit_logs_feb.csv
```

---

## プログラムからの使用方法

### Python APIの使用例

```python
from common.audit_logger import (
    get_audit_logger,
    log_user_login,
    log_permission_check,
    log_agent_communication,
    log_scan_execution,
    log_report_access
)
from common.audit_models import (
    AuditActionType,
    AuditResult,
    create_audit_entry
)

# 1. ユーザーログインを記録
log_user_login(
    username="admin",
    user_role="admin",
    success=True,
    ip_address="192.168.1.100"
)

# 2. 権限チェックを記録
log_permission_check(
    username="operator1",
    user_role="operator",
    action="run_scan",
    allowed=True,
    target="192.168.1.50"
)

# 3. エージェント間通信を記録
log_agent_communication(
    source_agent="main_agent",
    target_agent="sa2_agent",
    action="port_scan",
    success=True,
    details={"target": "192.168.1.50", "ports": "1-1024"}
)

# 4. スキャン実行を記録
log_scan_execution(
    username="admin",
    user_role="admin",
    target_host="192.168.1.50",
    scan_type="standard",
    success=True
)

# 5. レポートアクセスを記録
log_report_access(
    username="viewer1",
    user_role="viewer",
    report_id="report_20260217_150000",
    action="view"
)

# 6. カスタム監査ログを記録
audit_logger = get_audit_logger()
entry = create_audit_entry(
    action_type=AuditActionType.SYSTEM_CONFIG_CHANGE,
    result=AuditResult.SUCCESS,
    username="admin",
    user_role="admin",
    details={"setting": "cache_ttl", "old_value": "7", "new_value": "14"}
)
audit_logger.log(entry)

# 7. 監査ログを検索
logs = audit_logger.search(
    username="admin",
    action_type="user.login",
    start_date="2026-02-17T00:00:00",
    limit=50
)

# 8. 統計情報を取得
stats = audit_logger.get_statistics(
    start_date="2026-02-01T00:00:00"
)
print(f"総ログ数: {stats['total_logs']}")
print(f"ログイン回数: {stats['action_counts'].get('user.login', 0)}")
```

---

## セキュリティ推奨事項

### 1. アクセス制御
- **監査ログの閲覧**: admin ロールのみ
- **監査ログのエクスポート**: admin ロールのみ
- **監査ログの削除**: 手動操作のみ（API経由では不可）

### 2. データ保護
- 監査ログDBファイル (`audit_logs/audit.db`) のバックアップを定期的に実施
- JSON形式のログファイル (`audit_logs/audit.json`) も外部ストレージにコピー
- 機密情報（パスワード等）はログに記録しない

### 3. ログローテーション
- デフォルトで90日後に古いログを自動削除
- 長期保存が必要な場合は、`auto_cleanup_days=0` で無効化
- または、定期的にエクスポートしてアーカイブ

### 4. 異常検知
- ログイン失敗の連続発生を監視
- 権限拒否（`permission.denied`）の頻発を検知
- 通常と異なる時間帯のアクセスを検出

---

## トラブルシューティング

### Q1: 監査ログが記録されない

**原因**:
- データベースファイルの書き込み権限がない
- ディレクトリが存在しない

**解決方法**:
```bash
# ディレクトリを作成
mkdir -p audit_logs

# 権限を確認
ls -ld audit_logs

# 権限を付与
chmod 755 audit_logs
```

### Q2: 古いログが削除されない

**原因**:
- `auto_cleanup_days` が 0 に設定されている

**解決方法**:
```python
# デフォルト（90日後に削除）
audit_logger = get_audit_logger(auto_cleanup_days=90)

# または手動削除
audit_logger._cleanup_old_logs()
```

### Q3: 検索が遅い

**原因**:
- インデックスが作成されていない
- ログ数が膨大

**解決方法**:
- インデックスは自動作成されるが、確認:
  ```sql
  SELECT * FROM sqlite_master WHERE type='index';
  ```
- 不要なログを削除してデータベースサイズを削減

---

## まとめ

監査ログ機能により、以下が実現されます：

✅ **全ての操作を記録**: ユーザーログイン、スキャン実行、レポート閲覧など
✅ **エージェント間通信の可視化**: A2A通信も全て記録
✅ **RBAC準拠**: ロールベースで権限チェックを記録
✅ **高速検索**: SQLiteインデックスによる効率的な検索
✅ **統計分析**: アクション種別、ユーザー別、ロール別の集計
✅ **エクスポート機能**: CSV形式で外部システムに連携可能
✅ **セキュリティコンプライアンス**: 監査証跡として活用可能

---

**実装日**: 2026年2月17日
**バージョン**: 1.0.0
