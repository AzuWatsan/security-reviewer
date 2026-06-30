# 🔍 セキュリティレビューレポート

- **スキャン対象:** `/tmp/test-project`
- **実行日時:** 2026-06-13T04:37:42.954Z
- **生成ツール:** security-reviewer

## 📊 サマリー

| Severity | 件数 |
|----------|------|
| 🔴 HIGH   | **11** |
| 🟡 MEDIUM | **4** |
| 🔵 LOW    | 4 |
| ⚪ INFO   | 2 |
| **合計**  | **21** |

> ⛔ **11件のHigh問題**が検出されました。公開前に必ず対応してください。

## 🔬 スキャナーステータス

| スキャナー | ステータス | 検出数 | 備考 |
|------------|------------|--------|------|
| Secret Scanner | ✅ 完了 | 6 |  |
| Dangerous Code Scanner | ✅ 完了 | 3 |  |
| Dependency Scanner | ✅ 完了 | 3 |  |
| GitHub Actions Scanner | ✅ 完了 | 4 |  |
| Privacy Keyword Scanner | ✅ 完了 | 5 |  |

## 📋 詳細結果

### 🔑 シークレット

| Severity | カテゴリ | 場所 | 内容 | 推奨対応 |
|----------|----------|------|------|----------|
| 🔴 HIGH | 🔑 シークレット | `/tmp/test-project/.env:1` | データベース接続文字列に認証情報が含まれています | 接続文字列を環境変数で管理し、認証情報をコードに含めないでください |
| 🔴 HIGH | 🔑 シークレット | `/tmp/test-project/src/app.ts:2` | Google API Key が検出されました | Google Cloud Consoleでキーを制限・無効化し、環境変数で管理してください |
| 🔴 HIGH | 🔑 シークレット | `/tmp/test-project/src/app.ts:3` | GitHub Personal Access Token が検出されました | トークンを即座にGitHubで無効化し、環境変数または Secrets Manager を使用してください |
| 🔴 HIGH | 🔑 シークレット | `/tmp/test-project/src/app.ts:4` | Slack Incoming Webhook URL が検出されました | Webhookを再生成し、ソースコードに直接埋め込まないでください |
| 🟡 MEDIUM | 🔑 シークレット | `/tmp/test-project/.env` | .envファイルが存在します: .env | .gitignoreに追加されているか確認してください。.env.exampleを代わりにコミットすることを推奨します |
| 🟡 MEDIUM | 🔑 シークレット | `/tmp/test-project/src/app.ts:2` | パスワードまたはシークレットの直接代入が疑われます | 環境変数（process.env）またはシークレット管理サービスを使用し、コードにハードコードしないでください |

### ⚠️ 危険コード

| Severity | カテゴリ | 場所 | 内容 | 推奨対応 |
|----------|----------|------|------|----------|
| 🔴 HIGH | ⚠️ 危険コード | `/tmp/test-project/src/app.ts:8` | eval() の使用が検出されました | eval()はXSSや任意コード実行の危険があります。JSON.parse()、Function コンストラクタの代替手段、またはAST解析ライブラリの使用を検討してください |
| 🔴 HIGH | ⚠️ 危険コード | `/tmp/test-project/src/app.ts:9` | document.write() の使用が検出されました | XSSおよびパフォーマンス問題の原因になります。DOM操作メソッド（createElement等）を使用してください |
| 🔴 HIGH | ⚠️ 危険コード | `/tmp/test-project/src/app.ts:17` | localStorage/sessionStorage に認証情報を保存している可能性があります | トークン・認証情報のLocalStorage保存はXSSで盗取されます。httpOnly Cookieまたはサーバーサイドセッション管理に切り替えてください |

### 📦 依存関係

| Severity | カテゴリ | 場所 | 内容 | 推奨対応 |
|----------|----------|------|------|----------|
| 🔴 HIGH | 📦 依存関係 | `/tmp/test-project/package.json` | package.json scripts に curl | sh パターンが含まれています (scripts.setup) | 外部スクリプトのパイプ実行はサプライチェーン攻撃のリスクがあります。スクリプトを手動で確認してからローカルに保存して実行してください |
| 🟡 MEDIUM | 📦 依存関係 | `/tmp/test-project/package.json` | axios のバージョンが固定されていません: "\*" | 具体的なバージョン（例: ^1.2.3）を指定してください。package-lock.jsonをコミットすることも推奨します |
| ⚪ INFO | 📦 依存関係 | `/tmp/test-project/package.json` | package-lock.json が存在しないため npm audit をスキップしました | npm install を実行して package-lock.json を生成し、npm audit を手動で実行してください |

### 🔧 GitHub Actions

| Severity | カテゴリ | 場所 | 内容 | 推奨対応 |
|----------|----------|------|------|----------|
| 🔴 HIGH | 🔧 GitHub Actions | `/tmp/test-project/.github/workflows/ci.yml:3` | pull\_request\_target トリガーが検出されました | pull\_request\_target はフォークのPRからもシークレットにアクセスできるため危険です。通常は pull\_request を使用し、pull\_request\_target が必要な場合は信頼性確認後のみシークレットを使用してください |
| 🔴 HIGH | 🔧 GitHub Actions | `/tmp/test-project/.github/workflows/ci.yml:9` | secrets の値を echo しているパターンが検出されました | シークレットをechoするとログに出力されます。シークレットの値を直接出力するコードを削除してください |
| 🔴 HIGH | 🔧 GitHub Actions | `/tmp/test-project/.github/workflows/ci.yml:10` | curl | sh パターンが検出されました | 外部スクリプトを直接パイプ実行するのは危険です。スクリプトをリポジトリ内に保存するか、SHA固定のアクションを使用してください |
| ⚪ INFO | 🔧 GitHub Actions | `/tmp/test-project/.github/workflows` | 1 件のワークフローファイルを確認しました | 定期的にアクションのバージョンを確認し、依存アクションを最新の安全なバージョンに保ってください |

### 🔒 プライバシー

| Severity | カテゴリ | 場所 | 内容 | 推奨対応 |
|----------|----------|------|------|----------|
| 🟡 MEDIUM | 🔒 プライバシー | `/tmp/test-project/src/app.ts:24` | 個人情報・認証関連キーワードが検出されました: password | パスワードの取り扱いを確認してください。フロントエンドでのハッシュ化は不十分です。サーバーサイドでのbcrypt等による適切なハッシュ化が必要です |
| 🔵 LOW | 🔒 プライバシー | `/tmp/test-project/src/app.ts:21` | 個人情報・認証関連キーワードが検出されました: email | メールアドレスの取り扱いにはプライバシーポリシーへの明記と適切な暗号化・アクセス制御が必要です |
| 🔵 LOW | 🔒 プライバシー | `/tmp/test-project/src/app.ts:22` | 個人情報・認証関連キーワードが検出されました: phone | 電話番号は個人情報です。収集・保存には法的根拠と適切な保護措置が必要です |
| 🔵 LOW | 🔒 プライバシー | `/tmp/test-project/src/app.ts:23` | 個人情報・認証関連キーワードが検出されました: address | 住所情報は個人情報です。必要最小限の収集に留め、適切に保護してください |
| 🔵 LOW | 🔒 プライバシー | `/tmp/test-project/src/app.ts:27` | 個人情報・認証関連キーワードが検出されました: email | メールアドレスの取り扱いにはプライバシーポリシーへの明記と適切な暗号化・アクセス制御が必要です |

## 🎯 優先対応事項

以下は優先的に対応が必要な項目です（High / Medium）:

1. **[HIGH]** データベース接続文字列に認証情報が含まれています
   - 📄 `/tmp/test-project/.env:1`
   - 💡 接続文字列を環境変数で管理し、認証情報をコードに含めないでください

2. **[HIGH]** Google API Key が検出されました
   - 📄 `/tmp/test-project/src/app.ts:2`
   - 💡 Google Cloud Consoleでキーを制限・無効化し、環境変数で管理してください

3. **[HIGH]** GitHub Personal Access Token が検出されました
   - 📄 `/tmp/test-project/src/app.ts:3`
   - 💡 トークンを即座にGitHubで無効化し、環境変数または Secrets Manager を使用してください

4. **[HIGH]** Slack Incoming Webhook URL が検出されました
   - 📄 `/tmp/test-project/src/app.ts:4`
   - 💡 Webhookを再生成し、ソースコードに直接埋め込まないでください

5. **[HIGH]** eval() の使用が検出されました
   - 📄 `/tmp/test-project/src/app.ts:8`
   - 💡 eval()はXSSや任意コード実行の危険があります。JSON.parse()、Function コンストラクタの代替手段、またはAST解析ライブラリの使用を検討してください

6. **[HIGH]** document.write() の使用が検出されました
   - 📄 `/tmp/test-project/src/app.ts:9`
   - 💡 XSSおよびパフォーマンス問題の原因になります。DOM操作メソッド（createElement等）を使用してください

7. **[HIGH]** localStorage/sessionStorage に認証情報を保存している可能性があります
   - 📄 `/tmp/test-project/src/app.ts:17`
   - 💡 トークン・認証情報のLocalStorage保存はXSSで盗取されます。httpOnly Cookieまたはサーバーサイドセッション管理に切り替えてください

8. **[HIGH]** package.json scripts に curl | sh パターンが含まれています (scripts.setup)
   - 📄 `/tmp/test-project/package.json`
   - 💡 外部スクリプトのパイプ実行はサプライチェーン攻撃のリスクがあります。スクリプトを手動で確認してからローカルに保存して実行してください

9. **[HIGH]** pull_request_target トリガーが検出されました
   - 📄 `/tmp/test-project/.github/workflows/ci.yml:3`
   - 💡 pull_request_target はフォークのPRからもシークレットにアクセスできるため危険です。通常は pull_request を使用し、pull_request_target が必要な場合は信頼性確認後のみシークレットを使用してください

10. **[HIGH]** secrets の値を echo しているパターンが検出されました
   - 📄 `/tmp/test-project/.github/workflows/ci.yml:9`
   - 💡 シークレットをechoするとログに出力されます。シークレットの値を直接出力するコードを削除してください

11. **[HIGH]** curl | sh パターンが検出されました
   - 📄 `/tmp/test-project/.github/workflows/ci.yml:10`
   - 💡 外部スクリプトを直接パイプ実行するのは危険です。スクリプトをリポジトリ内に保存するか、SHA固定のアクションを使用してください

12. **[MEDIUM]** .envファイルが存在します: .env
   - 📄 `/tmp/test-project/.env`
   - 💡 .gitignoreに追加されているか確認してください。.env.exampleを代わりにコミットすることを推奨します

13. **[MEDIUM]** パスワードまたはシークレットの直接代入が疑われます
   - 📄 `/tmp/test-project/src/app.ts:2`
   - 💡 環境変数（process.env）またはシークレット管理サービスを使用し、コードにハードコードしないでください

14. **[MEDIUM]** axios のバージョンが固定されていません: "*"
   - 📄 `/tmp/test-project/package.json`
   - 💡 具体的なバージョン（例: ^1.2.3）を指定してください。package-lock.jsonをコミットすることも推奨します

15. **[MEDIUM]** 個人情報・認証関連キーワードが検出されました: password
   - 📄 `/tmp/test-project/src/app.ts:24`
   - 💡 パスワードの取り扱いを確認してください。フロントエンドでのハッシュ化は不十分です。サーバーサイドでのbcrypt等による適切なハッシュ化が必要です

---

_このレポートは security-reviewer による自動生成です。完全な脆弱性診断の代替ではありません。_