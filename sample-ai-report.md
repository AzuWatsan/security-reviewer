# 🔍 セキュリティレビューレポート

- **スキャン対象:** `/tmp/test-ai-project`
- **実行日時:** 2026-06-15T00:49:47.193Z
- **生成ツール:** security-reviewer

## 📊 サマリー

| Severity | 件数 |
|----------|------|
| 🔴 HIGH   | **2** |
| 🟡 MEDIUM | **5** |
| 🔵 LOW    | 0 |
| ⚪ INFO   | 1 |
| **合計**  | **8** |

> ⛔ **2件のHigh問題**が検出されました。公開前に必ず対応してください。

## 🔬 スキャナーステータス

| スキャナー | ステータス | 検出数 | 備考 |
|------------|------------|--------|------|
| Secret Scanner | ✅ 完了 | 2 |  |
| Dangerous Code Scanner | ✅ 完了 | 0 |  |
| Dependency Scanner | ✅ 完了 | 1 |  |
| GitHub Actions Scanner | ⚠️ スキップ | - | .github/workflows が存在しないかワークフローファイルがありません |
| Privacy Keyword Scanner | ✅ 完了 | 0 |  |
| AI Leakage Scanner | ✅ 完了 | 5 |  |

## 📋 詳細結果

### 🔑 シークレット

| Severity | カテゴリ | 場所 | 内容 | 推奨対応 |
|----------|----------|------|------|----------|
| 🟡 MEDIUM | 🔑 シークレット | `/tmp/test-ai-project/src/app.ts:6` | パスワードまたはシークレットの直接代入が疑われます | 環境変数（process.env）またはシークレット管理サービスを使用し、コードにハードコードしないでください |
| 🟡 MEDIUM | 🔑 シークレット | `/tmp/test-ai-project/src/app.ts:11` | パスワードまたはシークレットの直接代入が疑われます | 環境変数（process.env）またはシークレット管理サービスを使用し、コードにハードコードしないでください |

### ⚠️ 危険コード

_検出なし_


### 📦 依存関係

| Severity | カテゴリ | 場所 | 内容 | 推奨対応 |
|----------|----------|------|------|----------|
| ⚪ INFO | 📦 依存関係 | `/tmp/test-ai-project/package.json` | package-lock.json が存在しないため npm audit をスキップしました | npm install を実行して package-lock.json を生成し、npm audit を手動で実行してください |

### 🔧 GitHub Actions

_検出なし_


### 🔒 プライバシー

_検出なし_


### 🤖 AI情報送信

| Severity | カテゴリ | 場所 | 内容 | 推奨対応 |
|----------|----------|------|------|----------|
| 🔴 HIGH | 🤖 AI情報送信 | `/tmp/test-ai-project/src/app.ts:6` | OpenAI の APIキーがソースコードにハードコードされています | APIキーを環境変数（OPENAI\_API\_KEY）で管理し、コードに直接書かないでください。既に共有・コミットされている場合はキーを再発行してください |
| 🔴 HIGH | 🤖 AI情報送信 | `/tmp/test-ai-project/src/app.ts:11` | Anthropic (Claude) の APIキーがソースコードにハードコードされています | APIキーを環境変数（ANTHROPIC\_API\_KEY）で管理し、コードに直接書かないでください。既に共有・コミットされている場合はキーを再発行してください |
| 🟡 MEDIUM | 🤖 AI情報送信 | `/tmp/test-ai-project/src/app.ts:21` | process.env の値がテンプレートリテラルに埋め込まれています | 環境変数の値（APIキー・設定値など）をプロンプト文字列に直接展開しないでください。意図せずAIサービスに送信される可能性があります |
| 🟡 MEDIUM | 🤖 AI情報送信 | `/tmp/test-ai-project/src/app.ts:21` | プロンプト・content フィールドに process.env の値が混入している可能性があります | 設定値や認証情報をAIへのプロンプトに含めないでください。送信内容をログに出力して確認することを推奨します |
| 🟡 MEDIUM | 🤖 AI情報送信 | `/tmp/test-ai-project/src/app.ts:34` | HTTPリクエストの入力値をそのままAIプロンプトに渡している可能性があります | ユーザー入力をAIに渡す前にバリデーション・サニタイズを行ってください。個人情報や機密情報が含まれていないか確認してください |

## 🎯 優先対応事項

以下は優先的に対応が必要な項目です（High / Medium）:

1. **[HIGH]** OpenAI の APIキーがソースコードにハードコードされています
   - 📄 `/tmp/test-ai-project/src/app.ts:6`
   - 💡 APIキーを環境変数（OPENAI_API_KEY）で管理し、コードに直接書かないでください。既に共有・コミットされている場合はキーを再発行してください

2. **[HIGH]** Anthropic (Claude) の APIキーがソースコードにハードコードされています
   - 📄 `/tmp/test-ai-project/src/app.ts:11`
   - 💡 APIキーを環境変数（ANTHROPIC_API_KEY）で管理し、コードに直接書かないでください。既に共有・コミットされている場合はキーを再発行してください

3. **[MEDIUM]** パスワードまたはシークレットの直接代入が疑われます
   - 📄 `/tmp/test-ai-project/src/app.ts:6`
   - 💡 環境変数（process.env）またはシークレット管理サービスを使用し、コードにハードコードしないでください

4. **[MEDIUM]** パスワードまたはシークレットの直接代入が疑われます
   - 📄 `/tmp/test-ai-project/src/app.ts:11`
   - 💡 環境変数（process.env）またはシークレット管理サービスを使用し、コードにハードコードしないでください

5. **[MEDIUM]** process.env の値がテンプレートリテラルに埋め込まれています
   - 📄 `/tmp/test-ai-project/src/app.ts:21`
   - 💡 環境変数の値（APIキー・設定値など）をプロンプト文字列に直接展開しないでください。意図せずAIサービスに送信される可能性があります

6. **[MEDIUM]** プロンプト・content フィールドに process.env の値が混入している可能性があります
   - 📄 `/tmp/test-ai-project/src/app.ts:21`
   - 💡 設定値や認証情報をAIへのプロンプトに含めないでください。送信内容をログに出力して確認することを推奨します

7. **[MEDIUM]** HTTPリクエストの入力値をそのままAIプロンプトに渡している可能性があります
   - 📄 `/tmp/test-ai-project/src/app.ts:34`
   - 💡 ユーザー入力をAIに渡す前にバリデーション・サニタイズを行ってください。個人情報や機密情報が含まれていないか確認してください

---

_このレポートは security-reviewer による自動生成です。完全な脆弱性診断の代替ではありません。_