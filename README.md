# 🔍 Security Reviewer

社内向け簡易セキュリティレビュー支援CLIツール。  
チームメンバーが作成した小規模な業務効率化ツールを公開・共有する前に、最低限の安全確認を行います。

> ⚠️ **注意:** このツールは完全な脆弱性診断ツールではありません。静的解析による簡易チェックです。

---

## 📋 機能

| スキャナー | 内容 |
|------------|------|
| **Secret Scanner** | APIキー、GitHubトークン、Slack Webhook URL、秘密鍵、.envファイルの検出 |
| **Dangerous Code Scanner** | `eval`、`new Function`、`dangerouslySetInnerHTML`、`innerHTML`、`localStorage`へのトークン保存などの危険パターン |
| **Dependency Scanner** | `package.json` の解析 + `npm audit` の実行（package-lock.json が必要） |
| **GitHub Actions Scanner** | `pull_request_target`、`secrets` の echo、`curl \| sh` などの危険なワークフローパターン |
| **Privacy Keyword Scanner** | email、phone、address、user_id、cookie、authorization などの個人情報・認証情報キーワード検出 |

---

## 🚀 インストール・セットアップ

```bash
# 依存パッケージのインストール
npm install

# TypeScriptのビルド
npm run build
```

---

## 💻 使い方

### 基本的なスキャン

```bash
node dist/cli.js --path /path/to/your/project
```

### JSON レポート出力

```bash
node dist/cli.js --path ./my-tool --json ./reports/security-report.json
```

### Markdown レポート出力

```bash
node dist/cli.js --path ./my-tool --markdown ./reports/security-report.md
```

### 全形式で出力

```bash
node dist/cli.js --path ./my-tool \
  --json ./reports/report.json \
  --markdown ./reports/report.md
```

### ts-node で直接実行（開発時）

```bash
npx ts-node src/cli.ts --path ./my-tool
```

---

## 📊 出力フォーマット

### Severity レベル

| レベル | 説明 |
|--------|------|
| 🔴 **HIGH** | 即座に対応が必要。公開前に必ず修正してください |
| 🟡 **MEDIUM** | 早期対応を推奨。リスクがある箇所です |
| 🔵 **LOW** | 確認推奨。ベストプラクティスからの逸脱 |
| ⚪ **INFO** | 参考情報。対応は任意です |

### Finding の構造

```json
{
  "severity": "high",
  "category": "secret",
  "filePath": "/path/to/file.ts",
  "lineNumber": 42,
  "message": "GitHub Personal Access Token が検出されました",
  "recommendation": "トークンを即座にGitHubで無効化し..."
}
```

---

## 🚪 終了コード

| コード | 意味 |
|--------|------|
| `0` | High の問題なし |
| `1` | High の問題が1件以上あり |
| `2` | スキャン実行エラー |

CI/CD パイプラインで利用する場合、終了コード1でパイプラインを止めることができます。

---

## ⚙️ CI/CD への組み込み例（GitHub Actions）

```yaml
- name: Security Review
  run: |
    npm install
    npm run build
    node dist/cli.js --path . --json security-report.json --markdown security-report.md
  continue-on-error: false
```

---

## 🚫 注意事項

- 解析対象ファイルは外部に送信されません（完全オフライン動作）
- `node_modules`、`.git`、`dist`、`build` ディレクトリは自動的に除外されます
- `npm audit` の実行には `package-lock.json` が必要です
- このツールによる検出は False Positive（誤検知）を含む場合があります

---

## 📁 対象ファイル拡張子

`.ts` `.tsx` `.js` `.jsx` `.mjs` `.cjs` `.json` `.yaml` `.yml` `.env` `.env.local` `.env.*`
