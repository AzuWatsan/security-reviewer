// =============================================================================
// scanners/secretScanner.ts - シークレット・APIキー検出スキャナー
// =============================================================================

import * as path from "path";
import * as fs from "fs";
import { Finding, ScannerResult } from "../types";
import { walkDirectory, readFileLines } from "../utils/fileWalker";
import { matchPatterns, PatternRule } from "../utils/patternMatcher";

// .envファイルパターン
const ENV_FILE_PATTERN = /^\.env(\..+)?$/;

// シークレット検出ルール
const SECRET_RULES: PatternRule[] = [
  // GitHub Token
  {
    pattern: /ghp_[A-Za-z0-9]{36}/,
    severity: "high",
    message: "GitHub Personal Access Token が検出されました",
    recommendation:
      "トークンを即座にGitHubで無効化し、環境変数または Secrets Manager を使用してください",
  },
  {
    pattern: /github_pat_[A-Za-z0-9_]{82}/,
    severity: "high",
    message: "GitHub Fine-grained Personal Access Token が検出されました",
    recommendation:
      "トークンを即座にGitHubで無効化し、環境変数または Secrets Manager を使用してください",
  },
  // Slack Webhook
  {
    pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/,
    severity: "high",
    message: "Slack Incoming Webhook URL が検出されました",
    recommendation:
      "Webhookを再生成し、ソースコードに直接埋め込まないでください",
  },
  // AWS Access Key
  {
    pattern: /(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])/,
    severity: "high",
    message: "AWS Access Key ID が検出されました",
    recommendation:
      "AWSコンソールでキーを無効化し、IAM Roles または AWS Secrets Manager を使用してください",
  },
  // AWS Secret Key
  {
    pattern: /(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])/,
    severity: "medium",
    message: "AWS Secret Access Key の可能性があるランダム文字列が検出されました",
    recommendation:
      "環境変数または AWS Secrets Manager での管理に切り替えてください",
  },
  // Google API Key
  {
    pattern: /AIza[0-9A-Za-z\-_]{35}/,
    severity: "high",
    message: "Google API Key が検出されました",
    recommendation:
      "Google Cloud Consoleでキーを制限・無効化し、環境変数で管理してください",
  },
  // Stripe API Key
  {
    pattern: /sk_live_[0-9A-Za-z]{24}/,
    severity: "high",
    message: "Stripe Live Secret Key が検出されました",
    recommendation:
      "Stripeダッシュボードでキーをロールし、環境変数で管理してください",
  },
  {
    pattern: /pk_live_[0-9A-Za-z]{24}/,
    severity: "medium",
    message: "Stripe Live Publishable Key が検出されました",
    recommendation: "公開可能キーも環境変数で管理することを推奨します",
  },
  // Private Key
  {
    pattern: /-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
    severity: "high",
    message: "秘密鍵（Private Key）がソースコード内に検出されました",
    recommendation:
      "秘密鍵をリポジトリから削除し、.gitignoreに追加してください。鍵は安全なシークレット管理サービスで管理してください",
  },
  // Generic password assignment
  {
    pattern: /(?:password|passwd|secret|api_?key|auth_?token)\s*[:=]\s*['"][^'"]{8,}['"]/i,
    severity: "medium",
    message: "パスワードまたはシークレットの直接代入が疑われます",
    recommendation:
      "環境変数（process.env）またはシークレット管理サービスを使用し、コードにハードコードしないでください",
  },
  // Bearer token in code
  {
    pattern: /Bearer\s+[A-Za-z0-9\-._~+/]+=*/,
    severity: "high",
    message: "Bearer トークンがソースコード内にハードコードされている可能性があります",
    recommendation:
      "トークンを環境変数で管理し、コードに直接埋め込まないでください",
  },
  // Database connection string with credentials
  {
    pattern:
      /(?:mongodb|postgresql|mysql|redis):\/\/[^:]+:[^@]+@[^/\s]+/i,
    severity: "high",
    message: "データベース接続文字列に認証情報が含まれています",
    recommendation:
      "接続文字列を環境変数で管理し、認証情報をコードに含めないでください",
  },
];

/**
 * .envファイルの存在確認
 */
function checkEnvFiles(targetPath: string): Finding[] {
  const findings: Finding[] = [];
  const envPatterns = [
    ".env",
    ".env.local",
    ".env.development",
    ".env.production",
    ".env.staging",
  ];

  for (const envFile of envPatterns) {
    const fullPath = path.join(targetPath, envFile);
    if (fs.existsSync(fullPath)) {
      findings.push({
        severity: "medium",
        category: "secret",
        filePath: fullPath,
        lineNumber: 0,
        message: `.envファイルが存在します: ${envFile}`,
        recommendation:
          ".gitignoreに追加されているか確認してください。.env.exampleを代わりにコミットすることを推奨します",
      });
    }
  }

  return findings;
}

/**
 * Secret スキャナー本体
 */
export function runSecretScanner(targetPath: string): ScannerResult {
  const allFindings: Finding[] = [];

  // .envファイル存在チェック
  const envFindings = checkEnvFiles(targetPath);
  allFindings.push(...envFindings);

  // ソースファイルスキャン
  const files = walkDirectory(targetPath);
  for (const filePath of files) {
    const lines = readFileLines(filePath);
    if (lines.length === 0) continue;

    const findings = matchPatterns(lines, filePath, "secret", SECRET_RULES);
    allFindings.push(...findings);
  }

  return {
    scannerName: "Secret Scanner",
    findings: allFindings,
    skipped: false,
  };
}
