// =============================================================================
// scanners/githubActionsScanner.ts - GitHub Actions ワークフロー検査スキャナー
// =============================================================================

import * as fs from "fs";
import * as path from "path";
import { Finding, ScannerResult } from "../types";
import { readFileLines } from "../utils/fileWalker";
import { matchPatterns, PatternRule } from "../utils/patternMatcher";

// GitHub Actions 危険パターンルール
const GITHUB_ACTIONS_RULES: PatternRule[] = [
  // pull_request_target（フォークPRからシークレットにアクセス可能になる危険なトリガー）
  {
    pattern: /pull_request_target/,
    severity: "high",
    message: "pull_request_target トリガーが検出されました",
    recommendation:
      "pull_request_target はフォークのPRからもシークレットにアクセスできるため危険です。通常は pull_request を使用し、pull_request_target が必要な場合は信頼性確認後のみシークレットを使用してください",
  },
  // echo ${{ secrets.* }} パターン
  {
    pattern: /echo\s+\$\{\{\s*secrets\./,
    severity: "high",
    message: "secrets の値を echo しているパターンが検出されました",
    recommendation:
      "シークレットをechoするとログに出力されます。シークレットの値を直接出力するコードを削除してください",
  },
  // curl | sh パターン
  {
    pattern: /curl\s+[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/i,
    severity: "high",
    message: "curl | sh パターンが検出されました",
    recommendation:
      "外部スクリプトを直接パイプ実行するのは危険です。スクリプトをリポジトリ内に保存するか、SHA固定のアクションを使用してください",
  },
  // wget | sh パターン
  {
    pattern: /wget\s+[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/i,
    severity: "high",
    message: "wget | sh パターンが検出されました",
    recommendation:
      "外部スクリプトを直接パイプ実行するのは危険です",
  },
  // npm install + postinstall script（サプライチェーン攻撃）
  {
    pattern: /npm\s+install\s+--unsafe-perm/,
    severity: "medium",
    message: "--unsafe-perm 付きの npm install が検出されました",
    recommendation:
      "--unsafe-permはrootとしてスクリプトを実行します。不要な場合は削除してください",
  },
  // シークレットを環境変数に直接展開
  {
    pattern: /\$\{\{\s*secrets\.[A-Z_]+\s*\}\}\s*>>/,
    severity: "high",
    message: "シークレットをファイルにリダイレクトするパターンが検出されました",
    recommendation:
      "シークレットをファイルに書き込む際は、マスク処理や権限管理を適切に行ってください",
  },
  // checkout でのサブモジュール
  {
    pattern: /submodules:\s*(?:true|recursive)/,
    severity: "low",
    message: "Git サブモジュールの自動チェックアウトが設定されています",
    recommendation:
      "サブモジュールの信頼性を確認してください。悪意あるサブモジュールからのコード実行に注意してください",
  },
  // actions/checkout でのref直接指定（PR番号の利用）
  {
    pattern: /ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.sha\s*\}\}/,
    severity: "medium",
    message: "PRのHEAD SHAを直接チェックアウトしています",
    recommendation:
      "pull_request_target と組み合わせる場合は特に注意が必要です。フォークのコードを実行しないようにしてください",
  },
  // 固定SHAなしのアクション参照（latest/ブランチ指定）
  {
    pattern: /uses:\s+[^@]+@(?:main|master|latest|v\d+)\s/,
    severity: "low",
    message: "GitHub Action がタグまたはブランチで参照されています",
    recommendation:
      "サプライチェーン攻撃対策として、アクションはSHA（例: @abc1234）で固定することを推奨します",
  },
  // 環境変数へのシークレット直接埋め込みのexportパターン
  {
    pattern: /export\s+[A-Z_]+=\$\{\{\s*secrets\./,
    severity: "medium",
    message: "シークレットをexport構文で環境変数に設定しています",
    recommendation:
      "GitHub Actionsの env: コンテキストを使ってシークレットを環境変数に設定してください",
  },
];

/**
 * GitHub Actions ワークフローファイルを収集
 */
function collectWorkflowFiles(targetPath: string): string[] {
  const workflowDir = path.join(targetPath, ".github", "workflows");
  if (!fs.existsSync(workflowDir)) return [];

  try {
    return fs
      .readdirSync(workflowDir)
      .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
      .map((f) => path.join(workflowDir, f));
  } catch {
    return [];
  }
}

/**
 * GitHub Actions スキャナー本体
 */
export function runGithubActionsScanner(targetPath: string): ScannerResult {
  const workflowFiles = collectWorkflowFiles(targetPath);

  if (workflowFiles.length === 0) {
    return {
      scannerName: "GitHub Actions Scanner",
      findings: [],
      skipped: true,
      skipReason: ".github/workflows が存在しないかワークフローファイルがありません",
    };
  }

  const allFindings: Finding[] = [];

  for (const filePath of workflowFiles) {
    const lines = readFileLines(filePath);
    if (lines.length === 0) continue;

    const findings = matchPatterns(
      lines,
      filePath,
      "github-actions",
      GITHUB_ACTIONS_RULES
    );
    allFindings.push(...findings);
  }

  // ワークフロー数の情報をfindingとして追加
  allFindings.push({
    severity: "info",
    category: "github-actions",
    filePath: path.join(targetPath, ".github", "workflows"),
    lineNumber: 0,
    message: `${workflowFiles.length} 件のワークフローファイルを確認しました`,
    recommendation:
      "定期的にアクションのバージョンを確認し、依存アクションを最新の安全なバージョンに保ってください",
  });

  return {
    scannerName: "GitHub Actions Scanner",
    findings: allFindings,
    skipped: false,
  };
}
