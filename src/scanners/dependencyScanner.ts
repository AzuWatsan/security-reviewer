// =============================================================================
// scanners/dependencyScanner.ts - 依存関係・npm audit スキャナー
// =============================================================================

import * as fs from "fs";
import * as path from "path";
import { execSync } from "child_process";
import { Finding, ScannerResult } from "../types";

interface PackageJson {
  name?: string;
  version?: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  scripts?: Record<string, string>;
}

interface NpmAuditVulnerability {
  name: string;
  severity: string;
  via: Array<string | { title?: string; url?: string }>;
  fixAvailable: boolean | { name: string; version: string };
  nodes?: string[];
}

interface NpmAuditResult {
  vulnerabilities?: Record<string, NpmAuditVulnerability>;
  metadata?: {
    vulnerabilities?: {
      total: number;
      critical: number;
      high: number;
      moderate: number;
      low: number;
      info: number;
    };
  };
}

// 既知の危険なパッケージ（参考リスト）
const KNOWN_DANGEROUS_PACKAGES: Record<
  string,
  { severity: "high" | "medium"; reason: string }
> = {
  event_stream: {
    severity: "high",
    reason: "悪意あるコードが混入したことがあるパッケージです",
  },
  "node-ipc": {
    severity: "high",
    reason: "悪意あるコードが混入したことがあります（ロシアIPへのファイル削除）",
  },
  "ua-parser-js": {
    severity: "high",
    reason: "悪意あるコードが混入したことがあるパッケージです",
  },
  colors: {
    severity: "medium",
    reason: "メンテナによる意図的な破壊的変更が行われたことがあります",
  },
  faker: {
    severity: "medium",
    reason: "メンテナによる意図的な破壊的変更が行われたことがあります",
  },
};

// 危険なnpmスクリプトパターン
const DANGEROUS_SCRIPT_PATTERNS: Array<{
  pattern: RegExp;
  message: string;
  recommendation: string;
}> = [
  {
    pattern: /curl\s+.*\|\s*(?:sh|bash|zsh)/i,
    message: "package.json scripts に curl | sh パターンが含まれています",
    recommendation:
      "外部スクリプトのパイプ実行はサプライチェーン攻撃のリスクがあります。スクリプトを手動で確認してからローカルに保存して実行してください",
  },
  {
    pattern: /wget\s+.*\|\s*(?:sh|bash|zsh)/i,
    message: "package.json scripts に wget | sh パターンが含まれています",
    recommendation:
      "外部スクリプトのパイプ実行はサプライチェーン攻撃のリスクがあります",
  },
  {
    pattern: /rm\s+-rf\s+\/(?!\w)/,
    message: "package.json scripts に危険な rm -rf / パターンが含まれています",
    recommendation: "ルートディレクトリの削除コマンドは絶対に使用しないでください",
  },
  {
    pattern: /preinstall|postinstall/,
    message: "preinstall/postinstall スクリプトが存在します",
    recommendation:
      "インストール時に自動実行されるスクリプトの内容を慎重に確認してください",
  },
];

/**
 * package.json を解析
 */
function analyzePackageJson(pkgPath: string): Finding[] {
  const findings: Finding[] = [];
  let pkg: PackageJson;

  try {
    const content = fs.readFileSync(pkgPath, "utf-8");
    pkg = JSON.parse(content) as PackageJson;
  } catch {
    return [
      {
        severity: "low",
        category: "dependency",
        filePath: pkgPath,
        lineNumber: 0,
        message: "package.json の解析に失敗しました",
        recommendation: "package.json が有効なJSONであることを確認してください",
      },
    ];
  }

  // 既知危険パッケージチェック
  const allDeps = {
    ...pkg.dependencies,
    ...pkg.devDependencies,
  };

  for (const [depName, info] of Object.entries(KNOWN_DANGEROUS_PACKAGES)) {
    if (allDeps[depName]) {
      findings.push({
        severity: info.severity,
        category: "dependency",
        filePath: pkgPath,
        lineNumber: 0,
        message: `危険なパッケージが検出されました: ${depName}@${allDeps[depName]}`,
        recommendation: info.reason + " 代替パッケージへの移行を検討してください",
      });
    }
  }

  // wildcardバージョン (*) チェック
  for (const [depName, version] of Object.entries(allDeps)) {
    if (version === "*" || version === "latest") {
      findings.push({
        severity: "medium",
        category: "dependency",
        filePath: pkgPath,
        lineNumber: 0,
        message: `${depName} のバージョンが固定されていません: "${version}"`,
        recommendation:
          "具体的なバージョン（例: ^1.2.3）を指定してください。package-lock.jsonをコミットすることも推奨します",
      });
    }
  }

  // 危険なスクリプトチェック
  if (pkg.scripts) {
    for (const [scriptName, scriptCmd] of Object.entries(pkg.scripts)) {
      for (const check of DANGEROUS_SCRIPT_PATTERNS) {
        if (check.pattern.test(scriptCmd)) {
          findings.push({
            severity: "high",
            category: "dependency",
            filePath: pkgPath,
            lineNumber: 0,
            message: `${check.message} (scripts.${scriptName})`,
            recommendation: check.recommendation,
          });
        }
      }
    }
  }

  return findings;
}

/**
 * npm audit を実行して結果を取得
 */
function runNpmAudit(targetPath: string): {
  findings: Finding[];
  skipped: boolean;
  skipReason?: string;
} {
  const pkgPath = path.join(targetPath, "package.json");
  const lockPath = path.join(targetPath, "package-lock.json");

  if (!fs.existsSync(lockPath)) {
    return {
      findings: [
        {
          severity: "info",
          category: "dependency",
          filePath: pkgPath,
          lineNumber: 0,
          message:
            "package-lock.json が存在しないため npm audit をスキップしました",
          recommendation:
            "npm install を実行して package-lock.json を生成し、npm audit を手動で実行してください",
        },
      ],
      skipped: true,
      skipReason: "package-lock.json が見つかりません",
    };
  }

  try {
    const output = execSync("npm audit --json", {
      cwd: targetPath,
      timeout: 30000,
      stdio: ["pipe", "pipe", "pipe"],
    }).toString();

    const auditResult = JSON.parse(output) as NpmAuditResult;
    const findings: Finding[] = [];

    if (auditResult.vulnerabilities) {
      for (const [pkgName, vuln] of Object.entries(
        auditResult.vulnerabilities
      )) {
        const severity = mapNpmSeverity(vuln.severity);

        // via の説明を組み立て
        const viaDescriptions = vuln.via
          .map((v) => (typeof v === "string" ? v : v.title ?? "不明"))
          .join(", ");

        findings.push({
          severity,
          category: "dependency",
          filePath: pkgPath,
          lineNumber: 0,
          message: `npm audit: ${pkgName} に ${vuln.severity} の脆弱性 (${viaDescriptions})`,
          recommendation: vuln.fixAvailable
            ? `npm audit fix を実行して修正できます。または手動で ${pkgName} を安全なバージョンに更新してください`
            : `${pkgName} の脆弱性に自動修正はありません。代替パッケージへの移行を検討してください`,
        });
      }
    }

    return { findings, skipped: false };
  } catch (err: unknown) {
    // npm auditがエラーコード1で終了した場合（脆弱性あり）も結果取得を試みる
    const errObj = err as Record<string, unknown>;
    if (
      err &&
      typeof err === "object" &&
      "stdout" in errObj &&
      errObj.stdout
    ) {
      try {
        const stdout = errObj.stdout;
        const output = Buffer.isBuffer(stdout)
          ? stdout.toString()
          : typeof stdout === "string"
          ? stdout
          : "";
        const auditResult = JSON.parse(output) as NpmAuditResult;
        const findings: Finding[] = [];

        if (auditResult.vulnerabilities) {
          for (const [pkgName, vuln] of Object.entries(
            auditResult.vulnerabilities
          )) {
            const severity = mapNpmSeverity(vuln.severity);
            findings.push({
              severity,
              category: "dependency",
              filePath: pkgPath,
              lineNumber: 0,
              message: `npm audit: ${pkgName} に ${vuln.severity} の脆弱性`,
              recommendation: vuln.fixAvailable
                ? "npm audit fix を実行して修正できます"
                : `${pkgName} を安全なバージョンに更新してください`,
            });
          }
        }

        return { findings, skipped: false };
      } catch {
        // パース失敗は警告として続行
      }
    }

    const errMsg =
      err instanceof Error ? err.message : "不明なエラー";
    return {
      findings: [
        {
          severity: "info",
          category: "dependency",
          filePath: pkgPath,
          lineNumber: 0,
          message: `npm audit の実行をスキップしました: ${errMsg.slice(0, 100)}`,
          recommendation:
            "npm がインストールされていない環境です。手動で npm audit を実行してください",
        },
      ],
      skipped: true,
      skipReason: errMsg,
    };
  }
}

/**
 * npm severity を内部 severity に変換
 */
function mapNpmSeverity(
  npmSeverity: string
): "high" | "medium" | "low" | "info" {
  switch (npmSeverity.toLowerCase()) {
    case "critical":
    case "high":
      return "high";
    case "moderate":
      return "medium";
    case "low":
      return "low";
    default:
      return "info";
  }
}

/**
 * Dependency スキャナー本体
 */
export function runDependencyScanner(targetPath: string): ScannerResult {
  const allFindings: Finding[] = [];
  const pkgPath = path.join(targetPath, "package.json");

  if (!fs.existsSync(pkgPath)) {
    return {
      scannerName: "Dependency Scanner",
      findings: [],
      skipped: true,
      skipReason: "package.json が見つかりません",
    };
  }

  // package.json 解析
  const pkgFindings = analyzePackageJson(pkgPath);
  allFindings.push(...pkgFindings);

  // npm audit 実行
  const auditResult = runNpmAudit(targetPath);
  allFindings.push(...auditResult.findings);

  return {
    scannerName: "Dependency Scanner",
    findings: allFindings,
    skipped: false,
  };
}
