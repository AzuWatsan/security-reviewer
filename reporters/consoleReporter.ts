// =============================================================================
// reporters/consoleReporter.ts - カラー付きコンソールレポーター
// =============================================================================

import chalk from "chalk";
import { Report, Finding, Severity } from "../src/types";

const SEVERITY_ICON: Record<Severity, string> = {
  high: "🔴",
  medium: "🟡",
  low: "🔵",
  info: "⚪",
};

const SEVERITY_COLOR: Record<Severity, chalk.Chalk> = {
  high: chalk.red.bold,
  medium: chalk.yellow.bold,
  low: chalk.cyan,
  info: chalk.gray,
};

const CATEGORY_LABEL: Record<string, string> = {
  secret: "シークレット",
  "dangerous-code": "危険コード",
  dependency: "依存関係",
  "github-actions": "GitHub Actions",
  privacy: "プライバシー",
  "ai-leakage": "AI情報送信",
};

function printSeparator(char = "─", width = 80): void {
  console.log(chalk.gray(char.repeat(width)));
}

function printHeader(): void {
  console.log("");
  console.log(chalk.bold.white("╔════════════════════════════════════════════╗"));
  console.log(chalk.bold.white("║   🔍  Security Reviewer  -  セキュリティレビュー  ║"));
  console.log(chalk.bold.white("╚════════════════════════════════════════════╝"));
  console.log("");
}

function printFinding(finding: Finding, index: number): void {
  const icon = SEVERITY_ICON[finding.severity];
  const colorFn = SEVERITY_COLOR[finding.severity];
  const category = CATEGORY_LABEL[finding.category] ?? finding.category;

  console.log(
    `  ${chalk.gray(`[${String(index + 1).padStart(3, "0")}]`)} ${icon} ${colorFn(
      finding.severity.toUpperCase().padEnd(8)
    )} ${chalk.white(category)}`
  );
  console.log(
    `         📄 ${chalk.dim(finding.filePath)}${
      finding.lineNumber > 0 ? chalk.dim(`:${finding.lineNumber}`) : ""
    }`
  );
  console.log(`         ${chalk.white(finding.message)}`);
  console.log(`         ${chalk.dim("→")} ${chalk.green(finding.recommendation)}`);
  console.log("");
}

export function printConsoleReport(report: Report): void {
  printHeader();

  // ターゲットパス
  console.log(`  📂 スキャン対象: ${chalk.cyan(report.targetPath)}`);
  console.log(`  🕐 実行日時: ${chalk.dim(report.generatedAt)}`);
  console.log("");

  // サマリー
  printSeparator();
  console.log(chalk.bold.white("  📊 スキャンサマリー"));
  printSeparator();
  console.log(
    `  ${SEVERITY_ICON.high}  High   : ${
      report.summary.high > 0
        ? chalk.red.bold(report.summary.high)
        : chalk.gray("0")
    }`
  );
  console.log(
    `  ${SEVERITY_ICON.medium}  Medium : ${
      report.summary.medium > 0
        ? chalk.yellow.bold(report.summary.medium)
        : chalk.gray("0")
    }`
  );
  console.log(
    `  ${SEVERITY_ICON.low}  Low    : ${
      report.summary.low > 0
        ? chalk.cyan(report.summary.low)
        : chalk.gray("0")
    }`
  );
  console.log(
    `  ${SEVERITY_ICON.info}  Info   : ${chalk.gray(report.summary.info)}`
  );
  console.log(`  ${"─".repeat(20)}`);
  console.log(
    `  📋 合計    : ${chalk.white.bold(report.summary.total)} 件`
  );
  console.log("");

  // スキャナー別ステータス
  printSeparator();
  console.log(chalk.bold.white("  🔬 スキャナーステータス"));
  printSeparator();
  for (const scanner of report.scanners) {
    const count = scanner.findings.length;
    const status = scanner.skipped
      ? chalk.yellow("⚠ スキップ")
      : count === 0
      ? chalk.green("✓ 問題なし")
      : chalk.red(`✗ ${count} 件`);
    console.log(
      `  ${status.padEnd(20)} ${chalk.dim(scanner.scannerName)}${
        scanner.skipReason ? chalk.dim(` (${scanner.skipReason})`) : ""
      }`
    );
  }
  console.log("");

  // Findingが0件の場合
  if (report.findings.length === 0) {
    console.log(chalk.green.bold("  ✅ 検出された問題はありません"));
    console.log("");
    return;
  }

  // High/Medium の Findings
  const highFindings = report.findings.filter((f) => f.severity === "high");
  const mediumFindings = report.findings.filter((f) => f.severity === "medium");
  const lowFindings = report.findings.filter((f) => f.severity === "low");
  const infoFindings = report.findings.filter((f) => f.severity === "info");

  if (highFindings.length > 0) {
    printSeparator();
    console.log(chalk.red.bold(`  🔴 HIGH の問題 (${highFindings.length}件)`));
    printSeparator();
    highFindings.forEach((f, i) => printFinding(f, i));
  }

  if (mediumFindings.length > 0) {
    printSeparator();
    console.log(chalk.yellow.bold(`  🟡 MEDIUM の問題 (${mediumFindings.length}件)`));
    printSeparator();
    mediumFindings.forEach((f, i) => printFinding(f, i));
  }

  if (lowFindings.length > 0) {
    printSeparator();
    console.log(chalk.cyan(`  🔵 LOW の問題 (${lowFindings.length}件)`));
    printSeparator();
    lowFindings.forEach((f, i) => printFinding(f, i));
  }

  if (infoFindings.length > 0) {
    printSeparator();
    console.log(chalk.gray(`  ⚪ INFO (${infoFindings.length}件)`));
    printSeparator();
    infoFindings.forEach((f, i) => printFinding(f, i));
  }

  // フッター
  printSeparator("═");
  if (report.summary.high > 0) {
    console.log(
      chalk.red.bold(
        `  ⚠️  ${report.summary.high}件のHigh問題があります。公開前に必ず対応してください。`
      )
    );
  } else if (report.summary.medium > 0) {
    console.log(
      chalk.yellow(
        `  ⚠️  ${report.summary.medium}件のMedium問題があります。早期対応を推奨します。`
      )
    );
  } else {
    console.log(chalk.green("  ✅ 重大な問題は検出されませんでした。"));
  }
  printSeparator("═");
  console.log("");
}
