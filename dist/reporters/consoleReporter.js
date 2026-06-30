"use strict";
// =============================================================================
// reporters/consoleReporter.ts - カラー付きコンソールレポーター
// =============================================================================
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.printConsoleReport = printConsoleReport;
const chalk_1 = __importDefault(require("chalk"));
const SEVERITY_ICON = {
    high: "🔴",
    medium: "🟡",
    low: "🔵",
    info: "⚪",
};
const SEVERITY_COLOR = {
    high: chalk_1.default.red.bold,
    medium: chalk_1.default.yellow.bold,
    low: chalk_1.default.cyan,
    info: chalk_1.default.gray,
};
const CATEGORY_LABEL = {
    secret: "シークレット",
    "dangerous-code": "危険コード",
    dependency: "依存関係",
    "github-actions": "GitHub Actions",
    privacy: "プライバシー",
    "ai-leakage": "AI情報送信",
};
function printSeparator(char = "─", width = 80) {
    console.log(chalk_1.default.gray(char.repeat(width)));
}
function printHeader() {
    console.log("");
    console.log(chalk_1.default.bold.white("╔════════════════════════════════════════════╗"));
    console.log(chalk_1.default.bold.white("║   🔍  Security Reviewer  -  セキュリティレビュー  ║"));
    console.log(chalk_1.default.bold.white("╚════════════════════════════════════════════╝"));
    console.log("");
}
function printFinding(finding, index) {
    const icon = SEVERITY_ICON[finding.severity];
    const colorFn = SEVERITY_COLOR[finding.severity];
    const category = CATEGORY_LABEL[finding.category] ?? finding.category;
    console.log(`  ${chalk_1.default.gray(`[${String(index + 1).padStart(3, "0")}]`)} ${icon} ${colorFn(finding.severity.toUpperCase().padEnd(8))} ${chalk_1.default.white(category)}`);
    console.log(`         📄 ${chalk_1.default.dim(finding.filePath)}${finding.lineNumber > 0 ? chalk_1.default.dim(`:${finding.lineNumber}`) : ""}`);
    console.log(`         ${chalk_1.default.white(finding.message)}`);
    console.log(`         ${chalk_1.default.dim("→")} ${chalk_1.default.green(finding.recommendation)}`);
    console.log("");
}
function printConsoleReport(report) {
    printHeader();
    // ターゲットパス
    console.log(`  📂 スキャン対象: ${chalk_1.default.cyan(report.targetPath)}`);
    console.log(`  🕐 実行日時: ${chalk_1.default.dim(report.generatedAt)}`);
    console.log("");
    // サマリー
    printSeparator();
    console.log(chalk_1.default.bold.white("  📊 スキャンサマリー"));
    printSeparator();
    console.log(`  ${SEVERITY_ICON.high}  High   : ${report.summary.high > 0
        ? chalk_1.default.red.bold(report.summary.high)
        : chalk_1.default.gray("0")}`);
    console.log(`  ${SEVERITY_ICON.medium}  Medium : ${report.summary.medium > 0
        ? chalk_1.default.yellow.bold(report.summary.medium)
        : chalk_1.default.gray("0")}`);
    console.log(`  ${SEVERITY_ICON.low}  Low    : ${report.summary.low > 0
        ? chalk_1.default.cyan(report.summary.low)
        : chalk_1.default.gray("0")}`);
    console.log(`  ${SEVERITY_ICON.info}  Info   : ${chalk_1.default.gray(report.summary.info)}`);
    console.log(`  ${"─".repeat(20)}`);
    console.log(`  📋 合計    : ${chalk_1.default.white.bold(report.summary.total)} 件`);
    console.log("");
    // スキャナー別ステータス
    printSeparator();
    console.log(chalk_1.default.bold.white("  🔬 スキャナーステータス"));
    printSeparator();
    for (const scanner of report.scanners) {
        const count = scanner.findings.length;
        const status = scanner.skipped
            ? chalk_1.default.yellow("⚠ スキップ")
            : count === 0
                ? chalk_1.default.green("✓ 問題なし")
                : chalk_1.default.red(`✗ ${count} 件`);
        console.log(`  ${status.padEnd(20)} ${chalk_1.default.dim(scanner.scannerName)}${scanner.skipReason ? chalk_1.default.dim(` (${scanner.skipReason})`) : ""}`);
    }
    console.log("");
    // Findingが0件の場合
    if (report.findings.length === 0) {
        console.log(chalk_1.default.green.bold("  ✅ 検出された問題はありません"));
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
        console.log(chalk_1.default.red.bold(`  🔴 HIGH の問題 (${highFindings.length}件)`));
        printSeparator();
        highFindings.forEach((f, i) => printFinding(f, i));
    }
    if (mediumFindings.length > 0) {
        printSeparator();
        console.log(chalk_1.default.yellow.bold(`  🟡 MEDIUM の問題 (${mediumFindings.length}件)`));
        printSeparator();
        mediumFindings.forEach((f, i) => printFinding(f, i));
    }
    if (lowFindings.length > 0) {
        printSeparator();
        console.log(chalk_1.default.cyan(`  🔵 LOW の問題 (${lowFindings.length}件)`));
        printSeparator();
        lowFindings.forEach((f, i) => printFinding(f, i));
    }
    if (infoFindings.length > 0) {
        printSeparator();
        console.log(chalk_1.default.gray(`  ⚪ INFO (${infoFindings.length}件)`));
        printSeparator();
        infoFindings.forEach((f, i) => printFinding(f, i));
    }
    // フッター
    printSeparator("═");
    if (report.summary.high > 0) {
        console.log(chalk_1.default.red.bold(`  ⚠️  ${report.summary.high}件のHigh問題があります。公開前に必ず対応してください。`));
    }
    else if (report.summary.medium > 0) {
        console.log(chalk_1.default.yellow(`  ⚠️  ${report.summary.medium}件のMedium問題があります。早期対応を推奨します。`));
    }
    else {
        console.log(chalk_1.default.green("  ✅ 重大な問題は検出されませんでした。"));
    }
    printSeparator("═");
    console.log("");
}
//# sourceMappingURL=consoleReporter.js.map