// =============================================================================
// runner.ts - 全スキャナー統括・レポート構築
// =============================================================================

import * as path from "path";
import { Report, ScannerResult, Finding, ScanOptions } from "./types";
import { runSecretScanner } from "./scanners/secretScanner";
import { runDangerousCodeScanner } from "./scanners/dangerousCodeScanner";
import { runDependencyScanner } from "./scanners/dependencyScanner";
import { runGithubActionsScanner } from "./scanners/githubActionsScanner";
import { runPrivacyScanner } from "./scanners/privacyScanner";
import { runAiLeakageScanner } from "./scanners/aiLeakageScanner";

type ScannerFn = (targetPath: string) => ScannerResult;

const SCANNERS: ScannerFn[] = [
  runSecretScanner,
  runDangerousCodeScanner,
  runDependencyScanner,
  runGithubActionsScanner,
  runPrivacyScanner,
  runAiLeakageScanner,
];

/**
 * 全スキャナーを順に実行してレポートを生成する
 */
export async function runAllScanners(options: ScanOptions): Promise<Report> {
  const targetPath = path.resolve(options.targetPath);
  const scannerResults: ScannerResult[] = [];

  for (const scanner of SCANNERS) {
    try {
      const result = scanner(targetPath);
      scannerResults.push(result);
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      // スキャナー自体のエラーはスキップして続行
      scannerResults.push({
        scannerName: scanner.name,
        findings: [],
        skipped: true,
        skipReason: `スキャナーエラー: ${errMsg}`,
      });
    }
  }

  // 全 Findings を統合
  const allFindings: Finding[] = scannerResults.flatMap((r) => r.findings);

  // サマリー集計
  const summary = {
    total: allFindings.length,
    high: allFindings.filter((f) => f.severity === "high").length,
    medium: allFindings.filter((f) => f.severity === "medium").length,
    low: allFindings.filter((f) => f.severity === "low").length,
    info: allFindings.filter((f) => f.severity === "info").length,
  };

  // severity の降順でソート
  const severityOrder: Record<string, number> = {
    high: 0,
    medium: 1,
    low: 2,
    info: 3,
  };
  allFindings.sort(
    (a, b) =>
      (severityOrder[a.severity] ?? 99) - (severityOrder[b.severity] ?? 99)
  );

  return {
    generatedAt: new Date().toISOString(),
    targetPath,
    summary,
    scanners: scannerResults,
    findings: allFindings,
  };
}
