// =============================================================================
// reporters/jsonReporter.ts - JSON レポーター
// =============================================================================

import * as fs from "fs";
import * as path from "path";
import { Report } from "../src/types";

/**
 * Report を JSON ファイルに書き出す
 */
export function writeJsonReport(report: Report, outputPath: string): void {
  // matchedText（マスク済みだが）は出力しない
  const sanitizedReport = {
    ...report,
    findings: report.findings.map(({ matchedText: _m, ...rest }) => rest),
    scanners: report.scanners.map((scanner) => ({
      ...scanner,
      findings: scanner.findings.map(({ matchedText: _m, ...rest }) => rest),
    })),
  };

  const dir = path.dirname(outputPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  fs.writeFileSync(outputPath, JSON.stringify(sanitizedReport, null, 2), "utf-8");
}
