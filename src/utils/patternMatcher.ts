// =============================================================================
// utils/patternMatcher.ts - 行単位パターンマッチユーティリティ
// =============================================================================

import { Finding, Severity, Category } from "../types";

export interface PatternRule {
  pattern: RegExp;
  severity: Severity;
  message: string;
  recommendation: string;
}

/**
 * ファイルの各行にパターンを適用してFindingを生成する
 */
export function matchPatterns(
  lines: string[],
  filePath: string,
  category: Category,
  rules: PatternRule[]
): Finding[] {
  const findings: Finding[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNumber = i + 1;

    // コメント行はシークレットスキャン以外スキップ（コメントでも危険なコードは報告）
    for (const rule of rules) {
      const match = rule.pattern.exec(line);
      if (match) {
        findings.push({
          severity: rule.severity,
          category,
          filePath,
          lineNumber,
          message: rule.message,
          recommendation: rule.recommendation,
          matchedText: maskSecret(match[0]),
        });
      }
    }
  }

  return findings;
}

/**
 * マッチした機密文字列をマスク処理する
 */
export function maskSecret(value: string): string {
  if (value.length <= 8) return "***";
  return value.slice(0, 4) + "***" + value.slice(-4);
}
