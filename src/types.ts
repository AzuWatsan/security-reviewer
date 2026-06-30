// =============================================================================
// types.ts - 共通型定義
// =============================================================================

export type Severity = "high" | "medium" | "low" | "info";

export type Category =
  | "secret"
  | "dangerous-code"
  | "dependency"
  | "github-actions"
  | "privacy"
  | "ai-leakage";

export interface Finding {
  severity: Severity;
  category: Category;
  filePath: string;
  lineNumber: number;
  message: string;
  recommendation: string;
  matchedText?: string; // デバッグ用（レポートではマスク）
}

export interface ScannerResult {
  scannerName: string;
  findings: Finding[];
  skipped: boolean;
  skipReason?: string;
}

export interface Report {
  generatedAt: string;
  targetPath: string;
  summary: {
    total: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  scanners: ScannerResult[];
  findings: Finding[];
}

export interface ScanOptions {
  targetPath: string;
  outputJson?: string;
  outputMarkdown?: string;
  excludePatterns?: string[];
}
