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
export declare function matchPatterns(lines: string[], filePath: string, category: Category, rules: PatternRule[]): Finding[];
/**
 * マッチした機密文字列をマスク処理する
 */
export declare function maskSecret(value: string): string;
//# sourceMappingURL=patternMatcher.d.ts.map