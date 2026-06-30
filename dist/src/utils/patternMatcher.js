"use strict";
// =============================================================================
// utils/patternMatcher.ts - 行単位パターンマッチユーティリティ
// =============================================================================
Object.defineProperty(exports, "__esModule", { value: true });
exports.matchPatterns = matchPatterns;
exports.maskSecret = maskSecret;
/**
 * ファイルの各行にパターンを適用してFindingを生成する
 */
function matchPatterns(lines, filePath, category, rules) {
    const findings = [];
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
function maskSecret(value) {
    if (value.length <= 8)
        return "***";
    return value.slice(0, 4) + "***" + value.slice(-4);
}
//# sourceMappingURL=patternMatcher.js.map