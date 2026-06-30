"use strict";
// =============================================================================
// reporters/markdownReporter.ts - Markdown レポーター
// =============================================================================
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.generateMarkdownReport = generateMarkdownReport;
exports.writeMarkdownReport = writeMarkdownReport;
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
const SEVERITY_BADGE = {
    high: "🔴 HIGH",
    medium: "🟡 MEDIUM",
    low: "🔵 LOW",
    info: "⚪ INFO",
};
const CATEGORY_LABEL = {
    secret: "🔑 シークレット",
    "dangerous-code": "⚠️ 危険コード",
    dependency: "📦 依存関係",
    "github-actions": "🔧 GitHub Actions",
    privacy: "🔒 プライバシー",
    "ai-leakage": "🤖 AI情報送信",
};
function escapeMarkdown(text) {
    return text.replace(/[`*_[\]]/g, "\\$&");
}
function findingsTable(findings) {
    if (findings.length === 0) {
        return "_検出なし_\n";
    }
    const rows = findings.map((f) => {
        const filePath = f.filePath.replace(/\\/g, "/");
        const location = f.lineNumber > 0 ? `\`${filePath}:${f.lineNumber}\`` : `\`${filePath}\``;
        return `| ${SEVERITY_BADGE[f.severity]} | ${CATEGORY_LABEL[f.category] ?? f.category} | ${location} | ${escapeMarkdown(f.message)} | ${escapeMarkdown(f.recommendation)} |`;
    });
    return [
        "| Severity | カテゴリ | 場所 | 内容 | 推奨対応 |",
        "|----------|----------|------|------|----------|",
        ...rows,
    ].join("\n");
}
/**
 * Markdown レポートを生成して文字列で返す
 */
function generateMarkdownReport(report) {
    const lines = [];
    lines.push("# 🔍 セキュリティレビューレポート");
    lines.push("");
    lines.push(`- **スキャン対象:** \`${report.targetPath}\``);
    lines.push(`- **実行日時:** ${report.generatedAt}`);
    lines.push(`- **生成ツール:** security-reviewer`);
    lines.push("");
    // サマリーバッジ
    lines.push("## 📊 サマリー");
    lines.push("");
    lines.push("| Severity | 件数 |");
    lines.push("|----------|------|");
    lines.push(`| 🔴 HIGH   | **${report.summary.high}** |`);
    lines.push(`| 🟡 MEDIUM | **${report.summary.medium}** |`);
    lines.push(`| 🔵 LOW    | ${report.summary.low} |`);
    lines.push(`| ⚪ INFO   | ${report.summary.info} |`);
    lines.push(`| **合計**  | **${report.summary.total}** |`);
    lines.push("");
    // 全体評価コメント
    if (report.summary.high > 0) {
        lines.push(`> ⛔ **${report.summary.high}件のHigh問題**が検出されました。公開前に必ず対応してください。`);
    }
    else if (report.summary.medium > 0) {
        lines.push(`> ⚠️ **${report.summary.medium}件のMedium問題**が検出されました。早期対応を推奨します。`);
    }
    else if (report.summary.low > 0 || report.summary.info > 0) {
        lines.push(`> ✅ 重大な問題は検出されませんでした。Low/Info の項目を確認してください。`);
    }
    else {
        lines.push(`> ✅ 問題は検出されませんでした。`);
    }
    lines.push("");
    // スキャナー別ステータス
    lines.push("## 🔬 スキャナーステータス");
    lines.push("");
    lines.push("| スキャナー | ステータス | 検出数 | 備考 |");
    lines.push("|------------|------------|--------|------|");
    for (const scanner of report.scanners) {
        const status = scanner.skipped ? "⚠️ スキップ" : "✅ 完了";
        const count = scanner.skipped ? "-" : String(scanner.findings.length);
        const note = scanner.skipReason ?? "";
        lines.push(`| ${scanner.scannerName} | ${status} | ${count} | ${note} |`);
    }
    lines.push("");
    // カテゴリ別詳細
    const categories = [
        "secret",
        "dangerous-code",
        "dependency",
        "github-actions",
        "privacy",
        "ai-leakage",
    ];
    lines.push("## 📋 詳細結果");
    lines.push("");
    for (const category of categories) {
        const categoryFindings = report.findings.filter((f) => f.category === category);
        const label = CATEGORY_LABEL[category] ?? category;
        lines.push(`### ${label}`);
        lines.push("");
        lines.push(findingsTable(categoryFindings));
        lines.push("");
    }
    // High/Mediumのアクションアイテム
    const actionItems = report.findings.filter((f) => f.severity === "high" || f.severity === "medium");
    if (actionItems.length > 0) {
        lines.push("## 🎯 優先対応事項");
        lines.push("");
        lines.push("以下は優先的に対応が必要な項目です（High / Medium）:");
        lines.push("");
        actionItems.forEach((f, i) => {
            const filePath = f.filePath.replace(/\\/g, "/");
            const location = f.lineNumber > 0
                ? `${filePath}:${f.lineNumber}`
                : filePath;
            lines.push(`${i + 1}. **[${f.severity.toUpperCase()}]** ${f.message}`);
            lines.push(`   - 📄 \`${location}\``);
            lines.push(`   - 💡 ${f.recommendation}`);
            lines.push("");
        });
    }
    // フッター
    lines.push("---");
    lines.push("");
    lines.push("_このレポートは security-reviewer による自動生成です。完全な脆弱性診断の代替ではありません。_");
    return lines.join("\n");
}
/**
 * Markdown レポートをファイルに書き出す
 */
function writeMarkdownReport(report, outputPath) {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    const content = generateMarkdownReport(report);
    fs.writeFileSync(outputPath, content, "utf-8");
}
//# sourceMappingURL=markdownReporter.js.map