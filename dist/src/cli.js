#!/usr/bin/env node
"use strict";
// =============================================================================
// cli.ts - CLIエントリーポイント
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
const commander_1 = require("commander");
const path = __importStar(require("path"));
const fs = __importStar(require("fs"));
const runner_1 = require("./runner");
const consoleReporter_1 = require("../reporters/consoleReporter");
const jsonReporter_1 = require("../reporters/jsonReporter");
const markdownReporter_1 = require("../reporters/markdownReporter");
const program = new commander_1.Command();
program
    .name("security-reviewer")
    .description("社内向け簡易セキュリティレビュー支援CLIツール")
    .version("1.0.0")
    .requiredOption("-p, --path <directory>", "スキャン対象のディレクトリパス")
    .option("--json <output>", "JSON レポートの出力パス（例: ./report.json）")
    .option("--markdown <output>", "Markdown レポートの出力パス（例: ./report.md）")
    .option("--only <scanners>", "実行するスキャナーをカンマ区切りで指定（secret,dangerous,dependency,actions,privacy）")
    .parse(process.argv);
const opts = program.opts();
async function main() {
    const targetPath = path.resolve(opts.path);
    // ターゲットディレクトリの存在チェック
    if (!fs.existsSync(targetPath)) {
        console.error(`\n❌ エラー: 指定されたディレクトリが見つかりません: ${targetPath}`);
        process.exit(1);
    }
    const stat = fs.statSync(targetPath);
    if (!stat.isDirectory()) {
        console.error(`\n❌ エラー: 指定されたパスはディレクトリではありません: ${targetPath}`);
        process.exit(1);
    }
    console.log(`\n🔍 スキャンを開始します: ${targetPath}`);
    try {
        const report = await (0, runner_1.runAllScanners)({
            targetPath,
            outputJson: opts.json,
            outputMarkdown: opts.markdown,
        });
        // コンソール出力
        (0, consoleReporter_1.printConsoleReport)(report);
        // JSON レポート出力
        if (opts.json) {
            (0, jsonReporter_1.writeJsonReport)(report, opts.json);
            console.log(`\n📄 JSON レポートを出力しました: ${opts.json}`);
        }
        // Markdown レポート出力
        if (opts.markdown) {
            (0, markdownReporter_1.writeMarkdownReport)(report, opts.markdown);
            console.log(`\n📝 Markdown レポートを出力しました: ${opts.markdown}`);
        }
        // 終了コード: High が1件以上あれば1を返す
        process.exit(report.summary.high > 0 ? 1 : 0);
    }
    catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        console.error(`\n❌ スキャン中にエラーが発生しました: ${errMsg}`);
        process.exit(2);
    }
}
main();
//# sourceMappingURL=cli.js.map