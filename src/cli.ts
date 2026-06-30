#!/usr/bin/env node
// =============================================================================
// cli.ts - CLIエントリーポイント
// =============================================================================

import { Command } from "commander";
import * as path from "path";
import * as fs from "fs";
import { runAllScanners } from "./runner";
import { printConsoleReport } from "../reporters/consoleReporter";
import { writeJsonReport } from "../reporters/jsonReporter";
import { writeMarkdownReport } from "../reporters/markdownReporter";

const program = new Command();

program
  .name("security-reviewer")
  .description("社内向け簡易セキュリティレビュー支援CLIツール")
  .version("1.0.0")
  .requiredOption(
    "-p, --path <directory>",
    "スキャン対象のディレクトリパス"
  )
  .option(
    "--json <output>",
    "JSON レポートの出力パス（例: ./report.json）"
  )
  .option(
    "--markdown <output>",
    "Markdown レポートの出力パス（例: ./report.md）"
  )
  .option(
    "--only <scanners>",
    "実行するスキャナーをカンマ区切りで指定（secret,dangerous,dependency,actions,privacy）"
  )
  .parse(process.argv);

const opts = program.opts<{
  path: string;
  json?: string;
  markdown?: string;
  only?: string;
}>();

async function main(): Promise<void> {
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
    const report = await runAllScanners({
      targetPath,
      outputJson: opts.json,
      outputMarkdown: opts.markdown,
    });

    // コンソール出力
    printConsoleReport(report);

    // JSON レポート出力
    if (opts.json) {
      writeJsonReport(report, opts.json);
      console.log(`\n📄 JSON レポートを出力しました: ${opts.json}`);
    }

    // Markdown レポート出力
    if (opts.markdown) {
      writeMarkdownReport(report, opts.markdown);
      console.log(`\n📝 Markdown レポートを出力しました: ${opts.markdown}`);
    }

    // 終了コード: High が1件以上あれば1を返す
    process.exit(report.summary.high > 0 ? 1 : 0);
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    console.error(`\n❌ スキャン中にエラーが発生しました: ${errMsg}`);
    process.exit(2);
  }
}

main();
