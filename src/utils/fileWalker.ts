// =============================================================================
// utils/fileWalker.ts - ディレクトリ再帰走査ユーティリティ
// =============================================================================

import * as fs from "fs";
import * as path from "path";

// デフォルト除外ディレクトリ
const DEFAULT_EXCLUDE_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".next",
  ".nuxt",
  "coverage",
  ".nyc_output",
  "out",
  ".cache",
  ".turbo",
]);

// 解析対象とする拡張子
const TARGET_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".json",
  ".yaml",
  ".yml",
  ".env",
  ".env.local",
  ".env.development",
  ".env.production",
  ".env.staging",
]);

// .envファイルパターン（拡張子なしファイル名マッチ用）
const ENV_FILE_PATTERNS = /^\.env(\..+)?$/;

export interface WalkOptions {
  excludeDirs?: string[];
  extensions?: string[];
  includeEnvFiles?: boolean;
}

/**
 * 指定ディレクトリを再帰的に走査してファイルパス一覧を返す
 */
export function walkDirectory(
  rootPath: string,
  options: WalkOptions = {}
): string[] {
  const excludeDirs = new Set([
    ...DEFAULT_EXCLUDE_DIRS,
    ...(options.excludeDirs ?? []),
  ]);
  const files: string[] = [];

  function walk(currentPath: string): void {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentPath, { withFileTypes: true });
    } catch {
      return; // 読み取り権限なしはスキップ
    }

    for (const entry of entries) {
      const fullPath = path.join(currentPath, entry.name);

      if (entry.isDirectory()) {
        if (!excludeDirs.has(entry.name)) {
          walk(fullPath);
        }
        continue;
      }

      if (!entry.isFile()) continue;

      const ext = path.extname(entry.name).toLowerCase();
      const isTargetExt = TARGET_EXTENSIONS.has(ext);
      const isEnvFile = ENV_FILE_PATTERNS.test(entry.name);

      if (isTargetExt || isEnvFile) {
        files.push(fullPath);
      }
    }
  }

  walk(rootPath);
  return files;
}

/**
 * ファイルを行配列として読み込む（失敗時は空配列）
 */
export function readFileLines(filePath: string): string[] {
  try {
    const content = fs.readFileSync(filePath, "utf-8");
    return content.split("\n");
  } catch {
    return [];
  }
}

/**
 * ファイルを文字列として読み込む（失敗時はnull）
 */
export function readFileContent(filePath: string): string | null {
  try {
    return fs.readFileSync(filePath, "utf-8");
  } catch {
    return null;
  }
}
