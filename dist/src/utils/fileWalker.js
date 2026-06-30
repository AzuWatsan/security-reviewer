"use strict";
// =============================================================================
// utils/fileWalker.ts - ディレクトリ再帰走査ユーティリティ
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
exports.walkDirectory = walkDirectory;
exports.readFileLines = readFileLines;
exports.readFileContent = readFileContent;
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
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
/**
 * 指定ディレクトリを再帰的に走査してファイルパス一覧を返す
 */
function walkDirectory(rootPath, options = {}) {
    const excludeDirs = new Set([
        ...DEFAULT_EXCLUDE_DIRS,
        ...(options.excludeDirs ?? []),
    ]);
    const files = [];
    function walk(currentPath) {
        let entries;
        try {
            entries = fs.readdirSync(currentPath, { withFileTypes: true });
        }
        catch {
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
            if (!entry.isFile())
                continue;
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
function readFileLines(filePath) {
    try {
        const content = fs.readFileSync(filePath, "utf-8");
        return content.split("\n");
    }
    catch {
        return [];
    }
}
/**
 * ファイルを文字列として読み込む（失敗時はnull）
 */
function readFileContent(filePath) {
    try {
        return fs.readFileSync(filePath, "utf-8");
    }
    catch {
        return null;
    }
}
//# sourceMappingURL=fileWalker.js.map