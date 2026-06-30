"use strict";
// =============================================================================
// runner.ts - 全スキャナー統括・レポート構築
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
exports.runAllScanners = runAllScanners;
const path = __importStar(require("path"));
const secretScanner_1 = require("./scanners/secretScanner");
const dangerousCodeScanner_1 = require("./scanners/dangerousCodeScanner");
const dependencyScanner_1 = require("./scanners/dependencyScanner");
const githubActionsScanner_1 = require("./scanners/githubActionsScanner");
const privacyScanner_1 = require("./scanners/privacyScanner");
const aiLeakageScanner_1 = require("./scanners/aiLeakageScanner");
const SCANNERS = [
    secretScanner_1.runSecretScanner,
    dangerousCodeScanner_1.runDangerousCodeScanner,
    dependencyScanner_1.runDependencyScanner,
    githubActionsScanner_1.runGithubActionsScanner,
    privacyScanner_1.runPrivacyScanner,
    aiLeakageScanner_1.runAiLeakageScanner,
];
/**
 * 全スキャナーを順に実行してレポートを生成する
 */
async function runAllScanners(options) {
    const targetPath = path.resolve(options.targetPath);
    const scannerResults = [];
    for (const scanner of SCANNERS) {
        try {
            const result = scanner(targetPath);
            scannerResults.push(result);
        }
        catch (err) {
            const errMsg = err instanceof Error ? err.message : String(err);
            // スキャナー自体のエラーはスキップして続行
            scannerResults.push({
                scannerName: scanner.name,
                findings: [],
                skipped: true,
                skipReason: `スキャナーエラー: ${errMsg}`,
            });
        }
    }
    // 全 Findings を統合
    const allFindings = scannerResults.flatMap((r) => r.findings);
    // サマリー集計
    const summary = {
        total: allFindings.length,
        high: allFindings.filter((f) => f.severity === "high").length,
        medium: allFindings.filter((f) => f.severity === "medium").length,
        low: allFindings.filter((f) => f.severity === "low").length,
        info: allFindings.filter((f) => f.severity === "info").length,
    };
    // severity の降順でソート
    const severityOrder = {
        high: 0,
        medium: 1,
        low: 2,
        info: 3,
    };
    allFindings.sort((a, b) => (severityOrder[a.severity] ?? 99) - (severityOrder[b.severity] ?? 99));
    return {
        generatedAt: new Date().toISOString(),
        targetPath,
        summary,
        scanners: scannerResults,
        findings: allFindings,
    };
}
//# sourceMappingURL=runner.js.map