"use strict";
// =============================================================================
// scanners/dependencyScanner.ts - 依存関係・npm audit スキャナー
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
exports.runDependencyScanner = runDependencyScanner;
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
const child_process_1 = require("child_process");
// 既知の危険なパッケージ（参考リスト）
const KNOWN_DANGEROUS_PACKAGES = {
    event_stream: {
        severity: "high",
        reason: "悪意あるコードが混入したことがあるパッケージです",
    },
    "node-ipc": {
        severity: "high",
        reason: "悪意あるコードが混入したことがあります（ロシアIPへのファイル削除）",
    },
    "ua-parser-js": {
        severity: "high",
        reason: "悪意あるコードが混入したことがあるパッケージです",
    },
    colors: {
        severity: "medium",
        reason: "メンテナによる意図的な破壊的変更が行われたことがあります",
    },
    faker: {
        severity: "medium",
        reason: "メンテナによる意図的な破壊的変更が行われたことがあります",
    },
};
// 危険なnpmスクリプトパターン
const DANGEROUS_SCRIPT_PATTERNS = [
    {
        pattern: /curl\s+.*\|\s*(?:sh|bash|zsh)/i,
        message: "package.json scripts に curl | sh パターンが含まれています",
        recommendation: "外部スクリプトのパイプ実行はサプライチェーン攻撃のリスクがあります。スクリプトを手動で確認してからローカルに保存して実行してください",
    },
    {
        pattern: /wget\s+.*\|\s*(?:sh|bash|zsh)/i,
        message: "package.json scripts に wget | sh パターンが含まれています",
        recommendation: "外部スクリプトのパイプ実行はサプライチェーン攻撃のリスクがあります",
    },
    {
        pattern: /rm\s+-rf\s+\/(?!\w)/,
        message: "package.json scripts に危険な rm -rf / パターンが含まれています",
        recommendation: "ルートディレクトリの削除コマンドは絶対に使用しないでください",
    },
    {
        pattern: /preinstall|postinstall/,
        message: "preinstall/postinstall スクリプトが存在します",
        recommendation: "インストール時に自動実行されるスクリプトの内容を慎重に確認してください",
    },
];
/**
 * package.json を解析
 */
function analyzePackageJson(pkgPath) {
    const findings = [];
    let pkg;
    try {
        const content = fs.readFileSync(pkgPath, "utf-8");
        pkg = JSON.parse(content);
    }
    catch {
        return [
            {
                severity: "low",
                category: "dependency",
                filePath: pkgPath,
                lineNumber: 0,
                message: "package.json の解析に失敗しました",
                recommendation: "package.json が有効なJSONであることを確認してください",
            },
        ];
    }
    // 既知危険パッケージチェック
    const allDeps = {
        ...pkg.dependencies,
        ...pkg.devDependencies,
    };
    for (const [depName, info] of Object.entries(KNOWN_DANGEROUS_PACKAGES)) {
        if (allDeps[depName]) {
            findings.push({
                severity: info.severity,
                category: "dependency",
                filePath: pkgPath,
                lineNumber: 0,
                message: `危険なパッケージが検出されました: ${depName}@${allDeps[depName]}`,
                recommendation: info.reason + " 代替パッケージへの移行を検討してください",
            });
        }
    }
    // wildcardバージョン (*) チェック
    for (const [depName, version] of Object.entries(allDeps)) {
        if (version === "*" || version === "latest") {
            findings.push({
                severity: "medium",
                category: "dependency",
                filePath: pkgPath,
                lineNumber: 0,
                message: `${depName} のバージョンが固定されていません: "${version}"`,
                recommendation: "具体的なバージョン（例: ^1.2.3）を指定してください。package-lock.jsonをコミットすることも推奨します",
            });
        }
    }
    // 危険なスクリプトチェック
    if (pkg.scripts) {
        for (const [scriptName, scriptCmd] of Object.entries(pkg.scripts)) {
            for (const check of DANGEROUS_SCRIPT_PATTERNS) {
                if (check.pattern.test(scriptCmd)) {
                    findings.push({
                        severity: "high",
                        category: "dependency",
                        filePath: pkgPath,
                        lineNumber: 0,
                        message: `${check.message} (scripts.${scriptName})`,
                        recommendation: check.recommendation,
                    });
                }
            }
        }
    }
    return findings;
}
/**
 * npm audit を実行して結果を取得
 */
function runNpmAudit(targetPath) {
    const pkgPath = path.join(targetPath, "package.json");
    const lockPath = path.join(targetPath, "package-lock.json");
    if (!fs.existsSync(lockPath)) {
        return {
            findings: [
                {
                    severity: "info",
                    category: "dependency",
                    filePath: pkgPath,
                    lineNumber: 0,
                    message: "package-lock.json が存在しないため npm audit をスキップしました",
                    recommendation: "npm install を実行して package-lock.json を生成し、npm audit を手動で実行してください",
                },
            ],
            skipped: true,
            skipReason: "package-lock.json が見つかりません",
        };
    }
    try {
        const output = (0, child_process_1.execSync)("npm audit --json", {
            cwd: targetPath,
            timeout: 30000,
            stdio: ["pipe", "pipe", "pipe"],
        }).toString();
        const auditResult = JSON.parse(output);
        const findings = [];
        if (auditResult.vulnerabilities) {
            for (const [pkgName, vuln] of Object.entries(auditResult.vulnerabilities)) {
                const severity = mapNpmSeverity(vuln.severity);
                // via の説明を組み立て
                const viaDescriptions = vuln.via
                    .map((v) => (typeof v === "string" ? v : v.title ?? "不明"))
                    .join(", ");
                findings.push({
                    severity,
                    category: "dependency",
                    filePath: pkgPath,
                    lineNumber: 0,
                    message: `npm audit: ${pkgName} に ${vuln.severity} の脆弱性 (${viaDescriptions})`,
                    recommendation: vuln.fixAvailable
                        ? `npm audit fix を実行して修正できます。または手動で ${pkgName} を安全なバージョンに更新してください`
                        : `${pkgName} の脆弱性に自動修正はありません。代替パッケージへの移行を検討してください`,
                });
            }
        }
        return { findings, skipped: false };
    }
    catch (err) {
        // npm auditがエラーコード1で終了した場合（脆弱性あり）も結果取得を試みる
        const errObj = err;
        if (err &&
            typeof err === "object" &&
            "stdout" in errObj &&
            errObj.stdout) {
            try {
                const stdout = errObj.stdout;
                const output = Buffer.isBuffer(stdout)
                    ? stdout.toString()
                    : typeof stdout === "string"
                        ? stdout
                        : "";
                const auditResult = JSON.parse(output);
                const findings = [];
                if (auditResult.vulnerabilities) {
                    for (const [pkgName, vuln] of Object.entries(auditResult.vulnerabilities)) {
                        const severity = mapNpmSeverity(vuln.severity);
                        findings.push({
                            severity,
                            category: "dependency",
                            filePath: pkgPath,
                            lineNumber: 0,
                            message: `npm audit: ${pkgName} に ${vuln.severity} の脆弱性`,
                            recommendation: vuln.fixAvailable
                                ? "npm audit fix を実行して修正できます"
                                : `${pkgName} を安全なバージョンに更新してください`,
                        });
                    }
                }
                return { findings, skipped: false };
            }
            catch {
                // パース失敗は警告として続行
            }
        }
        const errMsg = err instanceof Error ? err.message : "不明なエラー";
        return {
            findings: [
                {
                    severity: "info",
                    category: "dependency",
                    filePath: pkgPath,
                    lineNumber: 0,
                    message: `npm audit の実行をスキップしました: ${errMsg.slice(0, 100)}`,
                    recommendation: "npm がインストールされていない環境です。手動で npm audit を実行してください",
                },
            ],
            skipped: true,
            skipReason: errMsg,
        };
    }
}
/**
 * npm severity を内部 severity に変換
 */
function mapNpmSeverity(npmSeverity) {
    switch (npmSeverity.toLowerCase()) {
        case "critical":
        case "high":
            return "high";
        case "moderate":
            return "medium";
        case "low":
            return "low";
        default:
            return "info";
    }
}
/**
 * Dependency スキャナー本体
 */
function runDependencyScanner(targetPath) {
    const allFindings = [];
    const pkgPath = path.join(targetPath, "package.json");
    if (!fs.existsSync(pkgPath)) {
        return {
            scannerName: "Dependency Scanner",
            findings: [],
            skipped: true,
            skipReason: "package.json が見つかりません",
        };
    }
    // package.json 解析
    const pkgFindings = analyzePackageJson(pkgPath);
    allFindings.push(...pkgFindings);
    // npm audit 実行
    const auditResult = runNpmAudit(targetPath);
    allFindings.push(...auditResult.findings);
    return {
        scannerName: "Dependency Scanner",
        findings: allFindings,
        skipped: false,
    };
}
//# sourceMappingURL=dependencyScanner.js.map