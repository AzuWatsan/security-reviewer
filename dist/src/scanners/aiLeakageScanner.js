"use strict";
// =============================================================================
// scanners/aiLeakageScanner.ts - AIサービスへの情報送信検出スキャナー
// =============================================================================
//
// 検出の考え方：
//   「危険」= AIのAPIキーが同じファイル/同じ変数スコープで使われている
//            + ユーザー入力・環境変数・設定値をそのままプロンプトに渡している
//
// 静的解析の限界上、「確実に送信している」ではなく「送信している可能性がある」
// という表現で報告する。False Positive を出しすぎないよう severity を調整。
// =============================================================================
Object.defineProperty(exports, "__esModule", { value: true });
exports.runAiLeakageScanner = runAiLeakageScanner;
const fileWalker_1 = require("../utils/fileWalker");
const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);
const AI_API_KEY_PATTERNS = [
    {
        pattern: /sk-[A-Za-z0-9]{32,}/,
        service: "OpenAI",
        envVar: "OPENAI_API_KEY",
    },
    {
        pattern: /sk-proj-[A-Za-z0-9\-_]{32,}/,
        service: "OpenAI (Project key)",
        envVar: "OPENAI_API_KEY",
    },
    {
        pattern: /sk-ant-api[A-Za-z0-9\-_]{20,}/,
        service: "Anthropic (Claude)",
        envVar: "ANTHROPIC_API_KEY",
    },
];
const AI_ENDPOINT_PATTERNS = [
    {
        pattern: /api\.openai\.com/,
        service: "OpenAI",
        endpoint: "api.openai.com",
    },
    {
        pattern: /api\.anthropic\.com/,
        service: "Anthropic (Claude)",
        endpoint: "api.anthropic.com",
    },
    {
        // Azure OpenAI
        pattern: /openai\.azure\.com/,
        service: "Azure OpenAI",
        endpoint: "openai.azure.com",
    },
];
// ────────────────────────────────────────────────────────────
// 3. 環境変数・設定値をプロンプトに渡している疑いのパターン
// ────────────────────────────────────────────────────────────
// 「process.env.XXX をテンプレートリテラルや文字列結合でプロンプトに埋め込む」
// という書き方を検出する。
const ENV_IN_PROMPT_PATTERNS = [
    {
        // テンプレートリテラル内に process.env
        pattern: /`[^`]*\$\{process\.env\.[^}]+\}[^`]*`/,
        message: "process.env の値がテンプレートリテラルに埋め込まれています",
        recommendation: "環境変数の値（APIキー・設定値など）をプロンプト文字列に直接展開しないでください。意図せずAIサービスに送信される可能性があります",
    },
    {
        // content / prompt / messages キーに process.env を含む
        pattern: /(?:content|prompt|messages)\s*[:=+]\s*[^;\n]*process\.env\.[A-Z_]+/,
        message: "プロンプト・content フィールドに process.env の値が混入している可能性があります",
        recommendation: "設定値や認証情報をAIへのプロンプトに含めないでください。送信内容をログに出力して確認することを推奨します",
    },
    {
        // req.body / req.query をそのままプロンプトに渡す
        pattern: /(?:content|prompt|messages)\s*[:=+]\s*[^;\n]*req\.(?:body|query|params)/,
        message: "HTTPリクエストの入力値をそのままAIプロンプトに渡している可能性があります",
        recommendation: "ユーザー入力をAIに渡す前にバリデーション・サニタイズを行ってください。個人情報や機密情報が含まれていないか確認してください",
    },
];
// ────────────────────────────────────────────────────────────
// ヘルパー：行番号付きで前後の文脈を取得（近接スコープ判定用）
// ────────────────────────────────────────────────────────────
/** 指定行を中心に ±range 行のウィンドウを返す */
function getWindow(lines, center, range = 30) {
    const start = Math.max(0, center - range);
    const end = Math.min(lines.length - 1, center + range);
    return lines.slice(start, end + 1).join("\n");
}
/** ウィンドウ内に AI エンドポイントが含まれるか */
function windowContainsAIEndpoint(window) {
    return AI_ENDPOINT_PATTERNS.some((ep) => ep.pattern.test(window));
}
/** ウィンドウ内に AIキー変数名が含まれるか */
function windowContainsAIKeyVar(window) {
    // openai / anthropic / claude / AI_API_KEY 等の変数名を広めにマッチ
    return /(?:openai|anthropic|claude|OPENAI|ANTHROPIC|AI_API_KEY|openaiClient|anthropicClient)/i.test(window);
}
// ────────────────────────────────────────────────────────────
// メインスキャン処理
// ────────────────────────────────────────────────────────────
function runAiLeakageScanner(targetPath) {
    const findings = [];
    const files = (0, fileWalker_1.walkDirectory)(targetPath);
    for (const filePath of files) {
        const ext = filePath.match(/\.[^.]+$/)?.[0]?.toLowerCase() ?? "";
        if (!CODE_EXTENSIONS.has(ext))
            continue;
        const lines = (0, fileWalker_1.readFileLines)(filePath);
        if (lines.length === 0)
            continue;
        // ── A. AIのAPIキーのハードコード ──────────────────────────
        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            for (const keyDef of AI_API_KEY_PATTERNS) {
                if (keyDef.pattern.test(line)) {
                    findings.push({
                        severity: "high",
                        category: "ai-leakage",
                        filePath,
                        lineNumber: i + 1,
                        message: `${keyDef.service} の APIキーがソースコードにハードコードされています`,
                        recommendation: `APIキーを環境変数（${keyDef.envVar}）で管理し、コードに直接書かないでください。既に共有・コミットされている場合はキーを再発行してください`,
                    });
                }
            }
        }
        // ── B. AI エンドポイント呼び出し ＋ 近接スコープ判定 ─────
        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            for (const ep of AI_ENDPOINT_PATTERNS) {
                if (!ep.pattern.test(line))
                    continue;
                const window = getWindow(lines, i, 40);
                // B-1. 近くに APIキーのハードコードがある
                const hasHardcodedKey = AI_API_KEY_PATTERNS.some((k) => k.pattern.test(window));
                if (hasHardcodedKey) {
                    findings.push({
                        severity: "high",
                        category: "ai-leakage",
                        filePath,
                        lineNumber: i + 1,
                        message: `${ep.service} への送信コードの近くに APIキーのハードコードが検出されました`,
                        recommendation: "APIキーを環境変数に移動し、送信内容に機密情報が含まれていないか確認してください",
                    });
                }
                // B-2. process.env をプロンプトに渡している
                const hasEnvInPrompt = /(?:content|prompt|messages|system)\s*[:=+][^;\n]*process\.env/.test(window);
                if (hasEnvInPrompt) {
                    findings.push({
                        severity: "high",
                        category: "ai-leakage",
                        filePath,
                        lineNumber: i + 1,
                        message: `${ep.service} へのリクエストに process.env の値が含まれている可能性があります`,
                        recommendation: "環境変数の値（APIキー・DB接続情報など）がプロンプトに混入していないか確認してください。送信前に content の内容をログ出力して検証することを推奨します",
                    });
                }
                // B-3. req.body / req.query をそのまま渡している
                const hasRawUserInput = /(?:content|prompt|messages)\s*[:=+][^;\n]*req\.(?:body|query|params)/.test(window);
                if (hasRawUserInput) {
                    findings.push({
                        severity: "medium",
                        category: "ai-leakage",
                        filePath,
                        lineNumber: i + 1,
                        message: `${ep.service} へのリクエストにユーザー入力（req.body/query）がそのまま渡されている可能性があります`,
                        recommendation: "ユーザーが送ったデータをAIにそのまま渡すと、個人情報・機密情報の漏洩やプロンプトインジェクションのリスクがあります。入力のバリデーションと、送信するフィールドの明示的な選択を行ってください",
                    });
                }
                // B-4. エンドポイント呼び出しがあるだけ（情報として記録）
                if (!hasHardcodedKey && !hasEnvInPrompt && !hasRawUserInput) {
                    findings.push({
                        severity: "info",
                        category: "ai-leakage",
                        filePath,
                        lineNumber: i + 1,
                        message: `${ep.service}（${ep.endpoint}）への通信が検出されました`,
                        recommendation: "送信しているデータに個人情報・社内機密情報・APIキー等が含まれていないか確認してください。利用規約上、機密データを外部AIサービスに送信することが許可されているかも確認してください",
                    });
                }
            }
        }
        // ── C. 環境変数をプロンプトに埋め込むパターン（単独） ────
        // （B で AI エンドポイントと近接している場合は B-2 で拾うため、
        //   ここでは AI 呼び出しの近くにいない場合を補足する）
        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            for (const ep of ENV_IN_PROMPT_PATTERNS) {
                if (!ep.pattern.test(line))
                    continue;
                const window = getWindow(lines, i, 40);
                // AI エンドポイントか AIクライアント変数が近くにある場合のみ報告
                if (windowContainsAIEndpoint(window) ||
                    windowContainsAIKeyVar(window)) {
                    findings.push({
                        severity: "medium",
                        category: "ai-leakage",
                        filePath,
                        lineNumber: i + 1,
                        message: ep.message,
                        recommendation: ep.recommendation,
                    });
                }
            }
        }
    }
    // 重複排除（同一ファイル・同一行・同一メッセージ）
    const deduped = findings.filter((f, idx, arr) => arr.findIndex((x) => x.filePath === f.filePath &&
        x.lineNumber === f.lineNumber &&
        x.message === f.message) === idx);
    return {
        scannerName: "AI Leakage Scanner",
        findings: deduped,
        skipped: false,
    };
}
//# sourceMappingURL=aiLeakageScanner.js.map