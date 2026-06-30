"use strict";
// =============================================================================
// scanners/dangerousCodeScanner.ts - 危険コードパターン検出スキャナー
// =============================================================================
Object.defineProperty(exports, "__esModule", { value: true });
exports.runDangerousCodeScanner = runDangerousCodeScanner;
const fileWalker_1 = require("../utils/fileWalker");
const patternMatcher_1 = require("../utils/patternMatcher");
// コードファイル対象拡張子
const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);
// 危険コードパターンルール
const DANGEROUS_CODE_RULES = [
    // eval()
    {
        pattern: /(?<![.\w])eval\s*\(/,
        severity: "high",
        message: "eval() の使用が検出されました",
        recommendation: "eval()はXSSや任意コード実行の危険があります。JSON.parse()、Function コンストラクタの代替手段、またはAST解析ライブラリの使用を検討してください",
    },
    // new Function()
    {
        pattern: /new\s+Function\s*\(/,
        severity: "high",
        message: "new Function() の使用が検出されました",
        recommendation: "new Function()はeval()と同様の危険があります。静的なコードとして記述するか、安全なサンドボックス環境を使用してください",
    },
    // dangerouslySetInnerHTML (React)
    {
        pattern: /dangerouslySetInnerHTML\s*=/,
        severity: "high",
        message: "dangerouslySetInnerHTML の使用が検出されました",
        recommendation: "XSSの危険があります。DOMPurifyなどのサニタイズライブラリを使用するか、安全なReactコンポーネントに書き換えてください",
    },
    // innerHTML
    {
        pattern: /\.innerHTML\s*=/,
        severity: "high",
        message: "innerHTML への代入が検出されました",
        recommendation: "XSSの危険があります。textContentを使用するか、DOMPurifyでサニタイズしてからinnerHTMLに代入してください",
    },
    // outerHTML
    {
        pattern: /\.outerHTML\s*=/,
        severity: "high",
        message: "outerHTML への代入が検出されました",
        recommendation: "XSSの危険があります。DOMPurifyでサニタイズするか、安全なDOM操作メソッドを使用してください",
    },
    // document.write
    {
        pattern: /document\.write\s*\(/,
        severity: "high",
        message: "document.write() の使用が検出されました",
        recommendation: "XSSおよびパフォーマンス問題の原因になります。DOM操作メソッド（createElement等）を使用してください",
    },
    // insertAdjacentHTML
    {
        pattern: /\.insertAdjacentHTML\s*\(/,
        severity: "medium",
        message: "insertAdjacentHTML() の使用が検出されました",
        recommendation: "XSSの危険があります。第二引数に動的データを含む場合はDOMPurifyでサニタイズしてください",
    },
    // localStorage/sessionStorage へのtokenやsecret保存疑い
    {
        pattern: /(?:localStorage|sessionStorage)\.setItem\s*\(\s*['"][^'"]*(?:token|secret|password|auth|key|jwt|credential)[^'"]*['"]/i,
        severity: "high",
        message: "localStorage/sessionStorage に認証情報を保存している可能性があります",
        recommendation: "トークン・認証情報のLocalStorage保存はXSSで盗取されます。httpOnly Cookieまたはサーバーサイドセッション管理に切り替えてください",
    },
    // localStorage/sessionStorage 一般的なトークン保存
    {
        pattern: /(?:localStorage|sessionStorage)\s*\[\s*['"][^'"]*(?:token|secret|password|auth|key|jwt)[^'"]*['"]\s*\]\s*=/i,
        severity: "high",
        message: "localStorage/sessionStorage に認証情報を保存している可能性があります（ブラケット記法）",
        recommendation: "httpOnly Cookieまたはサーバーサイドセッション管理に切り替えてください",
    },
    // setTimeout/setInterval with string argument
    {
        pattern: /(?:setTimeout|setInterval)\s*\(\s*['"`]/,
        severity: "medium",
        message: "setTimeout/setInterval に文字列引数が渡されています（eval相当）",
        recommendation: "文字列の代わりにアロー関数または関数参照を使用してください: setTimeout(() => { ... }, delay)",
    },
    // postMessage without origin check (receiving side)
    {
        pattern: /addEventListener\s*\(\s*['"]message['"]\s*,/,
        severity: "low",
        message: "message イベントリスナーが検出されました",
        recommendation: "event.originを検証してください。信頼できるオリジンからのメッセージのみを処理するようにしてください",
    },
    // prototype pollution
    {
        pattern: /\.__proto__\s*=/,
        severity: "high",
        message: "__proto__ への代入が検出されました（Prototype Pollution の危険）",
        recommendation: "Object.create(null)を使用するか、オブジェクトのマージにはObject.assign()またはスプレッド構文を使用してください",
    },
];
/**
 * Dangerous Code スキャナー本体
 */
function runDangerousCodeScanner(targetPath) {
    const allFindings = [];
    const files = (0, fileWalker_1.walkDirectory)(targetPath);
    for (const filePath of files) {
        const ext = filePath.match(/\.[^.]+$/)?.[0]?.toLowerCase() ?? "";
        if (!CODE_EXTENSIONS.has(ext))
            continue;
        const lines = (0, fileWalker_1.readFileLines)(filePath);
        if (lines.length === 0)
            continue;
        const findings = (0, patternMatcher_1.matchPatterns)(lines, filePath, "dangerous-code", DANGEROUS_CODE_RULES);
        allFindings.push(...findings);
    }
    return {
        scannerName: "Dangerous Code Scanner",
        findings: allFindings,
        skipped: false,
    };
}
//# sourceMappingURL=dangerousCodeScanner.js.map