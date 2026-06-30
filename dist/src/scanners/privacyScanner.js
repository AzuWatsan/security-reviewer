"use strict";
// =============================================================================
// scanners/privacyScanner.ts - プライバシー・個人情報キーワード検出スキャナー
// =============================================================================
Object.defineProperty(exports, "__esModule", { value: true });
exports.runPrivacyScanner = runPrivacyScanner;
const fileWalker_1 = require("../utils/fileWalker");
// スキャン対象拡張子
const TARGET_EXTENSIONS = new Set([
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
]);
// プライバシー・認証関連キーワードのルール
const PRIVACY_RULES = [
    // メールアドレスの取り扱い
    {
        pattern: /(?:email|e-mail|mail)\s*[:=]\s|['"]\s*email\s*['"]|email\s*[,)]/i,
        label: "email",
        severity: "low",
        recommendation: "メールアドレスの取り扱いにはプライバシーポリシーへの明記と適切な暗号化・アクセス制御が必要です",
    },
    // 電話番号
    {
        pattern: /(?:phone|telephone|tel|mobile|cellphone)\s*[:=]\s|['"]\s*(?:phone|tel)['"]/i,
        label: "phone",
        severity: "low",
        recommendation: "電話番号は個人情報です。収集・保存には法的根拠と適切な保護措置が必要です",
    },
    // 住所
    {
        pattern: /(?:address|addr|住所|address1|address2|street|postal)\s*[:=]\s|['"]\s*address['"]/i,
        label: "address",
        severity: "low",
        recommendation: "住所情報は個人情報です。必要最小限の収集に留め、適切に保護してください",
    },
    // ユーザーID
    {
        pattern: /(?:user_?id|userId|uid)\s*[:=]\s|['"]\s*user_?id['"]/i,
        label: "user_id",
        severity: "info",
        recommendation: "ユーザーIDは個人を識別できる情報です。外部への漏洩がないか確認してください",
    },
    // Cookie操作
    {
        pattern: /document\.cookie|cookies?\s*\[|setCookie|getCookie|js-cookie|cookie-parser/i,
        label: "cookie",
        severity: "medium",
        recommendation: "Cookie操作が検出されました。認証Cookieには Secure, HttpOnly, SameSite 属性を設定してください",
    },
    // Authorization ヘッダー
    {
        pattern: /['"]\s*[Aa]uthorization\s*['"]|headers\[.authorization.\]|Authorization:\s/i,
        label: "authorization",
        severity: "medium",
        recommendation: "Authorizationヘッダーの取り扱いを確認してください。トークンがログに出力されていないか確認してください",
    },
    // 氏名
    {
        pattern: /(?:full_?name|fullName|first_?name|last_?name|氏名|名前)\s*[:=]\s|['"]\s*(?:full_?name|first_?name|last_?name)['"]/i,
        label: "name (PII)",
        severity: "low",
        recommendation: "氏名は個人情報です。不要な保存・送信を避け、表示時はサニタイズしてください",
    },
    // 生年月日
    {
        pattern: /(?:birthday|birth_date|birthdate|date_of_birth|dob|生年月日)\s*[:=]\s|['"]\s*(?:birthday|birth_?date|dob)['"]/i,
        label: "birthday/date_of_birth",
        severity: "low",
        recommendation: "生年月日は個人情報です。収集する場合はプライバシーポリシーへの記載と保護が必要です",
    },
    // パスワード（フロントエンドでの操作）
    {
        pattern: /password\s*[:=]\s(?!['"][\s]*['"])|['"]\s*password\s*['"]\s*[,:)]/i,
        label: "password",
        severity: "medium",
        recommendation: "パスワードの取り扱いを確認してください。フロントエンドでのハッシュ化は不十分です。サーバーサイドでのbcrypt等による適切なハッシュ化が必要です",
    },
    // SSN・マイナンバー類似
    {
        pattern: /(?:ssn|social_?security|my_?number|マイナンバー|個人番号)\s*[:=]\s/i,
        label: "SSN/個人番号",
        severity: "medium",
        recommendation: "社会保障番号・個人番号などの政府発行IDは厳重な保護が必要です。収集が本当に必要か再検討してください",
    },
    // クレジットカード番号
    {
        pattern: /(?:card_?number|credit_?card|creditcard|pan)\s*[:=]\s/i,
        label: "credit_card",
        severity: "medium",
        recommendation: "クレジットカード情報の直接処理はPCI DSSへの準拠が必要です。StripeやPayPalなどのサードパーティ決済サービスを使用してください",
    },
    // ログへの個人情報出力疑い
    {
        pattern: /console\.\w+\s*\([^)]*(?:email|password|token|secret|phone|address)[^)]*\)/i,
        label: "PII in console log",
        severity: "medium",
        recommendation: "個人情報・認証情報をコンソールログに出力しないでください。本番環境でのログには機密情報を含めないよう注意してください",
    },
];
/**
 * Privacy スキャナー本体
 */
function runPrivacyScanner(targetPath) {
    const allFindings = [];
    const files = (0, fileWalker_1.walkDirectory)(targetPath);
    for (const filePath of files) {
        const ext = filePath.match(/\.[^.]+$/)?.[0]?.toLowerCase() ?? "";
        if (!TARGET_EXTENSIONS.has(ext))
            continue;
        const lines = (0, fileWalker_1.readFileLines)(filePath);
        if (lines.length === 0)
            continue;
        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            const lineNumber = i + 1;
            // コメント行はスキップ（// or * で始まる行）
            const trimmed = line.trimStart();
            if (trimmed.startsWith("//") || trimmed.startsWith("*"))
                continue;
            for (const rule of PRIVACY_RULES) {
                if (rule.pattern.test(line)) {
                    allFindings.push({
                        severity: rule.severity,
                        category: "privacy",
                        filePath,
                        lineNumber,
                        message: `個人情報・認証関連キーワードが検出されました: ${rule.label}`,
                        recommendation: rule.recommendation,
                    });
                    break; // 1行に複数マッチしても最初のものだけ報告
                }
            }
        }
    }
    return {
        scannerName: "Privacy Keyword Scanner",
        findings: allFindings,
        skipped: false,
    };
}
//# sourceMappingURL=privacyScanner.js.map