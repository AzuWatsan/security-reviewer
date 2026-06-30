export interface WalkOptions {
    excludeDirs?: string[];
    extensions?: string[];
    includeEnvFiles?: boolean;
}
/**
 * 指定ディレクトリを再帰的に走査してファイルパス一覧を返す
 */
export declare function walkDirectory(rootPath: string, options?: WalkOptions): string[];
/**
 * ファイルを行配列として読み込む（失敗時は空配列）
 */
export declare function readFileLines(filePath: string): string[];
/**
 * ファイルを文字列として読み込む（失敗時はnull）
 */
export declare function readFileContent(filePath: string): string | null;
//# sourceMappingURL=fileWalker.d.ts.map