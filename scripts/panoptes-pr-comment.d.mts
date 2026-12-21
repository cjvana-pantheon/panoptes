export const MAX_GITHUB_COMMENT_CHARS: number;

export interface PrCommentCliOptions {
  bodyFile: string;
  repo: string;
  prNumber: string;
  apiUrl: string;
}

export interface UpsertStickyPrCommentOptions {
  token: string;
  repo: string;
  prNumber: string | number;
  apiUrl?: string;
  body: string;
}

export interface UpsertStickyPrCommentResult {
  ok: boolean;
  action: 'created' | 'updated' | 'skipped';
  commentId?: number;
  status?: number;
  warning?: string;
}

export function prepareStickyCommentBody(rawBody: string): string;
export function parsePrCommentArgs(argv?: readonly string[]): PrCommentCliOptions;
export function upsertStickyPrComment(
  options: UpsertStickyPrCommentOptions,
  deps?: { fetch?: typeof fetch }
): Promise<UpsertStickyPrCommentResult>;
export function runPrCommentCli(
  argv?: readonly string[],
  io?: {
    stdout?: { write(chunk: string): unknown };
    env?: NodeJS.ProcessEnv;
    fetch?: typeof fetch;
  }
): Promise<number>;
