export function verifyButtonmashResult(
  result: unknown,
  exitCode: string | number | undefined
): void;
export function formatButtonmashSummary(
  result: unknown,
  status?: 'pass' | 'fail',
  errorMessage?: string | null
): string;
