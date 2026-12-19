// Safe fixed-format error tagging for worker logs: extracts only a validated error class name
// and optional 5-character PostgreSQL SQLSTATE. Never reads or echoes error.message, URLs,
// database statements, or credentials.

export function errorClassOf(error: unknown): string {
  try {
    if (error instanceof Error && /^[A-Za-z][A-Za-z0-9]{0,60}$/.test(error.name)) return error.name;
  } catch {
    // A throwing name getter falls back to the fixed word.
  }
  return 'Unknown';
}

export function sqlstateOf(error: unknown): string | null {
  try {
    if (typeof error !== 'object' || error === null || !('code' in error)) return null;
    const code: unknown = error.code;
    return typeof code === 'string' && /^[0-9A-Z]{5}$/.test(code) ? code : null;
  } catch {
    return null;
  }
}

export function safeErrorTag(error: unknown): string {
  const cls = errorClassOf(error);
  const state = sqlstateOf(error);
  return state === null ? cls : `${cls}/${state}`;
}
