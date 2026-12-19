// The API and the audit trail use the same error vocabulary.
export const ERROR_STATUS = {
  unauthenticated: 401,
  forbidden: 403,
  invalid_input: 400,
  not_found: 404,
  conflict: 409,
  rate_limited: 429,
  internal: 500,
} as const;
export type ErrorCode = keyof typeof ERROR_STATUS;
export const ERROR_CODES = [
  'unauthenticated',
  'forbidden',
  'invalid_input',
  'not_found',
  'conflict',
  'rate_limited',
  'internal',
] as const satisfies readonly ErrorCode[];

export class PanoptesError extends Error {
  readonly status: number;
  declare readonly details?: unknown;

  constructor(
    readonly code: ErrorCode,
    message: string,
    details?: unknown
  ) {
    super(message);
    this.name = 'PanoptesError';
    this.status = ERROR_STATUS[code];
    if (details !== undefined) this.details = details;
  }
}
