// What every engine's handler does first with the job it was handed.

import type { z } from 'zod';

/** A job's payload as the handler reads it: JSON text, checked against `schema`. */
export function readPayload<S extends z.ZodType>(text: string, schema: S): z.output<S> {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error('the job payload is not JSON');
  }
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new Error('the job payload does not name what this job needs');
  return parsed.data;
}
