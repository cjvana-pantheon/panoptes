// Turns the validator's issues for a refused capability input into text a caller can act on. The
// text is built from the capability's own input schema, which the caller can already read. A
// submitted value, an unknown field name, a record key and a validator message never reach it.
import { type Capability, INPUT_REFUSAL_MESSAGE } from '@panoptes/capabilities';
import { PanoptesError } from '@panoptes/core';
import type { z } from 'zod';
import { PublicError, inputJsonSchema } from './request.js';

type Schema = z.core.JSONSchema.BaseSchema;
type Issue = z.core.$ZodIssue;

const MAX_PROBLEMS = 3;
// The request body sets the number of issues, and each one described blocks the event loop.
const MAX_ISSUES = 100;
const MAX_VALUES_LENGTH = 160;

const isSchema = (value: unknown): value is Schema => typeof value === 'object' && value !== null;
const count = (n: number, unit: string) => `${n} ${unit}${n === 1 ? '' : 's'}`;

/** The schema itself, or each alternative it allows. */
function alternatives(schema: Schema): Schema[] {
  const nested = [...(schema.anyOf ?? []), ...(schema.oneOf ?? []), ...(schema.allOf ?? [])];
  return nested.length ? nested.filter(isSchema).flatMap(alternatives) : [schema];
}

/**
 * Follows an issue's path through the schema. The label holds only declared property names and array
 * positions. It stops at anything else, such as a record key, and then `schemas` is undefined.
 */
function locate(root: Schema, path: readonly PropertyKey[]) {
  let label = '';
  let schemas = alternatives(root);
  for (const segment of path) {
    const next = schemas.flatMap((schema): unknown[] => {
      if (typeof segment === 'number') return [schema.items].flat();
      return typeof segment === 'string' && Object.hasOwn(schema.properties ?? {}, segment)
        ? [schema.properties?.[segment]]
        : [];
    });
    schemas = next.filter(isSchema).flatMap(alternatives);
    if (!schemas.length) return { label, schemas: undefined };
    label += typeof segment === 'number' ? `[${segment}]` : (label && '.') + String(segment);
  }
  return { label, schemas };
}

const TYPES: Readonly<Record<string, string>> = {
  string: 'a string',
  number: 'a number',
  integer: 'a whole number',
  boolean: 'true or false',
  array: 'an array',
  object: 'an object',
  null: 'null',
};

function accepted(schemas: readonly Schema[]): string {
  const values = new Set<string>();
  const types = new Set<string>();
  for (const schema of schemas) {
    const listed = schema.enum ?? (schema.const === undefined ? [] : [schema.const]);
    for (const value of listed) values.add(String(value));
    const type = listed.length ? undefined : TYPES[String(schema.type)];
    if (type) types.add(type);
  }
  const shown: string[] = [];
  for (const value of values) {
    if ([...shown, value].join(', ').length > MAX_VALUES_LENGTH) break;
    shown.push(value);
  }
  const more = values.size - shown.length;
  const list = shown.join(', ') + (more ? ` and ${more} more` : '');
  const parts = [...(shown.length ? [(values.size > 1 ? 'one of ' : '') + list] : []), ...types];
  return parts.length ? 'expected ' + parts.join(', or ') : 'not valid';
}

const FORMATS: Readonly<Record<string, string>> = {
  guid: 'a UUID',
  uuid: 'a UUID',
  email: 'an email address',
  url: 'a URL',
  date: 'a date',
  datetime: 'an ISO 8601 date and time',
};

const UNITS = new Map([
  ['string', 'character'],
  ['array', 'item'],
  ['number', ''],
  ['int', ''],
]);

function limit(issue: Extract<Issue, { code: 'too_small' | 'too_big' }>): string {
  const small = issue.code === 'too_small';
  const bound = small ? issue.minimum : issue.maximum;
  const unit = UNITS.get(issue.origin);
  if (typeof bound !== 'number' || unit === undefined) return 'out of range';
  const relation = issue.exact
    ? 'exactly'
    : issue.inclusive === false
      ? small
        ? 'more than'
        : 'less than'
      : small
        ? 'at least'
        : 'at most';
  return `expected ${relation} ${unit ? count(bound, unit) : bound}`;
}

function reason(issue: Issue, schemas: readonly Schema[]): string {
  switch (issue.code) {
    case 'invalid_type':
    case 'invalid_value':
    case 'invalid_union':
      return accepted(schemas);
    case 'too_small':
    case 'too_big':
      return limit(issue);
    case 'invalid_format': {
      const format = Object.hasOwn(FORMATS, issue.format) ? FORMATS[issue.format] : undefined;
      return format ? 'expected ' + format : 'not in the accepted format';
    }
    default:
      return 'not valid';
  }
}

/**
 * Replaces a union issue with the issues of the alternative the caller most likely meant: one whose
 * type matched, with the fewest problems. The union itself stays when no alternative fits.
 */
function* resolveUnion(issue: Issue, parent: readonly PropertyKey[] = []): Generator<Issue> {
  const path = [...parent, ...issue.path];
  if (issue.code !== 'invalid_union') {
    yield { ...issue, path };
    return;
  }
  const [closest] = issue.errors
    .filter(
      (branch) =>
        branch.length > 0 &&
        !branch.some(
          ({ code, path: at }) =>
            at.length === 0 && ['invalid_type', 'invalid_value', 'invalid_union'].includes(code)
        )
    )
    .sort((a, b) => a.length - b.length);
  if (closest) for (const item of closest) yield* resolveUnion(item, path);
  else yield { ...issue, path };
}

function* resolveIssues(issues: readonly Issue[]): Generator<Issue> {
  for (const issue of issues) yield* resolveUnion(issue);
}

function describe(root: Schema, issue: Issue): string {
  const { label, schemas } = locate(root, issue.path);
  if (!schemas) return label ? `${label} (an entry is not valid)` : 'a field is not valid';
  if (issue.code === 'unrecognized_keys')
    return 'an unsupported field' + (label ? ` in ${label}` : '');
  if (!label) return 'the fields do not fit together';
  return `${label} (${reason(issue, schemas)})`;
}

/**
 * The error to report for a capability call. A refused input names up to three fields and what each
 * accepts. Any other error, including a rule a handler checks itself, is returned unchanged.
 */
export function inputError(
  error: unknown,
  entry: Capability<unknown, unknown> | undefined
): unknown {
  if (
    !entry ||
    !(error instanceof PanoptesError) ||
    error.code !== 'invalid_input' ||
    error.message !== INPUT_REFUSAL_MESSAGE ||
    !Array.isArray(error.details)
  )
    return error;
  const root = inputJsonSchema(entry);
  const problems = new Set<string>();
  let read = 0;
  for (const issue of resolveIssues(error.details as Issue[])) {
    if (++read > MAX_ISSUES) break;
    problems.add(describe(root, issue));
  }
  if (!problems.size) return error;
  const shown = [...problems].slice(0, MAX_PROBLEMS);
  if (read > MAX_ISSUES) shown.push('and more');
  else if (problems.size > shown.length) shown.push(`and ${problems.size - shown.length} more`);
  return new PublicError('invalid_input', `Check the supplied fields: ${shown.join('; ')}.`);
}
