// Recursive sanitizer for untrusted repository, HTTP and provider JSON values
// before storing them in PostgreSQL jsonb columns or passing them to
// fileFinding (which enforces NUL/surrogate-free text and a 100 KB JSON cap).

import { cutText } from '../close.js';

export interface SanitizeLimits {
  maxString?: number;
  maxArray?: number;
  maxKeys?: number;
  maxDepth?: number;
}

const DEFAULT_MAX_STRING = 500;
const DEFAULT_MAX_ARRAY = 50;
const DEFAULT_MAX_KEYS = 50;
const DEFAULT_MAX_DEPTH = 6;

export function sanitizeJsonValue(value: unknown, limits: SanitizeLimits = {}, depth = 0): unknown {
  const maxString = limits.maxString ?? DEFAULT_MAX_STRING;
  const maxArray = limits.maxArray ?? DEFAULT_MAX_ARRAY;
  const maxKeys = limits.maxKeys ?? DEFAULT_MAX_KEYS;
  const maxDepth = limits.maxDepth ?? DEFAULT_MAX_DEPTH;

  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'string') return cutText(value, maxString);
  if (depth >= maxDepth) return '[truncated]';

  if (Array.isArray(value)) {
    return value.slice(0, maxArray).map((item) => sanitizeJsonValue(item, limits, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    let count = 0;
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (count >= maxKeys) break;
      const safeKey = cutText(k, 120);
      if (
        safeKey === '' ||
        safeKey === '__proto__' ||
        safeKey === 'constructor' ||
        safeKey === 'prototype'
      ) {
        continue;
      }
      out[safeKey] = sanitizeJsonValue(v, limits, depth + 1);
      count += 1;
    }
    return out;
  }
  return null;
}

export function sanitizeJsonObject(
  value: Record<string, unknown>,
  limits: SanitizeLimits = {}
): Record<string, unknown> {
  const sanitized = sanitizeJsonValue(value, limits, 0);
  return typeof sanitized === 'object' && sanitized !== null && !Array.isArray(sanitized)
    ? (sanitized as Record<string, unknown>)
    : {};
}

export function sanitizeJsonArray(
  value: readonly unknown[],
  limits: SanitizeLimits = {}
): unknown[] {
  const sanitized = sanitizeJsonValue([...value], limits, 0);
  return Array.isArray(sanitized) ? sanitized : [];
}

/** Bounds a prefixed asset key (`site:...` or `edge:...`) to PostgreSQL's 300-char identifier limit. */
export function boundedAssetKey(prefix: 'site' | 'edge', raw: string): string {
  const safe = cutText(raw, 290).replace(/[^A-Za-z0-9._:/@+#~=-]/g, '-');
  const trimmed = safe === '' ? 'unknown' : safe;
  return `${prefix}:${trimmed.slice(0, 300 - prefix.length - 1)}`;
}
