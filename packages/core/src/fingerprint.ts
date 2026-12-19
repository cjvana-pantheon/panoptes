import { createHash } from 'node:crypto';

export interface FingerprintParts {
  source: string;
  ruleId: string;
  assetKey: string;
  anchor?: string;
}

/** Stable import identifier. Prefixing lengths keeps field boundaries unambiguous. */
export function fingerprint({ source, ruleId, assetKey, anchor = '' }: FingerprintParts): string {
  const digest = createHash('sha256');
  const size = Buffer.alloc(4);
  for (const value of [source, ruleId, assetKey, anchor]) {
    size.writeUInt32BE(Buffer.byteLength(value, 'utf8'));
    digest.update(size).update(value, 'utf8');
  }
  return digest.digest('hex');
}

/** Build a location identifier from an existing report excerpt, independent of line numbers. */
export function codeAnchor(path: string, snippet: string, occurrence = 0): string {
  if (occurrence < 0 || !Number.isSafeInteger(occurrence))
    throw new RangeError('Expected a non-negative occurrence index');
  const compact = snippet.trim().replace(/\s+/gu, ' ');
  const body = createHash('sha256').update(compact).digest('hex');
  return [path, body, occurrence].join('#');
}
