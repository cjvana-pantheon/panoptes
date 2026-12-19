// gitleaks 8.30.1 (MIT), secrets in the fetched tree (`gitleaks dir`, the files as they are, not the
// history). Flags as `gitleaks dir --help` of the pinned binary gives them:
// - no --config, and the environment the engine runs with sets neither GITLEAKS_CONFIG nor
//   GITLEAKS_CONFIG_TOML, and the tree holds no .gitleaks.toml (tree.ts leaves it out), so the
//   built-in default rules apply, never ones the scanned repository wrote;
// - --gitleaks-ignore-path <an empty directory of the scan's own>, so no .gitleaksignore is read;
// - --ignore-gitleaks-allow: a `gitleaks:allow` comment in the scanned code hides nothing;
// - --exit-code 0: a scan that finds leaks exits 0 like a clean one, so any other code is an error
//   (gitleaks exits 1 for an error);
// - --report-format json --report-path <file>; --no-banner, --no-color, --log-level error.
// The report holds each secret in full (Secret, Match). parseGitleaksReport keeps the rule, the
// file, the lines and a redacted form (the first characters and the length) and nothing else; the
// report file is removed with the scan's scratch directory.

import path from 'node:path';
import { z } from 'zod';
import { type PublicKind, type SecretFormat, secretFormat, valueDigest } from './secrets.js';

/** The pinned engine's version, as `gitleaks version` prints it. */
export const GITLEAKS_VERSION = '8.30.1';
export const GITLEAKS_TIMEOUT_MS = 10 * 60_000;

export function gitleaksArgs(options: {
  treeDir: string;
  reportPath: string;
  ignoreDir: string;
}): string[] {
  return [
    'dir',
    options.treeDir,
    '--gitleaks-ignore-path',
    options.ignoreDir,
    '--ignore-gitleaks-allow',
    '--no-banner',
    '--no-color',
    '--log-level',
    'error',
    '--max-target-megabytes',
    '2',
    '--report-format',
    'json',
    '--report-path',
    options.reportPath,
    '--exit-code',
    '0',
  ];
}

const leakSchema = z.object({
  RuleID: z.string(),
  Description: z.string().optional(),
  StartLine: z.int().min(0),
  EndLine: z.int().min(0),
  StartColumn: z.int().min(0).optional(),
  File: z.string(),
  Match: z.string().optional(),
  Secret: z.string(),
  Entropy: z.number().optional(),
});

export interface SecretHit {
  /** gitleaks' rule id, such as `generic-api-key`. */
  rule: string;
  description: string | null;
  /** Relative to the tree's root, with `/` separators. */
  path: string;
  startLine: number;
  endLine: number;
  /** The secret's first characters (at most 4, and at most a quarter of it). */
  prefix: string;
  /** The secret's length in characters. */
  length: number;
  entropy: number | null;
  /** What the secret's own prefix says it is (secrets.ts), read before the secret is dropped. */
  format: SecretFormat | null;
  /** The kind of the public list's entry the secret's SHA-256 matched, or null for none. */
  publicKind: PublicKind | null;
  /** The upper-case name the secret is assigned to on its line (assignedName), or null. */
  variable: string | null;
}

/** The redacted form of a secret: at most its first 4 characters, never more than a quarter. */
export function redactedPrefix(secret: string): string {
  return [...secret].slice(0, Math.min(4, Math.floor([...secret].length / 4))).join('');
}

const RULE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

/**
 * Reads gitleaks' JSON report into hits that hold no secret. `treeDir` is the directory gitleaks
 * was pointed at; its File values are under it. A leak of another shape, outside the tree or with
 * a rule id that is not a plain identifier is counted as malformed and dropped. `publicValues`
 * maps the SHA-256 digests of values the platform knows to their kind; a hit's secret is hashed
 * and compared, and only the kind it matched is kept.
 */
export function parseGitleaksReport(
  report: unknown,
  treeDir: string,
  publicValues: ReadonlyMap<string, PublicKind> = new Map()
): { hits: SecretHit[]; malformed: number } {
  if (!Array.isArray(report)) throw new Error('the gitleaks report is not a list');
  const root = path.posix.normalize(treeDir.replace(/\/+$/, ''));
  const hits: SecretHit[] = [];
  let malformed = 0;
  for (const raw of report) {
    const leak = leakSchema.safeParse(raw);
    if (!leak.success) {
      malformed += 1;
      continue;
    }
    const file = path.posix.normalize(leak.data.File);
    const relative = file.startsWith(`${root}/`) ? file.slice(root.length + 1) : undefined;
    if (relative === undefined || relative.startsWith('../') || !RULE_ID.test(leak.data.RuleID)) {
      malformed += 1;
      continue;
    }
    hits.push({
      rule: leak.data.RuleID,
      description: leak.data.Description?.trim() ?? null,
      path: relative,
      startLine: leak.data.StartLine,
      endLine: Math.max(leak.data.StartLine, leak.data.EndLine),
      prefix: redactedPrefix(leak.data.Secret),
      length: [...leak.data.Secret].length,
      entropy: leak.data.Entropy === undefined ? null : Math.round(leak.data.Entropy * 100) / 100,
      format: secretFormat(leak.data.Secret),
      publicKind:
        publicValues.size === 0 ? null : (publicValues.get(valueDigest(leak.data.Secret)) ?? null),
      variable: assignedName(leak.data.Match, leak.data.Secret),
    });
  }
  return { hits, malformed };
}

/**
 * The upper-case name (with an underscore, as `NETLIFY_AUTH_TOKEN`) that the matched text assigns
 * the secret to, or null. Only the text before the secret is read, and the name must end it
 * (`NAME=`, `NAME: `, `"NAME": "`) after a start, a space or a quote: an upper-case run inside a
 * URL or a value is never taken. The graph matches it against the secrets workflows name.
 */
export function assignedName(match: string | undefined, secret: string): string | null {
  if (match === undefined || secret === '') return null;
  const at = match.indexOf(secret);
  if (at < 0) return null;
  const before = match.slice(0, at);
  const found = /(?:^|[\s"'{(,])([A-Z][A-Z0-9]*_[A-Z0-9_]+)["']?\s*[:=]\s*["']?$/.exec(before);
  return found?.[1] ?? null;
}
