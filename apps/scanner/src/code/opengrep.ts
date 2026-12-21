// opengrep 2.2.0 (LGPL-2.1), static analysis with the platform's rules in rules/opengrep. Flags and
// report format as `opengrep scan --help` of the pinned binary gives them:
// - --config <dir>: only the platform's rule files; a repository's .semgrep/ or .opengrep/ rules
//   are never named (and never written into the tree).
// - --no-rewrite-rule-ids: check_id is the rule's own id, not prefixed with the config path, so a
//   finding's rule (and fingerprint) is the same wherever the rules directory sits.
// - --disable-nosem: a `nosemgrep`, `nosem` or `noopengrep` comment in the scanned code hides
//   nothing; such comments are the scanned repository's to write.
// - --semgrepignore-filename: the ignore list the platform writes at the tree's root (the tree
//   holds no ignore file of the repository's own); --no-git-ignore: no .gitignore is consulted.
// - --json --output <file>: the report, read back with a size limit.
// opengrep 2.x sends no metrics and makes no version check; with a local rules directory it does
// not use the network.
// Exit codes (scan --help): 0 success, 1 findings reported as errors (with --error, not used), 3 a
// target file could not be parsed (the rest were scanned); 2, 4, 5, 7 and 8 are fatal.

import path from 'node:path';
import { z } from 'zod';
import { OPENGREP_IGNORE_FILE } from './tree.js';

/** The pinned engine's version, as `opengrep --version` prints it. */
export const OPENGREP_VERSION = '2.2.0';
export const OPENGREP_TIMEOUT_MS = 15 * 60_000;
/** Exit codes after which the report is read. */
export const OPENGREP_OK_CODES: ReadonlySet<number> = new Set([0, 1, 3]);

/** What the platform's ignore file lists: built output, dependencies, tests, and rulepacks. */
export const OPENGREP_IGNORE_LINES = [
  'node_modules/',
  'vendor/',
  'dist/',
  'build/',
  'test/',
  'tests/',
  'rules/opengrep/',
  'rules/semgrep/',
  'opengrep-rules/',
  'semgrep-rules/',
  'scripts/opengrep/rules/',
  '**/rule-cases/',
  '*.min.js',
];

export function opengrepArgs(options: { rulesDir: string; reportPath: string }): string[] {
  return [
    'scan',
    '--config',
    options.rulesDir,
    '--json',
    '--output',
    options.reportPath,
    '--no-rewrite-rule-ids',
    '--disable-nosem',
    '--semgrepignore-filename',
    OPENGREP_IGNORE_FILE,
    '--no-git-ignore',
    '--quiet',
    '--jobs',
    '2',
    '--timeout',
    '10',
    '--max-target-bytes',
    '2000000',
    '.',
  ];
}

const positionSchema = z.object({
  line: z.int().min(1),
  col: z.int().min(1),
  offset: z.int().min(0),
});

const resultSchema = z.object({
  check_id: z.string(),
  path: z.string(),
  start: positionSchema,
  end: positionSchema,
  extra: z.object({
    message: z.string().optional(),
    severity: z.string().optional(),
    metadata: z
      .object({
        cwe: z.unknown().optional(),
        remediation: z.unknown().optional(),
        mark_ids: z.unknown().optional(),
      })
      .loose()
      .optional(),
  }),
});

const reportSchema = z.object({
  version: z.string().optional(),
  results: z.array(z.unknown()),
  errors: z.array(z.unknown()).optional(),
});

export interface OpengrepHit {
  /** The platform rule's id (check_id), checked to be one of the platform's own. */
  rule: string;
  /** Relative to the tree's root, with `/` separators. */
  path: string;
  startLine: number;
  endLine: number;
  startOffset: number;
  endOffset: number;
  severity: 'high' | 'medium' | 'low';
  message: string;
  remediation: string | null;
  cwe: string | null;
  /**
   * Other rule ids a mark in the code may name for this rule (its metadata's mark_ids, the
   * platform's own list), such as the Aikido rule id a repository's marks already use.
   */
  markIds: string[];
}

export interface OpengrepReport {
  hits: OpengrepHit[];
  /** Results dropped because they did not have the expected shape. */
  malformed: number;
  /** Errors opengrep listed (a file it could not parse, a rule that timed out on a file). */
  errors: number;
  /** Errors opengrep listed without a valid target file path (global/rule/OOM/spans-only). */
  unscopedErrors: number;
  /**
   * The files those errors name. A finding in one of them is not closed on this report's word,
   * since the file was not wholly scanned.
   */
  errorPaths: Set<string>;
}

const RULE_ID = /^panoptes-[a-z0-9-]{1,80}$/;
const MARK_ID = /^[A-Za-z0-9_.:-]{1,100}$/;

function severityOf(text: string | undefined): OpengrepHit['severity'] {
  if (text === 'ERROR') return 'high';
  if (text === 'WARNING') return 'medium';
  return 'low';
}

/** A tree path as opengrep printed it, relative and normalised, or undefined when it is not one. */
function treePath(raw: string): string | undefined {
  const normal = path.posix.normalize(raw.replace(/^\.\//, ''));
  if (normal.startsWith('/') || normal.startsWith('../') || normal === '..' || normal === '.') {
    return undefined;
  }
  return normal;
}

/** Reads opengrep's JSON report into the hits the platform files. */
export function parseOpengrepReport(report: unknown): OpengrepReport {
  const parsed = reportSchema.safeParse(report);
  if (!parsed.success) throw new Error('the opengrep report does not have the expected shape');
  const hits: OpengrepHit[] = [];
  let malformed = 0;
  for (const raw of parsed.data.results) {
    const result = resultSchema.safeParse(raw);
    const file = result.success ? treePath(result.data.path) : undefined;
    if (!result.success || file === undefined || !RULE_ID.test(result.data.check_id)) {
      malformed += 1;
      continue;
    }
    const { data } = result;
    const remediation = data.extra.metadata?.remediation;
    const cwe = data.extra.metadata?.cwe;
    const markIds = z
      .array(z.string().regex(MARK_ID))
      .max(20)
      .safeParse(data.extra.metadata?.mark_ids);
    hits.push({
      rule: data.check_id,
      path: file,
      startLine: data.start.line,
      endLine: Math.max(data.start.line, data.end.line),
      startOffset: data.start.offset,
      endOffset: Math.max(data.start.offset, data.end.offset),
      severity: severityOf(data.extra.severity),
      message: (data.extra.message ?? data.check_id).trim(),
      remediation: typeof remediation === 'string' ? remediation.trim() : null,
      cwe: typeof cwe === 'string' && /^CWE-\d{1,5}$/.test(cwe) ? cwe : null,
      markIds: markIds.success ? markIds.data : [],
    });
  }
  const errorPaths = new Set<string>();
  let unscopedErrors = 0;
  for (const error of parsed.data.errors ?? []) {
    const named = z.object({ path: z.string() }).safeParse(error);
    const file = named.success ? treePath(named.data.path) : undefined;
    if (file !== undefined) errorPaths.add(file);
    else unscopedErrors += 1;
  }
  return { hits, malformed, errors: parsed.data.errors?.length ?? 0, unscopedErrors, errorPaths };
}
