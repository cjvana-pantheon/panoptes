// Both the local CLI and the API use this pure projection. Ignore annotations, snippets,
// invocation arguments, evidence and external references. No file path here is opened.
import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
  PanoptesError,
  REPORT_BYTES,
  reportLabel as label,
  readReportContainer,
  type openGrepReport,
  openGrepSeverity,
  type ReportInput,
  SEVERITIES,
  untrusted,
  type IntakeFormat,
  type Severity,
  type UntrustedText,
} from '@panoptes/core';
import { parseExtendedReportDocument } from './intake-parsers-v2.js';

export { reportInput, REPORT_BYTES, type ReportInput } from '@panoptes/core';
const MAX_ISSUES = 500;
const MAX_PARTS = 4000;
type Issue = {
  kind: 'issue';
  key: string;
  name: UntrustedText;
  rule: string;
  path: UntrustedText;
  line: number | null;
  severity: Severity;
};
type Part = {
  kind: 'package' | 'container_image';
  key: string;
  name: UntrustedText;
  path: null;
  line: null;
  severity: null;
};
export type ReportItem = Issue | Part;
type Batch = { format: IntakeFormat; channel: string; rows: ReportItem[]; skipped: number };

function invalid(message: string): never {
  throw new PanoptesError('invalid_input', message, [{ path: ['report'], message }]);
}

function take<T>(schema: z.ZodType<T>, raw: unknown, message: string): T {
  const parsed = schema.safeParse(raw);
  return parsed.success ? parsed.data : invalid(message);
}

export function reportKey(fields: readonly unknown[]): string {
  return createHash('sha256').update(JSON.stringify(fields)).digest('hex');
}

const ruleId = z.string().regex(/^[A-Za-z0-9_@:+#./~-]{1,180}$/);
const relativePath = z.string().max(700).min(1);
const position = z.int().positive().max(2147483647);
const stableId = z.string().min(1).max(256);

function localPath(workspace: string, raw: string, asUri: boolean): UntrustedText {
  let path = raw;
  if (asUri) {
    try {
      path = decodeURIComponent(raw);
    } catch {
      invalid('A file URI has invalid encoding.');
    }
  }
  if (path.startsWith('./')) path = path.slice(2);
  if (
    !path.isWellFormed() ||
    /[\p{Cc}\p{Cf}<>%?#:\\]/u.test(path) ||
    path.split('/').some((s) => s.trim() === '' || s === '.' || s === '..')
  ) {
    invalid('Use workspace-relative file paths without URLs, query strings or parent folders.');
  }
  const full = workspace === '.' ? path : workspace + '/' + path;
  if (full.length > 1000)
    invalid('Combined workspace and file paths must fit in 1,000 characters.');
  return untrusted(full);
}

function issue(
  producer: string,
  rule: string,
  path: UntrustedText,
  line: number | null,
  severity: Severity,
  stable: string | undefined,
  column = 1
): Issue {
  const identity = stable ? ['reported', stable] : ['position', line, column];
  return {
    kind: 'issue',
    key: reportKey([producer, rule, path.text, identity]),
    name: untrusted(producer + ' / ' + rule),
    rule: 'ci:' + rule,
    path,
    line,
    severity,
  };
}

function readIssues(doc: unknown, workspace: string): Batch {
  const data = take(
    z.strictObject({
      format: z.literal('issues-v1'),
      tool: label,
      issues: z.array(z.unknown()).max(MAX_ISSUES),
    }),
    doc,
    'Expected issues-v1 with a tool name and at most 500 issues.'
  );
  const shape = z.strictObject({
    rule: ruleId,
    path: relativePath,
    line: position,
    severity: z.enum(SEVERITIES),
    fingerprint: stableId.optional(),
  });
  const rows = data.issues.map((item, i) => {
    const r = take(
      shape,
      item,
      'Check the rule, path, line and severity of issue ' + (i + 1) + '.'
    );
    return issue(
      data.tool,
      r.rule,
      localPath(workspace, r.path, false),
      r.line,
      r.severity,
      r.fingerprint
    );
  });
  return { format: 'issues', channel: data.tool, rows, skipped: 0 };
}

function readOpenGrep(data: z.output<typeof openGrepReport>, workspace: string): Batch {
  const rows: Issue[] = [];
  let skipped = 0;
  for (const result of data.results) {
    const path = localPath(workspace, result.path, false);
    if (result.extra.is_ignored) {
      skipped++;
      continue;
    }
    rows.push(
      issue(
        'OpenGrep',
        result.check_id,
        path,
        result.start.line,
        openGrepSeverity[result.extra.severity],
        result.extra.fingerprint,
        result.start.col
      )
    );
  }
  return { format: 'opengrep', channel: 'OpenGrep', rows, skipped };
}

const levels = z.enum(['none', 'note', 'warning', 'error']);
const scoreBag = z
  .object({
    'security-severity': z
      .union([z.number().min(0).max(10), z.string().regex(/^(?:[0-9](?:\.[0-9]+)?|10(?:\.0+)?)$/)])
      .optional(),
  })
  .optional();
const ruleDescription = z.object({
  id: ruleId,
  properties: scoreBag,
  defaultConfiguration: z.object({ level: levels.optional() }).optional(),
});
const runShape = z.object({
  tool: z.object({
    driver: z.object({ name: label, rules: z.array(z.unknown()).max(4000).optional() }),
  }),
  invocations: z.array(z.unknown()).max(100).optional(),
  results: z.array(z.unknown()).max(MAX_ISSUES),
});
const resultShape = z.object({
  level: levels.optional(),
  properties: scoreBag,
  ruleId: ruleId.optional(),
  ruleIndex: z.int().min(-1).optional(),
  locations: z.array(z.unknown()).min(1).max(100),
  partialFingerprints: z.object({ primaryLocationLineHash: stableId.optional() }).optional(),
});
const place = z.object({
  physicalLocation: z.object({
    artifactLocation: z.object({ uri: relativePath }),
    region: z
      .object({ startLine: position.optional(), startColumn: position.optional() })
      .optional(),
  }),
});

function countAsSkipped(raw: unknown) {
  const state = take(
    z.object({
      kind: z.enum(['pass', 'notApplicable', 'informational', 'fail', 'open', 'review']).optional(),
      baselineState: z.enum(['absent', 'new', 'updated', 'unchanged']).optional(),
      suppressions: z.array(z.unknown()).max(100).optional(),
    }),
    raw,
    'Invalid SARIF result state.'
  );
  const ignore =
    state.kind === 'pass' ||
    state.kind === 'notApplicable' ||
    state.kind === 'informational' ||
    state.baselineState === 'absent';
  const markers = (state.suppressions ?? []).map((s) =>
    take(
      z.object({
        kind: z.enum(['external', 'inSource']),
        status: z.enum(['accepted', 'underReview', 'rejected']).optional(),
      }),
      s,
      'Invalid SARIF suppression.'
    )
  );
  return ignore || markers.some((m) => !m.status || m.status === 'accepted');
}

type Rule = z.output<typeof ruleDescription>;
function severityOf(result: z.output<typeof resultShape>, rule: Rule | undefined): Severity {
  const supplied =
    result.properties?.['security-severity'] ?? rule?.properties?.['security-severity'];
  if (supplied === undefined) {
    const level = result.level ?? rule?.defaultConfiguration?.level ?? 'warning';
    const mapped = { none: 'info', note: 'low', warning: 'medium', error: 'high' } as const;
    return mapped[level];
  }
  const score = Number(supplied);
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return score === 0 ? 'info' : 'low';
}

function readSarif(doc: unknown, workspace: string): Batch {
  const data = take(
    z.object({ version: z.literal('2.1.0'), runs: z.array(z.unknown()).min(1).max(20) }),
    doc,
    'Use SARIF 2.1.0 with 1 to 20 runs.'
  );
  const rows: Issue[] = [];
  const tools = new Set<string>();
  let skipped = 0;
  for (const raw of data.runs) {
    const run = take(runShape, raw, 'A SARIF run needs a driver and up to 500 results.');
    if (rows.length + skipped + run.results.length > MAX_ISSUES)
      invalid('Split the file into reports of at most 500 results each.');
    for (const call of run.invocations ?? []) {
      take(
        z.object({ executionSuccessful: z.literal(true) }),
        call,
        'A SARIF invocation did not complete successfully.'
      );
    }
    const driver = run.tool.driver;
    tools.add(driver.name);
    const descriptors = (driver.rules ?? []).map((r) =>
      take(ruleDescription, r, 'Invalid SARIF driver rule or score.')
    );
    const byRule = new Map(descriptors.map((r) => [r.id, r]));
    if (byRule.size !== descriptors.length) invalid('A SARIF driver has repeated rule IDs.');
    for (const item of run.results) {
      if (countAsSkipped(item)) {
        skipped++;
        continue;
      }
      const result = take(
        resultShape,
        item,
        'Check the rule, severity and file location of each SARIF issue.'
      );
      const index = result.ruleIndex ?? -1;
      const descriptor = index >= 0 ? descriptors[index] : byRule.get(result.ruleId ?? '');
      if (index >= 0 && (!descriptor || (result.ruleId && descriptor.id !== result.ruleId))) {
        invalid('A SARIF rule index does not match its driver rule.');
      }
      const id = result.ruleId ?? descriptor?.id;
      if (!id) invalid('Each SARIF issue needs a rule ID or a valid rule index.');
      const file = take(
        place,
        result.locations[0],
        'Each SARIF issue needs a physical file URI.'
      ).physicalLocation;
      rows.push(
        issue(
          driver.name,
          id,
          localPath(workspace, file.artifactLocation.uri, true),
          file.region?.startLine ?? null,
          severityOf(result, descriptor),
          result.partialFingerprints?.primaryLocationLineHash,
          file.region?.startColumn
        )
      );
    }
  }
  const names = [...tools].sort();
  const channel =
    names.length === 1 && names[0] ? names[0] : 'Multiple tools ' + reportKey(names).slice(0, 12);
  return { format: 'sarif', rows, channel, skipped };
}

const packageName = z
  .string()
  .trim()
  .regex(/^[A-Za-z0-9@_.~+/-]{1,180}$/);
const partShape = z.object({
  type: z.enum([
    'library',
    'framework',
    'application',
    'container',
    'device',
    'firmware',
    'operating-system',
    'file',
    'platform',
    'device-driver',
    'machine-learning-model',
    'data',
    'cryptographic-asset',
  ]),
  name: packageName,
  group: packageName.optional(),
  version: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9._+~-]{1,96}$/)
    .optional(),
  purl: z.string().max(1800).optional(),
  components: z.array(z.unknown()).max(MAX_PARTS).optional(),
});

function readBill(doc: unknown): Batch {
  const data = take(
    z.object({
      bomFormat: z.literal('CycloneDX'),
      specVersion: z.enum(['1.4', '1.5', '1.6', '1.7']),
      components: z.array(z.unknown()).max(MAX_PARTS),
    }),
    doc,
    'Use CycloneDX JSON 1.4 to 1.7 with up to 4,000 components.'
  );
  const rows: Part[] = [];
  function visit(items: unknown[], depth: number) {
    if (depth > 8 || rows.length + items.length > MAX_PARTS)
      invalid('Limit the bill to 4,000 components across eight levels.');
    for (const item of items) {
      if (rows.length === MAX_PARTS) invalid('Limit the bill to 4,000 components.');
      const c = take(
        partShape,
        item,
        'Check each component type and use a package name, group and version without URLs.'
      );
      const ecosystem = /^pkg:([a-z][a-z0-9.+-]{0,31})\//.exec(c.purl ?? '')?.[1] ?? c.type;
      const display = (c.group ? c.group + '/' : '') + c.name + (c.version ? '@' + c.version : '');
      rows.push({
        kind: c.type === 'container' ? 'container_image' : 'package',
        key: reportKey([ecosystem, c.type, c.group, c.name, c.version]),
        name: untrusted(ecosystem + ' / ' + display),
        path: null,
        line: null,
        severity: null,
      });
      if (c.components?.length) visit(c.components, depth + 1);
    }
  }
  visit(data.components, 1);
  return { format: 'cyclonedx', channel: 'Components', rows, skipped: 0 };
}

function parseDocument(text: string, workspace: string): Batch {
  if (Buffer.byteLength(text) > REPORT_BYTES) invalid('The report exceeds 448 KiB.');
  const envelope = readReportContainer(text);
  if (!('error' in envelope)) {
    if (envelope.format === 'opengrep') return readOpenGrep(envelope.data, workspace);
    if (envelope.format === 'sarif') return readSarif(envelope.data, workspace);
    if (envelope.format === 'cyclonedx') return readBill(envelope.data);
    return readIssues(envelope.data, workspace);
  }
  const extended = parseExtendedReportDocument(text, workspace);
  if (extended !== null) {
    return {
      format: extended.format,
      channel: extended.channel,
      rows: extended.rows,
      skipped: extended.skipped,
    };
  }
  invalid(envelope.error);
}

export function inspectDocument(input: ReportInput) {
  const { format, channel: inferred, rows, skipped } = parseDocument(input.report, input.workspace);
  const unique = new Map<string, ReportItem>();
  for (const item of rows) {
    const existing = unique.get(item.key);
    if (existing && (item.line !== existing.line || item.severity !== existing.severity)) {
      invalid('Two entries share a fingerprint but disagree on location or severity.');
    }
    unique.set(item.key, item);
  }
  const items = [...unique.values()].sort((a, b) => (a.key === b.key ? 0 : a.key < b.key ? -1 : 1));
  const channel = input.channel ?? inferred;
  const duplicates = rows.length - items.length;
  const series = reportKey([input.repository, input.workspace, input.branch, channel, format]);
  const digest = reportKey([
    series,
    input.commit_sha,
    skipped,
    duplicates,
    items.map((r) => [r.key, r.line, r.severity]),
  ]);
  return {
    series,
    items,
    summary: {
      format,
      channel: untrusted(channel),
      count: items.length,
      duplicates,
      skipped,
      digest,
    },
  };
}
