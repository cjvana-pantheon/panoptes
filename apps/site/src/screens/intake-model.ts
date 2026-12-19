import { INTAKE_FORMATS } from '@panoptes/core/intake';
import { z } from 'zod';
import { SEVERITIES } from '../enums.js';

export const formats: Record<(typeof INTAKE_FORMATS)[number], string> = {
  issues: 'Issues v1',
  sarif: 'SARIF',
  cyclonedx: 'CycloneDX',
  opengrep: 'OpenGrep JSON',
  burp: 'Burp Suite',
  zap: 'OWASP ZAP',
  nuclei: 'Nuclei JSONL',
  trivy: 'Trivy JSON',
  csv: 'CSV',
  markdown: 'Markdown',
};
const text = z.object({ untrusted: z.literal(true), text: z.string() });
const counts = z.object({
  format: z.enum(INTAKE_FORMATS),
  count: z.int(),
  skipped: z.int(),
  duplicates: z.int(),
  channel: text,
});
const row = z.object({
  name: text,
  path: text.nullable(),
  line: z.int().nullable(),
  severity: z.enum(SEVERITIES).nullable(),
  finding_id: z.guid().nullable().optional(),
});
const report = counts.extend({
  id: z.guid(),
  previous_id: z.guid().nullable(),
  created_at: z.string(),
  branch: text,
  repository: text,
  workspace: text,
  commit_sha: text,
});
const page = z.object({ next_cursor: z.string().nullable() });
export const projection = counts.extend({ digest: z.string(), sample: z.array(row) });
export const confirmation = counts.extend({ id: z.guid(), reused: z.boolean() });
export const historyPage = page.extend({ items: z.array(report) });
export const receiptPage = page.extend({ report, items: z.array(row) });
const difference = z.object({
  change: z.enum(['added', 'omitted', 'changed']),
  entry: row,
  before: row.nullable(),
});
export const differencesPage = page.extend({
  previous: report.nullable(),
  added: z.int(),
  unchanged: z.int(),
  changed: z.int(),
  omitted: z.int(),
  items: z.array(difference),
});

export type Receipt = z.infer<typeof report>;
export type Item = z.infer<typeof row>;
export type Change = z.infer<typeof difference>;
export type Preview = z.infer<typeof projection>;
export type Saved = z.infer<typeof confirmation>;

export function describe(data: z.infer<typeof counts>): string {
  const unit = data.format === 'cyclonedx' ? 'component' : 'issue';
  return (
    data.count +
    ' ' +
    unit +
    (data.count === 1 ? '' : 's') +
    ' / ' +
    data.duplicates +
    ' duplicate' +
    (data.duplicates === 1 ? '' : 's') +
    ' / ' +
    data.skipped +
    ' skipped'
  );
}
