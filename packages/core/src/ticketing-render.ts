// What a Jira ticket says: its summary, its description as an Atlassian document, the comment that
// adds findings, and the CSV with the full list. The same findings always render the same text, so
// a run with nothing new writes nothing.
import { SEVERITIES, type Severity } from './enums.js';
import {
  type TicketItem,
  isDone,
  isLowerSeverity,
  packageKey,
  plainLine,
  sha256,
} from './ticketing-plan.js';

/** Jira's description limit is on stored characters. This stays under it as plain text. */
export const JIRA_DESCRIPTION_MAX_CHARS = 32_000;
/** The most a description may take as the JSON document Jira receives. */
export const JIRA_DOCUMENT_MAX_CHARS = 55_000;
const COMMENT_MAX_CHARS = 8_000;

type AdfText = {
  readonly type: 'text';
  readonly text: string;
  readonly marks?: readonly { readonly type: 'link'; readonly attrs: { readonly href: string } }[];
};
type AdfParagraph = { readonly type: 'paragraph'; readonly content: readonly AdfText[] };
export interface AdfDocument {
  readonly type: 'doc';
  readonly version: 1;
  readonly content: readonly AdfParagraph[];
}

const paragraph = (text: string, href?: string): AdfParagraph => ({
  type: 'paragraph',
  content: [
    href === undefined
      ? { type: 'text', text }
      : { type: 'text', text, marks: [{ type: 'link', attrs: { href } }] },
  ],
});

/** The characters a document shows, counting a line break after each paragraph. */
export const plainTextLength = (document: AdfDocument): number =>
  document.content.reduce(
    (total, block) => total + block.content.reduce((sum, { text }) => sum + text.length, 0) + 1,
    0
  );

/** What a document shows, one line per paragraph. */
export const plainText = (document: AdfDocument): string =>
  document.content.map((block) => block.content.map(({ text }) => text).join('')).join('\n');

const list = (values: readonly string[]): string => values.map(plainLine).join(', ');
const severityName = (severity: Severity): string => severity[0]!.toUpperCase() + severity.slice(1);

const STATE_TEXT: Readonly<Record<string, string>> = {
  os_build_fixed: 'fixed: the host runs an OS build with the fix',
  package_removed: 'fixed: the package is gone',
  version_changed: 'fixed: another version is installed',
  resource_retired: 'the resource no longer exists',
  claim_withdrawn: 'no longer reported, but the same version is still installed',
  not_confirmed: 'not seen lately, not confirmed as fixed',
  not_checked: 'another version is installed, not checked yet',
  group_changed: 'still affected, and now in another group',
};

const fixText = (item: TicketItem): string =>
  [
    ...(item.fixed_versions.length > 0 ? [`fixed in ${list(item.fixed_versions)}`] : []),
    ...(item.fixed_os_builds.length > 0 ? [`fixed in OS build ${list(item.fixed_os_builds)}`] : []),
  ].join(', ') || 'no fix recorded';

type Placed = Pick<
  TicketItem,
  'vuln_id' | 'package_name' | 'resource_name' | 'location_path' | 'source_layer'
>;
const whereText = (item: Placed): string =>
  `, on ${plainLine(item.resource_name)}` +
  `${item.location_path === '' ? '' : ` at ${plainLine(item.location_path)}`}` +
  ` (${item.source_layer.replaceAll('_', ' ')}), first detected `;

/** Whether one of a description's lines is about this finding. */
export const describesFinding = (lines: readonly string[], item: Placed): boolean =>
  lines.some(
    (line) =>
      line.startsWith(`- ${item.vuln_id} (`) &&
      packageKey(line).includes(`): ${packageKey(plainLine(item.package_name))} `) &&
      line.includes(whereText(item))
  );

const moreInCsv = (count: number): string =>
  `${count} more in the attached CSV, which has every finding.`;

/** Whether a description had no room for every finding. */
export const isCutShort = (lines: readonly string[]): boolean =>
  lines.some((line) => /^\d+ more in the attached CSV, which has every finding\.$/.test(line));

function findingLine(item: TicketItem): string {
  const { original_severity: original, effective_severity: now } = item;
  const changed =
    now === null || now === original
      ? ''
      : isLowerSeverity(now, original)
        ? `, rated ${severityName(now)} here`
        : `, now ${severityName(now)}`;
  const status =
    item.state === 'open' && item.state_reason === 'affected'
      ? ''
      : ` [${STATE_TEXT[item.state_reason] ?? `left out by the policy: ${item.state_reason.replaceAll('_', ' ')}`}]`;
  return (
    `- ${item.vuln_id} (${severityName(original)}${changed}` +
    `${item.kev_state === 'listed' ? ', known exploited' : ''}): ` +
    `${plainLine(item.package_name)} ${list(item.installed_versions)}, ${fixText(item)}` +
    `${whereText(item)}${item.first_detected}${status}`
  );
}

const rank = (item: TicketItem): number =>
  SEVERITIES.indexOf(item.effective_severity ?? item.original_severity);
const compareText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** Unresolved findings first, then known exploited, then by severity. */
function ordered(items: readonly TicketItem[]): TicketItem[] {
  return [...items].sort(
    (a, b) =>
      Number(isDone(a.state)) - Number(isDone(b.state)) ||
      Number(b.kev_state === 'listed') - Number(a.kev_state === 'listed') ||
      rank(b) - rank(a) ||
      compareText(a.vuln_id, b.vuln_id) ||
      compareText(a.package_name, b.package_name) ||
      compareText(a.resource_uid, b.resource_uid) ||
      compareText(a.location_path, b.location_path)
  );
}

const JSON_OVERHEAD = JSON.stringify(paragraph('')).length + 1;

/** Adds as many lines as fit, and says how many did not. */
function fill(
  head: readonly AdfParagraph[],
  lines: readonly string[],
  maxChars: number,
  leftOut: (count: number) => string
): AdfDocument {
  const document = (content: readonly AdfParagraph[]): AdfDocument => ({
    type: 'doc',
    version: 1,
    content,
  });
  const reserve = leftOut(lines.length).length + 1;
  let chars = plainTextLength(document(head)) + reserve;
  let size = JSON.stringify(document(head)).length + JSON_OVERHEAD + reserve;
  const body: AdfParagraph[] = [];
  for (const line of lines) {
    const block = paragraph(line);
    chars += line.length + 1;
    size += JSON.stringify(block).length + 1;
    if (chars > maxChars || size > JIRA_DOCUMENT_MAX_CHARS) break;
    body.push(block);
  }
  const missing = lines.length - body.length;
  return document([...head, ...body, ...(missing > 0 ? [paragraph(leftOut(missing))] : [])]);
}

export const ticketSummary = (label: string, partIndex: number): string =>
  partIndex === 1 ? label : `${label} (part ${partIndex})`;

export function renderDescription(input: {
  readonly items: readonly TicketItem[];
  readonly deskUrl: string | null;
  readonly maxChars: number;
}): AdfDocument {
  const items = ordered(input.items);
  const left = items.filter((item) => !isDone(item.state)).length;
  const owners = [...new Set(items.map((item) => item.owner_team))].sort((a, b) =>
    compareText(a ?? '', b ?? '')
  );
  return fill(
    [
      paragraph(
        `Panoptes tracks ${items.length} ${items.length === 1 ? 'finding' : 'findings'} on this ticket. ${left} not fixed yet.`
      ),
      paragraph(
        `Owner: ${plainLine(
          owners
            .slice(0, 10)
            .map((owner) => owner ?? 'none recorded')
            .join(', ')
        )}${owners.length > 10 ? ` and ${owners.length - 10} more` : ''}`
      ),
      ...(input.deskUrl === null
        ? []
        : [paragraph('Open the inventory in Panoptes', input.deskUrl)]),
    ],
    items.map(findingLine),
    Math.min(input.maxChars, JIRA_DESCRIPTION_MAX_CHARS),
    moreInCsv
  );
}

/** Findings added to a ticket whose description a person has edited. */
export const renderAddedComment = (items: readonly TicketItem[]): AdfDocument =>
  fill(
    [
      paragraph(
        `Panoptes added ${items.length} ${items.length === 1 ? 'finding' : 'findings'} to this ticket. The description was edited by hand, so it was left alone.`
      ),
    ],
    ordered(items).map(findingLine),
    COMMENT_MAX_CHARS,
    moreInCsv
  );

export const renderNote = (text: string): AdfDocument => ({
  type: 'doc',
  version: 1,
  content: [paragraph(plainLine(text))],
});

/**
 * One CSV cell. A leading apostrophe keeps a spreadsheet from running text as a formula, also when
 * spaces come before it.
 */
export function csvCell(value: string): string {
  const text =
    /^[=+\-@\t\r]/.test(value.trimStart()) || /^[\t\r]/.test(value) ? `'${value}` : value;
  return /[",\n\r]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

const CSV_COLUMNS: readonly (readonly [string, (item: TicketItem) => string])[] = [
  ['vulnerability', (item) => item.vuln_id],
  ['reported_as', (item) => item.claimed_as.join(' ')],
  ['severity', (item) => item.original_severity],
  ['severity_here', (item) => item.effective_severity ?? ''],
  ['known_exploited', (item) => item.kev_state],
  ['resource', (item) => item.resource_name],
  ['resource_id', (item) => item.resource_uid],
  ['owner', (item) => item.owner_team ?? ''],
  ['package', (item) => item.package_name],
  ['installed_version', (item) => item.installed_versions.join(' ')],
  ['fixed_version', (item) => item.fixed_versions.join(' ')],
  ['fixed_os_build', (item) => item.fixed_os_builds.join(' ')],
  ['layer', (item) => item.source_layer],
  ['path', (item) => item.location_path],
  ['first_detected', (item) => item.first_detected],
];

/** Every finding on the ticket, fixed or not. The description says which are fixed. */
export function renderCsv(items: readonly TicketItem[]): string {
  const rows = [...items]
    .sort(
      (a, b) =>
        compareText(a.vuln_id, b.vuln_id) ||
        compareText(a.package_name, b.package_name) ||
        compareText(a.resource_uid, b.resource_uid) ||
        compareText(a.location_path, b.location_path)
    )
    .map((item) => CSV_COLUMNS.map(([, read]) => csvCell(read(item))).join(','));
  return `${[CSV_COLUMNS.map(([name]) => name).join(','), ...rows].join('\r\n')}\r\n`;
}

/** Changes when the description would. */
export const contentHash = (document: AdfDocument): string => sha256(document);
export const attachmentHash = (csv: string): string => sha256(csv);

function sortedKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortedKeys);
  if (typeof value !== 'object' || value === null) return value;
  return Object.fromEntries(
    Object.entries(value)
      .sort(([a], [b]) => compareText(a, b))
      .map(([key, entry]) => [key, sortedKeys(entry)])
  );
}

/** A hash that doesn't depend on key order, which neither jsonb nor Jira keeps. */
export const canonicalHash = (value: unknown): string => sha256(sortedKeys(value) ?? null);

/**
 * The desk page a ticket links to, or null unless the desk has a plain https address. Someone who
 * reads the ticket can't open a loopback one.
 */
export function ticketDeskUrl(publicUrl: string | undefined): string | null {
  if (publicUrl === undefined || publicUrl.length > 260 || !URL.canParse(publicUrl)) return null;
  const url = new URL(publicUrl);
  return url.protocol === 'https:' && (publicUrl === url.origin || publicUrl === `${url.origin}/`)
    ? `${url.origin}/cloud-posture`
    : null;
}
