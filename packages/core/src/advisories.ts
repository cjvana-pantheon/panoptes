// Public vulnerability advisory drafts: the Markdown they become, and the checks that keep internal
// tickets, hosts, addresses, contacts, cloud paths and secrets out of it. The checks match patterns,
// so names of people, customers and projects get through and a person still has to read the draft.
import { z } from 'zod';
import { VULN_ID_PATTERN } from './fleet-inventory.js';
import { matchLicenseGlob } from './licenses.js';
import { SECRET_TOKEN_PATTERNS } from './scanner.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const PUBLIC_TRACKER_STATUSES = [
  'under_review',
  'action_required',
  'fix_rolling_out',
  'patched',
  'mitigated',
  'not_affected',
] as const;
export type PublicTrackerStatus = (typeof PUBLIC_TRACKER_STATUSES)[number];

/** Approval covers the wording. Publishing happens outside Panoptes, which doesn't track it. */
export const ADVISORY_APPROVAL_STATES = ['draft', 'approved'] as const;
export type AdvisoryApprovalState = (typeof ADVISORY_APPROVAL_STATES)[number];

export interface AdvisoryHeadings {
  readonly what_is_it: string;
  readonly are_systems_affected: string;
  readonly what_we_did: string;
  readonly what_to_do: string;
}

export interface AdvisorySettings {
  /** Ticket prefixes to catch in any letter case and with `_`, `#` or a space for the dash. */
  readonly ticket_prefixes: readonly string[];
  /** Globs for internal host names that no built-in suffix covers. */
  readonly host_patterns: readonly string[];
  /** Exact text a check may skip, such as a public contact address. Never skips the secret check. */
  readonly allowed_text: readonly string[];
  readonly headings: AdvisoryHeadings;
}

export const DEFAULT_ADVISORY_SETTINGS: AdvisorySettings = Object.freeze({
  ticket_prefixes: [],
  host_patterns: [],
  allowed_text: [],
  headings: Object.freeze({
    what_is_it: 'What is the vulnerability?',
    are_systems_affected: 'Are systems affected?',
    what_we_did: 'What we have done',
    what_to_do: 'What you need to do',
  }),
});

// The shapes below take `_` as a separator, because Markdown uses it for emphasis, and JavaScript's
// `\w` and `\b` count it as a letter. A `v` may lead a version number that looks like an address.
const PRIVATE_IPV4 =
  /(?<![\d.])(?<!(?<![A-Za-z0-9])v)(?:(?:10|127)\.(?:\d{1,3}|x)|169\.254|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.(?:\d{1,3}|x)\.(?:\d{1,3}|x)(?!\d|\.\d)/i;
const IPV6_SHAPE = /(?<![0-9a-f:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![A-Za-z0-9:])/gi;
const PRIVATE_IPV6 = /^(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):/;
const ipv6 = z.ipv6();

function hasIpv6(line: string): boolean {
  for (const [shape] of line.matchAll(IPV6_SHAPE)) {
    const address = shape
      .replace(/^:(?!:)/, '')
      .replace(/(?<!:):$/, '')
      .toLowerCase();
    if (!ipv6.safeParse(address).success || /^2001:0?db8(?::|$)/.test(address)) continue;
    // `a::b` is also how several languages write a qualified name, but those have no single colon.
    if (/\d|[0-9a-f]:[0-9a-f]/.test(address) || PRIVATE_IPV6.test(address)) return true;
  }
  return false;
}

const INTERNAL_SUFFIX =
  /[a-z0-9_-]\.(?:internal|local|lan|corp|intranet|consul|localdomain|home\.arpa)$/;
const INTERNAL_SHAPES = [
  INTERNAL_SUFFIX,
  /[a-z0-9_-]\.(?:corp|intranet)\.[a-z0-9.-]+\.[a-z]{2,}$/,
  /[a-z0-9_-]\.[a-z0-9_-]+\.svc$/,
  /\.[a-z]+-[a-z]+\d+-[a-z]\.c\.[a-z0-9_.-]+$/,
  /^ip-\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}$/,
];
const PUBLIC_NAMES = new Set([
  'host.docker.internal',
  'gateway.docker.internal',
  'kubernetes.docker.internal',
  'metadata.google.internal',
]);

function isInternalHost(name: string, patterns: readonly string[]): boolean {
  const host = name.toLowerCase().replace(/^[._-]+|[._-]+$/g, '');
  if (PUBLIC_NAMES.has(host)) return false;
  return (
    INTERNAL_SHAPES.some((shape) => shape.test(host)) ||
    patterns.some((pattern) => matchLicenseGlob(pattern, host) || matchLicenseGlob(pattern, name))
  );
}

/** A public https:// URL by name: no address literal, single label, internal or tenant-only host. */
function isPublicUrl(raw: string, schemes: readonly string[]): boolean {
  const url = URL.parse(raw);
  if (url === null || !schemes.includes(url.protocol)) return false;
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  return (
    url.username === '' &&
    url.password === '' &&
    host.includes('.') &&
    !/^[\d.]+$/.test(host) &&
    !isInternalHost(host, []) &&
    !host.endsWith('.atlassian.net') &&
    !(host.endsWith('.slack.com') && url.pathname.startsWith('/archives/'))
  );
}

const MARKDOWN_LINK_RE = /^\[([^\]]{1,200})\]\((https:\/\/[^\s)]+)\)$/;

/** Whether a reference is a public https:// URL, bare or as one Markdown link. */
export function isSafePublicReference(raw: string): boolean {
  const trimmed = raw.trim();
  if (/[\r\n]/.test(trimmed)) return false;
  return isPublicUrl(MARKDOWN_LINK_RE.exec(trimmed)?.[2] ?? trimmed, ['https:']);
}

// Every other KEY-123 is taken for a ticket. These name public identifiers, standards and ciphers.
const PUBLIC_KEYS = new Set(
  (
    'CVE CWE CAPEC GHSA OSV PYSEC RUSTSEC GO MAL ZDI EDB VDB VU TA ICSA ICSMA JVN JVNDB CNVD CNNVD ' +
    'BDU TALOS USN DSA DLA RHSA RHBA RHEA RLSA ELSA ALAS GLSA SUSE SU FEDORA FREEBSD VMSA MFSA APSB ' +
    'XSA QSB CTX NTAP KB ADV GCP AWS RFC ISO IEC IEEE FIPS NIST SP PEP UTF UCS MD SHA AES DES RSA ' +
    'DH EC ECDSA ED HMAC CRC TLS SSL DTLS HTTP COS LTS RC'
  ).split(' ')
);
const TICKET_SHAPE = /(?<![A-Za-z0-9])([A-Z][A-Z0-9]{1,9})-\d+(?![A-Za-z0-9])/g;
const MICROSOFT_BULLETIN = /^MS\d{2}$/;
const TICKET_PREFIXES = ['SEC', 'VULN', 'RISK', 'INC', 'INCIDENT', 'TICKET', 'JIRA'];
export const TICKET_PREFIX_PATTERN = /^[A-Z][A-Z0-9_]{1,15}$/;

function ticketCheck(extra: readonly string[]): (line: string) => boolean {
  const names = [...TICKET_PREFIXES, ...extra.filter((p) => TICKET_PREFIX_PATTERN.test(p))].join(
    '|'
  );
  const joined = new RegExp(`(?<![A-Za-z0-9])(?:${names})[-_#]\\d+`, 'i');
  // Upper case only, because "at risk 500 hosts" is ordinary text.
  const spaced = new RegExp(`(?<![A-Za-z0-9])(?:${names}) #?\\d{3,}(?![\\d.])`);
  return (line) =>
    joined.test(line) ||
    spaced.test(line) ||
    [...line.matchAll(TICKET_SHAPE)].some(
      ([, key = '']) => !PUBLIC_KEYS.has(key) && !MICROSOFT_BULLETIN.test(key)
    );
}

const EMAIL = /^[\w.+-]+@(?!\d+\.\d)(?:[a-z0-9_-]+\.)+[a-z]{2,}$/i;
const SSH_REMOTES = new Set(['git@github.com', 'git@gitlab.com', 'git@bitbucket.org']);

function hasEmail(line: string): boolean {
  return line
    .split(/[^\w.+@-]+/)
    .map((word) => word.replace(/^[._-]+|[._-]+$/g, '').toLowerCase())
    .some((word) => word.includes('@') && EMAIL.test(word) && !SSH_REMOTES.has(word));
}

const CLOUD_PATHS = [
  // Under any top-level domain: this finds a leaked path in text, and never decides that a host is
  // allowed.
  /\/\/[a-z0-9-]+\.googleapis\.[a-z]+\/projects\//i,
  /(?<![A-Za-z0-9])projects\/[a-z][a-z0-9-]{4,29}\/(?:zones|regions|locations|instances|global|serviceaccounts|secrets|topics|subscriptions|clusters|databases|datasets)\b/i,
  /(?<![A-Za-z0-9])arn:aws[a-z-]*:[a-z0-9-]+:/i,
  /\/subscriptions\/[0-9a-f]{8}-[0-9a-f]{4}-/i,
];
const LABELLED_SECRETS = [
  /(?<![A-Za-z0-9])(?:bearer|basic)\s+(?=[\w.~+/=-]*\d)[\w.~+/=-]{16,}/i,
  /(?<![A-Za-z0-9])(?:password|passwd|pwd|secret|client_secret|token|api[_-]?key|access[_-]?key)["']?\s*[:=]\s*["']?(?=[^\s"',;]*\d)[^\s"',;]{8,}/i,
  /(?<![A-Za-z0-9])glpat-[\w-]{16,}/,
  /(?<![A-Za-z0-9])npm_[A-Za-z0-9]{30,}/,
  /(?<![A-Za-z0-9])pypi-[\w-]{20,}/,
];
const HTML_TAG = /<\/?[a-z][a-z0-9-]*(?:[\s/>]|$)|<!|<\?/i;
const SCRIPT_LINK =
  /\]\(\s*<?\s*(?:javascript|vbscript|data|file):|\b(?:javascript|vbscript):\S|\bdata:[\w.+-]+\/[\w.+-]+|^\s*\[[^\]]{1,200}\]:\s*<?\s*(?:javascript|vbscript|data|file):/i;
const URL_SHAPE = /(?<![A-Za-z0-9])[a-z][a-z0-9+.-]{0,30}:\/\/[^\s"'<>)]*/gi;

const ENTITIES: Readonly<Record<string, string>> = {
  period: '.',
  colon: ':',
  commat: '@',
  sol: '/',
  num: '#',
  lowbar: '_',
  lt: '<',
  gt: '>',
  amp: '&',
};

/** The text a reader ends up seeing: escapes, entities, most emphasis and defanging undone. */
function readable(text: string): string {
  const character = (code: number): string =>
    code >= 0x20 && code < 0x7f ? String.fromCharCode(code) : ' ';
  return text
    .normalize('NFKC')
    .replace(/[\u2010-\u2015\u2212]/g, '-')
    .replace(/&#(\d{1,7});/g, (_all, code: string) => character(Number(code)))
    .replace(/&#x([0-9a-f]{1,6});/gi, (_all, code: string) => character(parseInt(code, 16)))
    .replace(/&([a-z]{2,8});/gi, (all, name: string) => ENTITIES[name.toLowerCase()] ?? all)
    .replace(/%([2-7][0-9a-f])/gi, (_all, code: string) => character(parseInt(code, 16)))
    .replace(/\\([!-/:-@[-`{-~])/g, '$1')
    .replace(/[*`~]/g, '')
    .replace(/[[({][ \t]*(?:\.|dot)[ \t]*[\])}]/gi, '.')
    .replace(/[ \t]?[[({][ \t]*(?:@|at)[ \t]*[\])}][ \t]?/gi, '@')
    .replace(/[[({]:[\])}]/g, ':')
    .replace(/\bhxxp/gi, 'http');
}

// U+2800 is a blank braille cell, which Unicode counts as a symbol.
const INVISIBLE = /[[\p{Cf}\p{Cc}\p{Default_Ignorable_Code_Point}\u2800]--[\t\n\v\f\r]]/gv;

/**
 * The ways a reader could take each line. An invisible character can split a word or stand between
 * two, and `_` emphasis and escapes such as `\t` also appear in names and paths, so every check runs
 * on each reading.
 */
function readings(text: string): string[][] {
  const joined = readable(text.replace(INVISIBLE, '')).split('\n');
  const spaced = readable(text.replace(INVISIBLE, ' ')).split('\n');
  return joined.map((line, index) => {
    const lines = [line, spaced[index] ?? ''];
    const plain = lines.map((one) =>
      one
        .replace(/\\[bfnrtv]/g, ' ')
        // Not after a dot, where `pkg._internal` is a module name.
        .replace(/(?<![A-Za-z0-9.])_+|_+(?![A-Za-z0-9])/g, '')
    );
    return [...new Set([...lines, ...plain])];
  });
}

/** Blanks out allowed text where it stands alone, so allowing "SEC" does not allow "SEC-100". */
function withoutAllowed(line: string, allowed: readonly string[]): string {
  let text = line;
  for (const entry of allowed) {
    const wanted = entry.toLowerCase();
    let from = 0;
    for (;;) {
      const at = text.toLowerCase().indexOf(wanted, from);
      if (at === -1) break;
      const end = at + wanted.length;
      const joined =
        /[A-Za-z0-9@+-]_*$|\w\.$/.test(text.slice(0, at)) ||
        /^(?:_*[A-Za-z0-9@+-]|\.\w)/.test(text.slice(end));
      if (!joined) text = `${text.slice(0, at)}${' '.repeat(wanted.length)}${text.slice(end)}`;
      from = end;
    }
  }
  return text;
}

export interface PublicAdvisoryDraftInput {
  readonly publishedDate: string;
  readonly slug: string;
  readonly status: PublicTrackerStatus;
  readonly cves: readonly string[];
  readonly advisories?: readonly string[];
  readonly title: string;
  readonly affects: string;
  readonly customerAction: string;
  readonly description: string;
  readonly whatIsIt: string;
  readonly areSystemsAffected: string;
  readonly whatWeDid: string;
  readonly whatToDo: string;
  readonly references: readonly string[];
}

// JSON.stringify writes a tab as `\t`, whose `t` would join the next word and hide it from the checks,
// so no character it escapes with letters gets that far.
function yamlScalar(value: string): string {
  return JSON.stringify(
    value
      .toWellFormed()
      .replace(/\p{Cc}+/gu, ' ')
      .trim()
  );
}

/** The most identifiers a title has to name in full. */
const TITLE_IDS_MAX = 5;

export function buildPublicAdvisoryMarkdown(
  input: PublicAdvisoryDraftInput,
  headings: AdvisoryHeadings = DEFAULT_ADVISORY_SETTINGS.headings
): string {
  const advisories = input.advisories ?? [];
  const refs =
    input.references.length > 0
      ? input.references.map((r) => `- ${r.replace(/[\r\n]+/g, ' ').trim()}`)
      : [
          ...input.cves.map((c) => `- [NVD entry for ${c}](https://nvd.nist.gov/vuln/detail/${c})`),
          ...advisories
            .filter((id) => id.startsWith('GHSA-') && VULN_ID_PATTERN.test(id))
            .map((id) => `- [GitHub advisory ${id}](https://github.com/advisories/${id})`),
        ];

  return [
    '---',
    `title: ${yamlScalar(input.title)}`,
    `published_date: ${yamlScalar(input.publishedDate)}`,
    `status: ${yamlScalar(input.status.replaceAll('_', '-'))}`,
    `cves: [${input.cves.map(yamlScalar).join(', ')}]`,
    `advisories: [${advisories.map(yamlScalar).join(', ')}]`,
    `affects: ${yamlScalar(input.affects)}`,
    `customer_action: ${yamlScalar(input.customerAction)}`,
    `description: ${yamlScalar(input.description)}`,
    '---',
    '',
    `## ${headings.what_is_it}`,
    '',
    input.whatIsIt.trim(),
    '',
    `## ${headings.are_systems_affected}`,
    '',
    input.areSystemsAffected.trim(),
    '',
    `## ${headings.what_we_did}`,
    '',
    input.whatWeDid.trim(),
    '',
    `## ${headings.what_to_do}`,
    '',
    input.whatToDo.trim(),
    '',
    '## References',
    '',
    ...refs,
    '',
  ].join('\n');
}

/**
 * Checks a draft before an administrator can approve it. Warnings are fixed sentences with line
 * numbers and never repeat the text they are about.
 */
export function validatePublicAdvisoryDraft(input: {
  readonly slug: string;
  readonly title: string;
  readonly cves: readonly string[];
  readonly advisories?: readonly string[];
  readonly markdown: string;
  readonly references?: readonly string[];
  readonly settings?: AdvisorySettings;
}): { readonly passed: boolean; readonly warnings: readonly string[] } {
  const settings = input.settings ?? DEFAULT_ADVISORY_SETTINGS;
  const warnings: string[] = [];
  const isTicket = ticketCheck(settings.ticket_prefixes);

  const ghsas = (input.advisories ?? []).filter(
    (id) => id.startsWith('GHSA-') && VULN_ID_PATTERN.test(id)
  );
  const named = input.cves.length > 0 ? input.cves : ghsas;
  if (named.length === 0) warnings.push('Name at least one CVE or GHSA identifier.');
  if (named.some((id) => !VULN_ID_PATTERN.test(id))) warnings.push('Malformed CVE identifier.');
  const titleWords = new Set(input.title.split(/[^A-Za-z0-9-]+/));
  const untitled = named.filter((id) => VULN_ID_PATTERN.test(id) && !titleWords.has(id));
  if (named.length <= TITLE_IDS_MAX) {
    warnings.push(...untitled.map((id) => `Title must include the identifier ${id}.`));
  } else if (untitled.length === named.length) {
    warnings.push('Title must include at least one of the identifiers.');
  }
  if (isTicket(input.slug)) warnings.push('The slug holds an internal ticket identifier.');
  const written = input.markdown.split('\n');
  Object.values(settings.headings).forEach((heading: string, index) => {
    if (!written.includes(`## ${heading}`)) {
      warnings.push(`Required heading ${index + 1} of 4 is missing.`);
    }
  });
  if (input.references?.some((reference) => !isSafePublicReference(reference))) {
    warnings.push('A reference is not a public https:// URL or a Markdown link to one.');
  }

  const allowed = settings.allowed_text
    .flatMap((entry) => readings(entry).flat())
    .map((entry) => entry.trim())
    .filter(Boolean);
  const isAllowedUrl = (url: string): boolean => {
    const host = URL.parse(url)?.hostname.toLowerCase();
    return allowed.some((entry) => [host, url.toLowerCase()].includes(entry.toLowerCase()));
  };
  const badLink = (line: string): boolean =>
    [...line.matchAll(URL_SHAPE)].some(
      ([url]) =>
        !isAllowedUrl(url) &&
        (!isPublicUrl(url, ['https:', 'http:']) ||
          isInternalHost(URL.parse(url)?.hostname ?? '', settings.host_patterns))
    );
  const checks: readonly {
    readonly warning: string;
    readonly whole?: boolean;
    readonly hit: (line: string) => boolean;
  }[] = [
    {
      warning: 'Possible secret or credential',
      whole: true,
      hit: (line) =>
        [...SECRET_TOKEN_PATTERNS, ...LABELLED_SECRETS].some((p) => line.search(p) !== -1),
    },
    {
      warning: 'HTML tag or script link',
      whole: true,
      hit: (line) => HTML_TAG.test(line) || SCRIPT_LINK.test(line),
    },
    { warning: 'Link to a host that is not public', whole: true, hit: badLink },
    { warning: 'Internal ticket identifier', hit: isTicket },
    {
      warning: 'Internal host name',
      hit: (line) =>
        line
          .split(/[^A-Za-z0-9_.-]+/)
          .some((word) => word !== '' && isInternalHost(word, settings.host_patterns)),
    },
    {
      warning: 'Private, loopback, link-local or IPv6 address',
      hit: (line) => PRIVATE_IPV4.test(line) || hasIpv6(line),
    },
    { warning: 'Email address', hit: hasEmail },
    { warning: 'Cloud resource path', hit: (line) => CLOUD_PATHS.some((p) => p.test(line)) },
  ];
  const lines = readings(input.markdown).map((texts) =>
    texts.map((whole) => ({ whole, checked: withoutAllowed(whole, allowed) }))
  );
  for (const { warning, whole, hit } of checks) {
    const found = lines.flatMap((texts, index) =>
      texts.some((text) => hit(whole === true ? text.whole : text.checked)) ? [index + 1] : []
    );
    if (found.length > 0) {
      const more = found.length > 5 ? ` and ${found.length - 5} more` : '';
      warnings.push(
        `${warning} on line${found.length > 1 ? 's' : ''} ${found.slice(0, 5).join(', ')}${more}.`
      );
    }
  }
  return { passed: warnings.length === 0, warnings };
}

const uuid = z.guid();
const time = z.date();
const text = z.string();
const flag = z.boolean();
const outside = untrustedTextSchema;

const publicAdvisoryDraftRow = z.object({
  id: uuid,
  slug: text,
  published_date: text,
  cve_ids: z.array(text),
  advisory_ids: z.array(text),
  status: z.enum(PUBLIC_TRACKER_STATUSES),
  title: text,
  affects: text,
  customer_action: text,
  description: text,
  markdown_body: text,
  content_hash: text.regex(/^[0-9a-f]{64}$/),
  redaction_passed: flag,
  redaction_warnings: z.array(text),
  approval_state: z.enum(ADVISORY_APPROVAL_STATES),
  created_by: uuid.nullable(),
  approved_by: uuid.nullable(),
  approved_at: time.nullable(),
  created_at: time,
  updated_at: time,
});
export const publicAdvisoryDraftSchema = publicAdvisoryDraftRow.extend({
  advisory_ids: z.array(outside),
  title: outside,
  affects: outside,
  customer_action: outside,
  description: outside,
  markdown_body: outside,
});
export type PublicAdvisoryDraftRecord = z.output<typeof publicAdvisoryDraftSchema>;
export function publicAdvisoryDraftFromRow(input: unknown): PublicAdvisoryDraftRecord {
  const row = publicAdvisoryDraftRow.parse(input);
  return publicAdvisoryDraftSchema.parse({
    ...row,
    advisory_ids: row.advisory_ids.map((id) => untrusted(id)),
    title: untrusted(row.title),
    affects: untrusted(row.affects),
    customer_action: untrusted(row.customer_action),
    description: untrusted(row.description),
    markdown_body: untrusted(row.markdown_body),
  });
}

const advisorySettingsRow = z.object({
  singleton: z.literal(true),
  ticket_prefixes: z.array(text),
  host_patterns: z.array(text),
  allowed_text: z.array(text),
  heading_what_is_it: text,
  heading_are_systems_affected: text,
  heading_what_we_did: text,
  heading_what_to_do: text,
  updated_by: uuid.nullable(),
  updated_at: time,
});
export type AdvisorySettingsRecord = z.output<typeof advisorySettingsRow>;
export const advisorySettingsFromRow = (input: unknown): AdvisorySettingsRecord =>
  advisorySettingsRow.parse(input);

export const advisoryRecords = {
  public_advisory_drafts: {
    row: publicAdvisoryDraftRow,
    schema: publicAdvisoryDraftSchema,
    fromRow: publicAdvisoryDraftFromRow,
    untrusted: [
      'advisory_ids',
      'title',
      'affects',
      'customer_action',
      'description',
      'markdown_body',
    ] as const,
  },
  advisory_settings: {
    row: advisorySettingsRow,
    schema: advisorySettingsRow,
    fromRow: advisorySettingsFromRow,
    untrusted: [] as const,
  },
} as const;
