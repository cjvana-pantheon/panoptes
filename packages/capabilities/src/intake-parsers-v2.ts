// Defensive multi-format report parsers for Wave 2 intake and PTaaS imports:
// Burp Suite JSON (and XML-style JSON), OWASP ZAP JSON, Nuclei JSONL,
// Trivy JSON, RFC-4180 CSV pentest spreadsheets, and structured Markdown
// pentest reports.
//
// Strictly strips raw HTTP exploit bodies, cookies, request/response captures,
// curl commands, and raw secret matches. Bounded to 500 findings per report,
// prototype-pollution safe, and strict Zod validated.

import { createHash } from 'node:crypto';
import {
  PanoptesError,
  type IntakeFormat,
  type Severity,
  type UntrustedText,
  untrusted,
} from '@panoptes/core';
import { z } from 'zod';

const MAX_EXTENDED_ISSUES = 500;
const MAX_LINE_NUMBER = 2_147_483_647;

export interface ExtendedIssueRow {
  kind: 'issue';
  key: string;
  name: UntrustedText;
  rule: string;
  path: UntrustedText;
  line: number | null;
  severity: Severity;
}

export interface ExtendedFindingDetail {
  key: string;
  title: string;
  rule: string;
  severity: Severity;
  path: string;
  line: number | null;
  cwe: string | null;
  external_id: string | null;
  description: string | null;
  remediation: string | null;
}

export interface ExtendedBatch {
  format: IntakeFormat;
  channel: string;
  rows: ExtendedIssueRow[];
  skipped: number;
  details: ExtendedFindingDetail[];
}

function invalid(message: string): never {
  throw new PanoptesError('invalid_input', message, [{ path: ['report'], message }]);
}

function reportHash(fields: readonly unknown[]): string {
  return createHash('sha256').update(JSON.stringify(fields)).digest('hex');
}

function slugifyRulePart(raw: string, fallback = 'finding'): string {
  const normalized = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-');
  let start = 0;
  while (start < normalized.length && normalized[start] === '-') start += 1;
  let end = normalized.length;
  while (end > start && normalized[end - 1] === '-') end -= 1;
  const cleaned = normalized.slice(start, end).slice(0, 120);
  return cleaned.length > 0 ? cleaned : fallback;
}

function sanitizeText(raw: unknown, maxLen: number): string | null {
  if (typeof raw !== 'string') return null;
  // Strip control characters and normalize whitespace.
  const cleaned = raw
    .replace(/\p{Cc}/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleaned.length === 0) return null;
  return cleaned.slice(0, maxLen);
}

function parseSeverity(raw: unknown): Severity | null {
  if (typeof raw !== 'string') return null;
  const norm = raw.trim().toLowerCase().split(/\s+/)[0] ?? '';
  switch (norm) {
    case 'critical':
    case 'crit':
      return 'critical';
    case 'high':
    case 'error':
      return 'high';
    case 'medium':
    case 'med':
    case 'moderate':
    case 'warning':
      return 'medium';
    case 'low':
    case 'note':
      return 'low';
    case 'info':
    case 'informational':
    case 'information':
    case 'unknown':
    case 'none':
      return 'info';
    default:
      return null;
  }
}

function normalizeLocationPath(workspace: string, rawTarget: string): UntrustedText {
  const trimmed = rawTarget.trim();
  if (trimmed.length === 0) {
    const fallback = workspace === '.' ? 'report/unspecified' : `${workspace}/report/unspecified`;
    return untrusted(fallback);
  }
  if (!trimmed.isWellFormed() || /[\p{Cc}\p{Cf}]/u.test(trimmed)) {
    invalid('Finding locations must not contain control characters or invalid Unicode.');
  }

  // Handle URL/endpoint targets safely by stripping credentials, query strings, and fragments.
  if (/^https?:\/\//i.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      invalid('Invalid endpoint URL in report.');
    }
    const host = slugifyRulePart(parsed.hostname, 'host');
    const pathSegments = parsed.pathname
      .split('/')
      .filter((seg) => seg.length > 0)
      .map((seg) => {
        if (seg === '.' || seg === '..') {
          invalid('Endpoint paths must not contain parent directory traversal.');
        }
        return seg.replace(/[^A-Za-z0-9._~-]/g, '_').slice(0, 120);
      })
      .filter((seg) => seg.length > 0);
    const relative = ['endpoint', host, ...pathSegments].join('/');
    const combined = workspace === '.' ? relative : `${workspace}/${relative}`;
    if (combined.length > 1000) invalid('Finding path exceeds 1,000 characters.');
    return untrusted(combined);
  }

  let rel = trimmed.replace(/^\/+/, '');
  if (rel.startsWith('./')) rel = rel.slice(2);
  if (rel.length === 0) rel = 'root';
  const segments = rel.split('/');
  for (const seg of segments) {
    if (seg === '..') {
      invalid('Report file paths must not contain parent directory traversal.');
    }
  }
  const safeSegments = segments
    .filter((s) => s.length > 0 && s !== '.')
    .map((s) => s.replace(/[<>%?#:\\]/g, '_').trim())
    .filter((s) => s.length > 0);
  const finalRel = safeSegments.length > 0 ? safeSegments.join('/') : 'report/unspecified';
  const combined = workspace === '.' ? finalRel : `${workspace}/${finalRel}`;
  if (combined.length > 1000) invalid('Finding path exceeds 1,000 characters.');
  return untrusted(combined);
}

function buildIssue(params: {
  producer: string;
  rule: string;
  title: string;
  path: UntrustedText;
  line: number | null;
  severity: Severity;
  stableId: string | null;
  cwe: string | null;
  description: string | null;
  remediation: string | null;
}): { row: ExtendedIssueRow; detail: ExtendedFindingDetail } {
  const identity =
    params.stableId !== null ? ['ext', params.stableId] : ['loc', params.path.text, params.line];
  const key = reportHash([params.producer, params.rule, params.path.text, identity]);
  const displayName = `${params.producer} / ${params.title}`.slice(0, 300);
  return {
    row: {
      kind: 'issue',
      key,
      name: untrusted(displayName),
      rule: params.rule,
      path: params.path,
      line: params.line,
      severity: params.severity,
    },
    detail: {
      key,
      title: params.title.slice(0, 400),
      rule: params.rule,
      severity: params.severity,
      path: params.path.text,
      line: params.line,
      cwe: params.cwe,
      external_id: params.stableId,
      description: params.description,
      remediation: params.remediation,
    },
  };
}

// ---------------------------------------------------------------------------
// 1. Burp Suite JSON (and XML-style JSON)
// ---------------------------------------------------------------------------

const burpHostSchema = z.union([
  z.string().max(400),
  z.object({ '#text': z.string().max(400).optional(), host: z.string().max(400).optional() }),
]);

const burpIssueSchema = z.object({
  name: z.string().min(1).max(300),
  severity: z.string().min(1).max(40),
  host: burpHostSchema.optional(),
  path: z.string().max(700).optional(),
  location: z.string().max(700).optional(),
  serial_number: z.union([z.string().max(120), z.number()]).optional(),
  type_index: z.union([z.string().max(120), z.number()]).optional(),
  type: z.union([z.string().max(120), z.number()]).optional(),
  cwe: z.union([z.string().max(40), z.number()]).optional(),
  issueBackground: z.string().max(8000).optional(),
  remediationBackground: z.string().max(8000).optional(),
  description: z.string().max(8000).optional(),
  remediation: z.string().max(8000).optional(),
});

function readBurp(doc: Record<string, unknown>, workspace: string): ExtendedBatch {
  let rawIssues: unknown[] | null = null;
  if (Array.isArray(doc.issues)) {
    rawIssues = doc.issues;
  } else if (
    doc.issues !== null &&
    typeof doc.issues === 'object' &&
    !Array.isArray(doc.issues) &&
    Object.hasOwn(doc.issues, 'issue')
  ) {
    const inner = (doc.issues as Record<string, unknown>).issue;
    rawIssues = Array.isArray(inner) ? inner : inner !== undefined ? [inner] : [];
  } else if (
    doc.report !== null &&
    typeof doc.report === 'object' &&
    !Array.isArray(doc.report) &&
    Array.isArray((doc.report as Record<string, unknown>).issues)
  ) {
    rawIssues = (doc.report as Record<string, unknown>).issues as unknown[];
  }
  if (rawIssues === null) {
    invalid('Expected a Burp Suite JSON report with an issues list.');
  }
  if (rawIssues.length > MAX_EXTENDED_ISSUES) {
    invalid('Split the Burp report into files of at most 500 issues.');
  }
  const rows: ExtendedIssueRow[] = [];
  const details: ExtendedFindingDetail[] = [];

  for (let i = 0; i < rawIssues.length; i += 1) {
    const parsed = burpIssueSchema.safeParse(rawIssues[i]);
    if (!parsed.success) {
      invalid(`Invalid Burp Suite issue at index ${i + 1}.`);
    }
    const item = parsed.data;
    const severity = parseSeverity(item.severity);
    if (severity === null) invalid(`Unrecognized Burp severity at index ${i + 1}.`);

    const hostStr =
      typeof item.host === 'string'
        ? item.host
        : item.host !== undefined
          ? (item.host['#text'] ?? item.host.host ?? '')
          : '';
    const pathStr = item.path ?? item.location ?? '/';
    const target =
      hostStr.length > 0
        ? /^https?:\/\//i.test(hostStr)
          ? `${hostStr.replace(/\/$/, '')}/${pathStr.replace(/^\//, '')}`
          : `https://${hostStr.replace(/\/$/, '')}/${pathStr.replace(/^\//, '')}`
        : pathStr;

    const ruleSlug = slugifyRulePart(
      item.type_index !== undefined
        ? String(item.type_index)
        : item.type !== undefined
          ? String(item.type)
          : item.name
    );
    const stableId =
      item.serial_number !== undefined ? String(item.serial_number) : `${ruleSlug}:${target}`;
    const cwe =
      item.cwe !== undefined
        ? /^cwe-/i.test(String(item.cwe))
          ? String(item.cwe).toUpperCase()
          : `CWE-${String(item.cwe)}`
        : null;

    const built = buildIssue({
      producer: 'Burp Suite',
      rule: `pentest:burp:${ruleSlug}`,
      title: sanitizeText(item.name, 250) ?? ruleSlug,
      path: normalizeLocationPath(workspace, target),
      line: null,
      severity,
      stableId,
      cwe,
      description: sanitizeText(item.issueBackground ?? item.description, 2000),
      remediation: sanitizeText(item.remediationBackground ?? item.remediation, 2000),
    });
    rows.push(built.row);
    details.push(built.detail);
  }

  return { format: 'burp', channel: 'Burp Suite', rows, skipped: 0, details };
}

// ---------------------------------------------------------------------------
// 2. OWASP ZAP JSON
// ---------------------------------------------------------------------------

const zapInstanceSchema = z.object({
  uri: z.string().min(1).max(700).optional(),
});

const zapAlertSchema = z.object({
  pluginid: z.union([z.string().max(64), z.number()]).optional(),
  alertRef: z.union([z.string().max(64), z.number()]).optional(),
  alert: z.string().min(1).max(300).optional(),
  name: z.string().min(1).max(300).optional(),
  riskcode: z.union([z.string().max(10), z.number()]).optional(),
  riskdesc: z.string().max(120).optional(),
  cweid: z.union([z.string().max(40), z.number()]).optional(),
  desc: z.string().max(8000).optional(),
  solution: z.string().max(8000).optional(),
  instances: z.array(zapInstanceSchema).max(200).optional(),
});

const zapSiteSchema = z.object({
  '@name': z.string().max(400).optional(),
  name: z.string().max(400).optional(),
  alerts: z.array(zapAlertSchema).max(MAX_EXTENDED_ISSUES),
});

const zapDocumentSchema = z.object({
  site: z.array(zapSiteSchema).min(1).max(50),
});

function zapSeverity(
  riskcode: string | number | undefined,
  riskdesc: string | undefined
): Severity {
  if (riskdesc !== undefined) {
    const fromDesc = parseSeverity(riskdesc);
    if (fromDesc !== null) return fromDesc;
  }
  switch (String(riskcode ?? '')) {
    case '4':
      return 'critical';
    case '3':
      return 'high';
    case '2':
      return 'medium';
    case '1':
      return 'low';
    case '0':
      return 'info';
    default:
      invalid('Unrecognized OWASP ZAP riskcode or riskdesc.');
  }
}

function readZap(doc: Record<string, unknown>, workspace: string): ExtendedBatch {
  const parsed = zapDocumentSchema.safeParse(doc);
  if (!parsed.success) {
    invalid('Expected an OWASP ZAP JSON report with a site array and alerts.');
  }
  const rows: ExtendedIssueRow[] = [];
  const details: ExtendedFindingDetail[] = [];

  for (const site of parsed.data.site) {
    const siteName = site['@name'] ?? site.name ?? 'endpoint';
    for (const alert of site.alerts) {
      const title = sanitizeText(alert.alert ?? alert.name, 250);
      if (title === null) invalid('Each OWASP ZAP alert requires an alert or name field.');
      const severity = zapSeverity(alert.riskcode, alert.riskdesc);
      const pluginPart = slugifyRulePart(
        alert.pluginid !== undefined
          ? String(alert.pluginid)
          : alert.alertRef !== undefined
            ? String(alert.alertRef)
            : title
      );
      const cwe =
        alert.cweid !== undefined && String(alert.cweid) !== '-1' && String(alert.cweid) !== '0'
          ? `CWE-${String(alert.cweid)}`
          : null;
      const uris =
        alert.instances && alert.instances.length > 0
          ? alert.instances
              .map((inst) => inst.uri)
              .filter((u): u is string => typeof u === 'string' && u.length > 0)
          : [siteName];
      const uniqueUris = [...new Set(uris.length > 0 ? uris : [siteName])];

      for (const uri of uniqueUris) {
        if (rows.length >= MAX_EXTENDED_ISSUES) {
          invalid('Split the OWASP ZAP report into files of at most 500 findings.');
        }
        const built = buildIssue({
          producer: 'OWASP ZAP',
          rule: `pentest:zap:${pluginPart}`,
          title,
          path: normalizeLocationPath(workspace, uri),
          line: null,
          severity,
          stableId: `${pluginPart}:${uri}`,
          cwe,
          description: sanitizeText(alert.desc, 2000),
          remediation: sanitizeText(alert.solution, 2000),
        });
        rows.push(built.row);
        details.push(built.detail);
      }
    }
  }

  return { format: 'zap', channel: 'OWASP ZAP', rows, skipped: 0, details };
}

// ---------------------------------------------------------------------------
// 3. Nuclei JSONL
// ---------------------------------------------------------------------------

const nucleiEntrySchema = z.object({
  'template-id': z.string().min(1).max(160),
  'matcher-name': z.string().max(120).optional(),
  host: z.string().max(400).optional(),
  'matched-at': z.string().max(700).optional(),
  info: z.object({
    name: z.string().min(1).max(300),
    severity: z.string().min(1).max(40),
    description: z.string().max(4000).optional(),
    remediation: z.string().max(4000).optional(),
    classification: z
      .object({
        'cwe-id': z.array(z.string().max(40)).max(10).optional(),
      })
      .optional(),
  }),
});

function readNuclei(lines: readonly string[], workspace: string): ExtendedBatch {
  if (lines.length === 0 || lines.length > MAX_EXTENDED_ISSUES) {
    invalid('Expected 1 to 500 Nuclei JSONL entries.');
  }
  const rows: ExtendedIssueRow[] = [];
  const details: ExtendedFindingDetail[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    if (rawLine === undefined) continue;
    let obj: unknown;
    try {
      obj = JSON.parse(rawLine);
    } catch {
      invalid(`Malformed JSON on Nuclei JSONL line ${i + 1}.`);
    }
    const parsed = nucleiEntrySchema.safeParse(obj);
    if (!parsed.success) {
      invalid(`Invalid Nuclei finding on line ${i + 1}.`);
    }
    const entry = parsed.data;
    const severity = parseSeverity(entry.info.severity);
    if (severity === null) invalid(`Unrecognized Nuclei severity on line ${i + 1}.`);
    const templateSlug = slugifyRulePart(entry['template-id']);
    const target = entry['matched-at'] ?? entry.host ?? 'endpoint/unknown';
    const cwe = entry.info.classification?.['cwe-id']?.[0] ?? null;

    const built = buildIssue({
      producer: 'Nuclei',
      rule: `pentest:nuclei:${templateSlug}`,
      title: sanitizeText(entry.info.name, 250) ?? templateSlug,
      path: normalizeLocationPath(workspace, target),
      line: null,
      severity,
      stableId: `${templateSlug}:${entry['matcher-name'] ?? ''}:${target}`,
      cwe,
      description: sanitizeText(entry.info.description, 2000),
      remediation: sanitizeText(entry.info.remediation, 2000),
    });
    rows.push(built.row);
    details.push(built.detail);
  }

  return { format: 'nuclei', channel: 'Nuclei', rows, skipped: 0, details };
}

// ---------------------------------------------------------------------------
// 4. Trivy JSON
// ---------------------------------------------------------------------------

const trivyVulnSchema = z.object({
  VulnerabilityID: z.string().min(1).max(120),
  PkgName: z.string().min(1).max(200),
  InstalledVersion: z.string().max(120).optional(),
  FixedVersion: z.string().max(120).optional(),
  Title: z.string().max(300).optional(),
  Description: z.string().max(4000).optional(),
  Severity: z.string().min(1).max(40),
  CweIDs: z.array(z.string().max(40)).max(10).optional(),
});

const trivyMisconfigSchema = z.object({
  ID: z.string().min(1).max(120),
  AVDID: z.string().max(120).optional(),
  Title: z.string().min(1).max(300),
  Description: z.string().max(4000).optional(),
  Resolution: z.string().max(4000).optional(),
  Severity: z.string().min(1).max(40),
  Status: z.string().max(40).optional(),
  CauseMetadata: z
    .object({
      StartLine: z.int().positive().max(MAX_LINE_NUMBER).optional(),
    })
    .optional(),
});

const trivySecretSchema = z.object({
  RuleID: z.string().min(1).max(120),
  Title: z.string().min(1).max(300),
  Severity: z.string().min(1).max(40),
  StartLine: z.int().positive().max(MAX_LINE_NUMBER).optional(),
});

const trivyResultSchema = z.object({
  Target: z.string().min(1).max(500),
  Vulnerabilities: z.array(trivyVulnSchema).max(MAX_EXTENDED_ISSUES).nullable().optional(),
  Misconfigurations: z.array(trivyMisconfigSchema).max(MAX_EXTENDED_ISSUES).nullable().optional(),
  Secrets: z.array(trivySecretSchema).max(MAX_EXTENDED_ISSUES).nullable().optional(),
});

const trivyDocumentSchema = z.object({
  SchemaVersion: z.int().optional(),
  ArtifactName: z.string().max(400).optional(),
  Results: z.array(trivyResultSchema).max(200),
});

function readTrivy(doc: Record<string, unknown>, workspace: string): ExtendedBatch {
  const parsed = trivyDocumentSchema.safeParse(doc);
  if (!parsed.success) {
    invalid('Expected a Trivy JSON report with a Results array.');
  }
  const rows: ExtendedIssueRow[] = [];
  const details: ExtendedFindingDetail[] = [];
  let skipped = 0;

  for (const res of parsed.data.Results) {
    const targetPath = normalizeLocationPath(workspace, res.Target);

    for (const vuln of res.Vulnerabilities ?? []) {
      if (rows.length >= MAX_EXTENDED_ISSUES) {
        invalid('Split the Trivy report into files of at most 500 findings.');
      }
      const severity = parseSeverity(vuln.Severity);
      if (severity === null) invalid(`Unrecognized Trivy severity for ${vuln.VulnerabilityID}.`);
      const idSlug = slugifyRulePart(vuln.VulnerabilityID);
      const title =
        sanitizeText(vuln.Title, 250) ??
        `${vuln.VulnerabilityID} in ${vuln.PkgName}${vuln.InstalledVersion ? `@${vuln.InstalledVersion}` : ''}`;
      const remediation = vuln.FixedVersion
        ? `Upgrade ${vuln.PkgName} to ${vuln.FixedVersion}.`
        : null;
      const built = buildIssue({
        producer: 'Trivy',
        rule: `trivy_vuln:${idSlug}`,
        title,
        path: targetPath,
        line: null,
        severity,
        stableId: `${vuln.VulnerabilityID}:${vuln.PkgName}:${vuln.InstalledVersion ?? ''}`,
        cwe: vuln.CweIDs?.[0] ?? null,
        description: sanitizeText(vuln.Description, 2000),
        remediation,
      });
      rows.push(built.row);
      details.push(built.detail);
    }

    for (const mis of res.Misconfigurations ?? []) {
      if (mis.Status !== undefined && mis.Status.toUpperCase() === 'PASS') {
        skipped += 1;
        continue;
      }
      if (rows.length >= MAX_EXTENDED_ISSUES) {
        invalid('Split the Trivy report into files of at most 500 findings.');
      }
      const severity = parseSeverity(mis.Severity);
      if (severity === null) invalid(`Unrecognized Trivy severity for ${mis.ID}.`);
      const idSlug = slugifyRulePart(mis.AVDID ?? mis.ID);
      const line = mis.CauseMetadata?.StartLine ?? null;
      const built = buildIssue({
        producer: 'Trivy',
        rule: `trivy_config:${idSlug}`,
        title: sanitizeText(mis.Title, 250) ?? idSlug,
        path: targetPath,
        line,
        severity,
        stableId: `${idSlug}:${res.Target}:${line ?? 0}`,
        cwe: null,
        description: sanitizeText(mis.Description, 2000),
        remediation: sanitizeText(mis.Resolution, 2000),
      });
      rows.push(built.row);
      details.push(built.detail);
    }

    for (const sec of res.Secrets ?? []) {
      if (rows.length >= MAX_EXTENDED_ISSUES) {
        invalid('Split the Trivy report into files of at most 500 findings.');
      }
      const severity = parseSeverity(sec.Severity);
      if (severity === null) invalid(`Unrecognized Trivy secret severity for ${sec.RuleID}.`);
      const ruleSlug = slugifyRulePart(sec.RuleID);
      const line = sec.StartLine ?? null;
      // Never retain secret Match values.
      const built = buildIssue({
        producer: 'Trivy',
        rule: `trivy_secret:${ruleSlug}`,
        title: sanitizeText(sec.Title, 250) ?? ruleSlug,
        path: targetPath,
        line,
        severity,
        stableId: `secret:${ruleSlug}:${res.Target}:${line ?? 0}`,
        cwe: 'CWE-798',
        description: 'Potential secret detected by Trivy (matched value stripped).',
        remediation: 'Rotate the credential and remove it from the repository.',
      });
      rows.push(built.row);
      details.push(built.detail);
    }
  }

  return { format: 'trivy', channel: 'Trivy', rows, skipped, details };
}

// ---------------------------------------------------------------------------
// 5. RFC-4180 CSV Pentest Findings
// ---------------------------------------------------------------------------

function parseCsvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  let i = 0;

  while (i < text.length) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i += 1;
        continue;
      }
      field += ch ?? '';
      i += 1;
      continue;
    }

    if (ch === '"') {
      if (field.length > 0) invalid('Unexpected quote inside unquoted CSV field.');
      inQuotes = true;
      i += 1;
      continue;
    }
    if (ch === ',') {
      row.push(field);
      field = '';
      i += 1;
      continue;
    }
    if (ch === '\r' || ch === '\n') {
      row.push(field);
      field = '';
      if (row.some((c) => c.trim().length > 0)) rows.push(row);
      row = [];
      if (ch === '\r' && text[i + 1] === '\n') i += 2;
      else i += 1;
      if (rows.length > MAX_EXTENDED_ISSUES + 1) {
        invalid('CSV pentest report exceeds 500 findings.');
      }
      continue;
    }
    field += ch ?? '';
    i += 1;
  }
  if (inQuotes) invalid('Unclosed quoted field in CSV report.');
  row.push(field);
  if (row.some((c) => c.trim().length > 0)) rows.push(row);
  return rows;
}

function readCsv(text: string, workspace: string): ExtendedBatch | null {
  const parsedRows = parseCsvRows(text);
  const headerRow = parsedRows[0];
  if (headerRow === undefined || headerRow.length < 2) return null;

  const headerIndex = new Map<string, number>();
  for (let idx = 0; idx < headerRow.length; idx += 1) {
    const col = (headerRow[idx] ?? '').trim().toLowerCase().replace(/\s+/g, '_');
    if (col.length > 0 && !headerIndex.has(col)) headerIndex.set(col, idx);
  }
  const titleIdx =
    headerIndex.get('title') ?? headerIndex.get('finding') ?? headerIndex.get('name');
  const sevIdx = headerIndex.get('severity') ?? headerIndex.get('risk');
  if (titleIdx === undefined || sevIdx === undefined) return null;

  const pathIdx =
    headerIndex.get('path') ?? headerIndex.get('location') ?? headerIndex.get('asset');
  const assetIdx = headerIndex.get('asset');
  const lineIdx = headerIndex.get('line');
  const ruleIdx = headerIndex.get('rule') ?? headerIndex.get('rule_id');
  const cweIdx = headerIndex.get('cwe');
  const descIdx = headerIndex.get('description');
  const remIdx = headerIndex.get('remediation') ?? headerIndex.get('recommendation');
  const extIdx = headerIndex.get('external_id') ?? headerIndex.get('id');
  const statusIdx = headerIndex.get('status');

  const rows: ExtendedIssueRow[] = [];
  const details: ExtendedFindingDetail[] = [];
  let skipped = 0;

  for (let r = 1; r < parsedRows.length; r += 1) {
    const cells = parsedRows[r];
    if (cells === undefined) continue;
    const statusRaw = statusIdx !== undefined ? (cells[statusIdx] ?? '').trim().toLowerCase() : '';
    if (statusRaw === 'fixed' || statusRaw === 'closed' || statusRaw === 'false_positive') {
      skipped += 1;
      continue;
    }
    const title = sanitizeText(cells[titleIdx], 250);
    const severity = parseSeverity(cells[sevIdx]);
    if (title === null || severity === null) {
      invalid(`CSV row ${r + 1} requires a valid title and severity.`);
    }
    const rawPath =
      (pathIdx !== undefined ? cells[pathIdx] : undefined) ??
      (assetIdx !== undefined ? cells[assetIdx] : undefined) ??
      'pentest/report';
    const lineStr = lineIdx !== undefined ? (cells[lineIdx] ?? '').trim() : '';
    let line: number | null = null;
    if (lineStr.length > 0) {
      const n = Number(lineStr);
      if (!Number.isInteger(n) || n < 1 || n > MAX_LINE_NUMBER) {
        invalid(`CSV row ${r + 1} has an invalid line number.`);
      }
      line = n;
    }
    const cweRaw = cweIdx !== undefined ? sanitizeText(cells[cweIdx], 40) : null;
    const ruleRaw = ruleIdx !== undefined ? sanitizeText(cells[ruleIdx], 120) : null;
    const extId = extIdx !== undefined ? sanitizeText(cells[extIdx], 120) : null;
    const ruleSlug = slugifyRulePart(ruleRaw ?? cweRaw ?? title);

    const built = buildIssue({
      producer: 'Pentest CSV',
      rule: `pentest:csv:${ruleSlug}`,
      title,
      path: normalizeLocationPath(workspace, rawPath),
      line,
      severity,
      stableId: extId ?? `${ruleSlug}:${r}`,
      cwe: cweRaw,
      description: descIdx !== undefined ? sanitizeText(cells[descIdx], 2000) : null,
      remediation: remIdx !== undefined ? sanitizeText(cells[remIdx], 2000) : null,
    });
    rows.push(built.row);
    details.push(built.detail);
  }

  return { format: 'csv', channel: 'Pentest CSV', rows, skipped, details };
}

// ---------------------------------------------------------------------------
// 6. Structured Markdown Pentest Reports (GFM Tables & ### [SEV] Headings)
// ---------------------------------------------------------------------------

function parseMarkdownHeading(line: string): [string, string] | null {
  let hashes = 0;
  while (hashes < line.length && line[hashes] === '#') hashes += 1;
  if (hashes < 2 || hashes > 4) return null;
  let idx = hashes;
  while (idx < line.length && (line[idx] === ' ' || line[idx] === '\t')) idx += 1;
  if (idx === hashes || line[idx] !== '[') return null;
  const closeBracket = line.indexOf(']', idx + 1);
  if (closeBracket <= idx + 1) return null;
  const severity = line.slice(idx + 1, closeBracket);
  if (!/^[A-Za-z]+$/.test(severity)) return null;
  let titleStart = closeBracket + 1;
  while (titleStart < line.length && (line[titleStart] === ' ' || line[titleStart] === '\t')) {
    titleStart += 1;
  }
  if (titleStart === closeBracket + 1 || titleStart >= line.length) return null;
  return [severity, line.slice(titleStart)];
}

function parseMarkdownBullet(line: string): [string, string] | null {
  if (line.length < 4 || (line[0] !== '-' && line[0] !== '*')) return null;
  let idx = 1;
  while (idx < line.length && (line[idx] === ' ' || line[idx] === '\t')) idx += 1;
  if (idx === 1 || idx >= line.length) return null;
  const colonIdx = line.indexOf(':', idx);
  if (colonIdx <= idx) return null;
  let keyPart = line.slice(idx, colonIdx).trimEnd();
  const leadStars = keyPart.startsWith('**') ? 2 : keyPart.startsWith('*') ? 1 : 0;
  keyPart = keyPart.slice(leadStars);
  const trailStars = keyPart.endsWith('**') ? 2 : keyPart.endsWith('*') ? 1 : 0;
  if (trailStars > 0) keyPart = keyPart.slice(0, -trailStars);
  if (keyPart.length === 0 || !/^[A-Za-z_ ]+$/.test(keyPart)) return null;
  let valPart = line.slice(colonIdx + 1).trim();
  if (leadStars > 0 && trailStars === 0 && valPart.startsWith('*'.repeat(leadStars))) {
    valPart = valPart.slice(leadStars).trim();
  }
  if (valPart.length === 0) return null;
  return [keyPart, valPart];
}

function readMarkdown(text: string, workspace: string): ExtendedBatch | null {
  const lines = text.split(/\r?\n/);
  const rows: ExtendedIssueRow[] = [];
  const details: ExtendedFindingDetail[] = [];

  // Pass 1: Heading sections (`### [HIGH] Title` with optional `- **Path:** ...` bullets).
  let i = 0;
  while (i < lines.length) {
    const line = (lines[i] ?? '').trim();
    const headingMatch = parseMarkdownHeading(line);
    if (headingMatch !== null) {
      const severity = parseSeverity(headingMatch[0]);
      const title = sanitizeText(headingMatch[1], 250);
      if (severity !== null && title !== null) {
        if (rows.length >= MAX_EXTENDED_ISSUES) {
          invalid('Markdown pentest report exceeds 500 findings.');
        }
        const meta = new Map<string, string>();
        let j = i + 1;
        while (j < lines.length) {
          const next = (lines[j] ?? '').trim();
          if (/^#{1,4}[ \t]+/.test(next)) break;
          const bullet = parseMarkdownBullet(next);
          if (bullet !== null) {
            const k = bullet[0].trim().toLowerCase().replace(/\s+/g, '_');
            const v = bullet[1].trim();
            if (k.length > 0 && v.length > 0) meta.set(k, v);
          }
          j += 1;
        }
        const rawPath =
          meta.get('path') ?? meta.get('location') ?? meta.get('asset') ?? 'pentest/report';
        const lineStr = meta.get('line');
        const parsedLine =
          lineStr !== undefined && /^\d+$/.test(lineStr) && Number(lineStr) >= 1
            ? Math.min(Number(lineStr), MAX_LINE_NUMBER)
            : null;
        const cwe = sanitizeText(meta.get('cwe'), 40);
        const ruleRaw = sanitizeText(meta.get('rule') ?? meta.get('rule_id'), 120);
        const extId = sanitizeText(meta.get('external_id') ?? meta.get('id'), 120);
        const ruleSlug = slugifyRulePart(ruleRaw ?? cwe ?? title);

        const built = buildIssue({
          producer: 'Pentest Markdown',
          rule: `pentest:md:${ruleSlug}`,
          title,
          path: normalizeLocationPath(workspace, rawPath),
          line: parsedLine,
          severity,
          stableId: extId ?? `${ruleSlug}:${rawPath}:${parsedLine ?? 0}`,
          cwe,
          description: sanitizeText(meta.get('description') ?? meta.get('summary'), 2000),
          remediation: sanitizeText(meta.get('remediation') ?? meta.get('recommendation'), 2000),
        });
        rows.push(built.row);
        details.push(built.detail);
        i = j;
        continue;
      }
    }
    i += 1;
  }

  // Pass 2: GFM Markdown tables (`| Severity | Title | Path | ... |`).
  if (rows.length === 0) {
    for (let idx = 0; idx + 2 < lines.length; idx += 1) {
      const headerLine = (lines[idx] ?? '').trim();
      const sepLine = (lines[idx + 1] ?? '').trim();
      if (!headerLine.includes('|') || !/^\|?[\s:-]+(?:\|[\s:-]+)+\|?$/.test(sepLine)) {
        continue;
      }
      const splitPipe = (raw: string): string[] =>
        raw
          .replace(/^\|/, '')
          .replace(/\|$/, '')
          .split('|')
          .map((cell) => cell.trim());
      const headers = splitPipe(headerLine).map((h) => h.toLowerCase().replace(/\s+/g, '_'));
      const titleIdx = headers.findIndex((h) => h === 'title' || h === 'finding' || h === 'name');
      const sevIdx = headers.findIndex((h) => h === 'severity' || h === 'risk');
      if (titleIdx === -1 || sevIdx === -1) continue;

      const pathIdx = headers.findIndex((h) => h === 'path' || h === 'location' || h === 'asset');
      const ruleIdx = headers.findIndex((h) => h === 'rule' || h === 'rule_id');
      const cweIdx = headers.findIndex((h) => h === 'cwe');
      const extIdx = headers.findIndex((h) => h === 'external_id' || h === 'id');
      const remIdx = headers.findIndex((h) => h === 'remediation' || h === 'recommendation');

      let rowIdx = idx + 2;
      while (rowIdx < lines.length) {
        const bodyLine = (lines[rowIdx] ?? '').trim();
        if (!bodyLine.includes('|')) break;
        const cells = splitPipe(bodyLine);
        const title = sanitizeText(cells[titleIdx], 250);
        const severity = parseSeverity(cells[sevIdx]);
        if (title === null || severity === null) {
          invalid(`Markdown table row ${rowIdx + 1} requires a valid title and severity.`);
        }
        if (rows.length >= MAX_EXTENDED_ISSUES) {
          invalid('Markdown pentest table exceeds 500 findings.');
        }
        const rawPath = (pathIdx >= 0 ? cells[pathIdx] : undefined) ?? 'pentest/report';
        const cwe = cweIdx >= 0 ? sanitizeText(cells[cweIdx], 40) : null;
        const ruleRaw = ruleIdx >= 0 ? sanitizeText(cells[ruleIdx], 120) : null;
        const extId = extIdx >= 0 ? sanitizeText(cells[extIdx], 120) : null;
        const ruleSlug = slugifyRulePart(ruleRaw ?? cwe ?? title);

        const built = buildIssue({
          producer: 'Pentest Markdown',
          rule: `pentest:md:${ruleSlug}`,
          title,
          path: normalizeLocationPath(workspace, rawPath),
          line: null,
          severity,
          stableId: extId ?? `${ruleSlug}:${rowIdx}`,
          cwe,
          description: null,
          remediation: remIdx >= 0 ? sanitizeText(cells[remIdx], 2000) : null,
        });
        rows.push(built.row);
        details.push(built.detail);
        rowIdx += 1;
      }
      if (rows.length > 0) break;
    }
  }

  if (rows.length === 0) return null;
  return { format: 'markdown', channel: 'Pentest Markdown', rows, skipped: 0, details };
}

// ---------------------------------------------------------------------------
// Dispatcher
// ---------------------------------------------------------------------------

/**
 * Attempts to parse any Wave 2 extended defensive report format (Burp JSON,
 * OWASP ZAP JSON, Nuclei JSONL, Trivy JSON, RFC-4180 CSV, or structured
 * Markdown). Returns `null` when the input does not match any recognized
 * extended format so core error handling applies cleanly.
 */
export function parseExtendedReportDocument(text: string, workspace: string): ExtendedBatch | null {
  const trimmed = text.trim();
  if (trimmed.length === 0) return null;

  if (trimmed.startsWith('{')) {
    let parsedJson: unknown;
    let validSingleJson = false;
    try {
      parsedJson = JSON.parse(trimmed);
      validSingleJson = true;
    } catch {
      // Fall through to check multi-line Nuclei JSONL.
    }

    if (validSingleJson) {
      if (!parsedJson || typeof parsedJson !== 'object' || Array.isArray(parsedJson)) {
        return null;
      }
      const obj = parsedJson as Record<string, unknown>;
      // Never intercept core SARIF / CycloneDX / OpenGrep / Issues v1 envelopes.
      if (
        Object.hasOwn(obj, 'format') ||
        Object.hasOwn(obj, 'runs') ||
        Object.hasOwn(obj, 'bomFormat') ||
        Object.hasOwn(obj, 'results')
      ) {
        return null;
      }
      if (Object.hasOwn(obj, 'Results') && Array.isArray(obj.Results)) {
        return readTrivy(obj, workspace);
      }
      if (Object.hasOwn(obj, 'site') && Array.isArray(obj.site)) {
        return readZap(obj, workspace);
      }
      if (
        Object.hasOwn(obj, 'issues') ||
        (Object.hasOwn(obj, 'report') &&
          obj.report !== null &&
          typeof obj.report === 'object' &&
          !Array.isArray(obj.report) &&
          Object.hasOwn(obj.report, 'issues'))
      ) {
        return readBurp(obj, workspace);
      }
      if (Object.hasOwn(obj, 'template-id') && Object.hasOwn(obj, 'info')) {
        return readNuclei([trimmed], workspace);
      }
      return null;
    }

    // Multi-line JSONL (Nuclei).
    const jsonLines = trimmed
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    if (jsonLines.length >= 2 && jsonLines.every((l) => l.startsWith('{'))) {
      return readNuclei(jsonLines, workspace);
    }
    return null;
  }

  // Structured Markdown pentest report.
  const md = readMarkdown(trimmed, workspace);
  if (md !== null) return md;

  // RFC-4180 CSV pentest spreadsheet.
  const csv = readCsv(trimmed, workspace);
  if (csv !== null) return csv;

  return null;
}
