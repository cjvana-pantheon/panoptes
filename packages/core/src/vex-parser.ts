// Strictly offline pure-JSON parser for OpenVEX v0.2.0 and CycloneDX 1.4-1.6 VEX documents.
// Zero external imports so both @panoptes/core and standalone Node.js 24 CLI can load it directly.
// Zero network fetches, zero eval, bounded size/depth/statement limits, prototype-pollution safe.

export const VEX_FORMATS = ['openvex', 'cyclonedx'] as const;
export type VexFormat = (typeof VEX_FORMATS)[number];

export const VEX_STATUSES = ['not_affected', 'affected', 'fixed', 'under_investigation'] as const;
export type VexStatus = (typeof VEX_STATUSES)[number];

export const VEX_JUSTIFICATIONS = [
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
] as const;
export type VexJustification = (typeof VEX_JUSTIFICATIONS)[number];

export const VEX_MAX_BYTES = 2 * 1024 * 1024;
export const VEX_MAX_STATEMENTS = 500;
export const VEX_ADVISORY_NOTE =
  'Vendor VEX statements are advisory provenance and never auto-close findings; verify locally before triaging.';

const MAX_JSON_DEPTH = 32;
const MAX_DOCUMENT_ID_LEN = 500;
const MAX_AUTHOR_LEN = 300;
const MAX_VULN_ID_LEN = 120;
const MAX_PRODUCT_ID_LEN = 500;
const MAX_STATEMENT_TEXT_LEN = 2000;
const MAX_EVIDENCE_DEPTH = 16;
const MAX_EVIDENCE_NODES = 1000;
const MAX_ADVISORY_IDS = 50;

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const VEX_STATUS_SET: ReadonlySet<string> = new Set(VEX_STATUSES);
const VEX_JUSTIFICATION_SET: ReadonlySet<string> = new Set(VEX_JUSTIFICATIONS);
const CYCLONEDX_SPEC_VERSIONS: ReadonlySet<string> = new Set(['1.4', '1.5', '1.6']);

const CYCLONEDX_STATE_MAP: ReadonlyMap<string, VexStatus> = new Map([
  ['not_affected', 'not_affected'],
  ['false_positive', 'not_affected'],
  ['exploitable', 'affected'],
  ['resolved', 'fixed'],
  ['resolved_with_pedigree', 'fixed'],
  ['in_triage', 'under_investigation'],
]);

const CYCLONEDX_JUSTIFICATION_MAP: ReadonlyMap<string, VexJustification> = new Map([
  ['code_not_present', 'vulnerable_code_not_present'],
  ['code_not_reachable', 'vulnerable_code_not_in_execute_path'],
  ['requires_configuration', 'inline_mitigations_already_exist'],
  ['requires_dependency', 'inline_mitigations_already_exist'],
  ['requires_environment', 'inline_mitigations_already_exist'],
  ['protected_by_compiler', 'inline_mitigations_already_exist'],
  ['protected_at_runtime', 'inline_mitigations_already_exist'],
  ['protected_at_perimeter', 'inline_mitigations_already_exist'],
  ['protected_by_mitigating_control', 'inline_mitigations_already_exist'],
]);

const VULN_ID_PATTERN = /^[A-Z0-9][A-Z0-9._:/-]{1,119}$/;
const ISO_TIMESTAMP_PATTERN =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;
// eslint-disable-next-line no-control-regex
const ANSI_CSI_PATTERN = /\x1B\[[0-?]*[ -/]*[@-~]/g;
// eslint-disable-next-line no-control-regex
const ANSI_ESC_PATTERN = /\x1B[@-Z\\-_]/g;

const ADVISORY_TOKEN_PATTERNS = [
  /\bCVE-\d{4}-\d{4,7}\b/gi,
  /\bGHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}\b/gi,
  /\b(?:OSV|PYSEC|RUSTSEC|GO|MAL)-\d{4}-\d{1,7}\b/gi,
] as const;

const PREFIXED_ADVISORY_RULE_PATTERN =
  /^(?:osv|trivy_vuln|trivy|dependabot|vuln|advisory):([A-Za-z][A-Za-z0-9_-]*-\d{4}-[A-Za-z0-9._-]+|GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4})$/i;

export class VexParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VexParseError';
  }
}

export interface ParsedVexStatement {
  readonly format: VexFormat;
  readonly document_id: string;
  readonly author: string;
  readonly issued_at: Date;
  readonly vuln_id: string;
  readonly product_id: string;
  readonly status: VexStatus;
  readonly justification: VexJustification | null;
  readonly impact_statement: string | null;
  readonly action_statement: string | null;
}

export interface ParsedVexDocument {
  readonly format: VexFormat;
  readonly document_id: string;
  readonly author: string;
  readonly issued_at: Date;
  readonly statements: readonly ParsedVexStatement[];
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function own(obj: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(obj, key) ? obj[key] : undefined;
}

function checkMaxDepth(root: unknown): void {
  const stack: Array<{ value: unknown; depth: number }> = [{ value: root, depth: 1 }];
  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) continue;
    if (current.depth > MAX_JSON_DEPTH) {
      throw new VexParseError('VEX document exceeds maximum JSON nesting depth.');
    }
    const { value, depth } = current;
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        const item: unknown = value[i];
        if (typeof item === 'object' && item !== null) {
          stack.push({ value: item, depth: depth + 1 });
        }
      }
    } else if (isPlainRecord(value)) {
      for (const key of Object.keys(value)) {
        const item = value[key];
        if (typeof item === 'object' && item !== null) {
          stack.push({ value: item, depth: depth + 1 });
        }
      }
    }
  }
}

/** Strips ANSI escapes, control chars, Unicode bidi/format chars, and normalizes whitespace. */
export function sanitizeVexText(raw: string): string {
  const wellFormed = raw.isWellFormed() ? raw : raw.toWellFormed();
  return wellFormed
    .replace(ANSI_CSI_PATTERN, ' ')
    .replace(ANSI_ESC_PATTERN, ' ')
    .replace(/[\t\n\r\v\f]+/g, ' ')
    .replace(/[\p{Cc}\p{Cf}]+/gu, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function requireTextField(raw: unknown, label: string, maxLength: number): string {
  if (typeof raw !== 'string') {
    throw new VexParseError(`${label} must be a non-empty string.`);
  }
  const cleaned = sanitizeVexText(raw);
  if (cleaned.length === 0) {
    throw new VexParseError(`${label} must be a non-empty string.`);
  }
  if (cleaned.length > maxLength) {
    throw new VexParseError(
      `${label} exceeds the maximum length of ${String(maxLength)} characters.`
    );
  }
  return cleaned;
}

function optionalTextField(raw: unknown, label: string, maxLength: number): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string') {
    throw new VexParseError(`${label} must be a string when provided.`);
  }
  const cleaned = sanitizeVexText(raw);
  if (cleaned.length === 0) return null;
  if (cleaned.length > maxLength) {
    throw new VexParseError(
      `${label} exceeds the maximum length of ${String(maxLength)} characters.`
    );
  }
  return cleaned;
}

function normalizeVulnId(raw: unknown, label: string): string {
  const cleaned = requireTextField(raw, label, MAX_VULN_ID_LEN).toUpperCase();
  if (!VULN_ID_PATTERN.test(cleaned)) {
    throw new VexParseError(
      `${label} must be a canonical vulnerability identifier (for example CVE-2025-12345 or GHSA-xxxx-xxxx-xxxx).`
    );
  }
  return cleaned;
}

function parseIsoTimestamp(raw: unknown, label: string): Date {
  if (typeof raw !== 'string') {
    throw new VexParseError(`${label} must be an ISO-8601 timestamp string.`);
  }
  const cleaned = sanitizeVexText(raw);
  const match = ISO_TIMESTAMP_PATTERN.exec(cleaned);
  if (!match) {
    throw new VexParseError(`${label} must be a valid ISO-8601 timestamp with timezone.`);
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const tz = match[8] ?? 'Z';

  if (year < 1970 || year > 2200 || month < 1 || month > 12 || day < 1 || day > 31) {
    throw new VexParseError(`${label} contains an out-of-range calendar date.`);
  }
  if (hour > 23 || minute > 59 || second > 59) {
    throw new VexParseError(`${label} contains an invalid time of day.`);
  }
  const calCheck = new Date(Date.UTC(year, month - 1, day));
  if (
    calCheck.getUTCFullYear() !== year ||
    calCheck.getUTCMonth() !== month - 1 ||
    calCheck.getUTCDate() !== day
  ) {
    throw new VexParseError(`${label} is not a real calendar date.`);
  }
  if (tz !== 'Z') {
    const tzHours = Number(tz.slice(1, 3));
    const tzMins = Number(tz.slice(4, 6));
    if (tzHours > 23 || tzMins > 59) {
      throw new VexParseError(`${label} contains an invalid timezone offset.`);
    }
  }
  const parsed = Date.parse(cleaned);
  if (Number.isNaN(parsed)) {
    throw new VexParseError(`${label} is not a valid ISO-8601 timestamp.`);
  }
  return new Date(parsed);
}

function hasOpenVexContext(doc: Record<string, unknown>): boolean {
  const ctx = own(doc, '@context');
  if (typeof ctx === 'string') {
    return ctx.toLowerCase().includes('openvex.dev');
  }
  if (Array.isArray(ctx)) {
    return ctx.some(
      (item: unknown) => typeof item === 'string' && item.toLowerCase().includes('openvex.dev')
    );
  }
  return false;
}

function hasCycloneDxMarker(doc: Record<string, unknown>): boolean {
  return own(doc, 'bomFormat') === 'CycloneDX';
}

function parseOpenVexProduct(item: unknown, index: number): string {
  const label = `OpenVEX statement product[${String(index)}]`;
  if (typeof item === 'string') {
    return requireTextField(item, label, MAX_PRODUCT_ID_LEN);
  }
  if (isPlainRecord(item)) {
    const atId = own(item, '@id');
    if (typeof atId === 'string' && sanitizeVexText(atId).length > 0) {
      return requireTextField(atId, label, MAX_PRODUCT_ID_LEN);
    }
    const identifiers = own(item, 'identifiers');
    if (isPlainRecord(identifiers)) {
      const purl = own(identifiers, 'purl');
      if (typeof purl === 'string' && sanitizeVexText(purl).length > 0) {
        return requireTextField(purl, label, MAX_PRODUCT_ID_LEN);
      }
    }
    const name = own(item, 'name');
    if (typeof name === 'string' && sanitizeVexText(name).length > 0) {
      return requireTextField(name, label, MAX_PRODUCT_ID_LEN);
    }
  }
  throw new VexParseError(`${label} must be a non-empty string or object with @id.`);
}

function parseOpenVexDocument(doc: Record<string, unknown>): ParsedVexDocument {
  const documentId = requireTextField(own(doc, '@id'), 'OpenVEX @id', MAX_DOCUMENT_ID_LEN);
  const docAuthor = requireTextField(own(doc, 'author'), 'OpenVEX author', MAX_AUTHOR_LEN);
  const rawDocTimestamp = own(doc, 'timestamp');
  const docTimestamp =
    rawDocTimestamp !== undefined && rawDocTimestamp !== null
      ? parseIsoTimestamp(rawDocTimestamp, 'OpenVEX timestamp')
      : null;

  const rawStatements = own(doc, 'statements');
  if (!Array.isArray(rawStatements) || rawStatements.length === 0) {
    throw new VexParseError('OpenVEX document must include a non-empty statements array.');
  }

  const parsedStatements: ParsedVexStatement[] = [];
  for (let i = 0; i < rawStatements.length; i += 1) {
    const rawStmt: unknown = rawStatements[i];
    if (!isPlainRecord(rawStmt)) {
      throw new VexParseError(`OpenVEX statements[${String(i)}] must be an object.`);
    }

    const rawVuln = own(rawStmt, 'vulnerability');
    let vulnCandidate: unknown;
    if (typeof rawVuln === 'string') {
      vulnCandidate = rawVuln;
    } else if (isPlainRecord(rawVuln)) {
      const name = own(rawVuln, 'name');
      vulnCandidate =
        typeof name === 'string' && sanitizeVexText(name).length > 0 ? name : own(rawVuln, '@id');
    } else {
      throw new VexParseError(
        `OpenVEX statements[${String(i)}].vulnerability must be a string or object with name.`
      );
    }
    const vulnId = normalizeVulnId(vulnCandidate, `OpenVEX statements[${String(i)}].vulnerability`);

    const rawStatus = own(rawStmt, 'status');
    if (typeof rawStatus !== 'string') {
      throw new VexParseError(`OpenVEX statements[${String(i)}].status is required.`);
    }
    const statusText = sanitizeVexText(rawStatus).toLowerCase();
    if (!VEX_STATUS_SET.has(statusText)) {
      throw new VexParseError(
        `OpenVEX statements[${String(i)}].status must be one of: ${VEX_STATUSES.join(', ')}.`
      );
    }
    const status = statusText as VexStatus;

    const rawJustification = own(rawStmt, 'justification');
    let justification: VexJustification | null = null;
    if (rawJustification !== undefined && rawJustification !== null) {
      if (typeof rawJustification !== 'string') {
        throw new VexParseError(`OpenVEX statements[${String(i)}].justification must be a string.`);
      }
      const justText = sanitizeVexText(rawJustification).toLowerCase();
      if (justText.length > 0) {
        if (!VEX_JUSTIFICATION_SET.has(justText)) {
          throw new VexParseError(
            `OpenVEX statements[${String(i)}].justification is not a valid OpenVEX justification.`
          );
        }
        if (status !== 'not_affected') {
          throw new VexParseError(
            `OpenVEX statements[${String(i)}].justification is only permitted when status is not_affected.`
          );
        }
        justification = justText as VexJustification;
      }
    }

    const impactStatement = optionalTextField(
      own(rawStmt, 'impact_statement'),
      `OpenVEX statements[${String(i)}].impact_statement`,
      MAX_STATEMENT_TEXT_LEN
    );
    const actionStatement = optionalTextField(
      own(rawStmt, 'action_statement'),
      `OpenVEX statements[${String(i)}].action_statement`,
      MAX_STATEMENT_TEXT_LEN
    );

    if (status === 'not_affected' && justification === null && impactStatement === null) {
      throw new VexParseError(
        `OpenVEX statements[${String(i)}] with status not_affected requires either justification or impact_statement.`
      );
    }

    const rawStmtAuthor = own(rawStmt, 'author');
    const stmtAuthor =
      rawStmtAuthor !== undefined && rawStmtAuthor !== null
        ? requireTextField(rawStmtAuthor, `OpenVEX statements[${String(i)}].author`, MAX_AUTHOR_LEN)
        : docAuthor;

    const rawStmtTs = own(rawStmt, 'timestamp');
    const issuedAt =
      rawStmtTs !== undefined && rawStmtTs !== null
        ? parseIsoTimestamp(rawStmtTs, `OpenVEX statements[${String(i)}].timestamp`)
        : docTimestamp;
    if (issuedAt === null) {
      throw new VexParseError(
        `OpenVEX statements[${String(i)}] requires a valid ISO-8601 timestamp on the statement or document.`
      );
    }

    const rawProducts = own(rawStmt, 'products');
    if (!Array.isArray(rawProducts) || rawProducts.length === 0) {
      throw new VexParseError(
        `OpenVEX statements[${String(i)}].products must be a non-empty array.`
      );
    }

    for (let p = 0; p < rawProducts.length; p += 1) {
      if (parsedStatements.length >= VEX_MAX_STATEMENTS) {
        throw new VexParseError(
          `VEX document exceeds the maximum of ${String(VEX_MAX_STATEMENTS)} statements per import.`
        );
      }
      const productId = parseOpenVexProduct(rawProducts[p], p);
      parsedStatements.push({
        format: 'openvex',
        document_id: documentId,
        author: stmtAuthor,
        issued_at: issuedAt,
        vuln_id: vulnId,
        product_id: productId,
        status,
        justification,
        impact_statement: impactStatement,
        action_statement: actionStatement,
      });
    }
  }

  return {
    format: 'openvex',
    document_id: documentId,
    author: docAuthor,
    issued_at: docTimestamp ?? parsedStatements[0]!.issued_at,
    statements: parsedStatements,
  };
}

function extractCycloneDxMetadataAuthor(metadata: Record<string, unknown> | null): string | null {
  if (!metadata) return null;

  const authors = own(metadata, 'authors');
  if (Array.isArray(authors)) {
    for (const entry of authors) {
      if (!isPlainRecord(entry)) continue;
      const name = own(entry, 'name');
      if (typeof name === 'string' && sanitizeVexText(name).length > 0) {
        return requireTextField(name, 'CycloneDX metadata.authors[].name', MAX_AUTHOR_LEN);
      }
      const email = own(entry, 'email');
      if (typeof email === 'string' && sanitizeVexText(email).length > 0) {
        return requireTextField(email, 'CycloneDX metadata.authors[].email', MAX_AUTHOR_LEN);
      }
    }
  }

  for (const key of ['supplier', 'manufacturer'] as const) {
    const org = own(metadata, key);
    if (isPlainRecord(org)) {
      const name = own(org, 'name');
      if (typeof name === 'string' && sanitizeVexText(name).length > 0) {
        return requireTextField(name, `CycloneDX metadata.${key}.name`, MAX_AUTHOR_LEN);
      }
    }
  }

  const tools = own(metadata, 'tools');
  if (Array.isArray(tools)) {
    for (const tool of tools) {
      if (!isPlainRecord(tool)) continue;
      const vendor = own(tool, 'vendor');
      const name = own(tool, 'name');
      const candidate =
        typeof vendor === 'string' && sanitizeVexText(vendor).length > 0 ? vendor : name;
      if (typeof candidate === 'string' && sanitizeVexText(candidate).length > 0) {
        return requireTextField(candidate, 'CycloneDX metadata.tools[]', MAX_AUTHOR_LEN);
      }
    }
  } else if (isPlainRecord(tools)) {
    for (const bucket of ['components', 'services'] as const) {
      const entries = own(tools, bucket);
      if (!Array.isArray(entries)) continue;
      for (const entry of entries) {
        if (!isPlainRecord(entry)) continue;
        const name = own(entry, 'name');
        if (typeof name === 'string' && sanitizeVexText(name).length > 0) {
          return requireTextField(
            name,
            `CycloneDX metadata.tools.${bucket}[].name`,
            MAX_AUTHOR_LEN
          );
        }
      }
    }
  }

  return null;
}

function parseCycloneDxDocument(doc: Record<string, unknown>): ParsedVexDocument {
  const rawSpecVersion = own(doc, 'specVersion');
  if (typeof rawSpecVersion !== 'string' || !CYCLONEDX_SPEC_VERSIONS.has(rawSpecVersion.trim())) {
    throw new VexParseError('CycloneDX VEX specVersion must be 1.4, 1.5, or 1.6.');
  }

  const rawMetadata = own(doc, 'metadata');
  const metadata = isPlainRecord(rawMetadata) ? rawMetadata : null;

  let documentId: string;
  const rawSerial = own(doc, 'serialNumber');
  if (typeof rawSerial === 'string' && sanitizeVexText(rawSerial).length > 0) {
    documentId = requireTextField(rawSerial, 'CycloneDX serialNumber', MAX_DOCUMENT_ID_LEN);
  } else if (metadata && isPlainRecord(own(metadata, 'component'))) {
    const comp = own(metadata, 'component') as Record<string, unknown>;
    const bomRef = own(comp, 'bom-ref');
    const compName = own(comp, 'name');
    const fallback =
      typeof bomRef === 'string' && sanitizeVexText(bomRef).length > 0 ? bomRef : compName;
    documentId = requireTextField(fallback, 'CycloneDX serialNumber', MAX_DOCUMENT_ID_LEN);
  } else {
    throw new VexParseError('CycloneDX VEX document is missing serialNumber.');
  }

  const metaAuthor = extractCycloneDxMetadataAuthor(metadata);
  const rawMetaTs = metadata ? own(metadata, 'timestamp') : undefined;
  const metaTimestamp =
    rawMetaTs !== undefined && rawMetaTs !== null
      ? parseIsoTimestamp(rawMetaTs, 'CycloneDX metadata.timestamp')
      : null;

  const rawVulns = own(doc, 'vulnerabilities');
  if (!Array.isArray(rawVulns) || rawVulns.length === 0) {
    throw new VexParseError(
      'CycloneDX VEX document must include a non-empty vulnerabilities array.'
    );
  }

  const parsedStatements: ParsedVexStatement[] = [];
  for (let i = 0; i < rawVulns.length; i += 1) {
    const rawVuln: unknown = rawVulns[i];
    if (!isPlainRecord(rawVuln)) {
      throw new VexParseError(`CycloneDX vulnerabilities[${String(i)}] must be an object.`);
    }

    const vulnId = normalizeVulnId(
      own(rawVuln, 'id'),
      `CycloneDX vulnerabilities[${String(i)}].id`
    );

    const rawAnalysis = own(rawVuln, 'analysis');
    if (!isPlainRecord(rawAnalysis)) {
      throw new VexParseError(`CycloneDX vulnerabilities[${String(i)}].analysis is required.`);
    }
    const rawState = own(rawAnalysis, 'state');
    if (typeof rawState !== 'string') {
      throw new VexParseError(
        `CycloneDX vulnerabilities[${String(i)}].analysis.state is required.`
      );
    }
    const mappedStatus = CYCLONEDX_STATE_MAP.get(sanitizeVexText(rawState).toLowerCase());
    if (mappedStatus === undefined) {
      throw new VexParseError(
        `CycloneDX vulnerabilities[${String(i)}].analysis.state is not a supported VEX state.`
      );
    }

    const rawJust = own(rawAnalysis, 'justification');
    let justification: VexJustification | null = null;
    if (rawJust !== undefined && rawJust !== null) {
      if (typeof rawJust !== 'string') {
        throw new VexParseError(
          `CycloneDX vulnerabilities[${String(i)}].analysis.justification must be a string.`
        );
      }
      const justKey = sanitizeVexText(rawJust).toLowerCase();
      if (justKey.length > 0) {
        const mappedJust = CYCLONEDX_JUSTIFICATION_MAP.get(justKey);
        if (mappedJust === undefined) {
          throw new VexParseError(
            `CycloneDX vulnerabilities[${String(i)}].analysis.justification is not a supported CycloneDX justification.`
          );
        }
        if (mappedStatus === 'not_affected') {
          justification = mappedJust;
        }
      }
    }

    const impactStatement = optionalTextField(
      own(rawAnalysis, 'detail'),
      `CycloneDX vulnerabilities[${String(i)}].analysis.detail`,
      MAX_STATEMENT_TEXT_LEN
    );

    if (mappedStatus === 'not_affected' && justification === null && impactStatement === null) {
      throw new VexParseError(
        `CycloneDX vulnerabilities[${String(i)}] with not_affected state requires analysis.justification or analysis.detail.`
      );
    }

    let actionStatement = optionalTextField(
      own(rawVuln, 'recommendation'),
      `CycloneDX vulnerabilities[${String(i)}].recommendation`,
      MAX_STATEMENT_TEXT_LEN
    );
    if (actionStatement === null) {
      const rawResponse = own(rawAnalysis, 'response');
      if (Array.isArray(rawResponse) && rawResponse.length > 0) {
        const responses = rawResponse
          .filter((item: unknown): item is string => typeof item === 'string')
          .map((item) => sanitizeVexText(item))
          .filter((item) => item.length > 0);
        if (responses.length > 0) {
          actionStatement = requireTextField(
            `Recommended response: ${responses.join(', ')}`,
            `CycloneDX vulnerabilities[${String(i)}].analysis.response`,
            MAX_STATEMENT_TEXT_LEN
          );
        }
      }
    }

    const rawSource = own(rawVuln, 'source');
    const sourceAuthor =
      isPlainRecord(rawSource) &&
      typeof own(rawSource, 'name') === 'string' &&
      sanitizeVexText(own(rawSource, 'name') as string).length > 0
        ? requireTextField(
            own(rawSource, 'name'),
            `CycloneDX vulnerabilities[${String(i)}].source.name`,
            MAX_AUTHOR_LEN
          )
        : null;
    const author = metaAuthor ?? sourceAuthor;
    if (author === null) {
      throw new VexParseError(
        'CycloneDX VEX document requires an author in metadata.authors, metadata.supplier, metadata.manufacturer, metadata.tools, or vulnerability.source.'
      );
    }

    const rawUpdated = own(rawVuln, 'updated');
    const rawPublished = own(rawVuln, 'published');
    const issuedAt =
      rawUpdated !== undefined && rawUpdated !== null
        ? parseIsoTimestamp(rawUpdated, `CycloneDX vulnerabilities[${String(i)}].updated`)
        : rawPublished !== undefined && rawPublished !== null
          ? parseIsoTimestamp(rawPublished, `CycloneDX vulnerabilities[${String(i)}].published`)
          : metaTimestamp;
    if (issuedAt === null) {
      throw new VexParseError(
        `CycloneDX vulnerabilities[${String(i)}] requires a valid ISO-8601 timestamp on updated, published, or metadata.timestamp.`
      );
    }

    const rawAffects = own(rawVuln, 'affects');
    if (!Array.isArray(rawAffects) || rawAffects.length === 0) {
      throw new VexParseError(
        `CycloneDX vulnerabilities[${String(i)}].affects must be a non-empty array.`
      );
    }

    for (let a = 0; a < rawAffects.length; a += 1) {
      if (parsedStatements.length >= VEX_MAX_STATEMENTS) {
        throw new VexParseError(
          `VEX document exceeds the maximum of ${String(VEX_MAX_STATEMENTS)} statements per import.`
        );
      }
      const affect: unknown = rawAffects[a];
      if (!isPlainRecord(affect)) {
        throw new VexParseError(
          `CycloneDX vulnerabilities[${String(i)}].affects[${String(a)}] must be an object with ref.`
        );
      }
      const productId = requireTextField(
        own(affect, 'ref'),
        `CycloneDX vulnerabilities[${String(i)}].affects[${String(a)}].ref`,
        MAX_PRODUCT_ID_LEN
      );
      parsedStatements.push({
        format: 'cyclonedx',
        document_id: documentId,
        author,
        issued_at: issuedAt,
        vuln_id: vulnId,
        product_id: productId,
        status: mappedStatus,
        justification,
        impact_statement: impactStatement,
        action_statement: actionStatement,
      });
    }
  }

  return {
    format: 'cyclonedx',
    document_id: documentId,
    author: metaAuthor ?? parsedStatements[0]!.author,
    issued_at: metaTimestamp ?? parsedStatements[0]!.issued_at,
    statements: parsedStatements,
  };
}

/**
 * Strictly offline parser for OpenVEX v0.2.0 and CycloneDX 1.4-1.6 VEX JSON documents.
 * Throws VexParseError on malformed, oversized, ambiguous, or incomplete input.
 */
export function parseVexDocumentRaw(rawJson: string): ParsedVexDocument {
  if (typeof rawJson !== 'string') {
    throw new VexParseError('VEX document must be a UTF-8 JSON string.');
  }
  const byteLength = new TextEncoder().encode(rawJson).byteLength;
  if (byteLength === 0 || rawJson.trim().length === 0) {
    throw new VexParseError('VEX document must not be empty.');
  }
  if (byteLength > VEX_MAX_BYTES) {
    throw new VexParseError('VEX document exceeds the 2 MiB size limit.');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson, (key: string, value: unknown) => {
      if (FORBIDDEN_KEYS.has(key)) return undefined;
      return value;
    });
  } catch {
    throw new VexParseError('VEX document is not valid JSON.');
  }

  if (!isPlainRecord(parsed)) {
    throw new VexParseError('VEX document must be a top-level JSON object.');
  }

  checkMaxDepth(parsed);

  const isOpenVex = hasOpenVexContext(parsed);
  const isCycloneDx = hasCycloneDxMarker(parsed);

  if (isOpenVex && isCycloneDx) {
    throw new VexParseError('Ambiguous VEX document: matches both OpenVEX and CycloneDX markers.');
  }
  if (!isOpenVex && !isCycloneDx) {
    throw new VexParseError(
      'Unsupported VEX document format. Expected an OpenVEX v0.2.0 or CycloneDX 1.4-1.6 VEX JSON document.'
    );
  }

  return isOpenVex ? parseOpenVexDocument(parsed) : parseCycloneDxDocument(parsed);
}

function collectAdvisoryTokens(text: string, into: Set<string>): void {
  if (into.size >= MAX_ADVISORY_IDS) return;
  const bounded = text.length > 8192 ? text.slice(0, 8192) : text;
  for (const pattern of ADVISORY_TOKEN_PATTERNS) {
    pattern.lastIndex = 0;
    for (const match of bounded.matchAll(pattern)) {
      if (match[0]) {
        into.add(match[0].toUpperCase());
        if (into.size >= MAX_ADVISORY_IDS) return;
      }
    }
  }
}

/**
 * Extracts canonical uppercase CVE, GHSA, and OSV identifiers from a finding's rule_id and evidence.
 */
export function extractAdvisoryIdsFromFinding(ruleId: string, evidence?: unknown): string[] {
  const found = new Set<string>();
  if (typeof ruleId === 'string' && ruleId.length > 0) {
    collectAdvisoryTokens(ruleId, found);
    const prefixed = PREFIXED_ADVISORY_RULE_PATTERN.exec(ruleId.trim());
    if (prefixed?.[1] && found.size < MAX_ADVISORY_IDS) {
      found.add(prefixed[1].toUpperCase());
    }
  }

  if (evidence !== undefined && evidence !== null) {
    const stack: Array<{ value: unknown; depth: number }> = [{ value: evidence, depth: 0 }];
    let visited = 0;
    while (stack.length > 0 && visited < MAX_EVIDENCE_NODES && found.size < MAX_ADVISORY_IDS) {
      const current = stack.pop();
      if (!current) continue;
      visited += 1;
      const { value, depth } = current;
      if (typeof value === 'string') {
        collectAdvisoryTokens(value, found);
        continue;
      }
      if (depth >= MAX_EVIDENCE_DEPTH || typeof value !== 'object' || value === null) {
        continue;
      }
      if (Array.isArray(value)) {
        for (let i = 0; i < value.length && i < 200; i += 1) {
          stack.push({ value: value[i], depth: depth + 1 });
        }
      } else {
        const entries = Object.entries(value as Record<string, unknown>);
        for (let i = 0; i < entries.length && i < 200; i += 1) {
          const entry = entries[i];
          if (entry) stack.push({ value: entry[1], depth: depth + 1 });
        }
      }
    }
  }

  return [...found].sort();
}
