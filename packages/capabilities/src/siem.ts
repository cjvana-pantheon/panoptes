// High-Volume Partitioned SIEM capabilities: multi-format ingest (OCSF, CEF, Syslog,
// Cloud Audit, WAF/HTTP, K8s Audit, DNS Query, SCM Audit), atomic hourly rollups,
// partition-pruned search with safe structured queries, IOC management, declarative
// Sigma-style zero-regex correlation rules, and cross-layer attack-story correlation
// and case promotion fusing SIEM, eBPF EDR, Behavioral ML, and open findings.

import { isDeepStrictEqual } from 'node:util';
import {
  applySiemIocMatches,
  BUILTIN_SIEM_RULES,
  EDR_EVENT_KINDS,
  PanoptesError,
  SEVERITIES,
  SIEM_IOC_TYPES,
  SIEM_OUTCOMES,
  SIEM_QUERY_MAX_LENGTH,
  SIEM_SOURCE_TYPES,
  compileSiemRule,
  correlateCrossLayerAttackStory,
  deriveNetworkPrefix,
  evaluateSiemRules,
  ipMatchesCidr,
  matchSiemIocs,
  normalizeIpAddress,
  parseCidr,
  parseSiemBatch,
  parseSiemQuery,
  siemCorrelationRuleFromRow,
  siemCorrelationRuleRecordSchema,
  siemEventFromRow,
  siemEventRecordSchema,
  siemIocFromRow,
  siemIocRecordSchema,
  siemRuleDefinitionSchema,
  sha256LengthPrefixed,
  stripControlChars,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
  type BehavioralInsightSignal,
  type CompiledSiemRule,
  type CrossLayerAttackStory,
  type EdrDetection,
  type EdrEventKind,
  type NormalizedSiemEvent,
  type RuntimeCorrelatableFinding,
  type Severity,
  type SiemCorrelationRule,
  type SiemIocEntry,
  type SiemIocType,
  type SiemOutcome,
  type SiemParserFormat,
  type SiemQueryClause,
  type SiemRuleCondition,
  type SiemRuleMatch,
  type SiemSourceType,
  type SiemWafAction,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { type Capability, defineCapability, jsonObjectUpTo, storedTextSchema } from './define.js';
import { shippedWithoutBase } from './siem-shipped-rules.js';

export const SIEM_INGEST_BATCH_MAX = 10_000;
const SIEM_INSERT_CHUNK_SIZE = 400;
const DEFAULT_SEARCH_WINDOW_MS = 24 * 3_600_000;
const ROLLING_RULE_HITS_WINDOW_MS = 24 * 3_600_000;
const RULE_HIT_BUCKET_MS = 60_000;
const SIEM_CORRELATION_HISTORY_LIMIT = 5_000;
/** How many of the newest matching events the groups of a batch share the limit above from. */
const SIEM_CORRELATION_SHARED_LIMIT = 100_000;
const TIMESTAMP_FALLBACK_SENTINEL_ISO = '1970-01-01T00:00:00.001Z';
const TIMESTAMP_FREE_DEDUPE_LOOKBACK_MS = 24 * 3_600_000;
const TIMESTAMP_FREE_DEDUPE_LOOKAHEAD_MS = 5 * 60_000;
const RULE_KEY_PATTERN = /^[a-z][a-z0-9_:-]{1,99}$/;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const JA3_HEX_PATTERN = /^[0-9a-f]{32}$/;

const BUILTIN_RULE_MAP = new Map<string, SiemCorrelationRule>(
  BUILTIN_SIEM_RULES.map((rule) => [rule.rule_key, rule])
);

function hasAsciiControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function dbSingleLineTextSchema(min: number, max: number) {
  return storedTextSchema(min, max).refine(
    (value) => value.trim().length >= min && !hasAsciiControlChars(value),
    `Expected ${min}..${max} non-blank characters without control characters.`
  );
}

function parseIsoTimestamp(raw: string, fieldName: string): Date {
  const parsed = new Date(raw);
  const year = parsed.getUTCFullYear();
  if (Number.isNaN(parsed.getTime()) || year < 1 || year > 9999) {
    throw new PanoptesError('invalid_input', `${fieldName} must fall in years 1 to 9999 UTC.`);
  }
  return parsed;
}

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function sanitizeJsonValue(value: unknown, depth: number, seen: Set<object>): unknown {
  if (value === null) return null;
  switch (typeof value) {
    case 'boolean':
      return value;
    case 'number':
      return Number.isFinite(value) ? value : null;
    case 'string':
      return stripControlChars(value, 2048);
    case 'bigint':
      return value.toString();
    case 'object':
      break;
    default:
      return null;
  }
  if (depth >= 12 || seen.has(value)) return null;
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.slice(0, 64).map((item) => sanitizeJsonValue(item, depth + 1, seen));
    }
    const out: Record<string, unknown> = {};
    let count = 0;
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined || typeof v === 'function' || typeof v === 'symbol') continue;
      if (count >= 64) break;
      const cleanKey = stripControlChars(k, 64);
      if (!cleanKey || FORBIDDEN_JSON_KEYS.has(cleanKey)) continue;
      out[cleanKey] = sanitizeJsonValue(v, depth + 1, seen);
      count += 1;
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

export function sanitizeSiemJsonObject(
  value: Record<string, unknown> | undefined
): Record<string, unknown> {
  if (!value) return {};
  const cleaned = sanitizeJsonValue(value, 0, new Set());
  return typeof cleaned === 'object' && cleaned !== null && !Array.isArray(cleaned)
    ? (cleaned as Record<string, unknown>)
    : {};
}

function nonEmptyOrNull(value: string | undefined, maxLen: number): string | null {
  if (value === undefined) return null;
  const cleaned = stripControlChars(value, maxLen);
  return cleaned.length > 0 ? cleaned : null;
}

function pinSourceName(collector: string, rawSourceName: string): string {
  const cleanCol = stripControlChars(collector, 64);
  const cleanSrc = stripControlChars(rawSourceName, 120) || 'siem';
  if (!cleanCol) return cleanSrc;
  if (cleanSrc === cleanCol || cleanSrc.startsWith(`${cleanCol}:`)) {
    return cleanSrc.slice(0, 120);
  }
  return `${cleanCol}:${cleanSrc}`.slice(0, 120);
}

async function ensureDailyPartitionForDate(db: TransactionSql, at: Date): Promise<void> {
  const dayIso = at.toISOString().slice(0, 10);
  if (dayIso < '2020-01-01' || dayIso > '2100-12-31') return;
  const suffix = dayIso.replaceAll('-', '');
  const partName = `public.siem_events_${suffix}`;
  const [existsRow] = await db<{ exists: boolean }[]>`
    select pg_catalog.to_regclass(${partName}) is not null as exists`;
  if (existsRow?.exists) return;
  try {
    await db.savepoint(async (sp) => {
      await sp`select public.ensure_telemetry_partitions(${dayIso}::date, 14)`;
    });
  } catch {
    // Fallback to siem_events_default if partition creation is contended or out of bounds.
  }
}

function normalizeIocValue(iocType: SiemIocType, raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || hasAsciiControlChars(trimmed)) {
    throw new PanoptesError(
      'invalid_input',
      'IOC value must be non-empty without control characters.'
    );
  }
  switch (iocType) {
    case 'ip': {
      const normalized = normalizeIpAddress(trimmed);
      if (!normalized) {
        throw new PanoptesError('invalid_input', 'IOC value is not a valid IPv4 or IPv6 address.');
      }
      return normalized;
    }
    case 'cidr': {
      const parsed = parseCidr(trimmed);
      if (!parsed) {
        throw new PanoptesError('invalid_input', 'IOC value is not a valid CIDR block.');
      }
      return parsed.canonical;
    }
    case 'domain': {
      let lower = trimmed.toLowerCase();
      if (lower.endsWith('.')) lower = lower.slice(0, -1);
      if (
        lower.length < 3 ||
        lower.length > 253 ||
        !lower.includes('.') ||
        !/^[a-z0-9.-]+$/.test(lower)
      ) {
        throw new PanoptesError('invalid_input', 'IOC value is not a valid domain name.');
      }
      return lower;
    }
    case 'sha256': {
      const clean = trimmed.toLowerCase().replace(/^sha256:/, '');
      if (!SHA256_HEX_PATTERN.test(clean)) {
        throw new PanoptesError(
          'invalid_input',
          'IOC value must be a 64-character SHA-256 hex digest.'
        );
      }
      return clean;
    }
    case 'user_agent': {
      const clean = stripControlChars(trimmed, 512);
      if (clean.length === 0) {
        throw new PanoptesError('invalid_input', 'User-agent IOC must not be blank.');
      }
      return clean;
    }
    case 'ja3': {
      const clean = trimmed.toLowerCase().replace(/^ja3:/, '');
      if (!JA3_HEX_PATTERN.test(clean)) {
        throw new PanoptesError(
          'invalid_input',
          'JA3 IOC must be a 32-character lowercase MD5 hex digest.'
        );
      }
      return clean;
    }
  }
}

// ---------------------------------------------------------------------------
// Shared Ingest Input/Output Schemas and Transactional Helper
// ---------------------------------------------------------------------------

export const SIEM_INGEST_FORMATS = [
  'auto',
  'ocsf',
  'cef',
  'syslog',
  'cloud_audit',
  'waf_http',
  'k8s_audit',
  'dns_query',
  'scm_audit',
  'network_flow',
  'vault_audit',
] as const;

export const siemIngestInputSchema = z.strictObject({
  format: z.enum(SIEM_INGEST_FORMATS).default('auto'),
  source_name: dbSingleLineTextSchema(1, 120).optional(),
  records: z
    .array(z.union([z.string().max(16384), z.record(z.string(), z.unknown())]))
    .min(1)
    .max(SIEM_INGEST_BATCH_MAX),
});

export type SiemIngestInput = z.output<typeof siemIngestInputSchema>;

export const siemIngestOutputSchema = z.object({
  received: z.int().min(0),
  accepted: z.int().min(0),
  inserted: z.int().min(0),
  duplicates: z.int().min(0),
  rejected: z.int().min(0),
  ioc_hits: z.int().min(0),
  rule_hits: z.int().min(0),
});

export type SiemIngestOutput = z.output<typeof siemIngestOutputSchema>;

const SIEM_EVENT_INSERT_COLUMNS = [
  'observed_at',
  'source_type',
  'source_name',
  'category',
  'action',
  'outcome',
  'severity',
  'host',
  'actor',
  'target',
  'src_ip',
  'dest_ip',
  'src_country',
  'http_method',
  'http_path',
  'http_status',
  'waf_action',
  'waf_rule_id',
  'user_agent',
  'message',
  'tags',
  'indicators',
  'mitre_techniques',
  'attrs',
  'raw_digest',
] as const;

const ROLLUP_INSERT_COLUMNS = [
  'bucket_start',
  'source_type',
  'source_name',
  'event_count',
  'error_count',
  'blocked_count',
  'high_crit_count',
  'distinct_hosts',
  'distinct_actors',
  'distinct_src_ips',
  'updated_at',
  'first_arrived_at',
] as const;

interface StoredRuleRow {
  id: string;
  rule_key: string;
  title: string;
  description: string;
  severity: Severity;
  enabled: boolean;
  builtin: boolean;
  definition: Record<string, unknown>;
  mitre_techniques: string[];
  last_run_at: Date | null;
  hits_24h: number;
  hit_buckets: Record<string, unknown>;
  builtin_base: Record<string, unknown> | null;
  created_at: Date;
  updated_at: Date;
}

/** What makes two versions of a rule different. Pausing a rule doesn't make it a new version. */
function ruleVersion(rule: SiemCorrelationRule | StoredRuleRow) {
  return {
    title: rule.title,
    description: rule.description,
    severity: rule.severity,
    mitre_techniques: [...rule.mitre_techniques],
    definition: rule.definition,
  };
}

/** The rule that runs for a stored row. A built-in rule that nobody changed follows the release. */
function rowInEffect(row: StoredRuleRow): StoredRuleRow {
  const builtin = BUILTIN_RULE_MAP.get(row.rule_key);
  if (!builtin) return row;
  const stored = ruleVersion(row);
  const unchanged = row.builtin_base
    ? isDeepStrictEqual(stored, row.builtin_base)
    : shippedWithoutBase(row.rule_key, stored);
  return unchanged ? { ...row, ...ruleVersion(builtin) } : row;
}

/** Gives a built-in rule a row, to count its matches or to lock it. */
async function storeBuiltinRule(
  db: TransactionSql,
  builtin: SiemCorrelationRule,
  now: Date
): Promise<void> {
  await db`
    insert into public.siem_correlation_rules (
      rule_key, title, description, severity, enabled, builtin,
      definition, mitre_techniques, builtin_base, updated_at
    )
    values (
      ${builtin.rule_key}, ${builtin.title}, ${builtin.description},
      ${builtin.severity}, ${builtin.enabled}, true,
      ${db.json(builtin.definition)}, ${[...builtin.mitre_techniques]}::text[],
      ${db.json(ruleVersion(builtin))}, ${now}
    )
    on conflict (rule_key) do nothing`;
}

function minuteBucketIso(ms: number): string {
  return new Date(Math.floor(ms / RULE_HIT_BUCKET_MS) * RULE_HIT_BUCKET_MS).toISOString();
}

function computeRollingHits24h(
  hitBuckets: Record<string, unknown> | null | undefined,
  storedHits24h: number,
  lastRunAt: Date | null,
  now: Date
): number {
  const cutoffMs = now.getTime() - ROLLING_RULE_HITS_WINDOW_MS;
  if (hitBuckets && Object.keys(hitBuckets).length > 0) {
    let sum = 0;
    for (const [bucketKey, rawCount] of Object.entries(hitBuckets)) {
      const bucketMs = Date.parse(bucketKey);
      if (Number.isNaN(bucketMs) || bucketMs < cutoffMs) continue;
      if (typeof rawCount === 'number' && Number.isFinite(rawCount) && rawCount > 0) {
        sum += Math.trunc(rawCount);
      }
    }
    return sum;
  }
  if (lastRunAt === null || lastRunAt.getTime() < cutoffMs) {
    return 0;
  }
  return Math.max(0, storedHits24h);
}

function mergeRollingHitBuckets(
  existingBuckets: Record<string, unknown> | null | undefined,
  legacyHits24h: number,
  legacyLastRunAt: Date | null,
  additions: ReadonlyMap<string, number>,
  now: Date
): { readonly buckets: Record<string, number>; readonly hits24h: number } {
  const cutoffMs = now.getTime() - ROLLING_RULE_HITS_WINDOW_MS;
  const merged = new Map<string, number>();

  const hasExistingBuckets = existingBuckets && Object.keys(existingBuckets).length > 0;
  if (hasExistingBuckets) {
    for (const [bucketKey, rawCount] of Object.entries(existingBuckets)) {
      const bucketMs = Date.parse(bucketKey);
      if (Number.isNaN(bucketMs) || bucketMs < cutoffMs) continue;
      if (typeof rawCount === 'number' && Number.isFinite(rawCount) && rawCount > 0) {
        const count = Math.trunc(rawCount);
        merged.set(bucketKey, (merged.get(bucketKey) ?? 0) + count);
      }
    }
  } else if (
    legacyHits24h > 0 &&
    legacyLastRunAt !== null &&
    legacyLastRunAt.getTime() >= cutoffMs
  ) {
    const legacyBucket = minuteBucketIso(legacyLastRunAt.getTime());
    merged.set(legacyBucket, (merged.get(legacyBucket) ?? 0) + Math.trunc(legacyHits24h));
  }

  for (const [bucketKey, count] of additions) {
    const bucketMs = Date.parse(bucketKey);
    if (Number.isNaN(bucketMs) || bucketMs < cutoffMs || count <= 0) continue;
    merged.set(bucketKey, (merged.get(bucketKey) ?? 0) + Math.trunc(count));
  }

  const buckets: Record<string, number> = {};
  let hits24h = 0;
  const sortedKeys = [...merged.keys()].sort();
  for (const key of sortedKeys) {
    const val = merged.get(key) ?? 0;
    if (val > 0) {
      buckets[key] = val;
      hits24h += val;
    }
  }
  return { buckets, hits24h };
}

function getCorrelationEventFieldValue(event: NormalizedSiemEvent, field: string): unknown {
  if (field.startsWith('attrs.')) {
    const key = field.slice('attrs.'.length);
    if (FORBIDDEN_JSON_KEYS.has(key)) return undefined;
    return Object.hasOwn(event.attrs, key) ? event.attrs[key] : undefined;
  }
  switch (field) {
    case 'source_type':
      return event.source_type;
    case 'source_name':
      return event.source_name;
    case 'category':
      return event.category;
    case 'action':
      return event.action;
    case 'outcome':
      return event.outcome;
    case 'severity':
      return event.severity;
    case 'host':
      return event.host;
    case 'actor':
      return event.actor;
    case 'target':
      return event.target;
    case 'src_ip':
      return event.src_ip;
    case 'dest_ip':
      return event.dest_ip;
    case 'src_country':
      return event.src_country;
    case 'http_method':
      return event.http_method;
    case 'http_path':
      return event.http_path;
    case 'http_status':
      return event.http_status;
    case 'waf_action':
      return event.waf_action;
    case 'waf_rule_id':
      return event.waf_rule_id;
    case 'user_agent':
      return event.user_agent;
    case 'message':
      return event.message;
    case 'tags':
      return event.tags;
    case 'indicators':
      return event.indicators;
    case 'mitre_techniques':
      return event.mitre_techniques;
    default:
      return undefined;
  }
}

function computeRuleGroupKey(event: NormalizedSiemEvent, fields: readonly string[]): string | null {
  const parts: string[] = [];
  for (const field of fields) {
    const val = getCorrelationEventFieldValue(event, field);
    if (val === undefined || val === null || val === '') return null;
    if (typeof val === 'string') {
      parts.push(`${field}=${val.toLowerCase()}`);
    } else if (typeof val === 'number' || typeof val === 'boolean') {
      parts.push(`${field}=${String(val).toLowerCase()}`);
    } else if (Array.isArray(val)) {
      const joined = val
        .map((item) =>
          typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean'
            ? String(item)
            : ''
        )
        .filter((s) => s.length > 0)
        .join(',');
      if (joined.length === 0) return null;
      parts.push(`${field}=${joined.toLowerCase()}`);
    } else {
      return null;
    }
  }
  return parts.join('|');
}

const ADDRESS_COLUMNS = new Set(['src_ip', 'dest_ip']);
/** A CHECK keeps these in lower case, so SQL can compare them without `lower()` and use an index. */
const KEYWORD_COLUMNS = new Set(['source_type', 'outcome', 'severity']);
const TEXT_COLUMNS = new Set([
  ...KEYWORD_COLUMNS,
  'source_name',
  'category',
  'action',
  'host',
  'actor',
  'target',
  'src_country',
  'http_method',
  'http_path',
  'waf_action',
  'waf_rule_id',
  'user_agent',
  'message',
]);
const LIST_COLUMNS = new Set(['tags', 'indicators', 'mitre_techniques']);
const ATTRS = 'attrs.';

const isAscii = (text: string) => Buffer.byteLength(text) === text.length;

/**
 * Text that is the same apart from letter case. PostgreSQL's `lower()` and JavaScript can differ
 * outside ASCII, so a search for such text lets all of it through for the rule to compare.
 */
function sameTextSql(
  db: TransactionSql,
  value: SqlFragment,
  wanted: readonly string[]
): SqlFragment {
  const plain = wanted.filter(isAscii).map((text) => text.toLowerCase());
  // A list as one constant is looked up by hash. As a subquery it can be compared row by row.
  const same: SqlFragment = db`lower(${value}) = any(${plain}::text[])`;
  return plain.length === wanted.length
    ? same
    : db`(${same} or octet_length(${value}) > char_length(${value}))`;
}

/** The comparison of a condition with text, or null when it has none. */
function textSql(
  db: TransactionSql,
  value: SqlFragment,
  cond: SiemRuleCondition
): SqlFragment | null {
  const texts = wantedTexts(cond);
  if (texts) return sameTextSql(db, value, texts);
  const pattern = cond.prefix ?? cond.suffix ?? cond.contains;
  if (pattern === undefined) return null;
  if (!isAscii(pattern)) return db`octet_length(${value}) > char_length(${value})`;
  const text = pattern.toLowerCase();
  if (cond.prefix !== undefined) return db`starts_with(lower(${value}), ${text}::text)`;
  if (cond.suffix !== undefined) return db`right(lower(${value}), ${text.length}::int) = ${text}`;
  return db`strpos(lower(${value}), ${text}::text) > 0`;
}

function wantedTexts(cond: SiemRuleCondition): string[] | null {
  const wanted = cond.in ?? (cond.equals === undefined ? [] : [cond.equals]);
  const texts = wanted.filter((value) => typeof value === 'string');
  return texts.length > 0 && texts.length === wanted.length ? texts : null;
}

/** The comparison of a condition with numbers, or null when it has none. */
function numberSql(
  db: TransactionSql,
  value: SqlFragment,
  cond: SiemRuleCondition
): SqlFragment | null {
  const wanted = cond.in ?? (cond.equals === undefined ? [] : [cond.equals]);
  const numbers = wanted.filter((item) => typeof item === 'number');
  if (wanted.length > 0) {
    return numbers.length === wanted.length ? db`${value} = any(${numbers}::numeric[])` : null;
  }
  if (cond.gt !== undefined) return db`${value} > ${cond.gt}::numeric`;
  if (cond.gte !== undefined) return db`${value} >= ${cond.gte}::numeric`;
  if (cond.lt !== undefined) return db`${value} < ${cond.lt}::numeric`;
  if (cond.lte !== undefined) return db`${value} <= ${cond.lte}::numeric`;
  return null;
}

/** SQL that is true for every event that meets the condition, or null when there is none. */
function conditionSql(db: TransactionSql, cond: SiemRuleCondition): SqlFragment | null {
  const { field } = cond;
  if (cond.negate) return null;
  if (field === 'http_status') return numberSql(db, db`http_status`, cond);
  if (field.startsWith(ATTRS)) {
    const key = field.slice(ATTRS.length);
    const value: SqlFragment = db`(attrs ->> ${key}::text)`;
    const test =
      textSql(db, value, cond) ??
      // JSON can hold numbers that are too large for `float8`, and the cast would stop ingest.
      numberSql(
        db,
        db`(case when jsonb_typeof(attrs -> ${key}::text) = 'number' then ${value}::numeric end)`,
        cond
      );
    // A list meets a condition when one of its items does.
    return test && db`(jsonb_typeof(attrs -> ${key}::text) = 'array' or ${test})`;
  }
  const texts = wantedTexts(cond);
  if (texts && KEYWORD_COLUMNS.has(field)) {
    return db`${db(field)} = any(${texts.map((text) => text.toLowerCase())}::text[])`;
  }
  if (TEXT_COLUMNS.has(field)) return textSql(db, db`${db(field)}`, cond);
  if (!LIST_COLUMNS.has(field)) return null;
  const tags = texts?.map((text) => text.toLowerCase());
  // Parsers write their own tags in lower case, so those can use the index. Only the name of a
  // Kubernetes namespace keeps its letter case.
  if (field === 'tags' && tags?.every((tag) => isAscii(tag) && !tag.startsWith('ns:'))) {
    return db`tags && ${tags}::text[]`;
  }
  const item = textSql(db, db`item`, cond);
  return item && db`exists (select 1 from unnest(${db(field)}) as item where ${item})`;
}

function allSql(db: TransactionSql, conditions: readonly SiemRuleCondition[]): SqlFragment | null {
  return conditions
    .map((cond) => conditionSql(db, cond))
    .reduce((all, next) => (all && next ? db`${all} and ${next}` : (all ?? next)), null);
}

interface RuleBlock {
  readonly where: readonly SiemRuleCondition[];
  readonly any_of?: readonly (readonly SiemRuleCondition[])[] | undefined;
}

/**
 * The part of a rule block that SQL can check. It may let through events that the rule then
 * refuses, but doesn't leave out one that the rule would count.
 */
function blockSql(db: TransactionSql, block: RuleBlock): SqlFragment {
  const where = allSql(db, block.where);
  const groups = (block.any_of ?? []).map((group) => allSql(db, group));
  // One group that SQL can't check could match anything, so then none of them narrows.
  const anyOf = groups.every((group) => group !== null)
    ? groups.reduce<SqlFragment | null>(
        (any, next) => (any ? db`${any} or (${next})` : db`(${next})`),
        null
      )
    : null;
  return db`${where ? db`and ${where}` : db``} ${anyOf ? db`and (${anyOf})` : db``}`;
}

/** Limits stored events to the groups of these events, by the group fields that SQL can compare. */
function groupKeySql(
  db: TransactionSql,
  events: readonly NormalizedSiemEvent[],
  groupBy: readonly string[]
): SqlFragment {
  let sql: SqlFragment = db``;
  for (const field of groupBy) {
    const values = events.map((event) => getCorrelationEventFieldValue(event, field));
    if (ADDRESS_COLUMNS.has(field)) {
      const addresses = values.flatMap((value) =>
        typeof value === 'string' ? (normalizeIpAddress(value) ?? []) : []
      );
      sql = db`${sql} and ${db(field)} = any(${[...new Set(addresses)]}::inet[])`;
      continue;
    }
    // JSON can write other numbers in another way than JavaScript does.
    if (!values.every((value) => typeof value === 'string' || Number.isSafeInteger(value)))
      continue;
    const keys = [...new Set(values.map(String))];
    if (TEXT_COLUMNS.has(field)) {
      sql = db`${sql} and ${sameTextSql(db, db`${db(field)}`, keys)}`;
    } else if (field.startsWith(ATTRS)) {
      const key = field.slice(ATTRS.length);
      sql = db`${sql} and (
        jsonb_typeof(attrs -> ${key}::text) = 'array'
        or ${sameTextSql(db, db`(attrs ->> ${key}::text)`, keys)}
      )`;
    }
  }
  return sql;
}

/** The value of a field as rules compare it, for telling groups apart in SQL. */
function fieldKeySql(db: TransactionSql, field: string): SqlFragment {
  if (TEXT_COLUMNS.has(field)) return db`lower(${db(field)})`;
  if (field.startsWith(ATTRS)) return db`lower(attrs ->> ${field.slice(ATTRS.length)}::text)`;
  return db`${db(field)}`;
}

/**
 * Stored events that can complete a match with the new ones. Each rule, and each step of a
 * sequence, reads the newest ones up to a limit. If there are more, it reads as many again, shared
 * evenly by groups and by the distinct values in a group.
 */
async function loadRuleHistory(
  db: TransactionSql,
  { rule }: CompiledSiemRule,
  newEvents: readonly NormalizedSiemEvent[],
  excludedIds: readonly string[]
): Promise<NormalizedSiemEvent[]> {
  const def = rule.definition;
  if (def.mode === 'single') return [];
  const times = newEvents.map((event) => Date.parse(event.observed_at));
  const windowMs = def.window_seconds * 1000;
  // Two windows back: a match that an earlier batch already reported can have started before the
  // first one, and has to be recognized.
  const since = new Date(times.reduce((min, ms) => Math.min(min, ms), Infinity) - 2 * windowMs);
  const until = new Date(times.reduce((max, ms) => Math.max(max, ms), -Infinity) + windowMs);
  const groups = groupKeySql(db, newEvents, def.group_by);
  const groupKey = def.group_by
    .map((field) => fieldKeySql(db, field))
    .reduce((all, next) => db`${all}, ${next}`);
  const groupColumns = def.group_by
    .map((_, i) => db`${db(`group_${i}`)}`)
    .reduce((all, next) => db`${all}, ${next}`);
  const distinctKey =
    def.mode === 'threshold' && def.distinct_field
      ? fieldKeySql(db, def.distinct_field)
      : db`null::text`;

  const found = new Map<string, NormalizedSiemEvent>();
  const blocks: readonly RuleBlock[] = def.mode === 'threshold' ? [def] : def.steps;
  for (const block of blocks) {
    const columns: SqlFragment = db`
      id::text as id, observed_at, source_type, source_name, category, action, outcome,
      severity, host, actor, target, host(src_ip) as src_ip, host(dest_ip) as dest_ip,
      src_country, http_method, http_path, http_status, waf_action, waf_rule_id,
      user_agent, message, tags, indicators, mitre_techniques, attrs, raw_digest`;
    const stored: SqlFragment = db`
      from public.siem_events
      where observed_at >= ${since}
        and observed_at <= ${until}
        and not (id = any(${[...excludedIds]}::bigint[]))
        ${groups}
        ${blockSql(db, block)}`;
    const rows = await db<(RawSiemStoryRow & { id: string })[]>`
      select ${columns} ${stored}
      order by observed_at desc, siem_events.id desc
      limit ${SIEM_CORRELATION_HISTORY_LIMIT}`;
    for (const row of rows) found.set(row.id, storedEvent(row));
    if (rows.length < SIEM_CORRELATION_HISTORY_LIMIT) continue;
    const shared = await db<(RawSiemStoryRow & { id: string })[]>`
      with newest (observed_at, id, distinct_key, ${groupColumns}) as (
        select observed_at, id, ${distinctKey}, ${groupKey}
        ${stored}
        order by observed_at desc, siem_events.id desc
        limit ${SIEM_CORRELATION_SHARED_LIMIT}
      ), repeats as (
        select *, row_number() over (
          partition by ${groupColumns}, distinct_key order by observed_at desc, id desc) as nth
        from newest
      ), places as (
        select observed_at, id, row_number() over (
          partition by ${groupColumns} order by nth, observed_at desc, id desc) as place
        from repeats
      )
      select ${columns}
      from public.siem_events
      where observed_at >= ${since}
        and observed_at <= ${until}
        and (observed_at, id) in (
        select observed_at, id from places
        order by place, observed_at desc, id desc
        limit ${SIEM_CORRELATION_HISTORY_LIMIT})`;
    for (const row of shared) found.set(row.id, storedEvent(row));
  }
  return [...found.values()];
}

function storedEvent(row: RawSiemStoryRow): NormalizedSiemEvent {
  return {
    observed_at: row.observed_at.toISOString(),
    source_type: row.source_type,
    source_name: row.source_name,
    category: row.category,
    action: row.action,
    outcome: row.outcome,
    severity: row.severity,
    ...(row.host !== null ? { host: row.host } : {}),
    ...(row.actor !== null ? { actor: row.actor } : {}),
    ...(row.target !== null ? { target: row.target } : {}),
    ...(row.src_ip !== null ? { src_ip: row.src_ip } : {}),
    ...(row.dest_ip !== null ? { dest_ip: row.dest_ip } : {}),
    ...(row.src_country !== null ? { src_country: row.src_country } : {}),
    ...(row.http_method !== null ? { http_method: row.http_method } : {}),
    ...(row.http_path !== null ? { http_path: row.http_path } : {}),
    ...(row.http_status !== null ? { http_status: row.http_status } : {}),
    ...(row.waf_action !== null ? { waf_action: row.waf_action } : {}),
    ...(row.waf_rule_id !== null ? { waf_rule_id: row.waf_rule_id } : {}),
    ...(row.user_agent !== null ? { user_agent: row.user_agent } : {}),
    ...(row.message !== null ? { message: row.message } : {}),
    tags: row.tags,
    indicators: row.indicators,
    mitre_techniques: row.mitre_techniques,
    attrs: row.attrs,
    raw_digest: row.raw_digest,
  };
}

/** Matches of one threshold or sequence rule that the new events completed. */
async function matchStatefulRule(
  db: TransactionSql,
  compiled: CompiledSiemRule,
  events: readonly NormalizedSiemEvent[],
  insertedIds: readonly string[]
): Promise<SiemRuleMatch[]> {
  const def = compiled.rule.definition;
  if (def.mode === 'single') return [];
  const counted = events.filter(
    (event) =>
      (compiled.matchSingle?.(event) ??
        compiled.matchSteps?.some((step) => step.predicate(event)) ??
        false) &&
      computeRuleGroupKey(event, def.group_by) !== null
  );
  if (counted.length === 0) return [];

  const history = await loadRuleHistory(db, compiled, counted, insertedIds);
  const matches = evaluateSiemRules([...history, ...counted], [compiled]);
  if (matches.length === 0) return [];
  const known = new Set(evaluateSiemRules(history, [compiled]).map((match) => match.fingerprint));
  const newDigests = new Set(counted.map((event) => event.raw_digest));
  return matches.filter((match) => {
    if (known.has(match.fingerprint)) return false;
    if (match.matched_digests.some((digest) => newDigests.has(digest))) return true;
    // `matched_digests` holds 25 at most, so look for a new event in the matched group and time.
    const first = Date.parse(match.first_seen_at);
    const last = Date.parse(match.last_seen_at);
    return counted.some((event) => {
      const ms = Date.parse(event.observed_at);
      return (
        ms >= first && ms <= last && computeRuleGroupKey(event, def.group_by) === match.group_key
      );
    });
  });
}

async function loadActiveCompiledRules(db: TransactionSql): Promise<{
  compiled: CompiledSiemRule[];
  dbRuleKeys: Set<string>;
}> {
  const storedRows = await db<StoredRuleRow[]>`
    select id, rule_key, title, description, severity, enabled, builtin, definition,
           mitre_techniques, last_run_at, hits_24h, hit_buckets, builtin_base, created_at,
           updated_at
    from public.siem_correlation_rules`;

  const merged = new Map<string, SiemCorrelationRule>();
  for (const builtin of BUILTIN_SIEM_RULES) {
    merged.set(builtin.rule_key, builtin);
  }
  const dbRuleKeys = new Set<string>();
  for (const row of storedRows.map(rowInEffect)) {
    dbRuleKeys.add(row.rule_key);
    const parsedDef = siemRuleDefinitionSchema.safeParse(row.definition);
    if (!parsedDef.success) continue;
    merged.set(row.rule_key, {
      rule_key: row.rule_key,
      title: row.title,
      description: row.description,
      severity: row.severity,
      enabled: row.enabled,
      builtin: row.builtin,
      mitre_techniques: row.mitre_techniques,
      definition: parsedDef.data,
    });
  }

  const compiled: CompiledSiemRule[] = [];
  for (const rule of merged.values()) {
    if (!rule.enabled) continue;
    try {
      compiled.push(compileSiemRule(rule));
    } catch {
      // Skip malformed stored rule definitions defensively.
    }
  }
  return { compiled, dbRuleKeys };
}

const RULE_CASE_GROUPS_MAX = 50;

/** A bounded name for a group. A shortened or cleaned one ends in a hash, so it stays distinct. */
function ruleCaseGroup(key: string): string {
  const clean = stripControlChars(key, 300);
  if (clean === key) return clean;
  return `${stripControlChars(key, 283)}~${sha256LengthPrefixed([key]).slice(0, 16)}`;
}

/** The case page shows notes, not `evidence`, so the matches go into one. */
async function noteRuleMatches(
  db: TransactionSql,
  caseId: string,
  matches: readonly SiemRuleMatch[],
  now: Date
): Promise<void> {
  const lines = matches.map(
    (match) => `- [${match.last_seen_at}] ${stripControlChars(match.summary, 360)}`
  );
  const body = ['Matched by this log rule:', ...lines].join('\n').slice(0, 20_000);
  await db`
    insert into public.case_notes (case_id, author_kind, body, created_at)
    values (${caseId}::uuid, 'system', ${body}, ${now})`;
}

/**
 * Puts high and critical matches in front of a person. A rule has no owner or status of its own,
 * so its matches share one open case. Once someone owns that case or it is full, a new group
 * (another host, actor or address) opens the next one, at most hourly. Until then, groups that find
 * no place are not listed. The caller holds the rule's row lock.
 */
async function openRuleCase(
  db: TransactionSql,
  matches: readonly SiemRuleMatch[],
  now: Date
): Promise<void> {
  const cutoff = now.getTime() - 24 * 60 * 60_000;
  const latest = new Map<string, { match: SiemRuleMatch; seen: number }>();
  for (const match of matches) {
    const seen = Date.parse(match.last_seen_at);
    if (!(match.severity === 'high' || match.severity === 'critical') || !(seen >= cutoff))
      continue;
    const group = ruleCaseGroup(match.group_key);
    const known = latest.get(group);
    if (!known || known.seen < seen) latest.set(group, { match, seen });
  }
  const first = latest.values().next().value?.match;
  if (!first) return;
  const matchesOf = (groups: readonly string[]) =>
    groups.flatMap((group) => latest.get(group) ?? []);
  const lastSeen = (groups: readonly string[]) =>
    new Date(
      Math.min(now.getTime(), Math.max(...matchesOf(groups).map((entry) => entry.seen)))
    ).toISOString();

  const open = await db<{ id: string; owned: boolean; young: boolean; groups: string[] }[]>`
    select c.id, coalesce(e.item->'group_keys', '[]'::jsonb) as groups,
           c.opened_at > ${now}::timestamptz - interval '1 hour' as young,
           exists (select 1 from public.accounts a
             where a.id = c.assignee_account_id and a.disabled_at is null) as owned
    from public.cases c
    cross join lateral jsonb_array_elements(c.evidence) as e(item)
    where c.status = 'open'
      and e.item->>'kind' = 'siem_rule' and e.item->>'rule_key' = ${first.rule_key}
    order by c.opened_at desc, c.id
    for update of c`;
  const known = new Set(open.flatMap((entry) => entry.groups));
  const fresh = [...latest.keys()].filter((group) => !known.has(group));
  const home =
    fresh.length > 0
      ? (open.find((entry) => !entry.owned && entry.groups.length < RULE_CASE_GROUPS_MAX) ??
        open.find((entry) => entry.young))
      : undefined;
  const joining = home
    ? fresh.slice(0, Math.max(0, RULE_CASE_GROUPS_MAX - home.groups.length))
    : [];
  const added = open.some((entry) => entry.young)
    ? []
    : fresh.slice(joining.length, joining.length + RULE_CASE_GROUPS_MAX);

  const active = open.flatMap((entry) => {
    // Without a new case, the ones that found no place still count as activity on this one.
    const groups =
      entry === home ? [...entry.groups, ...(added.length > 0 ? joining : fresh)] : entry.groups;
    return groups.some((group) => latest.has(group))
      ? [{ id: entry.id, seen: lastSeen(groups) }]
      : [];
  });
  if (active.length > 0) {
    await db`
      update public.cases as c
      set last_alert_at = greatest(c.last_alert_at, a.seen), updated_at = ${now},
          severity = case
            when array_position(${[...SEVERITIES]}::text[], c.severity)
              < array_position(${[...SEVERITIES]}::text[], ${first.severity})
            then ${first.severity} else c.severity end
      from unnest(${active.map((entry) => entry.id)}::uuid[],
                  ${active.map((entry) => entry.seen)}::timestamptz[]) as a(id, seen)
      where c.id = a.id`;
  }
  if (home && joining.length > 0) {
    const merged = [...home.groups, ...joining];
    await db`
      update public.cases
      set evidence = (
        select jsonb_agg(case when item->>'kind' = 'siem_rule'
          then jsonb_set(item, '{group_keys}', ${db.json(merged)}) else item end order by n)
        from jsonb_array_elements(evidence) with ordinality as e(item, n))
      where id = ${home.id}`;
    await noteRuleMatches(
      db,
      home.id,
      matchesOf(joining).map((entry) => entry.match),
      now
    );
  }
  if (added.length === 0) return;

  const [opened] = await db<{ id: string }[]>`
    insert into public.cases
      (title, severity, written_by_kind, opened_at, updated_at, last_alert_at, evidence)
    values (
      ${stripControlChars(`[Log rule] ${first.title}`, 300)}, ${first.severity}, 'system',
      ${now}, ${now}, ${lastSeen(added)},
      ${db.json([
        {
          kind: 'siem_rule',
          rule_key: first.rule_key,
          group_keys: added,
          mitre_techniques: [...first.mitre_techniques],
        },
      ])}
    )
    returning id`;
  if (!opened) throw new Error('Failed to open a case for the log rule.');
  await noteRuleMatches(
    db,
    opened.id,
    matchesOf(added).map((entry) => entry.match),
    now
  );
}

async function loadActiveIocs(db: TransactionSql, now: Date): Promise<SiemIocEntry[]> {
  return db<SiemIocEntry[]>`
    select id, ioc_type, ioc_value, severity, confidence, source, description, tags, active, expires_at
    from public.siem_iocs
    where active and (expires_at is null or expires_at > ${now})`;
}

export async function ingestSiemRecords(
  db: TransactionSql,
  input: SiemIngestInput,
  now: Date,
  options?: { pinCollector?: string | undefined }
): Promise<SiemIngestOutput> {
  const defaultSourceName = options?.pinCollector
    ? input.source_name
      ? pinSourceName(options.pinCollector, input.source_name)
      : stripControlChars(options.pinCollector, 120)
    : input.source_name?.trim();

  const lines = input.records.map((record) =>
    typeof record === 'string' ? record : JSON.stringify(record)
  );

  const formatHint: SiemParserFormat | undefined =
    input.format === 'auto' ? undefined : input.format;

  const parsed = parseSiemBatch(lines, {
    ...(formatHint !== undefined ? { formatHint } : {}),
    ...(defaultSourceName !== undefined ? { defaultSourceName } : {}),
    defaultTimestamp: TIMESTAMP_FALLBACK_SENTINEL_ISO,
    receivedAt: now,
    maxLines: SIEM_INGEST_BATCH_MAX,
  });

  const received = input.records.length;
  const accepted = parsed.events.length;
  const rejected = parsed.rejected.length;

  if (accepted === 0) {
    return {
      received,
      accepted: 0,
      inserted: 0,
      duplicates: parsed.stats.duplicate_count,
      rejected,
      ioc_hits: 0,
      rule_hits: 0,
    };
  }

  const nowIso = now.toISOString();
  const timestampFreeFlags: boolean[] = [];
  const normalizedEvents: NormalizedSiemEvent[] = parsed.events.map((ev) => {
    const isTimestampFree = ev.observed_at === TIMESTAMP_FALLBACK_SENTINEL_ISO;
    timestampFreeFlags.push(isTimestampFree);
    const sourceName = options?.pinCollector
      ? pinSourceName(options.pinCollector, ev.source_name)
      : ev.source_name;
    return {
      ...ev,
      ...(isTimestampFree ? { observed_at: nowIso } : {}),
      source_name: sourceName,
    };
  });

  await ensureDailyPartitionForDate(db, now);

  // Deduplicate timestamp-free retries against recently committed rows so retrying a committed
  // batch without explicit timestamps never inserts duplicate rows with shifted fallback timestamps.
  let eventsToInsert = normalizedEvents;
  const tsFreeDigests = new Set<string>();
  const tsFreeSources = new Set<string>();
  for (let i = 0; i < normalizedEvents.length; i += 1) {
    if (!timestampFreeFlags[i]) continue;
    const ev = normalizedEvents[i]!;
    tsFreeDigests.add(ev.raw_digest);
    tsFreeSources.add(stripControlChars(ev.source_name, 120) || 'siem');
  }
  if (tsFreeDigests.size > 0) {
    const sortedSources = [...tsFreeSources].sort();
    for (const srcName of sortedSources) {
      await db`
        select pg_catalog.pg_advisory_xact_lock(
          pg_catalog.hashtextextended(${`siem.tsfree:${srcName}`}, 0)
        )`;
    }
    const existingRows = await db<{ source_name: string; raw_digest: string }[]>`
      select distinct source_name, raw_digest
      from public.siem_events
      where observed_at >= ${new Date(now.getTime() - TIMESTAMP_FREE_DEDUPE_LOOKBACK_MS)}
        and observed_at <= ${new Date(now.getTime() + TIMESTAMP_FREE_DEDUPE_LOOKAHEAD_MS)}
        and raw_digest = any(${[...tsFreeDigests]}::text[])
        and source_name = any(${sortedSources}::text[])`;
    if (existingRows.length > 0) {
      const existingKeys = new Set(
        existingRows.map((r) => `${r.source_name}\u0000${r.raw_digest}`)
      );
      eventsToInsert = normalizedEvents.filter((ev, idx) => {
        if (!timestampFreeFlags[idx]) return true;
        const srcName = stripControlChars(ev.source_name, 120) || 'siem';
        return !existingKeys.has(`${srcName}\u0000${ev.raw_digest}`);
      });
    }
  }

  // siem_events is append-only here, so an indicator match must be on the row before the insert.
  const iocMatches = matchSiemIocs(eventsToInsert, await loadActiveIocs(db, now), now);
  eventsToInsert = applySiemIocMatches(eventsToInsert, iocMatches);

  const insertedKeys = new Set<string>();
  const insertedIds: string[] = [];
  for (let offset = 0; offset < eventsToInsert.length; offset += SIEM_INSERT_CHUNK_SIZE) {
    const chunk = eventsToInsert.slice(offset, offset + SIEM_INSERT_CHUNK_SIZE);
    const rows = chunk.map((ev) => ({
      observed_at: new Date(ev.observed_at),
      source_type: ev.source_type,
      source_name: stripControlChars(ev.source_name, 120) || 'siem',
      category: stripControlChars(ev.category, 80) || 'event',
      action: stripControlChars(ev.action, 120) || 'log',
      outcome: ev.outcome,
      severity: ev.severity,
      host: nonEmptyOrNull(ev.host, 255),
      actor: nonEmptyOrNull(ev.actor, 300),
      target: nonEmptyOrNull(ev.target, 500),
      src_ip: ev.src_ip ?? null,
      dest_ip: ev.dest_ip ?? null,
      src_country: ev.src_country ?? null,
      http_method: nonEmptyOrNull(ev.http_method, 16),
      http_path: nonEmptyOrNull(ev.http_path, 1024),
      http_status: ev.http_status ?? null,
      waf_action: ev.waf_action ?? null,
      waf_rule_id: nonEmptyOrNull(ev.waf_rule_id, 200),
      user_agent: nonEmptyOrNull(ev.user_agent, 512),
      message: nonEmptyOrNull(ev.message, 2000),
      tags: [...ev.tags],
      indicators: [...ev.indicators],
      mitre_techniques: [...ev.mitre_techniques],
      attrs: db.json(sanitizeSiemJsonObject(ev.attrs)),
      raw_digest: ev.raw_digest,
    }));

    const insertedRows = await db<{ id: string; observed_at: Date; raw_digest: string }[]>`
      insert into public.siem_events ${db(rows, SIEM_EVENT_INSERT_COLUMNS)}
      on conflict (observed_at, raw_digest) do nothing
      returning id::text as id, observed_at, raw_digest`;
    for (const row of insertedRows) {
      insertedIds.push(row.id);
      insertedKeys.add(`${row.observed_at.toISOString()}:${row.raw_digest}`);
    }
  }

  const newlyInsertedEvents = eventsToInsert.filter((ev) =>
    insertedKeys.has(`${new Date(ev.observed_at).toISOString()}:${ev.raw_digest}`)
  );
  const inserted = newlyInsertedEvents.length;
  const iocHits = iocMatches.filter((match) =>
    insertedKeys.has(`${new Date(match.observed_at).toISOString()}:${match.event_digest}`)
  ).length;
  const duplicates = parsed.stats.duplicate_count + (accepted - inserted);

  // Atomically update hourly rollups only for newly inserted events and recompute true
  // distinct cardinalities from siem_events inside the same transaction.
  if (newlyInsertedEvents.length > 0) {
    interface RollupBucket {
      bucketStart: Date;
      sourceType: SiemSourceType;
      sourceName: string;
      eventCount: number;
      errorCount: number;
      blockedCount: number;
      highCritCount: number;
      hosts: Set<string>;
      actors: Set<string>;
      srcIps: Set<string>;
    }
    const buckets = new Map<string, RollupBucket>();
    for (const ev of newlyInsertedEvents) {
      const ms = Date.parse(ev.observed_at);
      const bucketStart = new Date(Math.floor(ms / 3_600_000) * 3_600_000);
      const sourceName = stripControlChars(ev.source_name, 120) || 'siem';
      const key = `${bucketStart.toISOString()}\u0000${ev.source_type}\u0000${sourceName}`;
      let bucket = buckets.get(key);
      if (!bucket) {
        bucket = {
          bucketStart,
          sourceType: ev.source_type,
          sourceName,
          eventCount: 0,
          errorCount: 0,
          blockedCount: 0,
          highCritCount: 0,
          hosts: new Set<string>(),
          actors: new Set<string>(),
          srcIps: new Set<string>(),
        };
        buckets.set(key, bucket);
      }
      bucket.eventCount += 1;
      if (
        ev.outcome === 'failure' ||
        ev.outcome === 'denied' ||
        (ev.http_status !== undefined && ev.http_status >= 500)
      ) {
        bucket.errorCount += 1;
      }
      if (ev.outcome === 'blocked' || ev.waf_action === 'block' || ev.waf_action === 'rate_limit') {
        bucket.blockedCount += 1;
      }
      if (ev.severity === 'high' || ev.severity === 'critical') {
        bucket.highCritCount += 1;
      }
      if (ev.host) bucket.hosts.add(ev.host.toLowerCase());
      if (ev.actor) bucket.actors.add(ev.actor.toLowerCase());
      if (ev.src_ip) bucket.srcIps.add(ev.src_ip);
    }

    const sortedBuckets = [...buckets.values()].sort((a, b) => {
      const timeDiff = a.bucketStart.getTime() - b.bucketStart.getTime();
      if (timeDiff !== 0) return timeDiff;
      const typeDiff = a.sourceType.localeCompare(b.sourceType);
      if (typeDiff !== 0) return typeDiff;
      return a.sourceName.localeCompare(b.sourceName);
    });

    const rollupRows = sortedBuckets.map((b) => ({
      bucket_start: b.bucketStart,
      source_type: b.sourceType,
      source_name: b.sourceName,
      event_count: b.eventCount,
      error_count: b.errorCount,
      blocked_count: b.blockedCount,
      high_crit_count: b.highCritCount,
      distinct_hosts: b.hosts.size,
      distinct_actors: b.actors.size,
      distinct_src_ips: b.srcIps.size,
      updated_at: now,
      first_arrived_at: now,
    }));

    await db`
      insert into public.siem_rollups_hourly ${db(rollupRows, ROLLUP_INSERT_COLUMNS)}
      on conflict (bucket_start, source_type, source_name) do update set
        event_count = public.siem_rollups_hourly.event_count + excluded.event_count,
        error_count = public.siem_rollups_hourly.error_count + excluded.error_count,
        blocked_count = public.siem_rollups_hourly.blocked_count + excluded.blocked_count,
        high_crit_count = public.siem_rollups_hourly.high_crit_count + excluded.high_crit_count,
        updated_at = excluded.updated_at`;

    const minBucketStart = new Date(Math.min(...sortedBuckets.map((b) => b.bucketStart.getTime())));
    const maxBucketEnd = new Date(
      Math.max(...sortedBuckets.map((b) => b.bucketStart.getTime())) + 3_600_000
    );
    const bucketStarts = sortedBuckets.map((b) => b.bucketStart);
    const sourceTypes = sortedBuckets.map((b) => b.sourceType);
    const sourceNames = sortedBuckets.map((b) => b.sourceName);

    await db`
      with touched as (
        select *
        from unnest(
          ${bucketStarts}::timestamptz[],
          ${sourceTypes}::text[],
          ${sourceNames}::text[]
        ) as t(bucket_start, source_type, source_name)
      ),
      recomputed as (
        select
          t.bucket_start,
          t.source_type,
          t.source_name,
          count(distinct lower(e.host)) filter (where e.host is not null)::int as distinct_hosts,
          count(distinct lower(e.actor)) filter (where e.actor is not null)::int as distinct_actors,
          count(distinct e.src_ip) filter (where e.src_ip is not null)::int as distinct_src_ips
        from touched t
        left join public.siem_events e
          on e.observed_at >= ${minBucketStart}
         and e.observed_at < ${maxBucketEnd}
         and e.observed_at >= t.bucket_start
         and e.observed_at < t.bucket_start + interval '1 hour'
         and e.source_type = t.source_type
         and e.source_name = t.source_name
        group by t.bucket_start, t.source_type, t.source_name
      )
      update public.siem_rollups_hourly r
      set distinct_hosts = rec.distinct_hosts,
          distinct_actors = rec.distinct_actors,
          distinct_src_ips = rec.distinct_src_ips,
          updated_at = ${now}
      from recomputed rec
      where r.bucket_start = rec.bucket_start
        and r.source_type = rec.source_type
        and r.source_name = rec.source_name`;
  }

  let ruleHits = 0;
  const evalEvents = newlyInsertedEvents;

  if (evalEvents.length > 0) {
    const { compiled, dbRuleKeys } = await loadActiveCompiledRules(db);
    if (compiled.length > 0) {
      const singleRules = compiled.filter((c) => c.rule.definition.mode === 'single');
      const statefulRules = compiled.filter((c) => c.rule.definition.mode !== 'single');
      const singleMatches =
        singleRules.length > 0 ? evaluateSiemRules(evalEvents, singleRules) : [];

      const statefulMatches: SiemRuleMatch[] = [];
      // A reused generic plan compares every stored row with each of up to 10,000 keys in turn.
      await db`select set_config('plan_cache_mode', 'force_custom_plan', true)`;
      for (const rule of statefulRules) {
        statefulMatches.push(...(await matchStatefulRule(db, rule, evalEvents, insertedIds)));
      }

      const ruleMatches = [...singleMatches, ...statefulMatches];
      ruleHits = ruleMatches.length;

      if (ruleMatches.length > 0) {
        const bucketAdditionsByKey = new Map<string, Map<string, number>>();
        for (const match of ruleMatches) {
          const parsedLastMs = Date.parse(match.last_seen_at);
          const bucketMs = Number.isNaN(parsedLastMs) ? now.getTime() : parsedLastMs;
          const bucketKey = minuteBucketIso(bucketMs);
          let additions = bucketAdditionsByKey.get(match.rule_key);
          if (!additions) {
            additions = new Map<string, number>();
            bucketAdditionsByKey.set(match.rule_key, additions);
          }
          additions.set(bucketKey, (additions.get(bucketKey) ?? 0) + 1);
        }

        const sortedRuleKeys = [...bucketAdditionsByKey.keys()].sort();
        for (const ruleKey of sortedRuleKeys) {
          const additions = bucketAdditionsByKey.get(ruleKey)!;
          if (!dbRuleKeys.has(ruleKey)) {
            const builtin = BUILTIN_RULE_MAP.get(ruleKey);
            if (!builtin) continue;
            await storeBuiltinRule(db, builtin, now);
          }

          const [lockedRule] = await db<
            { hit_buckets: Record<string, unknown>; hits_24h: number; last_run_at: Date | null }[]
          >`
            select hit_buckets, hits_24h, last_run_at
            from public.siem_correlation_rules
            where rule_key = ${ruleKey}
            for update`;
          if (!lockedRule) continue;

          const { buckets, hits24h } = mergeRollingHitBuckets(
            lockedRule.hit_buckets,
            lockedRule.hits_24h,
            lockedRule.last_run_at,
            additions,
            now
          );
          await db`
            update public.siem_correlation_rules
            set hit_buckets = ${db.json(buckets)},
                hits_24h = ${hits24h},
                last_run_at = greatest(coalesce(last_run_at, ${now}), ${now}),
                updated_at = ${now}
            where rule_key = ${ruleKey}`;
          await openRuleCase(
            db,
            ruleMatches.filter((match) => match.rule_key === ruleKey),
            now
          );
        }
      }
    }
  }

  return {
    received,
    accepted,
    inserted,
    duplicates,
    rejected,
    ioc_hits: iocHits,
    rule_hits: ruleHits,
  };
}

// ---------------------------------------------------------------------------
// Capability Definitions
// ---------------------------------------------------------------------------

export const siemIngest = defineCapability({
  name: 'siem.ingest',
  title: 'Ingest high-volume SIEM telemetry batch',
  description:
    'Parses and stores up to 10000 OCSF, CEF, Syslog, Cloud Audit, WAF/HTTP, Kubernetes Audit, ' +
    'DNS Query, or SCM Audit events in daily-partitioned SIEM tables, updates hourly rollups ' +
    'atomically, matches active IOCs, and evaluates declarative zero-regex correlation rules.',
  scope: 'run',
  write: true,
  mcp: false,
  input: siemIngestInputSchema,
  output: siemIngestOutputSchema,
  async handler(ctx, input) {
    const pinCollector = ctx.actor.kind === 'token' ? ctx.actor.collector : undefined;
    return ingestSiemRecords(ctx.db, input, ctx.now(), { pinCollector });
  },
});

const NUL_CHAR = String.fromCharCode(0);
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EDR_EVENT_KIND_SET = new Set<string>(EDR_EVENT_KINDS);

function escapeIlikeLiteral(value: string): string {
  return value.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

type SqlFragment = ReturnType<TransactionSql>;

function buildTextColumnClauseSql(
  db: TransactionSql,
  column:
    | 'source_name'
    | 'category'
    | 'action'
    | 'host'
    | 'actor'
    | 'target'
    | 'http_path'
    | 'waf_rule_id',
  clause: SiemQueryClause
): SqlFragment {
  const isPrefix = clause.operator === 'prefix';
  const pattern = isPrefix ? `${escapeIlikeLiteral(clause.value)}%` : '';
  switch (column) {
    case 'source_name':
      return isPrefix
        ? db`source_name ilike ${pattern} escape '\\'`
        : db`lower(source_name) = lower(${clause.value})`;
    case 'category':
      return isPrefix
        ? db`category ilike ${pattern} escape '\\'`
        : db`lower(category) = lower(${clause.value})`;
    case 'action':
      return isPrefix
        ? db`action ilike ${pattern} escape '\\'`
        : db`lower(action) = lower(${clause.value})`;
    case 'host':
      return isPrefix
        ? db`host ilike ${pattern} escape '\\'`
        : db`lower(host) = lower(${clause.value})`;
    case 'actor':
      return isPrefix
        ? db`actor ilike ${pattern} escape '\\'`
        : db`lower(actor) = lower(${clause.value})`;
    case 'target':
      return isPrefix
        ? db`target ilike ${pattern} escape '\\'`
        : db`lower(target) = lower(${clause.value})`;
    case 'http_path':
      return isPrefix
        ? db`http_path ilike ${pattern} escape '\\'`
        : db`lower(http_path) = lower(${clause.value})`;
    case 'waf_rule_id':
      return isPrefix
        ? db`waf_rule_id ilike ${pattern} escape '\\'`
        : db`lower(waf_rule_id) = lower(${clause.value})`;
  }
}

function buildSiemQueryClauseSql(db: TransactionSql, clause: SiemQueryClause): SqlFragment {
  let matchExpr: SqlFragment;
  switch (clause.field) {
    case 'severity':
      matchExpr = db`severity = ${clause.value}`;
      break;
    case 'source':
      matchExpr = db`source_type = ${clause.value}`;
      break;
    case 'source_name':
      matchExpr = buildTextColumnClauseSql(db, 'source_name', clause);
      break;
    case 'outcome':
      matchExpr = db`outcome = ${clause.value}`;
      break;
    case 'category':
      matchExpr = buildTextColumnClauseSql(db, 'category', clause);
      break;
    case 'action':
      matchExpr = buildTextColumnClauseSql(db, 'action', clause);
      break;
    case 'host':
      matchExpr = buildTextColumnClauseSql(db, 'host', clause);
      break;
    case 'actor':
      matchExpr = buildTextColumnClauseSql(db, 'actor', clause);
      break;
    case 'target':
      matchExpr = buildTextColumnClauseSql(db, 'target', clause);
      break;
    case 'ip':
      matchExpr = clause.value.includes('/')
        ? db`(src_ip <<= ${clause.value}::cidr or dest_ip <<= ${clause.value}::cidr)`
        : db`(src_ip = ${clause.value}::inet or dest_ip = ${clause.value}::inet)`;
      break;
    case 'src_ip':
      matchExpr = clause.value.includes('/')
        ? db`src_ip <<= ${clause.value}::cidr`
        : db`src_ip = ${clause.value}::inet`;
      break;
    case 'dest_ip':
      matchExpr = clause.value.includes('/')
        ? db`dest_ip <<= ${clause.value}::cidr`
        : db`dest_ip = ${clause.value}::inet`;
      break;
    case 'country':
      matchExpr = db`src_country = ${clause.value}`;
      break;
    case 'method':
      matchExpr = db`upper(http_method) = ${clause.value}`;
      break;
    case 'path':
      matchExpr = buildTextColumnClauseSql(db, 'http_path', clause);
      break;
    case 'status':
      matchExpr = db`http_status = ${Number.parseInt(clause.value, 10)}`;
      break;
    case 'waf_action':
      matchExpr = db`waf_action = ${clause.value}`;
      break;
    case 'waf_rule':
      matchExpr = buildTextColumnClauseSql(db, 'waf_rule_id', clause);
      break;
    case 'tag': {
      if (clause.operator === 'prefix') {
        const pattern = `${escapeIlikeLiteral(clause.value)}%`;
        matchExpr = db`exists (select 1 from unnest(tags) as t where t ilike ${pattern} escape '\\')`;
      } else {
        matchExpr = db`(${clause.value.toLowerCase()} = any(tags) or exists (select 1 from unnest(tags) as t where lower(t) = lower(${clause.value})))`;
      }
      break;
    }
    case 'mitre': {
      if (clause.operator === 'prefix') {
        const pattern = `${escapeIlikeLiteral(clause.value)}%`;
        matchExpr = db`exists (select 1 from unnest(mitre_techniques) as m where m ilike ${pattern} escape '\\')`;
      } else {
        matchExpr = db`(${clause.value.toUpperCase()} = any(mitre_techniques) or exists (select 1 from unnest(mitre_techniques) as m where lower(m) = lower(${clause.value})))`;
      }
      break;
    }
    case 'text': {
      const escaped = escapeIlikeLiteral(clause.value);
      const pattern = clause.operator === 'prefix' ? `${escaped}%` : `%${escaped}%`;
      matchExpr = db`(
        coalesce(message, '') ilike ${pattern} escape '\\'
        or coalesce(action, '') ilike ${pattern} escape '\\'
        or coalesce(category, '') ilike ${pattern} escape '\\'
        or coalesce(source_name, '') ilike ${pattern} escape '\\'
        or coalesce(host, '') ilike ${pattern} escape '\\'
        or coalesce(actor, '') ilike ${pattern} escape '\\'
        or coalesce(target, '') ilike ${pattern} escape '\\'
        or coalesce(http_path, '') ilike ${pattern} escape '\\'
        or coalesce(waf_rule_id, '') ilike ${pattern} escape '\\'
        or coalesce(user_agent, '') ilike ${pattern} escape '\\'
        or exists (select 1 from unnest(tags) as t where t ilike ${pattern} escape '\\')
        or exists (select 1 from unnest(indicators) as ind where ind ilike ${pattern} escape '\\')
        or exists (select 1 from unnest(mitre_techniques) as m where m ilike ${pattern} escape '\\')
      )`;
      break;
    }
  }
  return clause.negated
    ? db`not coalesce((${matchExpr}), false)`
    : db`coalesce((${matchExpr}), false)`;
}

function buildSiemQueryPredicateSql(
  db: TransactionSql,
  clauses: readonly SiemQueryClause[]
): SqlFragment {
  if (clauses.length === 0) return db``;
  const fragments = clauses.map((c) => buildSiemQueryClauseSql(db, c));
  const combined = fragments.reduce((acc, frag) => db`${acc} and ${frag}`);
  return db`and (${combined})`;
}

export const siemSearch = defineCapability({
  name: 'siem.search',
  title: 'Search partitioned SIEM events',
  description:
    'Queries normalized SIEM events within a bounded UTC window using partition pruning, ' +
    'supporting safe structured queries (allowlisted field:value filters, NOT/-field negation, ' +
    'CIDR/IP matching, trailing prefix wildcards, and quoted phrases) plus direct filters for ' +
    'source type, severity, outcome, host, actor, source IP, WAF rule id, and keyword text.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    since: z.iso.datetime({ offset: true }).optional(),
    until: z.iso.datetime({ offset: true }).optional(),
    source_type: z.enum(SIEM_SOURCE_TYPES).optional(),
    severity: z.enum(SEVERITIES).optional(),
    outcome: z.enum(SIEM_OUTCOMES).optional(),
    host: storedTextSchema(1, 255).optional(),
    actor: storedTextSchema(1, 300).optional(),
    src_ip: z
      .string()
      .min(1)
      .max(64)
      .refine((v) => normalizeIpAddress(v) !== null, 'Expected a valid IPv4 or IPv6 address.')
      .optional(),
    waf_rule_id: storedTextSchema(1, 200).optional(),
    q: storedTextSchema(1, 200).optional(),
    query: z
      .string()
      .max(SIEM_QUERY_MAX_LENGTH)
      .refine(
        (text) => !text.includes(NUL_CHAR) && text.isWellFormed(),
        'query must not hold a NUL character or an unpaired surrogate'
      )
      .optional(),
    limit: z.int().min(1).max(200).default(50),
  }),
  output: z.object({
    items: z.array(siemEventRecordSchema),
    total_in_window: z.int().min(0),
    query_clauses_applied: z.int().min(0),
    query_errors: z.array(z.string()),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const sinceDate =
      input.since !== undefined
        ? parseIsoTimestamp(input.since, 'since')
        : new Date(ctx.now().getTime() - DEFAULT_SEARCH_WINDOW_MS);
    const untilDate =
      input.until !== undefined ? parseIsoTimestamp(input.until, 'until') : undefined;
    if (untilDate !== undefined && untilDate <= sinceDate) {
      throw new PanoptesError('invalid_input', 'until must be after since.');
    }
    const normalizedSrcIp =
      input.src_ip !== undefined ? normalizeIpAddress(input.src_ip) : undefined;

    const parsedAst =
      input.query !== undefined && input.query.trim().length > 0
        ? parseSiemQuery(input.query)
        : null;
    if (parsedAst && parsedAst.errors.length > 0) {
      return {
        items: [],
        total_in_window: 0,
        query_clauses_applied: 0,
        query_errors: [...parsedAst.errors],
      };
    }

    const activeClauses = parsedAst ? parsedAst.clauses : [];
    const structuredSql = buildSiemQueryPredicateSql(db, activeClauses);

    const predicate = db`
      observed_at >= ${sinceDate}
      ${untilDate === undefined ? db`` : db`and observed_at < ${untilDate}`}
      ${input.source_type === undefined ? db`` : db`and source_type = ${input.source_type}`}
      ${input.severity === undefined ? db`` : db`and severity = ${input.severity}`}
      ${input.outcome === undefined ? db`` : db`and outcome = ${input.outcome}`}
      ${input.host === undefined ? db`` : db`and lower(host) = lower(${input.host})`}
      ${input.actor === undefined ? db`` : db`and lower(actor) = lower(${input.actor})`}
      ${normalizedSrcIp === undefined || normalizedSrcIp === null ? db`` : db`and src_ip = ${normalizedSrcIp}::inet`}
      ${input.waf_rule_id === undefined ? db`` : db`and waf_rule_id = ${input.waf_rule_id}`}
      ${
        input.q === undefined
          ? db``
          : db`and strpos(lower(
              coalesce(message, '') || ' ' || coalesce(action, '') || ' ' ||
              coalesce(category, '') || ' ' || coalesce(http_path, '') || ' ' ||
              coalesce(actor, '') || ' ' || coalesce(host, '') || ' ' || coalesce(target, '')
            ), lower(${input.q})) > 0`
      }
      ${structuredSql}`;

    const [countRow] = await db<{ total: number }[]>`
      select count(*)::int as total from public.siem_events where ${predicate}`;

    const rows = await db`
      select id::text as id, observed_at, received_at, source_type, source_name, category,
             action, outcome, severity, host, actor, target,
             host(src_ip) as src_ip, host(dest_ip) as dest_ip, src_country,
             http_method, http_path, http_status, waf_action, waf_rule_id, user_agent,
             message, tags, indicators, mitre_techniques, attrs, raw_digest
      from public.siem_events
      where ${predicate}
      order by observed_at desc, id desc
      limit ${input.limit}`;

    return {
      items: rows.map(siemEventFromRow),
      total_in_window: countRow?.total ?? 0,
      query_clauses_applied: activeClauses.length,
      query_errors: [],
    };
  },
});

export const siemStats = defineCapability({
  name: 'siem.stats',
  title: 'Summarize SIEM ingestion rollups and partitions',
  description:
    'Returns hourly event volume, blocked and high-severity counts, average events per second, ' +
    'per-source breakdowns from siem_rollups_hourly, and active PostgreSQL telemetry partition counts.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    hours: z.int().min(1).max(720).default(24),
  }),
  output: z.object({
    hours: z.int(),
    total_events: z.string(),
    error_events: z.string(),
    blocked_events: z.string(),
    high_crit_events: z.string(),
    avg_eps: z.number(),
    by_source: z.array(
      z.object({
        source_type: z.string(),
        source_name: untrustedTextSchema,
        event_count: z.string(),
        blocked_count: z.string(),
        high_crit_count: z.string(),
      })
    ),
    hourly: z.array(
      z.object({
        bucket_start: z.date(),
        event_count: z.string(),
        error_count: z.string(),
        blocked_count: z.string(),
        high_crit_count: z.string(),
      })
    ),
    siem_partition_count: z.int().min(0),
    edr_partition_count: z.int().min(0),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rawSinceMs = ctx.now().getTime() - input.hours * 3_600_000;
    const sinceBucket = new Date(Math.floor(rawSinceMs / 3_600_000) * 3_600_000);

    const [totals] = await db<
      {
        total_events: string;
        error_events: string;
        blocked_events: string;
        high_crit_events: string;
      }[]
    >`
      select
        coalesce(sum(event_count), 0)::text as total_events,
        coalesce(sum(error_count), 0)::text as error_events,
        coalesce(sum(blocked_count), 0)::text as blocked_events,
        coalesce(sum(high_crit_count), 0)::text as high_crit_events
      from public.siem_rollups_hourly
      where bucket_start >= ${sinceBucket}`;

    const bySourceRows = await db<
      {
        source_type: string;
        source_name: string;
        event_count: string;
        blocked_count: string;
        high_crit_count: string;
      }[]
    >`
      select
        source_type,
        source_name,
        coalesce(sum(event_count), 0)::text as event_count,
        coalesce(sum(blocked_count), 0)::text as blocked_count,
        coalesce(sum(high_crit_count), 0)::text as high_crit_count
      from public.siem_rollups_hourly
      where bucket_start >= ${sinceBucket}
      group by source_type, source_name
      order by sum(event_count) desc, source_type asc, source_name asc
      limit 100`;

    const hourlyRows = await db<
      {
        bucket_start: Date;
        event_count: string;
        error_count: string;
        blocked_count: string;
        high_crit_count: string;
      }[]
    >`
      select
        bucket_start,
        coalesce(sum(event_count), 0)::text as event_count,
        coalesce(sum(error_count), 0)::text as error_count,
        coalesce(sum(blocked_count), 0)::text as blocked_count,
        coalesce(sum(high_crit_count), 0)::text as high_crit_count
      from public.siem_rollups_hourly
      where bucket_start >= ${sinceBucket}
      group by bucket_start
      order by bucket_start asc`;

    const partRows = await db<{ parent_name: string; part_count: number }[]>`
      select parent.relname as parent_name, count(*)::int as part_count
      from pg_catalog.pg_inherits inh
      join pg_catalog.pg_class parent on parent.oid = inh.inhparent
      join pg_catalog.pg_namespace ns on ns.oid = parent.relnamespace
      where ns.nspname = 'public'
        and parent.relname in ('siem_events', 'edr_events')
      group by parent.relname`;

    let siemPartCount = 0;
    let edrPartCount = 0;
    for (const row of partRows) {
      if (row.parent_name === 'siem_events') siemPartCount = row.part_count;
      else if (row.parent_name === 'edr_events') edrPartCount = row.part_count;
    }

    const totalEventsStr = totals?.total_events ?? '0';
    const totalEventsNum = Number(totalEventsStr);
    const avgEps = Number.isFinite(totalEventsNum)
      ? Number((totalEventsNum / (input.hours * 3600)).toFixed(4))
      : 0;

    return {
      hours: input.hours,
      total_events: totalEventsStr,
      error_events: totals?.error_events ?? '0',
      blocked_events: totals?.blocked_events ?? '0',
      high_crit_events: totals?.high_crit_events ?? '0',
      avg_eps: avgEps,
      by_source: bySourceRows.map((row) => ({
        source_type: row.source_type,
        source_name: untrusted(row.source_name),
        event_count: row.event_count,
        blocked_count: row.blocked_count,
        high_crit_count: row.high_crit_count,
      })),
      hourly: hourlyRows.map((row) => ({
        bucket_start: row.bucket_start,
        event_count: row.event_count,
        error_count: row.error_count,
        blocked_count: row.blocked_count,
        high_crit_count: row.high_crit_count,
      })),
      siem_partition_count: siemPartCount,
      edr_partition_count: edrPartCount,
    };
  },
});

export const siemIocsList = defineCapability({
  name: 'siem.iocs_list',
  title: 'List SIEM threat-intelligence IOCs',
  description:
    'Lists structured indicators of compromise (IP, CIDR, domain, SHA-256, user agent, JA3) ' +
    'used for deterministic streaming SIEM matching.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    ioc_type: z.enum(SIEM_IOC_TYPES).optional(),
    active_only: z.boolean().default(true),
    limit: z.int().min(1).max(200).default(100),
  }),
  output: z.object({
    items: z.array(siemIocRecordSchema),
    active_count: z.int().min(0),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const [countRow] = await db<{ active_count: number }[]>`
      select count(*) filter (
        where active and (expires_at is null or expires_at > ${now})
      )::int as active_count
      from public.siem_iocs`;

    const rows = await db`
      select id, ioc_type, ioc_value, severity, confidence, source, description,
             tags, active, expires_at, created_by_kind, created_by_id, created_at, updated_at
      from public.siem_iocs
      where true
        ${input.ioc_type === undefined ? db`` : db`and ioc_type = ${input.ioc_type}`}
        ${input.active_only ? db`and active and (expires_at is null or expires_at > ${now})` : db``}
      order by active desc, updated_at desc, id desc
      limit ${input.limit}`;

    return {
      items: rows.map(siemIocFromRow),
      active_count: countRow?.active_count ?? 0,
    };
  },
});

export const siemIocUpsert = defineCapability({
  name: 'siem.ioc_upsert',
  title: 'Create or update a SIEM IOC',
  description:
    'Validates and upserts an indicator of compromise (IP, CIDR, domain, SHA-256, user agent, ' +
    'or JA3) into the deterministic SIEM threat-intel watchlist.',
  scope: 'triage',
  write: true,
  mcp: false,
  input: z.strictObject({
    ioc_type: z.enum(SIEM_IOC_TYPES),
    ioc_value: storedTextSchema(1, 512),
    severity: z.enum(SEVERITIES).default('high'),
    confidence: z.int().min(1).max(100).default(80),
    source: dbSingleLineTextSchema(1, 120).default('manual'),
    description: storedTextSchema(1, 1000).optional(),
    tags: z.array(dbSingleLineTextSchema(1, 64)).max(32).default([]),
    expires_at: z.iso.datetime({ offset: true }).nullable().optional(),
  }),
  output: siemIocRecordSchema,
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const canonicalValue = normalizeIocValue(input.ioc_type, input.ioc_value);
    const source = input.source.trim();
    const description =
      input.description !== undefined ? nonEmptyOrNull(input.description, 1000) : null;
    const expiresAt =
      input.expires_at !== undefined && input.expires_at !== null
        ? parseIsoTimestamp(input.expires_at, 'expires_at')
        : null;
    const createdByKind = ctx.actor.kind;
    const createdById = ctx.actor.kind === 'system' ? null : ctx.actor.id;

    const [row] = await db`
      insert into public.siem_iocs (
        ioc_type, ioc_value, severity, confidence, source, description, tags,
        active, expires_at, created_by_kind, created_by_id, updated_at
      )
      values (
        ${input.ioc_type}, ${canonicalValue}, ${input.severity}, ${input.confidence},
        ${source}, ${description}, ${input.tags}::text[],
        true, ${expiresAt}, ${createdByKind}, ${createdById}::uuid, ${now}
      )
      on conflict (ioc_type, ioc_value) do update set
        severity = excluded.severity,
        confidence = excluded.confidence,
        source = excluded.source,
        description = excluded.description,
        tags = excluded.tags,
        active = true,
        expires_at = excluded.expires_at,
        updated_at = excluded.updated_at
      returning id, ioc_type, ioc_value, severity, confidence, source, description,
                tags, active, expires_at, created_by_kind, created_by_id, created_at, updated_at`;

    if (!row) throw new Error('Failed to upsert SIEM IOC.');
    return siemIocFromRow(row);
  },
});

export const siemIocRevoke = defineCapability({
  name: 'siem.ioc_revoke',
  title: 'Revoke a SIEM IOC',
  description: 'Deactivates an indicator of compromise while preserving its audit history.',
  scope: 'triage',
  write: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
  }),
  output: z.object({
    id: z.guid(),
    active: z.boolean(),
  }),
  async handler(ctx, input) {
    const [row] = await ctx.db<{ id: string; active: boolean }[]>`
      update public.siem_iocs
      set active = false, updated_at = ${ctx.now()}
      where id = ${input.id}::uuid
      returning id, active`;
    if (!row) {
      throw new PanoptesError('not_found', 'no SIEM IOC has this id');
    }
    return { id: row.id, active: row.active };
  },
});

export const siemRuleViewSchema = z.object({
  id: z.guid().nullable(),
  rule_key: z.string(),
  title: untrustedTextSchema,
  description: untrustedTextSchema,
  severity: z.enum(SEVERITIES),
  enabled: z.boolean(),
  builtin: z.boolean(),
  definition: untrustedTextSchema,
  mitre_techniques: z.array(z.string()),
  last_run_at: z.date().nullable(),
  hits_24h: z.int().min(0),
});
export type SiemRuleView = z.output<typeof siemRuleViewSchema>;

export const siemRulesList = defineCapability({
  name: 'siem.rules_list',
  title: 'List SIEM correlation rules',
  description:
    'Lists built-in and custom declarative zero-regex SIEM correlation rules with enabled state, ' +
    'MITRE ATT&CK techniques, and recent match counts.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    enabled_only: z.boolean().optional(),
  }),
  output: z.object({
    items: z.array(siemRuleViewSchema),
    builtin_count: z.int().min(0),
    custom_count: z.int().min(0),
    enabled_count: z.int().min(0),
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const storedRows = await ctx.db<StoredRuleRow[]>`
      select id, rule_key, title, description, severity, enabled, builtin, definition,
             mitre_techniques, last_run_at, hits_24h, hit_buckets, builtin_base, created_at,
             updated_at
      from public.siem_correlation_rules
      order by builtin desc, rule_key asc`;

    const storedByKey = new Map<string, StoredRuleRow>(
      storedRows.map((row) => [row.rule_key, rowInEffect(row)])
    );

    const allItems: SiemRuleView[] = [];
    for (const builtin of BUILTIN_SIEM_RULES) {
      const override = storedByKey.get(builtin.rule_key);
      if (override) {
        allItems.push({
          id: override.id,
          rule_key: override.rule_key,
          title: untrusted(override.title),
          description: untrusted(override.description),
          severity: override.severity,
          enabled: override.enabled,
          builtin: true,
          definition: untrustedJson(override.definition),
          mitre_techniques: override.mitre_techniques,
          last_run_at: override.last_run_at,
          hits_24h: computeRollingHits24h(
            override.hit_buckets,
            override.hits_24h,
            override.last_run_at,
            now
          ),
        });
      } else {
        allItems.push({
          id: null,
          rule_key: builtin.rule_key,
          title: untrusted(builtin.title),
          description: untrusted(builtin.description),
          severity: builtin.severity,
          enabled: builtin.enabled,
          builtin: true,
          definition: untrustedJson(builtin.definition),
          mitre_techniques: [...builtin.mitre_techniques],
          last_run_at: null,
          hits_24h: 0,
        });
      }
    }

    for (const row of storedRows) {
      if (BUILTIN_RULE_MAP.has(row.rule_key)) continue;
      allItems.push({
        id: row.id,
        rule_key: row.rule_key,
        title: untrusted(row.title),
        description: untrusted(row.description),
        severity: row.severity,
        enabled: row.enabled,
        builtin: false,
        definition: untrustedJson(row.definition),
        mitre_techniques: row.mitre_techniques,
        last_run_at: row.last_run_at,
        hits_24h: computeRollingHits24h(row.hit_buckets, row.hits_24h, row.last_run_at, now),
      });
    }

    const builtinCount = allItems.filter((item) => item.builtin).length;
    const customCount = allItems.length - builtinCount;
    const enabledCount = allItems.filter((item) => item.enabled).length;
    const items = input.enabled_only === true ? allItems.filter((item) => item.enabled) : allItems;

    return {
      items,
      builtin_count: builtinCount,
      custom_count: customCount,
      enabled_count: enabledCount,
    };
  },
});

const siemRuleSaveOutputSchema = siemCorrelationRuleRecordSchema.omit({
  hit_buckets: true,
  builtin_base: true,
});

export const siemRuleSave = defineCapability({
  name: 'siem.rule_save',
  title: 'Save a SIEM correlation rule',
  description:
    'Validates, compiles, and saves a declarative zero-regex SIEM correlation rule or updates ' +
    'an existing rule configuration. Pass expected_rule, the rule as you last read it, to reject ' +
    'the save if someone changed it since. Admin only.',
  scope: 'admin',
  write: true,
  mcp: false,
  input: z.strictObject({
    rule_key: z.string().regex(RULE_KEY_PATTERN),
    title: dbSingleLineTextSchema(1, 200),
    description: storedTextSchema(1, 2000).refine(
      (s) => s.trim().length > 0,
      'description must not be blank'
    ),
    severity: z.enum(SEVERITIES),
    enabled: z.boolean().default(true),
    mitre_techniques: z.array(dbSingleLineTextSchema(1, 32)).max(16).default([]),
    definition: siemRuleDefinitionSchema,
    expected_rule: z
      .strictObject({
        title: z.string(),
        description: z.string(),
        severity: z.enum(SEVERITIES),
        enabled: z.boolean(),
        mitre_techniques: z.array(z.string()),
        // Rule definitions have no length limit of their own. A request holds at most 1 MiB.
        definition: jsonObjectUpTo(1_048_576),
      })
      .optional(),
  }),
  output: siemRuleSaveOutputSchema,
  async handler(ctx, input) {
    const builtin = BUILTIN_RULE_MAP.get(input.rule_key);
    const isBuiltin = builtin !== undefined;
    try {
      compileSiemRule({
        rule_key: input.rule_key,
        title: input.title.trim(),
        description: input.description.trim(),
        severity: input.severity,
        enabled: input.enabled,
        builtin: isBuiltin,
        mitre_techniques: input.mitre_techniques,
        definition: input.definition,
      });
    } catch {
      throw new PanoptesError(
        'invalid_input',
        'SIEM correlation rule definition failed validation.'
      );
    }

    const now = ctx.now();
    const expected = input.expected_rule;
    if (expected) {
      // Two people can save a rule that has no row yet, and only a row can be locked.
      if (builtin) await storeBuiltinRule(ctx.db, builtin, now);
      const [stored] = await ctx.db<StoredRuleRow[]>`
        select id, rule_key, title, description, severity, enabled, builtin, definition,
               mitre_techniques, last_run_at, hits_24h, hit_buckets, builtin_base, created_at,
               updated_at
        from public.siem_correlation_rules
        where rule_key = ${input.rule_key}
        for update`;
      // Every match moves updated_at, so it can't tell whether a person changed the rule.
      const current = stored && rowInEffect(stored);
      if (
        !current ||
        !isDeepStrictEqual(expected, { ...ruleVersion(current), enabled: current.enabled })
      ) {
        throw new PanoptesError('conflict', 'this rule changed since it was read');
      }
    }
    const [row] = await ctx.db`
      insert into public.siem_correlation_rules (
        rule_key, title, description, severity, enabled, builtin,
        definition, mitre_techniques, builtin_base, updated_at
      )
      values (
        ${input.rule_key}, ${input.title.trim()}, ${input.description.trim()},
        ${input.severity}, ${input.enabled}, ${isBuiltin},
        ${ctx.db.json(input.definition)}, ${input.mitre_techniques}::text[],
        ${builtin ? ctx.db.json(ruleVersion(builtin)) : null}, ${now}
      )
      on conflict (rule_key) do update set
        title = excluded.title,
        description = excluded.description,
        severity = excluded.severity,
        enabled = excluded.enabled,
        definition = excluded.definition,
        mitre_techniques = excluded.mitre_techniques,
        builtin_base = excluded.builtin_base,
        updated_at = excluded.updated_at
      returning id, rule_key, title, description, severity, enabled, builtin, definition,
                mitre_techniques, last_run_at, hits_24h, hit_buckets, builtin_base, created_at,
                updated_at`;

    if (!row) throw new Error('Failed to save SIEM correlation rule.');
    const typedRow = row as unknown as StoredRuleRow;
    const record = siemCorrelationRuleFromRow({
      id: typedRow.id,
      rule_key: typedRow.rule_key,
      title: typedRow.title,
      description: typedRow.description,
      severity: typedRow.severity,
      enabled: typedRow.enabled,
      builtin: typedRow.builtin,
      definition: typedRow.definition,
      mitre_techniques: typedRow.mitre_techniques,
      last_run_at: typedRow.last_run_at,
      hits_24h: computeRollingHits24h(
        typedRow.hit_buckets,
        typedRow.hits_24h,
        typedRow.last_run_at,
        now
      ),
      hit_buckets: typedRow.hit_buckets,
      builtin_base: typedRow.builtin_base,
      created_at: typedRow.created_at,
      updated_at: typedRow.updated_at,
    });
    const {
      hit_buckets: _internalHitBuckets,
      builtin_base: _internalBuiltinBase,
      ...publicRecord
    } = record;
    void _internalHitBuckets;
    void _internalBuiltinBase;
    return publicRecord;
  },
});

function computeStoryConfidence(story: CrossLayerAttackStory): number {
  const layerScore = 0.2 * Math.min(story.layers_involved.length, 4);
  const timelineScore = 0.04 * Math.min(story.timeline.length, 5);
  const sevBonus = story.severity === 'critical' ? 0.1 : story.severity === 'high' ? 0.05 : 0;
  return Number(
    Math.min(0.99, Math.max(0.5, 0.25 + layerScore + timelineScore + sevBonus)).toFixed(2)
  );
}

function buildStoryTitle(story: CrossLayerAttackStory): string {
  const stages =
    story.kill_chain_stages.length > 0
      ? story.kill_chain_stages.slice(0, 3).join(' -> ')
      : story.layers_involved.join(' + ');
  const anchor = story.shared_pivots[0] ?? 'correlated activity';
  return stripControlChars(`${stages} on ${anchor}`, 240);
}

interface RawSiemStoryRow {
  observed_at: Date;
  source_type: SiemSourceType;
  source_name: string;
  category: string;
  action: string;
  outcome: SiemOutcome;
  severity: Severity;
  host: string | null;
  actor: string | null;
  target: string | null;
  src_ip: string | null;
  dest_ip: string | null;
  src_country: string | null;
  http_method: string | null;
  http_path: string | null;
  http_status: number | null;
  waf_action: SiemWafAction | null;
  waf_rule_id: string | null;
  user_agent: string | null;
  message: string | null;
  tags: string[];
  indicators: string[];
  mitre_techniques: string[];
  attrs: Record<string, unknown>;
  raw_digest: string;
}

interface RawEdrStoryRow {
  fingerprint: string;
  rule_id: string;
  sensor_id: string | null;
  hostname: string;
  container_id: string | null;
  image_digest: string | null;
  severity: Severity;
  title: string;
  summary: string;
  mitre_techniques: string[];
  runtime_evidence: Record<string, unknown>;
  event_count: number;
  first_seen_at: Date;
  last_seen_at: Date;
}

interface RawBehavioralInsightRow {
  id: string;
  subject_kind: string;
  subject_id: string;
  pattern_class: string;
  anomaly_score: number;
  severity: Severity;
  title: string;
  summary: string;
  mitre_techniques: string[];
  evidence: Record<string, unknown>;
  last_seen_at: Date;
}

interface RawFindingStoryRow {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  status: string;
  location: Record<string, unknown> | null;
  evidence: Record<string, unknown> | null;
  asset_key: string;
  asset_name: string;
  asset_kind: string;
  asset_attrs: Record<string, unknown> | null;
}

function pickStr(
  obj: Record<string, unknown> | null | undefined,
  keys: readonly string[]
): string | undefined {
  if (!obj) return undefined;
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0) return val.trim();
  }
  return undefined;
}

async function loadCorrelatedAttackStories(
  db: TransactionSql,
  now: Date,
  hours: number
): Promise<CrossLayerAttackStory[]> {
  const since = new Date(now.getTime() - hours * 3_600_000);

  const siemRows = await db<RawSiemStoryRow[]>`
    select observed_at, source_type, source_name, category, action, outcome, severity,
           host, actor, target, host(src_ip) as src_ip, host(dest_ip) as dest_ip,
           src_country, http_method, http_path, http_status, waf_action, waf_rule_id,
           user_agent, message, tags, indicators, mitre_techniques, attrs, raw_digest
    from public.siem_events
    where observed_at >= ${since}
      and (
        severity in ('medium', 'high', 'critical')
        -- A firewall refuses strangers all day, which would push out everything else.
        or (outcome in ('blocked', 'denied') and source_type <> 'network_flow')
      )
    order by observed_at desc
    limit 1000`;

  const edrRows = await db<RawEdrStoryRow[]>`
    select fingerprint, rule_id, sensor_id, hostname, container_id, image_digest,
           severity, title, summary, mitre_techniques, runtime_evidence,
           event_count, first_seen_at, last_seen_at
    from public.edr_detections
    where status in ('open', 'investigating')
      and last_seen_at >= ${since}
    order by last_seen_at desc
    limit 200`;

  const insightRows = await db<RawBehavioralInsightRow[]>`
    select id, subject_kind, subject_id, pattern_class, anomaly_score, severity,
           title, summary, mitre_techniques, evidence, last_seen_at
    from public.behavioral_insights
    where status in ('open', 'acknowledged', 'promoted_to_case')
      and last_seen_at >= ${since}
    order by anomaly_score desc, last_seen_at desc
    limit 200`;

  const findingRows = await db<RawFindingStoryRow[]>`
    select f.id, f.rule_id, f.title, f.severity, f.status, f.location, f.evidence,
           a.key as asset_key, a.name as asset_name, a.kind as asset_kind, a.attrs as asset_attrs
    from public.findings f
    join public.assets a on a.id = f.asset_id
    where f.status in ('open', 'triaged', 'awaiting_promotion')
    order by f.last_seen_at desc
    limit 300`;

  const siemEvents: NormalizedSiemEvent[] = siemRows.map((row) => ({
    observed_at: row.observed_at.toISOString(),
    source_type: row.source_type,
    source_name: row.source_name,
    category: row.category,
    action: row.action,
    outcome: row.outcome,
    severity: row.severity,
    ...(row.host !== null ? { host: row.host } : {}),
    ...(row.actor !== null ? { actor: row.actor } : {}),
    ...(row.target !== null ? { target: row.target } : {}),
    ...(row.src_ip !== null ? { src_ip: row.src_ip } : {}),
    ...(row.dest_ip !== null ? { dest_ip: row.dest_ip } : {}),
    ...(row.src_country !== null ? { src_country: row.src_country } : {}),
    ...(row.http_method !== null ? { http_method: row.http_method } : {}),
    ...(row.http_path !== null ? { http_path: row.http_path } : {}),
    ...(row.http_status !== null ? { http_status: row.http_status } : {}),
    ...(row.waf_action !== null ? { waf_action: row.waf_action } : {}),
    ...(row.waf_rule_id !== null ? { waf_rule_id: row.waf_rule_id } : {}),
    ...(row.user_agent !== null ? { user_agent: row.user_agent } : {}),
    ...(row.message !== null ? { message: row.message } : {}),
    tags: row.tags,
    indicators: row.indicators,
    mitre_techniques: row.mitre_techniques,
    attrs: row.attrs,
    raw_digest: row.raw_digest,
  }));

  const edrDetections: EdrDetection[] = edrRows.map((row) => {
    const ev = row.runtime_evidence;
    const destIp = pickStr(ev, ['dest_ip']);
    const rawEventKind = pickStr(ev, ['event_kind']);
    const eventKind: EdrEventKind =
      rawEventKind && EDR_EVENT_KIND_SET.has(rawEventKind)
        ? (rawEventKind as EdrEventKind)
        : 'process_exec';
    const wafHintRaw =
      typeof ev.waf_mitigation_hint === 'object' && ev.waf_mitigation_hint !== null
        ? (ev.waf_mitigation_hint as Record<string, unknown>)
        : undefined;
    const routeHint = pickStr(wafHintRaw, ['route_hint']) ?? pickStr(ev, ['route']);
    // Anchor recurring EDR detections by last_seen_at so older detections that recur inside the
    // active story window correlate cleanly and appear at their latest occurrence in the timeline.
    const anchorIso = row.last_seen_at.toISOString();
    return {
      fingerprint: row.fingerprint,
      rule_id: row.rule_id,
      severity: row.severity,
      mitre_techniques: row.mitre_techniques,
      title: row.title,
      summary: row.summary,
      host: row.hostname,
      ...(row.sensor_id !== null ? { sensor_id: row.sensor_id } : {}),
      ...(row.container_id !== null ? { container_id: row.container_id } : {}),
      ...(row.image_digest !== null ? { image_digest: row.image_digest } : {}),
      process_chain: [],
      process_chain_text: '',
      waf_mitigation_hint: routeHint
        ? {
            classification: 'temporary_mitigation',
            is_remediation: false,
            remediation_required: true,
            attack_class: 'command_injection_rce',
            route_hint: routeHint,
            rationale: 'Runtime route correlation.',
            disclaimer: '',
          }
        : null,
      runtime_evidence: {
        producer: 'panoptes_ebpf',
        event_kind: eventKind,
        pid: typeof ev.pid === 'number' ? ev.pid : 0,
        ppid: typeof ev.ppid === 'number' ? ev.ppid : 0,
        uid: typeof ev.uid === 'number' ? ev.uid : 0,
        comm: pickStr(ev, ['comm']) ?? 'unknown',
        ...(destIp !== undefined ? { dest_ip: destIp } : {}),
        matched_signals: [],
        raw_digests: [],
        event_count: row.event_count,
        first_seen_at: row.first_seen_at.toISOString(),
        last_seen_at: anchorIso,
      },
      event_count: row.event_count,
      first_seen_at: anchorIso,
      last_seen_at: anchorIso,
    };
  });

  // Collect normalized runtime IPs from SIEM and EDR signals so behavioral network insights
  // whose subject_id is a CIDR block (e.g. 203.0.113.0/24 or 2001:db8:abcd::/48) correlate
  // cleanly with events whose IP lies inside that CIDR.
  const candidateIps = new Set<string>();
  for (const ev of siemEvents) {
    if (ev.src_ip) {
      const norm = normalizeIpAddress(ev.src_ip);
      if (norm) candidateIps.add(norm);
    }
  }
  for (const det of edrDetections) {
    if (det.runtime_evidence.dest_ip) {
      const norm = normalizeIpAddress(det.runtime_evidence.dest_ip);
      if (norm) candidateIps.add(norm);
    }
  }
  const sortedCandidateIps = [...candidateIps].sort();

  const behavioralInsights: BehavioralInsightSignal[] = [];
  for (const row of insightRows) {
    const explicitHost = pickStr(row.evidence, ['host', 'hostname']);
    const explicitSrcIp = pickStr(row.evidence, ['src_ip', 'ip']);
    const explicitContainerId = pickStr(row.evidence, ['container_id']);
    const explicitRoute = pickStr(row.evidence, ['route', 'http_path']);
    const baseSignal: BehavioralInsightSignal = {
      id: row.id,
      subject_kind: row.subject_kind,
      subject_id: row.subject_id,
      pattern_class: row.pattern_class,
      anomaly_score: row.anomaly_score,
      severity: row.severity,
      title: row.title,
      summary: row.summary,
      observed_at: row.last_seen_at.toISOString(),
      mitre_techniques: row.mitre_techniques,
      host: explicitHost,
      src_ip: explicitSrcIp,
      container_id: explicitContainerId,
      route: explicitRoute,
    };

    if (row.subject_kind === 'network' && explicitSrcIp === undefined) {
      const parsedCidr = parseCidr(row.subject_id);
      if (parsedCidr !== null) {
        const matchedIps = sortedCandidateIps
          .filter((ip) => ipMatchesCidr(ip, parsedCidr))
          .slice(0, 16);
        if (matchedIps.length > 0) {
          for (const matchedIp of matchedIps) {
            behavioralInsights.push({
              ...baseSignal,
              src_ip: matchedIp,
            });
          }
          continue;
        }
      }
    }
    behavioralInsights.push(baseSignal);
  }

  const openFindings: RuntimeCorrelatableFinding[] = findingRows.map((row) => ({
    id: row.id,
    rule_id: row.rule_id,
    title: row.title,
    severity: row.severity,
    status: row.status,
    asset_key: row.asset_key,
    asset_kind: row.asset_kind,
    image_digest:
      pickStr(row.evidence, ['image_digest', 'digest']) ??
      pickStr(row.asset_attrs, ['image_digest', 'digest']) ??
      (row.asset_kind === 'container_image' && row.asset_key.includes('sha256:')
        ? row.asset_key
        : undefined),
    host:
      pickStr(row.evidence, ['host', 'hostname']) ??
      pickStr(row.asset_attrs, ['host', 'hostname']) ??
      (row.asset_kind === 'runtime' ? row.asset_name : undefined),
    route:
      pickStr(row.location, ['route', 'endpoint', 'http_path']) ??
      pickStr(row.evidence, ['route', 'endpoint', 'http_path']),
    file_path: pickStr(row.location, ['path', 'file', 'file_path']),
  }));

  const stories = correlateCrossLayerAttackStory({
    siem_events: siemEvents,
    edr_detections: edrDetections,
    behavioral_insights: behavioralInsights,
    open_findings: openFindings,
    window_seconds: hours * 3600,
  });

  // Deduplicate repeated behavioral_ml timeline entries when a single CIDR network insight
  // matched multiple candidate IPs that merged into the same story component.
  return stories.map((story) => {
    const seenBehavioralRefs = new Set<string>();
    let hadDup = false;
    const dedupTimeline = story.timeline.filter((entry) => {
      if (entry.layer !== 'behavioral_ml') return true;
      if (seenBehavioralRefs.has(entry.ref_id)) {
        hadDup = true;
        return false;
      }
      seenBehavioralRefs.add(entry.ref_id);
      return true;
    });
    return hadDup ? { ...story, timeline: dedupTimeline } : story;
  });
}

function findMatchingAttackStory(
  stories: readonly CrossLayerAttackStory[],
  rawPivotKey: string
): CrossLayerAttackStory | null {
  const key = rawPivotKey.trim();
  const keyLower = key.toLowerCase();
  const byStoryKey = stories.find((story) => story.story_key === key);
  if (byStoryKey) return byStoryKey;

  const byExactPivot = stories.find((story) =>
    story.shared_pivots.some((pivot) => pivot.toLowerCase() === keyLower)
  );
  if (byExactPivot) return byExactPivot;

  const byUnprefixedPivot = stories.find((story) =>
    story.shared_pivots.some((pivot) => {
      const idx = pivot.indexOf(':');
      return idx > 0 && pivot.slice(idx + 1).toLowerCase() === keyLower;
    })
  );
  return byUnprefixedPivot ?? null;
}

export const siemAttackStories = defineCapability({
  name: 'siem.attack_stories',
  title: 'Correlate cross-layer attack stories',
  description:
    'Correlates recent SIEM events, open eBPF kernel EDR detections, behavioral ML insights, ' +
    'and open findings sharing host, container, actor, IP, route, or image pivots into unified ' +
    'MITRE ATT&CK kill-chain timelines with temporary mitigation and root-cause guidance.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    hours: z.int().min(1).max(168).default(24),
    limit: z.int().min(1).max(25).default(10),
  }),
  output: z.object({
    stories: z.array(
      z.object({
        story_id: z.string(),
        title: untrustedTextSchema,
        severity: z.enum(SEVERITIES),
        confidence: z.number(),
        shared_entities: z.array(untrustedTextSchema),
        layers: z.array(z.string()),
        mitre_techniques: z.array(z.string()),
        summary: untrustedTextSchema,
        timeline: z.array(
          z.object({
            at: z.string(),
            layer: z.string(),
            title: untrustedTextSchema,
            severity: z.enum(SEVERITIES),
          })
        ),
        temporary_mitigation_guidance: z.string(),
        root_cause_remediation_guidance: z.string(),
      })
    ),
  }),
  async handler(ctx, input) {
    const correlated = await loadCorrelatedAttackStories(ctx.db, ctx.now(), input.hours);

    return {
      stories: correlated.slice(0, input.limit).map((story) => ({
        story_id: story.story_key,
        title: untrusted(buildStoryTitle(story)),
        severity: story.severity,
        confidence: computeStoryConfidence(story),
        shared_entities: story.shared_pivots.map((pivot) => untrusted(pivot)),
        layers: [...story.layers_involved],
        mitre_techniques: [...story.mitre_techniques],
        summary: untrusted(story.executive_summary),
        timeline: story.timeline.map((entry) => ({
          at: entry.timestamp,
          layer: entry.layer,
          title: untrusted(entry.title),
          severity: entry.severity,
        })),
        temporary_mitigation_guidance:
          `${story.immediate_temporary_mitigation.summary} ${story.immediate_temporary_mitigation.actions.join(' ')} ${story.immediate_temporary_mitigation.disclaimer}`.trim(),
        root_cause_remediation_guidance:
          `${story.root_cause_remediation.summary} ${story.root_cause_remediation.actions.join(' ')}`.trim(),
      })),
    };
  },
});

export const siemStoryPromote = defineCapability({
  name: 'siem.story_promote',
  title: 'Promote cross-layer attack story to case',
  description:
    'Correlates the cross-layer attack story matching a story identifier or shared entity pivot ' +
    'within the requested window, opens a Panoptes investigation case with structured timeline, ' +
    'MITRE ATT&CK techniques, and temporary-mitigation vs root-cause framing, and links matching ' +
    'unassigned eBPF EDR detections and behavioral insights to the new case.',
  scope: 'triage',
  write: true,
  mcp: true,
  input: z.strictObject({
    pivot_key: dbSingleLineTextSchema(1, 300),
    hours: z.int().min(1).max(168).default(24),
    note: storedTextSchema(1, 2000)
      .refine((s) => s.trim().length > 0, 'note must not be blank')
      .optional(),
  }),
  output: z.object({
    case_id: z.guid(),
    pivot_key: z.string(),
    title: untrustedTextSchema,
    severity: z.enum(SEVERITIES),
    linked_edr_count: z.int().min(0),
    linked_insight_count: z.int().min(0),
  }),
  async handler(ctx, input) {
    const { db, actor } = ctx;
    const now = ctx.now();
    const pivotKey = input.pivot_key.trim();

    const stories = await loadCorrelatedAttackStories(db, now, input.hours);
    const story = findMatchingAttackStory(stories, pivotKey);
    if (!story) {
      throw new PanoptesError('not_found', 'no matching cross-layer attack story in this window');
    }

    // Serialize promotions for the same story_key so repeated or concurrent calls are idempotent.
    await db`
      select pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(${`siem.story_promote:${story.story_key}`}, 0)
      )`;

    const [existingCase] = await db<{ id: string; title: string; severity: Severity }[]>`
      select id, title, severity
      from public.cases
      where evidence @> ${db.json([{ kind: 'cross_layer_attack_story', story_key: story.story_key }])}
      order by opened_at asc, id asc
      limit 1`;

    let caseId: string;
    let caseTitle: string;
    let caseSeverity: Severity;

    if (existingCase) {
      caseId = existingCase.id;
      caseTitle = existingCase.title;
      caseSeverity = existingCase.severity;
    } else {
      const rawTitle = buildStoryTitle(story);
      caseTitle =
        stripControlChars(`[Attack Story] ${rawTitle}`, 300) ||
        'Cross-layer attack story investigation';
      caseSeverity = story.severity;
      const actorKind = actor.kind;
      const actorId = actor.kind === 'system' ? null : actor.id;

      const identityKeys: string[] = [];
      const networkKeys: string[] = [];
      for (const pivot of story.shared_pivots) {
        if (pivot.startsWith('actor:')) {
          const actorVal = pivot.slice('actor:'.length).trim();
          if (actorVal.length > 0) {
            identityKeys.push(actorVal.includes(':') ? actorVal : `user:${actorVal}`);
          }
        } else if (pivot.startsWith('src_ip:')) {
          const ipVal = pivot.slice('src_ip:'.length).trim();
          const prefix = deriveNetworkPrefix(ipVal);
          if (prefix) networkKeys.push(prefix);
        }
      }
      const dedupIdentityKeys = [...new Set(identityKeys)];
      const dedupNetworkKeys = [...new Set(networkKeys)];

      const parsedLastSeen = new Date(story.last_seen_at);
      const lastAlertAt = Number.isNaN(parsedLastSeen.getTime()) ? now : parsedLastSeen;

      const caseEvidence = [
        {
          kind: 'cross_layer_attack_story',
          story_key: story.story_key,
          pivot_key: pivotKey,
          layers: [...story.layers_involved],
          shared_pivots: [...story.shared_pivots],
          kill_chain_stages: [...story.kill_chain_stages],
          mitre_techniques: [...story.mitre_techniques],
        },
      ];
      const caseTimeline = story.timeline.slice(0, 50).map((entry) => ({
        at: entry.timestamp,
        kind: entry.layer,
        title: entry.title,
        summary: entry.summary,
      }));

      const [createdCase] = await db<{ id: string }[]>`
        insert into public.cases (
          title, severity, status, verdict, opened_at, updated_at, last_alert_at,
          written_by_kind, written_by_id, identity_keys, network_keys, evidence, timeline
        )
        values (
          ${caseTitle}, ${caseSeverity}, 'open', 'undetermined', ${now}, ${now},
          ${lastAlertAt}, ${actorKind}, ${actorId}::uuid,
          ${dedupIdentityKeys}::text[], ${dedupNetworkKeys}::text[],
          ${db.json(caseEvidence)}, ${db.json(caseTimeline)}
        )
        returning id`;
      if (!createdCase) throw new Error('Failed to create investigation case for attack story.');
      caseId = createdCase.id;

      const noteLines = [
        `Promoted from cross-layer attack story ${story.story_key} (pivot: ${pivotKey}, window: ${input.hours}h).`,
        `Severity: ${story.severity} | Layers: ${story.layers_involved.join(', ')} | Confidence: ${Math.round(computeStoryConfidence(story) * 100)}%`,
      ];
      if (story.shared_pivots.length > 0) {
        noteLines.push(`Shared pivots: ${story.shared_pivots.join(', ')}`);
      }
      if (story.kill_chain_stages.length > 0) {
        noteLines.push(`Kill-chain stages: ${story.kill_chain_stages.join(' -> ')}`);
      }
      if (story.mitre_techniques.length > 0) {
        noteLines.push(`MITRE ATT&CK techniques: ${story.mitre_techniques.join(', ')}`);
      }
      noteLines.push(`Executive summary: ${story.executive_summary}`);
      if (story.timeline.length > 0) {
        const timelinePreview = story.timeline
          .slice(0, 12)
          .map((e) => `- [${e.timestamp}] (${e.layer}/${e.severity}) ${e.title}`)
          .join('\n');
        noteLines.push(`Timeline:\n${timelinePreview}`);
      }
      noteLines.push(
        'Temporary mitigation reminder: Any WAF or edge rule applied from this story is a temporary perimeter control only -- it never remediates root cause and never closes findings or pauses SLA clocks.'
      );
      if (story.root_cause_remediation.actions.length > 0) {
        noteLines.push(
          `Root-cause remediation actions: ${story.root_cause_remediation.actions.join(' ')}`
        );
      }
      if (input.note !== undefined) {
        noteLines.push(`Operator note: ${input.note.trim()}`);
      }
      const noteBody = noteLines.join('\n').slice(0, 20_000);

      await db`
        insert into public.case_notes (case_id, author_kind, author_id, body, created_at)
        values (${caseId}::uuid, ${actorKind}, ${actorId}::uuid, ${noteBody}, ${now})`;

      await db`
        insert into public.analysis_items (kind, subject_id, priority, created_at)
        values ('case', ${caseId}::uuid, ${SEVERITIES.indexOf(caseSeverity)}, ${now})
        on conflict (kind, subject_id) where state in ('queued', 'claimed') do nothing`;
    }

    // Link matching unassigned open/investigating eBPF EDR detections from this story
    // (never overwriting case_id on already-linked detections).
    const edrFingerprints = [
      ...new Set(
        story.timeline
          .filter((entry) => entry.layer === 'ebpf_edr' && entry.ref_id.length > 0)
          .map((entry) => entry.ref_id)
      ),
    ];
    let linkedEdrCount = 0;
    if (edrFingerprints.length > 0) {
      const linkedEdr = await db<{ id: string }[]>`
        update public.edr_detections
        set case_id = ${caseId}::uuid,
            updated_at = ${now}
        where fingerprint = any(${edrFingerprints}::text[])
          and case_id is null
          and status in ('open', 'investigating')
        returning id`;
      linkedEdrCount = linkedEdr.length;
    }

    // Link matching unassigned open/acknowledged behavioral insights from this story
    // (never overwriting case_id on already-linked insights).
    const insightIds = [
      ...new Set(
        story.timeline
          .filter((entry) => entry.layer === 'behavioral_ml' && UUID_PATTERN.test(entry.ref_id))
          .map((entry) => entry.ref_id)
      ),
    ];
    let linkedInsightCount = 0;
    if (insightIds.length > 0) {
      const linkedInsights = await db<{ id: string }[]>`
        update public.behavioral_insights
        set case_id = ${caseId}::uuid,
            status = case when status = 'open' then 'promoted_to_case' else status end,
            reviewed_at = coalesce(reviewed_at, ${now}),
            updated_at = greatest(${now}, updated_at + interval '1 millisecond')
        where id = any(${insightIds}::uuid[])
          and case_id is null
          and status in ('open', 'acknowledged')
        returning id`;
      linkedInsightCount = linkedInsights.length;
    }

    return {
      case_id: caseId,
      pivot_key: pivotKey,
      title: untrusted(caseTitle),
      severity: caseSeverity,
      linked_edr_count: linkedEdrCount,
      linked_insight_count: linkedInsightCount,
    };
  },
});

export const siemCapabilities: readonly Capability<unknown, unknown>[] = Object.freeze([
  siemIngest,
  siemSearch,
  siemStats,
  siemIocsList,
  siemIocUpsert,
  siemIocRevoke,
  siemRulesList,
  siemRuleSave,
  siemAttackStories,
  siemStoryPromote,
]);
