// High-Volume Partitioned SIEM workspace mounted inside /events ('siem' view).
// Exposes partition-pruned Log Explorer (OCSF/CEF/Syslog/CloudTrail/WAF/K8s/DNS/SCM/eBPF)
// with safe structured SIEM query bar, accessible SVG hourly volume stacked bar chart,
// cross-layer kill-chain attack stories with role-gated case promotion, deterministic
// threat-intel IOC management, and zero-regex correlation rules.
import {
  ArrowClockwise,
  ArrowSquareOut,
  ChartBar,
  Copy,
  Database,
  Graph,
  MagnifyingGlass,
  Plus,
  ShieldCheck,
  SlidersHorizontal,
  Trash,
  X,
} from '@phosphor-icons/react';
import {
  parseSiemQuery,
  siemAccountExclusion,
  siemAddressExclusion,
  type SiemIocType,
  type SiemOutcome,
  type SiemQueryClause,
  type SiemRuleBaseField,
  type SiemRuleCondition,
  type SiemSourceType,
  type SiemWafAction,
} from '@panoptes/core/siem';
import { normalizeIpAddress, parseCidr } from '@panoptes/core/edr';
import { type FormEvent, type ReactNode, useId, useMemo, useRef, useState } from 'react';
import { z } from 'zod';
import { errorCodeOf } from '../api.js';
import { SEVERITIES, type Severity, label } from '../enums.js';
import { formatTime, isoFromLocal, prettyJson } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { IocActivityCheck } from './ioc-activity.js';
import {
  KpiStrip,
  StatusPill,
  type Tone,
  copyTextSafely,
  onSelectableRowKeyDown,
  safeJsonParse,
} from './parity-ui.js';
import { isCapabilityNotWired } from './parity-v2-api.js';
import { outside, useAction } from './workflow-ui.js';
import './parity.css';
import './parity-v2.css';

export const SIEM_SOURCE_TYPES = [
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
  'ebpf_edr',
  'app_activity',
  'custom',
] as const satisfies readonly SiemSourceType[];

export interface SiemQuickQueryPreset {
  readonly id: string;
  readonly label: string;
  readonly query: string;
}

export const SIEM_QUICK_QUERY_PRESETS: readonly SiemQuickQueryPreset[] = [
  {
    id: 'critical',
    label: 'Critical events',
    query: 'severity:critical',
  },
  {
    id: 'waf_blocks',
    label: 'WAF blocks',
    query: 'source:waf_http outcome:blocked',
  },
  {
    id: 'dns_tunneling',
    label: 'DNS tunneling suspects',
    query: 'source:dns_query tag:dns_tunneling_suspect',
  },
  {
    id: 'scm_audit',
    label: 'SCM audit changes',
    query: 'source:scm_audit',
  },
  {
    id: 'denied_auth_k8s',
    label: 'Denied auth & K8s',
    query: 'outcome:denied -source:waf_http',
  },
] as const;

export interface KillChainLayerSpec {
  readonly id: 'edge_waf' | 'cloud_scm' | 'behavioral_ml' | 'kernel_ebpf' | 'open_findings';
  readonly label: string;
  readonly matches: readonly string[];
}

export const KILL_CHAIN_LAYERS: readonly KillChainLayerSpec[] = [
  {
    id: 'edge_waf',
    label: 'Edge/WAF',
    matches: ['waf_siem', 'waf_http', 'siem'],
  },
  {
    id: 'cloud_scm',
    label: 'Cloud/SCM',
    matches: ['cloud_k8s_siem', 'cloud_audit', 'k8s_audit', 'scm_audit', 'dns_query'],
  },
  {
    id: 'behavioral_ml',
    label: 'Behavioral ML',
    matches: ['behavioral_ml', 'behavioral'],
  },
  {
    id: 'kernel_ebpf',
    label: 'Kernel eBPF',
    matches: ['ebpf_edr', 'edr'],
  },
  {
    id: 'open_findings',
    label: 'Open Findings',
    matches: ['static_finding', 'findings', 'finding'],
  },
] as const;

export const SIEM_OUTCOMES = [
  'success',
  'failure',
  'denied',
  'blocked',
  'logged',
  'unknown',
] as const satisfies readonly SiemOutcome[];

export const SIEM_WAF_ACTIONS = [
  'log',
  'count',
  'challenge',
  'block',
  'allow',
  'rate_limit',
] as const satisfies readonly SiemWafAction[];

export const SIEM_IOC_TYPES = [
  'ip',
  'cidr',
  'domain',
  'sha256',
  'user_agent',
  'ja3',
] as const satisfies readonly SiemIocType[];

export const SIEM_RULE_FIELDS = [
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
] as const satisfies readonly SiemRuleBaseField[];

export const SIEM_RULE_OPERATORS = ['equals', 'contains', 'prefix', 'suffix', 'exists'] as const;
export type SiemRuleOperator = (typeof SIEM_RULE_OPERATORS)[number];

export const SIEM_WINDOW_HOURS = [
  { hours: 1, label: 'Last 1 hour' },
  { hours: 6, label: 'Last 6 hours' },
  { hours: 24, label: 'Last 24 hours' },
  { hours: 72, label: 'Last 72 hours' },
  { hours: 168, label: 'Last 7 days' },
] as const;

export type SiemSubTab = 'explorer' | 'rollups' | 'stories' | 'iocs' | 'rules';

const RULE_KEY_PATTERN = /^[a-z][a-z0-9_:-]{1,99}$/;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/i;
const JA3_HEX_PATTERN = /^[0-9a-f]{32}$/i;

// ---------------------------------------------------------------------------
// Wire schemas synchronized with packages/capabilities/src/siem.ts
// ---------------------------------------------------------------------------

export const siemStatsBySourceSchema = z.object({
  source_type: z.string(),
  source_name: outside,
  event_count: z.string(),
  blocked_count: z.string(),
  high_crit_count: z.string(),
});
export type SiemStatsBySource = z.output<typeof siemStatsBySourceSchema>;

export const siemStatsHourlySchema = z.object({
  bucket_start: z.string(),
  event_count: z.string(),
  error_count: z.string(),
  blocked_count: z.string(),
  high_crit_count: z.string(),
});
export type SiemStatsHourly = z.output<typeof siemStatsHourlySchema>;

export const siemStatsSchema = z.object({
  hours: z.int(),
  total_events: z.string(),
  error_events: z.string(),
  blocked_events: z.string(),
  high_crit_events: z.string(),
  avg_eps: z.number(),
  by_source: z.array(siemStatsBySourceSchema),
  hourly: z.array(siemStatsHourlySchema),
  siem_partition_count: z.int(),
  edr_partition_count: z.int(),
});
export type SiemStats = z.output<typeof siemStatsSchema>;

export const siemEventViewSchema = z.object({
  id: z.string(),
  observed_at: z.string(),
  received_at: z.string().optional(),
  source_type: z.enum(SIEM_SOURCE_TYPES),
  source_name: outside,
  category: z.string(),
  action: z.string(),
  outcome: z.enum(SIEM_OUTCOMES),
  severity: z.enum(SEVERITIES),
  host: outside.nullable(),
  actor: outside.nullable(),
  target: outside.nullable(),
  src_ip: z.string().nullable(),
  dest_ip: z.string().nullable(),
  src_country: z.string().nullable(),
  http_method: z.string().nullable(),
  http_path: outside.nullable(),
  http_status: z.int().nullable(),
  waf_action: z.enum(SIEM_WAF_ACTIONS).nullable(),
  waf_rule_id: outside.nullable(),
  user_agent: outside.nullable(),
  message: outside.nullable(),
  tags: z.array(z.string()),
  indicators: outside.optional(),
  mitre_techniques: z.array(z.string()),
  attrs: outside.optional(),
  raw_digest: z.string().optional(),
});
export type SiemEventView = z.output<typeof siemEventViewSchema>;

export const siemSearchSchema = z.object({
  items: z.array(siemEventViewSchema),
  total_in_window: z.int(),
  query_clauses_applied: z.int().optional(),
  query_errors: z.array(z.string()).optional(),
});
export type SiemSearch = z.output<typeof siemSearchSchema>;

export const siemIocViewSchema = z.object({
  id: z.string(),
  ioc_type: z.enum(SIEM_IOC_TYPES),
  ioc_value: outside,
  severity: z.enum(SEVERITIES),
  confidence: z.int(),
  source: outside,
  description: outside.nullable(),
  tags: z.array(z.string()),
  active: z.boolean(),
  expires_at: z.string().nullable(),
  created_by_kind: z.string().optional(),
  created_by_id: z.string().nullable().optional(),
  created_at: z.string().optional(),
  updated_at: z.string().optional(),
});
export type SiemIocView = z.output<typeof siemIocViewSchema>;

export const siemIocsListSchema = z.object({
  items: z.array(siemIocViewSchema),
  active_count: z.int().optional(),
});
export type SiemIocsList = z.output<typeof siemIocsListSchema>;

export const siemIocRevokeResultSchema = z.object({
  id: z.string(),
  active: z.boolean(),
});

export const siemRuleViewSchema = z.object({
  id: z.string().nullable(),
  rule_key: z.string(),
  title: outside,
  description: outside,
  severity: z.enum(SEVERITIES),
  enabled: z.boolean(),
  builtin: z.boolean(),
  definition: outside,
  mitre_techniques: z.array(z.string()),
  last_run_at: z.string().nullable(),
  hits_24h: z.int(),
});
export type SiemRuleView = z.output<typeof siemRuleViewSchema>;

export const siemRulesListSchema = z.object({
  items: z.array(siemRuleViewSchema),
  builtin_count: z.int().optional(),
  custom_count: z.int().optional(),
  enabled_count: z.int().optional(),
});
export type SiemRulesList = z.output<typeof siemRulesListSchema>;

export const siemAttackStoryTimelineItemSchema = z.object({
  at: z.string(),
  layer: z.string(),
  title: outside,
  severity: z.enum(SEVERITIES),
});

export const siemAttackStorySchema = z.object({
  story_id: z.string(),
  title: outside,
  severity: z.enum(SEVERITIES),
  confidence: z.number(),
  shared_entities: z.array(outside),
  layers: z.array(z.string()),
  mitre_techniques: z.array(z.string()),
  summary: outside,
  timeline: z.array(siemAttackStoryTimelineItemSchema),
  temporary_mitigation_guidance: z.string(),
  root_cause_remediation_guidance: z.string(),
});
export type SiemAttackStory = z.output<typeof siemAttackStorySchema>;

export const siemAttackStoriesSchema = z.object({
  stories: z.array(siemAttackStorySchema),
});
export type SiemAttackStories = z.output<typeof siemAttackStoriesSchema>;

export const siemStoryPromoteResultSchema = z.object({
  case_id: z.string(),
  pivot_key: z.string(),
  title: outside,
  severity: z.enum(SEVERITIES),
  linked_edr_count: z.int(),
  linked_insight_count: z.int(),
});
export type SiemStoryPromoteResult = z.output<typeof siemStoryPromoteResultSchema>;

// ---------------------------------------------------------------------------
// Pure presentation, formatting, validation, and RBAC helpers
// ---------------------------------------------------------------------------

/** Triage-capable roles (admin or member) can add/revoke IOCs; read-only roles cannot. */
export function canTriageSiemRole(role: string): boolean {
  return role === 'admin' || role === 'member';
}

/** Administrator role only for saving or toggling SIEM correlation rules. */
export function isAdminSiemRole(role: string): boolean {
  return role === 'admin';
}

export function siemSourceTypeLabel(sourceType: string): string {
  switch (sourceType) {
    case 'ocsf':
      return 'OCSF';
    case 'cef':
      return 'CEF';
    case 'syslog':
      return 'Syslog';
    case 'cloud_audit':
      return 'CloudTrail / Cloud Audit';
    case 'waf_http':
      return 'WAF / HTTP';
    case 'k8s_audit':
      return 'K8s Audit';
    case 'dns_query':
      return 'DNS Query';
    case 'scm_audit':
      return 'SCM Audit';
    case 'network_flow':
      return 'Network Flow';
    case 'vault_audit':
      return 'Vault Audit';
    case 'ebpf_edr':
      return 'eBPF EDR';
    case 'app_activity':
      return 'App Activity';
    case 'custom':
      return 'Custom';
    default:
      return label(sourceType);
  }
}

export function siemOutcomeTone(outcome: SiemOutcome): Tone {
  switch (outcome) {
    case 'success':
      return 'go';
    case 'blocked':
    case 'denied':
      return 'stop';
    case 'failure':
      return 'warn';
    case 'logged':
    case 'unknown':
      return 'neutral';
  }
}

export function siemIocTypeLabel(type: SiemIocType): string {
  switch (type) {
    case 'ip':
      return 'IP';
    case 'cidr':
      return 'CIDR';
    case 'domain':
      return 'Domain';
    case 'sha256':
      return 'SHA-256';
    case 'user_agent':
      return 'User-Agent';
    case 'ja3':
      return 'JA3';
  }
}

export function siemLayerLabel(layer: string): string {
  switch (layer) {
    case 'siem':
    case 'waf_http':
      return 'SIEM';
    case 'waf_siem':
      return 'Edge/WAF';
    case 'cloud_k8s_siem':
      return 'Cloud/SCM';
    case 'dns_query':
      return 'DNS Query';
    case 'scm_audit':
      return 'SCM Audit';
    case 'edr':
    case 'ebpf_edr':
      return 'eBPF EDR';
    case 'behavioral':
    case 'behavioral_ml':
      return 'Behavioral ML';
    case 'finding':
    case 'findings':
    case 'static_finding':
      return 'Findings';
    default:
      return label(layer);
  }
}

export interface DnsAnomalySignals {
  readonly tunnelingSuspect: boolean;
  readonly dgaSuspect: boolean;
  readonly shannonEntropy: number | null;
  readonly tunnelingScore: number | null;
  readonly dgaScore: number | null;
}

function finiteNumberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

/** Detects DNS tunneling / DGA suspicion tags and optional numeric entropy metrics from attrs. */
export function detectDnsAnomalySignals(
  ev: Pick<SiemEventView, 'tags' | 'attrs'>
): DnsAnomalySignals {
  const tunnelingSuspect = ev.tags.includes('dns_tunneling_suspect');
  const dgaSuspect = ev.tags.includes('dga_suspect');
  let shannonEntropy: number | null = null;
  let tunnelingScore: number | null = null;
  let dgaScore: number | null = null;

  const parsedAttrs = ev.attrs ? safeJsonParse(ev.attrs.text) : null;
  if (typeof parsedAttrs === 'object' && parsedAttrs !== null && !Array.isArray(parsedAttrs)) {
    const rec = parsedAttrs as Record<string, unknown>;
    shannonEntropy = finiteNumberOrNull(rec.shannon_entropy);
    tunnelingScore = finiteNumberOrNull(rec.tunneling_score);
    dgaScore = finiteNumberOrNull(rec.dga_score);
  }
  return { tunnelingSuspect, dgaSuspect, shannonEntropy, tunnelingScore, dgaScore };
}

/** Formats a single parsed SiemQueryClause as a concise operator chip token. */
export function formatSiemQueryClauseChip(clause: SiemQueryClause): string {
  const prefix = clause.negated ? '-' : '';
  const suffix = clause.operator === 'prefix' ? '*' : '';
  const needsQuotes = clause.quoted || clause.value.includes(' ');
  const val = needsQuotes
    ? `"${clause.value.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`
    : `${clause.value}${suffix}`;
  if (clause.field === 'text') return `${prefix}${val}`;
  return `${prefix}${clause.field}:${val}`;
}

/** Rebuilds a structured query string with the clause at removeIndex omitted. */
export function removeSiemQueryClause(
  clauses: readonly SiemQueryClause[],
  removeIndex: number
): string {
  return clauses
    .filter((_, idx) => idx !== removeIndex)
    .map((clause) => formatSiemQueryClauseChip(clause))
    .join(' ');
}

export interface HourlyChartBar {
  readonly bucketStart: string;
  readonly utcLabel: string;
  readonly total: number;
  readonly errors: number;
  readonly blocked: number;
  readonly highCrit: number;
  readonly baselineSegment: number;
  readonly blockedSegment: number;
  readonly highCritSegment: number;
}

function parseNonNegInt(text: string): number {
  const cleaned = text.trim();
  if (!/^[0-9]+$/.test(cleaned)) return 0;
  const parsed = Number.parseInt(cleaned, 10);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : 0;
}

function formatUtcHourShort(iso: string): string {
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return iso.slice(0, 16);
  const d = new Date(parsed);
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

/** Converts hourly rollup rows into chronologically sorted stacked bar segments. */
export function buildHourlyChartBars(hourly: readonly SiemStatsHourly[]): HourlyChartBar[] {
  const sorted = [...hourly].sort((a, b) => {
    const am = Date.parse(a.bucket_start);
    const bm = Date.parse(b.bucket_start);
    if (Number.isNaN(am) || Number.isNaN(bm)) return a.bucket_start.localeCompare(b.bucket_start);
    return am - bm;
  });

  return sorted.map((bucket) => {
    const total = parseNonNegInt(bucket.event_count);
    const errors = parseNonNegInt(bucket.error_count);
    const blocked = parseNonNegInt(bucket.blocked_count);
    const highCrit = parseNonNegInt(bucket.high_crit_count);
    const highCritSegment = Math.min(highCrit, total);
    const blockedSegment = Math.min(blocked, Math.max(0, total - highCritSegment));
    const baselineSegment = Math.max(0, total - highCritSegment - blockedSegment);
    return {
      bucketStart: bucket.bucket_start,
      utcLabel: formatUtcHourShort(bucket.bucket_start),
      total,
      errors,
      blocked,
      highCrit,
      baselineSegment,
      blockedSegment,
      highCritSegment,
    };
  });
}

export interface KillChainStageStatus {
  readonly id: KillChainLayerSpec['id'];
  readonly label: string;
  readonly fired: boolean;
  readonly signalCount: number;
}

/** Maps a correlated attack story onto the 5 canonical cross-layer kill-chain stages. */
export function resolveKillChainStages(
  story: Pick<SiemAttackStory, 'layers' | 'timeline'>
): KillChainStageStatus[] {
  const layerSet = new Set(story.layers.map((l) => l.toLowerCase()));
  return KILL_CHAIN_LAYERS.map((spec) => {
    const matchSet = new Set(spec.matches);
    const signalCount = story.timeline.filter((step) =>
      matchSet.has(step.layer.toLowerCase())
    ).length;
    const fired = signalCount > 0 || spec.matches.some((m) => layerSet.has(m));
    return {
      id: spec.id,
      label: spec.label,
      fired,
      signalCount,
    };
  });
}

/** Derives the canonical pivot key for siem.story_promote from a correlated attack story. */
export function storyPivotKey(story: SiemAttackStory): string {
  const firstPivot = story.shared_entities[0]?.text.trim();
  return firstPivot && firstPivot.length > 0 ? firstPivot : story.story_id;
}

export function formatDecimalCount(text: string): string {
  const cleaned = text.trim();
  if (!/^[0-9]+$/.test(cleaned)) return cleaned || '0';
  return cleaned.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

export function formatEps(eps: number): string {
  if (!Number.isFinite(eps) || eps < 0) return '0.00';
  if (eps >= 100) return eps.toFixed(0);
  if (eps >= 10) return eps.toFixed(1);
  return eps.toFixed(2);
}

export function hasPositiveDecimal(text: string): boolean {
  return /^[0-9]+$/.test(text.trim()) && /[1-9]/.test(text);
}

export function validateIocInput(input: {
  iocType: SiemIocType;
  iocValue: string;
  confidence: number;
  source: string;
}): string | null {
  const value = input.iocValue.trim();
  const source = input.source.trim();
  if (!value || value.length > 512) {
    return 'Enter an IOC value between 1 and 512 characters.';
  }
  if (!source || source.length > 120) {
    return 'Enter an IOC source between 1 and 120 characters.';
  }
  if (!Number.isInteger(input.confidence) || input.confidence < 1 || input.confidence > 100) {
    return 'Enter a confidence whole number from 1 to 100.';
  }
  if (input.iocType === 'sha256' && !SHA256_HEX_PATTERN.test(value)) {
    return 'SHA-256 IOCs must be 64 hexadecimal characters.';
  }
  if (input.iocType === 'ja3' && !JA3_HEX_PATTERN.test(value)) {
    return 'JA3 hashes must be 32 hexadecimal characters.';
  }
  if (input.iocType === 'cidr' && !value.includes('/')) {
    return 'CIDR IOCs must include a prefix length (for example 198.51.100.0/24).';
  }
  return null;
}

/** Keeps displayed and submitted correlation rule values consistent for source_type equals. */
export function normalizeRuleMatchValue(
  field: SiemRuleBaseField,
  operator: SiemRuleOperator,
  value: string
): string {
  if (
    field === 'source_type' &&
    operator === 'equals' &&
    !(SIEM_SOURCE_TYPES as readonly string[]).includes(value)
  ) {
    return 'dns_query';
  }
  return value;
}

export function buildCorrelationRuleDefinition(input: {
  mode: 'single' | 'threshold';
  field: SiemRuleBaseField;
  operator: SiemRuleOperator;
  value: string;
  groupBy: SiemRuleBaseField;
  windowSeconds: number;
  threshold: number;
}): { ok: true; definition: Record<string, unknown> } | { ok: false; error: string } {
  const trimmedValue = input.value.trim();
  let condition: Record<string, unknown>;
  if (input.operator === 'exists') {
    condition = { field: input.field, exists: trimmedValue.toLowerCase() !== 'false' };
  } else {
    if (!trimmedValue || trimmedValue.length > 300) {
      return { ok: false, error: 'Enter a condition value between 1 and 300 characters.' };
    }
    const isTextOperator =
      input.operator === 'contains' || input.operator === 'prefix' || input.operator === 'suffix';
    const parsedScalar: string | number =
      !isTextOperator && input.field === 'http_status' && /^[1-5][0-9]{2}$/.test(trimmedValue)
        ? Number.parseInt(trimmedValue, 10)
        : trimmedValue;
    condition = {
      field: input.field,
      [input.operator]: parsedScalar,
      ...(typeof parsedScalar === 'string' ? { case_insensitive: true } : {}),
    };
  }

  if (input.mode === 'single') {
    return {
      ok: true,
      definition: {
        mode: 'single',
        where: [condition],
      },
    };
  }

  if (
    !Number.isInteger(input.windowSeconds) ||
    input.windowSeconds < 1 ||
    input.windowSeconds > 86_400
  ) {
    return { ok: false, error: 'Enter a window from 1 to 86400 seconds.' };
  }
  if (!Number.isInteger(input.threshold) || input.threshold < 1 || input.threshold > 100_000) {
    return { ok: false, error: 'Enter a hit threshold from 1 to 100000.' };
  }
  return {
    ok: true,
    definition: {
      mode: 'threshold',
      where: [condition],
      group_by: [input.groupBy],
      window_seconds: input.windowSeconds,
      threshold: input.threshold,
    },
  };
}

const RULE_EXCLUSIONS_MAX = 100;
const ruleConditionSchema = z.looseObject({ field: z.string() });
const excludableRuleSchema = z.looseObject({
  mode: z.enum(['single', 'threshold']),
  except: z.array(z.array(ruleConditionSchema)).optional(),
});

function parseExcludableRule(definitionText: string) {
  let raw: unknown;
  try {
    raw = JSON.parse(definitionText) as unknown;
  } catch {
    return null;
  }
  const parsed = excludableRuleSchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

function sameConditions(
  group: readonly Record<string, unknown>[],
  expected: readonly SiemRuleCondition[]
): boolean {
  return (
    group.length === expected.length &&
    expected.every((condition, i) => {
      const actual = group[i] ?? {};
      const entries = Object.entries(condition);
      return (
        Object.keys(actual).length === entries.length &&
        entries.every(([key, value]) => actual[key] === value)
      );
    })
  );
}

function readExclusionLine(line: string): { account: string; program: string | undefined } {
  const text = line.trim().replace(/\s+/, ' ');
  const space = text.indexOf(' ');
  return space < 0
    ? { account: text, program: undefined }
    : { account: text.slice(0, space), program: text.slice(space + 1) };
}

/** Looks like an address or a network, such as `10.0.8.*`, `10.0.8.1:443` or `fd00::/129`. */
const ADDRESS_LIKE =
  /^(?:\d{1,3}(?:\.(?:\d{1,3}|\*)){2,3}(?::\d+)?|(?=.*::)\[?[0-9a-f:.]+\]?(?:%[\w.-]+)?(?::\d+)?)(?:\/\d*)?$/i;

/** The conditions for a line, or null when it is no exclusion or would ignore everyone. */
function exclusionForLine(line: string): SiemRuleCondition[] | null {
  const { account, program } = readExclusionLine(line);
  const network = parseCidr(account);
  const address = normalizeIpAddress(account);
  if (network || address) {
    // `10.0.8.5/24` covers 256 addresses, which the line doesn't show.
    const shown = network ? network.canonical === account : true;
    return program === undefined && shown && network?.prefix !== 0
      ? siemAddressExclusion(address ?? account)
      : null;
  }
  if (ADDRESS_LIKE.test(account)) return null;
  if (!account || account === '*' || account.length > 300 || (program?.length ?? 0) > 300) {
    return null;
  }
  return siemAccountExclusion(account, program);
}

/** One line per exclusion, or null when a line can't say exactly what one of them does. */
export function ruleExclusionLines(definitionText: string): string[] | null {
  const rule = parseExcludableRule(definitionText);
  if (!rule) return null;
  const lines: string[] = [];
  for (const group of rule.except ?? []) {
    const actor = group.find((c) => c.field === 'actor');
    const program = group.find((c) => c.field === 'user_agent')?.prefix;
    const client =
      typeof actor?.prefix === 'string'
        ? `${actor.prefix}*`
        : (actor?.equals ?? group.find((c) => c.field === 'src_ip')?.cidr);
    if (typeof client !== 'string' || (program !== undefined && typeof program !== 'string')) {
      return null;
    }
    const line = program === undefined ? client : `${client} ${program}`;
    const conditions = exclusionForLine(line);
    if (/[\r\n]/.test(line) || !conditions || !sameConditions(group, conditions)) return null;
    lines.push(line);
  }
  return lines;
}

export function withExclusionLines(
  definitionText: string,
  text: string
): { ok: true; definition: Record<string, unknown> } | { ok: false; error: string } {
  const rule = parseExcludableRule(definitionText);
  if (!rule || ruleExclusionLines(definitionText) === null) {
    return { ok: false, error: 'These exclusions can not be edited here.' };
  }
  const lines = [
    ...new Set(text.split('\n').map((line) => line.trim().replace(/\s+/, ' '))),
  ].filter(Boolean);
  if (lines.length > RULE_EXCLUSIONS_MAX) {
    return { ok: false, error: `Enter at most ${RULE_EXCLUSIONS_MAX} exclusions.` };
  }
  const except: SiemRuleCondition[][] = [];
  for (const line of lines) {
    const conditions = exclusionForLine(line);
    if (!conditions) {
      const network = parseCidr(line);
      const hint =
        network && network.prefix !== 0 && network.canonical !== line
          ? ` That network is ${network.canonical}.`
          : '';
      return { ok: false, error: `Check this line: ${line.slice(0, 80)}${hint}` };
    }
    except.push(conditions);
  }
  const { except: _previous, ...rest } = rule;
  void _previous;
  return { ok: true, definition: except.length > 0 ? { ...rest, except } : rest };
}

export function validateCorrelationRuleForm(input: {
  ruleKey: string;
  title: string;
  description: string;
}): string | null {
  const key = input.ruleKey.trim();
  if (!RULE_KEY_PATTERN.test(key)) {
    return 'Rule key must start with a lowercase letter and use only lowercase letters, digits, _, :, or - (2 to 100 chars).';
  }
  if (!input.title.trim() || input.title.trim().length > 200) {
    return 'Enter a rule title between 1 and 200 characters.';
  }
  if (!input.description.trim() || input.description.trim().length > 2000) {
    return 'Enter a rule description between 1 and 2000 characters.';
  }
  return null;
}

export function buildSiemSummaryMarkdown(
  stats: SiemStats | null,
  stories: SiemAttackStories | null,
  generatedAtIso = new Date().toISOString()
): string {
  const lines: string[] = [
    '# Panoptes Partitioned SIEM Summary',
    '',
    `- Generated (UTC): ${generatedAtIso}`,
    `- Window: ${stats ? `${stats.hours} hours` : 'Not run'}`,
    `- Events in window: ${stats ? formatDecimalCount(stats.total_events) : '0'} (avg ${stats ? formatEps(stats.avg_eps) : '0.00'} EPS)`,
    `- Blocked: ${stats ? formatDecimalCount(stats.blocked_events) : '0'} | High/Critical: ${stats ? formatDecimalCount(stats.high_crit_events) : '0'}`,
    `- Active partitions: ${stats ? `${stats.siem_partition_count} SIEM, ${stats.edr_partition_count} EDR` : 'Not run'}`,
    `- Correlated attack stories: ${stories ? stories.stories.length : 0}`,
    '',
  ];

  const list = stories?.stories ?? [];
  if (list.length > 0) {
    lines.push('## Correlated Cross-Layer Attack Stories', '');
    for (const story of list.slice(0, 10)) {
      lines.push(
        `- **[${label(story.severity)}]** ${story.title.text} (${Math.round(story.confidence * 100)}% confidence, layers: ${story.layers.join(', ')})`
      );
    }
    lines.push('');
  }

  lines.push(
    '> Boundary notice: Temporary WAF or edge controls mitigate exposure only and never replace root-cause remediation.',
    ''
  );
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Visual Subcomponents (Query Bar, Hourly Stacked Bar Chart, Kill-Chain Stepper)
// ---------------------------------------------------------------------------

export interface SiemStructuredQueryBarProps {
  queryText: string;
  appliedQuery: string;
  onQueryTextChange: (value: string) => void;
  onApplyQuery: (query: string) => void;
  clausesApplied?: number | undefined;
  serverQueryErrors?: readonly string[] | undefined;
  busy?: boolean | undefined;
}

export function SiemStructuredQueryBar({
  queryText,
  appliedQuery,
  onQueryTextChange,
  onApplyQuery,
  clausesApplied,
  serverQueryErrors,
  busy = false,
}: SiemStructuredQueryBarProps): ReactNode {
  const inputId = useId();
  const errorId = useId();
  const ast = parseSiemQuery(queryText);
  const allErrors = [...ast.errors, ...(serverQueryErrors ?? [])];
  const hasErrors = allErrors.length > 0;
  const trimmedDraft = queryText.trim();
  const hasPendingApply = !hasErrors && trimmedDraft !== appliedQuery.trim();

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (ast.errors.length > 0) return;
    onApplyQuery(trimmedDraft);
  }

  return (
    <div
      className="flex min-w-0 flex-col gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-3 ph-no-capture"
      data-testid="siem-structured-query-bar"
    >
      <form
        role="search"
        aria-label="Structured SIEM query"
        className="flex min-w-0 flex-col gap-2"
        onSubmit={handleSubmit}
      >
        <div className="flex min-w-0 flex-wrap items-end gap-2">
          <div className="min-w-0 flex-1 basis-64">
            <Field
              label="Structured SIEM query"
              htmlFor={inputId}
              hint="Allowlisted syntax: severity:critical, -waf_action:allow, path:/api/v1/*, source:dns_query, tag:dga_suspect, mitre:T1190 (max 16 clauses, zero regex)."
            >
              <input
                id={inputId}
                type="search"
                className={INPUT + ' ph-no-capture font-mono'}
                placeholder="e.g. severity:critical -outcome:logged path:/api/v1/*"
                maxLength={512}
                spellCheck={false}
                autoComplete="off"
                value={queryText}
                aria-invalid={hasErrors || undefined}
                aria-describedby={hasErrors ? errorId : undefined}
                onChange={(e) => onQueryTextChange(e.target.value)}
              />
            </Field>
          </div>
          <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">
            <Button type="submit" disabled={ast.errors.length > 0} busy={busy}>
              <MagnifyingGlass size={15} aria-hidden="true" />
              Run query
            </Button>
            {queryText.length > 0 || appliedQuery.length > 0 ? (
              <Button
                onClick={() => {
                  onQueryTextChange('');
                  onApplyQuery('');
                }}
              >
                Clear query
              </Button>
            ) : null}
          </div>
        </div>

        <div
          className="flex min-w-0 flex-wrap items-center gap-1.5"
          role="group"
          aria-label="Quick SIEM query presets"
        >
          <span className="tag-type text-muted">Quick filters:</span>
          {SIEM_QUICK_QUERY_PRESETS.map((preset) => {
            const active = appliedQuery.trim() === preset.query;
            return (
              <button
                key={preset.id}
                type="button"
                className="search-prompt-chip"
                aria-pressed={active}
                style={
                  active
                    ? {
                        borderColor: 'var(--signal)',
                        backgroundColor: 'var(--ink-2)',
                        color: 'var(--ink-fg)',
                      }
                    : undefined
                }
                onClick={() => {
                  onQueryTextChange(preset.query);
                  onApplyQuery(preset.query);
                }}
              >
                {preset.label}
              </button>
            );
          })}
        </div>
      </form>

      {ast.clauses.length > 0 ? (
        <div
          className="flex min-w-0 flex-wrap items-center gap-1.5"
          role="list"
          aria-label="Parsed SIEM query clauses"
        >
          <span className="tag-type text-muted">Active clauses ({ast.clauses.length}):</span>
          {ast.clauses.map((clause, index) => {
            const chipText = formatSiemQueryClauseChip(clause);
            const tone: Tone = clause.negated
              ? 'warn'
              : clause.field === 'text'
                ? 'neutral'
                : 'signal';
            return (
              <span
                key={`${chipText}-${index}`}
                role="listitem"
                className="inline-flex max-w-full items-center gap-1"
              >
                <StatusPill tone={tone}>
                  <span className="[overflow-wrap:anywhere]">{chipText}</span>
                </StatusPill>
                <button
                  type="button"
                  aria-label={`Remove query filter ${chipText}`}
                  className="inline-flex size-8 items-center justify-center rounded-[var(--radius-control)] border border-line bg-surface text-muted hover:text-ink max-sm:size-11"
                  onClick={() => {
                    const next = removeSiemQueryClause(ast.clauses, index);
                    onQueryTextChange(next);
                    onApplyQuery(next);
                  }}
                >
                  <X size={12} aria-hidden="true" />
                </button>
              </span>
            );
          })}
          {clausesApplied !== undefined && clausesApplied > 0 ? (
            <StatusPill tone="go" dot>
              {clausesApplied} server {clausesApplied === 1 ? 'clause' : 'clauses'} applied
            </StatusPill>
          ) : null}
          {hasPendingApply ? (
            <span className="text-xs text-muted">Select Run query to execute updated clauses.</span>
          ) : null}
        </div>
      ) : null}

      {hasErrors ? (
        <div
          id={errorId}
          role="alert"
          className="v2-callout"
          data-tone="stop"
          data-testid="siem-query-errors"
        >
          <div className="flex min-w-0 flex-col gap-1">
            <span className="tag-type text-stop">Structured query syntax issue</span>
            <ul className="list-disc pl-4 text-xs text-ink">
              {allErrors.map((err, idx) => (
                <li key={idx}>{err}</li>
              ))}
            </ul>
          </div>
        </div>
      ) : null}
    </div>
  );
}

export function SiemHourlyVolumeChart({
  hourly,
  windowHours,
}: {
  hourly: readonly SiemStatsHourly[];
  windowHours: number;
}): ReactNode {
  const bars = buildHourlyChartBars(hourly);
  if (bars.length === 0) {
    return (
      <p className="text-sm text-muted">
        No hourly rollup buckets available to chart for this time window.
      </p>
    );
  }

  const maxTotal = Math.max(1, ...bars.map((b) => b.total));
  const sumTotal = bars.reduce((acc, b) => acc + b.total, 0);
  const sumBlocked = bars.reduce((acc, b) => acc + b.blocked, 0);
  const sumHighCrit = bars.reduce((acc, b) => acc + b.highCrit, 0);

  const svgWidth = 640;
  const svgHeight = 210;
  const padLeft = 54;
  const padRight = 14;
  const padTop = 16;
  const padBottom = 32;
  const plotW = svgWidth - padLeft - padRight;
  const plotH = svgHeight - padTop - padBottom;

  const slotW = plotW / bars.length;
  const barW = Math.max(4, Math.min(36, slotW * 0.72));
  const labelStride = Math.max(1, Math.ceil(bars.length / 8));
  const halfTick = Math.round(maxTotal / 2);

  const chartSummary = `Hourly SIEM volume stacked bar chart over ${windowHours} hours across ${bars.length} UTC buckets: ${formatDecimalCount(String(sumTotal))} total events, ${formatDecimalCount(String(sumBlocked))} blocked, and ${formatDecimalCount(String(sumHighCrit))} high or critical.`;

  return (
    <div
      className="flex min-w-0 flex-col gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-3 ph-no-capture"
      data-testid="siem-hourly-volume-chart"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="tag-type text-muted">Hourly stacked volume ({windowHours}h UTC)</span>
        <div
          className="flex flex-wrap items-center gap-3 font-mono text-xs text-muted"
          aria-label="Chart series legend"
        >
          <span className="inline-flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className="inline-block size-2.5 rounded-sm"
              style={{ backgroundColor: 'var(--desk-closed)' }}
            />
            Total volume
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className="inline-block size-2.5 rounded-sm"
              style={{ backgroundColor: 'var(--status-warn)' }}
            />
            Blocked
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className="inline-block size-2.5 rounded-sm"
              style={{ backgroundColor: 'var(--status-stop)' }}
            />
            High / Critical
          </span>
        </div>
      </div>

      <svg
        viewBox={`0 0 ${svgWidth} ${svgHeight}`}
        className="block h-auto w-full"
        role="img"
        aria-label={chartSummary}
      >
        <title>SIEM Hourly Volume, Blocked, and High/Critical Stacked Bar Chart</title>
        <desc>{chartSummary}</desc>

        {/* Reference gridlines and Y-axis ticks */}
        {[
          { value: maxTotal, y: padTop },
          { value: halfTick, y: padTop + plotH / 2 },
          { value: 0, y: padTop + plotH },
        ].map((tick, idx) => (
          <g key={idx}>
            <line
              x1={padLeft}
              x2={svgWidth - padRight}
              y1={tick.y}
              y2={tick.y}
              stroke={idx === 2 ? 'var(--line-strong)' : 'var(--chart-guide)'}
              strokeWidth={1}
              strokeDasharray={idx === 2 ? undefined : '3 3'}
            />
            <text
              x={padLeft - 6}
              y={tick.y + 3}
              textAnchor="end"
              fill="var(--ink-fg-2)"
              fontSize="10"
              fontFamily="var(--face-data)"
            >
              {formatDecimalCount(String(tick.value))}
            </text>
          </g>
        ))}

        {/* Stacked hourly bars */}
        {bars.map((bar, idx) => {
          const x = padLeft + idx * slotW + (slotW - barW) / 2;
          const totalH = bar.total > 0 ? Math.max(2, (bar.total / maxTotal) * plotH) : 0;
          let highH =
            bar.highCritSegment > 0 ? Math.max(2, (bar.highCritSegment / maxTotal) * plotH) : 0;
          let blockedH =
            bar.blockedSegment > 0 ? Math.max(2, (bar.blockedSegment / maxTotal) * plotH) : 0;
          if (highH + blockedH > totalH && totalH > 0) {
            const scale = totalH / (highH + blockedH);
            highH *= scale;
            blockedH *= scale;
          }
          const baseH = Math.max(0, totalH - highH - blockedH);

          const baseY = padTop + plotH - baseH;
          const blockedY = baseY - blockedH;
          const highY = blockedY - highH;

          const showXLabel = idx === 0 || idx === bars.length - 1 || idx % labelStride === 0;

          return (
            <g key={bar.bucketStart}>
              <title>
                {`${formatTime(bar.bucketStart)}: ${formatDecimalCount(String(bar.total))} total events, ${formatDecimalCount(String(bar.blocked))} blocked, ${formatDecimalCount(String(bar.highCrit))} high/critical, ${formatDecimalCount(String(bar.errors))} errors`}
              </title>
              {baseH > 0 ? (
                <rect
                  x={x}
                  y={baseY}
                  width={barW}
                  height={baseH}
                  rx={1}
                  fill="var(--desk-closed)"
                />
              ) : null}
              {blockedH > 0 ? (
                <rect
                  x={x}
                  y={blockedY}
                  width={barW}
                  height={blockedH}
                  rx={1}
                  fill="var(--status-warn)"
                />
              ) : null}
              {highH > 0 ? (
                <rect
                  x={x}
                  y={highY}
                  width={barW}
                  height={highH}
                  rx={1}
                  fill="var(--status-stop)"
                />
              ) : null}
              {showXLabel ? (
                <text
                  x={x + barW / 2}
                  y={svgHeight - 10}
                  textAnchor="middle"
                  fill="var(--ink-fg-2)"
                  fontSize="10"
                  fontFamily="var(--face-data)"
                >
                  {bar.utcLabel}
                </text>
              ) : null}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

export function AttackStoryKillChainStepper({
  story,
}: {
  story: Pick<SiemAttackStory, 'story_id' | 'layers' | 'timeline'>;
}): ReactNode {
  const stages = resolveKillChainStages(story);
  const firedCount = stages.filter((s) => s.fired).length;

  return (
    <div className="flex min-w-0 flex-col gap-1.5 ph-no-capture">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="tag-type text-muted">
          Cross-layer kill-chain progression ({firedCount} of {stages.length} layers fired)
        </span>
      </div>
      <ol
        className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5"
        aria-label="Cross-layer kill-chain stages"
      >
        {stages.map((stage, idx) => (
          <li
            key={`${story.story_id}-kc-${stage.id}`}
            className="flex min-w-0 flex-col gap-1.5 rounded-[var(--radius-control)] border px-2.5 py-2"
            style={{
              borderColor: stage.fired ? 'var(--status-stop)' : 'var(--line)',
              borderTopWidth: '2px',
              borderTopColor: stage.fired ? 'var(--signal)' : 'var(--ink-4)',
              backgroundColor: stage.fired ? 'var(--ink-2)' : 'var(--ink-0)',
            }}
          >
            <div className="flex items-center justify-between gap-1 font-mono text-[11px] text-muted">
              <span>Stage {idx + 1}</span>
              {idx < stages.length - 1 ? <span aria-hidden="true">-&gt;</span> : null}
            </div>
            <span className="text-xs font-semibold text-ink">{stage.label}</span>
            <StatusPill tone={stage.fired ? 'stop' : 'neutral'} dot={stage.fired}>
              {stage.fired
                ? stage.signalCount > 0
                  ? `Fired (${stage.signalCount})`
                  : 'Fired'
                : 'Not observed'}
            </StatusPill>
          </li>
        ))}
      </ol>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Pure presentational view (exported for deterministic SSR / Vitest coverage)
// ---------------------------------------------------------------------------

export interface SiemWorkspaceViewProps {
  subTab: SiemSubTab;
  onSubTabChange: (tab: SiemSubTab) => void;
  canTriage: boolean;
  isAdmin: boolean;
  notWired: boolean;
  windowHours: number;
  onWindowHoursChange: (hours: number) => void;
  stats: SiemStats | null;
  statsLoading: boolean;
  statsError: string | null;
  onReloadStats: () => void;
  searchData: SiemSearch | null;
  searchLoading: boolean;
  searchError: string | null;
  onReloadSearch: () => void;
  storiesData: SiemAttackStories | null;
  storiesLoading: boolean;
  storiesError: string | null;
  onReloadStories: () => void;
  iocsData: SiemIocsList | null;
  iocsLoading: boolean;
  iocsError: string | null;
  onReloadIocs: () => void;
  rulesData: SiemRulesList | null;
  rulesLoading: boolean;
  rulesError: string | null;
  onReloadRules: () => void;
  // Explorer filters
  sourceType: string;
  onSourceTypeChange: (v: string) => void;
  severity: string;
  onSeverityChange: (v: string) => void;
  outcome: string;
  onOutcomeChange: (v: string) => void;
  searchQuery: string;
  onSearchQueryChange: (v: string) => void;
  structuredQuery?: string;
  appliedStructuredQuery?: string;
  onStructuredQueryChange?: (v: string) => void;
  onApplyStructuredQuery?: (v: string) => void;
  wafRuleId: string;
  onWafRuleIdChange: (v: string) => void;
  onClearExplorerFilters: () => void;
  selectedEventKey: string | null;
  onSelectEventKey: (key: string) => void;
  // Story promotion
  promotedStories?: Readonly<Record<string, SiemStoryPromoteResult>>;
  promotingStoryId?: string | null;
  onPromoteStory?: (story: SiemAttackStory) => void;
  // IOC filters & actions
  iocTypeFilter: string;
  onIocTypeFilterChange: (v: string) => void;
  iocActiveOnly: boolean;
  onIocActiveOnlyChange: (v: boolean) => void;
  onOpenAddIoc: () => void;
  onCheckIoc: (ioc: SiemIocView) => void;
  onRequestRevokeIoc: (ioc: SiemIocView) => void;
  // Rule actions
  onOpenAddRule: () => void;
  onToggleRuleEnabled: (rule: SiemRuleView) => void;
  onEditExclusions: (rule: SiemRuleView) => void;
  // Workspace toolbar
  onRefreshAll: () => void;
  onCopySummary: () => void;
  actionBusy: boolean;
  actionFeedback: ReactNode;
}

export function SiemWorkspaceView(props: SiemWorkspaceViewProps): ReactNode {
  const { analytics } = useApp();
  const explorerFilterRef = useRef<HTMLSelectElement>(null);
  const iocFilterRef = useRef<HTMLSelectElement>(null);

  const windowId = useId();
  const sourceTypeId = useId();
  const sevId = useId();
  const outcomeId = useId();
  const qId = useId();
  const wafRuleIdInput = useId();
  const iocTypeId = useId();

  const events = props.searchData?.items ?? [];
  const stories = props.storiesData?.stories ?? [];
  const iocs = props.iocsData?.items ?? [];
  const rules = props.rulesData?.items ?? [];
  const totalPartitions = props.stats
    ? props.stats.siem_partition_count + props.stats.edr_partition_count
    : 0;
  const statsStatus: { label: string; tone: Tone } = !props.stats
    ? { label: 'Not run', tone: 'neutral' }
    : hasPositiveDecimal(props.stats.total_events)
      ? { label: 'Ingesting', tone: 'go' }
      : { label: 'No events in window', tone: 'neutral' };

  const activeEvent =
    events.find((e) => `${e.id}:${e.observed_at}` === props.selectedEventKey) ?? events[0] ?? null;
  const activeDnsSignals = activeEvent ? detectDnsAnomalySignals(activeEvent) : null;
  const structuredQuery = props.structuredQuery ?? '';
  const appliedStructuredQuery = props.appliedStructuredQuery ?? '';

  const hasExplorerFilters = !!(
    props.sourceType ||
    props.severity ||
    props.outcome ||
    props.searchQuery.trim() ||
    structuredQuery.trim() ||
    appliedStructuredQuery.trim() ||
    props.wafRuleId.trim()
  );

  return (
    <section
      className="parity-page ph-no-capture"
      aria-label="High-volume partitioned SIEM workspace"
      data-testid="siem-workspace"
    >
      <div className="v2-callout" data-tone="neutral">
        <div className="flex flex-col gap-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="v2-card-title inline-flex items-center gap-1.5">
              <Database size={16} aria-hidden="true" />
              High-Volume Partitioned SIEM
            </h2>
            <StatusPill tone={statsStatus.tone} dot>
              {statsStatus.label}
            </StatusPill>
          </div>
          <span>
            Partition-pruned PostgreSQL SIEM ingestion for OCSF, CEF, Syslog, CloudTrail, WAF,
            Kubernetes audit, DNS query, SCM audit, and eBPF EDR streams with zero-regex correlation
            rules and deterministic IOC matching.
          </span>
        </div>
        <div className="flex min-w-0 max-w-full flex-wrap items-end gap-2">
          <Field label="Window" htmlFor={windowId}>
            <select
              id={windowId}
              className={INPUT}
              value={String(props.windowHours)}
              onChange={(e) => props.onWindowHoursChange(Number(e.target.value) || 24)}
            >
              {SIEM_WINDOW_HOURS.map((w) => (
                <option key={w.hours} value={String(w.hours)}>
                  {w.label}
                </option>
              ))}
            </select>
          </Field>
          <Button
            onClick={props.onRefreshAll}
            busy={
              props.statsLoading ||
              props.searchLoading ||
              props.storiesLoading ||
              props.iocsLoading ||
              props.rulesLoading
            }
          >
            <ArrowClockwise size={16} aria-hidden="true" />
            Refresh
          </Button>
          <Button onClick={props.onCopySummary}>
            <Copy size={16} aria-hidden="true" />
            Copy summary
          </Button>
        </div>
      </div>

      {props.notWired ? (
        <div className="v2-callout" data-tone="warn" role="status">
          <span>
            Partitioned SIEM capabilities are not enabled on this API instance yet. Status remains{' '}
            <strong>Not run</strong> until the SIEM backend is wired.
          </span>
          <StatusPill tone="neutral">Not run</StatusPill>
        </div>
      ) : null}

      {props.actionFeedback}

      <KpiStrip
        label="SIEM ingestion and telemetry totals"
        items={[
          {
            term: 'Events in window',
            value:
              props.statsError && !props.notWired
                ? '-'
                : formatDecimalCount(props.stats?.total_events ?? '0'),
          },
          {
            term: 'Avg EPS',
            value: props.statsError && !props.notWired ? '-' : formatEps(props.stats?.avg_eps ?? 0),
          },
          {
            term: 'Blocked',
            value:
              props.statsError && !props.notWired
                ? '-'
                : formatDecimalCount(props.stats?.blocked_events ?? '0'),
            tone: hasPositiveDecimal(props.stats?.blocked_events ?? '0') ? 'warn' : 'neutral',
          },
          {
            term: 'High/Critical',
            value:
              props.statsError && !props.notWired
                ? '-'
                : formatDecimalCount(props.stats?.high_crit_events ?? '0'),
            tone: hasPositiveDecimal(props.stats?.high_crit_events ?? '0') ? 'stop' : 'neutral',
          },
          {
            term: 'Active DB partitions',
            value:
              props.statsError && !props.notWired
                ? '-'
                : props.stats
                  ? `${totalPartitions} (${props.stats.siem_partition_count} SIEM / ${props.stats.edr_partition_count} EDR)`
                  : '0',
            tone: totalPartitions > 0 ? 'go' : 'neutral',
          },
        ]}
      />

      <div className="parity-segments" role="group" aria-label="SIEM workspace sections">
        <button
          type="button"
          aria-pressed={props.subTab === 'explorer'}
          onClick={() => props.onSubTabChange('explorer')}
        >
          Log explorer ({props.searchData ? props.searchData.total_in_window : events.length})
        </button>
        <button
          type="button"
          aria-pressed={props.subTab === 'rollups'}
          onClick={() => props.onSubTabChange('rollups')}
        >
          Rollups &amp; volume
        </button>
        <button
          type="button"
          aria-pressed={props.subTab === 'stories'}
          onClick={() => props.onSubTabChange('stories')}
        >
          Attack stories ({stories.length})
        </button>
        <button
          type="button"
          aria-pressed={props.subTab === 'iocs'}
          onClick={() => props.onSubTabChange('iocs')}
        >
          IOCs ({iocs.length})
        </button>
        <button
          type="button"
          aria-pressed={props.subTab === 'rules'}
          onClick={() => props.onSubTabChange('rules')}
        >
          Correlation rules ({rules.length})
        </button>
      </div>

      {/* 1. Log Explorer */}
      {props.subTab === 'explorer' ? (
        <div className="parity-split">
          <section className="parity-panel" aria-label="SIEM log explorer">
            <SiemStructuredQueryBar
              queryText={structuredQuery}
              appliedQuery={appliedStructuredQuery}
              onQueryTextChange={(v) => props.onStructuredQueryChange?.(v)}
              onApplyQuery={(v) => props.onApplyStructuredQuery?.(v)}
              clausesApplied={props.searchData?.query_clauses_applied}
              serverQueryErrors={props.searchData?.query_errors}
              busy={props.searchLoading}
            />

            <div className="parity-filters">
              <div className="parity-field">
                <Field label="Source type" htmlFor={sourceTypeId}>
                  <select
                    ref={explorerFilterRef}
                    id={sourceTypeId}
                    className={INPUT}
                    value={props.sourceType}
                    onChange={(e) => props.onSourceTypeChange(e.target.value)}
                  >
                    <option value="">All sources</option>
                    {SIEM_SOURCE_TYPES.map((st) => (
                      <option key={st} value={st}>
                        {siemSourceTypeLabel(st)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Severity" htmlFor={sevId}>
                  <select
                    id={sevId}
                    className={INPUT}
                    value={props.severity}
                    onChange={(e) => props.onSeverityChange(e.target.value)}
                  >
                    <option value="">All severities</option>
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {label(s)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Outcome" htmlFor={outcomeId}>
                  <select
                    id={outcomeId}
                    className={INPUT}
                    value={props.outcome}
                    onChange={(e) => props.onOutcomeChange(e.target.value)}
                  >
                    <option value="">All outcomes</option>
                    {SIEM_OUTCOMES.map((o) => (
                      <option key={o} value={o}>
                        {label(o)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field-wide">
                <Field label="Search query" htmlFor={qId}>
                  <input
                    id={qId}
                    type="search"
                    className={INPUT + ' ph-no-capture'}
                    placeholder="Host, actor, path, or message"
                    maxLength={200}
                    value={props.searchQuery}
                    onChange={(e) => props.onSearchQueryChange(e.target.value)}
                  />
                </Field>
              </div>
              <div className="parity-field">
                <Field label="WAF rule ID" htmlFor={wafRuleIdInput}>
                  <input
                    id={wafRuleIdInput}
                    type="search"
                    className={INPUT + ' ph-no-capture font-mono'}
                    placeholder="e.g. cf-sqli-001"
                    maxLength={200}
                    value={props.wafRuleId}
                    onChange={(e) => props.onWafRuleIdChange(e.target.value)}
                  />
                </Field>
              </div>
              {hasExplorerFilters ? (
                <Button
                  onClick={() => {
                    props.onClearExplorerFilters();
                    explorerFilterRef.current?.focus();
                  }}
                >
                  Clear filters
                </Button>
              ) : null}
            </div>

            <TableFrame label="SIEM normalized log events">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Observed (UTC)
                  </th>
                  <th scope="col" className={TH}>
                    Source
                  </th>
                  <th scope="col" className={TH}>
                    Severity &amp; outcome
                  </th>
                  <th scope="col" className={TH}>
                    Action &amp; target
                  </th>
                  <th scope="col" className={TH}>
                    Actor / IP
                  </th>
                </tr>
              </thead>
              <tbody className="ph-no-capture">
                <TableState
                  columns={5}
                  loading={props.searchLoading && props.searchData === null}
                  error={
                    props.searchError && !props.notWired ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <ErrorNotice
                          code={props.searchError}
                          surface="page"
                          capability="siem.search"
                          analytics={analytics}
                        />
                        <Button onClick={props.onReloadSearch}>Retry</Button>
                      </div>
                    ) : null
                  }
                  empty={!props.searchLoading && events.length === 0}
                  emptyText={
                    hasExplorerFilters
                      ? 'No SIEM events match these filters in the selected window.'
                      : 'No SIEM events ingested in this window yet. Stream OCSF, CEF, Syslog, CloudTrail, WAF, or K8s audit logs to /v1/siem/ingest.'
                  }
                />
                {events.map((ev) => {
                  const rowKey = `${ev.id}:${ev.observed_at}`;
                  const dnsSignals = detectDnsAnomalySignals(ev);
                  return (
                    <tr
                      key={rowKey}
                      className="parity-row-clickable"
                      tabIndex={0}
                      aria-selected={
                        activeEvent !== null &&
                        `${activeEvent.id}:${activeEvent.observed_at}` === rowKey
                      }
                      onClick={() => props.onSelectEventKey(rowKey)}
                      onKeyDown={(e) =>
                        onSelectableRowKeyDown(e, () => props.onSelectEventKey(rowKey))
                      }
                    >
                      <DataCell
                        label="Observed (UTC)"
                        className={TD + ' whitespace-nowrap font-mono text-xs'}
                      >
                        {formatTime(ev.observed_at)}
                      </DataCell>
                      <DataCell label="Source" className={TD}>
                        <div className="flex flex-col items-start gap-1">
                          <StatusPill>{siemSourceTypeLabel(ev.source_type)}</StatusPill>
                          <span className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                            <Text value={ev.source_name} />
                          </span>
                        </div>
                      </DataCell>
                      <DataCell label="Severity and outcome" className={TD}>
                        <div className="flex flex-col items-start gap-1">
                          <Mark value={ev.severity} />
                          <StatusPill tone={siemOutcomeTone(ev.outcome)} dot>
                            {label(ev.outcome)}
                          </StatusPill>
                        </div>
                      </DataCell>
                      <DataCell label="Action and target" className={TD}>
                        <div className="font-mono text-xs font-medium text-ink [overflow-wrap:anywhere]">
                          {ev.category} / {ev.action}
                        </div>
                        {ev.http_path ? (
                          <div className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                            {ev.http_method ? ev.http_method + ' ' : ''}
                            <Text value={ev.http_path} />
                            {ev.http_status !== null ? ' (' + String(ev.http_status) + ')' : ''}
                          </div>
                        ) : ev.target ? (
                          <div className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                            <Text value={ev.target} />
                          </div>
                        ) : null}
                        {ev.waf_rule_id ? (
                          <div className="mt-0.5 font-mono text-xs text-muted [overflow-wrap:anywhere]">
                            WAF rule: <Text value={ev.waf_rule_id} />
                            {ev.waf_action ? ' [' + ev.waf_action + ']' : ''}
                          </div>
                        ) : null}
                        {dnsSignals.tunnelingSuspect || dnsSignals.dgaSuspect ? (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {dnsSignals.tunnelingSuspect ? (
                              <StatusPill tone="stop" dot>
                                Entropy/DNS tunneling
                                {dnsSignals.shannonEntropy !== null
                                  ? ` (${dnsSignals.shannonEntropy.toFixed(2)})`
                                  : ''}
                              </StatusPill>
                            ) : null}
                            {dnsSignals.dgaSuspect ? (
                              <StatusPill tone="warn" dot>
                                DGA suspect
                              </StatusPill>
                            ) : null}
                          </div>
                        ) : null}
                      </DataCell>
                      <DataCell label="Actor or IP" className={TD + ' font-mono text-xs'}>
                        {ev.actor ? (
                          <div className="text-ink [overflow-wrap:anywhere]">
                            <Text value={ev.actor} />
                          </div>
                        ) : null}
                        {ev.src_ip ? (
                          <div className="text-muted">
                            {ev.src_ip}
                            {ev.src_country ? ' (' + ev.src_country + ')' : ''}
                          </div>
                        ) : null}
                        {ev.host ? (
                          <div className="text-muted [overflow-wrap:anywhere]">
                            host: <Text value={ev.host} />
                          </div>
                        ) : null}
                      </DataCell>
                    </tr>
                  );
                })}
              </tbody>
            </TableFrame>
          </section>

          <aside className="parity-panel" aria-label="Selected SIEM event details">
            <h3 className="text-base font-semibold">Event details</h3>
            {!activeEvent ? (
              <p className="text-sm text-muted">
                Select a log event row to inspect untrusted HTTP fields, user agent, indicators,
                MITRE tags, and raw attributes.
              </p>
            ) : (
              <div className="flex flex-col gap-3 ph-no-capture">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusPill>{siemSourceTypeLabel(activeEvent.source_type)}</StatusPill>
                  <Mark value={activeEvent.severity} />
                  <StatusPill tone={siemOutcomeTone(activeEvent.outcome)} dot>
                    {label(activeEvent.outcome)}
                  </StatusPill>
                  {activeDnsSignals?.tunnelingSuspect ? (
                    <StatusPill tone="stop" dot>
                      Entropy/DNS tunneling
                      {activeDnsSignals.shannonEntropy !== null
                        ? ` (${activeDnsSignals.shannonEntropy.toFixed(2)})`
                        : ''}
                    </StatusPill>
                  ) : null}
                  {activeDnsSignals?.dgaSuspect ? (
                    <StatusPill tone="warn" dot>
                      DGA suspect
                    </StatusPill>
                  ) : null}
                </div>

                <dl className="grid gap-1.5 text-xs">
                  <div>
                    <dt className="text-muted">Source name</dt>
                    <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                      <Text value={activeEvent.source_name} />
                    </dd>
                  </div>
                  <div>
                    <dt className="text-muted">Observed (UTC)</dt>
                    <dd className="font-mono text-ink">{formatTime(activeEvent.observed_at)}</dd>
                  </div>
                  {activeEvent.host ? (
                    <div>
                      <dt className="text-muted">Host</dt>
                      <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                        <Text value={activeEvent.host} />
                      </dd>
                    </div>
                  ) : null}
                  {activeEvent.actor ? (
                    <div>
                      <dt className="text-muted">Actor</dt>
                      <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                        <Text value={activeEvent.actor} />
                      </dd>
                    </div>
                  ) : null}
                  {activeEvent.target ? (
                    <div>
                      <dt className="text-muted">Target</dt>
                      <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                        <Text value={activeEvent.target} />
                      </dd>
                    </div>
                  ) : null}
                  {activeEvent.http_path ? (
                    <div>
                      <dt className="text-muted">HTTP request</dt>
                      <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                        {activeEvent.http_method ? activeEvent.http_method + ' ' : ''}
                        <Text value={activeEvent.http_path} />
                        {activeEvent.http_status !== null
                          ? ' | HTTP ' + String(activeEvent.http_status)
                          : ''}
                      </dd>
                    </div>
                  ) : null}
                  {activeEvent.user_agent ? (
                    <div>
                      <dt className="text-muted">User-Agent</dt>
                      <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                        <Text value={activeEvent.user_agent} />
                      </dd>
                    </div>
                  ) : null}
                  {activeEvent.message ? (
                    <div>
                      <dt className="text-muted">Message</dt>
                      <dd className="text-ink [overflow-wrap:anywhere]">
                        <Text value={activeEvent.message} />
                      </dd>
                    </div>
                  ) : null}
                </dl>

                {activeEvent.tags.length > 0 || activeEvent.mitre_techniques.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {activeEvent.tags.map((tag) => (
                      <StatusPill key={'tag-' + tag}>{tag}</StatusPill>
                    ))}
                    {activeEvent.mitre_techniques.map((tech) => (
                      <StatusPill key={'mitre-' + tech} tone="signal">
                        {tech}
                      </StatusPill>
                    ))}
                  </div>
                ) : null}

                {activeEvent.indicators ? (
                  <details>
                    <summary className="cursor-pointer text-xs font-medium text-ink">
                      Extracted indicators
                    </summary>
                    <pre className="parity-pre mt-2 ph-no-capture" tabIndex={0}>
                      <Text
                        value={{
                          untrusted: true,
                          text: prettyJson(activeEvent.indicators.text),
                        }}
                      />
                    </pre>
                  </details>
                ) : null}

                {activeEvent.attrs ? (
                  <details>
                    <summary className="cursor-pointer text-xs font-medium text-ink">
                      Normalized attributes (JSON)
                    </summary>
                    <pre className="parity-pre mt-2 ph-no-capture" tabIndex={0}>
                      <Text
                        value={{
                          untrusted: true,
                          text: prettyJson(activeEvent.attrs.text),
                        }}
                      />
                    </pre>
                  </details>
                ) : null}
              </div>
            )}
          </aside>
        </div>
      ) : null}

      {/* 2. Rollups & Volume */}
      {props.subTab === 'rollups' ? (
        <div className="flex flex-col gap-4">
          <section className="parity-panel" aria-label="SIEM volume by source">
            <div className="parity-panel-head">
              <h3 className="inline-flex items-center gap-1.5 text-base font-semibold">
                <ChartBar size={16} aria-hidden="true" />
                Volume by source ({props.windowHours}h)
              </h3>
              <span className="font-mono text-xs text-muted">
                Aggregated from siem_rollups_hourly
              </span>
            </div>
            <TableFrame label="SIEM volume breakdown by source">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Source type
                  </th>
                  <th scope="col" className={TH}>
                    Source name
                  </th>
                  <th scope="col" className={TH}>
                    Events
                  </th>
                  <th scope="col" className={TH}>
                    Blocked
                  </th>
                  <th scope="col" className={TH}>
                    High/Critical
                  </th>
                </tr>
              </thead>
              <tbody className="ph-no-capture">
                <TableState
                  columns={5}
                  loading={props.statsLoading && props.stats === null}
                  error={
                    props.statsError && !props.notWired ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <ErrorNotice
                          code={props.statsError}
                          surface="page"
                          capability="siem.stats"
                          analytics={analytics}
                        />
                        <Button onClick={props.onReloadStats}>Retry</Button>
                      </div>
                    ) : null
                  }
                  empty={!props.statsLoading && (props.stats?.by_source.length ?? 0) === 0}
                  emptyText="No hourly source rollups recorded in this window yet."
                />
                {(props.stats?.by_source ?? []).map((row, idx) => (
                  <tr key={`${row.source_type}-${row.source_name.text}-${idx}`}>
                    <DataCell label="Source type" className={TD}>
                      <StatusPill>{siemSourceTypeLabel(row.source_type)}</StatusPill>
                    </DataCell>
                    <DataCell label="Source name" className={TD + ' font-mono text-xs text-ink'}>
                      <Text value={row.source_name} />
                    </DataCell>
                    <DataCell label="Events" className={TD + ' font-mono text-xs'}>
                      {formatDecimalCount(row.event_count)}
                    </DataCell>
                    <DataCell label="Blocked" className={TD + ' font-mono text-xs'}>
                      {formatDecimalCount(row.blocked_count)}
                    </DataCell>
                    <DataCell label="High/Critical" className={TD + ' font-mono text-xs'}>
                      {formatDecimalCount(row.high_crit_count)}
                    </DataCell>
                  </tr>
                ))}
              </tbody>
            </TableFrame>
          </section>

          <section className="parity-panel" aria-label="SIEM hourly rollup table">
            <h3 className="text-base font-semibold">Hourly ingestion rollups (UTC)</h3>
            <SiemHourlyVolumeChart
              hourly={props.stats?.hourly ?? []}
              windowHours={props.windowHours}
            />
            <TableFrame label="SIEM hourly volume summary">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Hour bucket (UTC)
                  </th>
                  <th scope="col" className={TH}>
                    Total events
                  </th>
                  <th scope="col" className={TH}>
                    Errors
                  </th>
                  <th scope="col" className={TH}>
                    Blocked
                  </th>
                  <th scope="col" className={TH}>
                    High/Critical
                  </th>
                </tr>
              </thead>
              <tbody className="ph-no-capture">
                <TableState
                  columns={5}
                  loading={props.statsLoading && props.stats === null}
                  error={null}
                  empty={!props.statsLoading && (props.stats?.hourly.length ?? 0) === 0}
                  emptyText="No hourly buckets available for this time window."
                />
                {(props.stats?.hourly ?? []).map((bucket) => (
                  <tr key={bucket.bucket_start}>
                    <DataCell
                      label="Hour bucket (UTC)"
                      className={TD + ' whitespace-nowrap font-mono text-xs'}
                    >
                      {formatTime(bucket.bucket_start)}
                    </DataCell>
                    <DataCell label="Total events" className={TD + ' font-mono text-xs'}>
                      {formatDecimalCount(bucket.event_count)}
                    </DataCell>
                    <DataCell label="Errors" className={TD + ' font-mono text-xs'}>
                      {formatDecimalCount(bucket.error_count)}
                    </DataCell>
                    <DataCell label="Blocked" className={TD + ' font-mono text-xs'}>
                      {formatDecimalCount(bucket.blocked_count)}
                    </DataCell>
                    <DataCell label="High/Critical" className={TD + ' font-mono text-xs'}>
                      {formatDecimalCount(bucket.high_crit_count)}
                    </DataCell>
                  </tr>
                ))}
              </tbody>
            </TableFrame>
          </section>
        </div>
      ) : null}

      {/* 3. Attack Stories */}
      {props.subTab === 'stories' ? (
        <section className="parity-panel" aria-label="Cross-layer correlated attack stories">
          <div className="parity-panel-head">
            <h3 className="inline-flex items-center gap-1.5 text-base font-semibold">
              <Graph size={16} aria-hidden="true" />
              Correlated kill-chain attack stories
            </h3>
            <span className="font-mono text-xs text-muted">
              Fusing SIEM + eBPF EDR + Behavioral ML + Findings
            </span>
          </div>

          {props.storiesError && !props.notWired ? (
            <div className="flex flex-wrap items-center gap-2">
              <ErrorNotice
                code={props.storiesError}
                surface="page"
                capability="siem.attack_stories"
                analytics={analytics}
              />
              <Button onClick={props.onReloadStories}>Retry</Button>
            </div>
          ) : props.storiesLoading && props.storiesData === null ? (
            <p role="status" className="text-sm text-muted">
              Loading correlated attack stories...
            </p>
          ) : stories.length === 0 ? (
            <p className="text-sm text-muted">
              No cross-layer attack stories correlated in this window. Stories appear automatically
              when shared hosts, IPs, actors, or containers trigger signals across SIEM, eBPF EDR,
              Behavioral ML, or open findings.
            </p>
          ) : (
            <div className="flex flex-col gap-4">
              {stories.map((story) => {
                const promoted = props.promotedStories?.[story.story_id] ?? null;
                const isPromoting = props.actionBusy && props.promotingStoryId === story.story_id;
                return (
                  <article
                    key={story.story_id}
                    className="v2-card ph-no-capture"
                    aria-label="Correlated attack story"
                  >
                    <div className="v2-card-head">
                      <div className="flex flex-wrap items-center gap-2">
                        <Mark value={story.severity} />
                        <StatusPill tone="signal">
                          {Math.round(story.confidence * 100)}% confidence
                        </StatusPill>
                        {story.layers.map((layer) => (
                          <StatusPill key={story.story_id + '-' + layer}>
                            {siemLayerLabel(layer)}
                          </StatusPill>
                        ))}
                      </div>
                      <span className="min-w-0 max-w-full break-all font-mono text-xs text-muted">
                        {story.story_id}
                      </span>
                    </div>

                    <h4 className="v2-card-title">
                      <Text value={story.title} />
                    </h4>
                    <p className="v2-card-body">
                      <Text value={story.summary} />
                    </p>

                    <AttackStoryKillChainStepper story={story} />

                    {story.shared_entities.length > 0 ? (
                      <div className="flex flex-wrap items-center gap-1.5 text-xs">
                        <span className="tag-type text-muted">Shared entities:</span>
                        {story.shared_entities.map((ent, idx) => (
                          <span
                            key={story.story_id + '-ent-' + idx}
                            className="rounded border border-line bg-page px-1.5 py-0.5 font-mono text-xs text-ink [overflow-wrap:anywhere]"
                          >
                            <Text value={ent} />
                          </span>
                        ))}
                      </div>
                    ) : null}

                    {story.mitre_techniques.length > 0 ? (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="tag-type text-muted">MITRE ATT&amp;CK:</span>
                        {story.mitre_techniques.map((tech) => (
                          <StatusPill key={story.story_id + '-mitre-' + tech} tone="warn">
                            {tech}
                          </StatusPill>
                        ))}
                      </div>
                    ) : null}

                    {promoted ? (
                      <div
                        className="v2-callout ph-no-capture"
                        data-tone="go"
                        role="status"
                        data-testid="siem-story-promoted-banner"
                      >
                        <div className="flex min-w-0 flex-col gap-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <StatusPill tone="go" dot>
                              Promoted to case
                            </StatusPill>
                            <span className="font-medium text-ink [overflow-wrap:anywhere]">
                              <Text value={promoted.title} />
                            </span>
                          </div>
                          <span className="font-mono text-xs text-muted">
                            Linked {promoted.linked_edr_count} EDR{' '}
                            {promoted.linked_edr_count === 1 ? 'detection' : 'detections'} and{' '}
                            {promoted.linked_insight_count} behavioral{' '}
                            {promoted.linked_insight_count === 1 ? 'insight' : 'insights'}.
                          </span>
                        </div>
                        <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">
                          <Link
                            to={'/cases/' + promoted.case_id}
                            className="inline-flex items-center gap-1 font-medium text-accent hover:underline"
                          >
                            Open case {promoted.case_id.slice(0, 8)}
                            <ArrowSquareOut size={14} aria-hidden="true" />
                          </Link>
                        </div>
                      </div>
                    ) : props.canTriage ? (
                      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-2.5">
                        <span className="text-xs text-muted">
                          Create an incident case from this correlated kill chain and attach active
                          EDR detections and behavioral insights.
                        </span>
                        <Button
                          busy={isPromoting}
                          busyLabel="Promoting..."
                          disabled={props.actionBusy && !isPromoting}
                          onClick={() => props.onPromoteStory?.(story)}
                        >
                          Promote story to case
                        </Button>
                      </div>
                    ) : (
                      <p className="border-t border-line pt-2 text-xs text-muted">
                        Read-only access. Signed-in triage operators can promote attack stories to
                        cases.
                      </p>
                    )}

                    {story.timeline.length > 0 ? (
                      <div>
                        <p className="tag-type mb-1 text-muted">
                          Chronological timeline ({story.timeline.length})
                        </p>
                        <ol className="attack-diagram" aria-label="Attack story timeline">
                          {story.timeline.map((step, idx) => {
                            const role =
                              idx === 0
                                ? 'entry'
                                : idx === story.timeline.length - 1
                                  ? 'target'
                                  : 'hop';
                            return (
                              <li key={story.story_id + '-step-' + idx} className="attack-step">
                                {idx > 0 ? (
                                  <div className="attack-via">
                                    <span>{siemLayerLabel(step.layer)}</span>
                                  </div>
                                ) : null}
                                <div className="attack-node" data-role={role}>
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <span className="attack-node-kind">
                                      {siemLayerLabel(step.layer)} | {formatTime(step.at)}
                                    </span>
                                    <Mark value={step.severity} />
                                  </div>
                                  <span className="attack-node-label">
                                    <Text value={step.title} />
                                  </span>
                                </div>
                              </li>
                            );
                          })}
                        </ol>
                      </div>
                    ) : null}

                    <div className="grid gap-3 md:grid-cols-2">
                      <div className="v2-callout" data-tone="warn">
                        <div className="flex flex-col gap-1">
                          <span className="tag-type text-ink">
                            Temporary mitigation (not a fix)
                          </span>
                          <span>{story.temporary_mitigation_guidance}</span>
                        </div>
                      </div>
                      <div className="v2-callout" data-tone="go">
                        <div className="flex flex-col gap-1">
                          <span className="tag-type text-ink">Root-cause remediation guidance</span>
                          <span>{story.root_cause_remediation_guidance}</span>
                        </div>
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </section>
      ) : null}

      {/* 4. Threat-Intel IOCs */}
      {props.subTab === 'iocs' ? (
        <section className="parity-panel" aria-label="Deterministic threat-intel IOCs">
          <div className="parity-panel-head">
            <h3 className="inline-flex items-center gap-1.5 text-base font-semibold">
              <ShieldCheck size={16} aria-hidden="true" />
              Threat-intel IOCs
            </h3>
            {props.canTriage ? (
              <Button onClick={props.onOpenAddIoc}>
                <Plus size={16} aria-hidden="true" />
                Add IOC
              </Button>
            ) : (
              <span className="text-xs text-muted">
                Read-only access. Triage operators can add or revoke IOCs.
              </span>
            )}
          </div>

          <div className="parity-filters">
            <div className="parity-field">
              <Field label="IOC type" htmlFor={iocTypeId}>
                <select
                  ref={iocFilterRef}
                  id={iocTypeId}
                  className={INPUT}
                  value={props.iocTypeFilter}
                  onChange={(e) => props.onIocTypeFilterChange(e.target.value)}
                >
                  <option value="">All types</option>
                  {SIEM_IOC_TYPES.map((t) => (
                    <option key={t} value={t}>
                      {siemIocTypeLabel(t)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={props.iocActiveOnly}
                onChange={(e) => props.onIocActiveOnlyChange(e.target.checked)}
              />
              <span>Active IOCs only</span>
            </label>
          </div>

          <TableFrame label="SIEM threat-intel IOCs">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Type
                </th>
                <th scope="col" className={TH}>
                  Indicator value
                </th>
                <th scope="col" className={TH}>
                  Severity &amp; confidence
                </th>
                <th scope="col" className={TH}>
                  Source &amp; notes
                </th>
                <th scope="col" className={TH}>
                  Status
                </th>
                <th scope="col" className={TH}>
                  Action
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={6}
                loading={props.iocsLoading && props.iocsData === null}
                error={
                  props.iocsError && !props.notWired ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <ErrorNotice
                        code={props.iocsError}
                        surface="page"
                        capability="siem.iocs_list"
                        analytics={analytics}
                      />
                      <Button onClick={props.onReloadIocs}>Retry</Button>
                    </div>
                  ) : null
                }
                empty={!props.iocsLoading && iocs.length === 0}
                emptyText="No threat-intel IOCs match these filters."
              />
              {iocs.map((ioc) => (
                <tr key={ioc.id}>
                  <DataCell label="Type" className={TD}>
                    <StatusPill>{siemIocTypeLabel(ioc.ioc_type)}</StatusPill>
                  </DataCell>
                  <DataCell
                    label="Indicator value"
                    className={TD + ' font-mono text-xs text-ink [overflow-wrap:anywhere]'}
                  >
                    <Text value={ioc.ioc_value} />
                    {ioc.tags.length > 0 ? (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {ioc.tags.map((tag) => (
                          <span
                            key={ioc.id + '-' + tag}
                            className="rounded border border-line bg-page px-1 py-0.5 text-xs text-muted"
                          >
                            {tag}
                          </span>
                        ))}
                      </div>
                    ) : null}
                  </DataCell>
                  <DataCell label="Severity and confidence" className={TD}>
                    <div className="flex flex-col items-start gap-1">
                      <Mark value={ioc.severity} />
                      <span className="font-mono text-xs text-muted">
                        {ioc.confidence}% confidence
                      </span>
                    </div>
                  </DataCell>
                  <DataCell label="Source and notes" className={TD + ' text-xs'}>
                    <div className="font-mono text-ink [overflow-wrap:anywhere]">
                      <Text value={ioc.source} />
                    </div>
                    {ioc.description ? (
                      <div className="mt-0.5 text-muted [overflow-wrap:anywhere]">
                        <Text value={ioc.description} />
                      </div>
                    ) : null}
                    {ioc.expires_at ? (
                      <div className="mt-0.5 font-mono text-muted">
                        Expires {formatTime(ioc.expires_at)}
                      </div>
                    ) : null}
                  </DataCell>
                  <DataCell label="Status" className={TD}>
                    <StatusPill tone={ioc.active ? 'go' : 'neutral'} dot>
                      {ioc.active ? 'Active' : 'Revoked'}
                    </StatusPill>
                  </DataCell>
                  <DataCell label="Action" className={TD}>
                    <div className="flex w-max gap-2">
                      <Button onClick={() => props.onCheckIoc(ioc)}>
                        <MagnifyingGlass size={14} aria-hidden="true" />
                        Check activity
                      </Button>
                      {props.canTriage && ioc.active ? (
                        <Button
                          variant="danger"
                          busy={props.actionBusy}
                          onClick={() => props.onRequestRevokeIoc(ioc)}
                        >
                          <Trash size={14} aria-hidden="true" />
                          Revoke IOC
                        </Button>
                      ) : null}
                    </div>
                  </DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>
        </section>
      ) : null}

      {/* 5. Correlation Rules */}
      {props.subTab === 'rules' ? (
        <section className="parity-panel" aria-label="SIEM zero-regex correlation rules">
          <div className="parity-panel-head">
            <h3 className="inline-flex items-center gap-1.5 text-base font-semibold">
              <SlidersHorizontal size={16} aria-hidden="true" />
              Correlation rules (Sigma-style, zero-regex)
            </h3>
            {props.isAdmin ? (
              <Button onClick={props.onOpenAddRule}>
                <Plus size={16} aria-hidden="true" />
                Save correlation rule
              </Button>
            ) : (
              <span className="text-xs text-muted">
                Administrators manage custom SIEM correlation rules.
              </span>
            )}
          </div>

          <TableFrame label="SIEM correlation rules">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Rule
                </th>
                <th scope="col" className={TH}>
                  Severity
                </th>
                <th scope="col" className={TH}>
                  MITRE
                </th>
                <th scope="col" className={TH}>
                  Hits (24h)
                </th>
                <th scope="col" className={TH}>
                  Status
                </th>
                {props.isAdmin ? (
                  <th scope="col" className={TH}>
                    Action
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={props.isAdmin ? 6 : 5}
                loading={props.rulesLoading && props.rulesData === null}
                error={
                  props.rulesError && !props.notWired ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <ErrorNotice
                        code={props.rulesError}
                        surface="page"
                        capability="siem.rules_list"
                        analytics={analytics}
                      />
                      <Button onClick={props.onReloadRules}>Retry</Button>
                    </div>
                  ) : null
                }
                empty={!props.rulesLoading && rules.length === 0}
                emptyText="No SIEM correlation rules loaded yet."
              />
              {rules.map((rule) => (
                <tr key={rule.rule_key}>
                  <DataCell label="Rule" className={TD}>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-medium text-ink [overflow-wrap:anywhere]">
                        <Text value={rule.title} />
                      </span>
                      <StatusPill>{rule.builtin ? 'Built-in' : 'Custom'}</StatusPill>
                    </div>
                    <div className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                      {rule.rule_key}
                    </div>
                    <div className="mt-0.5 text-xs text-muted [overflow-wrap:anywhere]">
                      <Text value={rule.description} />
                    </div>
                  </DataCell>
                  <DataCell label="Severity" className={TD}>
                    <Mark value={rule.severity} />
                  </DataCell>
                  <DataCell label="MITRE" className={TD}>
                    {rule.mitre_techniques.length === 0 ? (
                      <span className="text-xs text-muted">None</span>
                    ) : (
                      <div className="flex flex-wrap gap-1">
                        {rule.mitre_techniques.map((tech) => (
                          <StatusPill key={rule.rule_key + '-' + tech} tone="signal">
                            {tech}
                          </StatusPill>
                        ))}
                      </div>
                    )}
                  </DataCell>
                  <DataCell label="Hits (24h)" className={TD + ' font-mono text-xs'}>
                    <div>{rule.hits_24h}</div>
                    {rule.last_run_at ? (
                      <div className="text-muted">Ran {formatTime(rule.last_run_at)}</div>
                    ) : null}
                  </DataCell>
                  <DataCell label="Status" className={TD}>
                    <StatusPill tone={rule.enabled ? 'go' : 'neutral'} dot>
                      {rule.enabled ? 'Enabled' : 'Paused'}
                    </StatusPill>
                  </DataCell>
                  {props.isAdmin ? (
                    <DataCell label="Action" className={TD}>
                      <div className="flex flex-wrap gap-2">
                        <Button
                          busy={props.actionBusy || props.rulesLoading}
                          onClick={() => props.onToggleRuleEnabled(rule)}
                        >
                          {rule.enabled ? 'Pause' : 'Enable'}
                        </Button>
                        {ruleExclusionLines(rule.definition.text) === null ? null : (
                          <Button
                            busy={props.actionBusy || props.rulesLoading}
                            onClick={() => props.onEditExclusions(rule)}
                          >
                            Exclusions
                          </Button>
                        )}
                      </div>
                    </DataCell>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </TableFrame>
        </section>
      ) : null}
    </section>
  );
}

// ---------------------------------------------------------------------------
// Connected Workspace Container
// ---------------------------------------------------------------------------

export function SiemWorkspace(): ReactNode {
  const { api, account } = useApp();
  const canTriage = canTriageSiemRole(account.role);
  const isAdmin = isAdminSiemRole(account.role);

  const [subTab, setSubTab] = useState<SiemSubTab>('explorer');
  const [windowHours, setWindowHours] = useState(24);
  const [anchorMs, setAnchorMs] = useState(() => Date.now());

  // Log explorer filters
  const [sourceType, setSourceType] = useState('');
  const [severity, setSeverity] = useState('');
  const [outcome, setOutcome] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [structuredQuery, setStructuredQuery] = useState('');
  const [appliedStructuredQuery, setAppliedStructuredQuery] = useState('');
  const [wafRuleId, setWafRuleId] = useState('');
  const [selectedEventKey, setSelectedEventKey] = useState<string | null>(null);

  // Story promotion state scoped by account ID so role/account changes never leak state
  const [promotedByAccount, setPromotedByAccount] = useState<
    Record<string, Record<string, SiemStoryPromoteResult>>
  >({});
  const [promotingStoryId, setPromotingStoryId] = useState<string | null>(null);
  const promotedStories = promotedByAccount[account.id] ?? {};

  // IOC filters & dialogs
  const [iocTypeFilter, setIocTypeFilter] = useState('');
  const [iocActiveOnly, setIocActiveOnly] = useState(true);
  const [addIocOpen, setAddIocOpen] = useState(false);
  const [revokingIoc, setRevokingIoc] = useState<SiemIocView | null>(null);
  const [checkingIoc, setCheckingIoc] = useState<SiemIocView | null>(null);

  const [newIocType, setNewIocType] = useState<SiemIocType>('ip');
  const [newIocValue, setNewIocValue] = useState('');
  const [newIocSeverity, setNewIocSeverity] = useState<Severity>('high');
  const [newIocConfidence, setNewIocConfidence] = useState('85');
  const [newIocSource, setNewIocSource] = useState('soc-analyst');
  const [newIocDescription, setNewIocDescription] = useState('');
  const [newIocTags, setNewIocTags] = useState('');
  const [newIocExpires, setNewIocExpires] = useState('');
  const [iocFormError, setIocFormError] = useState<string | null>(null);

  // Rule dialog
  const [addRuleOpen, setAddRuleOpen] = useState(false);
  const [ruleKey, setRuleKey] = useState('');
  const [ruleTitle, setRuleTitle] = useState('');
  const [ruleDesc, setRuleDesc] = useState('');
  const [ruleSeverity, setRuleSeverity] = useState<Severity>('high');
  const [ruleMode, setRuleMode] = useState<'single' | 'threshold'>('threshold');
  const [ruleField, setRuleField] = useState<SiemRuleBaseField>('outcome');
  const [ruleOp, setRuleOp] = useState<SiemRuleOperator>('equals');
  const [ruleVal, setRuleVal] = useState('blocked');
  const [ruleGroupBy, setRuleGroupBy] = useState<SiemRuleBaseField>('src_ip');
  const [ruleWindowSec, setRuleWindowSec] = useState('300');
  const [ruleThreshold, setRuleThreshold] = useState('10');
  const [ruleMitre, setRuleMitre] = useState('T1190');
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [ruleFormError, setRuleFormError] = useState<string | null>(null);

  const [excludingRule, setExcludingRule] = useState<SiemRuleView | null>(null);
  const [exclusionLines, setExclusionLines] = useState('');
  const [exclusionError, setExclusionError] = useState<string | null>(null);

  const action = useAction();
  const iocAction = useAction();
  const ruleAction = useAction();
  const exclusionAction = useAction();

  // Form field IDs
  const exclusionLinesId = useId();
  const iocTypeFieldId = useId();
  const iocValFieldId = useId();
  const iocSevFieldId = useId();
  const iocConfFieldId = useId();
  const iocSrcFieldId = useId();
  const iocDescFieldId = useId();
  const iocTagsFieldId = useId();
  const iocExpFieldId = useId();

  const ruleKeyId = useId();
  const ruleTitleId = useId();
  const ruleDescId = useId();
  const ruleSevId = useId();
  const ruleModeId = useId();
  const ruleFieldId = useId();
  const ruleOpId = useId();
  const ruleValId = useId();
  const ruleGroupId = useId();
  const ruleWinId = useId();
  const ruleThreshId = useId();
  const ruleMitreId = useId();

  const searchInput = useMemo(() => {
    const since = new Date(anchorMs - windowHours * 3_600_000).toISOString();
    const req: Record<string, unknown> = { since, limit: 100 };
    if (sourceType) req.source_type = sourceType;
    if (severity) req.severity = severity;
    if (outcome) req.outcome = outcome;
    if (searchQuery.trim()) req.q = searchQuery.trim();
    if (appliedStructuredQuery.trim()) req.query = appliedStructuredQuery.trim();
    if (wafRuleId.trim()) req.waf_rule_id = wafRuleId.trim();
    return req;
  }, [
    windowHours,
    sourceType,
    severity,
    outcome,
    searchQuery,
    appliedStructuredQuery,
    wafRuleId,
    anchorMs,
  ]);

  const iocsInput = useMemo(() => {
    const req: Record<string, unknown> = { active_only: iocActiveOnly, limit: 100 };
    if (iocTypeFilter) req.ioc_type = iocTypeFilter;
    return req;
  }, [iocTypeFilter, iocActiveOnly]);

  const statsLoad = useLoad(
    () => api.call('siem.stats', { hours: windowHours }, siemStatsSchema),
    `${account.id}:siem-stats:${windowHours}:${anchorMs}`
  );

  const searchLoad = useLoad(
    () => api.call('siem.search', searchInput, siemSearchSchema),
    `${account.id}:siem-search:${JSON.stringify(searchInput)}`,
    { enabled: subTab === 'explorer' }
  );

  const storiesLoad = useLoad(
    () =>
      api.call(
        'siem.attack_stories',
        { hours: Math.min(windowHours, 168), limit: 15 },
        siemAttackStoriesSchema
      ),
    `${account.id}:siem-stories:${windowHours}:${anchorMs}`,
    { enabled: subTab === 'stories' }
  );

  const iocsLoad = useLoad(
    () => api.call('siem.iocs_list', iocsInput, siemIocsListSchema),
    `${account.id}:siem-iocs:${JSON.stringify(iocsInput)}:${anchorMs}`,
    { enabled: subTab === 'iocs' }
  );

  const rulesLoad = useLoad(
    () => api.call('siem.rules_list', {}, siemRulesListSchema),
    `${account.id}:siem-rules:${anchorMs}`,
    { enabled: subTab === 'rules' }
  );

  const notWired =
    isCapabilityNotWired(statsLoad.error) &&
    (subTab !== 'explorer' || isCapabilityNotWired(searchLoad.error));

  function refreshAll(): void {
    setAnchorMs(Date.now());
    statsLoad.reload();
    if (subTab === 'explorer') searchLoad.reload();
    if (subTab === 'stories') storiesLoad.reload();
    if (subTab === 'iocs') iocsLoad.reload();
    if (subTab === 'rules') rulesLoad.reload();
  }

  function promoteStory(story: SiemAttackStory): void {
    const pivotKey = storyPivotKey(story);
    const activeAccountId = account.id;
    setPromotingStoryId(story.story_id);
    action.run(async () => {
      try {
        const res = await api.call(
          'siem.story_promote',
          {
            pivot_key: pivotKey,
            hours: Math.min(windowHours, 168),
          },
          siemStoryPromoteResultSchema
        );
        setPromotedByAccount((prev) => ({
          ...prev,
          [activeAccountId]: {
            ...(prev[activeAccountId] ?? {}),
            [story.story_id]: res,
          },
        }));
        storiesLoad.reload();
        return `Promoted attack story to case ${res.case_id.slice(0, 8)} (${res.linked_edr_count} EDR, ${res.linked_insight_count} behavioral linked).`;
      } finally {
        setPromotingStoryId(null);
      }
    });
  }

  function copySummary(): void {
    const md = buildSiemSummaryMarkdown(statsLoad.data, storiesLoad.data);
    void copyTextSafely(md).then((outcomeResult) => {
      if (outcomeResult === 'copied' || outcomeResult === 'fallback') {
        action.announce('Copied SIEM summary as Markdown.');
      } else {
        action.announce('Clipboard unavailable in this browser.');
      }
    });
  }

  function saveIoc(event: FormEvent): void {
    event.preventDefault();
    if (iocAction.busy) return;
    const confidence = Number(newIocConfidence);
    const validationError = validateIocInput({
      iocType: newIocType,
      iocValue: newIocValue,
      confidence,
      source: newIocSource,
    });
    if (validationError) {
      setIocFormError(validationError);
      return;
    }
    const expiresIso = newIocExpires ? isoFromLocal(newIocExpires) : null;
    if (newIocExpires && !expiresIso) {
      setIocFormError('Enter a valid expiration date and time.');
      return;
    }
    const tags = newIocTags
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean)
      .slice(0, 16);
    setIocFormError(null);

    iocAction.run(async () => {
      await api.call(
        'siem.ioc_upsert',
        {
          ioc_type: newIocType,
          ioc_value: newIocValue.trim(),
          severity: newIocSeverity,
          confidence,
          source: newIocSource.trim(),
          ...(newIocDescription.trim() ? { description: newIocDescription.trim() } : {}),
          ...(tags.length > 0 ? { tags } : {}),
          ...(expiresIso ? { expires_at: expiresIso } : {}),
        },
        siemIocViewSchema
      );
      setAddIocOpen(false);
      setNewIocValue('');
      setNewIocDescription('');
      setNewIocTags('');
      setNewIocExpires('');
      iocsLoad.reload();
      action.announce('Saved threat-intel IOC.');
    });
  }

  function confirmRevokeIoc(): void {
    const target = revokingIoc;
    if (!target) return;
    action.run(async () => {
      await api.call('siem.ioc_revoke', { id: target.id }, siemIocRevokeResultSchema);
      setRevokingIoc(null);
      iocsLoad.reload();
      return 'Revoked threat-intel IOC.';
    });
  }

  function saveCorrelationRule(event: FormEvent): void {
    event.preventDefault();
    if (ruleAction.busy) return;
    const submittedRuleKey = ruleKey.trim();
    const formError = validateCorrelationRuleForm({
      ruleKey: submittedRuleKey,
      title: ruleTitle,
      description: ruleDesc,
    });
    if (formError) {
      setRuleFormError(formError);
      return;
    }
    const normalizedRuleVal = normalizeRuleMatchValue(ruleField, ruleOp, ruleVal);
    const built = buildCorrelationRuleDefinition({
      mode: ruleMode,
      field: ruleField,
      operator: ruleOp,
      value: normalizedRuleVal,
      groupBy: ruleGroupBy,
      windowSeconds: Number(ruleWindowSec),
      threshold: Number(ruleThreshold),
    });
    if (!built.ok) {
      setRuleFormError(built.error);
      return;
    }
    const mitre = ruleMitre
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean)
      .slice(0, 16);
    setRuleFormError(null);

    ruleAction.run(async () => {
      await api.call(
        'siem.rule_save',
        {
          rule_key: submittedRuleKey,
          title: ruleTitle.trim(),
          description: ruleDesc.trim(),
          severity: ruleSeverity,
          enabled: ruleEnabled,
          mitre_techniques: mitre,
          definition: built.definition,
        },
        siemRuleViewSchema
      );
      setAddRuleOpen(false);
      setRuleKey('');
      setRuleTitle('');
      setRuleDesc('');
      rulesLoad.reload();
      action.announce(`Saved correlation rule ${submittedRuleKey}.`);
    });
  }

  /** Changes a rule only if it is still the one on screen. */
  async function changeRule(
    rule: SiemRuleView,
    change: { enabled: boolean } | { definition: Record<string, unknown> }
  ): Promise<void> {
    const shown = {
      title: rule.title.text,
      description: rule.description.text,
      severity: rule.severity,
      enabled: rule.enabled,
      mitre_techniques: rule.mitre_techniques,
      definition: JSON.parse(rule.definition.text) as unknown,
    };
    try {
      await api.call(
        'siem.rule_save',
        { rule_key: rule.rule_key, ...shown, ...change, expected_rule: shown },
        siemRuleViewSchema
      );
    } catch (error) {
      if (errorCodeOf(error) === 'conflict') rulesLoad.reload();
      throw error;
    }
  }

  function toggleRuleEnabled(rule: SiemRuleView): void {
    let parsedDefinition: unknown;
    try {
      parsedDefinition = JSON.parse(rule.definition.text) as unknown;
    } catch {
      action.announce('Unable to parse correlation rule definition.');
      return;
    }
    if (typeof parsedDefinition !== 'object' || parsedDefinition === null) {
      action.announce('Correlation rule definition is invalid.');
      return;
    }
    const nextEnabled = !rule.enabled;
    action.run(async () => {
      await changeRule(rule, { enabled: nextEnabled });
      rulesLoad.reload();
      return nextEnabled
        ? `Enabled correlation rule ${rule.rule_key}.`
        : `Paused correlation rule ${rule.rule_key}.`;
    });
  }

  function saveExclusions(event: FormEvent): void {
    event.preventDefault();
    const rule = excludingRule;
    if (!rule) return;
    const built = withExclusionLines(rule.definition.text, exclusionLines);
    if (!built.ok) {
      setExclusionError(built.error);
      return;
    }
    setExclusionError(null);
    exclusionAction.run(async () => {
      await changeRule(rule, { definition: built.definition });
      setExcludingRule(null);
      rulesLoad.reload();
      action.announce(`Saved exclusions for ${rule.rule_key}.`);
    });
  }

  return (
    <>
      <SiemWorkspaceView
        subTab={subTab}
        onSubTabChange={setSubTab}
        canTriage={canTriage}
        isAdmin={isAdmin}
        notWired={notWired}
        windowHours={windowHours}
        onWindowHoursChange={setWindowHours}
        stats={statsLoad.data}
        statsLoading={statsLoad.loading}
        statsError={statsLoad.error}
        onReloadStats={statsLoad.reload}
        searchData={searchLoad.data}
        searchLoading={searchLoad.loading}
        searchError={searchLoad.error}
        onReloadSearch={searchLoad.reload}
        storiesData={storiesLoad.data}
        storiesLoading={storiesLoad.loading}
        storiesError={storiesLoad.error}
        onReloadStories={storiesLoad.reload}
        iocsData={iocsLoad.data}
        iocsLoading={iocsLoad.loading}
        iocsError={iocsLoad.error}
        onReloadIocs={iocsLoad.reload}
        rulesData={rulesLoad.data}
        rulesLoading={rulesLoad.loading}
        rulesError={rulesLoad.error}
        onReloadRules={rulesLoad.reload}
        sourceType={sourceType}
        onSourceTypeChange={setSourceType}
        severity={severity}
        onSeverityChange={setSeverity}
        outcome={outcome}
        onOutcomeChange={setOutcome}
        searchQuery={searchQuery}
        onSearchQueryChange={setSearchQuery}
        structuredQuery={structuredQuery}
        appliedStructuredQuery={appliedStructuredQuery}
        onStructuredQueryChange={setStructuredQuery}
        onApplyStructuredQuery={setAppliedStructuredQuery}
        wafRuleId={wafRuleId}
        onWafRuleIdChange={setWafRuleId}
        onClearExplorerFilters={() => {
          setSourceType('');
          setSeverity('');
          setOutcome('');
          setSearchQuery('');
          setStructuredQuery('');
          setAppliedStructuredQuery('');
          setWafRuleId('');
        }}
        selectedEventKey={selectedEventKey}
        onSelectEventKey={setSelectedEventKey}
        promotedStories={promotedStories}
        promotingStoryId={promotingStoryId}
        onPromoteStory={promoteStory}
        iocTypeFilter={iocTypeFilter}
        onIocTypeFilterChange={setIocTypeFilter}
        iocActiveOnly={iocActiveOnly}
        onIocActiveOnlyChange={setIocActiveOnly}
        onOpenAddIoc={() => {
          iocAction.reset();
          setIocFormError(null);
          setAddIocOpen(true);
        }}
        onCheckIoc={setCheckingIoc}
        onRequestRevokeIoc={(ioc) => {
          action.reset();
          setRevokingIoc(ioc);
        }}
        onOpenAddRule={() => {
          ruleAction.reset();
          setRuleFormError(null);
          setAddRuleOpen(true);
        }}
        onToggleRuleEnabled={toggleRuleEnabled}
        onEditExclusions={(rule) => {
          exclusionAction.reset();
          setExclusionError(null);
          setExclusionLines((ruleExclusionLines(rule.definition.text) ?? []).join('\n'));
          setExcludingRule(rule);
        }}
        onRefreshAll={refreshAll}
        onCopySummary={copySummary}
        actionBusy={action.busy}
        actionFeedback={revokingIoc ? null : action.feedback}
      />

      {canTriage ? (
        <Dialog
          open={addIocOpen}
          title="Add threat-intel IOC"
          onClose={() => {
            if (!iocAction.busy) setAddIocOpen(false);
          }}
        >
          <form className="flex flex-col gap-3 ph-no-capture" onSubmit={saveIoc}>
            <p className="text-xs text-muted">
              Add a deterministic indicator matched against incoming SIEM telemetry. Matching uses
              exact, CIDR, or substring comparison with zero regular expressions.
            </p>
            <fieldset className="flex min-w-0 flex-col gap-3" disabled={iocAction.busy}>
              <Field label="IOC type" htmlFor={iocTypeFieldId}>
                <select
                  id={iocTypeFieldId}
                  className={INPUT}
                  value={newIocType}
                  onChange={(e) => setNewIocType(e.target.value as SiemIocType)}
                >
                  {SIEM_IOC_TYPES.map((t) => (
                    <option key={t} value={t}>
                      {siemIocTypeLabel(t)}
                    </option>
                  ))}
                </select>
              </Field>
              <Field
                label="Indicator value"
                htmlFor={iocValFieldId}
                hint="Synthetic example: 198.51.100.42, 203.0.113.0/24, or c2.example.test"
              >
                <input
                  id={iocValFieldId}
                  className={INPUT + ' ph-no-capture font-mono'}
                  required
                  maxLength={512}
                  value={newIocValue}
                  onChange={(e) => {
                    setNewIocValue(e.target.value);
                    if (iocFormError) setIocFormError(null);
                  }}
                />
              </Field>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="Severity" htmlFor={iocSevFieldId}>
                  <select
                    id={iocSevFieldId}
                    className={INPUT}
                    value={newIocSeverity}
                    onChange={(e) => setNewIocSeverity(e.target.value as Severity)}
                  >
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {label(s)}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Confidence (1 to 100)" htmlFor={iocConfFieldId}>
                  <input
                    id={iocConfFieldId}
                    type="number"
                    min={1}
                    max={100}
                    required
                    className={INPUT}
                    value={newIocConfidence}
                    onChange={(e) => setNewIocConfidence(e.target.value)}
                  />
                </Field>
              </div>
              <Field label="Source" htmlFor={iocSrcFieldId} hint="e.g. soc-analyst or threat-feed">
                <input
                  id={iocSrcFieldId}
                  className={INPUT + ' ph-no-capture'}
                  required
                  maxLength={120}
                  value={newIocSource}
                  onChange={(e) => setNewIocSource(e.target.value)}
                />
              </Field>
              <Field label="Description (optional)" htmlFor={iocDescFieldId}>
                <textarea
                  id={iocDescFieldId}
                  rows={2}
                  maxLength={1000}
                  className={INPUT + ' ph-no-capture py-2'}
                  value={newIocDescription}
                  onChange={(e) => setNewIocDescription(e.target.value)}
                />
              </Field>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="Tags (comma-separated)" htmlFor={iocTagsFieldId}>
                  <input
                    id={iocTagsFieldId}
                    className={INPUT + ' ph-no-capture'}
                    placeholder="scanner, staging"
                    value={newIocTags}
                    onChange={(e) => setNewIocTags(e.target.value)}
                  />
                </Field>
                <Field label="Expires at (optional)" htmlFor={iocExpFieldId}>
                  <input
                    id={iocExpFieldId}
                    type="datetime-local"
                    className={INPUT}
                    value={newIocExpires}
                    onChange={(e) => setNewIocExpires(e.target.value)}
                  />
                </Field>
              </div>
            </fieldset>
            {iocFormError ? (
              <p role="alert" className="text-xs text-danger">
                {iocFormError}
              </p>
            ) : null}
            {iocAction.feedback}
            <div className="flex justify-end gap-2 pt-2">
              <Button disabled={iocAction.busy} onClick={() => setAddIocOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" busy={iocAction.busy} busyLabel="Saving...">
                Save IOC
              </Button>
            </div>
          </form>
        </Dialog>
      ) : null}

      <Dialog
        open={checkingIoc !== null}
        title="Is this indicator still active?"
        onClose={() => setCheckingIoc(null)}
      >
        {checkingIoc ? (
          <div className="flex flex-col gap-3">
            <p className="ph-no-capture font-mono text-xs text-ink [overflow-wrap:anywhere]">
              <Text value={checkingIoc.ioc_value} />
            </p>
            <IocActivityCheck id={checkingIoc.id} />
            <div className="flex justify-end">
              <Button onClick={() => setCheckingIoc(null)}>Close</Button>
            </div>
          </div>
        ) : null}
      </Dialog>

      {canTriage ? (
        <Dialog
          open={revokingIoc !== null}
          title="Revoke threat-intel IOC?"
          onClose={() => {
            if (!action.busy) {
              action.reset();
              setRevokingIoc(null);
            }
          }}
        >
          {revokingIoc ? (
            <div className="flex flex-col gap-3 ph-no-capture">
              <p className="text-sm text-ink">
                Revoking{' '}
                <code className="font-mono [overflow-wrap:anywhere]">
                  <Text value={revokingIoc.ioc_value} />
                </code>{' '}
                ({siemIocTypeLabel(revokingIoc.ioc_type)}) stops matching it against incoming SIEM
                events immediately. Existing historical events remain unchanged.
              </p>
              {action.feedback}
              <div className="flex justify-end gap-2 pt-2">
                <Button
                  disabled={action.busy}
                  onClick={() => {
                    action.reset();
                    setRevokingIoc(null);
                  }}
                >
                  Cancel
                </Button>
                <Button
                  variant="danger"
                  busy={action.busy}
                  busyLabel="Revoking..."
                  onClick={confirmRevokeIoc}
                >
                  Revoke IOC
                </Button>
              </div>
            </div>
          ) : null}
        </Dialog>
      ) : null}

      {isAdmin ? (
        <Dialog
          open={excludingRule !== null}
          title="Exclusions"
          onClose={() => {
            if (!exclusionAction.busy) setExcludingRule(null);
          }}
        >
          {excludingRule ? (
            <form className="flex flex-col gap-3 ph-no-capture" onSubmit={saveExclusions}>
              <p className="text-sm font-medium [overflow-wrap:anywhere]">
                <Text value={excludingRule.title} />
              </p>
              <p className="text-xs text-muted">
                This rule ignores an account only when it uses the program next to it. The same
                account used from another program still matches. Without a program, the rule ignores
                everything the account does. It ignores everything from an address.
              </p>
              <Field
                label="Accounts, programs and addresses"
                htmlFor={exclusionLinesId}
                hint="One per line: the account as the event shows it, a space, then how its user agent starts. End an account with * to match every account that starts that way. For a client without an account, enter its address or network, such as 10.0.8.0/24."
              >
                <textarea
                  id={exclusionLinesId}
                  rows={8}
                  className={INPUT + ' ph-no-capture py-2 font-mono'}
                  disabled={exclusionAction.busy}
                  value={exclusionLines}
                  onChange={(e) => {
                    setExclusionLines(e.target.value);
                    if (exclusionError) setExclusionError(null);
                  }}
                />
              </Field>
              {exclusionError ? (
                <p role="alert" className="text-xs text-danger">
                  {exclusionError}
                </p>
              ) : null}
              {exclusionAction.error === 'conflict' ? (
                <p role="alert" className="text-xs text-danger">
                  Someone changed this rule while it was open. Copy your changes, then close this
                  and open Exclusions again.
                </p>
              ) : (
                exclusionAction.feedback
              )}
              <div className="flex justify-end gap-2 pt-2">
                <Button disabled={exclusionAction.busy} onClick={() => setExcludingRule(null)}>
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  disabled={exclusionAction.error === 'conflict'}
                  busy={exclusionAction.busy}
                  busyLabel="Saving..."
                >
                  Save exclusions
                </Button>
              </div>
            </form>
          ) : null}
        </Dialog>
      ) : null}

      {isAdmin ? (
        <Dialog
          open={addRuleOpen}
          title="Save SIEM correlation rule"
          onClose={() => {
            if (!ruleAction.busy) setAddRuleOpen(false);
          }}
        >
          <form className="flex flex-col gap-3 ph-no-capture" onSubmit={saveCorrelationRule}>
            <p className="text-xs text-muted">
              Define a declarative Sigma-style correlation rule evaluated in linear time with zero
              regular expressions.
            </p>
            <fieldset className="flex min-w-0 flex-col gap-3" disabled={ruleAction.busy}>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field
                  label="Rule key"
                  htmlFor={ruleKeyId}
                  hint="Lowercase letters, digits, _, :, or -"
                >
                  <input
                    id={ruleKeyId}
                    className={INPUT + ' ph-no-capture font-mono'}
                    required
                    maxLength={100}
                    placeholder="custom:waf-block-burst"
                    value={ruleKey}
                    onChange={(e) => {
                      setRuleKey(e.target.value);
                      if (ruleFormError) setRuleFormError(null);
                    }}
                  />
                </Field>
                <Field label="Severity" htmlFor={ruleSevId}>
                  <select
                    id={ruleSevId}
                    className={INPUT}
                    value={ruleSeverity}
                    onChange={(e) => setRuleSeverity(e.target.value as Severity)}
                  >
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {label(s)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <Field label="Title" htmlFor={ruleTitleId}>
                <input
                  id={ruleTitleId}
                  className={INPUT + ' ph-no-capture'}
                  required
                  maxLength={200}
                  placeholder="Repeated WAF blocks from a single source IP"
                  value={ruleTitle}
                  onChange={(e) => setRuleTitle(e.target.value)}
                />
              </Field>
              <Field label="Description" htmlFor={ruleDescId}>
                <textarea
                  id={ruleDescId}
                  rows={2}
                  required
                  maxLength={2000}
                  className={INPUT + ' ph-no-capture py-2'}
                  value={ruleDesc}
                  onChange={(e) => setRuleDesc(e.target.value)}
                />
              </Field>
              <div className="grid gap-3 sm:grid-cols-3">
                <Field label="Mode" htmlFor={ruleModeId}>
                  <select
                    id={ruleModeId}
                    className={INPUT}
                    value={ruleMode}
                    onChange={(e) => setRuleMode(e.target.value as 'single' | 'threshold')}
                  >
                    <option value="threshold">Threshold</option>
                    <option value="single">Single event</option>
                  </select>
                </Field>
                <Field label="Match field" htmlFor={ruleFieldId}>
                  <select
                    id={ruleFieldId}
                    className={INPUT}
                    value={ruleField}
                    onChange={(e) => {
                      const nextField = e.target.value as SiemRuleBaseField;
                      setRuleField(nextField);
                      setRuleVal((prev) => normalizeRuleMatchValue(nextField, ruleOp, prev));
                    }}
                  >
                    {SIEM_RULE_FIELDS.map((f) => (
                      <option key={f} value={f}>
                        {f}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Operator" htmlFor={ruleOpId}>
                  <select
                    id={ruleOpId}
                    className={INPUT}
                    value={ruleOp}
                    onChange={(e) => {
                      const nextOp = e.target.value as SiemRuleOperator;
                      setRuleOp(nextOp);
                      setRuleVal((prev) => normalizeRuleMatchValue(ruleField, nextOp, prev));
                    }}
                  >
                    {SIEM_RULE_OPERATORS.map((op) => (
                      <option key={op} value={op}>
                        {op}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <Field label="Match value" htmlFor={ruleValId}>
                {ruleField === 'source_type' && ruleOp === 'equals' ? (
                  <select
                    id={ruleValId}
                    className={INPUT}
                    value={normalizeRuleMatchValue(ruleField, ruleOp, ruleVal)}
                    onChange={(e) => setRuleVal(e.target.value)}
                  >
                    {SIEM_SOURCE_TYPES.map((st) => (
                      <option key={st} value={st}>
                        {siemSourceTypeLabel(st)} ({st})
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    id={ruleValId}
                    className={INPUT + ' ph-no-capture font-mono'}
                    required={ruleOp !== 'exists'}
                    maxLength={300}
                    value={ruleVal}
                    onChange={(e) => setRuleVal(e.target.value)}
                  />
                )}
              </Field>
              {ruleMode === 'threshold' ? (
                <div className="grid gap-3 sm:grid-cols-3">
                  <Field label="Group by" htmlFor={ruleGroupId}>
                    <select
                      id={ruleGroupId}
                      className={INPUT}
                      value={ruleGroupBy}
                      onChange={(e) => setRuleGroupBy(e.target.value as SiemRuleBaseField)}
                    >
                      {SIEM_RULE_FIELDS.map((f) => (
                        <option key={f} value={f}>
                          {f}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field label="Window (sec)" htmlFor={ruleWinId}>
                    <input
                      id={ruleWinId}
                      type="number"
                      min={1}
                      max={86400}
                      required
                      className={INPUT}
                      value={ruleWindowSec}
                      onChange={(e) => setRuleWindowSec(e.target.value)}
                    />
                  </Field>
                  <Field label="Hit threshold" htmlFor={ruleThreshId}>
                    <input
                      id={ruleThreshId}
                      type="number"
                      min={1}
                      max={100000}
                      required
                      className={INPUT}
                      value={ruleThreshold}
                      onChange={(e) => setRuleThreshold(e.target.value)}
                    />
                  </Field>
                </div>
              ) : null}
              <Field label="MITRE ATT&CK techniques (comma-separated)" htmlFor={ruleMitreId}>
                <input
                  id={ruleMitreId}
                  className={INPUT + ' ph-no-capture font-mono'}
                  placeholder="T1190, T1110.003"
                  value={ruleMitre}
                  onChange={(e) => setRuleMitre(e.target.value)}
                />
              </Field>
              <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={ruleEnabled}
                  onChange={(e) => setRuleEnabled(e.target.checked)}
                />
                <span>Enable rule immediately</span>
              </label>
            </fieldset>
            {ruleFormError ? (
              <p role="alert" className="text-xs text-danger">
                {ruleFormError}
              </p>
            ) : null}
            {ruleAction.feedback}
            <div className="flex justify-end gap-2 pt-2">
              <Button disabled={ruleAction.busy} onClick={() => setAddRuleOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" busy={ruleAction.busy} busyLabel="Saving...">
                Save correlation rule
              </Button>
            </div>
          </form>
        </Dialog>
      ) : null}
    </>
  );
}
