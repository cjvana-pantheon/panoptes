// eBPF Kernel EDR capabilities: sensor fleet heartbeats, multi-producer telemetry ingest
// (Panoptes eBPF, Tetragon, Falco, auditd, osquery), deterministic behavioral detection,
// runtime-to-finding correlation, triage/case promotion, and partition-pruned event search.

import {
  EDR_DETECTION_STATUSES,
  EDR_EVENT_KINDS,
  EDR_PRODUCERS,
  EDR_SENSOR_ARCHS,
  EDR_SENSOR_STATUSES,
  PanoptesError,
  SEVERITIES,
  correlateRuntimeWithFindings,
  edrEventFromRow,
  edrEventRecordSchema,
  edrSensorFromRow,
  edrSensorSchema,
  evaluateEdrEvents,
  normalizeEdrBatch,
  sha256LengthPrefixed,
  stripControlChars,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
  type EdrDetection,
  type EdrEventInput,
  type EdrEventKind,
  type EdrProducer,
  type EdrSensorStatus,
  type RuntimeCorrelatableFinding,
  type Severity,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { type Capability, defineCapability, jsonObjectSchema, storedTextSchema } from './define.js';

export const EDR_INGEST_BATCH_MAX = 5_000;
export const EDR_SENSOR_OFFLINE_AFTER_SECONDS = 180;
const EDR_INSERT_CHUNK_SIZE = 400;
const DEFAULT_EVENTS_WINDOW_MS = 24 * 3_600_000;
const EDR_LINEAGE_LOOKBACK_MS = 15 * 60_000;
const EDR_LINEAGE_HISTORY_LIMIT = 500;
const EDR_LINEAGE_EVENT_KINDS: readonly EdrEventKind[] = [
  'process_exec',
  'privilege_change',
  'container_drift',
  'memfd_exec',
];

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

export function sanitizeEdrJsonObject(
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

function sliceWellFormed(value: string, maxLen: number): string {
  if (maxLen <= 0) return '';
  if (value.length <= maxLen) return value;
  let end = maxLen;
  const lastCode = value.charCodeAt(end - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    end -= 1;
  }
  return value.slice(0, end);
}

export function pinNamespace(namespace: string, raw: string, maxLen: number): string {
  const cleanNs = stripControlChars(namespace, 120);
  const cleanRaw = stripControlChars(raw);
  if (!cleanNs) {
    if (cleanRaw.length <= maxLen) return cleanRaw;
    const suffix = `:${sha256LengthPrefixed(['edr_sensor_key', '', cleanRaw]).slice(0, 12)}`;
    const headLen = Math.max(0, maxLen - suffix.length);
    return `${sliceWellFormed(cleanRaw, headLen)}${suffix}`.slice(0, maxLen);
  }
  const hasPrefix = cleanRaw === cleanNs || cleanRaw.startsWith(`${cleanNs}:`);
  const combined = hasPrefix ? cleanRaw : `${cleanNs}:${cleanRaw}`;
  if (combined.length <= maxLen) return combined;
  const canonicalRaw = cleanRaw.startsWith(`${cleanNs}:`)
    ? cleanRaw.slice(cleanNs.length + 1)
    : cleanRaw;
  const suffix = `:${sha256LengthPrefixed(['edr_sensor_key', cleanNs, canonicalRaw]).slice(0, 12)}`;
  const headLen = Math.max(0, maxLen - suffix.length);
  return `${sliceWellFormed(combined, headLen)}${suffix}`.slice(0, maxLen);
}

async function ensureDailyPartitionForDate(db: TransactionSql, at: Date): Promise<void> {
  const dayIso = at.toISOString().slice(0, 10);
  if (dayIso < '2020-01-01' || dayIso > '2100-12-31') return;
  const suffix = dayIso.replaceAll('-', '');
  const partName = `public.edr_events_${suffix}`;
  const [existsRow] = await db<{ exists: boolean }[]>`
    select pg_catalog.to_regclass(${partName}) is not null as exists`;
  if (existsRow?.exists) return;
  try {
    await db.savepoint(async (sp) => {
      await sp`select public.ensure_telemetry_partitions(${dayIso}::date, 14)`;
    });
  } catch {
    // Fallback to edr_events_default if partition creation is contended or out of bounds.
  }
}

function extractStringField(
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

interface OpenFindingRow {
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

async function loadOpenCorrelatableFindings(
  db: TransactionSql
): Promise<RuntimeCorrelatableFinding[]> {
  const rows = await db<OpenFindingRow[]>`
    select f.id, f.rule_id, f.title, f.severity, f.status, f.location, f.evidence,
           a.key as asset_key, a.name as asset_name, a.kind as asset_kind, a.attrs as asset_attrs
    from public.findings f
    join public.assets a on a.id = f.asset_id
    where f.status in ('open', 'triaged', 'awaiting_promotion')
    order by f.last_seen_at desc
    limit 500`;
  return rows.map((row) => {
    const imageDigest =
      extractStringField(row.evidence, ['image_digest', 'digest']) ??
      extractStringField(row.location, ['image_digest']) ??
      extractStringField(row.asset_attrs, ['image_digest', 'digest']) ??
      (row.asset_kind === 'container_image' && row.asset_key.includes('sha256:')
        ? row.asset_key
        : undefined);
    const host =
      extractStringField(row.evidence, ['host', 'hostname']) ??
      extractStringField(row.location, ['host', 'hostname']) ??
      extractStringField(row.asset_attrs, ['host', 'hostname']) ??
      (row.asset_kind === 'runtime' ? row.asset_name : undefined);
    const k8sNamespace =
      extractStringField(row.evidence, ['k8s_namespace', 'namespace']) ??
      extractStringField(row.asset_attrs, ['k8s_namespace', 'namespace']);
    const k8sPod =
      extractStringField(row.evidence, ['k8s_pod', 'pod']) ??
      extractStringField(row.asset_attrs, ['k8s_pod', 'pod']);
    const route =
      extractStringField(row.location, ['route', 'endpoint', 'http_path']) ??
      extractStringField(row.evidence, ['route', 'endpoint', 'http_path']) ??
      extractStringField(row.asset_attrs, ['route']);
    const exe =
      extractStringField(row.evidence, ['exe', 'binary']) ??
      extractStringField(row.location, ['exe', 'binary']);
    const filePath = extractStringField(row.location, ['path', 'file', 'file_path']);
    return {
      id: row.id,
      rule_id: row.rule_id,
      title: row.title,
      severity: row.severity,
      status: row.status,
      asset_key: row.asset_key,
      asset_kind: row.asset_kind,
      image_digest: imageDigest,
      host,
      k8s_namespace: k8sNamespace,
      k8s_pod: k8sPod,
      route,
      exe,
      file_path: filePath,
    };
  });
}

// ---------------------------------------------------------------------------
// Public Output View Schemas
// ---------------------------------------------------------------------------

export const edrSensorViewSchema = edrSensorSchema;
export type EdrSensorView = z.output<typeof edrSensorViewSchema>;

export const edrEventViewSchema = edrEventRecordSchema;
export type EdrEventView = z.output<typeof edrEventViewSchema>;

export const edrProcessChainStepSchema = z.object({
  pid: z.int(),
  ppid: z.int(),
  uid: z.int(),
  comm: untrustedTextSchema,
  exe: untrustedTextSchema.nullable(),
  cmdline: untrustedTextSchema.nullable(),
});

export const edrDetectionViewSchema = z.object({
  id: z.guid(),
  fingerprint: z.string(),
  rule_id: z.string(),
  sensor_id: z.guid().nullable(),
  hostname: untrustedTextSchema,
  container_id: untrustedTextSchema.nullable(),
  image_digest: untrustedTextSchema.nullable(),
  severity: z.enum(SEVERITIES),
  status: z.enum(EDR_DETECTION_STATUSES),
  title: untrustedTextSchema,
  summary: untrustedTextSchema,
  mitre_techniques: z.array(z.string()),
  process_chain: z.array(edrProcessChainStepSchema),
  runtime_evidence: untrustedTextSchema,
  event_count: z.int(),
  linked_finding_id: z.guid().nullable(),
  case_id: z.guid().nullable(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
});
export type EdrDetectionView = z.output<typeof edrDetectionViewSchema>;

// ---------------------------------------------------------------------------
// Shared Input Schemas and Transactional Helpers (used by Capabilities & HTTP Intake)
// ---------------------------------------------------------------------------

export const edrHeartbeatInputSchema = z.strictObject({
  sensor_key: dbSingleLineTextSchema(1, 200),
  producer: z.enum(EDR_PRODUCERS),
  hostname: dbSingleLineTextSchema(1, 255),
  os_kernel: dbSingleLineTextSchema(1, 200).nullable().optional(),
  arch: z.enum(EDR_SENSOR_ARCHS).nullable().optional(),
  sensor_version: dbSingleLineTextSchema(1, 64),
  status: z.enum(EDR_SENSOR_STATUSES).default('online'),
  ebpf_programs: z.array(dbSingleLineTextSchema(1, 128)).max(128).default([]),
  events_ingested: z.int().min(0).default(0),
  events_dropped: z.int().min(0).default(0),
  labels: jsonObjectSchema.default({}),
});

export type EdrHeartbeatInput = z.output<typeof edrHeartbeatInputSchema>;

export const edrHeartbeatOutputSchema = z.object({
  sensor_id: z.guid(),
  sensor_key: z.string(),
  status: z.enum(EDR_SENSOR_STATUSES),
  last_heartbeat_at: z.date(),
});

export type EdrHeartbeatOutput = z.output<typeof edrHeartbeatOutputSchema>;

export async function recordEdrHeartbeat(
  db: TransactionSql,
  input: EdrHeartbeatInput,
  now: Date,
  options?: { pinCollector?: string | undefined }
): Promise<EdrHeartbeatOutput> {
  const sensorKey = options?.pinCollector
    ? pinNamespace(options.pinCollector, input.sensor_key, 200)
    : input.sensor_key.trim();
  const hostname = input.hostname.trim();
  const osKernel =
    input.os_kernel !== undefined && input.os_kernel !== null ? input.os_kernel.trim() : null;
  const arch = input.arch ?? null;
  const sensorVersion = input.sensor_version.trim();
  const labels = sanitizeEdrJsonObject(input.labels);

  const [row] = await db<
    {
      id: string;
      sensor_key: string;
      status: EdrSensorStatus;
      last_heartbeat_at: Date;
    }[]
  >`
    insert into public.edr_sensors (
      sensor_key, producer, hostname, os_kernel, arch, sensor_version, status,
      ebpf_programs, events_ingested, events_dropped, labels, last_heartbeat_at, updated_at
    )
    values (
      ${sensorKey}, ${input.producer}, ${hostname}, ${osKernel}, ${arch},
      ${sensorVersion}, ${input.status}, ${input.ebpf_programs}::text[],
      ${input.events_ingested}::bigint, ${input.events_dropped}::bigint,
      ${db.json(labels)}, ${now}, ${now}
    )
    on conflict (sensor_key) do update set
      producer = excluded.producer,
      hostname = excluded.hostname,
      os_kernel = excluded.os_kernel,
      arch = excluded.arch,
      sensor_version = excluded.sensor_version,
      status = excluded.status,
      ebpf_programs = excluded.ebpf_programs,
      events_ingested = greatest(public.edr_sensors.events_ingested, excluded.events_ingested),
      events_dropped = greatest(public.edr_sensors.events_dropped, excluded.events_dropped),
      labels = excluded.labels,
      last_heartbeat_at = excluded.last_heartbeat_at,
      updated_at = excluded.updated_at
    returning id, sensor_key, status, last_heartbeat_at`;

  if (!row) throw new Error('Failed to record EDR sensor heartbeat.');
  return {
    sensor_id: row.id,
    sensor_key: row.sensor_key,
    status: row.status,
    last_heartbeat_at: row.last_heartbeat_at,
  };
}

export const edrIngestInputSchema = z.strictObject({
  sensor_key: z.string().min(1).max(200).optional(),
  producer: z.enum(EDR_PRODUCERS).optional(),
  events: z.array(z.unknown()).min(1).max(EDR_INGEST_BATCH_MAX),
});

export type EdrIngestInput = z.output<typeof edrIngestInputSchema>;

export const edrIngestOutputSchema = z.object({
  received: z.int().min(0),
  accepted: z.int().min(0),
  inserted: z.int().min(0),
  duplicates: z.int().min(0),
  rejected: z.int().min(0),
  detections_upserted: z.int().min(0),
  runtime_finding_links: z.int().min(0),
});

export type EdrIngestOutput = z.output<typeof edrIngestOutputSchema>;

const EDR_EVENT_INSERT_COLUMNS = [
  'observed_at',
  'sensor_id',
  'producer',
  'event_kind',
  'severity',
  'hostname',
  'pid',
  'ppid',
  'uid',
  'gid',
  'comm',
  'exe',
  'cmdline',
  'sha256',
  'cgroup_id',
  'container_id',
  'image_digest',
  'k8s_namespace',
  'k8s_pod',
  'target_path',
  'dest_ip',
  'dest_port',
  'syscall',
  'mitre_techniques',
  'attrs',
  'raw_digest',
] as const;

async function upsertEdrDetection(
  db: TransactionSql,
  det: EdrDetection,
  sensorId: string | null,
  linkedFindingId: string | null,
  now: Date
): Promise<void> {
  const title = stripControlChars(det.title, 300) || det.rule_id;
  const summary = stripControlChars(det.summary, 4000) || title;
  const hostname = stripControlChars(det.host, 255) || 'unknown';
  const containerId = nonEmptyOrNull(det.container_id, 128);
  const imageDigest = nonEmptyOrNull(det.image_digest, 256);
  const firstSeen = new Date(det.first_seen_at);
  const rawLastSeen = new Date(det.last_seen_at);
  const lastSeen = rawLastSeen >= firstSeen ? rawLastSeen : firstSeen;
  const processChainPayload = det.process_chain.slice(0, 64).map((step) => ({
    pid: step.pid,
    ppid: step.ppid,
    uid: step.uid,
    comm: stripControlChars(step.comm, 128) || 'unknown',
    exe: nonEmptyOrNull(step.exe, 1024),
    cmdline: nonEmptyOrNull(step.cmdline, 4096),
  }));
  const evidencePayload = sanitizeEdrJsonObject({
    ...det.runtime_evidence,
    ...(det.waf_mitigation_hint ? { waf_mitigation_hint: det.waf_mitigation_hint } : {}),
  });

  await db`
    insert into public.edr_detections (
      fingerprint, rule_id, sensor_id, hostname, container_id, image_digest,
      severity, status, title, summary, mitre_techniques, process_chain,
      runtime_evidence, event_count, linked_finding_id, first_seen_at, last_seen_at, updated_at
    )
    values (
      ${det.fingerprint}, ${det.rule_id}, ${sensorId}::uuid, ${hostname},
      ${containerId}, ${imageDigest}, ${det.severity}, 'open',
      ${title}, ${summary}, ${[...det.mitre_techniques]}::text[],
      ${db.json(processChainPayload)}, ${db.json(evidencePayload)},
      ${Math.max(1, det.event_count)}, ${linkedFindingId}::uuid,
      ${firstSeen}, ${lastSeen}, ${now}
    )
    on conflict (fingerprint) do update set
      sensor_id = coalesce(excluded.sensor_id, public.edr_detections.sensor_id),
      container_id = coalesce(excluded.container_id, public.edr_detections.container_id),
      image_digest = coalesce(excluded.image_digest, public.edr_detections.image_digest),
      severity = case
        when array_position(array['info','low','medium','high','critical']::text[], excluded.severity)
          > array_position(array['info','low','medium','high','critical']::text[], public.edr_detections.severity)
        then excluded.severity
        else public.edr_detections.severity
      end,
      -- Activity seen after the operator's decision reopens it. A false positive also has to be
      -- more severe than what they reviewed. updated_at stands in for decisions made before
      -- triaged_at existed.
      status = case
        when excluded.last_seen_at
          > coalesce(public.edr_detections.triaged_at, public.edr_detections.updated_at)
          and (
            public.edr_detections.status in ('resolved', 'mitigated')
            or (
              public.edr_detections.status = 'false_positive'
              and array_position(array['info','low','medium','high','critical']::text[], excluded.severity)
                > array_position(
                  array['info','low','medium','high','critical']::text[],
                  coalesce(public.edr_detections.triaged_severity, public.edr_detections.severity)
                )
            )
          )
        then 'open'
        else public.edr_detections.status
      end,
      title = excluded.title,
      summary = excluded.summary,
      mitre_techniques = array(
        select distinct t
        from unnest(public.edr_detections.mitre_techniques || excluded.mitre_techniques) as t
        order by t
      ),
      process_chain = excluded.process_chain,
      runtime_evidence = excluded.runtime_evidence,
      event_count = public.edr_detections.event_count + excluded.event_count,
      linked_finding_id = coalesce(excluded.linked_finding_id, public.edr_detections.linked_finding_id),
      first_seen_at = least(public.edr_detections.first_seen_at, excluded.first_seen_at),
      last_seen_at = greatest(public.edr_detections.last_seen_at, excluded.last_seen_at),
      updated_at = excluded.updated_at`;
}

interface HistoricalLineageRow {
  observed_at: Date;
  sensor_id: string | null;
  producer: EdrProducer;
  event_kind: EdrEventKind;
  severity: Severity;
  hostname: string;
  pid: number;
  ppid: number;
  uid: number;
  gid: number;
  comm: string;
  exe: string | null;
  cmdline: string | null;
  sha256: string | null;
  cgroup_id: string | null;
  container_id: string | null;
  image_digest: string | null;
  k8s_namespace: string | null;
  k8s_pod: string | null;
  target_path: string | null;
  dest_ip: string | null;
  dest_port: number | null;
  syscall: string | null;
  attrs: Record<string, unknown>;
  raw_digest: string;
}

async function loadRecentLineageContextEvents(
  db: TransactionSql,
  events: readonly EdrEventInput[],
  sensorId: string | null,
  collectorScope: string | undefined,
  excludedIds: readonly string[]
): Promise<EdrEventInput[]> {
  if (events.length === 0) return [];
  // Collector-scoped ingest without a registered sensor never loads shared sensor_id IS NULL rows
  // so separate unregistered collectors cannot leak process lineage across tenants.
  if (sensorId === null && collectorScope !== undefined) return [];

  let minMs = Number.POSITIVE_INFINITY;
  let maxMs = Number.NEGATIVE_INFINITY;
  const hostnames = new Set<string>();
  for (const ev of events) {
    const ms = Date.parse(ev.observed_at);
    if (!Number.isNaN(ms)) {
      if (ms < minMs) minMs = ms;
      if (ms > maxMs) maxMs = ms;
    }
    const cleanHost = (stripControlChars(ev.host, 255) || 'unknown').toLowerCase();
    hostnames.add(cleanHost);
  }
  if (!Number.isFinite(minMs) || !Number.isFinite(maxMs) || hostnames.size === 0) return [];

  const since = new Date(minMs - EDR_LINEAGE_LOOKBACK_MS);
  const until = new Date(maxMs);
  const hostList = [...hostnames];
  const lineageKinds = [...EDR_LINEAGE_EVENT_KINDS];

  const rows = await db<HistoricalLineageRow[]>`
    select observed_at, sensor_id, producer, event_kind, severity, hostname,
           pid, ppid, uid, gid, comm, exe, cmdline, sha256, cgroup_id,
           container_id, image_digest, k8s_namespace, k8s_pod, target_path,
           host(dest_ip) as dest_ip, dest_port, syscall, attrs, raw_digest
    from public.edr_events
    where observed_at >= ${since}
      and observed_at <= ${until}
      and event_kind = any(${lineageKinds}::text[])
      and lower(hostname) = any(${hostList}::text[])
      ${sensorId !== null ? db`and sensor_id = ${sensorId}::uuid` : db`and sensor_id is null`}
      ${excludedIds.length > 0 ? db`and not (id = any(${[...excludedIds]}::bigint[]))` : db``}
    order by observed_at desc, id desc
    limit ${EDR_LINEAGE_HISTORY_LIMIT}`;

  return rows.map((row) => ({
    producer: row.producer,
    event_kind: row.event_kind,
    host: row.hostname,
    ...(row.sensor_id !== null ? { sensor_id: row.sensor_id } : {}),
    observed_at: row.observed_at.toISOString(),
    severity: row.severity,
    pid: row.pid,
    ppid: row.ppid,
    uid: row.uid,
    gid: row.gid,
    comm: row.comm,
    ...(row.exe !== null ? { exe: row.exe } : {}),
    ...(row.cmdline !== null ? { cmdline: row.cmdline } : {}),
    ...(row.sha256 !== null ? { sha256: row.sha256 } : {}),
    ...(row.cgroup_id !== null ? { cgroup_id: row.cgroup_id } : {}),
    ...(row.container_id !== null ? { container_id: row.container_id } : {}),
    ...(row.image_digest !== null ? { image_digest: row.image_digest } : {}),
    ...(row.k8s_namespace !== null ? { k8s_namespace: row.k8s_namespace } : {}),
    ...(row.k8s_pod !== null ? { k8s_pod: row.k8s_pod } : {}),
    ...(row.target_path !== null ? { target_path: row.target_path } : {}),
    ...(row.dest_ip !== null ? { dest_ip: row.dest_ip } : {}),
    ...(row.dest_port !== null ? { dest_port: row.dest_port } : {}),
    ...(row.syscall !== null ? { syscall: row.syscall } : {}),
    attrs: row.attrs,
    raw_digest: row.raw_digest,
  }));
}

export async function ingestEdrEvents(
  db: TransactionSql,
  input: EdrIngestInput,
  now: Date,
  options?: { pinCollector?: string | undefined }
): Promise<EdrIngestOutput> {
  const collectorScope = options?.pinCollector
    ? stripControlChars(options.pinCollector, 200) || undefined
    : undefined;

  const effectiveSensorKey = collectorScope
    ? input.sensor_key
      ? pinNamespace(collectorScope, input.sensor_key, 200)
      : collectorScope
    : input.sensor_key
      ? stripControlChars(input.sensor_key, 200)
      : undefined;

  let sensorId: string | null = null;
  if (effectiveSensorKey) {
    const [sensorRow] = await db<{ id: string }[]>`
      select id from public.edr_sensors where sensor_key = ${effectiveSensorKey} limit 1`;
    sensorId = sensorRow?.id ?? null;
  }

  const normalized = normalizeEdrBatch(input.events, {
    ...(input.producer !== undefined ? { producerHint: input.producer } : {}),
    maxEvents: EDR_INGEST_BATCH_MAX,
  });

  const received = input.events.length;
  const accepted = normalized.events.length;
  const rejected = normalized.rejected.length;

  if (accepted === 0) {
    return {
      received,
      accepted: 0,
      inserted: 0,
      duplicates: normalized.duplicate_count,
      rejected,
      detections_upserted: 0,
      runtime_finding_links: 0,
    };
  }

  await ensureDailyPartitionForDate(db, now);

  const insertedKeys = new Set<string>();
  const insertedIds: string[] = [];
  for (let offset = 0; offset < normalized.events.length; offset += EDR_INSERT_CHUNK_SIZE) {
    const chunk = normalized.events.slice(offset, offset + EDR_INSERT_CHUNK_SIZE);
    const rows = chunk.map((ev: EdrEventInput) => ({
      observed_at: new Date(ev.observed_at),
      sensor_id: sensorId,
      producer: ev.producer,
      event_kind: ev.event_kind,
      severity: ev.severity,
      hostname: stripControlChars(ev.host, 255) || 'unknown',
      pid: ev.pid,
      ppid: ev.ppid,
      uid: ev.uid,
      gid: ev.gid,
      comm: stripControlChars(ev.comm, 128) || 'unknown',
      exe: nonEmptyOrNull(ev.exe, 1024),
      cmdline: nonEmptyOrNull(ev.cmdline, 4096),
      sha256: ev.sha256 ?? null,
      cgroup_id: nonEmptyOrNull(ev.cgroup_id, 256),
      container_id: nonEmptyOrNull(ev.container_id, 128),
      image_digest: nonEmptyOrNull(ev.image_digest, 256),
      k8s_namespace: nonEmptyOrNull(ev.k8s_namespace, 128),
      k8s_pod: nonEmptyOrNull(ev.k8s_pod, 256),
      target_path: nonEmptyOrNull(ev.target_path, 1024),
      dest_ip: ev.dest_ip ?? null,
      dest_port: ev.dest_port ?? null,
      syscall: nonEmptyOrNull(ev.syscall, 64),
      mitre_techniques: [] as string[],
      attrs: db.json(sanitizeEdrJsonObject(ev.attrs)),
      raw_digest: ev.raw_digest,
    }));
    const result = await db<{ id: string; observed_at: Date; raw_digest: string }[]>`
      insert into public.edr_events ${db(rows, EDR_EVENT_INSERT_COLUMNS)}
      on conflict (observed_at, raw_digest) do nothing
      returning id::text as id, observed_at, raw_digest`;
    for (const row of result) {
      insertedIds.push(row.id);
      insertedKeys.add(`${row.observed_at.toISOString()}:${row.raw_digest}`);
    }
  }

  const newlyInsertedEvents = normalized.events.filter((ev) =>
    insertedKeys.has(`${new Date(ev.observed_at).toISOString()}:${ev.raw_digest}`)
  );
  const inserted = newlyInsertedEvents.length;

  if (sensorId !== null && inserted > 0) {
    await db`
      update public.edr_sensors
      set events_ingested = events_ingested + ${inserted}::bigint,
          last_heartbeat_at = greatest(last_heartbeat_at, ${now}),
          updated_at = ${now}
      where id = ${sensorId}::uuid`;
  }

  let detectionsUpserted = 0;
  let runtimeFindingLinks = 0;

  // Evaluate rules and update detections ONLY for newly inserted events (never replayed rows),
  // seeding recent process lineage from edr_events so split-batch process chains stay intact.
  if (newlyInsertedEvents.length > 0) {
    const lineageContextEvents = await loadRecentLineageContextEvents(
      db,
      newlyInsertedEvents,
      sensorId,
      collectorScope,
      insertedIds
    );
    const detections = evaluateEdrEvents(newlyInsertedEvents, {
      collectorScope,
      lineageContextEvents,
    });
    const linkedByFingerprint = new Map<string, string>();
    detectionsUpserted = detections.length;

    if (detections.length > 0) {
      const openFindings = await loadOpenCorrelatableFindings(db);
      if (openFindings.length > 0) {
        const correlations = correlateRuntimeWithFindings(
          detections,
          openFindings,
          newlyInsertedEvents
        );
        runtimeFindingLinks = correlations.length;
        for (const corr of correlations) {
          for (const fp of corr.detection_fingerprints) {
            if (!linkedByFingerprint.has(fp)) {
              linkedByFingerprint.set(fp, corr.finding_id);
            }
          }
        }
      }
      // Detections on one host share inbox notice keys, so two batches could each wait for a row
      // the other holds. Taking the hosts first, in one order, rules that out.
      const hosts = detections.map((det) => det.host.toLowerCase());
      await db`
        select pg_catalog.pg_advisory_xact_lock(key) from (
          select distinct pg_catalog.hashtextextended('edr.detections:' || host, 0) as key
          from unnest(${hosts}::text[]) as host
          order by key
        ) as keys`;
      for (const det of detections) {
        await upsertEdrDetection(
          db,
          det,
          sensorId,
          linkedByFingerprint.get(det.fingerprint) ?? null,
          now
        );
      }
    }
  }

  const duplicates = normalized.duplicate_count + (accepted - inserted);
  return {
    received,
    accepted,
    inserted,
    duplicates,
    rejected,
    detections_upserted: detectionsUpserted,
    runtime_finding_links: runtimeFindingLinks,
  };
}

// ---------------------------------------------------------------------------
// Capability Definitions
// ---------------------------------------------------------------------------

export const edrHeartbeat = defineCapability({
  name: 'edr.heartbeat',
  title: 'Record eBPF EDR sensor heartbeat',
  description:
    'Registers or updates an eBPF or kernel telemetry sensor in the fleet registry with its ' +
    'producer type, host metadata, active tracepoints, ingestion counters, and current status.',
  scope: 'run',
  write: true,
  mcp: false,
  input: edrHeartbeatInputSchema,
  output: edrHeartbeatOutputSchema,
  async handler(ctx, input) {
    const pinCollector = ctx.actor.kind === 'token' ? ctx.actor.collector : undefined;
    return recordEdrHeartbeat(ctx.db, input, ctx.now(), { pinCollector });
  },
});

export const edrIngest = defineCapability({
  name: 'edr.ingest',
  title: 'Ingest eBPF kernel EDR telemetry batch',
  description:
    'Normalizes a batch of up to 5000 kernel and container runtime events (including bpf_load, ' +
    'io_uring_setup, and userfaultfd syscalls) from Panoptes eBPF, Tetragon, Falco, auditd, or ' +
    'osquery sensors, stores deduplicated rows in partitioned storage, evaluates deterministic ' +
    'runtime behavioral rules, and correlates hits with open findings.',
  scope: 'run',
  write: true,
  mcp: false,
  input: edrIngestInputSchema,
  output: edrIngestOutputSchema,
  async handler(ctx, input) {
    const pinCollector = ctx.actor.kind === 'token' ? ctx.actor.collector : undefined;
    return ingestEdrEvents(ctx.db, input, ctx.now(), { pinCollector });
  },
});

export const edrSensorsList = defineCapability({
  name: 'edr.sensors_list',
  title: 'List registered eBPF EDR sensors',
  description:
    'Lists kernel and container runtime sensors with optional producer and status filters, ' +
    'alongside fleet health totals and aggregate ingested event counts.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    producer: z.enum(EDR_PRODUCERS).optional(),
    status: z.enum(EDR_SENSOR_STATUSES).optional(),
    limit: z.int().min(1).max(100).default(50),
  }),
  output: z.object({
    items: z.array(edrSensorViewSchema),
    online_count: z.int().min(0),
    degraded_count: z.int().min(0),
    offline_count: z.int().min(0),
    total_events_ingested: z.string(),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const staleBefore = new Date(ctx.now().getTime() - EDR_SENSOR_OFFLINE_AFTER_SECONDS * 1000);
    const [summary] = await db<
      {
        online_count: number;
        degraded_count: number;
        offline_count: number;
        total_events_ingested: string;
      }[]
    >`
      with sensors_effective as (
        select
          case
            when status in ('online', 'degraded') and last_heartbeat_at < ${staleBefore}
              then 'offline'
            else status
          end as effective_status,
          events_ingested
        from public.edr_sensors
      )
      select
        count(*) filter (where effective_status = 'online')::int as online_count,
        count(*) filter (where effective_status = 'degraded')::int as degraded_count,
        count(*) filter (where effective_status = 'offline')::int as offline_count,
        coalesce(sum(events_ingested), 0)::text as total_events_ingested
      from sensors_effective`;

    const rows = await db`
      with sensors_effective as (
        select
          id, sensor_key, producer, hostname, os_kernel, arch, sensor_version,
          case
            when status in ('online', 'degraded') and last_heartbeat_at < ${staleBefore}
              then 'offline'
            else status
          end as status,
          ebpf_programs, events_ingested::text as events_ingested,
          events_dropped::text as events_dropped, labels,
          last_heartbeat_at, created_at, updated_at
        from public.edr_sensors
      )
      select id, sensor_key, producer, hostname, os_kernel, arch, sensor_version, status,
             ebpf_programs, events_ingested, events_dropped, labels,
             last_heartbeat_at, created_at, updated_at
      from sensors_effective
      where true
        ${input.producer === undefined ? db`` : db`and producer = ${input.producer}`}
        ${input.status === undefined ? db`` : db`and status = ${input.status}`}
      order by last_heartbeat_at desc, sensor_key asc
      limit ${input.limit}`;

    return {
      items: rows.map(edrSensorFromRow),
      online_count: summary?.online_count ?? 0,
      degraded_count: summary?.degraded_count ?? 0,
      offline_count: summary?.offline_count ?? 0,
      total_events_ingested: summary?.total_events_ingested ?? '0',
    };
  },
});

const rawProcessStepRow = z.object({
  pid: z.int(),
  ppid: z.int().default(0),
  uid: z.int().default(0),
  comm: z.string(),
  exe: z.string().nullable().optional(),
  cmdline: z.string().nullable().optional(),
});

const rawDetectionRowSchema = z.object({
  id: z.guid(),
  fingerprint: z.string(),
  rule_id: z.string(),
  sensor_id: z.guid().nullable(),
  hostname: z.string(),
  container_id: z.string().nullable(),
  image_digest: z.string().nullable(),
  severity: z.enum(SEVERITIES),
  status: z.enum(EDR_DETECTION_STATUSES),
  title: z.string(),
  summary: z.string(),
  mitre_techniques: z.array(z.string()),
  process_chain: z.array(z.unknown()),
  runtime_evidence: z.record(z.string(), z.unknown()),
  event_count: z.int(),
  linked_finding_id: z.guid().nullable(),
  case_id: z.guid().nullable(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
});

function toDetectionView(rawRow: unknown): EdrDetectionView {
  const row = rawDetectionRowSchema.parse(rawRow);
  const chain = row.process_chain.flatMap((entry) => {
    const parsed = rawProcessStepRow.safeParse(entry);
    if (!parsed.success) return [];
    return [
      {
        pid: parsed.data.pid,
        ppid: parsed.data.ppid,
        uid: parsed.data.uid,
        comm: untrusted(parsed.data.comm),
        exe:
          parsed.data.exe === undefined || parsed.data.exe === null
            ? null
            : untrusted(parsed.data.exe),
        cmdline:
          parsed.data.cmdline === undefined || parsed.data.cmdline === null
            ? null
            : untrusted(parsed.data.cmdline),
      },
    ];
  });

  return {
    id: row.id,
    fingerprint: row.fingerprint,
    rule_id: row.rule_id,
    sensor_id: row.sensor_id,
    hostname: untrusted(row.hostname),
    container_id: row.container_id === null ? null : untrusted(row.container_id),
    image_digest: row.image_digest === null ? null : untrusted(row.image_digest),
    severity: row.severity,
    status: row.status,
    title: untrusted(row.title),
    summary: untrusted(row.summary),
    mitre_techniques: row.mitre_techniques,
    process_chain: chain,
    runtime_evidence: untrustedJson(row.runtime_evidence),
    event_count: row.event_count,
    linked_finding_id: row.linked_finding_id,
    case_id: row.case_id,
    first_seen_at: row.first_seen_at,
    last_seen_at: row.last_seen_at,
  };
}

export const edrDetectionsList = defineCapability({
  name: 'edr.detections_list',
  title: 'List eBPF kernel EDR runtime detections',
  description:
    'Lists deduplicated kernel and container runtime detections with reconstructed process ' +
    'lineage chains, MITRE ATT&CK techniques, linked findings, and open alert summaries.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    status: z.enum(EDR_DETECTION_STATUSES).optional(),
    severity: z.enum(SEVERITIES).optional(),
    hostname: z.string().min(1).max(255).optional(),
    limit: z.int().min(1).max(100).default(50),
  }),
  output: z.object({
    items: z.array(edrDetectionViewSchema),
    open_count: z.int().min(0),
    critical_high_count: z.int().min(0),
    runtime_linked_count: z.int().min(0),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const [summary] = await db<
      {
        open_count: number;
        critical_high_count: number;
        runtime_linked_count: number;
      }[]
    >`
      select
        count(*) filter (where status = 'open')::int as open_count,
        count(*) filter (
          where status in ('open', 'investigating') and severity in ('critical', 'high')
        )::int as critical_high_count,
        count(*) filter (where linked_finding_id is not null)::int as runtime_linked_count
      from public.edr_detections`;

    const rows = await db`
      select id, fingerprint, rule_id, sensor_id, hostname, container_id, image_digest,
             severity, status, title, summary, mitre_techniques, process_chain,
             runtime_evidence, event_count, linked_finding_id, case_id,
             first_seen_at, last_seen_at
      from public.edr_detections
      where true
        ${input.status === undefined ? db`` : db`and status = ${input.status}`}
        ${input.severity === undefined ? db`` : db`and severity = ${input.severity}`}
        ${input.hostname === undefined ? db`` : db`and lower(hostname) = lower(${input.hostname})`}
      order by
        array_position(array['info','low','medium','high','critical']::text[], severity) desc,
        last_seen_at desc,
        id desc
      limit ${input.limit}`;

    return {
      items: rows.map(toDetectionView),
      open_count: summary?.open_count ?? 0,
      critical_high_count: summary?.critical_high_count ?? 0,
      runtime_linked_count: summary?.runtime_linked_count ?? 0,
    };
  },
});

export const edrDetectionUpdate = defineCapability({
  name: 'edr.detection_update',
  title: 'Update eBPF EDR runtime detection triage status',
  description:
    'Updates the triage status of a kernel runtime detection and optionally promotes it into ' +
    'a tracked investigation case queued for operator review. New activity after the decision ' +
    'reopens a resolved or mitigated detection, and reopens a false positive when it is more ' +
    'severe than the one reviewed.',
  scope: 'triage',
  write: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
    status: z.enum(EDR_DETECTION_STATUSES),
    promote_to_case: z.boolean().optional(),
  }),
  output: z.object({
    id: z.guid(),
    status: z.enum(EDR_DETECTION_STATUSES),
    case_id: z.guid().nullable(),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const [existing] = await db<
      {
        id: string;
        rule_id: string;
        hostname: string;
        severity: Severity;
        title: string;
        summary: string;
        mitre_techniques: string[];
        case_id: string | null;
        last_seen_at: Date;
      }[]
    >`
      select id, rule_id, hostname, severity, title, summary, mitre_techniques, case_id, last_seen_at
      from public.edr_detections
      where id = ${input.id}::uuid
      for update`;

    if (!existing) {
      throw new PanoptesError('not_found', 'no EDR detection has this id');
    }

    let caseId = existing.case_id;
    const now = ctx.now();

    if (input.promote_to_case === true && caseId === null) {
      const actorKind = ctx.actor.kind;
      const actorId = ctx.actor.kind === 'system' ? null : ctx.actor.id;
      const caseTitle =
        stripControlChars(`[EDR] ${existing.title}`, 300) || 'EDR Runtime Detection';
      const evidence = [
        {
          kind: 'edr_detection',
          detection_id: existing.id,
          rule_id: existing.rule_id,
          hostname: existing.hostname,
          mitre_techniques: existing.mitre_techniques,
        },
      ];
      const timeline = [
        {
          at: existing.last_seen_at.toISOString(),
          kind: 'edr_detection',
          title: existing.title,
          summary: existing.summary,
        },
      ];
      const [opened] = await db<{ id: string }[]>`
        insert into public.cases (
          title, severity, status, verdict, opened_at, updated_at, last_alert_at,
          written_by_kind, written_by_id, identity_keys, network_keys, evidence, timeline
        )
        values (
          ${caseTitle}, ${existing.severity}, 'open', 'undetermined', ${now}, ${now},
          ${existing.last_seen_at}, ${actorKind}, ${actorId}::uuid,
          ${[]}::text[], ${[]}::text[], ${db.json(evidence)}, ${db.json(timeline)}
        )
        returning id`;
      if (!opened) throw new Error('Failed to open investigation case for EDR detection.');
      caseId = opened.id;
      await db`
        insert into public.analysis_items (kind, subject_id, priority, created_at)
        values ('case', ${caseId}::uuid, ${SEVERITIES.indexOf(existing.severity)}, ${now})
        on conflict (kind, subject_id) where state in ('queued', 'claimed') do nothing`;
    }

    await db`
      update public.edr_detections
      set status = ${input.status},
          triaged_at = ${now},
          triaged_severity = severity,
          case_id = ${caseId}::uuid,
          updated_at = ${now}
      where id = ${input.id}::uuid`;

    return {
      id: existing.id,
      status: input.status,
      case_id: caseId,
    };
  },
});

export const edrEventsSearch = defineCapability({
  name: 'edr.events_search',
  title: 'Search partition-pruned eBPF kernel telemetry',
  description:
    'Searches raw kernel and container runtime telemetry events (including bpf_load, ' +
    'io_uring_setup, and userfaultfd) within a bounded UTC time window using PostgreSQL partition ' +
    'pruning, with optional host, event kind, and severity filters.',
  scope: 'read',
  write: false,
  mcp: true,
  input: z.strictObject({
    since: z.iso.datetime({ offset: true }).optional(),
    until: z.iso.datetime({ offset: true }).optional(),
    hostname: z.string().min(1).max(255).optional(),
    event_kind: z.enum(EDR_EVENT_KINDS).optional(),
    severity: z.enum(SEVERITIES).optional(),
    limit: z.int().min(1).max(200).default(50),
  }),
  output: z.object({
    items: z.array(edrEventViewSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const sinceDate =
      input.since !== undefined
        ? parseIsoTimestamp(input.since, 'since')
        : new Date(ctx.now().getTime() - DEFAULT_EVENTS_WINDOW_MS);
    const untilDate =
      input.until !== undefined ? parseIsoTimestamp(input.until, 'until') : undefined;
    if (untilDate !== undefined && untilDate <= sinceDate) {
      throw new PanoptesError('invalid_input', 'until must be after since.');
    }

    const rows = await db`
      select id::text as id, observed_at, received_at, sensor_id, producer, event_kind,
             severity, hostname, pid, ppid, uid, gid, comm, exe, cmdline, sha256,
             cgroup_id, container_id, image_digest, k8s_namespace, k8s_pod, target_path,
             host(dest_ip) as dest_ip, dest_port, syscall, mitre_techniques, attrs, raw_digest
      from public.edr_events
      where observed_at >= ${sinceDate}
        ${untilDate === undefined ? db`` : db`and observed_at < ${untilDate}`}
        ${input.hostname === undefined ? db`` : db`and lower(hostname) = lower(${input.hostname})`}
        ${input.event_kind === undefined ? db`` : db`and event_kind = ${input.event_kind}`}
        ${input.severity === undefined ? db`` : db`and severity = ${input.severity}`}
      order by observed_at desc, id desc
      limit ${input.limit}`;

    return {
      items: rows.map(edrEventFromRow),
    };
  },
});

export const edrCapabilities: readonly Capability<unknown, unknown>[] = Object.freeze([
  edrHeartbeat,
  edrIngest,
  edrSensorsList,
  edrDetectionsList,
  edrDetectionUpdate,
  edrEventsSearch,
]);

export type { EdrProducer };
