// The scanner's queue. A scan job is queued, claimed by one scanner process at a time under a
// lease that its heartbeats keep alive, then completed or failed. A failed job is tried again
// after a backoff until its attempts run out, and reclaimScanJobs puts back a job whose scanner
// stopped renewing its lease.
//
// These are plain functions over a QueueCall, called by the scanner process as the system actor
// and by the scan capabilities after their own admission. None is a capability: the API cannot
// claim, complete or fail a scan. The table is scan_jobs; the activity worker's jobs table is
// never read or written here.

import { PanoptesError, type Job, jobFromRow, jobSchema } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { storableText } from './audit.js';
import { actorAllows, identifierSchema, jsonObjectSchema } from './define.js';
import type { QueueCall } from './jobs.js';

/** The job kinds the scanner runs. A new engine adds its kind here and registers a handler. */
export const INVENTORY_SYNC = 'inventory.sync';
export const INTEL_MATCH = 'intel.match';
export const INTEL_REFRESH = 'intel.refresh';
export const ADDRESSES_REFRESH = 'addresses.refresh';
export const DEPENDABOT_CHECK = 'dependabot.check';
export const SUPPLY_CHECK = 'supply.check';
export const IMAGES_SCAN = 'images.scan';
export const CODE_SCAN = 'code.scan';
export const HISTORY_SCAN = 'history.scan';
export const PULLS_SCAN = 'pulls.scan';
export const SURFACE_CHECK = 'surface.check';
export const HOSTS_RESOLVE = 'hosts.resolve';
export const REPOS_DISCOVER = 'repos.discover';
export const MONITOR_COLLECT = 'monitor.collect';
export const MONITOR_CATALOG = 'monitor.catalog';
export const ADDRESSES_TRUNCATE = 'events.truncate_addresses';
export const AUDIT_UNIT_REVIEW = 'audit.unit_review';
export const AUDIT_DIFF_REVIEW = 'audit.diff_review';
export const CIEM_SCAN = 'ciem.scan';
export const DSPM_SCAN = 'dspm.scan';
export const PROBE_FUNCTIONS = 'probe.functions';
export const HOSTED_DRIFT = 'drift.hosted';
export const CRAWL_SITE = 'crawl.site';
export const SECRETS_LIVENESS = 'secrets.liveness';
export const DESKTOP_INTEGRITY = 'desktop.integrity';
export const SBOM_GENERATE = 'sbom.generate';
export const PQC_SCAN = 'pqc.scan';
export const PQC_TLS_PROBE = 'pqc.tls_probe';
export const CLOUD_POSTURE_SCAN = 'posture.cloud';
export const K8S_POSTURE_SCAN = 'posture.k8s';
export const HOST_CIS_SCAN = 'posture.host_cis';
export const NUCLEI_PASSIVE_SCAN = 'surface.nuclei_passive';
export const REDTEAM_MAP = 'redteam.map';
export const REDTEAM_TEST = 'redteam.test';
export const REDTEAM_AGENT = 'redteam.agent';
export const REDTEAM_OFFENSIVE = 'redteam.offensive';
export const SCAN_KINDS = [
  INVENTORY_SYNC,
  INTEL_MATCH,
  INTEL_REFRESH,
  ADDRESSES_REFRESH,
  DEPENDABOT_CHECK,
  SUPPLY_CHECK,
  IMAGES_SCAN,
  CODE_SCAN,
  HISTORY_SCAN,
  PULLS_SCAN,
  SURFACE_CHECK,
  HOSTS_RESOLVE,
  REPOS_DISCOVER,
  MONITOR_COLLECT,
  MONITOR_CATALOG,
  ADDRESSES_TRUNCATE,
  AUDIT_UNIT_REVIEW,
  AUDIT_DIFF_REVIEW,
  CIEM_SCAN,
  DSPM_SCAN,
  PROBE_FUNCTIONS,
  HOSTED_DRIFT,
  CRAWL_SITE,
  SECRETS_LIVENESS,
  DESKTOP_INTEGRITY,
  SBOM_GENERATE,
  PQC_SCAN,
  PQC_TLS_PROBE,
  CLOUD_POSTURE_SCAN,
  K8S_POSTURE_SCAN,
  HOST_CIS_SCAN,
  NUCLEI_PASSIVE_SCAN,
  REDTEAM_MAP,
  REDTEAM_TEST,
  REDTEAM_AGENT,
  REDTEAM_OFFENSIVE,
] as const;
export type ScanKind = (typeof SCAN_KINDS)[number];

const COLUMNS = Object.keys(jobSchema.shape);

/** The longest error text a scan job keeps. */
export const SCAN_ERROR_MAX_CHARACTERS = 10_000;
/** The error a job is given when its lease runs out. */
export const SCAN_LEASE_EXPIRED = 'lease expired';
/** The backoff after a failed attempt: 30 seconds, doubled per attempt, at most one hour. */
export const SCAN_BACKOFF_BASE_SECONDS = 30;
export const SCAN_BACKOFF_MAX_SECONDS = 3600;
/** A claim is stored as `system/<worker>` in 300 characters at most. */
export const SCAN_WORKER_MAX_CHARACTERS = 255;

/**
 * Error text as a scan job keeps it: its first 10000 UTF-16 code units, without the first half of
 * a character pair the cut would split, with every NUL and unpaired surrogate made storable. A
 * child process's stderr can hold either, and the failure must still be recorded.
 */
export function scanErrorText(text: string): string {
  let kept = text.slice(0, SCAN_ERROR_MAX_CHARACTERS);
  const last = kept.charCodeAt(kept.length - 1);
  if (text.length > SCAN_ERROR_MAX_CHARACTERS && last >= 0xd800 && last <= 0xdbff)
    kept = kept.slice(0, -1);
  return storableText(kept);
}

const workerSchema = identifierSchema.max(SCAN_WORKER_MAX_CHARACTERS);
const claimant = (worker: string) => 'system/' + worker;

function parse<S extends z.ZodType>(schema: S, input: unknown): z.output<S> {
  const parsed = schema.safeParse(input);
  if (!parsed.success)
    throw new PanoptesError('invalid_input', 'Unsupported scan or invalid input.');
  return parsed.data;
}

/** Claiming, renewing and finishing belong to the scanner process, which acts as the system. */
function scannerOnly(call: QueueCall): void {
  if (call.actor.kind !== 'system')
    throw new PanoptesError('forbidden', 'Only the scanner can run a scan job.');
}

async function refuseUnheld(db: Sql | TransactionSql, id: string): Promise<never> {
  const rows = await db`select 1 from scan_jobs where id = ${id}`;
  if (rows[0] === undefined) throw new PanoptesError('not_found', 'No scan job has this id.');
  throw new PanoptesError('conflict', 'This scanner does not hold the claim on this job.');
}

const enqueueSchema = z.strictObject({
  kind: z.enum(SCAN_KINDS),
  payload: jsonObjectSchema.optional(),
  dedupe_key: identifierSchema.optional(),
  priority: z.int().min(-100).max(100).default(0),
  max_attempts: z.int().min(1).max(10).default(3),
  lease_seconds: z.int().min(10).max(86_400).default(300),
  run_after: z.date().optional(),
});
const enqueuedSchema = jobSchema
  .pick({ id: true, kind: true, state: true })
  .extend({ deduplicated: z.boolean() });
export type EnqueuedScan = z.infer<typeof enqueuedSchema>;

/**
 * Queues a scan job and returns its id, kind and state. With a dedupe key that a queued or
 * claimed job already holds, inserts nothing and returns that job with deduplicated true. For the
 * scanner's schedule and for capabilities that admitted an administrator first.
 */
export async function enqueueScanJob(call: QueueCall, input: unknown): Promise<EnqueuedScan> {
  const isAdminOrSystem = call.actor.kind === 'system' || actorAllows(call.actor, 'admin');
  const requestedKind =
    typeof input === 'object' && input !== null && !Array.isArray(input)
      ? (input as Record<string, unknown>).kind
      : undefined;
  if (
    !isAdminOrSystem &&
    !(actorAllows(call.actor, 'run') && requestedKind === AUDIT_DIFF_REVIEW)
  ) {
    throw new PanoptesError('forbidden', 'Only an administrator or the scanner can queue a scan.');
  }
  const job = parse(enqueueSchema, input);
  const { db, now } = call;
  if (!isAdminOrSystem) {
    const rawRunId = typeof job.payload?.run_id === 'string' ? job.payload.run_id : null;
    if (rawRunId === null || !z.guid().safeParse(rawRunId).success) {
      throw new PanoptesError(
        'forbidden',
        'Only a policy-admitted CI gate audit run may be queued with run scope.'
      );
    }
    const [ciRun] = await db<{ id: string }[]>`
      select id
      from deep_audit_runs
      where id = ${rawRunId}::uuid
        and trigger_source = 'ci_gate'
        and state = 'queued'`;
    if (!ciRun) {
      throw new PanoptesError(
        'forbidden',
        'Only a policy-admitted CI gate audit run may be queued with run scope.'
      );
    }
  }
  // The conflict target repeats the predicate of the partial unique index on dedupe_key. A job
  // that holds the key is left as it is. xmax is 0 only for a row this statement inserted.
  const rows = await db`
    insert into scan_jobs (kind, payload, priority, run_after, max_attempts, lease_seconds,
                           dedupe_key, created_at)
    values (${job.kind}, ${db.json(job.payload ?? {})}, ${job.priority},
            ${job.run_after ?? now}, ${job.max_attempts}, ${job.lease_seconds},
            ${job.dedupe_key ?? null}, ${now})
    on conflict (dedupe_key) where dedupe_key is not null and state in ('queued', 'claimed')
    do update set dedupe_key = scan_jobs.dedupe_key
    returning id, kind, state, not (xmax = 0) as deduplicated`;
  return enqueuedSchema.parse(rows[0]);
}

const claimSchema = z.strictObject({
  kinds: z.array(identifierSchema).min(1).max(50),
  worker: workerSchema,
});

/**
 * Claims the next due queued job of the kinds named: the highest priority, then the longest due.
 * Counts the attempt and starts the lease. Returns the job, or null when none is due.
 */
export async function claimScanJob(call: QueueCall, input: unknown): Promise<Job | null> {
  scannerOnly(call);
  const { kinds, worker } = parse(claimSchema, input);
  const { db, now } = call;
  // SKIP LOCKED passes over a job another claim is taking, so concurrent claims each get a
  // different job or none, and none waits on another.
  const rows = await db`
    update scan_jobs set
      state = 'claimed',
      claimed_by = ${claimant(worker)},
      claimed_at = ${now},
      heartbeat_at = ${now},
      attempts = attempts + 1
    where state = 'queued' and id = (
      select id from scan_jobs
      where state = 'queued' and kind = any(${kinds}::text[])
        and run_after <= ${now}::timestamptz
      order by priority desc, run_after, id
      limit 1
      for update skip locked
    )
    returning ${db(COLUMNS)}`;
  return rows[0] === undefined ? null : jobFromRow(rows[0]);
}

const heldSchema = z.strictObject({ id: z.guid(), worker: workerSchema });

/** Renews the lease of a job this worker holds. */
export async function heartbeatScanJob(call: QueueCall, input: unknown): Promise<Job> {
  scannerOnly(call);
  const { id, worker } = parse(heldSchema, input);
  const { db } = call;
  const rows = await db`
    update scan_jobs set heartbeat_at = greatest(heartbeat_at, ${call.now}::timestamptz)
    where id = ${id} and state = 'claimed' and claimed_by = ${claimant(worker)}
      and heartbeat_at + lease_seconds * interval '1 second' > ${call.now}::timestamptz
    returning ${db(COLUMNS)}`;
  if (rows[0] === undefined) return refuseUnheld(db, id);
  return jobFromRow(rows[0]);
}

const completeSchema = heldSchema.extend({ result: jsonObjectSchema.optional() });

/** Marks a job this worker holds done, with an optional result object. */
export async function completeScanJob(call: QueueCall, input: unknown): Promise<Job> {
  scannerOnly(call);
  const { id, worker, result } = parse(completeSchema, input);
  const { db } = call;
  const rows = await db`
    update scan_jobs set
      state = 'done',
      finished_at = ${call.now},
      result = ${result === undefined ? null : db.json(result)},
      error = null
    where id = ${id} and state = 'claimed' and claimed_by = ${claimant(worker)}
      and heartbeat_at + lease_seconds * interval '1 second' > ${call.now}::timestamptz
    returning ${db(COLUMNS)}`;
  if (rows[0] === undefined) return refuseUnheld(db, id);
  return jobFromRow(rows[0]);
}

// Any length: the text is cut, so a failure is never refused for its size.
const failSchema = heldSchema.extend({ error: z.string() });

/**
 * Records that a job this worker holds failed. With attempts left it is queued again after the
 * backoff, its claim cleared; otherwise, or when another live job holds its dedupe key, it ends
 * failed. Either way it keeps the error text.
 */
export async function failScanJob(call: QueueCall, input: unknown): Promise<Job> {
  scannerOnly(call);
  const { id, worker, error } = parse(failSchema, input);
  const { db, now } = call;
  const rows = await db`
    with held as (
      select c.id,
             c.attempts < c.max_attempts and not exists (
               select 1 from scan_jobs live
               where live.dedupe_key = c.dedupe_key and live.id <> c.id
                 and live.state in ('queued', 'claimed')
             ) as requeue,
             least(${SCAN_BACKOFF_BASE_SECONDS}::int * power(2, greatest(c.attempts - 1, 0)),
                   ${SCAN_BACKOFF_MAX_SECONDS}::int) as backoff_seconds
      from scan_jobs c
      where c.id = ${id} and c.state = 'claimed' and c.claimed_by = ${claimant(worker)}
        and c.heartbeat_at + c.lease_seconds * interval '1 second' > ${now}::timestamptz
      for update of c
    )
    update scan_jobs j set
      state = case when h.requeue then 'queued' else 'failed' end,
      run_after = case when h.requeue
                       then ${now}::timestamptz + h.backoff_seconds * interval '1 second'
                       else j.run_after end,
      claimed_by = case when h.requeue then null else j.claimed_by end,
      claimed_at = case when h.requeue then null else j.claimed_at end,
      heartbeat_at = case when h.requeue then null else j.heartbeat_at end,
      finished_at = case when h.requeue then null else ${now}::timestamptz end,
      error = ${scanErrorText(error)}
    from held h
    where j.id = h.id
    returning ${db(COLUMNS.map((column) => 'j.' + column))}`;
  if (rows[0] === undefined) return refuseUnheld(db, id);
  return jobFromRow(rows[0]);
}

/**
 * Puts back every claimed job whose lease has run out. One with attempts left is queued again,
 * due at once, with its claim cleared; one without, or one whose dedupe key another live job
 * holds, ends failed. Either way its error is "lease expired". A job another transaction holds
 * locked is left for the next call. Returns how many jobs it changed.
 */
export async function reclaimScanJobs(db: Sql | TransactionSql, now: Date): Promise<number> {
  const rows = await db`
    with expired as (
      select c.id,
             c.attempts < c.max_attempts and not exists (
               select 1 from scan_jobs live
               where live.dedupe_key = c.dedupe_key and live.id <> c.id
                 and live.state in ('queued', 'claimed')
             ) as requeue
      from scan_jobs c
      where c.state = 'claimed'
        and c.heartbeat_at + c.lease_seconds * interval '1 second' < ${now}::timestamptz
      for update of c skip locked
    )
    update scan_jobs j set
      state = case when e.requeue then 'queued' else 'failed' end,
      run_after = case when e.requeue then ${now}::timestamptz else j.run_after end,
      claimed_by = case when e.requeue then null else j.claimed_by end,
      claimed_at = case when e.requeue then null else j.claimed_at end,
      heartbeat_at = case when e.requeue then null else j.heartbeat_at end,
      finished_at = case when e.requeue then null else ${now}::timestamptz end,
      error = ${SCAN_LEASE_EXPIRED}
    from expired e
    where j.id = e.id
    returning j.id`;
  return rows.length;
}
