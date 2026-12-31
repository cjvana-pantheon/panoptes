// Unified multi-channel alert & ticketing sink dispatcher.
// Reads enabled alert_sinks, decrypts credentials via AES-256-GCM secret box, enforces
// per-sink hourly rate caps & deduplication, executes retries with bounded backoff outside
// any DB transaction, and writes append-only alert_sink_deliveries audit rows.
import { setTimeout as delay } from 'node:timers/promises';
import {
  type AlertSinkSubjectKind,
  INBOX_LABELS,
  type InboxNotice,
  SEVERITIES,
  alertSinkRow,
  alertSinkSecretRow,
  inboxNoticeSchema,
  inboxSummary,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { alertSinkSecretAad, openOpaqueSecret, readModelKeyEncryptionKey } from '@panoptes/models';
import { discordPayload } from '../inbox-discord.js';
import { RESOLVE_LEDGER_PREFIX, incidentUpdates } from './incidents.js';
import { sendJiraNotification } from './jira.js';
import { sendLinearNotification } from './linear.js';
import {
  RETRY_AFTER,
  noticeIsOperational,
  noticeRank,
  noticeSeverity,
  noticeStillOpen,
} from './notices.js';
import { sendOpsgenieNotification } from './opsgenie.js';
import { sendPagerDutyNotification } from './pagerduty.js';
import { sendSiemNotification } from './siem.js';
import { sendSlackNotification } from './slack.js';
import {
  SinkSsrfError,
  parseRetryAfterMs,
  parseSinkHostAllowlist,
  pinnedSinkPost,
  validateSinkUrl,
} from './ssrf.js';
import { sendTeamsNotification } from './teams.js';
import {
  SEVERITY_RANK,
  type SinkDeliveryRecord,
  type SinkMessage,
  type SinkSendResult,
  type SinkTransportOptions,
  buildSafeDeepLink,
} from './types.js';
import { sendGenericWebhookNotification } from './webhook.js';

const DEFAULT_HOURLY_CAP = 60;
const MAX_WORK_PER_CYCLE = 25;
const MAX_ATTEMPTS = 3;
const BASE_RETRY_BACKOFF_MS = 500;
const MAX_RETRY_BACKOFF_MS = 5_000;
const DEFAULT_FLAP_COOLDOWN_MS = 300_000;
const DEFAULT_FLAP_MAX_ENTRIES = 4_096;
const DEFAULT_CIRCUIT_FAILURE_THRESHOLD = 5;
const DEFAULT_CIRCUIT_BASE_COOLDOWN_MS = 30_000;
const DEFAULT_CIRCUIT_MAX_COOLDOWN_MS = 900_000;
const DEFAULT_CIRCUIT_BACKOFF_MULTIPLIER = 2;
const DEFAULT_CIRCUIT_MAX_SINKS = 1_024;
const DISCORD_WEBHOOK_PATH =
  /^\/api\/(?:v10\/)?webhooks\/[1-9][0-9]{15,19}\/[A-Za-z0-9_.-]{16,256}$/;

/** Computes bounded deterministic exponential backoff in milliseconds for 1-indexed attempts. */
export function computeExponentialBackoffMs(
  attempt: number,
  baseMs = BASE_RETRY_BACKOFF_MS,
  maxMs = MAX_RETRY_BACKOFF_MS
): number {
  const safeAttempt = Math.max(1, Math.floor(attempt));
  const safeBase = Math.max(0, baseMs);
  const safeMax = Math.max(safeBase, maxMs);
  return Math.min(safeMax, Math.round(safeBase * 2 ** (safeAttempt - 1)));
}

// ---------------------------------------------------------------------------
// Deterministic Flapping / Duplicate Alert Suppression Window
// ---------------------------------------------------------------------------

export interface AlertFlapSuppressorOptions {
  readonly cooldownMs?: number;
  readonly maxEntries?: number;
}

export interface FlapSuppressionCheck {
  readonly suppressed: boolean;
  readonly remainingMs: number;
  readonly suppressedCount: number;
}

interface FlapEntry {
  lastSentAtMs: number;
  suppressedCount: number;
}

/**
 * Deterministic in-memory flapping and duplicate alert suppressor keyed by
 * `(sinkId, action, key)` with configurable cooldown and bounded memory.
 *
 * Distinguishes `trigger` from `resolve` actions so incident resolution events
 * are never blocked by a recent trigger cooldown while repeated triggers or
 * repeated resolves within the cooldown window are suppressed.
 */
export class AlertFlapSuppressor {
  readonly cooldownMs: number;
  readonly maxEntries: number;
  private readonly entries = new Map<string, FlapEntry>();

  constructor(options: AlertFlapSuppressorOptions = {}) {
    const rawCooldown = options.cooldownMs ?? DEFAULT_FLAP_COOLDOWN_MS;
    this.cooldownMs =
      Number.isFinite(rawCooldown) && rawCooldown >= 0
        ? Math.floor(rawCooldown)
        : DEFAULT_FLAP_COOLDOWN_MS;
    const rawMax = options.maxEntries ?? DEFAULT_FLAP_MAX_ENTRIES;
    this.maxEntries =
      Number.isFinite(rawMax) && rawMax >= 1 ? Math.floor(rawMax) : DEFAULT_FLAP_MAX_ENTRIES;
  }

  private key(sinkId: string, dedupKey: string, action: 'trigger' | 'resolve' = 'trigger'): string {
    return `${sinkId}\0${action}\0${dedupKey}`;
  }

  /** Evaluates whether `(sinkId, dedupKey, action)` is still inside the cooldown window. */
  check(
    sinkId: string,
    dedupKey: string,
    nowMs: number,
    action: 'trigger' | 'resolve' = 'trigger'
  ): FlapSuppressionCheck {
    if (this.cooldownMs <= 0) {
      return { suppressed: false, remainingMs: 0, suppressedCount: 0 };
    }
    const mapKey = this.key(sinkId, dedupKey, action);
    const existing = this.entries.get(mapKey);
    if (!existing) {
      return { suppressed: false, remainingMs: 0, suppressedCount: 0 };
    }
    const elapsed = nowMs - existing.lastSentAtMs;
    if (elapsed < 0 || elapsed >= this.cooldownMs) {
      this.entries.delete(mapKey);
      return { suppressed: false, remainingMs: 0, suppressedCount: 0 };
    }
    existing.suppressedCount += 1;
    // Refresh insertion order for LRU eviction.
    this.entries.delete(mapKey);
    this.entries.set(mapKey, existing);
    return {
      suppressed: true,
      remainingMs: this.cooldownMs - elapsed,
      suppressedCount: existing.suppressedCount,
    };
  }

  /** Records a successful delivery to start or refresh the cooldown window. */
  recordSent(
    sinkId: string,
    dedupKey: string,
    nowMs: number,
    action: 'trigger' | 'resolve' = 'trigger'
  ): void {
    if (this.cooldownMs <= 0) return;
    const mapKey = this.key(sinkId, dedupKey, action);
    this.entries.delete(mapKey);
    this.entries.set(mapKey, { lastSentAtMs: nowMs, suppressedCount: 0 });
    if (this.entries.size > this.maxEntries) {
      this.prune(nowMs);
      while (this.entries.size > this.maxEntries) {
        const oldestKey = this.entries.keys().next().value;
        if (oldestKey === undefined) break;
        this.entries.delete(oldestKey);
      }
    }
  }

  /** Removes entries whose cooldown window has expired as of `nowMs`. */
  prune(nowMs: number): number {
    let removed = 0;
    for (const [k, entry] of this.entries) {
      const elapsed = nowMs - entry.lastSentAtMs;
      if (elapsed < 0 || elapsed >= this.cooldownMs) {
        this.entries.delete(k);
        removed += 1;
      }
    }
    return removed;
  }

  /** Clears suppression state for a single sink or for all sinks. */
  reset(sinkId?: string): void {
    if (sinkId === undefined) {
      this.entries.clear();
      return;
    }
    const prefix = `${sinkId}\0`;
    for (const k of this.entries.keys()) {
      if (k.startsWith(prefix)) this.entries.delete(k);
    }
  }

  get size(): number {
    return this.entries.size;
  }
}

// ---------------------------------------------------------------------------
// Per-Sink Circuit Breaker & Exponential Backoff State Helper
// ---------------------------------------------------------------------------

export type SinkCircuitState = 'closed' | 'open' | 'half_open';

export interface SinkCircuitBreakerOptions {
  readonly failureThreshold?: number;
  readonly baseCooldownMs?: number;
  readonly maxCooldownMs?: number;
  readonly backoffMultiplier?: number;
  readonly halfOpenMaxProbes?: number;
  readonly maxSinks?: number;
}

export interface SinkCircuitDecision {
  readonly allowed: boolean;
  readonly state: SinkCircuitState;
  readonly retryAfterMs: number;
  readonly consecutiveFailures: number;
  readonly tripCount: number;
}

export interface SinkCircuitSnapshot {
  readonly state: SinkCircuitState;
  readonly consecutiveFailures: number;
  readonly tripCount: number;
  readonly openUntilMs: number | null;
  readonly lastFailureAtMs: number | null;
  readonly lastSuccessAtMs: number | null;
}

interface CircuitRecord {
  state: SinkCircuitState;
  consecutiveFailures: number;
  tripCount: number;
  openUntilMs: number | null;
  halfOpenInFlight: number;
  lastFailureAtMs: number | null;
  lastSuccessAtMs: number | null;
}

/**
 * Per-sink circuit breaker with exponential backoff cooldowns (`closed` -> `open` -> `half_open`).
 * Isolates failing downstream endpoints so one dead webhook or SIEM target cannot stall delivery
 * to healthy alert sinks.
 */
export class SinkCircuitBreaker {
  readonly failureThreshold: number;
  readonly baseCooldownMs: number;
  readonly maxCooldownMs: number;
  readonly backoffMultiplier: number;
  readonly halfOpenMaxProbes: number;
  readonly maxSinks: number;
  private readonly states = new Map<string, CircuitRecord>();

  constructor(options: SinkCircuitBreakerOptions = {}) {
    const rawThreshold = options.failureThreshold ?? DEFAULT_CIRCUIT_FAILURE_THRESHOLD;
    this.failureThreshold =
      Number.isFinite(rawThreshold) && rawThreshold >= 1
        ? Math.floor(rawThreshold)
        : DEFAULT_CIRCUIT_FAILURE_THRESHOLD;

    const rawBase = options.baseCooldownMs ?? DEFAULT_CIRCUIT_BASE_COOLDOWN_MS;
    this.baseCooldownMs =
      Number.isFinite(rawBase) && rawBase >= 1
        ? Math.floor(rawBase)
        : DEFAULT_CIRCUIT_BASE_COOLDOWN_MS;

    const rawMax = options.maxCooldownMs ?? DEFAULT_CIRCUIT_MAX_COOLDOWN_MS;
    this.maxCooldownMs = Math.max(
      this.baseCooldownMs,
      Number.isFinite(rawMax) && rawMax >= 1 ? Math.floor(rawMax) : DEFAULT_CIRCUIT_MAX_COOLDOWN_MS
    );

    const rawMult = options.backoffMultiplier ?? DEFAULT_CIRCUIT_BACKOFF_MULTIPLIER;
    this.backoffMultiplier =
      Number.isFinite(rawMult) && rawMult >= 1 ? rawMult : DEFAULT_CIRCUIT_BACKOFF_MULTIPLIER;

    const rawProbes = options.halfOpenMaxProbes ?? 1;
    this.halfOpenMaxProbes =
      Number.isFinite(rawProbes) && rawProbes >= 1 ? Math.floor(rawProbes) : 1;

    const rawMaxSinks = options.maxSinks ?? DEFAULT_CIRCUIT_MAX_SINKS;
    this.maxSinks =
      Number.isFinite(rawMaxSinks) && rawMaxSinks >= 1
        ? Math.floor(rawMaxSinks)
        : DEFAULT_CIRCUIT_MAX_SINKS;
  }

  private getOrCreate(sinkId: string): CircuitRecord {
    let rec = this.states.get(sinkId);
    if (rec) {
      this.states.delete(sinkId);
      this.states.set(sinkId, rec);
      return rec;
    }
    rec = {
      state: 'closed',
      consecutiveFailures: 0,
      tripCount: 0,
      openUntilMs: null,
      halfOpenInFlight: 0,
      lastFailureAtMs: null,
      lastSuccessAtMs: null,
    };
    this.states.set(sinkId, rec);
    while (this.states.size > this.maxSinks) {
      const oldest = this.states.keys().next().value;
      if (oldest === undefined || oldest === sinkId) break;
      this.states.delete(oldest);
    }
    return rec;
  }

  /**
   * Checks whether `sinkId` may attempt a delivery at `nowMs`. Transitions an `open` circuit
   * whose cooldown has elapsed to `half_open` and reserves one probe slot.
   */
  canExecute(sinkId: string, nowMs: number): SinkCircuitDecision {
    const rec = this.states.get(sinkId);
    if (!rec || rec.state === 'closed') {
      return {
        allowed: true,
        state: 'closed',
        retryAfterMs: 0,
        consecutiveFailures: rec?.consecutiveFailures ?? 0,
        tripCount: rec?.tripCount ?? 0,
      };
    }
    if (rec.state === 'open') {
      if (rec.openUntilMs !== null && nowMs < rec.openUntilMs) {
        return {
          allowed: false,
          state: 'open',
          retryAfterMs: rec.openUntilMs - nowMs,
          consecutiveFailures: rec.consecutiveFailures,
          tripCount: rec.tripCount,
        };
      }
      rec.state = 'half_open';
      rec.openUntilMs = null;
      rec.halfOpenInFlight = 1;
      return {
        allowed: true,
        state: 'half_open',
        retryAfterMs: 0,
        consecutiveFailures: rec.consecutiveFailures,
        tripCount: rec.tripCount,
      };
    }
    // half_open
    if (rec.halfOpenInFlight < this.halfOpenMaxProbes) {
      rec.halfOpenInFlight += 1;
      return {
        allowed: true,
        state: 'half_open',
        retryAfterMs: 0,
        consecutiveFailures: rec.consecutiveFailures,
        tripCount: rec.tripCount,
      };
    }
    return {
      allowed: false,
      state: 'half_open',
      retryAfterMs: 1_000,
      consecutiveFailures: rec.consecutiveFailures,
      tripCount: rec.tripCount,
    };
  }

  /** Releases an unused half-open probe slot (e.g. if aborted before delivery ran). */
  releaseProbe(sinkId: string): void {
    const rec = this.states.get(sinkId);
    if (!rec || rec.state !== 'half_open') return;
    rec.halfOpenInFlight = Math.max(0, rec.halfOpenInFlight - 1);
  }

  /** Records a successful delivery, closing the circuit and resetting backoff counters. */
  recordSuccess(sinkId: string, nowMs: number): SinkCircuitSnapshot {
    const rec = this.getOrCreate(sinkId);
    rec.state = 'closed';
    rec.consecutiveFailures = 0;
    rec.tripCount = 0;
    rec.openUntilMs = null;
    rec.halfOpenInFlight = 0;
    rec.lastSuccessAtMs = nowMs;
    return this.snapshotOf(rec, nowMs);
  }

  /**
   * Records a failed delivery. Opens the circuit with exponential backoff once the failure
   * threshold is reached or immediately when a half-open probe fails.
   */
  recordFailure(
    sinkId: string,
    nowMs: number,
    options: { readonly retryAfterMs?: number | null } = {}
  ): SinkCircuitSnapshot {
    const rec = this.getOrCreate(sinkId);
    rec.consecutiveFailures += 1;
    rec.lastFailureAtMs = nowMs;

    if (rec.state === 'half_open' || rec.consecutiveFailures >= this.failureThreshold) {
      rec.state = 'open';
      rec.halfOpenInFlight = 0;
      rec.tripCount += 1;
      const expCooldown = Math.min(
        this.maxCooldownMs,
        Math.round(this.baseCooldownMs * this.backoffMultiplier ** (rec.tripCount - 1))
      );
      const hintMs =
        options.retryAfterMs !== undefined &&
        options.retryAfterMs !== null &&
        Number.isFinite(options.retryAfterMs) &&
        options.retryAfterMs > 0
          ? options.retryAfterMs
          : 0;
      const cooldown = Math.min(this.maxCooldownMs, Math.max(expCooldown, hintMs));
      rec.openUntilMs = nowMs + cooldown;
    }

    return this.snapshotOf(rec, nowMs);
  }

  /** Returns a read-only snapshot of a sink's circuit state without mutating it. */
  getState(sinkId: string, nowMs?: number): SinkCircuitSnapshot {
    const rec = this.states.get(sinkId);
    if (!rec) {
      return {
        state: 'closed',
        consecutiveFailures: 0,
        tripCount: 0,
        openUntilMs: null,
        lastFailureAtMs: null,
        lastSuccessAtMs: null,
      };
    }
    return this.snapshotOf(rec, nowMs);
  }

  private snapshotOf(rec: CircuitRecord, nowMs?: number): SinkCircuitSnapshot {
    const effectiveState: SinkCircuitState =
      rec.state === 'open' &&
      nowMs !== undefined &&
      rec.openUntilMs !== null &&
      nowMs >= rec.openUntilMs
        ? 'half_open'
        : rec.state;
    return {
      state: effectiveState,
      consecutiveFailures: rec.consecutiveFailures,
      tripCount: rec.tripCount,
      openUntilMs: rec.openUntilMs,
      lastFailureAtMs: rec.lastFailureAtMs,
      lastSuccessAtMs: rec.lastSuccessAtMs,
    };
  }

  reset(sinkId?: string): void {
    if (sinkId === undefined) {
      this.states.clear();
      return;
    }
    this.states.delete(sinkId);
  }

  get size(): number {
    return this.states.size;
  }
}

export const defaultAlertFlapSuppressor = new AlertFlapSuppressor();
export const defaultSinkCircuitBreaker = new SinkCircuitBreaker();

/** Resets process-wide default flap-suppression and circuit-breaker state (for tests). */
export function resetDefaultDispatchState(): void {
  defaultAlertFlapSuppressor.reset();
  defaultSinkCircuitBreaker.reset();
}

export interface SinkDispatchOptions extends SinkTransportOptions {
  readonly maxAttempts?: number;
  readonly hourlyCap?: number;
  readonly sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly flapSuppressor?: AlertFlapSuppressor;
  readonly circuitBreaker?: SinkCircuitBreaker;
}

async function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return;
  await delay(ms, undefined, { ...(signal ? { signal } : {}) }).catch(() => undefined);
}

async function sendDiscordSinkNotification(
  webhookUrl: string,
  message: SinkMessage,
  now: Date,
  options: SinkTransportOptions = {}
): Promise<SinkSendResult> {
  let target;
  try {
    target = await validateSinkUrl(webhookUrl, {
      allowedHosts: ['discord.com'],
      ...(options.resolve ? { resolve: options.resolve } : {}),
    });
    if (!DISCORD_WEBHOOK_PATH.test(target.url.pathname)) {
      throw new SinkSsrfError('invalid_path', 'Discord webhook path is malformed');
    }
  } catch (error) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: error instanceof SinkSsrfError ? error.code : 'invalid_url',
      retryable: false,
    };
  }
  const content = [
    `[${message.severity.toUpperCase()}] Panoptes`,
    message.title,
    message.summary,
    message.deepLink ? `<${message.deepLink}>` : null,
  ]
    .filter(Boolean)
    .join(' - ')
    .slice(0, 1900);
  const body = JSON.stringify({ content, allowed_mentions: { parse: [] } });
  try {
    const res = await pinnedSinkPost(target, {
      headers: { 'content-type': 'application/json' },
      body,
      timeoutMs: options.timeoutMs ?? 5_000,
      maxResponseBytes: 8 * 1024,
      ...(options.signal ? { signal: options.signal } : {}),
      ...(options.fetcher ? { fetcher: options.fetcher } : {}),
    });
    if (res.status >= 300 && res.status < 400) {
      return {
        status: 'failed',
        httpStatus: res.status,
        externalRef: null,
        retryAfterMs: null,
        errorClass: 'redirect_refused',
        retryable: false,
      };
    }
    if (res.status === 200 || res.status === 204) {
      return {
        status: 'sent',
        httpStatus: res.status,
        externalRef: 'discord:ok',
        retryAfterMs: null,
        errorClass: null,
        retryable: false,
      };
    }
    if (res.status === 429) {
      return {
        status: 'rate_limited',
        httpStatus: 429,
        externalRef: null,
        retryAfterMs: parseRetryAfterMs(res.headers, now.getTime()) ?? 60_000,
        errorClass: 'rate_limited',
        retryable: true,
      };
    }
    const retryable = res.status === 408 || res.status >= 500;
    return {
      status: 'failed',
      httpStatus: res.status,
      externalRef: null,
      retryAfterMs: null,
      errorClass: retryable ? 'unavailable' : 'refused',
      retryable,
    };
  } catch {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'unreachable',
      retryable: true,
    };
  }
}

async function sendOnce(
  sink: SinkDeliveryRecord,
  secret: string,
  message: SinkMessage,
  now: Date,
  options: SinkTransportOptions
): Promise<SinkSendResult> {
  switch (sink.kind) {
    case 'slack':
      return sendSlackNotification(secret, message, now, options);
    case 'pagerduty':
      return sendPagerDutyNotification(secret, message, now, options);
    case 'linear':
      return sendLinearNotification(secret, sink.targetConfig, message, now, options);
    case 'jira':
      return sendJiraNotification(secret, sink.targetConfig, message, now, options);
    case 'webhook':
      return sendGenericWebhookNotification(secret, sink.targetConfig, message, now, options);
    case 'discord':
      return sendDiscordSinkNotification(secret, message, now, options);
    case 'teams':
      return sendTeamsNotification(secret, message, now, options);
    case 'opsgenie':
      return sendOpsgenieNotification(secret, sink.targetConfig, message, now, options);
    case 'siem':
      return sendSiemNotification(secret, sink.targetConfig, message, now, options);
  }
}

/**
 * Identifies one event in the delivery ledger. `dedupKey` can't: it stays the same for later
 * events of one kind on a record, so PagerDuty and Opsgenie update the incident they have.
 */
function ledgerKey(message: SinkMessage): string {
  if (message.ledgerKey !== undefined) return message.ledgerKey;
  return message.noticeId === null ? message.dedupKey : `panoptes:notice:${message.noticeId}`;
}

/**
 * Dispatches one message to one sink with optional flapping/duplicate suppression,
 * per-sink circuit breaking, and bounded exponential backoff retries on transient
 * 429 / 5xx / network errors.
 */
export async function deliverToSink(
  sink: SinkDeliveryRecord,
  secret: string,
  message: SinkMessage,
  now: Date,
  options: SinkDispatchOptions = {}
): Promise<SinkSendResult & { readonly attempts: number }> {
  const nowMs = now.getTime();
  const action = message.action ?? 'trigger';

  if (options.flapSuppressor && message.subjectKind !== 'test') {
    const flap = options.flapSuppressor.check(sink.id, ledgerKey(message), nowMs, action);
    if (flap.suppressed) {
      return {
        status: 'skipped',
        httpStatus: null,
        externalRef: null,
        retryAfterMs: flap.remainingMs,
        errorClass: 'flap_suppressed',
        retryable: false,
        attempts: 0,
      };
    }
  }

  if (options.signal?.aborted) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'aborted',
      retryable: true,
      attempts: 0,
    };
  }

  let halfOpenProbe = false;
  if (options.circuitBreaker) {
    const gate = options.circuitBreaker.canExecute(sink.id, nowMs);
    if (!gate.allowed) {
      return {
        status: 'skipped',
        httpStatus: null,
        externalRef: null,
        retryAfterMs: gate.retryAfterMs,
        errorClass: 'circuit_open',
        retryable: true,
        attempts: 0,
      };
    }
    halfOpenProbe = gate.state === 'half_open';
  }

  const configuredMax = Math.max(1, Math.min(5, options.maxAttempts ?? MAX_ATTEMPTS));
  const maxAttempts = halfOpenProbe ? 1 : configuredMax;
  const sleep = options.sleep ?? defaultSleep;
  let last: SinkSendResult = {
    status: 'failed',
    httpStatus: null,
    externalRef: null,
    retryAfterMs: null,
    errorClass: 'unreachable',
    retryable: false,
  };
  let attempts = 0;
  let circuitSettled = false;

  try {
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      if (options.signal?.aborted) {
        return { ...last, attempts: Math.max(1, attempts) };
      }
      attempts = attempt;
      last = await sendOnce(sink, secret, message, now, options);
      if (last.status === 'sent' || !last.retryable || attempt === maxAttempts) {
        break;
      }
      const backoff = Math.min(
        MAX_RETRY_BACKOFF_MS,
        last.retryAfterMs ?? computeExponentialBackoffMs(attempt)
      );
      await sleep(backoff, options.signal);
    }

    if (last.status === 'sent') {
      options.circuitBreaker?.recordSuccess(sink.id, nowMs);
      circuitSettled = true;
      if (message.subjectKind !== 'test') {
        options.flapSuppressor?.recordSent(sink.id, ledgerKey(message), nowMs, action);
      }
    } else if (attempts > 0) {
      options.circuitBreaker?.recordFailure(sink.id, nowMs, {
        retryAfterMs: last.retryAfterMs,
      });
      circuitSettled = true;
    }

    return { ...last, attempts: Math.max(1, attempts) };
  } finally {
    if (halfOpenProbe && !circuitSettled) {
      options.circuitBreaker?.releaseProbe(sink.id);
    }
  }
}

function noticeSubjectKind(notice: InboxNotice): AlertSinkSubjectKind {
  if (notice.kind === 'test') return 'test';
  if (notice.subject === 'finding') return 'finding';
  if (notice.subject === 'alert' || notice.subject === 'detection') return 'alert';
  if (notice.subject === 'case') return 'case';
  return 'notice';
}

const RECORD_NAMES: Partial<Record<InboxNotice['subject'], string>> = {
  case: 'case',
  finding: 'finding',
  alert: 'alert',
  detection: 'runtime detection',
  response: 'response',
};

/** Names the record by type and short id. Its title stays in Panoptes. */
function noticeReference(notice: InboxNotice): string | undefined {
  const name = RECORD_NAMES[notice.subject];
  return name && notice.subject_id ? `${name} ${notice.subject_id.slice(0, 8)}` : undefined;
}

/** Converts an InboxNotice into a closed-vocabulary SinkMessage safe for external delivery. */
export function noticeToSinkMessage(
  notice: InboxNotice,
  publicUrl: string | undefined
): SinkMessage {
  const parsed = inboxNoticeSchema.parse(notice);
  const { message, href } = inboxSummary(parsed);
  // Reuse discordPayload validation path to confirm closed-vocabulary formatting stays clean.
  void discordPayload(parsed, null);
  const subjectKind = noticeSubjectKind(parsed);
  const severity = noticeSeverity(parsed);
  const dedupKey =
    parsed.subject_id !== null
      ? `panoptes:${subjectKind}:${parsed.subject_id}:${parsed.kind}`
      : parsed.kind === 'unanswered'
        ? 'panoptes:unanswered'
        : `panoptes:notice:${parsed.id}`;
  const reference = noticeReference(parsed);
  const about = reference ?? (parsed.kind === 'test' ? 'Test' : INBOX_LABELS[parsed.kind]);
  return {
    subjectKind,
    subjectId: parsed.subject_id,
    noticeId: parsed.id,
    topic: parsed.kind,
    severity,
    title: message,
    summary: `${about.charAt(0).toUpperCase()}${about.slice(1)}, severity ${severity}`,
    ...(reference ? { reference } : {}),
    dedupKey: dedupKey.slice(0, 255),
    deepLink: buildSafeDeepLink(publicUrl, href),
    occurredAt: parsed.created_at,
  };
}

interface PendingDeliveryWork {
  readonly sink: SinkDeliveryRecord;
  readonly secret: string | null;
  readonly secretError: string | null;
  readonly message: SinkMessage;
  readonly rateLimited: boolean;
}

/**
 * Loads what each sink still has to send, most severe first. A notice stays pending until it is
 * sent, its record no longer needs anyone, its retries run out, or it is a day old.
 */
async function pendingMessages(
  db: Sql,
  sinkIds: readonly string[],
  now: Date,
  publicUrl: string | undefined
): Promise<Map<string, SinkMessage[]>> {
  const pending = new Map<string, SinkMessage[]>();
  if (sinkIds.length === 0) return pending;
  const rows = await db`
    select s.id as sink_id, p.*
    from alert_sinks s
    left join alert_sink_secrets secret on secret.sink_id = s.id
    cross join lateral (
      select n.*, ${noticeRank(db)} as rank
      from inbox_notices n
      cross join lateral (
        -- A new credential deserves a fresh start, so earlier failures don't count.
        select count(*)::int as failures, max(d.delivered_at) as last_at
        from alert_sink_deliveries d
        where d.sink_id = s.id and d.notice_id = n.id
          and d.status in ('failed', 'rate_limited')
          and d.error_class is distinct from 'hourly_cap_exceeded'
          and d.delivered_at >= coalesce(secret.updated_at, '-infinity')
      ) tried
      where n.created_at >= greatest(${now}::timestamptz - interval '24 hours', s.created_at)
        and n.kind <> 'test'
        and (n.kind = any(s.topics)
          -- The topic for new cases takes escalations too, but a tracker gets one ticket for a case.
          or (n.kind = 'case_raised' and 'case_opened' = any(s.topics)
            and (s.kind not in ('jira', 'linear') or not (
              exists (
                select 1 from inbox_notices opened
                where opened.kind = 'case_opened' and opened.event_key = n.subject_id
                  and opened.created_at >= greatest(
                    ${now}::timestamptz - interval '24 hours', s.created_at)
                  and array_position(${[...SEVERITIES]}::text[], opened.severity)
                    >= array_position(${[...SEVERITIES]}::text[], s.min_severity))
              or exists (
                select 1 from alert_sink_deliveries d
                where d.sink_id = s.id and d.subject_id = n.subject_id and d.notice_id <> n.id
                  and (d.status = 'sent' or d.error_class in ('unreachable', 'malformed')))))))
        and (${noticeIsOperational(db)}
          or ${noticeRank(db)} >= array_position(${[...SEVERITIES]}::text[], s.min_severity))
        and (tried.failures = 0
          or tried.last_at + (${RETRY_AFTER}::interval[])[tried.failures] <= ${now})
        and not exists (
          select 1 from alert_sink_deliveries d
          where d.sink_id = s.id and d.notice_id = n.id
            and (d.status = 'sent'
              -- The ticket may exist, and these two would open a second one.
              or (s.kind in ('jira', 'linear') and d.error_class in ('unreachable', 'malformed')))
        )
        and ${noticeStillOpen(db, now)}
      order by rank desc, n.created_at, n.id
      limit ${MAX_WORK_PER_CYCLE}
    ) p
    where s.id = any(${[...sinkIds]}::uuid[])
    order by p.rank desc, p.created_at, p.id`;
  for (const row of rows) {
    const sinkId = String(row.sink_id);
    const message = noticeToSinkMessage(inboxNoticeSchema.parse(row), publicUrl);
    const queue = pending.get(sinkId);
    if (queue) queue.push(message);
    else pending.set(sinkId, [message]);
  }
  return pending;
}

/**
 * Runs one pass of the multi-channel alert sink dispatcher:
 * 1. Acquires a session-level PostgreSQL advisory lock so concurrent worker replicas never
 *    double-dispatch the same notice or queued test.
 * 2. Processes queued `sinks.test` rows for enabled or test-requested sinks.
 * 3. Resolves the PagerDuty incidents whose record has closed, outside the hourly cap.
 * 4. Sends pending inbox notices to the enabled `alert_sinks` that match on topic & severity, taking
 *    turns between sinks. Notices over the hourly cap wait without a ledger row.
 * Keeps DB transactions short and never holds an open transaction across outbound HTTP calls.
 */
export async function runAlertSinksCycle(
  db: Sql,
  now: Date,
  env: Readonly<Record<string, string | undefined>>,
  options: SinkDispatchOptions = {}
): Promise<number> {
  if (options.signal?.aborted) return 0;

  // Serialize multi-replica alert sink cycles with a session-level advisory lock held on one
  // reserved connection (zero open DB transactions during outbound HTTP calls).
  const lockConn = await db.reserve();
  let lockAcquired = false;
  try {
    const [lockRow] = await lockConn<{ locked: boolean }[]>`
      select pg_try_advisory_lock(hashtextextended('alert_sinks.dispatch', 0)) as locked`;
    if (lockRow?.locked !== true) return 0;
    lockAcquired = true;
    return await runAlertSinksCycleLocked(db, now, env, options);
  } finally {
    if (lockAcquired) {
      await lockConn`select pg_advisory_unlock(hashtextextended('alert_sinks.dispatch', 0))`.catch(
        () => undefined
      );
    }
    lockConn.release();
  }
}

/** Marks sinks that hold notices for the hourly cap. A real delivery error stays visible. */
async function showCappedSinks(db: Sql, sinkIds: readonly string[]): Promise<void> {
  await db`
    update alert_sinks
    set last_error = case when id = any(${[...sinkIds]}::uuid[]) then 'hourly_cap_exceeded' end
    where case when id = any(${[...sinkIds]}::uuid[])
      then last_error is null
      else last_error = 'hourly_cap_exceeded' end`;
}

async function runAlertSinksCycleLocked(
  db: Sql,
  now: Date,
  env: Readonly<Record<string, string | undefined>>,
  options: SinkDispatchOptions = {}
): Promise<number> {
  if (options.signal?.aborted) return 0;

  // Fast exit when no alert sinks exist at all (zero overhead for Discord-only desks).
  const sinkRows = await db`
    select * from alert_sinks
    where coalesce((target_config->>'deleted')::boolean, false) = false
    order by created_at asc, id asc`;
  if (sinkRows.length === 0) return 0;

  const sinks = sinkRows.map((row) => {
    const parsed = alertSinkRow.parse(row);
    return {
      id: parsed.id,
      kind: parsed.kind,
      name: parsed.name,
      enabled: parsed.enabled,
      minSeverity: parsed.min_severity,
      topics: parsed.topics,
      targetConfig: parsed.target_config,
    } satisfies SinkDeliveryRecord;
  });

  const sinkIds = sinks.map((s) => s.id);
  const queuedTests = await db<
    { id: string; sink_id: string; dedup_key: string; delivered_at: Date }[]
  >`
    select d.id, d.sink_id, d.dedup_key, d.delivered_at
    from alert_sink_deliveries d
    where d.sink_id = any(${sinkIds}::uuid[])
      and d.status = 'queued'
      and d.subject_kind = 'test'
      and d.delivered_at >= ${now}::timestamptz - interval '1 hour'
      and not exists (
        select 1 from alert_sink_deliveries done
        where done.sink_id = d.sink_id
          and done.dedup_key = d.dedup_key
          and done.status <> 'queued'
      )
    order by d.delivered_at asc, d.id asc
    limit 10`;

  const secretRows = await db`
    select * from alert_sink_secrets where sink_id = any(${sinkIds}::uuid[])`;
  const secretsBySink = new Map(
    secretRows.map((row) => {
      const parsed = alertSinkSecretRow.parse(row);
      return [parsed.sink_id, parsed] as const;
    })
  );

  const flapSuppressor = options.flapSuppressor ?? defaultAlertFlapSuppressor;
  const circuitBreaker = options.circuitBreaker ?? defaultSinkCircuitBreaker;
  for (const [sinkId, secret] of secretsBySink) {
    const { lastFailureAtMs } = circuitBreaker.getState(sinkId);
    if (lastFailureAtMs !== null && secret.updated_at.getTime() > lastFailureAtMs) {
      circuitBreaker.reset(sinkId);
    }
  }
  const readySinks = sinks.filter(
    (s) => s.enabled && circuitBreaker.getState(s.id, now.getTime()).state !== 'open'
  );
  const pending = await pendingMessages(
    db,
    readySinks.map((s) => s.id),
    now,
    env.PANOPTES_PUBLIC_URL
  );
  const incidents = await incidentUpdates(
    db,
    readySinks.filter((s) => s.kind === 'pagerduty').map((s) => s.id),
    now,
    MAX_WORK_PER_CYCLE
  );
  const resolves: { sinkId: string; message: SinkMessage }[] = [];
  for (const { sinkId, notice, incidentKey, ledgerKey: key, reopened } of incidents) {
    const message = noticeToSinkMessage(notice, env.PANOPTES_PUBLIC_URL);
    if (!reopened) {
      // The rest keep their place for the next cycle, so new pages aren't kept waiting.
      if (resolves.length === MAX_WORK_PER_CYCLE) continue;
      resolves.push({
        sinkId,
        message: { ...message, dedupKey: incidentKey, ledgerKey: key, action: 'resolve' },
      });
      continue;
    }
    const queue = pending.get(sinkId) ?? [];
    // A notice about the same record says more, and it pages on its own.
    if (queue.some(({ subjectId }) => subjectId === message.subjectId)) continue;
    queue.push({
      ...message,
      title: `A closed ${RECORD_NAMES[notice.subject] ?? 'record'} is open again.`,
      dedupKey: incidentKey,
      ledgerKey: key,
      occurredAt: now,
    });
    queue.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
    pending.set(sinkId, queue);
  }
  if (pending.size === 0 && resolves.length === 0 && queuedTests.length === 0) {
    await showCappedSinks(db, []);
    return 0;
  }

  const hourlyCap = options.hourlyCap ?? Number(env.PANOPTES_SINK_HOURLY_CAP || DEFAULT_HOURLY_CAP);
  const effectiveCap =
    Number.isFinite(hourlyCap) && hourlyCap > 0 ? Math.floor(hourlyCap) : DEFAULT_HOURLY_CAP;
  // Routine notices can't use up the last quarter, so a critical one doesn't wait for the hour.
  const routineCap = effectiveCap - Math.floor(effectiveCap / 4);

  const hourCounts = await db<{ sink_id: string; used: number }[]>`
    select sink_id, count(*)::int as used
    from alert_sink_deliveries
    where sink_id = any(${sinkIds}::uuid[])
      and status in ('sent', 'failed', 'rate_limited')
      and error_class is distinct from 'hourly_cap_exceeded'
      and not starts_with(dedup_key, ${RESOLVE_LEDGER_PREFIX})
      and delivered_at >= ${now}::timestamptz - interval '1 hour'
    group by sink_id`;
  const usedBySink = new Map(hourCounts.map((row) => [row.sink_id, row.used] as const));

  const masterKey = await readModelKeyEncryptionKey(env);
  const work: PendingDeliveryWork[] = [];
  const cappedSinks = new Set<string>();
  const sinkById = new Map(sinks.map((s) => [s.id, s] as const));

  function decryptFor(sink: SinkDeliveryRecord): { secret: string | null; error: string | null } {
    const sealed = secretsBySink.get(sink.id);
    if (!sealed) return { secret: null, error: 'secret_missing' };
    if (masterKey === null) return { secret: null, error: 'encryption_unconfigured' };
    try {
      const plain = openOpaqueSecret(
        alertSinkSecretAad(sink.id),
        {
          keyVersion: sealed.key_version,
          iv: Buffer.from(sealed.iv),
          ciphertext: Buffer.from(sealed.ciphertext),
          authTag: Buffer.from(sealed.auth_tag),
        },
        masterKey
      );
      return { secret: plain, error: null };
    } catch {
      return { secret: null, error: 'secret_decrypt_failed' };
    }
  }

  try {
    // 1. Queued test notifications
    for (const testRow of queuedTests) {
      const sink = sinkById.get(testRow.sink_id);
      if (!sink) continue;
      const used = usedBySink.get(sink.id) ?? 0;
      const decrypted = decryptFor(sink);
      work.push({
        sink,
        secret: decrypted.secret,
        secretError: decrypted.error,
        rateLimited: used >= effectiveCap,
        message: {
          subjectKind: 'test',
          subjectId: null,
          noticeId: null,
          topic: 'test',
          severity: 'info',
          title: 'Panoptes alert sink connectivity check',
          summary: `Test notification for sink "${sink.name}" (${sink.kind}).`,
          dedupKey: testRow.dedup_key,
          deepLink: buildSafeDeepLink(env.PANOPTES_PUBLIC_URL, '/providers'),
          occurredAt: now,
        },
      });
      usedBySink.set(sink.id, used + 1);
    }

    // 2. Resolved incidents. They end a page, so the hourly cap doesn't hold them back.
    for (const { sinkId, message } of resolves) {
      const sink = sinkById.get(sinkId);
      if (!sink) continue;
      const credential = decryptFor(sink);
      work.push({
        sink,
        secret: credential.secret,
        secretError: credential.error,
        rateLimited: false,
        message,
      });
    }

    // 3. Pending notices, one per sink in turn so a long backlog can't crowd out another sink
    const queues = readySinks.flatMap((sink) => {
      const messages = pending.get(sink.id);
      return messages ? [{ sink, messages, credential: decryptFor(sink) }] : [];
    });
    // The first turn always completes, so every sink gets at least its most severe notice.
    const workLimit = work.length + Math.max(MAX_WORK_PER_CYCLE, queues.length);
    for (let turn = 0; turn < MAX_WORK_PER_CYCLE; turn += 1) {
      for (const { sink, messages, credential } of queues) {
        const message = messages[turn];
        if (!message || work.length >= workLimit) continue;
        const used = usedBySink.get(sink.id) ?? 0;
        if (used >= (message.severity === 'critical' ? effectiveCap : routineCap)) {
          cappedSinks.add(sink.id);
          continue;
        }
        work.push({
          sink,
          secret: credential.secret,
          secretError: credential.error,
          rateLimited: false,
          message,
        });
        usedBySink.set(sink.id, used + 1);
      }
    }
  } finally {
    masterKey?.fill(0);
  }

  let webhookAllowedHosts = options.webhookAllowedHosts;
  let webhookAllowlistInvalid = false;
  if (webhookAllowedHosts === undefined && env.PANOPTES_SINK_WEBHOOK_HOSTS?.trim()) {
    try {
      webhookAllowedHosts = parseSinkHostAllowlist(env.PANOPTES_SINK_WEBHOOK_HOSTS);
    } catch {
      webhookAllowedHosts = undefined;
      webhookAllowlistInvalid = true;
    }
  }

  let processed = 0;
  for (const item of work) {
    if (options.signal?.aborted) break;
    let outcome: {
      status: 'sent' | 'failed' | 'rate_limited' | 'skipped';
      httpStatus: number | null;
      externalRef: string | null;
      attempts: number;
      errorClass: string | null;
    };

    if (item.rateLimited) {
      outcome = {
        status: 'rate_limited',
        httpStatus: null,
        externalRef: null,
        attempts: 1,
        errorClass: 'hourly_cap_exceeded',
      };
    } else if (item.secret === null) {
      outcome = {
        status: 'failed',
        httpStatus: null,
        externalRef: null,
        attempts: 1,
        errorClass: item.secretError ?? 'secret_missing',
      };
    } else if (
      webhookAllowlistInvalid &&
      (item.sink.kind === 'webhook' || item.sink.kind === 'siem')
    ) {
      outcome = {
        status: 'failed',
        httpStatus: null,
        externalRef: null,
        attempts: 1,
        errorClass: 'invalid_allowlist',
      };
    } else {
      const delivered = await deliverToSink(item.sink, item.secret, item.message, now, {
        ...options,
        flapSuppressor,
        circuitBreaker,
        ...(webhookAllowedHosts ? { webhookAllowedHosts } : {}),
      });
      // Nothing was sent, so the notice is still pending. A test is not: it gets one answer.
      if (item.message.subjectKind !== 'test' && delivered.status === 'skipped') continue;
      outcome = {
        status: delivered.status,
        httpStatus: delivered.httpStatus,
        externalRef: delivered.externalRef,
        attempts: Math.max(1, Math.min(5, delivered.attempts)),
        errorClass: delivered.errorClass,
      };
    }

    const inserted = await db.begin(async (tx) => {
      const [row] =
        outcome.status === 'sent'
          ? await tx<{ id: string }[]>`
              insert into alert_sink_deliveries
                (sink_id, notice_id, subject_kind, subject_id, dedup_key, status,
                 http_status, external_ref, attempts, error_class, delivered_at)
              values
                (${item.sink.id}, ${item.message.noticeId}, ${item.message.subjectKind},
                 ${item.message.subjectId}, ${ledgerKey(item.message)}, ${outcome.status},
                 ${outcome.httpStatus}, ${outcome.externalRef}, ${outcome.attempts},
                 ${outcome.errorClass}, ${now})
              on conflict (sink_id, dedup_key) where status = 'sent' do nothing
              returning id`
          : await tx<{ id: string }[]>`
              insert into alert_sink_deliveries
                (sink_id, notice_id, subject_kind, subject_id, dedup_key, status,
                 http_status, external_ref, attempts, error_class, delivered_at)
              values
                (${item.sink.id}, ${item.message.noticeId}, ${item.message.subjectKind},
                 ${item.message.subjectId}, ${ledgerKey(item.message)}, ${outcome.status},
                 ${outcome.httpStatus}, ${outcome.externalRef}, ${outcome.attempts},
                 ${outcome.errorClass}, ${now})
              returning id`;
      if (!row) return false;
      await tx`
        update alert_sinks
        set last_delivery_at = ${outcome.status === 'sent' ? now : tx`last_delivery_at`},
            last_error = ${
              outcome.status === 'sent' ? null : (outcome.errorClass ?? 'delivery_failed')
            },
            updated_at = ${now}
        where id = ${item.sink.id}`;
      await tx`
        insert into audit_log (at, actor_kind, capability, target_kind, target_id, outcome, args)
        values (
          ${now}, 'system', 'notifications.sink_delivery', 'alert_sink', ${item.sink.id},
          ${outcome.status === 'sent' ? 'ok' : 'error'},
          ${tx.json({
            kind: item.sink.kind,
            subject_kind: item.message.subjectKind,
            status: outcome.status,
            http_status: outcome.httpStatus,
            attempts: outcome.attempts,
            error_class: outcome.errorClass,
          })}
        )`;
      return true;
    });
    if (inserted) processed += 1;
  }

  await showCappedSinks(db, [...cappedSinks]);
  return processed;
}
