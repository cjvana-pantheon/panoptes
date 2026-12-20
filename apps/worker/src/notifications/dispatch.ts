// Unified multi-channel alert & ticketing sink dispatcher.
// Reads enabled alert_sinks, decrypts credentials via AES-256-GCM secret box, enforces
// per-sink hourly rate caps & deduplication, executes retries with bounded backoff outside
// any DB transaction, and writes append-only alert_sink_deliveries audit rows.
import { setTimeout as delay } from 'node:timers/promises';
import {
  type AlertSinkSubjectKind,
  type InboxNotice,
  type Severity,
  alertSinkRow,
  alertSinkSecretRow,
  inboxNoticeSchema,
  inboxSummary,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { alertSinkSecretAad, openOpaqueSecret, readModelKeyEncryptionKey } from '@panoptes/models';
import { discordPayload } from '../inbox-discord.js';
import { sendJiraNotification } from './jira.js';
import { sendLinearNotification } from './linear.js';
import { sendPagerDutyNotification } from './pagerduty.js';
import { sendSlackNotification } from './slack.js';
import {
  SinkSsrfError,
  parseRetryAfterMs,
  parseSinkHostAllowlist,
  pinnedSinkPost,
  validateSinkUrl,
} from './ssrf.js';
import {
  type SinkDeliveryRecord,
  type SinkMessage,
  type SinkSendResult,
  type SinkTransportOptions,
  buildSafeDeepLink,
  severityMeetsMinimum,
} from './types.js';
import { sendGenericWebhookNotification } from './webhook.js';

const DEFAULT_HOURLY_CAP = 60;
const MAX_ATTEMPTS = 3;
const MAX_RETRY_BACKOFF_MS = 5_000;
const DISCORD_WEBHOOK_PATH =
  /^\/api\/(?:v10\/)?webhooks\/[1-9][0-9]{15,19}\/[A-Za-z0-9_.-]{16,256}$/;

export interface SinkDispatchOptions extends SinkTransportOptions {
  readonly maxAttempts?: number;
  readonly hourlyCap?: number;
  readonly sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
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
  }
}

/**
 * Dispatches one message to one sink with bounded retries on transient 429 / 5xx / network errors.
 */
export async function deliverToSink(
  sink: SinkDeliveryRecord,
  secret: string,
  message: SinkMessage,
  now: Date,
  options: SinkDispatchOptions = {}
): Promise<SinkSendResult & { readonly attempts: number }> {
  const maxAttempts = Math.max(1, Math.min(5, options.maxAttempts ?? MAX_ATTEMPTS));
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

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    if (options.signal?.aborted) {
      return { ...last, attempts: Math.max(1, attempts) };
    }
    attempts = attempt;
    last = await sendOnce(sink, secret, message, now, options);
    if (last.status === 'sent' || !last.retryable || attempt === maxAttempts) {
      return { ...last, attempts };
    }
    const backoff = Math.min(MAX_RETRY_BACKOFF_MS, last.retryAfterMs ?? attempt * 500);
    await sleep(backoff, options.signal);
  }
  return { ...last, attempts: Math.max(1, attempts) };
}

function noticeSubjectKind(notice: InboxNotice): AlertSinkSubjectKind {
  if (notice.kind === 'test') return 'test';
  if (notice.subject === 'finding') return 'finding';
  if (notice.subject === 'alert') return 'alert';
  if (notice.subject === 'case') return 'case';
  return 'notice';
}

function noticeSeverity(notice: InboxNotice): Severity {
  if (notice.severity) return notice.severity;
  if (
    notice.kind === 'overdue' ||
    notice.kind === 'provider_stale' ||
    notice.kind === 'job_failed'
  ) {
    return 'medium';
  }
  return 'info';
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
      : `panoptes:notice:${parsed.id}`;
  return {
    subjectKind,
    subjectId: parsed.subject_id,
    noticeId: parsed.id,
    topic: parsed.kind,
    severity,
    title: message,
    summary: message,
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
 * Runs one pass of the multi-channel alert sink dispatcher:
 * 1. Acquires a session-level PostgreSQL advisory lock so concurrent worker replicas never
 *    double-dispatch the same notice or queued test.
 * 2. Processes queued `sinks.test` rows for enabled or test-requested sinks.
 * 3. Fans out eligible recent inbox notices to all enabled `alert_sinks` matching topic & severity.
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

  const enabledSinks = sinks.filter((s) => s.enabled);
  if (enabledSinks.length === 0 && queuedTests.length === 0) return 0;

  // Load recent notices eligible for enabled sinks (within 24h, excluding test notices handled per-sink).
  const recentNotices =
    enabledSinks.length === 0
      ? []
      : (
          await db`
            select * from inbox_notices
            where created_at >= ${now}::timestamptz - interval '24 hours'
              and kind <> 'test'
            order by created_at asc, id asc
            limit 50`
        ).map((row) => inboxNoticeSchema.parse(row));

  const hourlyCap = options.hourlyCap ?? Number(env.PANOPTES_SINK_HOURLY_CAP || DEFAULT_HOURLY_CAP);
  const effectiveCap =
    Number.isFinite(hourlyCap) && hourlyCap > 0 ? Math.floor(hourlyCap) : DEFAULT_HOURLY_CAP;

  const hourCounts = await db<{ sink_id: string; used: number }[]>`
    select sink_id, count(*)::int as used
    from alert_sink_deliveries
    where sink_id = any(${sinkIds}::uuid[])
      and status in ('sent', 'failed')
      and delivered_at >= ${now}::timestamptz - interval '1 hour'
    group by sink_id`;
  const usedBySink = new Map(hourCounts.map((row) => [row.sink_id, row.used] as const));

  const noticeMessages = recentNotices.map((notice) =>
    noticeToSinkMessage(notice, env.PANOPTES_PUBLIC_URL)
  );
  const candidateDedupKeys = [...new Set(noticeMessages.map((msg) => msg.dedupKey))];
  const existingDeliveries =
    candidateDedupKeys.length === 0
      ? []
      : await db<{ sink_id: string; dedup_key: string }[]>`
          select sink_id, dedup_key
          from alert_sink_deliveries
          where sink_id = any(${sinkIds}::uuid[])
            and dedup_key = any(${candidateDedupKeys}::text[])
            and status <> 'queued'`;
  const sentSet = new Set(existingDeliveries.map((r) => `${r.sink_id}:${r.dedup_key}`));

  const secretRows = await db`
    select * from alert_sink_secrets where sink_id = any(${sinkIds}::uuid[])`;
  const secretsBySink = new Map(
    secretRows.map((row) => {
      const parsed = alertSinkSecretRow.parse(row);
      return [parsed.sink_id, parsed] as const;
    })
  );

  const masterKey = await readModelKeyEncryptionKey(env);
  const work: PendingDeliveryWork[] = [];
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

    // 2. Eligible notices for enabled sinks
    for (const sink of enabledSinks) {
      for (const msg of noticeMessages) {
        if (!sink.topics.includes(msg.topic)) continue;
        if (!severityMeetsMinimum(msg.severity, sink.minSeverity)) continue;
        const key = `${sink.id}:${msg.dedupKey}`;
        if (sentSet.has(key)) continue;
        sentSet.add(key);

        const used = usedBySink.get(sink.id) ?? 0;
        const decrypted = decryptFor(sink);
        work.push({
          sink,
          secret: decrypted.secret,
          secretError: decrypted.error,
          rateLimited: used >= effectiveCap,
          message: msg,
        });
        usedBySink.set(sink.id, used + 1);
        if (work.length >= 25) break;
      }
      if (work.length >= 25) break;
    }
  } finally {
    masterKey?.fill(0);
  }

  if (work.length === 0) return 0;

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
      status: 'sent' | 'failed' | 'rate_limited';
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
    } else if (webhookAllowlistInvalid && item.sink.kind === 'webhook') {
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
        ...(webhookAllowedHosts ? { webhookAllowedHosts } : {}),
      });
      outcome = {
        status: delivered.status,
        httpStatus: delivered.httpStatus,
        externalRef: delivered.externalRef,
        attempts: delivered.attempts,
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
                 ${item.message.subjectId}, ${item.message.dedupKey}, ${outcome.status},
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
                 ${item.message.subjectId}, ${item.message.dedupKey}, ${outcome.status},
                 ${outcome.httpStatus}, ${outcome.externalRef}, ${outcome.attempts},
                 ${outcome.errorClass}, ${now})
              returning id`;
      if (!row) return false;
      await tx`
        update alert_sinks
        set last_delivery_at = ${outcome.status === 'sent' ? now : tx`last_delivery_at`},
            last_error = ${outcome.status === 'sent' ? null : (outcome.errorClass ?? 'delivery_failed')},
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

  return processed;
}
