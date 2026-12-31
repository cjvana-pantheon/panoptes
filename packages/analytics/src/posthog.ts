// Server-only internal measurements. Keep these separate from local diagnostic
// instrumentation, which can receive operational context and error details.
import { createHash, createHmac } from 'node:crypto';
import { z } from 'zod';
import { usagePolicy, usageSignal, type UsageSignal } from './usage.js';

const endpoint = 'https://us.i.posthog.com';
const hex = /^[0-9a-f]{64}$/;
const maxConcurrent = 8;
const perMinute = 240;
const httpBatchSize = 32;
const httpBatchMs = 25;
type Properties = Record<string, string>;
const jobs = z.enum([
  'detections.evaluate',
  'detections.rerun',
  'hunts.run',
  'baselines.refresh',
  'behavior.analyze',
  'redteam.agent',
]);
const outcomes = z.enum(['completed', 'failed', 'interrupted']);
type Environment = Readonly<Record<string, string | undefined>>;
export type RequestSample = { operation: string; status: number; durationMs: number };
export type QueueSummary = { queued: number; claimed: number; activity_15m: number };
export interface InternalUsage {
  fingerprint: string;
  visitor: (accountId: string) => string;
  deliver: (visitor: string, signal: UsageSignal) => Promise<void>;
  http: (request: RequestSample) => void;
  job: (
    category: z.infer<typeof jobs>,
    outcome: z.infer<typeof outcomes>,
    durationMs: number
  ) => void;
  summary: (counts: QueueSummary) => void;
  close: () => void;
}
interface Options {
  operations?: readonly string[];
  request?: typeof fetch;
  warn?: (message: string) => void;
  now?: () => number;
}

function band(ms: number) {
  if (!Number.isFinite(ms) || ms < 0) return;
  return ms < 250 ? 'under_250ms' : ms < 1000 ? '250ms_to_1s' : ms <= 3000 ? '1s_to_3s' : 'over_3s';
}
function volume(n: number) {
  if (!Number.isSafeInteger(n) || n < 0) return;
  return n === 0
    ? 'none'
    : n < 10
      ? '1_to_9'
      : n < 100
        ? '10_to_99'
        : n < 1000
          ? '100_to_999'
          : '1000_plus';
}

function testing(env: Environment) {
  return (
    env.NODE_ENV === 'test' || !!env.VITEST || !!env.NODE_TEST_CONTEXT || !!env.TEST_WORKER_INDEX
  );
}

export function posthogUsage(env: Environment, options: Options = {}): InternalUsage | undefined {
  const warn = options.warn ?? ((message: string) => process.stderr.write(message + '\n'));
  if (env.PANOPTES_USAGE_ENABLED !== 'true') {
    warn('Internal usage reporting is off.');
    return;
  }
  // Test processes can exercise the real encoding path with a fake receiver only.
  if (
    (testing(env) || testing(process.env)) &&
    (!options.request || options.request === globalThis.fetch)
  )
    return;
  const key = env.PANOPTES_POSTHOG_KEY;
  const pin = env.PANOPTES_POSTHOG_FINGERPRINT;
  const secret = env.PANOPTES_USAGE_SECRET;
  if (
    env.PANOPTES_POSTHOG_HOST !== endpoint ||
    !key ||
    !/^phc_[A-Za-z0-9_-]{20,128}$/.test(key) ||
    !secret ||
    !hex.test(secret) ||
    !pin ||
    !hex.test(pin) ||
    createHash('sha256').update(key).digest('hex') !== pin
  ) {
    warn('Internal usage reporting is off. Check the destination and project settings.');
    return;
  }

  const operations = new Set(options.operations ?? []);
  const request = options.request ?? globalThis.fetch;
  const clock = options.now ?? Date.now;
  const hmac = (purpose: string, subject = '') =>
    createHmac('sha256', Buffer.from(secret, 'hex'))
      .update(JSON.stringify(['usage', usagePolicy.value, endpoint, pin, purpose, subject]))
      .digest('hex');
  const api = hmac('api');
  const worker = hmac('worker');
  const active = new Set<AbortController>();
  const times: number[] = [];
  let stopped = false;
  type EventName =
    | UsageSignal['event']
    | 'security_http_request'
    | 'security_worker_job'
    | 'security_worker_summary';

  // Count measurements, not network calls. A partial group can use the remaining
  // budget. Discard any excess immediately, including when all sends are busy.
  async function dispatch(distinct_id: string, event: EventName, rows: Properties[]) {
    // Slow HTTP groups must leave room for an immediate browser signal.
    const limit = event === 'security_http_request' ? maxConcurrent - 1 : maxConcurrent;
    if (stopped || active.size >= limit) return;
    const now = clock();
    while (times[0] !== undefined && times[0] <= now - 60_000) times.shift();
    const slots = perMinute - times.length;
    if (slots <= 0 || !rows.length) return;
    const batch = rows.slice(0, slots).map((properties) => ({
      distinct_id,
      event,
      properties: {
        ...properties,
        $geoip_disable: true,
        $process_person_profile: false,
        $ip: null,
        desk_policy: usagePolicy.value,
      },
    }));
    for (let i = 0; i < batch.length; i++) times.push(now);
    const single = batch.length === 1 ? batch[0] : undefined;
    const controller = new AbortController();
    active.add(controller);
    const timer = setTimeout(() => controller.abort(), 1500);
    timer.unref();
    try {
      const response = await request(endpoint + (single ? '/i/v0/e/' : '/batch/'), {
        method: 'POST',
        credentials: 'omit',
        redirect: 'error',
        cache: 'no-store',
        referrerPolicy: 'no-referrer',
        signal: controller.signal,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ api_key: key, ...(single ?? { batch }) }),
      });
      await response.body?.cancel();
    } catch {
      // Treat a timeout, redirect or network error as a dropped measurement.
    } finally {
      clearTimeout(timer);
      active.delete(controller);
    }
  }

  // Only normalized service measurements can wait briefly for another HTTP
  // completion. Browser events start during the permission check or are dropped.
  const pending: Properties[] = [];
  let flushTimer: ReturnType<typeof setTimeout> | undefined;
  function flushHttp() {
    clearTimeout(flushTimer);
    flushTimer = undefined;
    void dispatch(api, 'security_http_request', pending.splice(0));
  }
  function reportHttp(fields: Properties) {
    if (stopped) return;
    if (!active.size && !pending.length) {
      void dispatch(api, 'security_http_request', [fields]);
      return;
    }
    pending.push(fields);
    if (pending.length === httpBatchSize) flushHttp();
    else if (!flushTimer) {
      flushTimer = setTimeout(flushHttp, httpBatchMs);
      flushTimer.unref();
    }
  }

  return {
    fingerprint: hmac('destination'),
    visitor(accountId) {
      return hmac('visitor', accountId);
    },
    async deliver(visitor, signal) {
      if (typeof visitor !== 'string' || !hex.test(visitor)) return;
      const parsed = usageSignal.safeParse(signal);
      if (!parsed.success) return;
      const { event, ...properties } = parsed.data;
      await dispatch(visitor, event, [properties]);
    },
    http({ operation, status, durationMs }) {
      const elapsed = band(durationMs);
      if (!elapsed || !Number.isInteger(status) || status < 200 || status >= 600) return;
      const mcp = operation === 'mcp.request';
      const logs = operation === 'logs.ingest';
      const known = mcp || logs || operation === 'capabilities.list' || operations.has(operation);
      reportHttp({
        surface: mcp ? 'mcp' : logs ? 'logs' : 'capabilities',
        face: mcp ? 'mcp' : logs ? 'otlp' : 'rest',
        operation: known ? operation : 'unknown',
        status_class: status === 499 ? 'cancelled' : Math.floor(status / 100) + 'xx',
        elapsed,
      });
    },
    job(category, outcome, durationMs) {
      const elapsed = band(durationMs);
      if (elapsed && jobs.safeParse(category).success && outcomes.safeParse(outcome).success)
        void dispatch(worker, 'security_worker_job', [{ category, outcome, elapsed }]);
    },
    summary(counts) {
      const queued = volume(counts.queued),
        claimed = volume(counts.claimed),
        activity_15m = volume(counts.activity_15m);
      if (queued && claimed && activity_15m)
        void dispatch(worker, 'security_worker_summary', [{ queued, claimed, activity_15m }]);
    },
    close() {
      stopped = true;
      clearTimeout(flushTimer);
      flushTimer = undefined;
      pending.length = 0;
      for (const controller of active) controller.abort();
    },
  };
}
