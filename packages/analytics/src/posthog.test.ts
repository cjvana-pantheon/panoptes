import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { expect, it, vi } from 'vitest';
import { z } from 'zod';
import { posthogUsage } from './posthog.js';

const project = () => 'phc_' + randomBytes(24).toString('hex');
const secret = () => randomBytes(32).toString('hex');
function settings(key = project(), local = secret()) {
  return {
    PANOPTES_USAGE_ENABLED: 'true',
    PANOPTES_POSTHOG_HOST: 'https://us.i.posthog.com',
    PANOPTES_POSTHOG_KEY: key,
    PANOPTES_POSTHOG_FINGERPRINT: createHash('sha256').update(key).digest('hex'),
    PANOPTES_USAGE_SECRET: local,
  };
}
const page = { event: 'security_page_viewed', screen: 'overview', layout: 'phone' } as const;
const privacy = { $geoip_disable: true, $ip: null, $process_person_profile: false, desk_policy: 1 };
const capture = z.strictObject({
  api_key: z.string(),
  distinct_id: z.string().regex(/^[0-9a-f]{64}$/),
  event: z.string(),
  properties: z.record(z.string(), z.unknown()),
});
const batch = z.strictObject({
  api_key: z.string(),
  batch: z
    .array(capture.omit({ api_key: true }))
    .min(2)
    .max(32),
});
function harness(env = settings()) {
  const request = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 204 }));
  const now = vi.fn(() => 10_000);
  const usage = posthogUsage(env, { request, now, operations: ['response.catalog'] });
  if (!usage) throw new Error('Missing test transport.');
  const payloads = () =>
    request.mock.calls.flatMap(([url, init]) => {
      const input: unknown = JSON.parse(z.string().parse(init?.body));
      if (url === 'https://us.i.posthog.com/i/v0/e/') return [capture.parse(input)];
      expect(url).toBe('https://us.i.posthog.com/batch/');
      const group = batch.parse(input);
      return group.batch.map((item) => ({ ...item, api_key: group.api_key }));
    });
  return { env, request, usage, payloads, now };
}

it('requires an explicit switch and a valid US project pin, and warns without printing settings', () => {
  const warn = vi.fn();
  const request = vi.fn<typeof fetch>();
  const env = settings();
  for (const candidate of [
    {},
    { ...env, PANOPTES_USAGE_ENABLED: 'false' },
    { ...env, PANOPTES_USAGE_ENABLED: 'TRUE' },
  ]) {
    expect(posthogUsage(candidate, { warn, request })).toBeUndefined();
  }
  expect(warn.mock.calls).toEqual(
    Array.from({ length: 3 }, () => ['Internal usage reporting is off.'])
  );
  const invalid = [
    { ...env, PANOPTES_POSTHOG_HOST: env.PANOPTES_POSTHOG_HOST + '/' },
    { ...env, PANOPTES_POSTHOG_HOST: 'https://us.i.posthog.com.example.test' },
    { ...env, PANOPTES_POSTHOG_HOST: undefined },
    { ...env, PANOPTES_POSTHOG_KEY: project() },
    { ...env, PANOPTES_POSTHOG_KEY: undefined },
    { ...env, PANOPTES_POSTHOG_FINGERPRINT: undefined },
    { ...env, PANOPTES_POSTHOG_FINGERPRINT: secret() },
    { ...env, PANOPTES_USAGE_SECRET: 'A'.repeat(64) },
    { ...env, PANOPTES_USAGE_SECRET: undefined },
    { ...env, PANOPTES_USAGE_SECRET: secret().slice(1) },
    settings('phx_' + secret()),
    settings('phc_short'),
    settings(project() + '\n'),
  ];
  warn.mockClear();
  for (const candidate of invalid)
    expect(posthogUsage(candidate, { request, warn })).toBeUndefined();
  expect(warn.mock.calls).toEqual(
    invalid.map(() => [
      'Internal usage reporting is off. Check the destination and project settings.',
    ])
  );
  expect(request).not.toHaveBeenCalled();
});

it('never uses the default receiver from a test process', () => {
  const env = settings();
  expect(posthogUsage(env)).toBeUndefined();
  expect(posthogUsage({ ...env, NODE_ENV: 'test' }, { request: globalThis.fetch })).toBeUndefined();
});

it('sends only strictly parsed signals and the fixed privacy envelope to the pinned endpoint', async () => {
  const { usage, env, request, payloads } = harness();
  const visitor = usage.visitor(randomUUID());
  const unknown = { ...page, path: '/customer/42' };
  await usage.deliver(visitor, unknown);
  await usage.deliver(visitor, { ...page, screen: 'unrecognized' } as unknown as typeof page);
  await usage.deliver(randomUUID(), page);
  expect(request).not.toHaveBeenCalled();
  await usage.deliver(visitor, page);
  await usage.deliver(visitor, {
    event: 'security_task_succeeded',
    task: 'review_response',
    elapsed: 'under_250ms',
  });
  await usage.deliver(visitor, {
    event: 'security_task_failed',
    task: 'start_playbook',
    elapsed: '1s_to_3s',
    reason: 'changed',
  });
  expect(request).toHaveBeenCalledTimes(3);
  const [url, init] = request.mock.calls[0]!;
  expect(url).toBe('https://us.i.posthog.com/i/v0/e/');
  const { signal, body, ...options } = init ?? {};
  expect(signal).toBeInstanceOf(AbortSignal);
  expect(typeof body).toBe('string');
  expect(options).toEqual({
    method: 'POST',
    credentials: 'omit',
    redirect: 'error',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    headers: { 'content-type': 'application/json' },
  });
  const common = { api_key: env.PANOPTES_POSTHOG_KEY, distinct_id: visitor };
  expect(payloads()).toEqual([
    {
      ...common,
      event: page.event,
      properties: { ...privacy, screen: page.screen, layout: page.layout },
    },
    {
      ...common,
      event: 'security_task_succeeded',
      properties: { ...privacy, task: 'review_response', elapsed: 'under_250ms' },
    },
    {
      ...common,
      event: 'security_task_failed',
      properties: { ...privacy, task: 'start_playbook', elapsed: '1s_to_3s', reason: 'changed' },
    },
  ]);
});

it('binds pseudonyms to a single project, secret and purpose without identifying the operator', () => {
  const { env, usage, payloads } = harness();
  const subject = randomUUID();
  const second = harness(env).usage;
  const otherSecret = harness(settings(env.PANOPTES_POSTHOG_KEY)).usage;
  const otherProject = harness(settings(project(), env.PANOPTES_USAGE_SECRET)).usage;
  const visitor = usage.visitor(subject);
  expect(second.visitor(subject)).toBe(visitor);
  expect(second.fingerprint).toBe(usage.fingerprint);
  usage.http({ operation: 'capabilities.list', status: 200, durationMs: 0 });
  usage.job('baselines.refresh', 'completed', 0);
  usage.summary({ queued: 0, claimed: 0, activity_15m: 0 });
  const [api, job, summary] = payloads();
  expect(job?.distinct_id).toBe(summary?.distinct_id);
  const identifiers = [
    api?.distinct_id,
    job?.distinct_id,
    usage.fingerprint,
    visitor,
    usage.visitor(randomUUID()),
    otherSecret.fingerprint,
    otherSecret.visitor(subject),
    otherProject.fingerprint,
    otherProject.visitor(subject),
  ];
  for (const value of identifiers) expect(value).toMatch(/^[0-9a-f]{64}$/);
  expect(new Set(identifiers).size).toBe(identifiers.length);
  expect(identifiers).not.toContain(env.PANOPTES_POSTHOG_FINGERPRINT);
  expect(identifiers).not.toContain(env.PANOPTES_USAGE_SECRET);
});

it('limits request metrics to registry names or fixed labels, status classes and duration bands', async () => {
  const { usage, payloads } = harness();
  for (const [operation, status, durationMs] of [
    ['response.catalog', 200, 249.99],
    ['mcp.request', 301, 250],
    ['logs.ingest', 403, 1000],
    ['untrusted query', 500, 3000],
    ['capabilities.list', 299, 3001],
    ['unreported', 600, 0],
    ['unreported', 199, 0],
    ['unreported', 200, NaN],
  ] as const)
    usage.http({ operation, status, durationMs });
  await vi.waitFor(() => expect(payloads()).toHaveLength(5));
  expect(payloads().map(({ event, properties }) => ({ event, ...properties }))).toEqual(
    [
      {
        surface: 'capabilities',
        face: 'rest',
        operation: 'response.catalog',
        status_class: '2xx',
        elapsed: 'under_250ms',
      },
      {
        surface: 'mcp',
        face: 'mcp',
        operation: 'mcp.request',
        status_class: '3xx',
        elapsed: '250ms_to_1s',
      },
      {
        surface: 'logs',
        face: 'otlp',
        operation: 'logs.ingest',
        status_class: '4xx',
        elapsed: '1s_to_3s',
      },
      {
        surface: 'capabilities',
        face: 'rest',
        operation: 'unknown',
        status_class: '5xx',
        elapsed: '1s_to_3s',
      },
      {
        surface: 'capabilities',
        face: 'rest',
        operation: 'capabilities.list',
        status_class: '2xx',
        elapsed: 'over_3s',
      },
    ].map((fields) => ({ event: 'security_http_request', ...privacy, ...fields }))
  );
});

it('only emits validated job categories, outcome and bounded count bands', () => {
  const { usage, payloads } = harness();
  usage.job('hunts.run', 'failed', 3001);
  usage.job('other' as 'hunts.run', 'failed', 0);
  usage.job('hunts.run', 'failure details' as 'failed', 0);
  usage.job('hunts.run', 'failed', -1);
  usage.summary({ queued: 0, claimed: 1, activity_15m: 9 });
  usage.summary({ queued: 10, claimed: 99, activity_15m: 100 });
  usage.summary({ queued: 999, claimed: 1000, activity_15m: 4000 });
  usage.summary({ queued: 0, claimed: -2, activity_15m: 9 });
  expect(payloads().map(({ event, properties }) => ({ event, ...properties }))).toEqual([
    {
      event: 'security_worker_job',
      ...privacy,
      category: 'hunts.run',
      outcome: 'failed',
      elapsed: 'over_3s',
    },
    {
      event: 'security_worker_summary',
      ...privacy,
      queued: 'none',
      claimed: '1_to_9',
      activity_15m: '1_to_9',
    },
    {
      event: 'security_worker_summary',
      ...privacy,
      queued: '10_to_99',
      claimed: '10_to_99',
      activity_15m: '100_to_999',
    },
    {
      event: 'security_worker_summary',
      ...privacy,
      queued: '100_to_999',
      claimed: '1000_plus',
      activity_15m: '1000_plus',
    },
  ]);
});

it('drops HTTP errors, redirects and thrown network errors without retrying', async () => {
  const { usage, request } = harness();
  request
    .mockResolvedValueOnce(new Response('do not forward', { status: 500 }))
    .mockResolvedValueOnce(
      new Response(null, { status: 307, headers: { location: 'https://example.test' } })
    )
    .mockRejectedValueOnce(new Error('request failed'))
    .mockImplementationOnce(() => {
      throw new Error('fetch failed');
    });
  for (let i = 0; i < 4; i++) await usage.deliver(usage.visitor('fixture'), page);
  expect(request).toHaveBeenCalledTimes(4);
});

it('uses a rolling per-process limit without deferring visitor events', async () => {
  const { usage, request, now } = harness();
  const visitor = usage.visitor('fixture');
  for (let i = 0; i < 241; i++) await usage.deliver(visitor, page);
  now.mockReturnValue(69_999);
  usage.job('hunts.run', 'completed', 1);
  expect(request).toHaveBeenCalledTimes(240);
  now.mockReturnValue(70_000);
  await usage.deliver(visitor, page);
  expect(request).toHaveBeenCalledTimes(241);
});

it('limits outstanding requests, aborts after 1500ms and drops remaining work on close', async () => {
  vi.useFakeTimers();
  try {
    const { usage, request } = harness();
    const signals: AbortSignal[] = [];
    request.mockImplementation(
      (_, init) =>
        new Promise((_, reject) => {
          const signal = init!.signal!;
          signals.push(signal);
          signal.addEventListener('abort', () => reject(new Error('stopped')), { once: true });
        })
    );
    const visitor = usage.visitor('fixture');
    const pending = Array.from({ length: 10 }, () => usage.deliver(visitor, page));
    expect(request).toHaveBeenCalledTimes(8);
    await vi.advanceTimersByTimeAsync(1499);
    expect(signals.every((s) => !s.aborted)).toBe(true);
    await vi.advanceTimersByTimeAsync(1);
    await Promise.all(pending);
    expect(signals.every((s) => s.aborted)).toBe(true);
    expect(request).toHaveBeenCalledTimes(8);
    const last = usage.deliver(visitor, page);
    usage.close();
    await last;
    expect(signals.at(-1)?.aborted).toBe(true);
    await usage.deliver(visitor, page);
    usage.job('hunts.run', 'completed', 1);
    expect(request).toHaveBeenCalledTimes(9);
  } finally {
    vi.useRealTimers();
  }
});

it('keeps interrupted requests separate from client and service failures', async () => {
  const { usage, payloads } = harness();
  for (const status of [498, 499, 500])
    usage.http({ operation: 'response.catalog', status, durationMs: 35 });
  await vi.waitFor(() => expect(payloads()).toHaveLength(3));
  expect(payloads().map(({ properties }) => properties.status_class)).toEqual([
    '4xx',
    'cancelled',
    '5xx',
  ]);
  usage.close();
});

it('keeps a page view immediate when service requests overlap', async () => {
  vi.useFakeTimers();
  const { usage, request, env, payloads } = harness();
  try {
    const visitor = usage.visitor('fixture');
    for (let i = 0; i < 16; i++)
      usage.http({ operation: 'response.catalog', status: i === 8 ? 499 : 200, durationMs: i });
    const pageSend = usage.deliver(visitor, page);
    expect(payloads().map((x) => x.event)).toEqual(['security_http_request', page.event]);
    expect(payloads()[1]?.distinct_id).toBe(visitor);
    await pageSend;
    await vi.advanceTimersByTimeAsync(24);
    expect(request).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(request).toHaveBeenCalledTimes(3);
    const [url, init] = request.mock.calls[2]!;
    expect(url).toBe('https://us.i.posthog.com/batch/');
    const { signal, body, ...options } = init ?? {};
    expect(signal).toBeInstanceOf(AbortSignal);
    expect(options).toEqual({
      method: 'POST',
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      headers: { 'content-type': 'application/json' },
    });
    const service = payloads()[0]?.distinct_id;
    expect(batch.parse(JSON.parse(z.string().parse(body)))).toEqual({
      api_key: env.PANOPTES_POSTHOG_KEY,
      batch: Array.from({ length: 15 }, (_, i) => ({
        distinct_id: service,
        event: 'security_http_request',
        properties: {
          ...privacy,
          surface: 'capabilities',
          face: 'rest',
          operation: 'response.catalog',
          status_class: i === 7 ? 'cancelled' : '2xx',
          elapsed: 'under_250ms',
        },
      })),
    });
    expect(body).not.toContain(visitor);
  } finally {
    usage.close();
    vi.useRealTimers();
  }
});

const metric = { operation: 'response.catalog', status: 200, durationMs: 20 };

it('flushes a full group immediately and sends the next singleton only once', async () => {
  vi.useFakeTimers();
  const { usage, request, payloads } = harness();
  try {
    for (let i = 0; i < 34; i++) usage.http(metric);
    expect(request).toHaveBeenCalledTimes(2);
    expect(payloads()).toHaveLength(33);
    await vi.advanceTimersByTimeAsync(25);
    expect(request.mock.calls.map(([url]) => url)).toEqual([
      'https://us.i.posthog.com/i/v0/e/',
      'https://us.i.posthog.com/batch/',
      'https://us.i.posthog.com/i/v0/e/',
    ]);
    expect(payloads()).toHaveLength(34);
    await vi.advanceTimersByTimeAsync(2000);
    expect(request).toHaveBeenCalledTimes(3);
  } finally {
    usage.close();
    vi.useRealTimers();
  }
});

it('charges each observation and discards the part beyond the rolling minute', async () => {
  vi.useFakeTimers();
  const { usage, request, now, payloads } = harness();
  try {
    const visitor = usage.visitor('fixture');
    for (let i = 0; i < 230; i++) await usage.deliver(visitor, page);
    for (let i = 0; i < 20; i++) usage.http(metric);
    await usage.deliver(visitor, page);
    await vi.advanceTimersByTimeAsync(25);
    expect(request).toHaveBeenCalledTimes(233);
    expect(payloads()).toHaveLength(240);
    expect(payloads().filter((x) => x.event === 'security_http_request')).toHaveLength(9);
    now.mockReturnValue(69_999);
    usage.http(metric);
    usage.job('hunts.run', 'completed', 2);
    await usage.deliver(visitor, page);
    expect(payloads()).toHaveLength(240);
    now.mockReturnValue(70_000);
    usage.http(metric);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(payloads()).toHaveLength(241);
  } finally {
    usage.close();
    vi.useRealTimers();
  }
});

it('does not delay worker signals or mix them into an HTTP group', async () => {
  vi.useFakeTimers();
  const { usage, payloads } = harness();
  try {
    for (let i = 0; i < 3; i++) usage.http(metric);
    usage.job('hunts.run', 'completed', 1);
    usage.summary({ queued: 0, claimed: 0, activity_15m: 0 });
    expect(payloads().map((p) => p.event)).toEqual([
      'security_http_request',
      'security_worker_job',
      'security_worker_summary',
    ]);
    await vi.advanceTimersByTimeAsync(25);
    expect(
      payloads()
        .slice(3)
        .map((p) => p.event)
    ).toEqual(['security_http_request', 'security_http_request']);
    const [api, worker] = payloads();
    expect(api?.distinct_id).not.toBe(worker?.distinct_id);
    expect(
      payloads()
        .slice(3)
        .every((p) => p.distinct_id === api?.distinct_id)
    ).toBe(true);
  } finally {
    usage.close();
    vi.useRealTimers();
  }
});

it('drops a group at capacity and never retries after its slot becomes free', async () => {
  vi.useFakeTimers();
  const { usage, request, payloads } = harness();
  try {
    request.mockImplementation(
      (_, init) =>
        new Promise((_, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new Error('stopped')), {
            once: true,
          });
        })
    );
    const visitor = usage.visitor('fixture');
    const pages = Array.from({ length: 8 }, () => usage.deliver(visitor, page));
    for (let i = 0; i < 35; i++) usage.http(metric);
    await vi.advanceTimersByTimeAsync(1500);
    await Promise.all(pages);
    expect(request).toHaveBeenCalledTimes(8);
    expect(payloads().every((item) => item.event === page.event)).toBe(true);
    request.mockResolvedValue(new Response(null, { status: 204 }));
    usage.http(metric);
    await vi.advanceTimersByTimeAsync(1500);
    expect(payloads()).toHaveLength(9);
    expect(payloads().at(-1)?.event).toBe('security_http_request');
  } finally {
    usage.close();
    vi.useRealTimers();
  }
});

it('discards unflushed service data when stopped and starts a new sender empty', async () => {
  vi.useFakeTimers();
  try {
    const { usage, request, env } = harness();
    for (let i = 0; i < 12; i++) usage.http(metric);
    usage.close();
    usage.close();
    usage.http(metric);
    const next = harness(env);
    await vi.advanceTimersByTimeAsync(2000);
    expect(request).toHaveBeenCalledTimes(1);
    expect(next.request).not.toHaveBeenCalled();
    next.usage.http(metric);
    expect(next.request).toHaveBeenCalledTimes(1);
    next.usage.close();
  } finally {
    vi.useRealTimers();
  }
});

it('leaves the last delivery slot for a page view across repeated slow groups', async () => {
  vi.useFakeTimers();
  const { usage, request, payloads } = harness();
  try {
    request.mockImplementation(
      (_, init) =>
        new Promise((_, reject) =>
          init?.signal?.addEventListener('abort', () => reject(new Error('stopped')), {
            once: true,
          })
        )
    );
    usage.http(metric);
    for (let group = 0; group < 7; group++) {
      usage.http(metric);
      usage.http(metric);
      await vi.advanceTimersByTimeAsync(25);
    }
    const visitor = usage.visitor('fixture');
    const view = usage.deliver(visitor, page);
    expect(request).toHaveBeenCalledTimes(8);
    expect(payloads().at(-1)).toMatchObject({ distinct_id: visitor, event: page.event });
    expect(payloads().filter((item) => item.event === 'security_http_request')).toHaveLength(13);
    await vi.advanceTimersByTimeAsync(1500);
    await view;
    expect(request).toHaveBeenCalledTimes(8);
  } finally {
    usage.close();
    vi.useRealTimers();
  }
});
