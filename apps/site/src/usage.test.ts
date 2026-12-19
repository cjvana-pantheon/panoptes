import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { usageSignal, usageTasks } from '@panoptes/analytics/usage';
import { ApiError, createApi } from './api.js';
import { createUsage, usageCategory, UsageSharing } from './usage.js';
import { items } from './routes.js';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function mockTransport() {
  const request = vi.fn<typeof fetch>();
  vi.stubGlobal('fetch', request);
  return request;
}

describe('capability observer', () => {
  it('starts with the name alone and finishes once after output validation', async () => {
    const request = mockTransport().mockResolvedValue(Response.json({ result: 'return value' }));
    const finish = vi.fn();
    const start = vi.fn(() => finish);
    const validate = vi.fn((value: string) => value.length);
    const api = createApi({ onTaskStart: start, onUnauthenticated: vi.fn() });
    await expect(
      api.call('cases.get', { id: 'submitted value' }, z.string().transform(validate))
    ).resolves.toBe(12);
    expect(start.mock.calls).toEqual([['cases.get']]);
    expect(start).toHaveBeenCalledBefore(request);
    expect(validate).toHaveBeenCalledBefore(finish);
    expect(finish.mock.calls).toEqual([[undefined]]);
  });

  it.each([
    [0, false, true],
    [200, false, true],
    [408, false, true],
    [502, false, true],
    [504, false, true],
    [408, true, true],
    [502, true, true],
    [504, true, true],
    [500, true, false],
    [500, 'gateway', true],
    [503, true, false],
    [400, true, false],
    [403, false, false],
    [409, true, false],
    [401, false, false],
  ] as const)(
    'separates lost responses from refusals for status %i with envelope %s',
    async (status, envelope, responseMissing) => {
      const transport = mockTransport();
      if (status === 0) transport.mockRejectedValue(new TypeError('offline'));
      else
        transport.mockResolvedValue(
          envelope
            ? Response.json(
                { error: { code: envelope === 'gateway' ? 'gateway' : 'internal' } },
                { status }
              )
            : new Response('no usable reply', { status })
        );
      const end = vi.fn(),
        onUnauthenticated = vi.fn();
      const api = createApi({ onTaskStart: () => end, onUnauthenticated });
      await expect(
        api.call('investigator.configure', {}, z.object({ revision: z.int() }))
      ).rejects.toMatchObject({ status, responseMissing });
      expect(transport).toHaveBeenCalledTimes(1);
      expect(onUnauthenticated).toHaveBeenCalledTimes(status === 401 ? 1 : 0);
      expect(end).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ status, issues: [], responseMissing: false })
      );
    }
  );

  it.each([null, {}, { result: 2 }])('treats invalid response %j as a failure', async (body) => {
    mockTransport().mockResolvedValue(Response.json(body));
    const finish = vi.fn();
    const api = createApi({ onTaskStart: () => finish, onUnauthenticated: vi.fn() });
    await expect(api.call('cases.get', {}, z.string())).rejects.toMatchObject({
      code: 'internal',
      status: 200,
    });
    expect(finish).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ code: 'internal', status: 200 })
    );
  });

  it.each(['invalid_input', 'unexpected content', 'constructor'])(
    'excludes response details and unknown codes (%s)',
    async (code) => {
      const details = [{ message: 'response text' }];
      mockTransport().mockResolvedValue(
        Response.json({ error: { code, details } }, { status: 400 })
      );
      const finish = vi.fn();
      const api = createApi({ onTaskStart: () => finish, onUnauthenticated: vi.fn() });
      await expect(api.call('cases.get', {}, z.string())).rejects.toMatchObject({
        code,
        status: 400,
        issues: ['response text'],
      });
      expect(finish).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          code: code === 'invalid_input' ? code : 'internal',
          status: 400,
          issues: [],
        })
      );
    }
  );

  it('reports a network rejection without the underlying exception', async () => {
    mockTransport().mockRejectedValue(new Error('network detail'));
    const finish = vi.fn();
    const api = createApi({ onTaskStart: () => finish, onUnauthenticated: vi.fn() });
    await expect(api.call('cases.get', {}, z.string())).rejects.toMatchObject({
      code: 'internal',
      status: 0,
    });
    expect(finish).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ code: 'internal', status: 0, issues: [] })
    );
  });

  it('preserves the original exception if a validator throws', async () => {
    mockTransport().mockResolvedValue(Response.json({ result: 'x' }));
    const finish = vi.fn();
    const api = createApi({ onTaskStart: () => finish, onUnauthenticated: vi.fn() });
    const problem = new Error('response text');
    const guard = z.string().transform(() => {
      throw problem;
    });
    await expect(api.call('cases.get', {}, guard)).rejects.toBe(problem);
    expect(finish).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ code: 'internal', status: 200 })
    );
  });

  it('invalidates a session before reporting its failure', async () => {
    mockTransport().mockResolvedValue(
      Response.json({ error: { code: 'unauthenticated' } }, { status: 401 })
    );
    const invalidate = vi.fn();
    const finish = vi.fn();
    const api = createApi({ onTaskStart: () => finish, onUnauthenticated: invalidate });
    await expect(api.call('cases.get', {}, z.string())).rejects.toMatchObject({ status: 401 });
    expect(invalidate).toHaveBeenCalledBefore(finish);
    expect(finish).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ status: 401 }));
  });

  it('abandons a cancelled read without reporting a task outcome or acting on a late 401', async () => {
    const response = Promise.withResolvers<Response>();
    const request = mockTransport().mockReturnValue(response.promise);
    const invalidate = vi.fn();
    const finish = vi.fn();
    const start = vi.fn(() => finish);
    const api = createApi({ onTaskStart: start, onUnauthenticated: invalidate });
    const cancel = new AbortController();
    const read = () => api.call('workflow.tickets', {}, z.unknown(), cancel.signal);
    const pending = read();
    const signal = request.mock.calls[0]?.[1]?.signal;
    expect(signal?.aborted).toBe(false);
    cancel.abort();
    response.resolve(Response.json({ error: { code: 'unauthenticated' } }, { status: 401 }));
    await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
    await expect(read()).rejects.toMatchObject({ name: 'AbortError' });
    expect(signal?.aborted).toBe(true);
    expect(request).toHaveBeenCalledTimes(1);
    expect(start).toHaveBeenCalledTimes(1);
    expect(invalidate).not.toHaveBeenCalled();
    expect(finish).not.toHaveBeenCalled();
  });

  it('keeps the request deadline when a read also accepts cancellation', async () => {
    const timeout = new AbortController();
    const timer = vi.spyOn(AbortSignal, 'timeout').mockReturnValue(timeout.signal);
    mockTransport().mockImplementation(
      (_url, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new Error('deadline')));
        })
    );
    const finish = vi.fn();
    const api = createApi({ onTaskStart: () => finish, onUnauthenticated: vi.fn() });
    const cancel = new AbortController();
    const result = api.call('workflow.tickets', {}, z.unknown(), cancel.signal);
    timeout.abort();
    await expect(result).rejects.toMatchObject({ code: 'internal', status: 0 });
    expect(timer).toHaveBeenCalledWith(30_000);
    expect(cancel.signal.aborted).toBe(false);
    expect(finish).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ status: 0 }));
  });

  it('keeps concurrent completions matched to their start callbacks', async () => {
    const first = Promise.withResolvers<Response>();
    mockTransport()
      .mockReturnValueOnce(first.promise)
      .mockResolvedValueOnce(Response.json({ result: 1 }));
    const a = vi.fn(),
      b = vi.fn();
    const api = createApi({
      onTaskStart: (name) => (name === 'a' ? a : b),
      onUnauthenticated: vi.fn(),
    });
    const pending = api.call('a', {}, z.number());
    await api.call('b', {}, z.number());
    expect(a).not.toHaveBeenCalled();
    expect(b).toHaveBeenCalledExactlyOnceWith(undefined);
    first.resolve(Response.json({ result: 'unexpected' }));
    await expect(pending).rejects.toThrow('internal');
    expect(a).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ status: 200 }));
    expect(b).toHaveBeenCalledTimes(1);
  });

  it('keeps the request and result independent of both observer callbacks', async () => {
    const request = mockTransport().mockImplementation(() =>
      Promise.resolve(Response.json({ result: 'ok' }))
    );
    const broken = () => {
      throw new Error('observer');
    };
    for (const options of [
      {},
      { onTaskStart: broken },
      { onTaskStart: () => broken },
      { onTaskStart: () => undefined },
    ]) {
      const api = createApi({ ...options, onUnauthenticated: vi.fn() });
      await expect(api.call('cases.get', {}, z.string())).resolves.toBe('ok');
      await expect(api.call('cases.get', {}, z.number())).rejects.toMatchObject({
        status: 200,
        code: 'internal',
      });
    }
    expect(request).toHaveBeenCalledTimes(8);
  });

  it('excludes session lifecycle, capability discovery and plan requests', async () => {
    const request = mockTransport().mockRejectedValue(new Error('local fixture'));
    const start = vi.fn();
    const api = createApi({ onTaskStart: start, onUnauthenticated: vi.fn() });
    await Promise.allSettled([
      api.session(),
      api.exchange(''),
      api.signOut(),
      api.capabilityNames(),
      api.chatgpt({ action: 'status' }),
    ]);
    expect(request).toHaveBeenCalledTimes(5);
    expect(start).not.toHaveBeenCalled();
  });
});

const state = { available: true, revision: 'active-revision', policy: 1 };
const settingsPath = '/api/v1/usage';
const eventPath = settingsPath + '/event';

type Usage = ReturnType<typeof createUsage>;
function setup(width = 1200) {
  const request = mockTransport().mockImplementation((path) =>
    Promise.resolve(
      path === settingsPath ? Response.json(state) : new Response(null, { status: 204 })
    )
  );
  const privacy = { globalPrivacyControl: false, doNotTrack: '0', msDoNotTrack: '0' };
  const browser = Object.assign(new EventTarget(), { innerWidth: width, doNotTrack: '0' });
  const doc = new EventTarget();
  vi.stubGlobal('window', browser);
  vi.stubGlobal('document', doc);
  vi.stubGlobal('navigator', privacy);
  const usage = createUsage();
  const events = () =>
    request.mock.calls
      .filter(([path]) => path === eventPath)
      .map(([, options]) => {
        if (typeof options?.body !== 'string') throw new Error('Missing event');
        const body: unknown = JSON.parse(options.body);
        return z
          .strictObject({ revision: z.string(), policy: z.literal(1), signal: usageSignal })
          .parse(body);
      });
  return { request, privacy, browser, doc, usage, events };
}
async function wait(usage: Usage, status: ReturnType<Usage['snapshot']>) {
  await vi.waitFor(() => expect(usage.snapshot()).toBe(status), { interval: 1 });
}
function dialog(usage: Usage, open = true) {
  return renderToStaticMarkup(createElement(UsageSharing, { usage, open, onClose: vi.fn() }));
}

describe('internal usage reporting', () => {
  it('waits for a signed-in lifetime and valid settings, without buffering prior activity', async () => {
    const { usage, request, events } = setup();
    const pending = Promise.withResolvers<Response>();
    request.mockReturnValueOnce(pending.promise);
    usage.screen('work');
    expect(usage.onTaskStart('cases.get')).toBeUndefined();
    expect(request).not.toHaveBeenCalled();
    usage.start();
    usage.start();
    expect(usage.onTaskStart('cases.get')).toBeUndefined();
    usage.screen('cases');
    expect(request).toHaveBeenCalledTimes(1);
    expect(events()).toEqual([]);
    expect(dialog(usage)).toContain('Checking browser sharing');
    pending.resolve(Response.json(state));
    await wait(usage, 'active');
    expect(events()).toEqual([
      {
        revision: state.revision,
        policy: 1,
        signal: { event: 'security_page_viewed', screen: 'cases', layout: 'desktop' },
      },
    ]);
    const options = {
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      signal: expect.any(AbortSignal) as unknown,
    };
    expect(request.mock.calls[0]).toEqual([settingsPath, { ...options, method: 'GET' }]);
    expect(request.mock.calls[1]).toEqual([
      eventPath,
      {
        ...options,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(events()[0]),
      },
    ]);
    expect(dialog(usage, false)).not.toContain('Usage sharing');
    const html = dialog(usage);
    for (const text of [
      'Usage sharing',
      'Browser sharing is on',
      'Close',
      'Panoptes',
      'PostHog in the US',
      'account alias',
      'network address',
      'Service metrics',
      'The API skips request metrics',
      'Background jobs and queue counts',
      'To opt out',
    ])
      expect(html).toContain(text);
    expect(html).not.toContain(state.revision);
    expect(html).not.toContain('Retry');
  });

  it('excludes missing, denied and unmounted routes and categorizes every current route', async () => {
    const { usage, events } = setup();
    usage.start();
    await wait(usage, 'active');
    for (const name of ['denied', 'missing', 'signin', 'work/extra', 'bad?value', '__proto__']) {
      usage.screen(name);
      expect(usage.onTaskStart('cases.get')).toBeUndefined();
    }
    expect(events()).toEqual([]);
    for (const { name } of items) {
      const clear = usage.screen(name);
      clear();
      expect(usage.onTaskStart('cases.get')).toBeUndefined();
    }
    usage.screen('identity');
    // The rundown is the page at the root. The earlier overview keeps its own key.
    expect(items.map(({ name }) => name)).toContain('overview');
    const mapped = items.map(({ name }) => usageCategory(name));
    expect(mapped.every((entry) => entry !== undefined)).toBe(true);
    const expected = [...mapped, 'identities'];
    expect(events().map(({ signal }) => signal)).toEqual(
      expected.map((screen) => ({ event: 'security_page_viewed', screen, layout: 'desktop' }))
    );
  });

  it.each([
    [320, 'phone'],
    [639, 'phone'],
    [640, 'tablet'],
    [1023, 'tablet'],
    [1024, 'desktop'],
  ] as const)('buckets a width of %i as %s', async (width, layout) => {
    const { usage, events } = setup(width);
    usage.start();
    usage.screen('');
    await wait(usage, 'active');
    expect(events()[0]?.signal).toEqual({
      event: 'security_page_viewed',
      screen: 'rundown',
      layout,
    });
  });

  it('uses only mapped actions and suppresses obsolete or repeated task completions', async () => {
    const { usage, events } = setup();
    usage.start();
    usage.screen('cases');
    await wait(usage, 'active');
    for (const name of [
      'constructor',
      '__proto__',
      'toString',
      'cases.get/other',
      'accounts.create_signin_link',
      'tokens.create',
      'identities.upsert',
      'chatgpt',
      '',
    ]) {
      expect(usage.onTaskStart(name)).toBeUndefined();
    }
    const stale = usage.onTaskStart('cases.get');
    usage.screen('work');
    stale?.();
    usage.onTaskStart('cases.get')?.(new ApiError('unauthenticated', 401));
    vi.spyOn(performance, 'now').mockReturnValue(50);
    const tasks = Object.entries(usageTasks);
    for (const [name] of tasks) {
      const finish = usage.onTaskStart(name);
      finish?.();
      finish?.();
    }
    expect(
      events()
        .slice(2)
        .map(({ signal }) => signal)
    ).toEqual(
      tasks.map(([, task]) => ({
        task,
        event: 'security_task_succeeded',
        elapsed: 'under_250ms',
      }))
    );
  });

  it('produces closed task outcomes through the actual capability interface', async () => {
    const { usage, request, events } = setup();
    usage.start();
    usage.screen('cases');
    await wait(usage, 'active');
    vi.spyOn(performance, 'now').mockReturnValue(50);
    const api = createApi({ onUnauthenticated: usage.stop, onTaskStart: usage.onTaskStart });
    request.mockResolvedValueOnce(
      Response.json(
        { error: { code: 'invalid_input', details: [{ message: 'response text' }] } },
        { status: 400 }
      )
    );
    await expect(
      api.call('cases.get', { id: 'submitted value' }, z.string())
    ).rejects.toMatchObject({ issues: ['response text'] });
    request.mockResolvedValueOnce(Response.json({ result: 'returned content' }));
    await api.call('cases.get', {}, z.string());
    request.mockResolvedValueOnce(
      Response.json({ error: { code: 'unauthenticated' } }, { status: 401 })
    );
    await expect(api.call('cases.get', {}, z.string())).rejects.toMatchObject({ status: 401 });
    expect(
      events()
        .slice(1)
        .map(({ signal }) => signal)
    ).toEqual([
      { event: 'security_task_failed', task: 'open_case', elapsed: 'under_250ms', reason: 'input' },
      { event: 'security_task_succeeded', task: 'open_case', elapsed: 'under_250ms' },
    ]);
    expect(usage.onTaskStart('cases.get')).toBeUndefined();
  });

  it('reduces durations and failure details to their fixed categories', async () => {
    const { usage, events } = setup();
    usage.start();
    usage.screen('cases');
    await wait(usage, 'active');
    const clock = vi.spyOn(performance, 'now');
    const samples = [
      [0, 'under_250ms', new ApiError('invalid_input', 400, ['text']), 'input'],
      [249, 'under_250ms', new ApiError('not_found', 404), 'changed'],
      [250, '250ms_to_1s', new ApiError('conflict', 409), 'changed'],
      [999, '250ms_to_1s', new ApiError('internal', 503), 'unavailable'],
      [1000, '1s_to_3s', new ApiError('rate_limited', 429), 'unavailable'],
      [3000, '1s_to_3s', new ApiError('internal', 0), 'unavailable'],
      [3001, 'over_3s', new ApiError('internal', 504), 'timeout'],
      [30000, 'over_3s', new ApiError('internal', 0), 'timeout'],
      [50000, 'over_3s', new ApiError('forbidden', 403), 'other'],
    ] as const;
    for (const [ms, , error] of samples) {
      clock.mockReturnValueOnce(0).mockReturnValueOnce(ms);
      usage.onTaskStart('cases.get')?.(error);
    }
    expect(
      events()
        .slice(1)
        .map(({ signal }) => signal)
    ).toEqual(
      samples.map(([, elapsed, , reason]) => ({
        event: 'security_task_failed',
        task: 'open_case',
        elapsed,
        reason,
      }))
    );
  });

  it.each(['globalPrivacyControl', 'doNotTrack', 'msDoNotTrack', 'legacy'] as const)(
    'suppresses requests under %s',
    (mode) => {
      const { usage, privacy, browser, request } = setup();
      if (mode === 'globalPrivacyControl') privacy.globalPrivacyControl = true;
      else if (mode === 'legacy') browser.doNotTrack = 'yes';
      else privacy[mode] = '1';
      usage.start();
      usage.screen('cases');
      expect(usage.snapshot()).toBe('private');
      expect(usage.onTaskStart('cases.get')).toBeUndefined();
      expect(request).not.toHaveBeenCalled();
      expect(dialog(usage)).toContain('Browser privacy signal detected');
    }
  );

  it('rechecks a privacy change at completion and on visibility, discarding stale work', async () => {
    const { usage, privacy, doc, events, request } = setup();
    usage.start();
    usage.screen('cases');
    await wait(usage, 'active');
    const finish = usage.onTaskStart('cases.get');
    privacy.globalPrivacyControl = true;
    finish?.();
    expect(usage.snapshot()).toBe('private');
    privacy.globalPrivacyControl = false;
    doc.dispatchEvent(new Event('visibilitychange'));
    await wait(usage, 'active');
    expect(events()).toHaveLength(1);
    const second = usage.onTaskStart('cases.get');
    privacy.doNotTrack = '1';
    doc.dispatchEvent(new Event('visibilitychange'));
    expect(usage.snapshot()).toBe('private');
    second?.();
    expect(request).toHaveBeenCalledTimes(3);
  });

  it('aborts old state and event requests and ignores late replies after an account switch', async () => {
    const { usage, request, events } = setup();
    const old = Promise.withResolvers<Response>();
    request.mockReturnValueOnce(old.promise);
    usage.start();
    const leave = usage.screen('work');
    usage.stop();
    leave();
    expect(request.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
    const pending = Promise.withResolvers<Response>();
    request.mockResolvedValueOnce(Response.json(state)).mockReturnValueOnce(pending.promise);
    usage.start();
    usage.screen('cases');
    await wait(usage, 'active');
    const finish = usage.onTaskStart('cases.get');
    usage.stop();
    expect(request.mock.calls[2]?.[1]?.signal?.aborted).toBe(true);
    request.mockResolvedValueOnce(Response.json({ ...state, revision: 'new-revision' }));
    usage.start();
    usage.screen('reports');
    old.resolve(Response.json({ ...state, available: false }));
    pending.resolve(new Response(null, { status: 409 }));
    await wait(usage, 'active');
    finish?.();
    usage.onTaskStart('cases.get')?.();
    expect(events().map(({ revision }) => revision)).toEqual([
      state.revision,
      'new-revision',
      'new-revision',
    ]);
  });

  it('does not dispatch or prompt when disabled by the installation or request headers', async () => {
    const { usage, request, events } = setup();
    request.mockResolvedValueOnce(Response.json({ ...state, available: false }));
    usage.start();
    usage.screen('work');
    await wait(usage, 'off');
    expect(events()).toEqual([]);
    expect(usage.onTaskStart('cases.get')).toBeUndefined();
    expect(dialog(usage)).toContain('Browser sharing is off');
    expect(dialog(usage)).not.toContain('Retry');
  });

  it.each([
    {},
    { ...state, policy: 2 },
    { ...state, extra: true },
    { ...state, revision: '' },
    { ...state, available: 1 },
  ])('remains paused for unrecognized configuration %j', async (body) => {
    const { usage, request, events } = setup();
    request.mockResolvedValueOnce(Response.json(body));
    usage.start();
    usage.screen('work');
    await wait(usage, 'unavailable');
    expect(events()).toEqual([]);
    expect(usage.onTaskStart('cases.get')).toBeUndefined();
    expect(dialog(usage)).toContain('Retry');
  });

  it('requires an explicit retry after a network failure and does not accumulate pending activity', async () => {
    const { usage, request, events, browser } = setup();
    request.mockRejectedValueOnce(new Error('offline'));
    usage.start();
    usage.screen('work');
    await wait(usage, 'unavailable');
    browser.dispatchEvent(new Event('focus'));
    expect(request).toHaveBeenCalledTimes(1);
    expect(usage.onTaskStart('cases.get')).toBeUndefined();
    usage.screen('cases');
    usage.retry();
    usage.retry();
    await wait(usage, 'active');
    expect(events()).toHaveLength(1);
    expect(events()[0]?.signal).toMatchObject({ screen: 'cases' });
  });

  it.each([
    [409, 'changed'],
    [429, 'limited'],
    [403, 'off'],
    [500, 'unavailable'],
    [200, 'unavailable'],
    [0, 'unavailable'],
  ] as const)('pauses on event status %i without replay', async (code, status) => {
    const { usage, request, events } = setup();
    request.mockResolvedValueOnce(Response.json(state));
    if (code) request.mockResolvedValueOnce(new Response(null, { status: code }));
    else request.mockRejectedValueOnce(new Error('offline'));
    usage.start();
    usage.screen('work');
    await wait(usage, status);
    expect(events()).toHaveLength(1);
    expect(usage.onTaskStart('cases.get')).toBeUndefined();
    if (status === 'off') return;
    expect(dialog(usage)).toContain('Retry');
    usage.retry();
    await wait(usage, 'active');
    expect(events()).toHaveLength(1);
    usage.onTaskStart('cases.get')?.();
    expect(events()).toHaveLength(2);
  });

  it('rechecks privacy before accepting late settings and removes listeners on stop', async () => {
    const { usage, request, events, privacy, browser, doc } = setup();
    const pending = Promise.withResolvers<Response>();
    request.mockReturnValueOnce(pending.promise);
    const changes: string[] = [];
    const unsubscribe = usage.subscribe(() => changes.push(usage.snapshot()));
    usage.start();
    usage.screen('cases');
    privacy.globalPrivacyControl = true;
    pending.resolve(Response.json(state));
    await wait(usage, 'private');
    expect(events()).toEqual([]);
    privacy.globalPrivacyControl = false;
    browser.dispatchEvent(new Event('pageshow'));
    await wait(usage, 'active');
    expect(changes).toEqual(['private', 'checking', 'active']);
    unsubscribe();
    usage.stop();
    privacy.globalPrivacyControl = true;
    browser.dispatchEvent(new Event('focus'));
    doc.dispatchEvent(new Event('visibilitychange'));
    expect(changes).toEqual(['private', 'checking', 'active']);
    expect(usage.snapshot()).toBe('checking');
    expect(events()).toHaveLength(1);
    expect(request).toHaveBeenCalledTimes(3);
  });

  it('applies a short deadline to settings and events, dropping an aborted observation', async () => {
    const { usage, request, events } = setup();
    const deadline = new AbortController();
    const timeout = vi
      .spyOn(AbortSignal, 'timeout')
      .mockReturnValueOnce(new AbortController().signal)
      .mockReturnValueOnce(deadline.signal);
    request.mockResolvedValueOnce(Response.json(state)).mockImplementationOnce(
      (_, options) =>
        new Promise<Response>((_, reject) => {
          options?.signal?.addEventListener('abort', () => reject(new Error('timed out')));
        })
    );
    usage.start();
    usage.screen('cases');
    await wait(usage, 'active');
    expect(timeout.mock.calls).toEqual([[5000], [5000]]);
    deadline.abort();
    await wait(usage, 'unavailable');
    expect(usage.onTaskStart('cases.get')).toBeUndefined();
    expect(events()).toHaveLength(1);
  });

  it.each([401, 403, 500])(
    'rejects a settings error (%i) even if the body looks active',
    async (status) => {
      const { usage, request, events } = setup();
      request.mockResolvedValueOnce(Response.json(state, { status }));
      usage.start();
      usage.screen('work');
      await wait(usage, 'unavailable');
      expect(events()).toEqual([]);
      expect(request).toHaveBeenCalledTimes(1);
    }
  );
});
