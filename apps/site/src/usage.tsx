import { useLayoutEffect, useRef, useSyncExternalStore } from 'react';
import { usagePages, usageState, usageTasks, type UsageSignal } from '@panoptes/analytics/usage';
import type { ApiError } from './api.js';
import { Button, Dialog } from './ui.js';
import './usage.css';

type Status = 'checking' | 'active' | 'off' | 'private' | 'unavailable' | 'changed' | 'limited';
type Screen = (typeof usagePages)[number];
type View = { screen: Screen; reported: boolean };
type TaskFailure = Extract<UsageSignal, { event: 'security_task_failed' }>;

function privacySignal() {
  const browser = navigator as Navigator & {
    globalPrivacyControl?: boolean;
    msDoNotTrack?: string;
  };
  const legacy = window as Window & { doNotTrack?: string };
  return (
    browser.globalPrivacyControl === true ||
    [browser.doNotTrack, browser.msDoNotTrack, legacy.doNotTrack].some(
      (value) => value === '1' || value === 'yes'
    )
  );
}

function duration(ms: number): TaskFailure['elapsed'] {
  if (ms < 250) return 'under_250ms';
  if (ms < 1000) return '250ms_to_1s';
  return ms <= 3000 ? '1s_to_3s' : 'over_3s';
}

function failure(error: ApiError, ms: number): TaskFailure['reason'] {
  if (error.status === 408 || error.status === 504 || (error.status === 0 && ms >= 30000))
    return 'timeout';
  if (error.code === 'invalid_input' || error.status === 422) return 'input';
  if (error.code === 'conflict' || error.code === 'not_found') return 'changed';
  if (!error.status || error.status === 429 || error.status >= 500) return 'unavailable';
  return 'other';
}

export function usageCategory(name: string): Screen | undefined {
  const category = name === '' ? 'rundown' : name === 'identity' ? 'identities' : name;
  return usagePages.find((candidate) => candidate === category);
}

// The signed-in shell owns this in-memory lifetime. Only the current committed
// screen is eligible. No history, queued requests or browser identifier survives.
export function createUsage() {
  const subscribers = new Set<() => void>();
  let status: Status = 'checking';
  let running = false;
  let view: View | undefined;
  let scope: AbortController | undefined;
  let revision: string | undefined;

  function update(next: Status) {
    if (next === status) return;
    status = next;
    for (const notify of subscribers) notify();
  }

  function pause(next: Status) {
    scope?.abort();
    scope = undefined;
    revision = undefined;
    update(next);
  }

  function enabled() {
    if (!running || status !== 'active') return false;
    if (!privacySignal()) return true;
    pause('private');
    return false;
  }

  const options: RequestInit = {
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
  };

  async function send(signal: UsageSignal) {
    if (!enabled() || !scope || !revision || !view) return;
    const owner = scope;
    try {
      const response = await fetch('/api/v1/usage/event', {
        ...options,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ revision, policy: 1, signal }),
        signal: AbortSignal.any([owner.signal, AbortSignal.timeout(5000)]),
      });
      if (owner.signal.aborted || response.status === 204) return;
      if (response.status === 409) pause('changed');
      else if (response.status === 429) pause('limited');
      else if (response.status === 403) pause(privacySignal() ? 'private' : 'off');
      else pause('unavailable');
    } catch {
      if (!owner.signal.aborted) pause('unavailable');
    }
  }

  function page() {
    if (!view || view.reported || !enabled()) return;
    view.reported = true;
    const layout =
      window.innerWidth < 640 ? 'phone' : window.innerWidth < 1024 ? 'tablet' : 'desktop';
    void send({ event: 'security_page_viewed', screen: view.screen, layout });
  }

  async function check() {
    if (!running || scope) return;
    if (privacySignal()) return pause('private');
    update('checking');
    const owner = new AbortController();
    scope = owner;
    try {
      const response = await fetch('/api/v1/usage', {
        ...options,
        method: 'GET',
        signal: AbortSignal.any([owner.signal, AbortSignal.timeout(5000)]),
      });
      if (!response.ok) throw new Error();
      const body: unknown = await response.json();
      if (owner.signal.aborted) return;
      if (privacySignal()) return pause('private');
      const state = usageState.parse(body);
      if (!state.available) return pause('off');
      revision = state.revision;
      update('active');
      page();
    } catch {
      if (!owner.signal.aborted) pause('unavailable');
    }
  }

  function privacyChanged() {
    if (privacySignal()) pause('private');
    else if (status === 'private') void check();
  }

  function start() {
    if (running) return;
    running = true;
    document.addEventListener('visibilitychange', privacyChanged);
    window.addEventListener('pageshow', privacyChanged);
    window.addEventListener('focus', privacyChanged);
    void check();
  }

  function stop() {
    running = false;
    document.removeEventListener('visibilitychange', privacyChanged);
    window.removeEventListener('pageshow', privacyChanged);
    window.removeEventListener('focus', privacyChanged);
    pause('checking');
  }

  function screen(name: string) {
    const match = usageCategory(name);
    const current = match ? { screen: match, reported: false } : undefined;
    view = current;
    page();
    return () => {
      if (view === current) view = undefined;
    };
  }

  function onTaskStart(name: string) {
    if (!enabled() || !scope || !view || !Object.hasOwn(usageTasks, name)) return;
    const owner = scope;
    const current = view;
    const task = usageTasks[name as keyof typeof usageTasks];
    const startTime = performance.now();
    let finished = false;
    return (error?: ApiError) => {
      if (finished || owner.signal.aborted || current !== view || error?.status === 401) return;
      finished = true;
      const ms = performance.now() - startTime;
      const elapsed = duration(ms);
      void send(
        error
          ? { event: 'security_task_failed', task, elapsed, reason: failure(error, ms) }
          : { event: 'security_task_succeeded', task, elapsed }
      );
    };
  }

  return {
    start,
    stop,
    screen,
    onTaskStart,
    retry: () => void check(),
    snapshot: () => status,
    subscribe: (notify: () => void) => {
      subscribers.add(notify);
      return () => {
        subscribers.delete(notify);
      };
    },
  };
}
export type Usage = ReturnType<typeof createUsage>;

export function UsageScreen({ usage, name }: { usage: Usage; name: string }) {
  useLayoutEffect(() => usage.screen(name), [usage, name]);
  return null;
}

const statusText: Record<Status, [string, string]> = {
  checking: ['Checking browser sharing', 'No usage events leave this tab while we check.'],
  active: ['Browser sharing is on', 'Your administrator has enabled sharing for signed-in staff.'],
  off: ['Browser sharing is off', 'Sharing is disabled for this browser or installation.'],
  private: [
    'Browser privacy signal detected',
    'Global Privacy Control or Do Not Track has turned browser sharing off.',
  ],
  unavailable: [
    'Browser sharing paused',
    'We could not confirm the current settings. Retry to check again.',
  ],
  changed: ['Browser sharing paused', 'The settings changed. Retry to check the current settings.'],
  limited: [
    'Browser sharing paused',
    'The usage limit was reached. Wait a minute before retrying.',
  ],
};

export function UsageSharing({
  usage,
  open,
  onClose,
}: {
  usage: Usage;
  open: boolean;
  onClose: () => void;
}) {
  const summary = useRef<HTMLDivElement>(null);
  const status = useSyncExternalStore(usage.subscribe, usage.snapshot, usage.snapshot);
  // Native dialog focus can skip the status and land on Close. Move it only
  // on open, so a later settings response leaves the reader's focus alone.
  useLayoutEffect(() => {
    if (open) summary.current?.focus();
  }, [open]);
  const [title, detail] = statusText[status];
  const retry = status === 'unavailable' || status === 'changed' || status === 'limited';
  return (
    <Dialog title="Usage sharing" open={open} onClose={onClose} dismissOnBackdrop>
      <div className="usage-state" data-status={status}>
        <div role="status" aria-atomic="true" tabIndex={-1} ref={summary} className="rounded">
          <strong>{title}</strong>
          <p>{detail}</p>
        </div>
        <div className="flex items-center gap-2 max-[421px]:col-span-full">
          <Button onClick={onClose}>Close</Button>
          {retry && (
            <Button
              variant="primary"
              onClick={() => {
                // Keep focus in the dialog when Retry disappears.
                summary.current?.focus({ preventScroll: true });
                usage.retry();
              }}
            >
              Retry
            </Button>
          )}
        </div>
      </div>
      <dl className="usage-description">
        <dt>What the browser shares</dt>
        <dd>
          Panoptes measures which pages and layouts staff use. For selected tasks it records the
          action, outcome, time range and type of failure. To opt out, enable Global Privacy Control
          or Do Not Track and reload.
        </dd>
        <dt>Who receives it</dt>
        <dd>
          Panoptes uses PostHog in the US. A stable account alias links activity across sessions.
          PostHog can see the network address of the sending server.
        </dd>
        <dt>What stays out</dt>
        <dd>
          Usage events exclude names, repository details, reports, event and case content, security
          data, URLs, IP addresses, cookies and plan details. There is no session replay.
        </dd>
        <dt>Service metrics</dt>
        <dd>
          The API skips request metrics when it receives a Global Privacy Control or Do Not Track
          opt-out header. Background jobs and queue counts are measured separately.
        </dd>
      </dl>
    </Dialog>
  );
}
