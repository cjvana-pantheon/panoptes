import { useEffect, useRef, useState } from 'react';
import { withTabLease } from './access-lease.js';
import { ApiError, type Account, type ApiClient } from './api.js';

export type AccessProblem = 'denied' | 'expired' | 'limited' | 'offline' | 'changed' | 'signed-out';
class SignedOut extends Error {}

export function accessProblem(error: unknown): AccessProblem {
  if (error instanceof SignedOut) return 'signed-out';
  if (error instanceof ApiError) {
    if (error.status === 401) return 'expired';
    if (error.status === 403) return 'denied';
    if (error.status === 429) return 'limited';
  }
  return 'offline';
}

// Only counters and a deadline cross storage. Never put a user, assertion, session or
// workspace content in a tab notification or in browser storage.
const channelName = 'desk-account';
const signouts = 'desk.signouts';
const refreshes = 'desk.refreshes';
let generation = 0;
let sharedChannel: BroadcastChannel | null = null;
function readCounter(key: string) {
  try {
    return Number(localStorage.getItem(key)) || 0;
  } catch {
    return 0;
  }
}

function advance(key: string) {
  try {
    localStorage.setItem(key, String(readCounter(key) + 1));
  } catch {
    // BroadcastChannel also works when persistent storage is blocked.
  }
}

function channel() {
  try {
    return new BroadcastChannel(channelName);
  } catch {
    return null;
  }
}

export function accountChanged(signal: 'changed' | 'signed-out' | 'recheck' = 'changed') {
  const sender = sharedChannel ?? channel();
  sender?.postMessage(signal);
  if (sender !== sharedChannel) sender?.close();
  if (!sender && signal === 'recheck') advance(refreshes);
}

// Hold through the response so the next tab sees the browser's new cookie.
async function exclusive<T>(work: () => Promise<T>): Promise<T> {
  if (navigator.locks) return navigator.locks.request(channelName, work);
  // In fallback mode we also need the shared counter for queued sign-outs.
  const probe = 'desk.storage-check';
  localStorage.setItem(probe, '1');
  localStorage.removeItem(probe);
  return withTabLease(work);
}

export async function openShared(api: Pick<ApiClient, 'openAccess'>) {
  const epoch = generation;
  const previous = readCounter(signouts);
  const confirm = () => {
    if (epoch !== generation || previous !== readCounter(signouts)) throw new SignedOut();
  };
  return exclusive(async () => {
    confirm();
    const session = await api.openAccess();
    confirm();
    accountChanged('recheck');
    return session;
  });
}

const KNOWN_LOGOUT_PATHS: Readonly<Record<string, string>> = {
  '/cdn-cgi/access/logout': '/cdn-cgi/access/logout',
  '/outpost.goauthentik.io/sign_out': '/outpost.goauthentik.io/sign_out',
  '/oauth2/sign_out': '/oauth2/sign_out',
  '/.pomerium/sign_out': '/.pomerium/sign_out',
  '/_gcp_iap/clear_login_cookie': '/_gcp_iap/clear_login_cookie',
};

export function gatewayMetaInfo(): {
  providerName: string;
  logoutUrl: string | null;
  logoutNote: string | null;
} {
  if (typeof document !== 'undefined') {
    const meta = document.head?.querySelector('meta[name="panoptes-auth"]');
    if (meta?.getAttribute('content') === 'gateway-access') {
      const rawLogout = meta.getAttribute('data-logout-url');
      const logoutUrl =
        rawLogout !== null && Object.hasOwn(KNOWN_LOGOUT_PATHS, rawLogout)
          ? (KNOWN_LOGOUT_PATHS[rawLogout] ?? null)
          : null;
      return {
        providerName: meta.getAttribute('data-provider') || 'Access Gateway',
        logoutUrl,
        logoutNote: meta.getAttribute('data-logout-note') || null,
      };
    }
  }
  return {
    providerName: 'Cloudflare Access',
    logoutUrl: '/cdn-cgi/access/logout',
    logoutNote:
      'Signing out also ends your other Cloudflare Access sessions. You will need to sign in again to use those apps.',
  };
}

export async function signOutOfAccess(revoke?: () => Promise<void>) {
  await exclusive(async () => {
    await revoke?.();
    generation++;
    advance(signouts);
    accountChanged('signed-out');
    // Begin leaving Access before any asynchronous storage cleanup.
    const target = gatewayMetaInfo().logoutUrl;
    window.location.replace(target !== null ? target : '/');
  });
}

export function useAccessCheck(
  account: Account | null,
  api: Pick<ApiClient, 'session'>,
  invalidate: (problem: AccessProblem) => void,
  cloudflareAccess: boolean
) {
  const [hold, setHold] = useState<'offline' | 'limited' | 'checking' | null>(null);
  const retry = useRef<() => void>(() => {});
  const listening = cloudflareAccess || account !== null;
  // Keep the listener alive while opening changes to signed-in. Closing it
  // in the middle of this transition could discard a queued sign-out.
  useEffect(() => {
    if (!listening) return;
    const receive = (signal: unknown) => {
      if (!cloudflareAccess) invalidate('changed');
      else if (signal === 'recheck') retry.current();
      else if (signal === 'signed-out') {
        generation++;
        invalidate('signed-out');
      }
    };
    const sync = channel();
    if (cloudflareAccess) sharedChannel = sync;
    sync?.addEventListener('message', (event) => receive(event.data));
    const storage = (event: StorageEvent) => {
      if (event.key === signouts) receive('signed-out');
      if (event.key === refreshes) receive('recheck');
    };
    if (!sync && cloudflareAccess) window.addEventListener('storage', storage);
    return () => {
      if (sharedChannel === sync) sharedChannel = null;
      sync?.close();
      window.removeEventListener('storage', storage);
    };
  }, [cloudflareAccess, invalidate, listening]);

  useEffect(() => {
    if (!account) return;
    let current = true;
    let revision = 0;
    const check = async (conceal = false) => {
      const id = ++revision;
      if (conceal) setHold('checking');
      try {
        const { account: live } = await api.session();
        if (!current || id !== revision) return;
        if (live.id !== account.id || live.role !== account.role) invalidate('changed');
        else setHold(null);
      } catch (error) {
        if (!current || id !== revision) return;
        const problem = accessProblem(error);
        if (cloudflareAccess && (problem === 'offline' || problem === 'limited')) setHold(problem);
        else if (cloudflareAccess || problem === 'expired') invalidate(problem);
      }
    };
    retry.current = () => void check(true);
    const visibility = () => {
      if (document.visibilityState === 'visible') void check();
    };
    const resume = (e: PageTransitionEvent) => {
      if (e.persisted) void check();
    };
    document.addEventListener('visibilitychange', visibility);
    window.addEventListener('pageshow', resume);
    const timer = window.setInterval(visibility, 60_000);
    return () => {
      current = false;
      window.clearInterval(timer);
      retry.current = () => {};
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener('pageshow', resume);
    };
  }, [account, api, cloudflareAccess, invalidate]);
  return { hold, retry: () => retry.current() };
}
