// The site's own router: the address bar's pathname is the state. The site never puts a query
// string or a fragment in the address.

import { captureComputer } from './connection.js';
import { resolveRoute } from './routes.js';
import { useSyncExternalStore } from 'react';

const listeners = new Set<() => void>();

function notify(): void {
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  window.addEventListener('popstate', listener);
  return () => {
    listeners.delete(listener);
    window.removeEventListener('popstate', listener);
  };
}

/**
 * Moves to `path`, adding a history entry, or replacing the current one with `replace`. `state`
 * rides in the history entry, never in the address (the identity page's kind and id); a move with
 * state always adds an entry, even to the same path.
 */
export function navigate(
  path: string,
  options: { replace?: boolean; state?: Record<string, string> } = {}
): void {
  const state = options.state ?? null;
  if (state === null && path === window.location.pathname && window.location.search === '') return;
  if (options.replace === true) window.history.replaceState(state, '', path);
  else window.history.pushState(state, '', path);
  notify();
}

/**
 * Shows Sign in in place of this page. With `keepPage`, the page's path (never its query, screen
 * state or account) rides in this history entry so sign-in can return to it. That keeps it in this
 * tab and out of the address and browser storage. A second refusal keeps the first page.
 */
export function openSignin({ keepPage }: { keepPage: boolean }): void {
  const { pathname } = window.location;
  if (keepPage && pathname === '/signin') return;
  window.history.replaceState(keepPage ? { next: pathname } : null, '', '/signin');
  notify();
}

/** The page `openSignin` kept in this history entry. Check it with `returnPath` before use. */
export function keptPage(): unknown {
  const state: unknown = window.history.state;
  return typeof state === 'object' && state !== null && 'next' in state ? state.next : null;
}

/** Where to go after sign-in: the kept page when this account can open it, otherwise Rundown. */
export function returnPath(next: unknown, admin: boolean): string {
  // A second slash would make the browser read the first part as a host.
  if (typeof next !== 'string' || !/^\/(?!\/)/.test(next)) return '/';
  const { name } = resolveRoute(next, admin);
  return name === 'missing' || name === 'denied' ? '/' : next;
}

/** The current pathname, re-rendering on every navigation. */
export function usePathname(): string {
  return useSyncExternalStore(
    subscribe,
    () => window.location.pathname,
    () => '/'
  );
}

/** The current history entry's state as JSON text ('null' for none), re-rendering on each move. */
export function useHistoryState(): string {
  return useSyncExternalStore(
    subscribe,
    () => JSON.stringify(window.history.state ?? null),
    () => 'null'
  );
}

/**
 * Takes the sign-in token from the address, if any, and leaves the address without a query string
 * or fragment. Runs before anything else on the page: nothing that records the address (the
 * analytics SDK, session replay) has started yet.
 */
export function takeSigninToken(cloudflareAccess: boolean): string | null {
  const { pathname, search, hash } = window.location;
  captureComputer(pathname, hash);
  const token =
    !cloudflareAccess && pathname === '/signin' ? new URLSearchParams(search).get('token') : null;
  if (search !== '' || hash !== '') window.history.replaceState(null, '', pathname);
  return token === null || token === '' ? null : token;
}
