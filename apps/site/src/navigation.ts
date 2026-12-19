// The site's own router: the address bar's pathname is the state. The site never puts a query
// string or a fragment in the address.

import { captureComputer } from './connection.js';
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
