// What the site says for each error code the API answers with. The API's own message is never
// shown: it is written for developers, and a refusal's wording is the site's to choose.

import type { ErrorCode } from '@panoptes/core';

const SENTENCES: Readonly<Record<ErrorCode, string>> = {
  unauthenticated: 'Your session has ended. Sign in again with a new link.',
  forbidden: 'Your account is not allowed to do this. Ask a workspace administrator for access.',
  invalid_input: 'The request contains an invalid value. Check the fields and try again.',
  not_found: 'This item is unavailable. Refresh the list or check the link.',
  conflict: 'This changed while you were working. Reload the page and try again.',
  rate_limited: 'Too many failed attempts from this address. Wait a minute, then try again.',
  internal: 'The request failed. Check your connection and try again.',
};

/** The sentence for an error code no version of the site knows. */
export const UNKNOWN_ERROR_SENTENCE = 'The request failed. Try again in a moment.';

/** The sentence a failed sign-in link shows, whatever the reason: one answer for all of them. */
export const SIGNIN_FAILED_SENTENCE =
  'This sign-in link did not work. Each link works once and expires after 15 minutes. Ask a workspace administrator for a new link.';

/** Notice when sign-in succeeded on the server but the browser dropped the Secure cookie on remote HTTP. */
export const HTTP_COOKIE_BLOCKED_SENTENCE =
  'Sign-in succeeded, but this browser dropped the Secure session cookie over remote plain HTTP. Configure HTTPS (PANOPTES_PUBLIC_URL=https://...) behind a TLS reverse proxy, or connect via SSH loopback forwarding (http://127.0.0.1:<port>).';

/** Notice when sign-in succeeded over HTTPS or loopback, yet the session cookie did not persist. */
export const PROXY_COOKIE_BLOCKED_SENTENCE =
  'Sign-in succeeded, but the session cookie did not persist on the next request. Check that your reverse proxy forwards Cookie and Set-Cookie headers unchanged for the exact PANOPTES_PUBLIC_URL host and path, and that cookies are not blocked in this browser.';

/** Pre-login warning shown on /signin when viewing Panoptes over remote plain HTTP. */
export const REMOTE_HTTP_WARNING_SENTENCE =
  'You are viewing Panoptes over remote plain HTTP. Browsers drop Secure session cookies over non-loopback HTTP, so sign-in links and passwords will not stay signed in. Configure HTTPS (PANOPTES_PUBLIC_URL=https://...) behind a TLS reverse proxy, or use SSH loopback forwarding (http://127.0.0.1:<port>).';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

export type SessionCookieBlockedReason = 'http_cookie_blocked' | 'proxy_cookie_blocked';

/** Whether the browser is viewing Panoptes over plain HTTP on a non-loopback host. */
export function isRemotePlainHttp(loc?: Pick<Location, 'protocol' | 'hostname'> | null): boolean {
  const target = loc !== undefined ? loc : typeof window !== 'undefined' ? window.location : null;
  if (!target || target.protocol !== 'http:') return false;
  const host = target.hostname.toLowerCase();
  return host.length > 0 && !LOOPBACK_HOSTS.has(host);
}

/** Classifies an immediate post-sign-in cookie persistence failure from the browser location. */
export function sessionCookieBlockedReason(
  loc?: Pick<Location, 'protocol' | 'hostname'> | null
): SessionCookieBlockedReason {
  return isRemotePlainHttp(loc) ? 'http_cookie_blocked' : 'proxy_cookie_blocked';
}

/** Thrown when sign-in succeeded on the server but the session cookie did not persist. */
export class SessionCookieBlockedError extends Error {
  readonly reason: SessionCookieBlockedReason;

  constructor(reason: SessionCookieBlockedReason) {
    super(reason);
    this.name = 'SessionCookieBlockedError';
    this.reason = reason;
  }
}

function isErrorCode(code: string): code is ErrorCode {
  return Object.hasOwn(SENTENCES, code);
}

/** The site's sentence for an error code, or the generic one for a code it does not know. */
export function errorSentence(code: string): string {
  return isErrorCode(code) ? SENTENCES[code] : UNKNOWN_ERROR_SENTENCE;
}

/** The code as analytics records it: a known code, else `internal`. */
export function reportedCode(code: string): ErrorCode {
  return isErrorCode(code) ? code : 'internal';
}
