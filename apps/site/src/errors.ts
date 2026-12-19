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
