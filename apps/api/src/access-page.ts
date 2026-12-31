// A denied document cannot load the application or its assets. Keep the
// recovery page self-contained and independent of all request and user data.

export interface AccessPageOptions {
  readonly providerName?: string | undefined;
  readonly logoutUrl?: string | undefined;
  readonly logoutNote?: string | undefined;
}

const DEFAULT_OPTIONS = {
  providerName: 'Cloudflare Access',
  logoutUrl: '/cdn-cgi/access/logout',
  logoutNote: 'Signing out also ends your Cloudflare Access sessions for other apps.',
} as const;

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/** Sent with every page here. They load nothing and post nothing. */
export const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'content-security-policy':
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
  'cache-control': 'no-store',
} as const;

/** `nav` and `note` are markup. Escape anything configured before passing it. */
function page(title: string, advice: string, nav: string, note = ''): string {
  return `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} &middot; Panoptes</title>
<style>
:root{color-scheme:dark;background:#0a0a0b;color:#f5f4f0;font:100%/1.6 system-ui,sans-serif}
body{display:grid;min-height:100dvh;margin:0;place-items:center}
main{width:min(31rem,100% - 3rem);padding-block:3rem}
header{font-weight:650;letter-spacing:-.025em;padding-bottom:1rem;border-bottom:1px solid #3d3d43}
header span{margin-left:.65rem;padding-left:.85rem;border-left:1px solid #3d3d43;color:#b4b5ba}
h1{font-size:clamp(1.75rem,5vw,2.4rem);letter-spacing:-.04em;line-height:1.1;margin:2rem 0 .75rem}
p{margin:0;color:#b4b5ba}nav{margin:1.75rem 0 1rem;display:flex;flex-wrap:wrap;gap:.75rem}
a{font-weight:600;color:inherit;text-decoration:none;padding:.65rem 1rem;border:1px solid #55555b;border-radius:4px}
a:first-child{color:#0a0a0b;background:#ff6b35;border-color:#ff6b35}
a:hover{text-decoration:underline}a:focus-visible{outline:2px solid #f5f4f0;outline-offset:4px}
small{font-size:.875rem;color:#a7a6a1}
</style></head><body><main>
<header>panoptes <span>security</span></header>
<h1>${title}</h1><p>${advice}</p>
<nav aria-label="Account">${nav}</nav>${note}
</main></body></html>`;
}

export function accessPage(status: 401 | 429 | 503, options?: AccessPageOptions) {
  const limited = status === 429;
  const title = limited ? 'Too many sign-in attempts' : 'Unable to verify access';
  const advice = limited
    ? 'Wait a minute and try again.'
    : 'Try again. If this keeps happening, ask an administrator to check your access.';
  const resolved = options ?? DEFAULT_OPTIONS;
  const providerName = resolved.providerName || DEFAULT_OPTIONS.providerName;
  const logoutUrl = resolved.logoutUrl;
  const logoutNote = resolved.logoutNote;
  const logoutLabel =
    providerName === 'Cloudflare Access'
      ? 'Sign out of Access'
      : `Sign out of ${escapeHtml(providerName)}`;
  const logoutLink = logoutUrl ? `<a href="${escapeHtml(logoutUrl)}">${logoutLabel}</a>` : '';
  const noteHtml = logoutNote ? `\n<small>${escapeHtml(logoutNote)}</small>` : '';
  const html = page(title, advice, `<a href="">Retry</a>${logoutLink}`, noteHtml);
  return new Response(html, { status, headers: PAGE_HEADERS });
}

const TRY_AGAIN = '<a href="/auth/oidc/start">Try again</a>';
const BACK = '<a href="/signin">Back to sign in</a>';

/**
 * The page for a refused single sign-on request. The links are fixed: reloading the callback would
 * send a used code again. The page never says which check failed. That is in the audit log.
 */
export function ssoPage(status: number): string {
  if (status === 401)
    return page(
      'Sign-in did not finish',
      'The attempt expired, was cancelled or could not be verified. Try again. If this keeps happening, ask an administrator to check the single sign-on settings.',
      TRY_AGAIN + BACK
    );
  if (status === 403)
    return page(
      'This account does not have access',
      'Ask an administrator to give this account access, then try again.',
      TRY_AGAIN + BACK
    );
  if (status === 404)
    return page(
      'Single sign-on is not enabled',
      'Use another sign-in method, or ask an administrator to turn on single sign-on.',
      BACK
    );
  if (status === 429)
    return page('Too many sign-in attempts', 'Wait a minute, then sign in again.', BACK);
  return page(
    'Single sign-on is not available',
    'Panoptes could not complete sign-in with the identity provider. Try again in a few minutes. If this keeps happening, ask an administrator to check the single sign-on settings.',
    TRY_AGAIN + BACK
  );
}
