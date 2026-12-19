// A denied document cannot load the application or its assets. Keep the
// recovery page self-contained and independent of all request and user data.
export function accessPage(status: 401 | 429 | 503) {
  const limited = status === 429;
  const title = limited ? 'Too many sign-in attempts' : 'Unable to verify access';
  const advice = limited
    ? 'Wait a minute and try again.'
    : 'Try again. If this keeps happening, ask an administrator to check your access.';
  return new Response(
    `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} · Panoptes</title>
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
<nav aria-label="Account"><a href="">Retry</a><a href="/cdn-cgi/access/logout">Sign out of Access</a></nav>
<small>Signing out also ends your Cloudflare Access sessions for other apps.</small>
</main></body></html>`,
    {
      status,
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'content-security-policy':
          "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        'cache-control': 'no-store',
      },
    }
  );
}
