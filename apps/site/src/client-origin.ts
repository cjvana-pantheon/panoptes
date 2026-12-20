export const privateConnectionUnavailable =
  'The private connection is unavailable on this desk. Ask your administrator to enable it.';

// The shared desk accepts browser traffic at its public address. Service clients
// use a separate loopback forward with the same port at both ends.
export function clientOrigin(cloudflareAccess: boolean): URL | null {
  if (typeof window === 'undefined' || typeof document === 'undefined') return null;
  if (!cloudflareAccess) return new URL(window.location.origin);
  const port = document.head
    .querySelector(
      'meta[name="panoptes-auth"][content="cloudflare-access"], meta[name="panoptes-auth"][content="gateway-access"]'
    )
    ?.getAttribute('data-client-port');
  if (!port || !/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) return null;
  const origin = new URL('http://127.0.0.1:' + port);
  return origin.port === port ? origin : null;
}
