import { readFile, realpath } from 'node:fs/promises';
import { extname, join, relative, isAbsolute, sep } from 'node:path';
import { PanoptesError } from '@panoptes/core';
import type { AccessGatewayMeta } from './trusted-proxy.js';

const mime: Record<string, string> = {
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.webp': 'image/webp',
  '.webmanifest': 'application/manifest+json',
};
export const sitePolicy = [
  "default-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
  "connect-src 'self'",
  "img-src 'self' data:",
  "style-src 'self' 'unsafe-inline'",
].join('; ');

function escapeAttr(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

export interface SiteInstallationMeta {
  readonly instanceName?: string | undefined;
  readonly publicOrigin?: string | undefined;
}

export async function siteResponse(
  directory: string | undefined,
  path: string,
  useAccess: boolean | AccessGatewayMeta = false,
  clientPort?: number,
  installation?: SiteInstallationMeta
): Promise<Response> {
  const missing = () => new PanoptesError('not_found', 'Site resource unavailable.');
  if (!directory || /^\/(?:api|auth|mcp|healthz)(?:\/|$)/.test(path)) throw missing();
  // Split bundles retain their original module suffix before the hash,
  // for example ArrowRight.es-aB_12.js. Only allow segments within assets.
  const asset = /^\/(?:assets\/(?:[a-zA-Z0-9_-]+\.)*)?[a-zA-Z0-9_-]+\.[a-z0-9]+$/.test(path);
  const route = /^\/(?:[a-zA-Z0-9_-]+\/)*[a-zA-Z0-9_-]*$/.test(path);
  if (!asset && !route && path !== '/index.html') throw missing();
  const entry = route || path === '/index.html';
  const type = entry
    ? 'text/html; charset=utf-8'
    : path === '/NOTICE.txt'
      ? 'text/plain; charset=utf-8'
      : mime[extname(path)];
  if (!type) throw missing();
  try {
    const root = await realpath(directory);
    const file = await realpath(join(root, entry ? 'index.html' : path.slice(1)));
    const local = relative(root, file);
    if (isAbsolute(local) || local === '..' || local.startsWith('..' + sep)) throw missing();
    let content = await readFile(file);
    const hasAccess = Boolean(useAccess);
    const metaTags: string[] = [];
    if (entry && hasAccess) {
      const listener =
        clientPort !== undefined &&
        Number.isInteger(clientPort) &&
        clientPort > 0 &&
        clientPort !== 80 &&
        clientPort <= 65535
          ? ' data-client-port="' + clientPort + '"'
          : '';
      if (typeof useAccess === 'object' && useAccess.kind !== 'cloudflare') {
        const providerAttr = ' data-provider="' + escapeAttr(useAccess.providerName) + '"';
        const logoutAttr = useAccess.logoutUrl
          ? ' data-logout-url="' + escapeAttr(useAccess.logoutUrl) + '"'
          : '';
        const noteAttr = useAccess.logoutNote
          ? ' data-logout-note="' + escapeAttr(useAccess.logoutNote) + '"'
          : '';
        metaTags.push(
          '<meta name="panoptes-auth" content="gateway-access"' +
            providerAttr +
            logoutAttr +
            noteAttr +
            listener +
            '>'
        );
      } else {
        metaTags.push('<meta name="panoptes-auth" content="cloudflare-access"' + listener + '>');
      }
    }
    if (entry && installation) {
      const cleanName = installation.instanceName
        ?.replace(/[\r\n\t]+/g, ' ')
        .trim()
        .slice(0, 48);
      if (cleanName) {
        metaTags.push(
          '<meta name="panoptes-instance-name" content="' + escapeAttr(cleanName) + '">'
        );
      }
      const parsedOrigin = installation.publicOrigin
        ? URL.parse(installation.publicOrigin.trim())
        : null;
      if (
        parsedOrigin &&
        (parsedOrigin.protocol === 'http:' || parsedOrigin.protocol === 'https:') &&
        parsedOrigin.username === '' &&
        parsedOrigin.password === ''
      ) {
        metaTags.push(
          '<meta name="panoptes-public-origin" content="' + escapeAttr(parsedOrigin.origin) + '">'
        );
      }
    }
    if (entry && metaTags.length > 0) {
      const html = content.toString('utf8');
      if (html.includes('<head>')) {
        const injected = metaTags.join('');
        content = Buffer.from(html.replace('<head>', () => '<head>' + injected));
      } else if (hasAccess) {
        throw missing();
      }
    }
    return new Response(content, {
      headers: {
        'content-type': type,
        'content-security-policy': sitePolicy,
        'cache-control':
          entry && hasAccess
            ? 'no-store'
            : !entry && path.startsWith('/assets/')
              ? 'public, max-age=31536000, immutable'
              : 'no-cache',
      },
    });
  } catch {
    throw missing();
  }
}
