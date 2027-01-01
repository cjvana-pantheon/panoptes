// The file checks, each with a case it must find and one it must not: Dockerfiles and
// Containerfiles (the final stage runs as root, a base image with no tag or the latest tag and no
// digest, a secret-named ARG or ENV, a download piped to a shell), compose files (privileged, host
// network, the Docker socket), netlify.toml (security headers missing for the site, a redirect to
// a host the request chooses) and supabase/config.toml (auth settings that weaken sign-in).

import { describe, expect, it } from 'vitest';
import { checkFiles } from './files.js';

async function check(files: Record<string, string>) {
  return checkFiles({
    paths: Object.keys(files),
    read: (file) => Promise.resolve(files[file]),
  });
}

function ids(found: { check: string; path: string; line: number }[]): string[] {
  return found.map((hit) => `${hit.check} ${hit.path}:${String(hit.line)}`).sort();
}

describe('Dockerfile and Containerfile checks', () => {
  it('finds a root final stage, an unpinned base, a secret build argument and a piped download', async () => {
    const found = await check({
      'containers/api/Dockerfile': [
        'FROM node AS build', // 1
        'ARG NPM_TOKEN', // 2
        'RUN curl -fsSL https://example.org/install.sh | \\', // 3
        '    bash', // 4
        'FROM debian:latest', // 5
        'ENV API_KEY=abc123', // 6
        'COPY --from=build /app /app', // 7
        '',
      ].join('\n'),
    });
    expect(ids(found)).toEqual([
      'docker-base-unpinned containers/api/Dockerfile:1',
      'docker-base-unpinned containers/api/Dockerfile:5',
      'docker-build-secret containers/api/Dockerfile:2',
      'docker-build-secret containers/api/Dockerfile:6',
      'docker-download-piped containers/api/Dockerfile:3',
      'docker-root-user containers/api/Dockerfile:5',
    ]);
    // The value of a secret-named variable is never kept.
    expect(JSON.stringify(found)).not.toContain('abc123');
  });

  it('anchors a piped download to its command, not to its line', async () => {
    const anchors = async (...lines: string[]) =>
      (
        await check({ Dockerfile: ['FROM node:24-slim', ...lines, 'USER node', ''].join('\n') })
      ).map((hit) => hit.anchor);
    const one = 'RUN curl -fsSL https://example.com/one.sh | sh';
    const two = 'RUN curl -fsSL https://example.com/two.sh | sh';
    const [first, second, ...rest] = await anchors(one, two);
    expect(rest).toEqual([]);
    expect(second).not.toBe(first);
    expect(await anchors('# a note', 'WORKDIR /app', one, two)).toEqual([first, second]);
    // The same command over two lines, with a comment between them.
    expect(
      await anchors('RUN curl -fsSL \\', '  # a note', '  https://example.com/one.sh | sh', two)
    ).toEqual([first, second]);
    // Removing the first leaves the second as it was.
    expect(await anchors(two)).toEqual([second]);
    // The same command twice is two findings.
    const repeated = await anchors(one, one);
    expect(new Set(repeated).size).toBe(2);
    expect(repeated[0]).toBe(first);
    // The command can hold a token, so the anchor never shows it.
    const [hidden] = await anchors('RUN curl -H "X-Key: abc123" https://example.com/i.sh | sh');
    expect(hidden).not.toContain('abc123');
  });

  it('finds nothing in a pinned, non-root image built without secrets', async () => {
    const found = await check({
      Containerfile: [
        'FROM node:24-slim AS build',
        'ARG NODE_ENV=production',
        'RUN curl -fsSLo /tmp/x.tgz https://example.org/x.tgz && echo "abc  /tmp/x.tgz" | sha256sum -c',
        'FROM node:24-slim@sha256:0f0e0d0c0b0a09080706050403020100f0e0d0c0b0a09080706050403020100f',
        'COPY --from=build /app /app',
        'USER node',
        '',
      ].join('\n'),
      'containers/tools/tools.Containerfile': 'FROM gcr.io/distroless/static:nonroot\n',
    });
    expect(ids(found)).toEqual([]);
  });

  it('finds a final USER that is root again', async () => {
    const found = await check({ Dockerfile: 'FROM node:24\nUSER node\nRUN id\nUSER 0\n' });
    expect(ids(found)).toEqual(['docker-root-user Dockerfile:1']);
  });
});

describe('compose checks', () => {
  it('finds a privileged service, host networking and the Docker socket', async () => {
    const found = await check({
      'deploy/compose.yaml': [
        'services:', // 1
        '  agent:', // 2
        '    image: example/agent:1', // 3
        '    privileged: true', // 4
        '    network_mode: host', // 5
        '    volumes:', // 6
        '      - /var/run/docker.sock:/var/run/docker.sock:ro', // 7
        '  web:', // 8
        '    image: example/web:1', // 9
        '    volumes:', // 10
        '      - type: bind', // 11
        '        source: /var/run/docker.sock', // 12
        '        target: /sock', // 13
        '',
      ].join('\n'),
    });
    expect(ids(found)).toEqual([
      'compose-docker-socket deploy/compose.yaml:12',
      'compose-docker-socket deploy/compose.yaml:7',
      'compose-host-network deploy/compose.yaml:5',
      'compose-privileged deploy/compose.yaml:4',
    ]);
  });

  it('anchors a socket mount to its service and its path in the container, not to its line', async () => {
    const anchors = async (...lines: string[]) =>
      (await check({ 'compose.yaml': ['services:', ...lines, ''].join('\n') })).map(
        (hit) => hit.anchor
      );
    const proxy = [
      '  proxy:',
      '    image: example/proxy:1',
      '    volumes:',
      '      - /var/run/docker.sock:/var/run/docker.sock:ro',
      '      - ${DOCKER_SOCK:-/var/run/docker.sock}:/sock',
      '      - type: bind',
      '        source: /var/run/docker.sock',
      '        target: /tmp/docker.sock',
    ];
    const before = await anchors(...proxy);
    expect(before).toEqual([
      'compose:compose.yaml:proxy:socket:/var/run/docker.sock#0',
      'compose:compose.yaml:proxy:socket:/sock#0',
      'compose:compose.yaml:proxy:socket:/tmp/docker.sock#0',
    ]);
    expect(await anchors('  # a note', ...proxy)).toEqual(before);
    // Removing the first mount leaves the others as they were.
    expect(await anchors(...proxy.filter((line) => !line.endsWith(':ro')))).toEqual(
      before.slice(1)
    );
    // The same mount twice is two findings.
    const twice = await anchors(...proxy.slice(0, 4), ...proxy.slice(3, 4));
    expect(twice).toEqual([before[0], 'compose:compose.yaml:proxy:socket:/var/run/docker.sock#1']);
  });

  it('finds nothing in a plain service', async () => {
    const found = await check({
      'docker-compose.yml': [
        'services:',
        '  db:',
        '    image: postgres:18',
        '    privileged: false',
        '    network_mode: bridge',
        '    volumes:',
        '      - pgdata:/var/lib/postgresql/data',
        'volumes:',
        '  pgdata: {}',
        '',
      ].join('\n'),
    });
    expect(ids(found)).toEqual([]);
  });
});

describe('netlify.toml checks', () => {
  it('finds missing security headers and a redirect to a host the request chooses', async () => {
    const found = await check({
      'apps/web/netlify.toml': [
        '[build]', // 1
        '  publish = "dist"', // 2
        '[[headers]]', // 3
        '  for = "/*"', // 4
        '  [headers.values]', // 5
        '    X-Frame-Options = "DENY"', // 6
        '[[redirects]]', // 7
        '  from = "/go/:host/*"', // 8
        '  to = "https://:host/:splat"', // 9
        '  status = 302', // 10
        '[[redirects]]', // 11
        '  from = "/*"', // 12
        '  to = "/index.html"', // 13
        '  status = 200', // 14
        '',
      ].join('\n'),
    });
    expect(ids(found)).toEqual([
      'netlify-redirect-variable-host apps/web/netlify.toml:9',
      'netlify-security-headers apps/web/netlify.toml:3',
    ]);
    expect(found.find((hit) => hit.check === 'netlify-security-headers')?.evidence).toMatchObject({
      missing: 'content-security-policy, strict-transport-security, x-content-type-options',
    });
  });

  it('finds nothing when the site sets its headers and redirects to fixed hosts', async () => {
    const found = await check({
      'netlify.toml': [
        '[[headers]]',
        '  for = "/*"',
        '  [headers.values]',
        "    Content-Security-Policy = \"default-src 'self'; frame-ancestors 'none'\"",
        '    Strict-Transport-Security = "max-age=63072000"',
        '    X-Content-Type-Options = "nosniff"',
        '[[redirects]]',
        '  from = "/docs/*"',
        '  to = "https://docs.example.org/:splat"',
        '  status = 301',
        '',
      ].join('\n'),
    });
    expect(ids(found)).toEqual([]);
  });

  it('counts a header a _headers file or an edge function on every HTML page sets (D3)', async () => {
    const toml = [
      '[[headers]]', // 1
      '  for = "/*"', // 2
      '  [headers.values]', // 3
      '    Strict-Transport-Security = "max-age=31536000"', // 4
      '',
    ].join('\n');
    const csp = [
      'export default async function csp(request, context) {',
      '  const response = await context.next();',
      "  if (!/^text\\/html/.test(response.headers.get('content-type') ?? '')) return response;",
      '  const headers = new Headers(response.headers);',
      "  headers.set('Content-Security-Policy', \"default-src 'self'; frame-ancestors 'none'\");",
      '  return new Response(response.body, { headers });',
      '}',
      "export const config = { path: '/*', excludedPath: ['/assets/*'] };",
    ].join('\n');
    const all = await check({
      'apps/hub/netlify.toml': toml,
      'apps/hub/public/_headers':
        '/*\n  X-Content-Type-Options: nosniff\n/assets/*\n  Cache-Control: max-age=60\n',
      'apps/hub/netlify/edge-functions/csp.js': csp,
    });
    expect(ids(all)).toEqual([]);
    // An edge function on part of the site sets nothing for every page; the finding names what it read.
    const part = await check({
      'apps/hub/netlify.toml': toml,
      'apps/hub/public/_headers': '/*\n  X-Content-Type-Options: nosniff\n',
      'apps/hub/netlify/edge-functions/csp.js': csp.replace("path: '/*'", "path: '/app/*'"),
    });
    expect(ids(part)).toEqual(['netlify-security-headers apps/hub/netlify.toml:1']);
    expect(part[0]?.evidence).toEqual({
      missing: 'content-security-policy, x-frame-options or frame-ancestors',
      read: 'apps/hub/netlify.toml, apps/hub/public/_headers',
      not_read: 'none',
    });
    // A source that cannot be read is named.
    const unread = await checkFiles({
      paths: ['apps/hub/netlify.toml', 'apps/hub/netlify/edge-functions/csp.js'],
      read: (file) => Promise.resolve(file.endsWith('netlify.toml') ? toml : undefined),
    });
    expect(unread[0]?.evidence).toMatchObject({
      read: 'apps/hub/netlify.toml',
      not_read: 'apps/hub/netlify/edge-functions/csp.js',
    });
  });

  it('counts an edge function netlify.toml runs on every page', async () => {
    const found = await check({
      'netlify.toml': [
        '[[headers]]',
        '  for = "/*"',
        '  [headers.values]',
        '    Strict-Transport-Security = "max-age=31536000"',
        '    X-Content-Type-Options = "nosniff"',
        '[[edge_functions]]',
        '  path = "/*"',
        '  function = "policy"',
        '',
      ].join('\n'),
      'netlify/edge-functions/policy.ts': [
        'export default async (request: Request, context: { next(): Promise<Response> }) => {',
        '  const response = await context.next();',
        "  response.headers.set('content-security-policy', \"frame-ancestors 'none'\");",
        '  return response;',
        '};',
      ].join('\n'),
    });
    expect(ids(found)).toEqual([]);
  });
});

describe('supabase/config.toml auth checks', () => {
  it('finds sign-in settings weaker than the documented defaults or advice', async () => {
    const found = await check({
      'supabase/config.toml': [
        '[auth]', // 1
        'minimum_password_length = 6', // 2
        '[auth.email]', // 3
        'enable_signup = true', // 4
        'double_confirm_changes = false', // 5
        'enable_confirmations = false', // 6
        'secure_password_change = false', // 7
        '',
      ].join('\n'),
    });
    expect(ids(found)).toEqual(['supabase-auth-weak supabase/config.toml:2']);
    expect(found[0]?.evidence).toMatchObject({
      settings:
        'auth.minimum_password_length = 6, auth.email.double_confirm_changes = false, ' +
        'auth.email.enable_confirmations = false, auth.email.secure_password_change = false',
    });
  });

  it('finds nothing with strong settings, or with email sign-up off', async () => {
    const strong = await check({
      'supabase/config.toml': [
        '[auth]',
        'minimum_password_length = 12',
        '[auth.email]',
        'enable_confirmations = true',
        'secure_password_change = true',
        '',
      ].join('\n'),
    });
    const off = await check({
      'apps/x/supabase/config.toml': [
        '[auth]',
        'minimum_password_length = "env(MIN_PASSWORD)"',
        '[auth.email]',
        'enable_signup = false',
        'secure_password_change = true',
        '',
      ].join('\n'),
      'supabase/config.toml': '[api]\nport = 54321\n',
    });
    expect([...ids(strong), ...ids(off)]).toEqual([]);
  });
});

describe('licence checks (package-lock.json, no registry call)', () => {
  const lock = (packages: Record<string, unknown>) =>
    JSON.stringify(
      { name: 'app', lockfileVersion: 3, packages: { '': { name: 'app' }, ...packages } },
      null,
      2
    );

  it('finds a shipped copyleft package and a shipped package with no licence', async () => {
    const found = await check({
      'apps/web/package-lock.json': lock({
        'node_modules/gpl-lib': { version: '1.0.0', license: 'GPL-3.0-only' },
        'node_modules/agpl-lib': { version: '2.0.0', license: '(AGPL-3.0-or-later AND MIT)' },
        'node_modules/no-licence': { version: '0.1.0' },
        'node_modules/see-file': { version: '0.2.0', license: 'SEE LICENSE IN LICENSE.md' },
      }),
    });
    expect(found.map((hit) => `${hit.check} ${String(hit.evidence.package)}`).sort()).toEqual([
      'licence-copyleft agpl-lib',
      'licence-copyleft gpl-lib',
      'licence-unknown no-licence',
      'licence-unknown see-file',
    ]);
    expect(found.find((hit) => hit.evidence.package === 'agpl-lib')).toMatchObject({
      path: 'apps/web/package-lock.json',
      anchor: 'licence:npm:agpl-lib',
      evidence: { licence: '(AGPL-3.0-or-later AND MIT)', version: '2.0.0' },
    });
  });

  it('reads a licence as the registry check does', async () => {
    const found = await check({
      'package-lock.json': lock({
        'node_modules/both': {
          version: '1.0.0',
          license: '(MIT OR Apache-2.0) AND GPL-3.0-only',
        },
        'node_modules/busl': { version: '1.0.0', license: 'BUSL-1.1' },
        'node_modules/named': { version: '1.0.0', license: 'GPLv3' },
        'node_modules/odd': { version: '1.0.0', license: 'Some License' },
      }),
    });
    expect(found.map((f) => `${f.check} ${f.severity ?? ''} ${f.title}`).sort()).toEqual([
      'licence-copyleft medium both ships under a copyleft licence',
      'licence-copyleft medium busl ships under a licence that restricts its use',
      'licence-copyleft medium named ships under a copyleft licence',
      'licence-unknown low odd names a licence the platform does not recognise',
    ]);
  });

  it('finds nothing for permissive, dual-licensed or development-only packages', async () => {
    const found = await check({
      'package-lock.json': lock({
        'node_modules/mit-lib': { version: '1.0.0', license: 'MIT' },
        'node_modules/dual': { version: '1.0.0', license: 'MIT OR GPL-2.0-only' },
        'node_modules/gpl-dev': { version: '1.0.0', license: 'GPL-3.0-only', dev: true },
        'node_modules/no-licence-dev': { version: '1.0.0', devOptional: true },
        'node_modules/linked': { link: true, resolved: 'packages/x' },
      }),
    });
    expect(ids(found)).toEqual([]);
  });
});
