// The images.scan job against a real database as the runtime role, a loopback stand-in answering
// as a registry and as OSV, and images built in the test from small tar layers. Nothing reaches a
// real registry or OSV.

import { createHash } from 'node:crypto';
import { type IncomingMessage, type ServerResponse, createServer } from 'node:http';
import { gzipSync } from 'node:zlib';
import { invoke } from '@panoptes/capabilities';
import { jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { JobContext } from '../loop.js';
import { IMAGE_LIMITS } from './registry.js';
import { type ImagesConfig, imagesScan } from './scan.js';
import { tarOf } from './tar-fixture.js';

const NL = String.fromCharCode(10);
const NOW = new Date('2026-12-11T12:00:00.000Z');
const REPO = '00000000-0000-4000-8000-0000000000d1';
const sha = (data: Buffer | string): string =>
  `sha256:${createHash('sha256').update(data).digest('hex')}`;

const dpkg = (openssl: string) =>
  [
    'Package: libssl3',
    'Status: install ok installed',
    'Source: openssl',
    `Version: ${openssl}`,
    '',
    'Package: zlib1g',
    'Status: install ok installed',
    'Source: zlib',
    'Version: 1:1.2.13.dfsg-1',
    '',
  ].join(NL);

function imageOf(files: { path: string; content: string }[]): {
  manifest: string;
  blobs: Buffer[];
} {
  const layer = gzipSync(tarOf(files));
  const manifest = JSON.stringify({
    schemaVersion: 2,
    mediaType: 'application/vnd.docker.distribution.manifest.v2+json',
    config: {
      mediaType: 'application/vnd.docker.container.image.v1+json',
      digest: sha('{}'),
      size: 2,
    },
    layers: [
      {
        mediaType: 'application/vnd.docker.image.rootfs.diff.tar.gzip',
        digest: sha(layer),
        size: layer.length,
      },
    ],
  });
  return { manifest, blobs: [layer] };
}

const DEBIAN_OLD = imageOf([
  { path: 'usr/lib/os-release', content: 'ID=debian\nVERSION_ID="12"\n' },
  { path: 'var/lib/dpkg/status', content: dpkg('3.0.14-1~deb12u2') },
]);
const DEBIAN_NEW = imageOf([
  { path: 'usr/lib/os-release', content: 'ID=debian\nVERSION_ID="12"\n' },
  { path: 'var/lib/dpkg/status', content: dpkg('3.0.15-1~deb12u1') },
]);
const ALPINE = imageOf([
  { path: 'etc/os-release', content: 'ID=alpine\nVERSION_ID=3.20.3\n' },
  {
    path: 'lib/apk/db/installed',
    content: ['P:libcrypto3', 'V:3.3.1-r0', 'o:openssl', ''].join(NL),
  },
]);
const SCRATCH = imageOf([{ path: 'usr/bin/deno', content: 'binary' }]);
const BAD_OS = imageOf([
  { path: 'etc/os-release', content: 'ID=alpine\nVERSION_ID=3.20\u0000evil\n' },
  {
    path: 'lib/apk/db/installed',
    content: ['P:libcrypto3', 'V:3.3.1-r0', 'o:openssl', ''].join(NL),
  },
]);
const LAYER_A = gzipSync(
  tarOf([
    { path: 'etc/os-release', content: 'ID=debian\nVERSION_ID="12"\n' },
    { path: 'var/lib/dpkg/status.d/p1', content: 'Package: p1\nVersion: 1.0\n' + 'x'.repeat(200) },
  ])
);
const LAYER_B = gzipSync(
  tarOf([
    { path: 'var/lib/dpkg/status.d/p2', content: 'Package: p2\nVersion: 1.0\n' + 'y'.repeat(200) },
  ])
);
const MULTI_KEPT = {
  manifest: JSON.stringify({
    schemaVersion: 2,
    mediaType: 'application/vnd.docker.distribution.manifest.v2+json',
    config: {
      mediaType: 'application/vnd.docker.container.image.v1+json',
      digest: sha('{}'),
      size: 2,
    },
    layers: [LAYER_A, LAYER_B].map((layer) => ({
      mediaType: 'application/vnd.docker.image.rootfs.diff.tar.gzip',
      digest: sha(layer),
      size: layer.length,
    })),
  }),
  blobs: [LAYER_A, LAYER_B],
};

const TAGS = new Map([
  ['library/app:1', DEBIAN_OLD],
  ['library/app:2', DEBIAN_NEW],
  ['grafana/k6:1', ALPINE],
  ['denoland/deno:bin', SCRATCH],
  ['library/bados:1', BAD_OS],
  ['library/multikept:1', MULTI_KEPT],
]);
const MANIFESTS = new Map([...TAGS.values()].map((image) => [sha(image.manifest), image.manifest]));
const BLOBS = new Map(
  [...TAGS.values()].flatMap((image) => image.blobs.map((blob) => [sha(blob), blob]))
);

const ADVISORIES = new Map<string, unknown>([
  [
    'DEBIAN-CVE-2024-0001',
    {
      id: 'DEBIAN-CVE-2024-0001',
      modified: '2026-01-01T00:00:00Z',
      summary: 'openssl: a flaw in certificate checks',
      affected: [
        {
          package: { ecosystem: 'Debian:12', name: 'openssl' },
          ranges: [
            { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0.15-1~deb12u1' }] },
          ],
        },
      ],
    },
  ],
  [
    'DEBIAN-CVE-2024-0002',
    {
      id: 'DEBIAN-CVE-2024-0002',
      modified: '2026-01-01T00:00:00Z',
      summary: 'openssl: no fix yet',
      affected: [
        {
          package: { ecosystem: 'Debian:12', name: 'openssl' },
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
        },
      ],
    },
  ],
  [
    'DEBIAN-CVE-2023-0003',
    {
      id: 'DEBIAN-CVE-2023-0003',
      modified: '2026-01-01T00:00:00Z',
      summary: 'zlib: fixed long ago',
      affected: [
        {
          package: { ecosystem: 'Debian:12', name: 'zlib' },
          ranges: [
            { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1:1.2.11.dfsg-1' }] },
          ],
        },
      ],
    },
  ],
  [
    'ALPINE-CVE-2024-0004',
    {
      id: 'ALPINE-CVE-2024-0004',
      modified: '2026-01-01T00:00:00Z',
      summary: 'openssl on Alpine',
      affected: [
        {
          package: { ecosystem: 'Alpine:v3.20', name: 'openssl' },
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.3.2-r0' }] }],
        },
      ],
    },
  ],
]);

const requests: { method: string; path: string }[] = [];
let server: ReturnType<typeof createServer>;
let base = '';

function answer(request: IncomingMessage, response: ServerResponse): void {
  const url = new URL(request.url ?? '/', 'http://stand-in');
  requests.push({ method: request.method ?? '', path: url.pathname });
  if (url.pathname === '/osv/v1/querybatch') {
    let body = '';
    request.on('data', (chunk: Buffer) => {
      body += chunk.toString('utf8');
    });
    request.on('end', () => {
      const asked = z
        .object({
          queries: z.array(
            z.object({
              package: z.object({ ecosystem: z.string(), name: z.string() }),
              version: z.string(),
            })
          ),
        })
        .parse(JSON.parse(body));
      const results = asked.queries.map((query) => {
        const key = `${query.package.ecosystem}|${query.package.name}|${query.version}`;
        const ids: Record<string, string[]> = {
          'Debian:12|openssl|3.0.14-1~deb12u2': ['DEBIAN-CVE-2024-0001', 'DEBIAN-CVE-2024-0002'],
          'Debian:12|openssl|3.0.15-1~deb12u1': ['DEBIAN-CVE-2024-0002'],
          'Debian:12|zlib|1:1.2.13.dfsg-1': ['DEBIAN-CVE-2023-0003'],
          'Alpine:v3.20|openssl|3.3.1-r0': ['ALPINE-CVE-2024-0004'],
        };
        const found = ids[key] ?? [];
        return found.length === 0
          ? {}
          : { vulns: found.map((id) => ({ id, modified: '2026-01-01T00:00:00Z' })) };
      });
      response
        .writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ results }));
    });
    return;
  }
  const advisory = /^\/osv\/v1\/vulns\/(.+)$/.exec(url.pathname)?.[1];
  if (advisory !== undefined) {
    const record = ADVISORIES.get(decodeURIComponent(advisory));
    response.writeHead(record === undefined ? 404 : 200, { 'content-type': 'application/json' });
    response.end(JSON.stringify(record ?? {}));
    return;
  }
  if (url.pathname === '/token') {
    const scope = url.searchParams.get('scope') ?? '';
    if (scope.includes('private/')) {
      response.writeHead(401).end();
      return;
    }
    response
      .writeHead(200, { 'content-type': 'application/json' })
      .end(JSON.stringify({ token: 'anon' }));
    return;
  }
  const match = /^\/v2\/(.+)\/(manifests|blobs)\/(.+)$/.exec(url.pathname);
  if (match === null) {
    response.writeHead(404).end();
    return;
  }
  if (request.headers.authorization !== 'Bearer anon') {
    response
      .writeHead(401, { 'www-authenticate': `Bearer realm="${base}/token",service="s"` })
      .end();
    return;
  }
  const [, repository = '', kind, reference = ''] = match;
  if (kind === 'blobs') {
    const blob = BLOBS.get(reference);
    response.writeHead(blob === undefined ? 404 : 200).end(blob);
    return;
  }
  const image = TAGS.get(`${repository}:${reference}`);
  const text = image?.manifest ?? MANIFESTS.get(reference);
  if (text === undefined) {
    response.writeHead(404).end();
    return;
  }
  response.writeHead(200, {
    'content-type': 'application/vnd.docker.distribution.manifest.v2+json',
    'docker-content-digest': sha(text),
  });
  response.end(request.method === 'HEAD' ? undefined : text);
}

beforeAll(async () => {
  server = createServer(answer);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('no port');
  base = `http://127.0.0.1:${String(address.port)}`;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

function config(at: Date, overrides: Partial<ImagesConfig['client']> = {}): ImagesConfig {
  return {
    client: {
      ...IMAGE_LIMITS,
      registries: {},
      override: base,
      allowPrivate: true,
      platform: { os: 'linux', architecture: 'amd64' },
      ...overrides,
    },
    osvUrl: `${base}/osv`,
    fetch,
    on: true,
    now: () => at,
  };
}

async function run(db: Sql, setup: ImagesConfig): Promise<Record<string, unknown>> {
  const ctx: JobContext = {
    db,
    heartbeat: () => Promise.resolve(),
    signal: new AbortController().signal,
  };
  const job = jobFromRow({
    id: '00000000-0000-4000-8000-0000000000d2',
    kind: 'images.scan',
    payload: { repo: 'hosted' },
    state: 'claimed',
    priority: 0,
    run_after: NOW,
    attempts: 1,
    max_attempts: 3,
    lease_seconds: 900,
    claimed_by: null,
    claimed_at: NOW,
    heartbeat_at: NOW,
    result: null,
    error: null,
    dedupe_key: null,
    created_at: NOW,
    finished_at: null,
  });
  return z.record(z.string(), z.unknown()).parse(await imagesScan(setup)(job, ctx));
}

async function inventory(db: Sql, images: [string, string, string][]): Promise<void> {
  await db`delete from inventory_items where repo_id = ${REPO}`;
  for (const [name, version, path] of images) {
    await db`
      insert into inventory_items (repo_id, branch, commit_sha, ecosystem, kind, package, version, source_path)
      values (${REPO}, 'main', 'abc', 'docker', 'image', ${name}, ${version}, ${path})`;
  }
}

async function findings(db: Sql): Promise<string[]> {
  const rows = await db<{ key: string; rule_id: string; status: string; fixed: string | null }[]>`
    select a.key, f.rule_id, f.status, f.evidence -> 'fixed' ->> 0 as fixed
    from findings f join assets a on a.id = f.asset_id
    where a.kind = 'container_image' order by 1, 2`;
  return rows.map((row) => `${row.key} ${row.rule_id} ${row.status} ${row.fixed ?? ''}`);
}

describe('images.scan', () => {
  it("files each fixable advisory of an image's packages on a child asset of the repo, and closes it when gone", async () => {
    await withRuntimeTestDb(async (db) => {
      await db`
        insert into repos (id, name, url, branches, enabled)
        values (${REPO}, 'hosted', '/repos/hosted', array['main'], true)`;
      await inventory(db, [
        ['app', '1', 'Dockerfile'],
        ['docker.io/grafana/k6', '1', 'containers/k6/Containerfile'],
        ['denoland/deno', 'bin', 'containers/devcheck/Containerfile'],
        ['private/app', '1', 'deploy/Dockerfile'],
      ]);
      requests.length = 0;
      const first = await run(db, config(NOW));
      expect(first).toMatchObject({
        images: 4,
        images_read: 2,
        not_run_no_os: 1,
        not_run_needs_login: 1,
        unfixed: 1,
        findings_created: 2,
      });
      expect(await findings(db)).toEqual([
        'image:hosted#docker.io/grafana/k6:1 ALPINE-CVE-2024-0004 open 3.3.2-r0',
        'image:hosted#docker.io/library/app:1 DEBIAN-CVE-2024-0001 open 3.0.15-1~deb12u1',
      ]);

      // Container image assets are children of repo:hosted so repository queries find them.
      const sys = { db, actor: { kind: 'system' as const }, now: () => NOW };
      const children = z
        .object({ items: z.array(z.object({ key: z.string(), parent_id: z.guid().nullable() })) })
        .parse(
          await invoke(sys, 'assets.list', {
            parent_key: 'repo:hosted',
            kind: 'container_image',
            limit: 50,
          })
        );
      expect(children.items.map((item) => item.key)).toEqual([
        'image:hosted#docker.io/grafana/k6:1',
        'image:hosted#docker.io/library/app:1',
      ]);
      expect(children.items.every((item) => item.parent_id !== null)).toBe(true);

      const evidence = await db<{ evidence: Record<string, unknown> }[]>`
        select f.evidence from findings f where f.rule_id = 'DEBIAN-CVE-2024-0001'`;
      expect(evidence[0]?.evidence).toMatchObject({
        image: 'docker.io/library/app:1',
        digest: sha(DEBIAN_OLD.manifest),
        package: 'openssl',
        version: '3.0.14-1~deb12u2',
        binaries: ['libssl3'],
        files: ['main:Dockerfile'],
        range_checked: true,
      });
      const alpine = await db<{ evidence: Record<string, unknown> }[]>`
        select f.evidence from findings f where f.rule_id = 'ALPINE-CVE-2024-0004'`;
      expect(alpine[0]?.evidence).toMatchObject({ range_checked: true });
      expect(new Set(requests.map((one) => one.method))).toEqual(new Set(['GET', 'HEAD', 'POST']));
      expect(
        requests
          .filter((one) => one.method === 'POST')
          .every((one) => one.path === '/osv/v1/querybatch')
      ).toBe(true);

      requests.length = 0;
      const second = await run(db, config(new Date(NOW.getTime() + 25 * 3_600_000)));
      expect(second).toMatchObject({ images_read: 0, images_cached: 2 });
      expect(requests.filter((one) => one.path.includes('/blobs/'))).toHaveLength(0);
      expect(await findings(db)).toHaveLength(2);

      await inventory(db, [
        ['app', '2', 'Dockerfile'],
        ['docker.io/grafana/k6', '1', 'containers/k6/Containerfile'],
      ]);
      await run(db, config(new Date(NOW.getTime() + 26 * 3_600_000)));
      expect(await findings(db)).toEqual([
        'image:hosted#docker.io/grafana/k6:1 ALPINE-CVE-2024-0004 open 3.3.2-r0',
        'image:hosted#docker.io/library/app:1 DEBIAN-CVE-2024-0001 fixed 3.0.15-1~deb12u1',
      ]);
    });
  });

  it('reads no registry that is not on the list, leaves findings when not read, and stays off by default', async () => {
    await withRuntimeTestDb(async (db) => {
      await db`
        insert into repos (id, name, url, branches, enabled)
        values (${REPO}, 'hosted', '/repos/hosted', array['main'], true)`;
      await inventory(db, [['app', '1', 'Dockerfile']]);

      requests.length = 0;
      const omitted = config(NOW);
      delete omitted.on;
      expect(await run(db, omitted)).toEqual({ off: 1 });
      expect(await run(db, { ...config(NOW), on: false })).toEqual({ off: 1 });
      expect(requests).toHaveLength(0);

      await run(db, config(NOW));
      expect(await findings(db)).toHaveLength(1);
      requests.length = 0;
      const setup = config(new Date(NOW.getTime() + 25 * 3_600_000));
      delete setup.client.override;
      expect(await run(db, setup)).toMatchObject({ not_run_not_allowed: 1, images_read: 0 });
      expect(requests).toHaveLength(0);
      expect((await findings(db))[0]).toContain(' open ');
    });
  });

  it('records digest-pinned images in image_refs for images.list and survives malformed os-release and cross-layer kept caps', async () => {
    await withRuntimeTestDb(async (db) => {
      await db`
        insert into repos (id, name, url, branches, enabled)
        values (${REPO}, 'hosted', '/repos/hosted', array['main'], true)`;
      const oldDigest = sha(DEBIAN_OLD.manifest);
      const alpineDigest = sha(ALPINE.manifest);
      await inventory(db, [
        ['app', `1@${oldDigest}`, 'Dockerfile'],
        ['docker.io/grafana/k6', `@${alpineDigest}`, 'containers/k6/Containerfile'],
        ['bados', '1', 'bad/Dockerfile'],
        ['multikept', '1', 'big/Dockerfile'],
      ]);
      const result = await run(db, config(NOW, { imageMaxKept: 300 }));
      expect(result).toMatchObject({
        images: 4,
        images_read: 2,
        not_run_unsupported_os: 1,
        not_run_too_large: 1,
        findings_created: 2,
      });

      const sys = { db, actor: { kind: 'system' as const }, now: () => NOW };
      const pageSchema = z.object({
        items: z.array(
          z.object({
            reference: z.object({ untrusted: z.literal(true), text: z.string() }),
            outcome: z.string(),
            digest: z.string().nullable(),
            digest_outcome: z.string().nullable(),
            digest_not_run_class: z.string().nullable(),
            open_findings: z.int(),
          })
        ),
      });
      const all = pageSchema.parse(await invoke(sys, 'images.list', { limit: 50 }));
      expect(all.items).toEqual([
        expect.objectContaining({
          reference: { untrusted: true, text: `docker.io/grafana/k6@${alpineDigest}` },
          outcome: 'ok',
          digest: alpineDigest,
          digest_outcome: 'ok',
          open_findings: 1,
        }),
        expect.objectContaining({
          reference: { untrusted: true, text: `docker.io/library/app:1@${oldDigest}` },
          outcome: 'ok',
          digest: oldDigest,
          digest_outcome: 'ok',
          open_findings: 1,
        }),
        expect.objectContaining({
          reference: { untrusted: true, text: 'docker.io/library/bados:1' },
          outcome: 'ok',
          digest_outcome: 'not_run',
          digest_not_run_class: 'unsupported_os',
          open_findings: 0,
        }),
        expect.objectContaining({
          reference: { untrusted: true, text: 'docker.io/library/multikept:1' },
          outcome: 'ok',
          digest_outcome: 'not_run',
          digest_not_run_class: 'too_large',
          open_findings: 0,
        }),
      ]);

      const byRepo = pageSchema.parse(
        await invoke(sys, 'images.list', { repo: 'hosted', limit: 50 })
      );
      expect(byRepo.items.map((item) => [item.reference.text, item.open_findings])).toEqual([
        [`docker.io/grafana/k6@${alpineDigest}`, 1],
        [`docker.io/library/app:1@${oldDigest}`, 1],
      ]);
    });
  });
});
