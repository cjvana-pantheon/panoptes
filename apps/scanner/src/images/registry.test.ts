// The registry client against a loopback stand-in registry. Nothing reaches a real registry.

import { createHash } from 'node:crypto';
import { type IncomingMessage, type ServerResponse, createServer } from 'node:http';
import { gzipSync, zstdCompressSync } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { wantedFile } from './packages.js';
import { imageRefOf } from './reference.js';
import {
  ALLOWED_REGISTRIES,
  IMAGE_LIMITS,
  ImageClient,
  type ImageClientConfig,
  ImageNotRun,
} from './registry.js';
import { tarOf } from './tar-fixture.js';
import { applyLayers } from './tar.js';

const NEVER = new AbortController().signal;
const sha = (data: Buffer | string): string =>
  `sha256:${createHash('sha256').update(data).digest('hex')}`;

const LAYER_ONE = gzipSync(
  tarOf([
    { path: 'etc/os-release', content: 'ID=debian\nVERSION_ID="12"\n' },
    { path: 'var/lib/dpkg/status', content: 'Package: old\n' },
  ])
);
const LAYER_TWO = zstdCompressSync(
  tarOf([{ path: 'var/lib/dpkg/status', content: 'Package: new\nStatus: install ok installed\n' }])
);
const BOMB = gzipSync(tarOf([{ path: 'big', content: Buffer.alloc(200_000, 0) }]));
const MANY = gzipSync(
  tarOf(Array.from({ length: 20 }, (_, n) => ({ path: `f${String(n)}`, content: 'x' })))
);
const KEPT = gzipSync(
  tarOf([
    { path: 'var/lib/dpkg/status.d/a', content: 'a'.repeat(40) },
    { path: 'var/lib/dpkg/status.d/b', content: 'b'.repeat(40) },
    { path: 'var/lib/dpkg/status.d/c', content: 'c'.repeat(40) },
  ])
);

const manifestOf = (layers: Buffer[], types: string[]): string =>
  JSON.stringify({
    schemaVersion: 2,
    mediaType: 'application/vnd.oci.image.manifest.v1+json',
    config: { mediaType: 'application/vnd.oci.image.config.v1+json', digest: sha('{}'), size: 2 },
    layers: layers.map((layer, n) => ({
      mediaType: types[n],
      digest: sha(layer),
      size: layer.length,
    })),
  });
const MANIFEST = manifestOf(
  [LAYER_ONE, LAYER_TWO],
  ['application/vnd.oci.image.layer.v1.tar+gzip', 'application/vnd.oci.image.layer.v1.tar+zstd']
);
const ARM = manifestOf([LAYER_ONE], ['application/vnd.oci.image.layer.v1.tar+gzip']);
const INDEX = JSON.stringify({
  schemaVersion: 2,
  mediaType: 'application/vnd.oci.image.index.v1+json',
  manifests: [
    {
      mediaType: 'application/vnd.oci.image.manifest.v1+json',
      digest: sha(ARM),
      size: ARM.length,
      platform: { os: 'linux', architecture: 'arm64' },
    },
    {
      mediaType: 'application/vnd.oci.image.manifest.v1+json',
      digest: sha(MANIFEST),
      size: MANIFEST.length,
      platform: { os: 'linux', architecture: 'amd64' },
    },
  ],
});
const BOMB_MANIFEST = manifestOf([BOMB], ['application/vnd.oci.image.layer.v1.tar+gzip']);
const MANY_MANIFEST = manifestOf([MANY], ['application/vnd.oci.image.layer.v1.tar+gzip']);
const KEPT_MANIFEST = manifestOf([KEPT], ['application/vnd.oci.image.layer.v1.tar+gzip']);

const BLOBS = new Map([LAYER_ONE, LAYER_TWO, BOMB, MANY, KEPT].map((blob) => [sha(blob), blob]));
const MANIFESTS = new Map(
  [INDEX, MANIFEST, ARM, BOMB_MANIFEST, MANY_MANIFEST, KEPT_MANIFEST].map((text) => [
    sha(text),
    text,
  ])
);
const TAGS = new Map([
  ['library/app:1', sha(INDEX)],
  ['library/rel:1', sha(MANIFEST)],
  ['library/bomb:1', sha(BOMB_MANIFEST)],
  ['library/many:1', sha(MANY_MANIFEST)],
  ['library/kept:1', sha(KEPT_MANIFEST)],
]);

const seen: { path: string; method: string; auth: boolean }[] = [];
let server: ReturnType<typeof createServer>;
let base = '';

function answer(request: IncomingMessage, response: ServerResponse): void {
  const url = new URL(request.url ?? '/', 'http://stand-in');
  seen.push({
    path: url.pathname,
    method: request.method ?? '',
    auth: request.headers.authorization !== undefined,
  });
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
  if (url.pathname.startsWith('/cdn/sub/hop1/')) {
    const digest = url.pathname.slice('/cdn/sub/hop1/'.length);
    response.writeHead(307, { location: `../final/${digest}` }).end();
    return;
  }
  if (url.pathname.startsWith('/cdn/sub/final/')) {
    if (request.headers.authorization !== undefined) {
      response.writeHead(400).end('a token reached the CDN');
      return;
    }
    const blob = BLOBS.get(url.pathname.slice('/cdn/sub/final/'.length));
    response.writeHead(blob === undefined ? 404 : 200).end(blob);
    return;
  }
  if (url.pathname.startsWith('/cdn/')) {
    if (request.headers.authorization !== undefined) {
      response.writeHead(400).end('a token reached the CDN');
      return;
    }
    const blob = BLOBS.get(url.pathname.slice(5));
    response.writeHead(blob === undefined ? 404 : 200).end(blob);
    return;
  }
  const match = /^\/v2\/(.+)\/(manifests|blobs)\/(.+)$/.exec(url.pathname);
  if (match === null) {
    response.writeHead(404).end();
    return;
  }
  const [, repository = '', kind, reference = ''] = match;
  if (repository === 'library/limited') {
    response.writeHead(429).end();
    return;
  }
  if (repository === 'library/slow') return;
  if (repository === 'library/elsewhere') {
    response
      .writeHead(401, {
        'www-authenticate': 'Bearer realm="http://other.example/token",service="s"',
      })
      .end();
    return;
  }
  if (request.headers.authorization !== 'Bearer anon') {
    response
      .writeHead(401, { 'www-authenticate': `Bearer realm="${base}/token",service="stand-in"` })
      .end();
    return;
  }
  if (kind === 'blobs') {
    const location =
      repository === 'library/rel' ? `/cdn/sub/hop1/${reference}` : `${base}/cdn/${reference}`;
    response.writeHead(307, { location }).end();
    return;
  }
  const digest = reference.startsWith('sha256:')
    ? reference
    : TAGS.get(`${repository}:${reference}`);
  const text = digest === undefined ? undefined : MANIFESTS.get(digest);
  if (text === undefined || digest === undefined) {
    response.writeHead(404).end();
    return;
  }
  const type = (JSON.parse(text) as { mediaType: string }).mediaType;
  response.writeHead(200, { 'content-type': type, 'docker-content-digest': digest });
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

function config(overrides: Partial<ImageClientConfig> = {}): ImageClientConfig {
  return {
    ...IMAGE_LIMITS,
    registries: {},
    override: base,
    allowPrivate: true,
    platform: { os: 'linux', architecture: 'amd64' },
    ...overrides,
  };
}

function client(
  name: string,
  version: string,
  overrides: Partial<ImageClientConfig> = {}
): ImageClient {
  const ref = imageRefOf(name, version);
  if (ref === undefined) throw new Error('not a reference');
  return new ImageClient(config(overrides), ref);
}

async function reasonOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
    return 'read';
  } catch (error) {
    return error instanceof ImageNotRun ? error.reason : `threw ${String(error)}`;
  }
}

describe('ImageClient', () => {
  it('reads an image anonymously: digest by HEAD, the platform, both layers, no token at the CDN', async () => {
    const app = client('app', '1');
    seen.length = 0;
    const digest = await app.digest(NEVER);
    expect(digest).toBe(sha(INDEX));
    expect(seen.filter((one) => one.path.includes('/manifests/')).map((one) => one.method)).toEqual(
      ['HEAD', 'HEAD']
    );
    const layers = await app.layers(digest, NEVER);
    expect(layers.map((layer) => layer.digest)).toEqual([sha(LAYER_ONE), sha(LAYER_TWO)]);
    const read = [];
    for (const layer of layers) read.push(await app.readLayer(layer, wantedFile, NEVER));
    const files = applyLayers(read);
    expect(files.get('etc/os-release')?.toString('utf8')).toContain('VERSION_ID="12"');
    expect(files.get('var/lib/dpkg/status')?.toString('utf8')).toContain('Package: new');
    expect(seen.filter((one) => one.path.startsWith('/cdn/')).every((one) => !one.auth)).toBe(true);
  });

  it('stops with a class for each refusal', async () => {
    expect(await reasonOf(client('private/app', '1').digest(NEVER))).toBe('needs_login');
    expect(await reasonOf(client('app', '9').digest(NEVER))).toBe('not_found');
    expect(await reasonOf(client('limited', '1').digest(NEVER))).toBe('rate_limited');
    expect(await reasonOf(client('elsewhere', '1').digest(NEVER))).toBe('not_allowed');
    const arm = client('app', '1', { platform: { os: 'linux', architecture: 's390x' } });
    expect(await reasonOf(arm.layers(sha(INDEX), NEVER))).toBe('no_platform');
    expect(() => client('app', '1', { override: undefined as unknown as string })).toThrow(
      ImageNotRun
    );
  });

  it('holds every cap, the idle timeout and the private address guard', async () => {
    expect(
      await reasonOf(client('app', '1', { imageMaxBytes: 10 }).layers(sha(INDEX), NEVER))
    ).toBe('too_large');
    expect(
      await reasonOf(client('app', '1', { imageMaxLayers: 1 }).layers(sha(INDEX), NEVER))
    ).toBe('too_large');
    expect(
      await reasonOf(client('app', '1', { manifestMaxBytes: 10 }).layers(sha(INDEX), NEVER))
    ).toBe('too_large');
    const bomb = client('bomb', '1', { layerMaxUnpacked: 50_000 });
    const [bombLayer] = await bomb.layers(sha(BOMB_MANIFEST), NEVER);
    if (bombLayer === undefined) throw new Error('no layer');
    expect(await reasonOf(bomb.readLayer(bombLayer, wantedFile, NEVER))).toBe('too_large');
    const packed = client('bomb', '1', { layerMaxBytes: 100 });
    expect(await reasonOf(packed.layers(sha(BOMB_MANIFEST), NEVER))).toBe('too_large');
    const many = client('many', '1', { layerMaxEntries: 5 });
    const [manyLayer] = await many.layers(sha(MANY_MANIFEST), NEVER);
    if (manyLayer === undefined) throw new Error('no layer');
    expect(await reasonOf(many.readLayer(manyLayer, wantedFile, NEVER))).toBe('too_large');
    const kept = client('kept', '1', { layerMaxKept: 100 });
    const [keptLayer] = await kept.layers(sha(KEPT_MANIFEST), NEVER);
    if (keptLayer === undefined) throw new Error('no layer');
    expect(await reasonOf(kept.readLayer(keptLayer, wantedFile, NEVER))).toBe('too_large');
    const started = Date.now();
    expect(await reasonOf(client('slow', '1', { timeoutMs: 100 }).digest(NEVER))).toBe('timeout');
    expect(Date.now() - started).toBeLessThan(5_000);
    const guarded = client('app', '1', {
      override: 'https://registry.test',
      allowPrivate: false,
      resolve: () => Promise.resolve([{ address: '10.0.0.5', family: 4 }]),
    });
    expect(await reasonOf(guarded.digest(NEVER))).toBe('private_address');
    for (const literal of [
      'https://169.254.169.254',
      'https://127.0.0.1',
      'https://[::1]',
      'https://[::ffff:127.0.0.1]',
    ]) {
      const blocked = client('app', '1', {
        override: literal,
        allowPrivate: false,
        resolve: () => Promise.reject(new Error('must not resolve an IP literal')),
      });
      expect(await reasonOf(blocked.digest(NEVER))).toBe('private_address');
    }
    expect(await reasonOf(client('app', '1', { allowPrivate: false }).digest(NEVER))).toBe(
      'not_allowed'
    );
  });

  it('resolves multi-hop relative layer redirects against the previous redirect URL', async () => {
    const rel = client('rel', '1');
    const layers = await rel.layers(sha(MANIFEST), NEVER);
    const [first] = layers;
    if (first === undefined) throw new Error('no layer');
    const read = await rel.readLayer(first, wantedFile, NEVER);
    expect(applyLayers([read]).get('etc/os-release')?.toString('utf8')).toContain(
      'VERSION_ID="12"'
    );
  });
});

describe('the registries read', () => {
  it('are Docker Hub, ghcr.io, quay.io and cgr.dev, each with its own token realm, and no other', () => {
    expect(ALLOWED_REGISTRIES).toEqual({
      'docker.io': { api: 'https://registry-1.docker.io', realms: ['auth.docker.io'] },
      'ghcr.io': { api: 'https://ghcr.io', realms: ['ghcr.io'] },
      'quay.io': { api: 'https://quay.io', realms: ['quay.io'] },
      'cgr.dev': { api: 'https://cgr.dev', realms: ['cgr.dev'] },
    });
    const cfg = { ...IMAGE_LIMITS, registries: ALLOWED_REGISTRIES, allowPrivate: false };
    const platform = { os: 'linux', architecture: 'amd64' };
    for (const name of ['ghcr.io/o/app', 'quay.io/o/app', 'cgr.dev/chainguard/node']) {
      const ref = imageRefOf(name, 'latest');
      if (ref === undefined) throw new Error('no reference');
      expect(new ImageClient({ ...cfg, platform }, ref).base.host).toBe(ref.registry);
    }
    const elsewhere = imageRefOf('registry.example.com/o/app', 'latest');
    if (elsewhere === undefined) throw new Error('no reference');
    expect(() => new ImageClient({ ...cfg, platform }, elsewhere)).toThrow(ImageNotRun);
  });
});
