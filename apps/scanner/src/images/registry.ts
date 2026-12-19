// Reading an image from its registry, anonymously, through the OCI distribution API.
// Guards: only allow-listed registries, https only, DNS lookup check refusing private/loopback/
// link-local addresses inside the connection lookup itself, manual redirects (at most 3) without
// forwarding the token, and strict caps on manifest size, layer compressed/unpacked bytes, entry
// count, layer count, total bytes, and idle timeout. No credential is ever held or sent.

import { createHash } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns';
import { type IncomingHttpHeaders, type IncomingMessage, request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { isIP, type LookupFunction } from 'node:net';
import { Transform, type TransformCallback, pipeline } from 'node:stream';
import { createGunzip, createZstdDecompress } from 'node:zlib';
import type { ImageClass } from '@panoptes/core';
import { z } from 'zod';
import { isPrivateAddress } from '../net.js';
import type { ImageRef } from './reference.js';
import {
  type LayerRead,
  readLayerTar,
  TarMalformed,
  TarTooLarge,
  TarTooManyEntries,
} from './tar.js';

export class ImageNotRun extends Error {
  readonly reason: ImageClass;
  constructor(reason: ImageClass, message: string) {
    super(message);
    this.name = 'ImageNotRun';
    this.reason = reason;
  }
}

export interface RegistryHost {
  /** The API's base URL. */
  api: string;
  /** The hosts a token realm may be on. */
  realms: readonly string[];
}

export const ALLOWED_REGISTRIES: Readonly<Record<string, RegistryHost>> = Object.freeze({
  'docker.io': { api: 'https://registry-1.docker.io', realms: ['auth.docker.io'] },
  'ghcr.io': { api: 'https://ghcr.io', realms: ['ghcr.io'] },
  'quay.io': { api: 'https://quay.io', realms: ['quay.io'] },
  'cgr.dev': { api: 'https://cgr.dev', realms: ['cgr.dev'] },
});

export interface Platform {
  os: string;
  architecture: string;
}

export interface ImageClientConfig {
  registries: Readonly<Record<string, RegistryHost>>;
  /** Every registry read at this one base instead (stand-ins and tests). */
  override?: string;
  /** http and private addresses allowed: only for tests and local stand-ins. */
  allowPrivate: boolean;
  /** Idle time a request may wait for its next bytes. */
  timeoutMs: number;
  manifestMaxBytes: number;
  layerMaxBytes: number;
  layerMaxUnpacked: number;
  layerMaxEntries: number;
  layerMaxKept?: number;
  imageMaxBytes: number;
  imageMaxLayers: number;
  imageMaxKept?: number;
  platform: Platform;
  /** A DNS lookup for tests; the system's otherwise. */
  resolve?: (host: string) => Promise<{ address: string; family: number }[]>;
}

export const IMAGE_LIMITS = Object.freeze({
  timeoutMs: 60_000,
  manifestMaxBytes: 4 * 1024 * 1024,
  layerMaxBytes: 1024 * 1024 * 1024,
  layerMaxUnpacked: 4 * 1024 * 1024 * 1024,
  layerMaxEntries: 500_000,
  layerMaxKept: 128 * 1024 * 1024,
  imageMaxBytes: 3 * 1024 * 1024 * 1024,
  imageMaxLayers: 128,
  imageMaxKept: 128 * 1024 * 1024,
});

interface Answer {
  status: number;
  headers: IncomingHttpHeaders;
  body: IncomingMessage;
}

function header(headers: IncomingHttpHeaders, name: string): string | undefined {
  const value = headers[name];
  return Array.isArray(value) ? value[0] : value;
}

function guardedLookup(config: ImageClientConfig): LookupFunction {
  return (hostname, options, callback) => {
    const done = (
      error: NodeJS.ErrnoException | null,
      found: { address: string; family: number }[]
    ): void => {
      if (error !== null) return callback(error, '', 0);
      if (found.length === 0)
        return callback(Object.assign(new Error('no address'), { code: 'ENOTFOUND' }), '', 0);
      if (!config.allowPrivate && found.some((one) => isPrivateAddress(one.address))) {
        return callback(Object.assign(new Error('private address'), { code: 'EPRIVATE' }), '', 0);
      }
      if (options.all === true)
        return (callback as unknown as (e: null, a: typeof found) => void)(null, found);
      const first = found[0] ?? { address: '', family: 4 };
      return callback(null, first.address, first.family);
    };
    if (config.resolve !== undefined) {
      config.resolve(hostname).then(
        (found) => done(null, found),
        (error: NodeJS.ErrnoException) => done(error, [])
      );
      return;
    }
    dnsLookup(hostname, { all: true, verbatim: true }, (error, found) => done(error, found ?? []));
  };
}

function send(
  config: ImageClientConfig,
  url: URL,
  method: 'GET' | 'HEAD',
  headers: Record<string, string>,
  signal: AbortSignal
): Promise<Answer> {
  if (url.protocol !== 'https:' && !(config.allowPrivate && url.protocol === 'http:')) {
    return Promise.reject(new ImageNotRun('not_allowed', 'only https is read'));
  }
  if (!config.allowPrivate) {
    if (url.port !== '' && url.port !== '443') {
      return Promise.reject(new ImageNotRun('not_allowed', 'only standard HTTPS port 443 is read'));
    }
    if (url.username !== '' || url.password !== '') {
      return Promise.reject(new ImageNotRun('not_allowed', 'URL credentials are not allowed'));
    }
  }
  const bare =
    url.hostname.startsWith('[') && url.hostname.endsWith(']')
      ? url.hostname.slice(1, -1)
      : url.hostname;
  if (!config.allowPrivate && isIP(bare) !== 0) {
    if (isPrivateAddress(bare)) {
      return Promise.reject(
        new ImageNotRun('private_address', 'the address is private, loopback or link-local')
      );
    }
    return Promise.reject(new ImageNotRun('not_allowed', 'IP literal URLs are not allowed'));
  }
  const make = url.protocol === 'https:' ? httpsRequest : httpRequest;
  return new Promise((resolve, reject) => {
    const request = make(
      url,
      {
        method,
        headers: { 'User-Agent': 'panoptes (self-hosted security platform)', ...headers },
        lookup: guardedLookup(config),
        signal,
      },
      (response) =>
        resolve({ status: response.statusCode ?? 0, headers: response.headers, body: response })
    );
    request.setTimeout(config.timeoutMs, () =>
      request.destroy(new ImageNotRun('timeout', 'the registry stopped answering'))
    );
    request.on('error', (error: NodeJS.ErrnoException) => {
      if (error instanceof ImageNotRun || signal.aborted) return reject(error);
      if (error.code === 'EPRIVATE') {
        return reject(new ImageNotRun('private_address', 'the name resolves to a private address'));
      }
      reject(new ImageNotRun('unreachable', 'the registry could not be reached'));
    });
    request.end();
  });
}

async function readCapped(body: IncomingMessage, max: number): Promise<Buffer> {
  const parts: Buffer[] = [];
  let size = 0;
  for await (const chunk of body as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > max) {
      body.destroy();
      throw new ImageNotRun('too_large', 'an answer is larger than its cap');
    }
    parts.push(chunk);
  }
  return Buffer.concat(parts);
}

function drop(answer: Answer): void {
  answer.body.destroy();
}

function failure(status: number): ImageNotRun {
  if (status === 401 || status === 403)
    return new ImageNotRun('needs_login', 'the registry asks for a login');
  if (status === 404) return new ImageNotRun('not_found', 'the registry has no such image');
  if (status === 429) return new ImageNotRun('rate_limited', 'the registry rate limit is spent');
  return new ImageNotRun('http_error', `the registry answered ${String(status)}`);
}

const tokenSchema = z.union([
  z.object({ token: z.string().min(1).max(16_384) }),
  z.object({ access_token: z.string().min(1).max(16_384) }),
]);

export class ImageClient {
  private token: string | undefined;
  readonly base: URL;

  constructor(
    readonly config: ImageClientConfig,
    readonly ref: ImageRef
  ) {
    const host = config.registries[ref.registry];
    if (config.override === undefined && host === undefined) {
      throw new ImageNotRun('not_allowed', 'the registry is not on the list read');
    }
    this.base = new URL(config.override ?? host?.api ?? '');
  }

  private url(path: string): URL {
    return new URL(`/v2/${this.ref.repository}/${path}`, this.base);
  }

  private realmAllowed(realm: URL): boolean {
    if (this.config.override !== undefined) return realm.origin === this.base.origin;
    const host = this.config.registries[this.ref.registry];
    return realm.protocol === 'https:' && (host?.realms.includes(realm.host) ?? false);
  }

  private async bearer(challenge: string, signal: AbortSignal): Promise<string> {
    const params = new Map<string, string>();
    if (!/^Bearer /i.test(challenge))
      throw new ImageNotRun('needs_login', 'the registry asks for a login');
    for (const match of challenge.slice(7).matchAll(/([a-z]+)="([^"]*)"/gi)) {
      params.set((match[1] ?? '').toLowerCase(), match[2] ?? '');
    }
    let realm: URL;
    try {
      realm = new URL(params.get('realm') ?? '');
    } catch {
      throw new ImageNotRun('malformed', 'the token realm is not a URL');
    }
    if (!this.realmAllowed(realm))
      throw new ImageNotRun('not_allowed', 'the token realm is not allowed');
    const service = params.get('service');
    if (service !== undefined) realm.searchParams.set('service', service);
    realm.searchParams.set('scope', `repository:${this.ref.repository}:pull`);
    const answer = await send(this.config, realm, 'GET', { Accept: 'application/json' }, signal);
    if (answer.status !== 200) {
      drop(answer);
      throw answer.status === 429
        ? failure(429)
        : new ImageNotRun('needs_login', 'no anonymous token is given');
    }
    let parsed: z.infer<typeof tokenSchema>;
    try {
      parsed = tokenSchema.parse(
        JSON.parse((await readCapped(answer.body, 64 * 1024)).toString('utf8'))
      );
    } catch (error) {
      if (error instanceof ImageNotRun) throw error;
      throw new ImageNotRun('malformed', 'the token answer is not one');
    }
    return 'token' in parsed ? parsed.token : parsed.access_token;
  }

  private async authed(
    path: string,
    method: 'GET' | 'HEAD',
    headers: Record<string, string>,
    signal: AbortSignal
  ): Promise<Answer> {
    const url = this.url(path);
    const withToken = (): Record<string, string> =>
      this.token === undefined ? headers : { ...headers, Authorization: `Bearer ${this.token}` };
    let answer = await send(this.config, url, method, withToken(), signal);
    if (answer.status === 401) {
      const challenge = header(answer.headers, 'www-authenticate') ?? '';
      drop(answer);
      this.token = await this.bearer(challenge, signal);
      answer = await send(this.config, url, method, withToken(), signal);
      if (answer.status === 401 || answer.status === 403) {
        drop(answer);
        throw new ImageNotRun('needs_login', 'the registry refuses an anonymous pull');
      }
    }
    return answer;
  }

  async digest(signal: AbortSignal): Promise<string> {
    if (this.ref.digest !== null) return this.ref.digest;
    const answer = await this.authed(
      `manifests/${this.ref.tag ?? 'latest'}`,
      'HEAD',
      { Accept: ACCEPT },
      signal
    );
    drop(answer);
    if (answer.status !== 200) throw failure(answer.status);
    const digest = header(answer.headers, 'docker-content-digest');
    if (digest !== undefined && DIGEST.test(digest)) return digest;
    const got = await this.manifestBytes(this.ref.tag ?? 'latest', signal);
    return `sha256:${createHash('sha256').update(got.bytes).digest('hex')}`;
  }

  private async manifestBytes(
    reference: string,
    signal: AbortSignal
  ): Promise<{ bytes: Buffer; mediaType: string }> {
    const answer = await this.authed(`manifests/${reference}`, 'GET', { Accept: ACCEPT }, signal);
    if (answer.status !== 200) {
      drop(answer);
      throw failure(answer.status);
    }
    const bytes = await readCapped(answer.body, this.config.manifestMaxBytes);
    return {
      bytes,
      mediaType: (header(answer.headers, 'content-type') ?? '').split(';')[0]?.trim() ?? '',
    };
  }

  async layers(digest: string, signal: AbortSignal): Promise<Layer[]> {
    let read = await this.manifestByDigest(digest, signal);
    if (INDEX_TYPES.has(read.mediaType)) {
      const index = indexSchema.safeParse(read.json);
      if (!index.success) throw new ImageNotRun('malformed', 'the image index is not one');
      const entry = index.data.manifests.find(
        (one) =>
          one.platform?.os === this.config.platform.os &&
          one.platform.architecture === this.config.platform.architecture &&
          MANIFEST_TYPES.has(one.mediaType ?? MANIFEST_TYPES.values().next().value ?? '')
      );
      if (entry === undefined)
        throw new ImageNotRun('no_platform', 'the image has no build for the platform');
      read = await this.manifestByDigest(entry.digest, signal);
    }
    const manifest = manifestSchema.safeParse(read.json);
    if (!MANIFEST_TYPES.has(read.mediaType) || !manifest.success) {
      throw new ImageNotRun('malformed', 'the image manifest is not one');
    }
    const layers = manifest.data.layers;
    if (layers.length > this.config.imageMaxLayers)
      throw new ImageNotRun('too_large', 'the image has too many layers');
    const total = layers.reduce((sum, layer) => sum + layer.size, 0);
    if (total > this.config.imageMaxBytes)
      throw new ImageNotRun('too_large', 'the image is larger than its cap');
    if (layers.some((layer) => layer.size > this.config.layerMaxBytes)) {
      throw new ImageNotRun('too_large', 'a layer is larger than its cap');
    }
    return layers.map((layer) => ({
      digest: layer.digest,
      size: layer.size,
      mediaType: layer.mediaType,
    }));
  }

  private async manifestByDigest(
    digest: string,
    signal: AbortSignal
  ): Promise<{ json: unknown; mediaType: string }> {
    if (!DIGEST.test(digest)) throw new ImageNotRun('malformed', 'a digest is not sha256');
    const got = await this.manifestBytes(digest, signal);
    if (`sha256:${createHash('sha256').update(got.bytes).digest('hex')}` !== digest) {
      throw new ImageNotRun('malformed', 'a manifest does not match its digest');
    }
    let json: unknown;
    try {
      json = JSON.parse(got.bytes.toString('utf8'));
    } catch {
      throw new ImageNotRun('malformed', 'a manifest is not JSON');
    }
    const declared = z.object({ mediaType: z.string() }).safeParse(json);
    return { json, mediaType: declared.success ? declared.data.mediaType : got.mediaType };
  }

  async readLayer(
    layer: Layer,
    wanted: (path: string) => number,
    signal: AbortSignal,
    maxPackedBytes?: number
  ): Promise<LayerRead> {
    const decompress = LAYER_TYPES.get(layer.mediaType);
    if (decompress === undefined)
      throw new ImageNotRun('unsupported_layer', 'a layer is of a type not read');
    let current = this.url(`blobs/${layer.digest}`);
    let answer = await this.authed(`blobs/${layer.digest}`, 'GET', {}, signal);
    for (let hop = 0; answer.status >= 300 && answer.status < 400; hop += 1) {
      const location = header(answer.headers, 'location');
      drop(answer);
      if (location === undefined || hop >= 3)
        throw new ImageNotRun('http_error', 'a layer redirects too often');
      let next: URL;
      try {
        next = new URL(location, current);
      } catch {
        throw new ImageNotRun('malformed', 'a layer redirect is not a URL');
      }
      current = next;
      answer = await send(this.config, next, 'GET', {}, signal);
    }
    if (answer.status !== 200) {
      drop(answer);
      throw failure(answer.status);
    }
    const hash = createHash('sha256');
    let packedBytes = 0;
    const packedCap =
      maxPackedBytes === undefined
        ? this.config.layerMaxBytes
        : Math.min(this.config.layerMaxBytes, maxPackedBytes);
    const packed = capped(packedCap, (chunk) => {
      packedBytes += chunk.length;
      hash.update(chunk);
    });
    const unpacked = capped(this.config.layerMaxUnpacked);
    const stages: NodeJS.ReadWriteStream[] = [packed];
    if (decompress === 'gzip') stages.push(createGunzip());
    if (decompress === 'zstd') stages.push(createZstdDecompress());
    stages.push(unpacked);
    pipeline([answer.body, ...stages], () => undefined);
    let read: LayerRead;
    try {
      read = await readLayerTar(
        unpacked,
        wanted,
        this.config.layerMaxEntries,
        this.config.layerMaxKept ?? IMAGE_LIMITS.layerMaxKept
      );
    } catch (error) {
      answer.body.destroy();
      if (error instanceof ImageNotRun || signal.aborted) throw error;
      if (error instanceof TarTooManyEntries)
        throw new ImageNotRun('too_large', 'a layer holds too many entries');
      if (error instanceof TarTooLarge)
        throw new ImageNotRun('too_large', 'kept files in a layer exceed the cap');
      if (error instanceof TarMalformed)
        throw new ImageNotRun('malformed', 'a layer is not a tar archive');
      throw new ImageNotRun('malformed', 'a layer could not be decompressed');
    }
    if (`sha256:${hash.digest('hex')}` !== layer.digest) {
      throw new ImageNotRun('malformed', 'a layer does not match its digest');
    }
    return { ...read, packedBytes };
  }
}

function capped(max: number, see?: (chunk: Buffer) => void): Transform {
  let size = 0;
  return new Transform({
    transform(chunk: Buffer, _encoding: BufferEncoding, done: TransformCallback) {
      size += chunk.length;
      if (size > max) return done(new ImageNotRun('too_large', 'a layer is larger than its cap'));
      see?.(chunk);
      done(null, chunk);
    },
  });
}

export interface Layer {
  digest: string;
  size: number;
  mediaType: string;
}

const DIGEST = /^sha256:[0-9a-f]{64}$/;

const INDEX_TYPES = new Set([
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
]);
const MANIFEST_TYPES = new Set([
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
]);
const ACCEPT = [...INDEX_TYPES, ...MANIFEST_TYPES].join(', ');

const LAYER_TYPES: ReadonlyMap<string, 'gzip' | 'zstd' | 'none'> = new Map([
  ['application/vnd.oci.image.layer.v1.tar', 'none'],
  ['application/vnd.oci.image.layer.v1.tar+gzip', 'gzip'],
  ['application/vnd.oci.image.layer.v1.tar+zstd', 'zstd'],
  ['application/vnd.docker.image.rootfs.diff.tar.gzip', 'gzip'],
]);

const indexSchema = z.object({
  manifests: z
    .array(
      z.object({
        digest: z.string(),
        mediaType: z.string().optional(),
        platform: z.object({ os: z.string(), architecture: z.string() }).optional(),
      })
    )
    .max(1_000),
});

const manifestSchema = z.object({
  layers: z
    .array(
      z.object({ digest: z.string().regex(DIGEST), size: z.int().min(0), mediaType: z.string() })
    )
    .max(10_000),
});
