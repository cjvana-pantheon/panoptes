// The `images.scan` job: for one watched repository, the container images its Dockerfiles,
// Containerfiles, compose files and workflows name, each read anonymously from its registry and
// matched against OSV. Strictly opt-in (`on: true` required). Findings are filed on child assets
// (`kind = 'container_image'`, `parent_id = repoAsset.id`) with key `image:<repo>#<shown>`.

import { createHash } from 'node:crypto';
import { childAsset, fileFinding, repoNameSchema, repositoryAsset } from '@panoptes/capabilities';
import type { ImageClass } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import { type Fetch, FeedFailed, FeedUnreachable } from '../intel/feeds.js';
import { type MatchedAdvisory, matchOsvQueries } from '../intel/match.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { osFixed, osVerdict } from './osmatch.js';
import {
  type OsPackage,
  osvEcosystemOf,
  parseApkInstalled,
  parseDpkgStatus,
  parseOsRelease,
  wantedFile,
} from './packages.js';
import { type ImageRef, imageRefOf } from './reference.js';
import { IMAGE_LIMITS, ImageClient, type ImageClientConfig, ImageNotRun } from './registry.js';
import { applyLayer } from './tar.js';

export interface ImagesConfig {
  client: ImageClientConfig;
  osvUrl: string;
  fetch: Fetch;
  /** Off by default: must be explicitly true to contact registries or file findings. */
  on?: boolean;
  maxImages?: number;
  imageTimeoutMs?: number;
  /** The most advisory records fetched from OSV in one run. */
  maxRecords?: number;
  now?: () => Date;
}

export const IMAGES_MAX_PER_RUN = 30;
export const IMAGE_TIMEOUT_MS = 10 * 60_000;
export const IMAGE_RECORDS_MAX = 300;
const DAY_MS = 24 * 3_600_000;
const RETRIED: ReadonlySet<ImageClass> = new Set([
  'needs_login',
  'not_found',
  'rate_limited',
  'unreachable',
  'http_error',
  'timeout',
  'private_address',
  'not_allowed',
]);

const CLOSE_FIXED = "Closed as fixed by the platform: the image's packages no longer have it.";
const CLOSE_GONE = 'Closed by the platform: no file of the repository names this image any more.';

const payloadSchema = z.object({ repo: repoNameSchema });
const packagesSchema = z.array(
  z.object({ name: z.string(), version: z.string(), source: z.string(), sourceVersion: z.string() })
);

interface Image {
  ref: ImageRef;
  /** `registry/repository:tag` (or `@digest` when the reference names no tag). */
  name: string;
  assetKey: string;
  files: string[];
  branch: string;
}

type ImageState =
  | { kind: 'read'; digest: string; ecosystem: string; packages: OsPackage[]; cached: boolean }
  | { kind: 'not_run'; reason: ImageClass; cached: boolean };

/** The asset key an image's findings are filed on, in one repository (bounded to 300 chars). */
export function imageAssetKey(repo: string, name: string): string {
  const raw = `image:${repo}#${name}`;
  if (raw.length <= 300) return raw;
  const digest = createHash('sha256').update(raw).digest('hex').slice(0, 16);
  return `${raw.slice(0, 283)}~${digest}`;
}

export function imagesScan(config: ImagesConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    if (config.on !== true) return { off: 1 };
    const { repo: name } = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db<{ id: string; branches: string[]; enabled: boolean }[]>`
      select id, branches, enabled from repos where name = ${name}`;
    const repo = found[0];
    if (repo === undefined || !repo.enabled) return { skipped: 1 };
    const at = now();
    const counts: Record<string, number> = {
      images: 0,
      images_read: 0,
      images_cached: 0,
      images_not_asked: 0,
      packages: 0,
      advisories: 0,
      unfixed: 0,
      findings_created: 0,
      findings_closed: 0,
      records_fetched: 0,
      records_left: 0,
      osv_not_run: 0,
    };
    const bump = (key: string): void => {
      counts[key] = (counts[key] ?? 0) + 1;
    };

    const rows = await ctx.db<
      { branch: string; package: string; version: string; source_path: string }[]
    >`
      select branch, package, version, source_path from inventory_items
      where repo_id = ${repo.id} and ecosystem = 'docker' and kind = 'image'
        and branch = any(${repo.branches}::text[])
      order by branch, source_path`;
    const images = new Map<string, Image>();
    for (const row of rows) {
      const ref = imageRefOf(row.package, row.version);
      if (ref === undefined) continue;
      const shown = `${ref.registry}/${ref.repository}${ref.tag === null ? `@${ref.digest ?? ''}` : `:${ref.tag}`}`;
      const image = images.get(ref.canonical) ?? {
        ref,
        name: shown,
        assetKey: imageAssetKey(name, shown),
        files: [],
        branch: row.branch,
      };
      const file = `${row.branch}:${row.source_path}`;
      if (!image.files.includes(file)) image.files.push(file);
      images.set(ref.canonical, image);
    }
    const all = [...images.values()].sort((a, b) => (a.ref.canonical < b.ref.canonical ? -1 : 1));
    counts.images = all.length;
    const asked = all.slice(0, config.maxImages ?? IMAGES_MAX_PER_RUN);
    counts.images_not_asked = all.length - asked.length;

    const states = new Map<string, ImageState>();
    for (const image of asked) {
      const state = await readImage(config, ctx, image, at);
      states.set(image.ref.canonical, state);
      if (state.kind === 'not_run') bump(`not_run_${state.reason}`);
      else {
        bump(state.cached ? 'images_cached' : 'images_read');
        counts.packages = (counts.packages ?? 0) + state.packages.length;
      }
      await ctx.heartbeat();
    }

    type Query = { ecosystem: string; name: string; version: string };
    const queries: Query[] = [];
    const queryIndex = new Map<string, number>();
    for (const state of states.values()) {
      if (state.kind !== 'read') continue;
      for (const pkg of state.packages) {
        const key = JSON.stringify([state.ecosystem, pkg.source, pkg.sourceVersion]);
        if (queryIndex.has(key)) continue;
        queryIndex.set(key, queries.length);
        queries.push({ ecosystem: state.ecosystem, name: pkg.source, version: pkg.sourceVersion });
      }
    }
    let matched: MatchedAdvisory[][] = [];
    let matchedAll = true;
    if (queries.length > 0) {
      try {
        const done = await matchOsvQueries(
          ctx.db,
          config.fetch,
          config.osvUrl,
          queries,
          ctx.signal,
          (affected, index) => {
            const query = queries[index];
            if (query === undefined) return { verdict: 'unaffected', fixed: [] };
            return {
              verdict: osVerdict(affected, query.ecosystem, query.name, query.version),
              fixed: osFixed(affected, query.ecosystem, query.name),
            };
          },
          config.maxRecords ?? IMAGE_RECORDS_MAX
        );
        matched = done.matched;
        counts.records_fetched = done.recordsFetched;
        counts.records_left = done.recordsLeft;
        matchedAll = done.recordsLeft === 0;
      } catch (error) {
        if (
          ctx.signal.aborted ||
          !(error instanceof FeedFailed || error instanceof FeedUnreachable)
        ) {
          throw error;
        }
        counts.osv_not_run = 1;
        matchedAll = false;
      }
    }

    await ctx.db.begin(async (tx) => {
      const hasRead = asked.some((image) => states.get(image.ref.canonical)?.kind === 'read');
      const repoAsset = hasRead ? await repositoryAsset(tx, name, at) : undefined;
      for (const image of asked) {
        const state = states.get(image.ref.canonical);
        if (state?.kind !== 'read' || repoAsset === undefined) continue;
        await childAsset(
          tx,
          repoAsset,
          { kind: 'container_image', key: image.assetKey, name: cutText(image.name, 300) },
          at
        );
        if (counts.osv_not_run === 1) continue;
        const filed = new Set<string>();
        const bySource = new Map<string, OsPackage[]>();
        for (const pkg of state.packages) {
          const key = JSON.stringify([pkg.source, pkg.sourceVersion]);
          bySource.set(key, [...(bySource.get(key) ?? []), pkg]);
        }
        for (const [key, binaries] of bySource) {
          const [source = '', version = ''] = z
            .tuple([z.string(), z.string()])
            .parse(JSON.parse(key));
          const index = queryIndex.get(JSON.stringify([state.ecosystem, source, version]));
          for (const advisory of index === undefined ? [] : (matched[index] ?? [])) {
            counts.advisories = (counts.advisories ?? 0) + 1;
            if (advisory.fixed.length === 0) {
              bump('unfixed');
              continue;
            }
            const outcome = await fileFinding(
              tx,
              at,
              {
                source: 'intel',
                rule_id: advisory.key,
                asset_key: image.assetKey,
                title: cutText(
                  `${source} ${version} in ${image.name} is affected by ${advisory.key}: ${advisory.title}`,
                  500
                ),
                severity: advisory.severity,
                anchor: cutText(`${state.ecosystem}/${source}@${version}`, 2_000),
                location: {
                  image: image.name,
                  digest: state.digest,
                  files: image.files.slice(0, 50),
                },
                evidence: {
                  advisory: advisory.key,
                  aliases: advisory.aliases.slice(0, 50),
                  image: image.name,
                  digest: state.digest,
                  ecosystem: state.ecosystem,
                  package: source,
                  version,
                  binaries: binaries.map((pkg) => pkg.name).slice(0, 50),
                  fixed: advisory.fixed,
                  files: image.files.slice(0, 50),
                  kev: advisory.kev,
                  public_exploit: advisory.exploitSources.length > 0,
                  exploit_sources: advisory.exploitSources,
                  range_checked: advisory.rangeChecked,
                },
                description: cutText(advisory.summary ?? advisory.title, 10_000),
                remediation: cutText(
                  `Rebuild on a base image whose ${source} is ${advisory.fixed.join(' or ')} or later, or update the package in the image (${image.files.slice(0, 5).join(', ')}).`,
                  10_000
                ),
                ref: image.branch,
              },
              true
            );
            if (outcome.filed.created) bump('findings_created');
            filed.add(outcome.filed.id);
          }
        }
        if (!matchedAll) continue;
        const open = await tx<{ id: string }[]>`
          select f.id from findings f join assets a on a.id = f.asset_id
          where a.key = ${image.assetKey} and f.source = 'intel'
            and f.status in ('open', 'awaiting_promotion')
            and not exists (select 1 from intake_entries e where e.finding_id = f.id)`;
        for (const row of open) {
          if (filed.has(row.id)) continue;
          if (await closeFinding(tx, row.id, at, CLOSE_FIXED)) bump('findings_closed');
        }
      }
      const named = new Set(all.map((image) => image.assetKey));
      const prefix = imageAssetKey(name, '');
      const stale = await tx<{ id: string; key: string }[]>`
        select f.id, a.key from findings f join assets a on a.id = f.asset_id
        where a.kind = 'container_image' and starts_with(a.key, ${prefix})
          and f.source = 'intel'
          and f.status in ('open', 'awaiting_promotion')
          and not exists (select 1 from intake_entries e where e.finding_id = f.id)`;
      for (const row of stale) {
        if (named.has(row.key)) continue;
        if (await closeFinding(tx, row.id, at, CLOSE_GONE)) bump('findings_closed');
      }
    });
    return counts;
  };
}

async function readImage(
  config: ImagesConfig,
  ctx: Parameters<JobHandler>[1],
  image: Image,
  at: Date
): Promise<ImageState> {
  const { db } = ctx;
  const deadline = AbortSignal.timeout(config.imageTimeoutMs ?? IMAGE_TIMEOUT_MS);
  const signal = AbortSignal.any([ctx.signal, deadline]);
  const notRun = async (reason: ImageClass, digest: string | null): Promise<ImageState> => {
    if (digest === null) {
      await saveRef(db, image.ref.canonical, at, { outcome: 'not_run', reason });
    } else {
      await saveDigest(db, digest, image.ref.canonical, at, { outcome: 'not_run', reason });
    }
    return { kind: 'not_run', reason, cached: false };
  };
  const classOf = (error: unknown): ImageClass => {
    if (ctx.signal.aborted) throw error;
    if (error instanceof ImageNotRun) return error.reason;
    if (deadline.aborted) return 'timeout';
    return 'unreachable';
  };

  let client: ImageClient;
  try {
    client = new ImageClient(config.client, image.ref);
  } catch (error) {
    return notRun(classOf(error), null);
  }

  const refKey = cutText(image.ref.canonical, 400);
  let digest = image.ref.digest;
  if (digest === null) {
    const cached = await db<
      {
        digest: string | null;
        outcome: string;
        checked_at: Date;
        not_run_class: ImageClass | null;
      }[]
    >`
      select digest, outcome, checked_at, not_run_class from image_refs
      where reference = ${refKey}`;
    const row = cached[0];
    const fresh = row !== undefined && at.getTime() - row.checked_at.getTime() < DAY_MS;
    if (fresh && row.outcome === 'ok' && row.digest !== null) digest = row.digest;
    else if (fresh && row.outcome === 'not_run' && row.not_run_class !== null) {
      return { kind: 'not_run', reason: row.not_run_class, cached: true };
    } else {
      try {
        digest = await client.digest(signal);
      } catch (error) {
        return notRun(classOf(error), null);
      }
      await saveRef(db, refKey, at, { outcome: 'ok', digest });
    }
  } else {
    await saveRef(db, refKey, at, { outcome: 'ok', digest });
  }

  const kept = await db<
    {
      outcome: string;
      read_at: Date;
      not_run_class: ImageClass | null;
      ecosystem: string | null;
      packages: unknown;
    }[]
  >`
    select outcome, read_at, not_run_class, ecosystem, packages from image_digests where digest = ${digest}`;
  const row = kept[0];
  if (row !== undefined && row.outcome === 'ok' && row.ecosystem !== null) {
    return {
      kind: 'read',
      digest,
      ecosystem: row.ecosystem,
      packages: packagesSchema.parse(row.packages),
      cached: true,
    };
  }
  if (
    row !== undefined &&
    row.not_run_class !== null &&
    (!RETRIED.has(row.not_run_class) || at.getTime() - row.read_at.getTime() < DAY_MS)
  ) {
    return { kind: 'not_run', reason: row.not_run_class, cached: true };
  }

  const files = new Map<string, Buffer | undefined>();
  let layerCount = 0;
  let bytes = 0;
  const maxKept = config.client.imageMaxKept ?? IMAGE_LIMITS.imageMaxKept;
  try {
    for (const layer of await client.layers(digest, signal)) {
      const remainingBytes = config.client.imageMaxBytes - bytes;
      if (remainingBytes < 0) {
        throw new ImageNotRun('too_large', 'the image is larger than its cap');
      }
      const read = await client.readLayer(layer, wantedFile, signal, remainingBytes);
      bytes += read.packedBytes ?? layer.size;
      if (bytes > config.client.imageMaxBytes) {
        throw new ImageNotRun('too_large', 'the image is larger than its cap');
      }
      applyLayer(files, read);
      let totalKept = 0;
      for (const keptFile of files.values()) totalKept += keptFile?.length ?? 0;
      if (totalKept > maxKept) {
        throw new ImageNotRun('too_large', 'kept image files exceed the cap');
      }
      layerCount += 1;
      await ctx.heartbeat();
    }
  } catch (error) {
    return notRun(classOf(error), digest);
  }
  const release = files.get('etc/os-release') ?? files.get('usr/lib/os-release');
  if (release === undefined) return notRun('no_os', digest);
  const os = parseOsRelease(release.toString('utf8'));
  const ecosystem = osvEcosystemOf(os);
  if (ecosystem === undefined) return notRun('unsupported_os', digest);
  let packages: OsPackage[] = [];
  if (ecosystem.family === 'dpkg') {
    const status = files.get('var/lib/dpkg/status');
    if (status !== undefined) packages.push(...parseDpkgStatus(status.toString('utf8'), true));
    for (const [path, bytesOf] of files) {
      if (path.startsWith('var/lib/dpkg/status.d/') && bytesOf !== undefined) {
        packages.push(...parseDpkgStatus(bytesOf.toString('utf8'), false));
      }
    }
  } else {
    const db_ = files.get('lib/apk/db/installed');
    if (db_ !== undefined) packages = parseApkInstalled(db_.toString('utf8'));
  }
  if (packages.length === 0) return notRun('no_packages', digest);
  packages = packages.slice(0, 20_000);
  await saveDigest(db, digest, image.ref.canonical, at, {
    outcome: 'ok',
    osId: os.id,
    osVersion: os.versionId,
    ecosystem: ecosystem.ecosystem,
    layers: layerCount,
    bytes,
    packages,
  });
  return { kind: 'read', digest, ecosystem: ecosystem.ecosystem, packages, cached: false };
}

async function saveRef(
  db: Sql,
  reference: string,
  at: Date,
  result: { outcome: 'ok'; digest: string } | { outcome: 'not_run'; reason: ImageClass }
): Promise<void> {
  const digest = result.outcome === 'ok' ? result.digest : null;
  const reason = result.outcome === 'not_run' ? result.reason : null;
  const cleanRef = cutText(reference, 400);
  await db`
    insert into image_refs (reference, checked_at, outcome, not_run_class, digest)
    values (${cleanRef}, ${at}, ${result.outcome}, ${reason}, ${digest})
    on conflict (reference) do update set checked_at = excluded.checked_at,
      outcome = excluded.outcome, not_run_class = excluded.not_run_class, digest = excluded.digest`;
}

function cleanOptional(value: string | null | undefined, max: number): string | null {
  if (value === null || value === undefined) return null;
  const cleaned = cutText(value, max);
  return cleaned === '' ? null : cleaned;
}

async function saveDigest(
  db: Sql,
  digest: string,
  reference: string,
  at: Date,
  result:
    | {
        outcome: 'ok';
        osId: string | null;
        osVersion: string | null;
        ecosystem: string;
        layers: number;
        bytes: number;
        packages: OsPackage[];
      }
    | { outcome: 'not_run'; reason: ImageClass }
): Promise<void> {
  const ok = result.outcome === 'ok' ? result : undefined;
  const cleanRef = cutText(reference, 400);
  await db`
    insert into image_digests (digest, reference, read_at, outcome, not_run_class, os_id,
      os_version, ecosystem, layers, bytes, packages)
    values (${digest}, ${cleanRef}, ${at}, ${result.outcome},
      ${result.outcome === 'not_run' ? result.reason : null}, ${cleanOptional(ok?.osId, 100)},
      ${cleanOptional(ok?.osVersion, 100)}, ${ok?.ecosystem ?? null}, ${ok?.layers ?? null},
      ${ok?.bytes ?? null}, ${db.json((ok?.packages ?? []).map((pkg) => ({ ...pkg })))}::jsonb)
    on conflict (digest) do update set read_at = excluded.read_at, outcome = excluded.outcome,
      not_run_class = excluded.not_run_class, os_id = excluded.os_id,
      os_version = excluded.os_version, ecosystem = excluded.ecosystem, layers = excluded.layers,
      bytes = excluded.bytes, packages = excluded.packages`;
}
