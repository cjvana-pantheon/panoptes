// Deterministic red-team surface mapping. Repository code is never executed and this job opens no
// network sockets of its own. The fetched tree is bounded and removed on every exit.

import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import path, { join } from 'node:path';
import {
  REDTEAM_AGENT,
  REDTEAM_TEST,
  enqueueScanJob,
  planRedteamWorkflow,
} from '@panoptes/capabilities';
import {
  redteamRecords,
  type RedteamInputLocation,
  type RedteamReach,
  type RedteamSurfaceKind,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { parse as parseYaml } from 'yaml';
import { isWatchableUrl } from '@panoptes/capabilities';
import {
  discoverRepoSurface,
  importOpenApiSurface,
  MAX_OPENAPI_SURFACES,
} from '../dogfood/surface.js';
import type { SurfaceEntry, SurfaceInput } from '../dogfood/types.js';
import { writeTree } from '../code/tree.js';
import { fetchBranch } from '../inventory/git.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';

const payloadSchema = z.strictObject({ workflow_id: z.guid() });
const workflowRow = redteamRecords.redteam_workflows.row;
const surfaceRow = redteamRecords.redteam_surfaces.row;
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']);
const KIND_MAP: Readonly<Record<string, RedteamSurfaceKind>> = {
  http: 'route',
  ipc: 'ipc',
  cli: 'cli',
  'config-parser': 'config',
  'url-scheme': 'scheme',
  'update-channel': 'update',
  'db-policy': 'datastore',
  'background-job': 'flow',
  'ai-mcp-tool': 'ai_tool',
  dependency: 'dependency',
  'crypto-tls': 'service',
  flow: 'flow',
};
const REACH_MAP: Readonly<Record<string, RedteamReach>> = {
  internet: 'anyone',
  authenticated: 'user',
  'tenant-admin': 'admin',
  'local-process': 'local-process',
  'ci-build': 'local-process',
};
const INPUT_MAP: Readonly<Record<string, RedteamInputLocation>> = {
  path: 'path',
  query: 'query',
  header: 'header',
  body: 'json',
  arg: 'arg',
  env: 'header',
  file: 'file',
  sql: 'query',
  'tool-param': 'field',
};

function cut(value: string, max: number): string {
  return value.length <= max ? value : `${value.slice(0, max - 3)}...`;
}

function digest(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex');
}

function surfaceLocation(entry: SurfaceEntry, baseUrl: string | null): string {
  const identifier = entry.identifier.trim();
  if (/^https?:\/\//i.test(identifier)) return cut(identifier, 2000);
  if (entry.path !== undefined) {
    if (entry.host !== undefined) {
      const protocol = entry.protocol ?? (baseUrl === null ? 'https:' : new URL(baseUrl).protocol);
      const defaultPort = protocol === 'https:' ? 443 : 80;
      const port = entry.port === undefined || entry.port === defaultPort ? '' : `:${entry.port}`;
      return cut(`${protocol}//${entry.host}${port}${entry.path}`, 2000);
    }
    if (baseUrl !== null) {
      try {
        return cut(new URL(entry.path, baseUrl).toString(), 2000);
      } catch {
        return cut(entry.path, 2000);
      }
    }
    return cut(entry.path, 2000);
  }
  return cut(identifier || entry.source, 2000);
}

function convertInput(input: SurfaceInput) {
  const location = INPUT_MAP[input.location];
  if (location === undefined) return null;
  return {
    name: cut(input.name, 200),
    in: location,
    tags: input.schemaType === undefined ? [] : [cut(input.schemaType, 80)],
  };
}

function convertSurface(
  entry: SurfaceEntry,
  workflowId: string,
  baseUrl: string | null
): { key: string; value: Record<string, unknown> } | null {
  const kind = KIND_MAP[entry.kind];
  const method = entry.method === undefined ? undefined : entry.method.toUpperCase();
  if (kind === undefined || (method !== undefined && !METHODS.has(method))) return null;
  const location = surfaceLocation(entry, baseUrl);
  const sourcePath = entry.filePath;
  const sourceLine = entry.line;
  const key = digest([
    workflowId,
    kind,
    location,
    method ?? null,
    sourcePath ?? null,
    sourceLine ?? null,
  ]);
  const tags = [
    ...entry.tags.slice(0, 38),
    entry.authDeclared ? 'auth-declared' : 'auth-not-declared',
    ...(entry.hasTenantParams ? ['tenant-params'] : []),
  ]
    .map((tag) => cut(tag, 100))
    .slice(0, 40);
  const params = entry.inputs
    .slice(0, 100)
    .map(convertInput)
    .filter((input) => input !== null)
    .slice(0, 100);
  return {
    key,
    value: {
      workflow_id: workflowId,
      dedupe_key: `redteam:${key}`,
      kind,
      location,
      method: method ?? null,
      reach: REACH_MAP[entry.reach] ?? 'unknown',
      params,
      tags,
      note: entry.description === undefined ? null : cut(entry.description, 4000),
      source: cut(`code:${entry.filePath ?? entry.source}:${entry.line ?? 1}`, 500),
      source_path: sourcePath === undefined ? null : cut(sourcePath, 1000),
      source_line: sourceLine ?? null,
      origin: 'deterministic',
      review_status: 'not_required',
    },
  };
}

type ConvertedSurface = NonNullable<ReturnType<typeof convertSurface>>;

export async function importOpenApiDocuments(
  root: string,
  workflowId: string,
  baseUrl: string | null,
  at: string
): Promise<{ entries: ConvertedSurface[]; skipped: number; truncated: boolean }> {
  const entries: ConvertedSurface[] = [];
  let skipped = 0;
  let files = 0;
  let truncated = false;
  const scope = [{ id: 'openapi-source', kind: 'glob' as const, pattern: '**', addedAt: at }];
  const walk = async (directory: string, prefix: string): Promise<void> => {
    if (files >= 100 || entries.length >= MAX_OPENAPI_SURFACES) {
      truncated = true;
      return;
    }
    let children;
    try {
      children = await readdir(directory, { withFileTypes: true });
    } catch {
      return;
    }
    for (const child of children) {
      if (files >= 100 || entries.length >= MAX_OPENAPI_SURFACES) {
        truncated = true;
        return;
      }
      if (child.isSymbolicLink()) continue;
      const relative = prefix === '' ? child.name : `${prefix}/${child.name}`;
      if (child.isDirectory()) {
        if (['node_modules', '.git', 'dist', 'build', 'vendor'].includes(child.name)) continue;
        await walk(join(directory, child.name), relative);
        continue;
      }
      if (!child.isFile() || !/^(?:openapi|swagger)\.(?:json|ya?ml)$/i.test(child.name)) continue;
      files += 1;
      try {
        const raw = await readFile(join(directory, child.name));
        if (raw.byteLength > 4 * 1024 * 1024) {
          skipped += 1;
          continue;
        }
        const document: unknown = child.name.toLowerCase().endsWith('.json')
          ? JSON.parse(raw.toString('utf8'))
          : parseYaml(raw.toString('utf8'));
        if (typeof document !== 'object' || document === null || Array.isArray(document)) {
          skipped += 1;
          continue;
        }
        const imported = importOpenApiSurface(document as Record<string, unknown>, scope, {
          source: relative,
          now: at,
          maxSurfaces: MAX_OPENAPI_SURFACES - entries.length,
          maxInputs: 100,
          maxTags: 38,
          maxSchemes: 40,
          maxLocationLength: 2000,
          maxDescriptionLength: 4000,
        });
        truncated ||= imported.stats.truncated;
        for (const entry of imported.surfaces) {
          const converted = convertSurface(entry, workflowId, baseUrl);
          if (converted === null) skipped += 1;
          else entries.push(converted);
        }
        skipped += imported.refusals.length;
      } catch {
        skipped += 1;
      }
    }
  };
  await walk(root, '');
  return { entries, skipped, truncated };
}

async function insertSurface(
  db: Sql | TransactionSql,
  value: Record<string, unknown>
): Promise<void> {
  await db`
    insert into redteam_surfaces
      (workflow_id, dedupe_key, kind, location, method, reach, params, tags, note, source,
       source_path, source_line, origin, review_status, created_at, updated_at)
    values
      (${value.workflow_id as string}, ${value.dedupe_key as string}, ${value.kind as string},
       ${value.location as string}, ${value.method as string | null}, ${value.reach as string},
       ${db.json(value.params as object[])}, ${value.tags as string[]}::text[], ${value.note as string | null},
       ${value.source as string}, ${value.source_path as string | null}, ${value.source_line as number | null},
       'deterministic', 'not_required', now(), now())
    on conflict (dedupe_key) do update set
      kind = excluded.kind, location = excluded.location, method = excluded.method,
      reach = excluded.reach, params = excluded.params, tags = excluded.tags, note = excluded.note,
      source = excluded.source, source_path = excluded.source_path, source_line = excluded.source_line,
      updated_at = now()`;
}

export async function queueAutomaticWork(
  db: Sql | TransactionSql,
  workflowId: string,
  executionMode: 'scans' | 'agents' | 'hybrid' | 'offensive',
  now: Date
): Promise<{ test: boolean; agent: boolean }> {
  // Root and transaction clients share this runtime API; Sql supplies the template types.
  const sql = db as Sql;
  let test = false;
  let agent = false;
  if (executionMode !== 'agents') {
    const job = await enqueueScanJob(
      { db: sql, actor: { kind: 'system' }, now },
      {
        kind: REDTEAM_TEST,
        payload: { workflow_id: workflowId },
        dedupe_key: `redteam:test:${workflowId}:all:all`,
        priority: 15,
        max_attempts: 2,
        lease_seconds: 300,
      }
    );
    test = job.deduplicated === false;
  }
  if (executionMode !== 'scans') {
    agent = await sql.begin('isolation level read committed', async (tx) => {
      await tx`select id from redteam_workflows where id = ${workflowId} for update`;
      const findRun = () =>
        tx<{ id: string; state: string }[]>`
          select id, state from redteam_agent_runs where workflow_id = ${workflowId} and role = 'recon'
            and state in ('queued', 'running', 'done') limit 1`;
      const [existing] = await findRun();
      let run = existing;
      if (run === undefined) {
        [run] = await tx<{ id: string; state: string }[]>`
          insert into redteam_agent_runs
            (workflow_id, role, state, requested_profile, review_status, budget_bound_micros,
             billed_micros, created_at, updated_at)
          values (${workflowId}, 'recon', 'queued', 'investigation', 'not_required', 0, 0, ${now}, ${now})
          on conflict do nothing returning id, state`;
        if (run === undefined) [run] = await findRun();
      }
      if (run === undefined || run.state !== 'queued') return false;
      const job = await enqueueScanJob(
        { db: tx, actor: { kind: 'system' }, now },
        {
          kind: REDTEAM_AGENT,
          payload: { workflow_id: workflowId, agent_run_id: run.id },
          dedupe_key: `redteam:agent:${run.id}`,
          priority: 10,
          max_attempts: 2,
          lease_seconds: 300,
        }
      );
      return job.deduplicated === false;
    });
  }
  return { test, agent };
}

export interface RedteamMapConfig {
  readonly scratchDir: string;
  readonly checkoutMaxBytes?: number;
  readonly token?: () => Promise<string | undefined>;
  readonly now?: () => Date;
  readonly fetchBranch?: typeof fetchBranch;
}

type WorkflowSnapshot = z.output<typeof workflowRow>;
type MappingRepoSnapshot = {
  id: string;
  url: string;
  branches: string[];
  enabled: boolean;
};

function sameMappingSnapshot(current: WorkflowSnapshot, expected: WorkflowSnapshot): boolean {
  return (
    current.source_repo === expected.source_repo &&
    current.source_branch === expected.source_branch &&
    current.source_commit === expected.source_commit &&
    current.base_url === expected.base_url &&
    current.write_acknowledged === expected.write_acknowledged &&
    current.stage === expected.stage
  );
}

async function failMapping(
  db: Sql,
  expected: WorkflowSnapshot,
  reason: string,
  message: string,
  at: Date
): Promise<{ mapped: number; reason: string }> {
  const outcome = await db.begin('isolation level read committed', async (tx) => {
    const [raw] = await tx`select * from redteam_workflows where id = ${expected.id} for update`;
    if (!raw) return 'obsolete' as const;
    const current = workflowRow.parse(raw);
    if (!sameMappingSnapshot(current, expected)) return 'obsolete' as const;
    await tx`
      update redteam_workflows set stage = 'failed', summary = ${message}, updated_at = ${at}
      where id = ${expected.id}`;
    return 'failed' as const;
  });
  return { mapped: 0, reason: outcome === 'obsolete' ? 'obsolete' : reason };
}

export function redteamMap(config: RedteamMapConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    const { workflow_id: workflowId } = readPayload(job.payload.text, payloadSchema);
    const [rawWorkflow] = await ctx.db<
      z.output<typeof workflowRow>[]
    >`select * from redteam_workflows where id = ${workflowId}`;
    if (!rawWorkflow) return { skipped: 1 };
    const workflow = workflowRow.parse(rawWorkflow);
    if (!workflow.write_acknowledged) {
      return await failMapping(
        ctx.db,
        workflow,
        'write_not_acknowledged',
        'Active testing was not acknowledged.',
        now()
      );
    }
    const baseUrl = workflow.base_url;
    const mappedEntries: Record<string, unknown>[] = [];
    let mapped = 0;
    let skipped = 0;
    let mappingTruncated = false;
    let fetchedCommit: string | null = null;
    let work: string | undefined;
    let fetched: Awaited<ReturnType<typeof fetchBranch>> | undefined;
    let mappingRepo: MappingRepoSnapshot | undefined;
    let mappingBranch: string | undefined;
    try {
      if (workflow.source_repo !== null) {
        const [repo] = await ctx.db<MappingRepoSnapshot[]>`
          select id, url, branches, enabled from repos
          where (name = ${workflow.source_repo} or url = ${workflow.source_repo}) and enabled = true
            and (${workflow.source_branch}::text is null or ${workflow.source_branch} = any(branches))`;
        const repoUrl = repo?.url ?? null;
        const branches = repo?.branches ?? [];
        const branch = workflow.source_branch ?? branches[0];
        if (
          repo === undefined ||
          repoUrl === null ||
          branch === undefined ||
          !isWatchableUrl(repoUrl) ||
          !branches.includes(branch)
        ) {
          return await failMapping(
            ctx.db,
            workflow,
            'source_not_watched',
            'The red-team source repository or branch is not watched by the scanner.',
            now()
          );
        }
        mappingRepo = {
          id: repo.id,
          url: repo.url,
          branches: repo.branches,
          enabled: repo.enabled,
        };
        mappingBranch = branch;
        work = await mkdtemp(path.join(config.scratchDir, 'redteam-'));
        const tree = path.join(work, 'tree');
        await mkdir(tree, { mode: 0o700 });
        const token = repoUrl.startsWith('https://github.com/')
          ? await config.token?.()
          : undefined;
        fetched = await (config.fetchBranch ?? fetchBranch)({
          scratchDir: work,
          prefix: 'git-',
          url: repoUrl,
          branch,
          signal: ctx.signal,
          ...(token === undefined ? {} : { token }),
          ...(config.checkoutMaxBytes === undefined ? {} : { maxBytes: config.checkoutMaxBytes }),
        });
        if (workflow.source_commit !== null && fetched.commit !== workflow.source_commit) {
          return await failMapping(
            ctx.db,
            workflow,
            'source_commit_mismatch',
            'The pinned red-team source commit did not match the watched branch tip.',
            now()
          );
        }
        fetchedCommit = fetched.commit;
        const written = await writeTree(fetched, tree, ctx.signal);
        mappingTruncated ||= written.truncated;
        skipped += Object.values(written.skipped).reduce((total, count) => total + count, 0);
        const imported = discoverRepoSurface(
          tree,
          [{ id: 'redteam-source', kind: 'glob', pattern: '**', addedAt: now().toISOString() }],
          { now: now().toISOString(), maxFiles: 2000, maxDepth: 12 }
        );
        for (const entry of imported.surfaces) {
          const converted = convertSurface(entry, workflowId, baseUrl);
          if (converted === null) {
            skipped += 1;
            continue;
          }
          mappedEntries.push(converted.value);
          mapped += 1;
        }
        skipped += imported.refusals.length;
        mappingTruncated ||= imported.stats.truncated;
        const openApi = await importOpenApiDocuments(
          tree,
          workflowId,
          baseUrl,
          now().toISOString()
        );
        for (const converted of openApi.entries) {
          mappedEntries.push(converted.value);
          mapped += 1;
        }
        skipped += openApi.skipped;
        mappingTruncated ||= openApi.truncated;
      } else if (baseUrl !== null) {
        const key = digest([workflowId, 'service', baseUrl]);
        mappedEntries.push({
          workflow_id: workflowId,
          dedupe_key: `redteam:${key}`,
          kind: 'service',
          location: baseUrl,
          method: null,
          reach: 'unknown',
          params: [],
          tags: ['base-url'],
          note: 'Base URL supplied by the workflow; route coverage requires a source map or manual surfaces.',
          source: 'manual:base_url',
          source_path: null,
          source_line: null,
        });
        mapped = 1;
      }
    } finally {
      if (fetched !== undefined) await fetched.cleanup();
      if (work !== undefined)
        await rm(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    }
    const at = now();
    ctx.signal.throwIfAborted();
    const publication = await ctx.db.begin('isolation level read committed', async (tx) => {
      const [rawCurrent] =
        await tx`select * from redteam_workflows where id = ${workflowId} for update`;
      if (!rawCurrent) return { obsolete: true as const };
      ctx.signal.throwIfAborted();
      const current = workflowRow.parse(rawCurrent);
      if (!sameMappingSnapshot(current, workflow)) return { obsolete: true as const };
      if (workflow.source_repo !== null) {
        if (mappingRepo === undefined || mappingBranch === undefined)
          throw new Error('The red-team source snapshot is incomplete.');
        const [currentRepo] = await tx<MappingRepoSnapshot[]>`
          select id, url, branches, enabled from repos where id = ${mappingRepo.id} for update`;
        if (
          currentRepo === undefined ||
          currentRepo.url !== mappingRepo.url ||
          currentRepo.enabled !== mappingRepo.enabled ||
          JSON.stringify(currentRepo.branches) !== JSON.stringify(mappingRepo.branches) ||
          !currentRepo.branches.includes(mappingBranch)
        )
          return { obsolete: true as const };
        if (fetchedCommit === null) throw new Error('The fetched red-team source has no commit.');
        await tx`
          update redteam_workflows set source_commit = ${fetchedCommit}, updated_at = ${at}
          where id = ${workflowId}`;
      }
      for (const value of mappedEntries) {
        ctx.signal.throwIfAborted();
        await insertSurface(tx, value);
      }
      ctx.signal.throwIfAborted();
      const planned = await planRedteamWorkflow(tx, workflowId);
      const summary = `Mapped ${mapped} surface rows${skipped > 0 ? `; skipped ${skipped} unsupported or refused entries` : ''}${mappingTruncated ? '; source mapping was truncated' : ''}.`;
      await tx`
        insert into redteam_evidence
          (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256, created_at)
        values
          (${workflowId}, null, 'source', ${summary},
           ${tx.json({ source_repo: workflow.source_repo, source_branch: workflow.source_branch })},
           ${tx.json({ mapped, skipped, planned, truncated: mappingTruncated, commit: fetchedCommit })},
           ${digest({ workflowId, mapped, skipped, planned, mappingTruncated, fetchedCommit })}, ${at})`;
      await tx`update redteam_workflows set summary = ${summary}, updated_at = ${at} where id = ${workflowId}`;
      ctx.signal.throwIfAborted();
      const automatic = current.auto_advance
        ? await queueAutomaticWork(tx, workflowId, current.execution_mode, at)
        : { test: false, agent: false };
      return { obsolete: false as const, planned, automatic };
    });
    if (publication.obsolete) return { mapped: 0, skipped, reason: 'obsolete' };
    return { mapped, skipped, planned: publication.planned, ...publication.automatic };
  };
}

// Keep the row schema referenced here so a future storage-column change cannot silently bypass the
// same contract checks used by the API.
export const redteamMapSurfaceRow = surfaceRow;
