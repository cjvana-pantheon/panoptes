// Explicitly authorized offensive actions. Automatic probes remain non-destructive; this handler
// runs only jobs queued by the admin-only offensive capability and records evidence without bodies
// or authorization values.

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import { lookup as dnsLookup } from 'node:dns/promises';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import path from 'node:path';
import {
  redteamRecords,
  redteamScopeAllows,
  redteamOffensiveInputSchema,
  type RedteamHttpMethod,
  type RedteamOffensiveInput,
} from '@panoptes/core';
import { readModelKeyEncryptionKey } from '@panoptes/models';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { isWatchableUrl } from '@panoptes/capabilities';
import { fetchBranch } from '../inventory/git.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { redteamProbeInternals, type RedteamResponse } from './probe.js';
import {
  assertBuildSandbox,
  assertBuildToolchainSecretPaths,
  MAX_BUILD_SCRATCH_BYTES,
  sandboxBuildCommand,
} from './build-sandbox.js';
import { createBuildCgroup, type BuildCgroup } from './build-cgroup.js';

const workflowRow = redteamRecords.redteam_workflows.row;
const scopeRow = redteamRecords.redteam_scope_rules.row;
const principalRow = redteamRecords.redteam_principals.row;
const surfaceRow = redteamRecords.redteam_surfaces.row;
const MAX_BUILD_OUTPUT_BYTES = 1024 * 1024;
const BUILD_TIMEOUT_MS = 10 * 60_000;
const BUILD_KILL_GRACE_MS = 2_000;
const OFFENSIVE_USER_AGENT = 'panoptes-redteam/1 (authorized offensive action)';
// This trusted wrapper waits before spawning bubblewrap, so every namespace child inherits the
// already-verified resource group. Bubblewrap's own --block-fd runs after its namespace fork.
const RESOURCE_GATE_SCRIPT = [
  "const fs = require('node:fs');",
  "const {spawn} = require('node:child_process');",
  "if (process.argv[1] !== '') fs.writeFileSync(process.argv[1] + '/cgroup.procs', String(process.pid));",
  'fs.writeSync(4, Buffer.from([1])); fs.closeSync(4);',
  'const gate = Buffer.alloc(1);',
  'if (fs.readSync(3, gate, 0, 1, null) !== 1) process.exit(125);',
  'fs.closeSync(3);',
  "const child = spawn(process.argv[2], process.argv.slice(3), {stdio: ['ignore', 'inherit', 'inherit'], shell: false});",
  "child.on('error', () => process.exit(125));",
  "child.on('close', code => process.exit(code ?? 125));",
].join('\n');

type Workflow = z.output<typeof workflowRow>;
type Scope = z.output<typeof scopeRow>;
type Principal = z.output<typeof principalRow>;
type Surface = z.output<typeof surfaceRow>;
type Request = typeof redteamProbeInternals.defaultRequest;
type Resolve = (hostname: string) => Promise<readonly LookupAddress[]>;

export interface OffensivePrincipalIdentity {
  readonly name: string;
  readonly role: string;
  readonly tenant: string;
}

export interface BuildCommand {
  readonly command: string;
  readonly args: readonly string[];
}

export interface BuildRunOptions extends BuildCommand {
  readonly cwd: string;
  readonly signal: AbortSignal;
  readonly timeoutMs: number;
  /** Opens the sandbox start gate only after verified resource-group attachment. */
  readonly beforeStart?: (pid: number) => Promise<void>;
  /** A verified private cgroup; the trusted wrapper attaches itself before readiness. */
  readonly resourceDirectory?: string;
}

export interface BuildResult {
  readonly exitCode: number | null;
  readonly stdoutBytes: number;
  readonly stderrBytes: number;
  readonly timedOut: boolean;
  readonly tooLarge: boolean;
  readonly aborted?: boolean;
}

export interface RedteamOffensiveConfig {
  readonly scratchDir?: string;
  readonly checkoutMaxBytes?: number;
  readonly token?: () => Promise<string | undefined>;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly request?: Request;
  readonly resolve?: Resolve;
  readonly now?: () => Date;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly fetchBranch?: typeof fetchBranch;
  readonly runBuild?: (options: BuildRunOptions) => Promise<BuildResult>;
  readonly remove?: typeof rm;
  readonly requestTimeoutMs?: number;
  readonly buildTimeoutMs?: number;
}

const BUILD_COMMANDS: Readonly<Record<string, BuildCommand>> = {
  'pnpm build': { command: 'pnpm', args: ['build'] },
  'npm run build': { command: 'npm', args: ['run', 'build'] },
  'yarn build': { command: 'yarn', args: ['build'] },
};

function sha256(value: Uint8Array | string): string {
  return createHash('sha256').update(value).digest('hex');
}

export function buildCommandFor(label: string): BuildCommand {
  const command = BUILD_COMMANDS[label];
  if (command === undefined) throw new Error('the repository build command is not allowlisted');
  return command;
}

export function renderOffensiveBody(
  template: string | undefined,
  principal: OffensivePrincipalIdentity | null,
  authorization: string | undefined
): string | undefined {
  if (template === undefined) return undefined;
  const rendered = template.replace(
    /\{\{(authorization|principal|role|tenant)\}\}/g,
    (_match, key: string) => {
      if (key === 'authorization') {
        if (authorization === undefined)
          throw new Error('an authorization placeholder needs a principal');
        return authorization;
      }
      if (principal === null) throw new Error(`a ${key} placeholder needs a principal`);
      return key === 'principal' ? principal.name : principal[key as 'role' | 'tenant'];
    }
  );
  if (/\{\{[^{}]+\}\}/.test(rendered))
    throw new Error('the request body has an unknown placeholder');
  return rendered;
}

function targetForStep(surface: Surface, baseUrl: string | null, location: string): URL {
  const base = redteamProbeInternals.targetFor(surface, baseUrl);
  if (base === null) throw new Error('the offensive surface has no HTTP target');
  let target: URL;
  try {
    target = new URL(location, base);
  } catch {
    throw new Error('the offensive step has an invalid target');
  }
  if (
    target.origin !== base.origin ||
    (target.protocol !== 'http:' && target.protocol !== 'https:') ||
    target.username !== '' ||
    target.password !== '' ||
    target.hash !== ''
  )
    throw new Error('the offensive step must stay on the reviewed surface origin');
  return target;
}

function targetLabel(target: URL): string {
  return `${target.origin}${target.pathname}`;
}

type Admission = { workflow: Workflow; scopes: Scope[] };

function sameNetworkPolicy(left: Admission, right: Admission): boolean {
  const leftMethods = left.workflow.forbidden_methods;
  const rightMethods = right.workflow.forbidden_methods;
  return (
    left.workflow.base_url === right.workflow.base_url &&
    left.workflow.environment === right.workflow.environment &&
    left.workflow.rate_limit === right.workflow.rate_limit &&
    leftMethods.length === rightMethods.length &&
    leftMethods.every((method) => rightMethods.includes(method)) &&
    left.scopes.length === right.scopes.length &&
    left.scopes.every((scope, index) => {
      const other = right.scopes[index];
      return (
        other !== undefined && scope.pattern === other.pattern && scope.exclude === other.exclude
      );
    })
  );
}

async function freshAdmission(
  db: Sql,
  original: Workflow,
  originalSurface: Surface,
  target: URL,
  method: RedteamHttpMethod
): Promise<Admission | null> {
  const [rawWorkflow, rawScopes, rawSurface] = await Promise.all([
    db`select * from redteam_workflows where id = ${original.id}`,
    db`select * from redteam_scope_rules where workflow_id = ${original.id}`,
    db`select * from redteam_surfaces where id = ${originalSurface.id} and workflow_id = ${original.id}`,
  ]);
  if (!rawWorkflow[0] || !rawSurface[0]) return null;
  const workflow = workflowRow.parse(rawWorkflow[0]);
  const surface = surfaceRow.parse(rawSurface[0]);
  if (
    !workflow.write_acknowledged ||
    workflow.base_url !== original.base_url ||
    workflow.forbidden_methods.includes(method) ||
    surface.location !== originalSurface.location ||
    surface.method !== originalSurface.method ||
    surface.kind !== originalSurface.kind ||
    surface.review_status === 'pending' ||
    surface.review_status === 'rejected'
  )
    return null;
  const scopes = rawScopes.map((row) => scopeRow.parse(row));
  if (!redteamScopeAllows(scopes, target.toString()).allowed) return null;
  return { workflow, scopes };
}

interface NetworkResult {
  readonly ok: boolean;
  readonly step: number;
  readonly status?: number;
  readonly error?: string;
  readonly principal_fingerprint: string | null;
}

async function recordEvidence(
  db: Sql,
  workflowId: string,
  action: string,
  step: number,
  target: URL,
  method: RedteamHttpMethod,
  principal: Principal | null,
  slot: Date | null,
  response: RedteamResponse | null,
  reason: string | null,
  now: Date
): Promise<void> {
  const summary =
    reason === null
      ? `Offensive ${action} step ${step + 1} returned HTTP ${response?.status ?? 0}.`
      : `Offensive ${action} step ${step + 1} was blocked: ${reason}`;
  await db`
    insert into redteam_evidence
      (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256, created_at)
    values
      (${workflowId}, null, 'manual', ${summary},
       ${db.json({
         action,
         step,
         target: targetLabel(target),
         method,
         principal_fingerprint: principal?.authorization_fingerprint ?? null,
         rate_slot: slot?.toISOString() ?? null,
       })},
       ${db.json(reason === null && response !== null ? redteamProbeInternals.responseMeta(response) : { blocked: reason })},
       ${sha256(summary)}, ${now})`;
}

async function sendOne(
  db: Sql,
  ctx: { signal: AbortSignal },
  workflow: Workflow,
  surface: Surface,
  target: URL,
  method: RedteamHttpMethod,
  principal: Principal | null,
  authorization: string | undefined,
  body: string | undefined,
  contentType: string | undefined,
  action: string,
  step: number,
  config: Required<Pick<RedteamOffensiveConfig, 'request' | 'resolve' | 'now' | 'sleep'>>,
  timeoutMs: number
): Promise<NetworkResult> {
  const fingerprint = principal?.authorization_fingerprint ?? null;
  const blocked = async (reason: string, slot: Date | null = null): Promise<NetworkResult> => {
    await recordEvidence(
      db,
      workflow.id,
      action,
      step,
      target,
      method,
      principal,
      slot,
      null,
      reason,
      config.now()
    );
    return { ok: false, step, error: reason, principal_fingerprint: fingerprint };
  };
  let admission = await freshAdmission(db, workflow, surface, target, method);
  if (admission === null) return blocked('the workflow, surface or scope changed');
  for (let attempt = 0; attempt < 3; attempt += 1) {
    let addresses: readonly LookupAddress[];
    try {
      addresses = await redteamProbeInternals.validatedAddresses(
        target,
        admission.scopes,
        admission.workflow.environment,
        config.resolve
      );
    } catch {
      return blocked('DNS or private-address policy refused the target');
    }
    const beforeReservation = await freshAdmission(db, workflow, surface, target, method);
    if (beforeReservation === null) return blocked('the workflow, surface or scope changed');
    if (!sameNetworkPolicy(admission, beforeReservation)) {
      admission = beforeReservation;
      continue;
    }
    const slot = await redteamProbeInternals.reserveSlot(
      db,
      workflow.id,
      target.host,
      beforeReservation.workflow.rate_limit,
      config.now,
      config.sleep
    );
    if (slot === null) return blocked('the shared per-host request rate limit was exhausted');
    const final = await freshAdmission(db, workflow, surface, target, method);
    if (final === null) return blocked('the workflow, surface or scope changed', slot);
    if (!sameNetworkPolicy(beforeReservation, final))
      return blocked('the workflow policy changed', slot);
    if (ctx.signal.aborted) return blocked('the offensive job was cancelled', slot);
    if (authorization !== undefined && target.protocol !== 'https:')
      return blocked('principal authorization requires HTTPS', slot);
    if (principal !== null) {
      const [rawPrincipal] = await db`
        select * from redteam_principals
        where id = ${principal.id} and workflow_id = ${workflow.id}`;
      const freshPrincipal =
        rawPrincipal === undefined ? undefined : principalRow.parse(rawPrincipal);
      const sameBytes = (left: Uint8Array | null, right: Uint8Array | null) =>
        left === null || right === null
          ? left === right
          : Buffer.from(left).equals(Buffer.from(right));
      if (
        freshPrincipal === undefined ||
        freshPrincipal.authorization_fingerprint !== principal.authorization_fingerprint ||
        !sameBytes(freshPrincipal.authorization_ciphertext, principal.authorization_ciphertext) ||
        !sameBytes(freshPrincipal.authorization_iv, principal.authorization_iv) ||
        !sameBytes(freshPrincipal.authorization_auth_tag, principal.authorization_auth_tag) ||
        freshPrincipal.name !== principal.name ||
        freshPrincipal.role !== principal.role ||
        freshPrincipal.tenant !== principal.tenant
      )
        return blocked('the selected principal authorization changed', slot);
    }
    if (ctx.signal.aborted) return blocked('the offensive job was cancelled', slot);
    try {
      const response = await config.request({
        url: target,
        addresses,
        method,
        ...(authorization === undefined ? {} : { authorization }),
        ...(body === undefined ? {} : { body: new TextEncoder().encode(body) }),
        ...(contentType === undefined ? {} : { contentType }),
        userAgent: OFFENSIVE_USER_AGENT,
        signal: ctx.signal,
        timeoutMs,
      });
      await recordEvidence(
        db,
        workflow.id,
        action,
        step,
        target,
        method,
        principal,
        slot,
        response,
        null,
        config.now()
      );
      return { ok: true, step, status: response.status, principal_fingerprint: fingerprint };
    } catch {
      return blocked('the offensive request failed or was refused', slot);
    }
  }
  return blocked('the workflow policy kept changing');
}

async function executeNetwork(
  db: Sql,
  ctx: { signal: AbortSignal },
  workflow: Workflow,
  surface: Surface,
  principals: Principal[],
  input: RedteamOffensiveInput,
  config: Required<Pick<RedteamOffensiveConfig, 'request' | 'resolve' | 'now' | 'sleep'>>,
  timeoutMs: number,
  env: Readonly<Record<string, string | undefined>>
): Promise<{ action: string; workflow_id: string; results: NetworkResult[] }> {
  const selected = (input.principal_ids ?? []).map((id) => {
    const principal = principals.find((candidate) => candidate.id === id);
    if (principal === undefined || principal.authorization_ciphertext === null)
      throw new Error('an offensive principal is missing or has no sealed authorization');
    return principal;
  });
  const key = selected.length > 0 ? await readModelKeyEncryptionKey(env) : null;
  const results: NetworkResult[] = [];
  try {
    if (input.action === 'exploit_chain') {
      const steps = input.steps ?? [];
      for (let index = 0; index < steps.length; index += 1) {
        const step = steps[index];
        if (step === undefined) continue;
        const principal = selected.length === 0 ? null : selected[index % selected.length]!;
        const authorization =
          principal === null
            ? undefined
            : redteamProbeInternals.decryptAuthorization(principal, workflow.id, key);
        if (principal !== null && authorization === undefined)
          throw new Error('a selected principal did not decrypt to an authorization value');
        const target = targetForStep(surface, workflow.base_url, step.path);
        const body = renderOffensiveBody(step.body_template, principal, authorization);
        const result = await sendOne(
          db,
          ctx,
          workflow,
          surface,
          target,
          step.method,
          principal,
          authorization,
          body,
          step.content_type,
          input.action,
          index,
          config,
          timeoutMs
        );
        results.push(result);
        if (!result.ok) break;
      }
    } else {
      if (selected.length === 0) throw new Error('an offensive guessing action needs a principal');
      const target = redteamProbeInternals.targetFor(surface, workflow.base_url);
      if (target === null) throw new Error('the offensive surface has no HTTP target');
      const method = surface.method ?? 'POST';
      if (method === 'GET' || method === 'HEAD')
        throw new Error('guessing actions need a write method');
      const attempts =
        input.action === 'credential_stuffing' ? selected.length : (input.attempts ?? 10);
      for (let index = 0; index < attempts; index += 1) {
        const principal = selected[index % selected.length]!;
        const authorization = redteamProbeInternals.decryptAuthorization(
          principal,
          workflow.id,
          key
        );
        if (authorization === undefined)
          throw new Error('a selected principal did not decrypt to an authorization value');
        const round = Math.floor(index / selected.length);
        const candidate = round === 0 ? authorization : `${authorization}:${round}`;
        const body = renderOffensiveBody(input.body_template, principal, candidate);
        const result = await sendOne(
          db,
          ctx,
          workflow,
          surface,
          target,
          method,
          principal,
          candidate,
          body,
          input.content_type,
          input.action,
          index,
          config,
          timeoutMs
        );
        results.push(result);
        if (!result.ok) break;
      }
    }
  } finally {
    key?.fill(0);
  }
  return { action: input.action, workflow_id: workflow.id, results };
}

export async function runBuildCommand(options: BuildRunOptions): Promise<BuildResult> {
  return new Promise((resolve, reject) => {
    if (options.signal.aborted) {
      reject(new Error('the repository build was aborted'));
      return;
    }
    const executable = options.beforeStart === undefined ? options.command : process.execPath;
    const args =
      options.beforeStart === undefined
        ? [...options.args]
        : [
            '-e',
            RESOURCE_GATE_SCRIPT,
            options.resourceDirectory ?? '',
            options.command,
            ...options.args,
          ];
    const child = spawn(executable, args, {
      cwd: options.cwd,
      env: {
        PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
        HOME: options.cwd,
        LANG: 'C',
        LC_ALL: 'C',
        CI: '1',
        GIT_TERMINAL_PROMPT: '0',
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_CONFIG_GLOBAL: '/dev/null',
        PANOPTES_OFFENSIVE_BUILD: '1',
      },
      stdio:
        options.beforeStart === undefined
          ? ['ignore', 'pipe', 'pipe']
          : ['ignore', 'pipe', 'pipe', 'pipe', 'pipe'],
      detached: process.platform !== 'win32',
      shell: false,
    });
    let settled = false;
    let aborted = false;
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let timedOut = false;
    let tooLarge = false;
    let killTimer: NodeJS.Timeout | undefined;
    const useProcessGroup = process.platform !== 'win32';
    const killTree = (signal: NodeJS.Signals): void => {
      if (useProcessGroup && child.pid !== undefined) {
        try {
          process.kill(-child.pid, signal);
        } catch {
          // The process group may already have exited.
        }
      }
      try {
        child.kill(signal);
      } catch {
        // The child may already have exited.
      }
    };
    const disarm = (): void => {
      clearTimeout(timeoutTimer);
      clearTimeout(killTimer);
      options.signal.removeEventListener('abort', onAbort);
    };
    const finish = (exitCode: number | null): void => {
      if (settled) return;
      settled = true;
      killTree('SIGKILL');
      disarm();
      resolve({ exitCode, stdoutBytes, stderrBytes, timedOut, tooLarge, aborted });
    };
    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      killTree('SIGKILL');
      disarm();
      reject(error);
    };
    const onAbort = (): void => {
      if (settled || aborted) return;
      aborted = true;
      killTimer = setTimeout(() => killTree('SIGKILL'), BUILD_KILL_GRACE_MS);
      killTimer.unref();
      killTree('SIGTERM');
    };
    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      killTree('SIGKILL');
    }, options.timeoutMs);
    timeoutTimer.unref();
    options.signal.addEventListener('abort', onAbort, { once: true });
    if (options.signal.aborted) onAbort();
    child.stdout?.on('data', (chunk: Buffer) => {
      stdoutBytes += chunk.length;
      if (stdoutBytes > MAX_BUILD_OUTPUT_BYTES) {
        tooLarge = true;
        killTree('SIGKILL');
      }
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      stderrBytes += chunk.length;
      if (stderrBytes > MAX_BUILD_OUTPUT_BYTES) {
        tooLarge = true;
        killTree('SIGKILL');
      }
    });
    child.on('error', fail);
    // The leader can exit successfully while a helper keeps running or holds a pipe open.
    // Terminate its remaining group at exit, before waiting for all stdio handles to close.
    child.on('exit', () => killTree('SIGKILL'));
    child.on('close', (code) => finish(code));
    if (options.beforeStart !== undefined) {
      const gate = child.stdio[3];
      const ready = child.stdio[4];
      if (
        gate === null ||
        gate === undefined ||
        !('write' in gate) ||
        ready === null ||
        ready === undefined ||
        !('read' in ready) ||
        child.pid === undefined
      ) {
        fail(new Error('The repository build resource gate could not be created.'));
        return;
      }
      gate.on('error', () => undefined);
      ready.on('error', () => undefined);
      ready.once('data', (value: Buffer) => {
        if (settled || options.signal.aborted) return;
        if (value[0] !== 1) {
          fail(new Error('The repository build resource gate was invalid.'));
          return;
        }
        void options.beforeStart!(child.pid!)
          .then(() => {
            if (settled || options.signal.aborted) return;
            gate.end('ready');
          })
          .catch((error: unknown) => {
            fail(
              error instanceof Error
                ? error
                : new Error('The repository build resource gate failed.')
            );
          });
      });
    }
  });
}

type BuildSource = { id: string; url: string; branches: string[]; enabled: boolean };

async function assertBuildAdmission(
  db: Sql,
  expected: Workflow,
  source?: BuildSource
): Promise<void> {
  const [current] = await db<
    {
      write_acknowledged: boolean;
      source_repo: string | null;
      source_branch: string | null;
      source_commit: string | null;
    }[]
  >`
    select write_acknowledged, source_repo, source_branch, source_commit
    from redteam_workflows where id = ${expected.id}`;
  if (
    !current ||
    !current.write_acknowledged ||
    current.source_repo !== expected.source_repo ||
    current.source_branch !== expected.source_branch ||
    current.source_commit !== expected.source_commit
  )
    throw new Error('the workflow authorization or source changed before the build');
  if (source !== undefined) {
    const [repo] = await db<BuildSource[]>`
      select id, url, branches, enabled from repos where id = ${source.id}`;
    if (
      !repo ||
      !repo.enabled ||
      repo.url !== source.url ||
      JSON.stringify(repo.branches) !== JSON.stringify(source.branches) ||
      expected.source_branch === null ||
      !repo.branches.includes(expected.source_branch)
    )
      throw new Error('The watched repository authorization changed before the build.');
  }
}

async function runRepositoryBuild(
  ctx: { db: Sql; signal: AbortSignal },
  workflow: Workflow,
  input: RedteamOffensiveInput,
  config: RedteamOffensiveConfig,
  now: () => Date
): Promise<Record<string, unknown>> {
  if (config.runBuild === undefined)
    await assertBuildToolchainSecretPaths(config.env ?? process.env);
  const resources =
    config.runBuild === undefined
      ? await createBuildCgroup((config.env ?? process.env).PANOPTES_SCANNER_REDTEAM_BUILD_CGROUP)
      : undefined;
  try {
    return await runRepositoryBuildWithResources(ctx, workflow, input, config, now, resources);
  } finally {
    await resources?.cleanup();
  }
}

async function runRepositoryBuildWithResources(
  ctx: { db: Sql; signal: AbortSignal },
  workflow: Workflow,
  input: RedteamOffensiveInput,
  config: RedteamOffensiveConfig,
  now: () => Date,
  resources: BuildCgroup | undefined
): Promise<Record<string, unknown>> {
  if (config.scratchDir === undefined)
    throw new Error('a scratch directory is required for builds');
  if (workflow.source_repo === null || workflow.source_branch === null)
    throw new Error('a repository build needs a source repository and branch');
  const scratchLimit = Math.min(
    config.checkoutMaxBytes ?? MAX_BUILD_SCRATCH_BYTES,
    MAX_BUILD_SCRATCH_BYTES
  );
  if (config.runBuild === undefined)
    await assertBuildSandbox(runBuildCommand, ctx.signal, scratchLimit);
  const fetch = config.fetchBranch ?? fetchBranch;
  await assertBuildAdmission(ctx.db, workflow);
  const [source] = await ctx.db<BuildSource[]>`
    select id, url, branches, enabled from repos
    where (name = ${workflow.source_repo} or url = ${workflow.source_repo}) and enabled = true
      and ${workflow.source_branch} = any(branches)`;
  if (
    source === undefined ||
    !isWatchableUrl(source.url) ||
    !source.branches.includes(workflow.source_branch)
  )
    throw new Error(
      'The repository build source and branch must be enabled in the watched repository list.'
    );
  const token = source.url.startsWith('https://github.com/') ? await config.token?.() : undefined;
  await assertBuildAdmission(ctx.db, workflow, source);
  const fetched = await fetch({
    scratchDir: config.scratchDir,
    url: source.url,
    branch: workflow.source_branch,
    ...(token === undefined ? {} : { token }),
    signal: ctx.signal,
    prefix: 'redteam-build-',
    maxBytes: scratchLimit,
  });
  let checkoutRoot: string | undefined;
  try {
    if (workflow.source_commit !== null && fetched.commit !== workflow.source_commit)
      throw new Error('the watched branch moved; the pinned commit was not built');
    if (
      config.runBuild === undefined &&
      fetched.files.reduce((bytes, file) => bytes + file.size, 0) > scratchLimit
    )
      throw new Error('The expanded repository exceeds the private build scratch limit.');
    await assertBuildAdmission(ctx.db, workflow, source);
    await mkdir(config.scratchDir, { recursive: true });
    checkoutRoot = await mkdtemp(path.join(config.scratchDir, 'redteam-build-'));
    await assertBuildAdmission(ctx.db, workflow, source);
    const checkoutDir = path.resolve(checkoutRoot, 'repo');
    // The real runner reads the bare source into its private, size-limited tmpfs. It
    // never expands a repository-controlled tree onto the scanner scratch volume.
    if (config.runBuild !== undefined) await fetched.checkout(checkoutDir);
    await assertBuildAdmission(ctx.db, workflow, source);
    const command = buildCommandFor(input.command ?? '');
    const runBuild = config.runBuild ?? runBuildCommand;
    if (config.runBuild === undefined && fetched.directory === undefined)
      throw new Error('The fetched repository cannot be mounted into the build sandbox.');
    const execution =
      config.runBuild === undefined
        ? sandboxBuildCommand(command, fetched.directory!, fetched.commit, scratchLimit)
        : command;
    const result = await runBuild({
      ...execution,
      cwd: config.runBuild === undefined ? '/' : checkoutDir,
      signal: ctx.signal,
      timeoutMs: config.buildTimeoutMs ?? BUILD_TIMEOUT_MS,
      ...(resources === undefined
        ? {}
        : {
            resourceDirectory: resources.directory,
            beforeStart: async (pid: number) => {
              await resources.verifyAttached(pid);
              await assertBuildAdmission(ctx.db, workflow, source);
            },
          }),
    });
    const ok = result.exitCode === 0 && !result.timedOut && !result.tooLarge && !result.aborted;
    const summary = ok
      ? `Repository build ${input.command} completed.`
      : `Repository build ${input.command} did not complete successfully.`;
    await ctx.db`
      insert into redteam_evidence
        (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256, created_at)
      values
        (${workflow.id}, null, 'manual', ${summary},
         ${ctx.db.json({ action: input.action, command: input.command, commit: fetched.commit })},
         ${ctx.db.json({
           exit_code: result.exitCode,
           stdout_bytes: result.stdoutBytes,
           stderr_bytes: result.stderrBytes,
           timed_out: result.timedOut,
           output_truncated: result.tooLarge,
           aborted: result.aborted === true,
         })},
         ${sha256(summary)}, ${now()})`;
    return {
      action: input.action,
      workflow_id: workflow.id,
      ok,
      commit: fetched.commit,
      command: input.command,
      exit_code: result.exitCode,
      timed_out: result.timedOut,
      output_truncated: result.tooLarge,
      aborted: result.aborted === true,
    };
  } finally {
    try {
      if (checkoutRoot !== undefined) {
        const remove = config.remove ?? rm;
        await remove(checkoutRoot, { recursive: true, force: true });
      }
    } finally {
      await fetched.cleanup();
    }
  }
}

export function redteamOffensive(config: RedteamOffensiveConfig = {}): JobHandler {
  const request = config.request ?? redteamProbeInternals.defaultRequest;
  const resolve =
    config.resolve ?? ((hostname: string) => dnsLookup(hostname, { all: true, verbatim: true }));
  const now = config.now ?? ((): Date => new Date());
  const sleep =
    config.sleep ??
    ((ms: number) => new Promise<void>((resolveSleep) => setTimeout(resolveSleep, ms)));
  const timeoutMs = config.requestTimeoutMs ?? 10_000;
  const networkConfig = { request, resolve, now, sleep } as const;
  return async (job, ctx) => {
    const input = readPayload(job.payload.text, redteamOffensiveInputSchema);
    const [rawWorkflow] =
      await ctx.db`select * from redteam_workflows where id = ${input.workflow_id}`;
    if (!rawWorkflow) return { skipped: 1 };
    const workflow = workflowRow.parse(rawWorkflow);
    if (!workflow.write_acknowledged) return { skipped: 1, reason: 'write_not_acknowledged' };
    if (input.action === 'repository_build')
      return runRepositoryBuild(ctx, workflow, input, config, now);
    if (input.surface_id === undefined) throw new Error('an offensive request needs a surface');
    const [rawSurface, rawPrincipals] = await Promise.all([
      ctx.db`select * from redteam_surfaces where id = ${input.surface_id} and workflow_id = ${workflow.id}`,
      ctx.db`select * from redteam_principals where workflow_id = ${workflow.id} order by name`,
    ]);
    const surface = rawSurface[0] === undefined ? null : surfaceRow.parse(rawSurface[0]);
    if (
      surface === null ||
      surface.review_status === 'pending' ||
      surface.review_status === 'rejected'
    )
      throw new Error('the offensive surface is missing or still under review');
    const principals = rawPrincipals.map((row) => principalRow.parse(row));
    return executeNetwork(
      ctx.db,
      ctx,
      workflow,
      surface,
      principals,
      input,
      networkConfig,
      timeoutMs,
      config.env ?? process.env
    );
  };
}
