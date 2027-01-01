// Scoped, non-destructive HTTP and TLS probes for red-team workflows.

import { createHash } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns/promises';
import http, { type IncomingMessage } from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import type { LookupAddress } from 'node:dns';
import {
  redteamRecords,
  redteamScopeAllows,
  parseRedteamScope,
  type RedteamHttpMethod,
} from '@panoptes/core';
import { openOpaqueSecret, readModelKeyEncryptionKey } from '@panoptes/models';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { isPrivateAddress, pinnedLookup } from '../net.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';

const payloadSchema = z.strictObject({
  workflow_id: z.guid(),
  surface_id: z.guid().optional(),
  check_id: z.guid().optional(),
  manual: z.boolean().optional(),
});
const workflowRow = redteamRecords.redteam_workflows.row;
const scopeRow = redteamRecords.redteam_scope_rules.row;
const principalRow = redteamRecords.redteam_principals.row;
const surfaceRow = redteamRecords.redteam_surfaces.row;
const checkRow = redteamRecords.redteam_checks.row;
const MAX_BODY_BYTES = 64 * 1024;
const MAX_HEADER_BYTES = 32 * 1024;
const REQUEST_TIMEOUT_MS = 10_000;
const USER_AGENT = 'panoptes-redteam/1 (authorized non-destructive probe)';

type Principal = z.output<typeof principalRow>;
type Check = z.output<typeof checkRow>;
type Surface = z.output<typeof surfaceRow>;

export interface RedteamResponse {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly body: Uint8Array;
  /** True when the bounded body reader had to stop at the evidence cap. */
  readonly truncated?: boolean;
}

export interface RedteamRequestOptions {
  readonly url: URL;
  readonly addresses: readonly LookupAddress[];
  readonly method: RedteamHttpMethod;
  readonly authorization?: string;
  readonly body?: Uint8Array;
  readonly contentType?: string;
  readonly userAgent?: string;
  readonly signal: AbortSignal;
  readonly timeoutMs: number;
}

export interface RedteamProbeConfig {
  readonly request?: (options: RedteamRequestOptions) => Promise<RedteamResponse>;
  readonly resolve?: (hostname: string) => Promise<readonly LookupAddress[]>;
  readonly now?: () => Date;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly timeoutMs?: number;
}

function sha256(value: Uint8Array | string): string {
  return createHash('sha256').update(value).digest('hex');
}

function bareHost(hostname: string): string {
  return hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '');
}

function targetFor(surface: Surface, baseUrl: string | null): URL | null {
  let location = surface.location.trim();
  if (location.length === 0 || location.includes('\0')) return null;
  // Only path parameters are replaced, with one fixed synthetic value. Query strings and bodies
  // are never copied from source or sent by an automatic probe.
  location = location.replace(/\{[A-Za-z0-9_.-]+\}/g, 'redteam-probe');
  if (/^https?:\/\//i.test(location)) {
    try {
      const url = new URL(location);
      if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
      if (url.username !== '' || url.password !== '' || url.hash !== '') return null;
      url.search = '';
      return url;
    } catch {
      return null;
    }
  }
  if (baseUrl === null) return null;
  try {
    const base = new URL(baseUrl);
    if (base.protocol !== 'http:' && base.protocol !== 'https:') return null;
    const url = new URL(location, base);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    if (url.username !== '' || url.password !== '' || url.hash !== '') return null;
    url.search = '';
    return url;
  } catch {
    return null;
  }
}

function explicitPrivateScope(
  scopes: readonly z.output<typeof scopeRow>[],
  url: URL,
  environment: 'local' | 'staging' | 'prod'
): boolean {
  const host = bareHost(url.hostname);
  const port = url.port === '' ? (url.protocol === 'https:' ? 443 : 80) : Number(url.port);
  for (const scope of scopes) {
    if (scope.exclude) continue;
    let rule: ReturnType<typeof parseRedteamScope>;
    try {
      rule = parseRedteamScope(scope.pattern);
    } catch {
      continue;
    }
    if (
      isIP(host) !== 0 &&
      (rule.cidr !== undefined || (rule.host !== undefined && isIP(rule.host) !== 0))
    ) {
      const target = { host, port, path: url.pathname };
      if (redteamScopeAllows([{ pattern: scope.pattern, exclude: false }], target).allowed)
        return true;
    }
    if (
      environment === 'local' &&
      (host === 'localhost' || host === '127.0.0.1' || host === '::1') &&
      rule.host === host
    )
      return true;
  }
  return false;
}

async function validatedAddresses(
  url: URL,
  scopes: readonly z.output<typeof scopeRow>[],
  environment: 'local' | 'staging' | 'prod',
  resolve: (hostname: string) => Promise<readonly LookupAddress[]>
): Promise<readonly LookupAddress[]> {
  const host = bareHost(url.hostname);
  const family = isIP(host);
  const addresses =
    family !== 0 ? [{ address: host, family: family as 4 | 6 }] : await resolve(host);
  if (addresses.length === 0) throw new Error('empty DNS answer');
  const privateAllowed = explicitPrivateScope(scopes, url, environment);
  if (!privateAllowed && addresses.some((entry) => isPrivateAddress(entry.address)))
    throw new Error('private address requires explicit IP scope');
  return addresses;
}

async function defaultRequest(options: RedteamRequestOptions): Promise<RedteamResponse> {
  const secure = options.url.protocol === 'https:';
  const host = bareHost(options.url.hostname);
  if (!secure && options.authorization !== undefined)
    throw new Error('Credentialed probes require HTTPS.');
  const headers: Record<string, string> = {
    host: options.url.host,
    'user-agent': options.userAgent ?? USER_AGENT,
    accept: '*/*',
    ...(options.contentType === undefined ? {} : { 'content-type': options.contentType }),
    ...(options.body === undefined ? {} : { 'content-length': String(options.body.byteLength) }),
    ...(options.authorization === undefined ? {} : { authorization: options.authorization }),
  };
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (response: RedteamResponse): void => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      resolve(response);
    };
    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      reject(error);
    };
    const common = {
      hostname: host,
      port: options.url.port === '' ? (secure ? 443 : 80) : Number(options.url.port),
      path: `${options.url.pathname}${options.url.search}`,
      method: options.method,
      headers,
      lookup: pinnedLookup(options.addresses),
      signal: options.signal,
      timeout: options.timeoutMs,
      agent: false as const,
      maxHeaderSize: MAX_HEADER_BYTES,
      ...(secure && isIP(host) === 0 ? { servername: host } : {}),
    };
    const collectResponse = (response: IncomingMessage): void => {
      const chunks: Buffer[] = [];
      let bytes = 0;
      let truncated = false;
      const selected: Record<string, string> = {};
      for (const name of ['content-type', 'location', 'www-authenticate']) {
        const value = response.headers[name];
        if (typeof value === 'string') selected[name] = value.slice(0, 1000);
      }
      const done = (): void => {
        const body = Buffer.concat(chunks, bytes);
        finish({
          status: response.statusCode ?? 0,
          headers: selected,
          body,
          ...(truncated ? { truncated: true } : {}),
        });
      };
      response.on('data', (chunk: Buffer) => {
        const remaining = MAX_BODY_BYTES - bytes;
        if (chunk.length > remaining) truncated = true;
        if (remaining > 0) {
          const part = chunk.subarray(0, remaining);
          chunks.push(part);
          bytes += part.length;
        }
        if (bytes >= MAX_BODY_BYTES) {
          truncated = true;
          response.destroy();
        }
      });
      response.on('end', done);
      response.on('close', done);
      response.on('error', fail);
    };
    const request = secure
      ? https.request({ ...common, rejectUnauthorized: true }, collectResponse)
      : http.request(common, collectResponse);
    request.on('timeout', () => request.destroy(new Error('probe timeout')));
    request.on('error', fail);
    // Socket timeouts reset on every byte. A total deadline also bounds a target that keeps
    // the connection alive by sending a slow stream below the body cap.
    const deadline = setTimeout(
      () => request.destroy(new Error('probe timeout')),
      options.timeoutMs
    );
    request.end(options.body);
  });
}

function choosePrincipals(
  principals: readonly Principal[],
  requirement: 'none' | 'one' | 'two' | 'roles'
): readonly (Principal | null)[] | null {
  if (requirement === 'none') return [null];
  const sealed = principals.filter((principal) => principal.authorization_ciphertext !== null);
  if (requirement === 'one') return sealed.length > 0 ? [sealed[0]!] : null;
  if (sealed.length < 2) return null;
  if (requirement === 'two') {
    for (const left of sealed) {
      for (const right of sealed) {
        if (left.id === right.id || left.tenant === right.tenant) continue;
        return [left, right];
      }
    }
    return null;
  }
  for (const left of sealed) {
    for (const right of sealed) {
      if (left.id === right.id || left.role === right.role) continue;
      return [left, right];
    }
  }
  return null;
}

async function reserveSlot(
  db: Sql,
  workflowId: string,
  host: string,
  rateLimit: number,
  now: () => Date,
  sleep: (ms: number) => Promise<void>
): Promise<Date | null> {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const current = now();
    const windowStart = new Date(current.getTime() - 1000);
    const oldest = new Date(current.getTime() - 60_000);
    // The transaction lock serializes replicas for one workflow/host. The row id, rather than
    // a second-resolution timestamp, lets several requests share a slot without losing the cap.
    const reserved = await db.begin('isolation level read committed', async (tx) => {
      await tx`select pg_advisory_xact_lock(hashtextextended(${`${workflowId}:${host}`}, 0))`;
      await tx`delete from redteam_request_slots where slot < ${oldest}`;
      const [used] = await tx<{ count: number }[]>`
        select count(*)::int as count from redteam_request_slots
        where workflow_id = ${workflowId} and host = ${host}
          and slot > ${windowStart} and slot <= ${current}`;
      if ((used?.count ?? 0) >= rateLimit) return null;
      const [row] = await tx<{ slot: Date }[]>`
        insert into redteam_request_slots (workflow_id, host, slot)
        values (${workflowId}, ${host}, ${current}) returning slot`;
      return row?.slot ?? null;
    });
    if (reserved) return reserved;
    await sleep(25);
  }
  return null;
}

async function updateCheckOutcome(
  db: Sql,
  check: Check,
  status: 'todo' | 'pass' | 'blocked' | 'na',
  note: string,
  unblockReason: string | null,
  now: Date
): Promise<string> {
  const [updated] = await db<{ status: string }[]>`
    update redteam_checks set status = ${status}, note = ${note}, unblock_reason = ${unblockReason},
      updated_at = ${now}
    where id = ${check.id} and status = ${check.status} and review_status = ${check.review_status}
      and note is not distinct from ${check.note}
      and unblock_reason is not distinct from ${check.unblock_reason}
    returning status`;
  if (updated) return updated.status;
  const [current] = await db<{ status: string }[]>`
    select status from redteam_checks where id = ${check.id}`;
  return current?.status ?? 'blocked';
}

async function excludeCheck(db: Sql, check: Check, now: Date): Promise<string> {
  return updateCheckOutcome(
    db,
    check,
    'na',
    'Excluded by the current engagement rules.',
    null,
    now
  );
}

async function blockCheck(
  db: Sql,
  check: Check,
  reason: string,
  now: Date,
  requestMeta: Record<string, unknown> = {}
): Promise<string> {
  const summary = `Probe blocked: ${reason}`;
  await db`
    insert into redteam_evidence
      (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256, created_at)
    values
      (${check.workflow_id}, ${check.id}, 'probe', ${summary}, ${db.json(requestMeta)}, '{}'::jsonb,
       ${sha256(summary)}, ${now})`;
  return updateCheckOutcome(db, check, 'blocked', summary, reason, now);
}

function decryptAuthorization(
  principal: Principal | null,
  workflowId: string,
  key: Uint8Array | null
): string | undefined {
  if (principal === null || principal.authorization_ciphertext === null) return undefined;
  if (
    key === null ||
    principal.authorization_iv === null ||
    principal.authorization_auth_tag === null
  )
    throw new Error('principal key unavailable');
  try {
    return openOpaqueSecret(
      `redteam-principal:${workflowId}:${principal.name}`,
      {
        keyVersion: 1,
        iv: principal.authorization_iv,
        ciphertext: principal.authorization_ciphertext,
        authTag: principal.authorization_auth_tag,
      },
      key
    );
  } catch {
    throw new Error('principal secret could not be opened');
  }
}

function sanitizeResponseHeader(name: string, value: string): string {
  const lower = name.toLowerCase();
  if (
    [
      'authorization',
      'proxy-authorization',
      'cookie',
      'set-cookie',
      'x-api-key',
      'x-auth-token',
    ].includes(lower)
  )
    return '[redacted]';
  if (lower === 'location') {
    try {
      const url = new URL(value, 'https://redteam.invalid');
      url.username = '';
      url.password = '';
      url.search = '';
      url.hash = '';
      return /^[a-z][a-z0-9+.-]*:/i.test(value) || value.startsWith('//')
        ? `${url.origin}${url.pathname}`
        : url.pathname;
    } catch {
      return '[redacted]';
    }
  }
  return value.replace(
    /\b((?:token|secret|credential|authorization|code|key|password|passwd|signature|nonce)\s*=\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;]+)/gi,
    '$1[redacted]'
  );
}

function responseMeta(response: RedteamResponse): Record<string, unknown> {
  return {
    status: response.status,
    headers: Object.fromEntries(
      Object.entries(response.headers).map(([name, value]) => [
        name,
        sanitizeResponseHeader(name, value),
      ])
    ),
    body_bytes: response.body.byteLength,
    body_sha256: sha256(response.body),
    body_truncated: response.truncated === true,
  };
}

export function redteamProbe(config: RedteamProbeConfig = {}): JobHandler {
  const request = config.request ?? defaultRequest;
  const resolve =
    config.resolve ?? ((hostname: string) => dnsLookup(hostname, { all: true, verbatim: true }));
  const now = config.now ?? ((): Date => new Date());
  const sleep =
    config.sleep ??
    ((ms: number) => new Promise<void>((resolveSleep) => setTimeout(resolveSleep, ms)));
  const timeoutMs = config.timeoutMs ?? REQUEST_TIMEOUT_MS;
  return async (job, ctx) => {
    const input = readPayload(job.payload.text, payloadSchema);
    const [rawWorkflow] =
      await ctx.db`select * from redteam_workflows where id = ${input.workflow_id}`;
    if (!rawWorkflow) return { skipped: 1 };
    const workflow = workflowRow.parse(rawWorkflow);
    if (!workflow.write_acknowledged) {
      await ctx.db`update redteam_workflows set stage = 'failed', summary = 'Active testing was not acknowledged.', updated_at = ${now()} where id = ${workflow.id}`;
      return { skipped: 1, reason: 'write_not_acknowledged' };
    }
    if (workflow.execution_mode === 'agents' && input.manual !== true)
      return { skipped: 1, reason: 'agents_only' };
    const [scopeRows, principalRows, surfaceRows, checkRows] = await Promise.all([
      ctx.db`select * from redteam_scope_rules where workflow_id = ${workflow.id}`,
      ctx.db`select * from redteam_principals where workflow_id = ${workflow.id} order by name`,
      ctx.db`select * from redteam_surfaces where workflow_id = ${workflow.id}
        and review_status not in ('pending', 'rejected')`,
      ctx.db`select * from redteam_checks where workflow_id = ${workflow.id} and status in ('todo', 'blocked') order by risk_score desc, id`,
    ]);
    const scopes = scopeRows.map((row) => scopeRow.parse(row));
    const principals = principalRows.map((row) => principalRow.parse(row));
    const surfaces = new Map(
      surfaceRows.map((row) => {
        const surface = surfaceRow.parse(row);
        return [surface.id, surface] as const;
      })
    );
    let checks = checkRows.map((row) => checkRow.parse(row));
    if (input.surface_id !== undefined)
      checks = checks.filter((check) => check.surface_id === input.surface_id);
    if (input.check_id !== undefined)
      checks = checks.filter((check) => check.id === input.check_id);
    let key: Uint8Array | null = null;
    if (principals.some((principal) => principal.authorization_ciphertext !== null)) {
      key = await readModelKeyEncryptionKey(process.env);
    }
    const results: { check_id: string; status: string }[] = [];
    for (const check of checks) {
      if (check.auto_probe === 'none' || check.review_status === 'pending') continue;
      const surface = surfaces.get(check.surface_id);
      if (!surface) {
        const status = await blockCheck(ctx.db, check, 'Surface is missing.', now(), {
          check_class: check.check_class,
        });
        results.push({ check_id: check.id, status });
        continue;
      }
      const method = surface.method ?? 'GET';
      const [currentWorkflow] = await ctx.db<
        {
          forbidden_classes: string[];
          forbidden_methods: string[];
        }[]
      >`
        select forbidden_classes, forbidden_methods from redteam_workflows where id = ${workflow.id}`;
      if (!currentWorkflow) {
        const status = await blockCheck(ctx.db, check, 'Workflow is missing.', now(), {
          check_class: check.check_class,
        });
        results.push({ check_id: check.id, status });
        continue;
      }
      if (
        currentWorkflow.forbidden_classes.includes(check.check_class) ||
        currentWorkflow.forbidden_methods.includes(method)
      ) {
        const status = await excludeCheck(ctx.db, check, now());
        results.push({ check_id: check.id, status });
        continue;
      }
      if (surface.method !== null && surface.method !== 'GET' && surface.method !== 'HEAD') {
        const status = await blockCheck(
          ctx.db,
          check,
          'Write methods require manual review; automatic probes are GET or HEAD only.',
          now(),
          {
            check_class: check.check_class,
            method: surface.method,
          }
        );
        results.push({ check_id: check.id, status });
        continue;
      }
      const selected = choosePrincipals(principals, check.required_principals);
      if (selected === null) {
        const reason =
          check.required_principals === 'two'
            ? 'Two distinct tenants with sealed authorization are required.'
            : check.required_principals === 'roles'
              ? 'Two distinct roles with sealed authorization are required.'
              : 'A sealed principal authorization is required.';
        const status = await blockCheck(ctx.db, check, reason, now(), {
          check_class: check.check_class,
        });
        results.push({ check_id: check.id, status });
        continue;
      }
      const target = targetFor(surface, workflow.base_url);
      if (target === null) {
        const status = await blockCheck(
          ctx.db,
          check,
          'An absolute HTTP(S) target or workflow base URL is required.',
          now(),
          {
            check_class: check.check_class,
          }
        );
        results.push({ check_id: check.id, status });
        continue;
      }
      if (
        target.protocol === 'http:' &&
        selected.some((principal) => principal?.authorization_ciphertext != null)
      ) {
        const status = await blockCheck(
          ctx.db,
          check,
          'Credentialed probes require HTTPS; no request was sent.',
          now(),
          { check_class: check.check_class, target: `${target.origin}${target.pathname}` }
        );
        results.push({ check_id: check.id, status });
        continue;
      }
      if (check.auto_probe === 'tls' && target.protocol !== 'https:') {
        const status = await blockCheck(
          ctx.db,
          check,
          'TLS probes require an HTTPS target; no request was sent.',
          now(),
          {
            check_class: check.check_class,
            target: `${target.origin}${target.pathname}`,
          }
        );
        results.push({ check_id: check.id, status });
        continue;
      }
      const admission = redteamScopeAllows(scopes, target.toString());
      if (!admission.allowed) {
        const status = await blockCheck(
          ctx.db,
          check,
          `Target is ${admission.reason}; no request was sent.`,
          now(),
          {
            check_class: check.check_class,
            target: `${target.origin}${target.pathname}`,
          }
        );
        results.push({ check_id: check.id, status });
        continue;
      }
      let addresses: readonly LookupAddress[];
      const responses: RedteamResponse[] = [];
      let blockedReason: string | null = null;
      let excluded = false;
      const requestMeta: Record<string, unknown> = {
        check_class: check.check_class,
        target: `${target.origin}${target.pathname}`,
        method,
      };
      for (const principal of selected) {
        let authorization: string | undefined;
        try {
          authorization = decryptAuthorization(principal, workflow.id, key);
        } catch {
          blockedReason =
            'A principal authorization could not be decrypted; no request was sent for that principal.';
          break;
        }
        const [freshWorkflowRows, freshScopeRows] = await Promise.all([
          ctx.db<z.output<typeof workflowRow>[]>`
            select * from redteam_workflows where id = ${workflow.id}`,
          ctx.db<z.output<typeof scopeRow>[]>`
            select * from redteam_scope_rules where workflow_id = ${workflow.id}`,
        ]);
        const freshRawWorkflow = freshWorkflowRows[0];
        if (!freshRawWorkflow) {
          blockedReason = 'The workflow changed before the request; no request was sent.';
          break;
        }
        const freshWorkflow = workflowRow.parse(freshRawWorkflow);
        const freshScopes = freshScopeRows.map((row) => scopeRow.parse(row));
        if (
          !freshWorkflow.write_acknowledged ||
          (freshWorkflow.execution_mode === 'agents' && input.manual !== true) ||
          freshWorkflow.base_url !== workflow.base_url
        ) {
          blockedReason = 'The workflow authorization or target changed; no request was sent.';
          break;
        }
        try {
          // Resolve again with the fresh rules, then pin the validated answers to the socket.
          addresses = await validatedAddresses(
            target,
            freshScopes,
            freshWorkflow.environment,
            resolve
          );
        } catch {
          blockedReason = 'DNS or private-address policy changed; no request was sent.';
          break;
        }
        // Scope is read again after DNS and immediately before reservation/send. A concurrent
        // scope replacement therefore cannot authorize a request with stale rules.
        const latestScopes = await ctx.db<z.output<typeof scopeRow>[]>`
          select * from redteam_scope_rules where workflow_id = ${workflow.id}`;
        const latestAdmission = redteamScopeAllows(
          latestScopes.map((row) => scopeRow.parse(row)),
          target.toString()
        );
        if (!latestAdmission.allowed) {
          blockedReason = `Target is ${latestAdmission.reason}; no request was sent.`;
          break;
        }
        const slot = await reserveSlot(
          ctx.db,
          workflow.id,
          target.host,
          freshWorkflow.rate_limit,
          now,
          sleep
        );
        if (slot === null) {
          blockedReason =
            'The shared per-host request rate limit was exhausted; no request was sent.';
          break;
        }
        const [
          finalWorkflowRows,
          finalScopeRows,
          finalSurfaceRows,
          finalCheckRows,
          finalPrincipalRows,
        ] = await Promise.all([
          ctx.db<z.output<typeof workflowRow>[]>`
            select * from redteam_workflows where id = ${workflow.id}`,
          ctx.db<z.output<typeof scopeRow>[]>`
            select * from redteam_scope_rules where workflow_id = ${workflow.id}`,
          ctx.db<{ review_status: string }[]>`
            select review_status from redteam_surfaces
            where id = ${surface.id} and workflow_id = ${workflow.id}`,
          ctx.db<
            {
              status: string;
              review_status: string;
              note: string | null;
              unblock_reason: string | null;
            }[]
          >`
            select status, review_status, note, unblock_reason from redteam_checks
            where id = ${check.id} and workflow_id = ${workflow.id}`,
          principal === null
            ? Promise.resolve([])
            : ctx.db<{ authorization_fingerprint: string | null }[]>`
                select authorization_fingerprint from redteam_principals
                where id = ${principal.id} and workflow_id = ${workflow.id}`,
        ]);
        const finalRawWorkflow = finalWorkflowRows[0];
        if (!finalRawWorkflow) {
          blockedReason = 'The workflow changed before the request; no request was sent.';
          break;
        }
        const finalWorkflow = workflowRow.parse(finalRawWorkflow);
        if (
          finalWorkflow.rate_limit !== freshWorkflow.rate_limit ||
          finalWorkflow.environment !== freshWorkflow.environment
        ) {
          blockedReason =
            'The workflow request policy changed during admission; no request was sent.';
          break;
        }
        if (
          !finalWorkflow.write_acknowledged ||
          (finalWorkflow.execution_mode === 'agents' && input.manual !== true) ||
          finalWorkflow.base_url !== workflow.base_url
        ) {
          blockedReason = 'The workflow authorization or target changed; no request was sent.';
          break;
        }
        if (
          finalWorkflow.forbidden_classes.includes(check.check_class) ||
          finalWorkflow.forbidden_methods.includes(method)
        ) {
          excluded = true;
          break;
        }
        const finalScopes = finalScopeRows.map((row) => scopeRow.parse(row));
        const finalAdmission = redteamScopeAllows(finalScopes, target.toString());
        if (!finalAdmission.allowed) {
          blockedReason = `Target is ${finalAdmission.reason}; no request was sent.`;
          break;
        }
        if (
          !explicitPrivateScope(finalScopes, target, finalWorkflow.environment) &&
          addresses.some((entry) => isPrivateAddress(entry.address))
        ) {
          blockedReason =
            'The private-address scope changed before the request; no request was sent.';
          break;
        }
        const finalSurfaceRow = finalSurfaceRows[0];
        if (!finalSurfaceRow) {
          excluded = true;
          break;
        }
        if (
          finalSurfaceRow.review_status === 'pending' ||
          finalSurfaceRow.review_status === 'rejected'
        ) {
          blockedReason = 'The surface review changed before the request; no request was sent.';
          break;
        }
        const finalCheck = finalCheckRows[0];
        if (
          finalCheck === undefined ||
          finalCheck.status !== check.status ||
          finalCheck.review_status !== check.review_status ||
          finalCheck.note !== check.note ||
          finalCheck.unblock_reason !== check.unblock_reason
        ) {
          blockedReason = 'The check review changed before the request; no request was sent.';
          break;
        }
        if (
          principal !== null &&
          finalPrincipalRows[0]?.authorization_fingerprint !== principal.authorization_fingerprint
        ) {
          blockedReason =
            'The principal authorization changed before the request; no request was sent.';
          break;
        }
        if (ctx.signal.aborted) {
          blockedReason = 'The probe was cancelled before dispatch; no request was sent.';
          break;
        }
        try {
          const response = await request({
            url: target,
            addresses,
            method,
            ...(authorization === undefined ? {} : { authorization }),
            signal: ctx.signal,
            timeoutMs,
          });
          responses.push(response);
          await ctx.db`
            insert into redteam_evidence
              (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256, created_at)
            values
              (${workflow.id}, ${check.id}, 'probe',
               ${`Observed HTTP ${response.status} while reviewing ${check.check_class}.`},
               ${ctx.db.json({
                 ...requestMeta,
                 principal: principal?.name ?? 'anonymous',
                 principal_fingerprint: principal?.authorization_fingerprint ?? null,
                 rate_slot: slot.toISOString(),
               })},
               ${ctx.db.json(responseMeta(response))}, ${sha256(response.body)}, ${now()})`;
        } catch {
          blockedReason = 'The probe request failed or was refused; no pass was inferred.';
          break;
        }
      }
      if (excluded) {
        const status = await excludeCheck(ctx.db, check, now());
        results.push({ check_id: check.id, status });
        continue;
      }
      if (blockedReason !== null) {
        const status = await blockCheck(ctx.db, check, blockedReason, now(), requestMeta);
        results.push({ check_id: check.id, status });
        continue;
      }
      if (responses.length === 0) {
        const status = await blockCheck(
          ctx.db,
          check,
          'No probe response was recorded.',
          now(),
          requestMeta
        );
        results.push({ check_id: check.id, status });
        continue;
      }
      if (check.check_class === 'transport' || check.check_class === 'exposure') {
        const note =
          check.check_class === 'transport'
            ? 'TLS connection and HTTP response observed; this is not a certificate-policy verdict.'
            : 'HTTP endpoint exposure observed; this is not an authorization verdict.';
        const status = await updateCheckOutcome(ctx.db, check, 'pass', note, null, now());
        results.push({ check_id: check.id, status });
      } else {
        const note = responses.some((response) => response.truncated === true)
          ? 'Probe evidence recorded with a truncated body; human or agent review is required before a pass or finding.'
          : 'Probe evidence recorded; human or agent review is required before a pass or finding.';
        const status = await updateCheckOutcome(ctx.db, check, 'todo', note, null, now());
        results.push({ check_id: check.id, status });
      }
    }
    key?.fill(0);
    return { checked: results.length, results };
  };
}

// Exported for focused synthetic tests; no network is opened by these helpers.
export const redteamProbeInternals = {
  choosePrincipals,
  targetFor,
  explicitPrivateScope,
  validatedAddresses,
  decryptAuthorization,
  defaultRequest,
  responseMeta,
  reserveSlot,
};
