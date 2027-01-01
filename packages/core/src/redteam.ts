// Authorized internal red-team workflows.
//
// This module is deterministic and side-effect free. It defines the scope language, surface and
// check contracts, and the risk-ordered planner shared by the API, worker and scanner. Network
// execution and model calls live in the scanner; no function here opens a socket or reads a file.

import { z } from 'zod';

export const REDTEAM_MODES = ['internal', 'bounty'] as const;
export const REDTEAM_ENVIRONMENTS = ['local', 'staging', 'prod'] as const;
export const REDTEAM_EXECUTION_MODES = ['scans', 'agents', 'hybrid', 'offensive'] as const;
export const REDTEAM_STAGES = [
  'intake',
  'mapping',
  'planned',
  'testing',
  'review',
  'closing',
  'reported',
  'failed',
] as const;
export const REDTEAM_CHECK_STATUSES = ['todo', 'pass', 'finding', 'blocked', 'na'] as const;
export const REDTEAM_REVIEW_STATUSES = [
  'not_required',
  'pending',
  'accepted',
  'rejected',
  'superseded',
] as const;
export const REDTEAM_SURFACE_KINDS = [
  'route',
  'service',
  'ipc',
  'cli',
  'file',
  'datastore',
  'flow',
  'dependency',
  'ai_tool',
  'update',
  'webview',
  'config',
  'scheme',
] as const;
export const REDTEAM_REACH = [
  'anyone',
  'user',
  'admin',
  'local-process',
  'local-user',
  'adjacent',
  'unknown',
] as const;
export const REDTEAM_INPUT_LOCATIONS = [
  'path',
  'query',
  'json',
  'form',
  'multipart',
  'header',
  'cookie',
  'arg',
  'field',
  'file',
  'message',
] as const;
export const REDTEAM_HTTP_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'] as const;
export const REDTEAM_OFFENSIVE_ACTIONS = [
  'exploit_chain',
  'brute_force',
  'credential_stuffing',
  'repository_build',
] as const;
export const REDTEAM_OFFENSIVE_BUILD_COMMANDS = [
  'pnpm build',
  'npm run build',
  'yarn build',
] as const;
export const REDTEAM_OFFENSIVE_CONTENT_TYPES = [
  'application/json',
  'application/x-www-form-urlencoded',
  'text/plain',
] as const;
export const REDTEAM_CHECK_CLASSES = [
  'authn',
  'authz-function',
  'authz-object',
  'mass-assignment',
  'sqli',
  'xss',
  'cmdi',
  'ssti',
  'path-traversal',
  'ssrf',
  'open-redirect',
  'xxe',
  'upload',
  'auth-flow',
  'session',
  'rate-limit',
  'webhook-auth',
  'business-logic',
  'graphql',
  'llm',
  'exposure',
  'transport',
  'known-vulns',
  'service-auth',
  'ipc-authz',
  'parser',
  'deep-link',
  'update-integrity',
  'webview-config',
  'privilege',
  'availability',
  'secrets-at-rest',
  'datastore-policy',
  'job-trust',
  'supply-chain',
] as const;
export const REDTEAM_AGENT_ROLES = ['recon', 'hunt', 'verify'] as const;
export const REDTEAM_AGENT_STATES = ['queued', 'running', 'done', 'failed'] as const;
export const REDTEAM_ASSESSMENTS = [
  'confirmed',
  'refuted',
  'needs_evidence',
  'not_applicable',
] as const;
export const REDTEAM_FINDING_CONFIDENCES = ['confirmed', 'likely'] as const;
export const REDTEAM_ARTIFACT_STATUSES = ['open', 'done'] as const;
export const REDTEAM_EVIDENCE_KINDS = ['probe', 'source', 'agent', 'manual'] as const;

export const REDTEAM_CHECK_CLASS_WEIGHTS: Readonly<Record<RedteamCheckClass, number>> = {
  authn: 48,
  'authz-function': 50,
  'authz-object': 52,
  'mass-assignment': 42,
  sqli: 46,
  xss: 38,
  cmdi: 48,
  ssti: 44,
  'path-traversal': 44,
  ssrf: 46,
  'open-redirect': 30,
  xxe: 42,
  upload: 42,
  'auth-flow': 44,
  session: 44,
  'rate-limit': 28,
  'webhook-auth': 44,
  'business-logic': 40,
  graphql: 42,
  llm: 46,
  exposure: 34,
  transport: 30,
  'known-vulns': 32,
  'service-auth': 44,
  'ipc-authz': 46,
  parser: 40,
  'deep-link': 34,
  'update-integrity': 42,
  'webview-config': 40,
  privilege: 48,
  availability: 30,
  'secrets-at-rest': 42,
  'datastore-policy': 50,
  'job-trust': 42,
  'supply-chain': 34,
};

export type RedteamMode = (typeof REDTEAM_MODES)[number];
export type RedteamEnvironment = (typeof REDTEAM_ENVIRONMENTS)[number];
export type RedteamExecutionMode = (typeof REDTEAM_EXECUTION_MODES)[number];
export type RedteamStage = (typeof REDTEAM_STAGES)[number];
export type RedteamCheckStatus = (typeof REDTEAM_CHECK_STATUSES)[number];
export type RedteamReviewStatus = (typeof REDTEAM_REVIEW_STATUSES)[number];
export type RedteamSurfaceKind = (typeof REDTEAM_SURFACE_KINDS)[number];
export type RedteamReach = (typeof REDTEAM_REACH)[number];
export type RedteamInputLocation = (typeof REDTEAM_INPUT_LOCATIONS)[number];
export type RedteamHttpMethod = (typeof REDTEAM_HTTP_METHODS)[number];
export type RedteamCheckClass = (typeof REDTEAM_CHECK_CLASSES)[number];
export type RedteamAgentRole = (typeof REDTEAM_AGENT_ROLES)[number];
export type RedteamAgentState = (typeof REDTEAM_AGENT_STATES)[number];
export type RedteamAssessment = (typeof REDTEAM_ASSESSMENTS)[number];
export type RedteamFindingConfidence = (typeof REDTEAM_FINDING_CONFIDENCES)[number];
export type RedteamArtifactStatus = (typeof REDTEAM_ARTIFACT_STATUSES)[number];
export type RedteamEvidenceKind = (typeof REDTEAM_EVIDENCE_KINDS)[number];

function text(max: number) {
  return z
    .string()
    .max(max)
    .refine((value) => value.isWellFormed() && !value.includes('\0'), {
      message: 'text must be well formed and contain no NUL character',
    });
}

function nonblankText(max: number) {
  return text(max)
    .min(1)
    .refine((value) => value.trim().length > 0, {
      message: 'text must contain a non-whitespace character',
    });
}

export const redteamScopeInputSchema = z.strictObject({
  pattern: text(512).min(1),
  exclude: z.boolean().default(false),
  note: text(1000).optional(),
});
export type RedteamScopeInput = z.output<typeof redteamScopeInputSchema>;

export const redteamSurfaceParamSchema = z.strictObject({
  name: nonblankText(200),
  in: z.enum(REDTEAM_INPUT_LOCATIONS),
  tags: z.array(text(80)).max(12).default([]),
});
export type RedteamSurfaceParam = z.output<typeof redteamSurfaceParamSchema>;

export const redteamSurfaceInputSchema = z.strictObject({
  kind: z.enum(REDTEAM_SURFACE_KINDS),
  location: nonblankText(2000),
  method: z.enum(REDTEAM_HTTP_METHODS).optional(),
  reach: z.enum(REDTEAM_REACH).default('unknown'),
  params: z.array(redteamSurfaceParamSchema).max(100).default([]),
  tags: z.array(text(100)).max(40).default([]),
  note: text(4000).optional(),
  source: nonblankText(500).default('manual'),
  source_path: text(1000).optional(),
  source_line: z.int().min(1).max(10_000_000).optional(),
});
export type RedteamSurfaceInput = z.output<typeof redteamSurfaceInputSchema>;

export const redteamOffensiveStepSchema = z.strictObject({
  method: z.enum(REDTEAM_HTTP_METHODS),
  path: text(2000).min(1),
  body_template: text(65_536).optional(),
  content_type: z.enum(REDTEAM_OFFENSIVE_CONTENT_TYPES).optional(),
});
export type RedteamOffensiveStep = z.output<typeof redteamOffensiveStepSchema>;

const offensiveFields = {
  action: z.enum(REDTEAM_OFFENSIVE_ACTIONS),
  surface_id: z.guid().optional(),
  steps: z.array(redteamOffensiveStepSchema).max(8).optional(),
  attempts: z.int().min(1).max(100).optional(),
  principal_ids: z.array(z.guid()).max(20).optional(),
  body_template: text(65_536).optional(),
  content_type: z.enum(REDTEAM_OFFENSIVE_CONTENT_TYPES).optional(),
  command: z.enum(REDTEAM_OFFENSIVE_BUILD_COMMANDS).optional(),
};
type OffensiveFields = z.output<z.ZodObject<typeof offensiveFields>>;

function validateOffensive(input: OffensiveFields, context: z.RefinementCtx): void {
  const refuse = (message: string): void => {
    context.addIssue({ code: 'custom', message });
  };
  if (input.action === 'repository_build') {
    if (
      input.surface_id !== undefined ||
      input.steps !== undefined ||
      input.attempts !== undefined ||
      input.principal_ids !== undefined ||
      input.body_template !== undefined ||
      input.content_type !== undefined
    )
      refuse('A repository build does not take a surface, steps, principals or request body.');
    if (input.command === undefined) refuse('Choose an allowlisted repository build command.');
    return;
  }
  if (input.surface_id === undefined) refuse('An offensive request needs a surface.');
  if (input.command !== undefined) refuse('Only a repository build takes a command.');
  if (input.action === 'exploit_chain') {
    if (input.steps === undefined || input.steps.length === 0)
      refuse('An exploit chain needs at least one step.');
    if (
      input.attempts !== undefined ||
      input.body_template !== undefined ||
      input.content_type !== undefined
    )
      refuse('Exploit chain request bodies belong to individual steps.');
    return;
  }
  if (input.steps !== undefined) refuse('Only an exploit chain takes steps.');
  if (input.principal_ids === undefined || input.principal_ids.length === 0) {
    refuse('Brute-force and credential-stuffing actions need sealed principals.');
    return;
  }
  if (new Set(input.principal_ids).size !== input.principal_ids.length)
    refuse('A principal may be selected only once.');
  if (
    input.action === 'credential_stuffing' &&
    input.attempts !== undefined &&
    input.attempts !== 1
  )
    refuse('Credential stuffing selects each principal once.');
}

export const redteamOffensiveDraftSchema = z.strictObject(offensiveFields);
export type RedteamOffensiveDraft = z.output<typeof redteamOffensiveDraftSchema>;

export const redteamOffensiveInputSchema = z
  .strictObject({
    ...offensiveFields,
    workflow_id: z.guid(),
    acknowledged: z.literal(true),
  })
  .superRefine(validateOffensive);
export type RedteamOffensiveInput = z.output<typeof redteamOffensiveInputSchema>;
export interface RedteamSurface extends RedteamSurfaceInput {
  readonly id: string;
  readonly origin?: 'deterministic' | 'manual' | 'agent';
  readonly review_status?: RedteamReviewStatus;
}

export const redteamFindingInputSchema = z.strictObject({
  title: nonblankText(500),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'info']),
  confidence: z.enum(REDTEAM_FINDING_CONFIDENCES).default('likely'),
  reproduction: nonblankText(10_000),
  impact: nonblankText(10_000),
  remediation: nonblankText(10_000),
});
export type RedteamFindingInput = z.output<typeof redteamFindingInputSchema>;

export const redteamAgentOutputSchema = z.strictObject({
  assessment: z.enum(REDTEAM_ASSESSMENTS),
  summary: text(4000).min(1),
  note: text(10_000).min(1),
  finding: redteamFindingInputSchema.optional(),
  new_surfaces: z.array(redteamSurfaceInputSchema).max(50).default([]),
  offensive_actions: z.array(redteamOffensiveDraftSchema).max(20).default([]),
});
export type RedteamAgentOutput = z.output<typeof redteamAgentOutputSchema>;

export interface RedteamCheckPlan {
  readonly surfaceId: string;
  readonly checkClass: RedteamCheckClass;
  readonly riskScore: number;
  readonly priority: 'critical' | 'high' | 'medium' | 'low';
  readonly rationale: string;
  readonly requiredPrincipals: 'none' | 'one' | 'two' | 'roles';
  readonly autoProbe: 'http' | 'tls' | 'none';
  readonly status: 'todo' | 'na';
  readonly note?: string;
}

export interface RedteamPlanOptions {
  readonly forbiddenClasses?: readonly string[];
  readonly forbiddenMethods?: readonly string[];
}

const MUTATING_METHODS = new Set<string>(['POST', 'PUT', 'PATCH', 'DELETE']);
const TEXT_PARAM =
  /(?:^|[_-])(?:text|query|search|message|body|note|comment|title|name)(?:$|[_-])/i;
const OBJECT_PARAM =
  /(?:^|[_-])(?:id|uuid|object|user|account|tenant|org|organization|invoice|order|document|file)(?:$|[_-])/i;
const URL_PARAM =
  /(?:url|uri|webhook|callback|redirect|target|avatar|import|download|feed|host|domain|endpoint)/i;
const CMD_PARAM = /(?:cmd|command|exec|shell|argument|arg)/i;
const TEMPLATE_PARAM = /(?:template|render|markdown|document|email|preset)/i;
const XML_PARAM = /(?:xml|soap|svg|office|feed)/i;
const UPLOAD_PARAM = /(?:upload|file|archive|image|attachment|multipart)/i;

function add(classes: Set<RedteamCheckClass>, ...items: RedteamCheckClass[]): void {
  for (const item of items) classes.add(item);
}

function classesForSurface(surface: RedteamSurface): Set<RedteamCheckClass> {
  const classes = new Set<RedteamCheckClass>();
  const method = surface.method ?? 'GET';
  const mutating = MUTATING_METHODS.has(method);
  const signals = [
    surface.location,
    surface.note ?? '',
    ...surface.tags,
    ...surface.params.flatMap((param) => [param.name, ...param.tags]),
  ].join(' ');
  const has = (pattern: RegExp): boolean => pattern.test(signals);
  switch (surface.kind) {
    case 'route': {
      add(classes, 'authn', 'exposure');
      if (
        surface.reach === 'user' ||
        surface.reach === 'admin' ||
        has(/auth|admin|role|privileged/)
      )
        add(classes, 'authz-function');
      if (
        surface.params.some((param) => param.in === 'path' || OBJECT_PARAM.test(param.name)) ||
        has(/tenant|object|idor|bola/)
      )
        add(classes, 'authz-object');
      if (mutating) add(classes, 'mass-assignment');
      if (has(/money|payment|checkout|purchase|balance/)) add(classes, 'business-logic');
      if (surface.reach === 'anyone' || surface.reach === 'user') add(classes, 'rate-limit');
      if (surface.reach !== 'anyone' || has(/login|logout|session|oauth|reset|invite/))
        add(classes, 'session');
      if (has(/login|logout|register|reset|verification|invite|oauth/)) add(classes, 'auth-flow');
      if (has(/webhook|callback|signature/)) add(classes, 'webhook-auth');
      if (has(/graphql/)) add(classes, 'graphql');
      if (has(/llm|agent|mcp|prompt|tool/)) add(classes, 'llm');
      for (const param of surface.params) {
        const name = `${param.name} ${param.tags.join(' ')}`;
        if (param.in === 'path' || /file|path|archive/.test(name)) add(classes, 'path-traversal');
        if (param.in !== 'arg' && param.in !== 'file') add(classes, 'sqli', 'xss');
        if (CMD_PARAM.test(name)) add(classes, 'cmdi');
        if (TEMPLATE_PARAM.test(name) || TEXT_PARAM.test(name)) add(classes, 'ssti');
        if (URL_PARAM.test(name)) add(classes, 'ssrf', 'open-redirect');
        if (XML_PARAM.test(name)) add(classes, 'xxe');
        if (UPLOAD_PARAM.test(name) || param.in === 'multipart' || param.in === 'file')
          add(classes, 'upload');
      }
      break;
    }
    case 'service':
      add(classes, 'service-auth', 'known-vulns', 'exposure', 'transport');
      break;
    case 'datastore':
      add(classes, 'datastore-policy', 'authz-object', 'secrets-at-rest');
      break;
    case 'dependency':
      add(classes, 'supply-chain', 'known-vulns', 'secrets-at-rest');
      break;
    case 'ai_tool':
      add(classes, 'llm', 'authn', 'authz-function', 'job-trust', 'secrets-at-rest');
      break;
    case 'update':
      add(classes, 'update-integrity', 'supply-chain', 'ssrf');
      break;
    case 'ipc':
      add(classes, 'ipc-authz', 'authn', 'parser', 'cmdi');
      break;
    case 'cli':
    case 'file':
      add(classes, 'parser', 'path-traversal', 'cmdi', 'secrets-at-rest');
      break;
    case 'flow':
      add(classes, 'business-logic', 'auth-flow', 'session', 'authz-object', 'rate-limit');
      break;
    case 'webview':
      add(classes, 'webview-config', 'deep-link', 'xss');
      break;
    case 'config':
      add(classes, 'secrets-at-rest', 'exposure', 'session');
      break;
    case 'scheme':
      add(classes, 'deep-link', 'ssrf', 'parser');
      break;
  }
  if (has(/privileged|root|setuid/)) add(classes, 'privilege');
  if (has(/availability|crash|memory|dos|load/)) add(classes, 'availability');
  return classes;
}

function requiredPrincipals(checkClass: RedteamCheckClass): RedteamCheckPlan['requiredPrincipals'] {
  if (checkClass === 'authz-object' || checkClass === 'datastore-policy') return 'two';
  if (checkClass === 'authz-function' || checkClass === 'ipc-authz') return 'roles';
  if (
    checkClass === 'authn' ||
    checkClass === 'session' ||
    checkClass === 'auth-flow' ||
    checkClass === 'mass-assignment'
  )
    return 'one';
  return 'none';
}

function autoProbe(
  surface: RedteamSurface,
  checkClass: RedteamCheckClass
): RedteamCheckPlan['autoProbe'] {
  if (surface.kind === 'service' && checkClass === 'transport') return 'tls';
  if (surface.kind !== 'route' && surface.kind !== 'service') return 'none';
  if (
    checkClass === 'authn' ||
    checkClass === 'authz-function' ||
    checkClass === 'authz-object' ||
    checkClass === 'exposure' ||
    checkClass === 'ssti' ||
    checkClass === 'open-redirect'
  )
    return 'http';
  return 'none';
}

function priorityFor(score: number): RedteamCheckPlan['priority'] {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 35) return 'medium';
  return 'low';
}

/** Derives an idempotent, risk-ordered check plan from the accepted surface map. */
export function deriveRedteamPlan(
  surfaces: readonly RedteamSurface[],
  options: RedteamPlanOptions = {}
): RedteamCheckPlan[] {
  const forbiddenClasses = new Set(options.forbiddenClasses ?? []);
  const forbiddenMethods = new Set(
    (options.forbiddenMethods ?? []).map((method) => method.toUpperCase())
  );
  const plans: RedteamCheckPlan[] = [];
  for (const surface of surfaces) {
    if (surface.review_status === 'pending' || surface.review_status === 'rejected') continue;
    const classes = classesForSurface(surface);
    for (const checkClass of classes) {
      const method = surface.method ?? 'GET';
      const forbidden = forbiddenClasses.has(checkClass) || forbiddenMethods.has(method);
      const reachBonus =
        surface.reach === 'anyone'
          ? 16
          : surface.reach === 'user'
            ? 10
            : surface.reach === 'admin'
              ? 6
              : 0;
      const tagBonus = surface.tags.some((tag) =>
        /privileged|tenant|verify-jwt-false|money/.test(tag)
      )
        ? 8
        : 0;
      const score = Math.min(
        100,
        REDTEAM_CHECK_CLASS_WEIGHTS[checkClass] +
          reachBonus +
          tagBonus +
          (MUTATING_METHODS.has(method) ? 4 : 0)
      );
      plans.push({
        surfaceId: surface.id,
        checkClass,
        riskScore: score,
        priority: priorityFor(score),
        rationale: `${checkClass}: ${surface.kind} ${surface.reach}${surface.method ? ` ${surface.method}` : ''}`,
        requiredPrincipals: requiredPrincipals(checkClass),
        autoProbe: autoProbe(surface, checkClass),
        status: forbidden ? 'na' : 'todo',
        ...(forbidden ? { note: 'Excluded by the engagement rules.' } : {}),
      });
    }
  }
  return plans.sort(
    (left, right) =>
      right.riskScore - left.riskScore ||
      left.surfaceId.localeCompare(right.surfaceId) ||
      left.checkClass.localeCompare(right.checkClass)
  );
}

export interface RedteamTarget {
  readonly url?: string;
  readonly host?: string;
  readonly port?: number;
  readonly path?: string;
  readonly protocol?: 'http:' | 'https:' | undefined;
}

export interface ParsedRedteamScope {
  readonly raw: string;
  readonly kind:
    'host' | 'host_port' | 'port_range' | 'cidr' | 'path_prefix' | 'glob' | 'url' | 'local';
  readonly protocol?: 'http:' | 'https:' | undefined;
  readonly host?: string | undefined;
  readonly ports?:
    | { readonly any: true }
    | { readonly values: readonly number[] }
    | { readonly range: readonly [number, number] }
    | undefined;
  readonly cidr?:
    { readonly address: Uint8Array; readonly family: 4 | 6; readonly prefix: number } | undefined;
  readonly path?: string | undefined;
  readonly localPath?: string | undefined;
}

export class RedteamScopeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RedteamScopeError';
  }
}

interface IpAddress {
  readonly family: 4 | 6;
  readonly bytes: Uint8Array;
}

function parseIpv4(raw: string): IpAddress | null {
  const parts = raw.split('.');
  if (parts.length !== 4) return null;
  const bytes = new Uint8Array(4);
  for (let index = 0; index < 4; index += 1) {
    const part = parts[index];
    if (part === undefined || !/^\d{1,3}$/.test(part)) return null;
    const value = Number(part);
    if (value > 255 || (part.length > 1 && part.startsWith('0'))) return null;
    bytes[index] = value;
  }
  return { family: 4, bytes };
}

function parseIpv6(raw: string): IpAddress | null {
  if (raw.includes('%') || raw.split('::').length > 2) return null;
  const halves = raw.split('::');
  const left = halves[0] === '' ? [] : halves[0]!.split(':');
  const right = halves.length === 1 || halves[1] === '' ? [] : halves[1]!.split(':');
  const expand = (parts: readonly string[], allowIpv4: boolean): number[] | null => {
    const result: number[] = [];
    for (let index = 0; index < parts.length; index += 1) {
      const part = parts[index];
      if (part === undefined || part === '') return null;
      if (part.includes('.')) {
        if (!allowIpv4 || index !== parts.length - 1) return null;
        const ipv4 = parseIpv4(part);
        if (ipv4 === null) return null;
        result.push(
          ((ipv4.bytes[0] ?? 0) << 8) | (ipv4.bytes[1] ?? 0),
          ((ipv4.bytes[2] ?? 0) << 8) | (ipv4.bytes[3] ?? 0)
        );
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
        result.push(Number.parseInt(part, 16));
      }
    }
    return result;
  };
  const leftParts = expand(left, halves.length === 1);
  const rightParts = expand(right, halves.length === 2);
  if (leftParts === null || rightParts === null) return null;
  const missing = halves.length === 2 ? 8 - leftParts.length - rightParts.length : 0;
  if (
    missing < 0 ||
    (halves.length === 2 && missing === 0) ||
    (halves.length === 1 && leftParts.length !== 8)
  )
    return null;
  const groups = [...leftParts, ...new Array<number>(missing).fill(0), ...rightParts];
  if (groups.length !== 8) return null;
  const bytes = new Uint8Array(16);
  for (let index = 0; index < 8; index += 1) {
    const group = groups[index];
    if (group === undefined) return null;
    bytes[index * 2] = group >> 8;
    bytes[index * 2 + 1] = group & 255;
  }
  return { family: 6, bytes };
}

function parseIp(raw: string): IpAddress | null {
  const bare = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw;
  return parseIpv4(bare) ?? parseIpv6(bare);
}

function normalizeHost(raw: string): string {
  const lower = raw.toLowerCase().replace(/\.$/, '');
  return lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
}

function validHostname(raw: string): boolean {
  if (
    raw.length === 0 ||
    raw.length > 253 ||
    raw.includes('@') ||
    raw.includes('[') ||
    raw.includes(']') ||
    /\s/.test(raw)
  )
    return false;
  if (parseIp(raw) !== null) return true;
  const bare = raw.startsWith('*.') ? raw.slice(2) : raw;
  if (bare.length === 0) return false;
  return bare.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

function parsePorts(raw: string | undefined): ParsedRedteamScope['ports'] {
  if (raw === undefined) return { values: [80, 443] };
  if (raw === '') throw new RedteamScopeError('invalid empty port');
  if (raw === '*') return { any: true };
  const range = /^(\d{1,5})-(\d{1,5})$/.exec(raw);
  if (range !== null) {
    const first = Number(range[1]);
    const last = Number(range[2]);
    if (first < 1 || last > 65_535 || first > last)
      throw new RedteamScopeError('invalid port range');
    return { range: [first, last] };
  }
  if (!/^\d{1,5}$/.test(raw)) throw new RedteamScopeError('invalid port');
  const port = Number(raw);
  if (port < 1 || port > 65_535) throw new RedteamScopeError('invalid port');
  return { values: [port] };
}

function normalizeRulePath(raw: string | undefined): string | undefined {
  if (raw === undefined || raw === '' || raw === '/') return undefined;
  if (!raw.startsWith('/') || raw.includes('?') || raw.includes('#') || raw.includes('\0'))
    throw new RedteamScopeError('scope path must be an absolute path without query or fragment');
  return raw;
}

/** Parses one include or exclude scope pattern. Invalid patterns never become implicit allows. */
export function parseRedteamScope(pattern: string): ParsedRedteamScope {
  const raw = pattern.trim();
  if (raw.length === 0 || raw.length > 512 || !raw.isWellFormed() || raw.includes('\0'))
    throw new RedteamScopeError('scope pattern is empty or invalid');
  if (/^local(?:\s|:|$)/i.test(raw)) {
    const match = /^local(?:\s+|:\s*)(.*)$/i.exec(raw);
    const localPath = match?.[1]?.trim() ?? '';
    if (!localPath.startsWith('/') || localPath.includes('\0'))
      throw new RedteamScopeError('local scope requires an absolute path');
    return { raw, kind: 'local', localPath };
  }
  if (/^https?:\/\//i.test(raw)) {
    let url: URL;
    try {
      url = new URL(raw);
    } catch {
      throw new RedteamScopeError('invalid scope URL');
    }
    if (
      (url.protocol !== 'http:' && url.protocol !== 'https:') ||
      url.username !== '' ||
      url.password !== '' ||
      url.search !== '' ||
      url.hash !== ''
    )
      throw new RedteamScopeError(
        'scope URL must use HTTP or HTTPS without credentials, query or fragment'
      );
    const host = normalizeHost(url.hostname);
    if (!validHostname(host)) throw new RedteamScopeError('invalid scope host');
    const port = url.port === '' ? (url.protocol === 'https:' ? 443 : 80) : Number(url.port);
    return {
      raw,
      kind: 'url',
      protocol: url.protocol,
      host,
      ports: { values: [port] },
      path: normalizeRulePath(url.pathname),
    };
  }
  const slash = raw.indexOf('/');
  if (slash >= 0 && !raw.startsWith('[')) {
    const address = raw.slice(0, slash);
    const rest = raw.slice(slash + 1);
    const colon = rest.indexOf(':');
    const prefixText = colon >= 0 ? rest.slice(0, colon) : rest;
    const portText = colon >= 0 ? rest.slice(colon + 1) : undefined;
    const ip = parseIp(address);
    const prefix = Number(prefixText);
    if (
      ip !== null &&
      /^\d{1,3}$/.test(prefixText) &&
      prefix >= 0 &&
      prefix <= (ip.family === 4 ? 32 : 128) &&
      (portText === undefined || portText === '*' || /^\d/.test(portText))
    ) {
      return {
        raw,
        kind: 'cidr',
        cidr: { address: ip.bytes, family: ip.family, prefix },
        ports: parsePorts(portText),
      };
    }
  }
  let hostPort = raw;
  let path: string | undefined;
  if (!raw.startsWith('[')) {
    const pathStart = raw.indexOf('/');
    if (pathStart >= 0) {
      hostPort = raw.slice(0, pathStart);
      path = normalizeRulePath(raw.slice(pathStart));
    }
  } else {
    const close = raw.indexOf(']');
    if (close >= 0) {
      const afterBracket = raw.slice(close + 1);
      const pathStart = afterBracket.indexOf('/');
      if (pathStart >= 0) {
        hostPort = raw.slice(0, close + 1 + pathStart);
        path = normalizeRulePath(raw.slice(close + 1 + pathStart));
      }
    }
  }
  let host = hostPort;
  let portText: string | undefined;
  if (hostPort.startsWith('[')) {
    const match = /^\[([^\]]+)\](?::(.*))?$/.exec(hostPort);
    if (match === null) throw new RedteamScopeError('invalid bracketed host');
    host = match[1] ?? '';
    portText = match[2];
  } else {
    const colon = hostPort.lastIndexOf(':');
    if (colon >= 0 && hostPort.indexOf(':') === colon) {
      host = hostPort.slice(0, colon);
      portText = hostPort.slice(colon + 1);
    } else if (colon >= 0 && parseIp(hostPort) === null) {
      throw new RedteamScopeError('IPv6 hosts with ports must use brackets');
    }
  }
  host = normalizeHost(host);
  if (!validHostname(host)) throw new RedteamScopeError('invalid scope host');
  const ports = parsePorts(portText);
  const kind =
    path !== undefined
      ? 'path_prefix'
      : host.includes('*')
        ? 'glob'
        : ports && 'range' in ports
          ? 'port_range'
          : hostPort.includes(':')
            ? 'host_port'
            : 'host';
  return { raw, kind, host, ports, path };
}

function ipInCidr(ip: IpAddress, cidr: NonNullable<ParsedRedteamScope['cidr']>): boolean {
  if (ip.family !== cidr.family || ip.bytes.length !== cidr.address.length) return false;
  let remaining = cidr.prefix;
  for (let index = 0; index < ip.bytes.length; index += 1) {
    const mask = remaining >= 8 ? 255 : remaining <= 0 ? 0 : 256 - 2 ** (8 - remaining);
    const left = ip.bytes[index] ?? 0;
    const right = cidr.address[index] ?? 0;
    if ((left & mask) !== (right & mask)) return false;
    remaining -= 8;
    if (remaining <= 0) return true;
  }
  return true;
}

function ipEquals(left: IpAddress, right: IpAddress): boolean {
  return (
    left.family === right.family &&
    left.bytes.length === right.bytes.length &&
    left.bytes.every((byte, index) => byte === right.bytes[index])
  );
}

function hostMatches(rule: ParsedRedteamScope, host: string): boolean {
  const normalized = normalizeHost(host);
  if (rule.cidr !== undefined) {
    const ip = parseIp(normalized);
    return ip !== null && ipInCidr(ip, rule.cidr);
  }
  const expected = rule.host ?? '';
  const expectedIp = parseIp(expected);
  const targetIp = parseIp(normalized);
  if (expectedIp !== null || targetIp !== null)
    return expectedIp !== null && targetIp !== null && ipEquals(expectedIp, targetIp);
  if (expected.startsWith('*.')) {
    const suffix = expected.slice(1);
    return normalized.endsWith(suffix) && normalized.length > suffix.length;
  }
  return normalized === expected;
}

function portMatches(rule: ParsedRedteamScope, port: number): boolean {
  if (!Number.isInteger(port) || port < 1 || port > 65_535) return false;
  if (rule.ports === undefined || 'any' in rule.ports) return true;
  if ('values' in rule.ports) return rule.ports.values.includes(port);
  return port >= rule.ports.range[0] && port <= rule.ports.range[1];
}

function decodePath(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

function normalizeDotSegments(raw: string): string {
  const leading = raw.startsWith('/');
  const trailing = raw.endsWith('/');
  const output: string[] = [];
  for (const segment of raw.replaceAll('\\', '/').split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') output.pop();
    else output.push(segment);
  }
  return (
    `${leading ? '/' : ''}${output.join('/')}${trailing && output.length > 0 ? '/' : ''}` || '/'
  );
}

function pathVariants(raw: string): readonly string[] | null {
  const initial = raw.startsWith('/') ? raw : `/${raw}`;
  const variants = new Set<string>();
  let current = initial;
  for (let index = 0; index < 8; index += 1) {
    // A malformed or deeply nested encoding cannot be proven to stay inside the
    // authorized path. Return null so path-scoped includes refuse and excludes win.
    if (/%(?![0-9a-fA-F]{2})/.test(current)) return null;
    variants.add(current);
    variants.add(normalizeDotSegments(current));
    variants.add(current.replaceAll('\\', '/').replace(/\/{2,}/g, '/'));
    const decoded = decodePath(current);
    if (decoded === null) return null;
    if (decoded === current) return [...variants].slice(0, 64);
    current = decoded;
  }
  return null;
}

function pathGlobMatches(pattern: string, value: string): boolean {
  let patternIndex = 0;
  let valueIndex = 0;
  let starIndex = -1;
  let starValueIndex = 0;
  while (valueIndex < value.length) {
    if (patternIndex < pattern.length && pattern[patternIndex] === '*') {
      starIndex = patternIndex;
      patternIndex += 1;
      starValueIndex = valueIndex;
    } else if (patternIndex < pattern.length && pattern[patternIndex] === value[valueIndex]) {
      patternIndex += 1;
      valueIndex += 1;
    } else if (starIndex >= 0) {
      patternIndex = starIndex + 1;
      valueIndex = ++starValueIndex;
    } else {
      return false;
    }
  }
  while (patternIndex < pattern.length && pattern[patternIndex] === '*') patternIndex += 1;
  return patternIndex === pattern.length;
}

function pathMatches(rule: ParsedRedteamScope, targetPath: string, exclude: boolean): boolean {
  if (rule.path === undefined) return true;
  // Normalize both sides. An encoded exclude such as /api/%2e%2e/admin must still
  // exclude the normalized /admin target, while an include cannot be escaped by a
  // different encoding of the same path.
  const targetVariants = pathVariants(targetPath);
  const ruleVariants = pathVariants(rule.path);
  if (targetVariants === null || ruleVariants === null) return exclude;
  const matches = (target: string, pattern: string): boolean => pathGlobMatches(pattern, target);
  return exclude
    ? targetVariants.some((target) => ruleVariants.some((pattern) => matches(target, pattern)))
    : targetVariants.every((target) => ruleVariants.some((pattern) => matches(target, pattern)));
}

function targetOf(target: RedteamTarget | string): {
  host: string;
  port: number;
  path: string;
  protocol?: 'http:' | 'https:' | undefined;
} | null {
  if (typeof target !== 'string' && target.url === undefined) {
    if (target.host === undefined || target.port === undefined) return null;
    return {
      host: normalizeHost(target.host),
      port: target.port,
      path: target.path ?? '/',
      protocol: target.protocol,
    };
  }
  const raw = typeof target === 'string' ? target : target.url;
  if (raw === undefined) return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  if (url.username !== '' || url.password !== '' || url.hash !== '') return null;
  return {
    host: normalizeHost(url.hostname),
    port: url.port === '' ? (url.protocol === 'https:' ? 443 : 80) : Number(url.port),
    // Scope rules deliberately have no query component. A query is input data, not a new path.
    path: url.pathname,
    protocol: url.protocol,
  };
}

function ruleMatches(
  rule: ParsedRedteamScope,
  target: NonNullable<ReturnType<typeof targetOf>>,
  exclude: boolean
): boolean {
  if (rule.kind === 'local' || (rule.host === undefined && rule.cidr === undefined)) return false;
  if (!hostMatches(rule, target.host) || !portMatches(rule, target.port)) return false;
  if (rule.protocol !== undefined && rule.protocol !== target.protocol) return false;
  return pathMatches(rule, target.path, exclude);
}

/** Checks a concrete target against every include and exclude. Excludes always win. */
export function redteamScopeAllows(
  rules: readonly Pick<RedteamScopeInput, 'pattern' | 'exclude'>[],
  target: RedteamTarget | string
): {
  allowed: boolean;
  reason: 'allowed' | 'outside_scope' | 'excluded' | 'invalid_target' | 'invalid_scope';
} {
  const parsedTarget = targetOf(target);
  if (parsedTarget === null) return { allowed: false, reason: 'invalid_target' };
  // A malformed stored rule must fail closed. Silently ignoring an invalid exclude could
  // otherwise turn a typo into an allow for an otherwise included target.
  const parsedRules: { rule: ParsedRedteamScope; exclude: boolean }[] = [];
  for (const input of rules) {
    try {
      parsedRules.push({ rule: parseRedteamScope(input.pattern), exclude: input.exclude });
    } catch {
      return { allowed: false, reason: 'invalid_scope' };
    }
  }
  let included = false;
  for (const { rule, exclude } of parsedRules) {
    if (!ruleMatches(rule, parsedTarget, exclude)) continue;
    if (exclude) return { allowed: false, reason: 'excluded' };
    included = true;
  }
  return included
    ? { allowed: true, reason: 'allowed' }
    : { allowed: false, reason: 'outside_scope' };
}

export function redteamScopeAllowsUrl(
  rules: readonly Pick<RedteamScopeInput, 'pattern' | 'exclude'>[],
  rawUrl: string
): boolean {
  return redteamScopeAllows(rules, rawUrl).allowed;
}

function stripReportControls(value: string): string {
  let output = '';
  for (const character of value) {
    const code = character.codePointAt(0) ?? 0;
    output +=
      code <= 8 || code === 11 || code === 12 || (code >= 14 && code <= 31) || code === 127
        ? ' '
        : character;
  }
  return output;
}

function redactKeyBlocks(value: string): string {
  const begin = '-----BEGIN ';
  const end = '-----END ';
  let output = '';
  let cursor = 0;
  while (cursor < value.length) {
    const start = value.indexOf(begin, cursor);
    if (start < 0) return output + value.slice(cursor);
    output += value.slice(cursor, start);
    const endStart = value.indexOf(end, start + begin.length);
    const endLabel = endStart < 0 ? -1 : value.indexOf('-----', endStart + end.length);
    if (endLabel < 0) return output + '[redacted key]';
    output += '[redacted key]';
    cursor = endLabel + 5;
  }
  return output;
}

function reportValue(value: string | null | undefined, max: number): string {
  if (value === null || value === undefined) return '';
  const cleaned = redactKeyBlocks(stripReportControls(value))
    .replace(/\r\n?/g, '\n')
    .replace(/\b(?:Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]+/gi, '[redacted]')
    .replace(/\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,})\b/g, '[redacted]')
    .replace(
      /(\b(?:authorization|proxy-authorization|cookie|set-cookie|password|passwd|pwd|passphrase|secret|client_secret|api[_-]?key|access_token|refresh_token|token)\b["']?[ \t]*[:=][ \t]*)(?:"[^"]*"|'[^']*'|[^\s,;}]+)/gi,
      '$1[redacted]'
    )
    .replace(
      /([?&](?:code|token|key|api_key|apikey|secret|sig|signature|access_token|authorization|auth|password|pwd)=)[^\s&"'`<>]+/gi,
      '$1[redacted]'
    )
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^/\s@]*@/gi, '$1[redacted]@');
  return cleaned.length > max ? `${cleaned.slice(0, max)}...` : cleaned;
}

function reportText(value: string | null | undefined, max = 4000): string {
  return reportValue(value, max)
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/[\\`*_{}[\]()!#|]/g, '\\$&');
}

// A fence longer than every input backtick run keeps headings and raw HTML inert while
// preserving command boundaries, indentation and any original fenced snippets verbatim.
function reportBlock(value: string | null | undefined, max = 4000): string {
  const cleaned = reportValue(value, max);
  if (!cleaned.trim()) return '';
  let longest = 0;
  for (const match of cleaned.matchAll(/`+/g)) longest = Math.max(longest, match[0].length);
  const fence = '`'.repeat(Math.max(3, longest + 1));
  return `${fence}text\n${cleaned}\n${fence}`;
}

export interface RedteamReportInput {
  readonly name: string;
  readonly mode: RedteamMode;
  readonly environment: RedteamEnvironment;
  readonly generatedAt: Date;
  readonly summary?: string | null;
  readonly scopes: readonly {
    pattern: string;
    exclude: boolean;
    note?: string | null | undefined;
  }[];
  readonly surfaces: readonly Pick<
    RedteamSurface,
    'kind' | 'location' | 'method' | 'reach' | 'note'
  >[];
  readonly checks: readonly {
    checkClass: RedteamCheckClass;
    status: RedteamCheckStatus;
    note?: string | null;
    unblockReason?: string | null;
  }[];
  readonly findings: readonly {
    title: string;
    severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
    confidence: RedteamFindingConfidence;
    reproduction?: string;
    impact?: string;
    remediation?: string;
    reviewStatus?: RedteamReviewStatus;
    rechecked?: boolean;
  }[];
  readonly artifacts: readonly {
    description: string;
    cleanup: string;
    status: RedteamArtifactStatus;
  }[];
  readonly pendingAgents?: number;
}

/** Builds a human-readable report without turning unexecuted checks into passes. */
export function redteamReportMarkdown(input: RedteamReportInput): string {
  const counts = { todo: 0, pass: 0, finding: 0, blocked: 0, na: 0 };
  for (const check of input.checks) counts[check.status] += 1;
  const confirmedFindings = input.findings.filter(
    (finding) =>
      finding.reviewStatus === undefined ||
      finding.reviewStatus === 'accepted' ||
      finding.reviewStatus === 'not_required'
  );
  const draftFindings = input.findings.filter((finding) => !confirmedFindings.includes(finding));
  const renderFinding = (finding: (typeof input.findings)[number], draft = false): string =>
    [
      `### ${reportText(finding.title, 500)}`,
      '',
      `- Severity: ${finding.severity}; confidence: ${finding.confidence}; review: ${finding.reviewStatus ?? 'not_required'}; rechecked: ${finding.rechecked === true ? 'yes' : 'not recorded'}`,
      '',
      reportBlock(finding.reproduction, 10_000),
      '',
      `Impact:\n\n${reportBlock(finding.impact, 10_000)}`,
      '',
      `Remediation:\n\n${reportBlock(finding.remediation, 10_000)}`,
      draft ? '- Draft only: not a confirmed finding.' : '',
      '',
    ].join('\n');
  const lines = [
    `# Red team report: ${reportText(input.name, 200)}`,
    '',
    `- Generated (UTC): ${input.generatedAt.toISOString()}`,
    `- Mode: ${input.mode}; environment: ${input.environment}`,
    `- Scope rules: ${input.scopes.length}`,
    `- Surface rows: ${input.surfaces.length}`,
    `- Agent drafts awaiting review: ${input.pendingAgents ?? 0}`,
    ...(input.summary
      ? ['', `## Execution summary`, '', reportBlock(input.summary, 10_000), '']
      : []),
    '',
    '## Scope and rules',
    '',
    ...(input.scopes.length === 0
      ? ['No scope rules are recorded. No network traffic is authorized.']
      : input.scopes.map(
          (scope) =>
            `- ${scope.exclude ? 'Exclude' : 'Include'} ${reportText(scope.pattern, 512)}${scope.note ? `: ${reportText(scope.note, 1000)}` : ''}`
        )),
    '',
    '## Findings',
    '',
    ...(confirmedFindings.length === 0
      ? ['No confirmed findings are recorded. This is not a claim that the target is secure.']
      : confirmedFindings.map((finding) => renderFinding(finding))),
    ...(draftFindings.length === 0
      ? []
      : [
          '',
          '## Draft findings (not confirmed)',
          '',
          ...draftFindings.map((finding) => renderFinding(finding, true)),
        ]),
    '## Coverage ledger',
    '',
    `- Pass: ${counts.pass}`,
    `- Finding: ${counts.finding}`,
    `- Blocked: ${counts.blocked}`,
    `- Not done: ${counts.todo}`,
    `- Not applicable: ${counts.na}`,
    '',
    '## Not tested or blocked',
    '',
    ...(input.checks.filter((check) => check.status === 'todo' || check.status === 'blocked')
      .length === 0
      ? ['No checks remain in the todo or blocked state.']
      : input.checks
          .filter((check) => check.status === 'todo' || check.status === 'blocked')
          .map(
            (check) =>
              `- ${check.checkClass} (${check.status}): ${reportText(check.unblockReason ?? check.note ?? 'No outcome recorded.', 2000)}`
          )),
    '',
    '## Surface map',
    '',
    ...(input.surfaces.length === 0
      ? ['No surface rows are recorded.']
      : input.surfaces.map(
          (surface) =>
            `- ${surface.kind} ${surface.method ?? ''} ${reportText(surface.location, 2000)} (${surface.reach})${surface.note ? `: ${reportText(surface.note, 1000)}` : ''}`
        )),
    '',
    '## Test artifacts',
    '',
    ...(input.artifacts.length === 0
      ? ['No test artifacts are recorded.']
      : input.artifacts.map(
          (artifact) =>
            `- ${artifact.status === 'done' ? 'Cleaned' : 'Open'}: ${reportText(artifact.description, 2000)}\n\nCleanup:\n\n${reportBlock(artifact.cleanup, 4000)}`
        )),
    '',
    '> Agent output is untrusted draft material. A finding becomes confirmed only after the required human review or deterministic probe evidence. Checks that did not run remain not done or blocked.',
    '',
  ];
  return lines.join('\n');
}
