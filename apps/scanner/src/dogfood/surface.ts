// Deterministic multi-surface static mapper for OpenAPI 3.x / Swagger 2.x,
// bounded JSONL surface imports, and symlink-safe single-fd (O_NOFOLLOW +
// fstatSync + bounded readSync) static repository discovery across HTTP,
// reverse-proxy configs, RLS SQL, CLI, AI/MCP, IDE hooks, CI/CD workflows,
// container ports, update channels, and dependencies.
//
// Strictly static: executes zero repository code and opens zero network sockets.

import { createHash } from 'node:crypto';
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
} from 'node:fs';
import { basename, join, relative, resolve, sep } from 'node:path';
import {
  isDedicatedAgentInstructionPath,
  isIdeHookPath,
  isMcpConfigPath,
  parseJsonc,
  parseSimpleToml,
} from '../agent-guard/index.js';
import {
  blankJsCode,
  extractProxyRules,
  extractRoutes,
  isProxyConfigPath,
  type ExtractedProxyRule,
  type ExtractedRoute,
  type SourceFile,
} from '../auth-parity/index.js';
import {
  isStaticAnalysisRuleContent,
  isStaticAnalysisRulePath,
  isTestOrFixturePath,
} from '../code/classification.js';
import {
  ANY_URI_SCHEME_RE,
  HTTP_SCHEME_RE,
  checkFileInScope,
  checkUrlInScope,
  hasBarePathPrefixScopes,
  hasFileGlobScopes,
  hasNetworkScopes,
  matchNetworkEndpoint,
  matchPathPrefix,
  normalizeHostname,
  normalizeRepoRelativePath,
  normalizeUrlPath,
} from './scope.js';
import {
  DogfoodValidationError,
  type DogfoodEngagement,
  type InputLocation,
  type ReachabilityLevel,
  type ScopeEntry,
  type ScopeRefusal,
  type SurfaceEntry,
  type SurfaceInput,
  type SurfaceKind,
  assertNoSecretLeak,
  isInputLocation,
  isReachabilityLevel,
  isSurfaceKind,
  redactSecretText,
  sanitizeRefusalText,
} from './types.js';

export const MAX_SOURCE_FILE_BYTES = 512 * 1024;
export const MAX_IMPORT_BYTES = 4 * 1024 * 1024;
export const MAX_JSONL_LINES = 5000;
/** Bounds the cross-product of OpenAPI servers and operations before entries are allocated. */
export const MAX_OPENAPI_SURFACES = 5000;
export const MAX_SCAN_FILES = 5000;
export const MAX_SCAN_DEPTH = 16;

const SKIPPED_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  '.semgrep',
  '.opengrep',
  'opengrep-rules',
  'semgrep-rules',
  'rule-cases',
  'node_modules',
  'dist',
  'build',
  'coverage',
  '.panoptes-dogfood',
  '.next',
  '.nuxt',
  'target',
  '__pycache__',
  '.venv',
  'venv',
  'vendor',
  '.turbo',
  '.cache',
  'test',
  'tests',
  '__tests__',
  '__mocks__',
  'e2e',
  'fixtures',
  '__fixtures__',
  'testdata',
  '.storybook',
  '__stories__',
]);

const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

const TENANT_PARAM_RE =
  /(?:^|[_/-])(?:id|uuid|org|org_?id|organization_?id|tenant|tenant_?id|account|account_?id|project|project_?id|workspace|workspace_?id|user|user_?id|member|member_?id|team|team_?id|owner|owner_?id|file_?id|doc_?id|document_?id|order_?id|invoice_?id|customer_?id|key_?id|share_?id)(?:$|[_/-])/i;

// Strict auth-middleware / guard-call matcher applied ONLY to comment- and string-blanked
// middleware/handler code (never bare `\bauth\b`, never comments, never route paths).
const STRICT_AUTH_GUARD_RE =
  /\b(?:requireAuth|requireSession|requireUser|requireAdmin|requireRole|requireRoles|requirePermission|requireScope|verifyJwt|verifyToken|verifySession|authenticate|ensureAuthenticated|isAuthenticated|withAuth|authMiddleware|authGuard|jwtGuard|jwtAuth|bearerAuth|sessionAuth|checkAuth|assertAuth|enforceAuth|protectRoute|getServerSession|getSession|auth\.getUser|passport\.authenticate|login_required)\b/i;

const STRICT_ROLE_GUARD_RE =
  /\b(?:requireAdmin|requireRole|requireRoles|requirePermission|requireSuperAdmin|assertAdmin|isAdmin|adminOnly|adminGuard)\b/i;

const ADMIN_HINT_RE = /(?:^|\/)(?:admin|internal|ops|billing|system|manage|superuser)(?:\/|$)/i;

const MCP_AUTH_HEADER_KEY_RE =
  /^(?:authorization|x-api-key|api-key|x-auth-token|x-access-token|x-bearer-token|cookie)$/i;

export interface SurfaceImportResult {
  readonly surfaces: SurfaceEntry[];
  readonly refusals: ScopeRefusal[];
  readonly stats: {
    readonly scanned: number;
    readonly imported: number;
    readonly refused: number;
    readonly skippedSymlinks: number;
    readonly skippedOversize: number;
    readonly truncated: boolean;
  };
}

export function deterministicSurfaceId(
  kind: SurfaceKind,
  identifier: string,
  filePath?: string
): string {
  const payload = JSON.stringify([kind, identifier, filePath ?? '']);
  const digest = createHash('sha256').update(payload, 'utf8').digest('hex');
  return `surf_${digest.slice(0, 12)}`;
}

function makeRedactedRefusal(
  timestamp: string,
  source: string,
  target: string,
  reason: string
): ScopeRefusal {
  return {
    timestamp,
    source: sanitizeRefusalText(source, 120) || 'unknown',
    target: sanitizeRefusalText(target, 512) || '[REDACTED]',
    reason: sanitizeRefusalText(reason, 512) || 'Outside configured scope',
    count: 1,
  };
}

function assertSurfaceNoSecretLeak(entry: SurfaceEntry, prefix: string): void {
  assertNoSecretLeak(entry.id, `${prefix}.id`);
  assertNoSecretLeak(entry.identifier, `${prefix}.identifier`);
  assertNoSecretLeak(entry.source, `${prefix}.source`);
  assertNoSecretLeak(entry.filePath, `${prefix}.filePath`);
  assertNoSecretLeak(entry.method, `${prefix}.method`);
  assertNoSecretLeak(entry.path, `${prefix}.path`);
  assertNoSecretLeak(entry.host, `${prefix}.host`);
  assertNoSecretLeak(entry.description, `${prefix}.description`);
  for (const tag of entry.tags) {
    assertNoSecretLeak(tag, `${prefix}.tags`);
  }
  for (const input of entry.inputs) {
    assertNoSecretLeak(input.name, `${prefix}.inputs.name`);
    assertNoSecretLeak(input.schemaType, `${prefix}.inputs.schemaType`);
  }
}

/**
 * Symlink-safe, bounded single-descriptor file reader using O_NOFOLLOW + fstatSync
 * + bounded readSync(..., maxBytes + 1) loop to prevent TOCTOU swaps, symlink
 * escapes, and concurrent file-growth OOMs.
 */
export function readRegularFileSafe(
  fullPath: string,
  maxBytes: number = MAX_SOURCE_FILE_BYTES
): { content: string; size: number } {
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  let fd: number | undefined;
  try {
    fd = openSync(fullPath, flags);
    const info = fstatSync(fd);
    if (!info.isFile()) {
      throw new DogfoodValidationError('SYMLINK_REFUSED', `Refused non-regular file: ${fullPath}`);
    }
    if (info.size > maxBytes) {
      throw new DogfoodValidationError(
        'FILE_TOO_LARGE',
        `File exceeds maximum allowed size (${maxBytes} bytes): ${fullPath}`
      );
    }
    const chunkSize = Math.min(65536, maxBytes + 1);
    const scratch = Buffer.allocUnsafe(chunkSize);
    const chunks: Buffer[] = [];
    let total = 0;
    while (total <= maxBytes) {
      const toRead = Math.min(chunkSize, maxBytes + 1 - total);
      const n = readSync(fd, scratch, 0, toRead, null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) {
        throw new DogfoodValidationError(
          'FILE_TOO_LARGE',
          `File exceeds maximum allowed size (${maxBytes} bytes): ${fullPath}`
        );
      }
      chunks.push(Buffer.from(scratch.subarray(0, n)));
    }
    const content = Buffer.concat(chunks, total).toString('utf8');
    return { content, size: total };
  } catch (error) {
    if (error instanceof DogfoodValidationError) throw error;
    const code =
      error instanceof Error && 'code' in error ? String((error as { code?: unknown }).code) : '';
    if (code === 'ELOOP') {
      throw new DogfoodValidationError('SYMLINK_REFUSED', `Refused symlink file: ${fullPath}`);
    }
    throw new DogfoodValidationError(
      'STORAGE_ERROR',
      `Unable to read file safely: ${fullPath}${code ? ` (${code})` : ''}`
    );
  } finally {
    if (fd !== undefined) {
      closeSync(fd);
    }
  }
}

function hasTenantIndicators(
  identifier: string,
  pathStr: string | undefined,
  inputs: readonly SurfaceInput[]
): boolean {
  if (pathStr !== undefined) {
    if (/[:{<][A-Za-z0-9_]+/.test(pathStr)) return true;
    if (TENANT_PARAM_RE.test(pathStr)) return true;
  }
  if (TENANT_PARAM_RE.test(identifier)) return true;
  return inputs.some((input) => input.location === 'path' || TENANT_PARAM_RE.test(input.name));
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function joinUrlPath(basePath: string, opPath: string): string {
  const cleanBase = basePath === '/' ? '' : basePath.replace(/\/+$/, '');
  const cleanOp = opPath.startsWith('/') ? opPath : `/${opPath}`;
  return `${cleanBase}${cleanOp}` || '/';
}

interface ParsedServerOrigin {
  readonly url: string;
  readonly origin?: string;
  readonly protocol?: 'http:' | 'https:';
  readonly host?: string;
  readonly port?: number;
  readonly basePath: string;
  readonly invalidReason?: string;
}

function parseServerOrigin(rawUrl: string): ParsedServerOrigin {
  const trimmed = rawUrl.trim();
  if (HTTP_SCHEME_RE.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      return { url: trimmed, basePath: '/', invalidReason: 'Malformed OpenAPI server URL.' };
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        url: trimmed,
        basePath: '/',
        invalidReason: `Unsupported URL scheme '${parsed.protocol}'.`,
      };
    }
    if (parsed.username !== '' || parsed.password !== '') {
      return {
        url: trimmed,
        basePath: '/',
        invalidReason: 'OpenAPI server URLs must not contain embedded credentials.',
      };
    }
    const normHost = normalizeHostname(parsed.hostname);
    if (normHost === null) {
      return { url: trimmed, basePath: '/', invalidReason: 'Invalid OpenAPI server hostname.' };
    }
    const protocol: 'http:' | 'https:' = parsed.protocol === 'https:' ? 'https:' : 'http:';
    const port =
      parsed.port !== '' ? Number.parseInt(parsed.port, 10) : protocol === 'https:' ? 443 : 80;
    return {
      url: `${protocol}//${parsed.host}${parsed.pathname.replace(/\/+$/, '')}`,
      origin: parsed.origin,
      protocol,
      host: normHost,
      port,
      basePath: parsed.pathname || '/',
    };
  }
  if (ANY_URI_SCHEME_RE.test(trimmed)) {
    const scheme = trimmed.slice(0, trimmed.indexOf(':') + 1).toLowerCase();
    return {
      url: trimmed,
      basePath: '/',
      invalidReason: `Unsupported OpenAPI server URL scheme '${scheme}'.`,
    };
  }
  return { url: trimmed, basePath: trimmed.startsWith('/') ? trimmed : '/' };
}

function resolveOpenApiServersUnbounded(doc: Record<string, unknown>): string[] {
  // OpenAPI 3.x servers
  if (Array.isArray(doc.servers) && doc.servers.length > 0) {
    const urls: string[] = [];
    for (const rawServer of doc.servers) {
      const server = asRecord(rawServer);
      if (!server || typeof server.url !== 'string') continue;
      let resolved = server.url.trim();
      const vars = asRecord(server.variables);
      if (vars) {
        for (const [k, rawVar] of Object.entries(vars)) {
          const varObj = asRecord(rawVar);
          if (varObj && typeof varObj.default === 'string') {
            resolved = resolved.replaceAll(`{${k}}`, varObj.default);
          }
        }
      }
      if (resolved.length > 0) urls.push(resolved);
    }
    return urls;
  }
  // Swagger 2.0 host/basePath/schemes
  if (typeof doc.host === 'string' && doc.host.trim().length > 0) {
    const schemes = Array.isArray(doc.schemes)
      ? doc.schemes.filter((s): s is string => typeof s === 'string')
      : ['https'];
    const lowerSchemes = schemes.map((s) => s.toLowerCase());
    const scheme = lowerSchemes.includes('https') ? 'https' : (lowerSchemes[0] ?? 'https');
    const basePath = typeof doc.basePath === 'string' ? doc.basePath : '';
    return [`${scheme}://${doc.host.trim()}${basePath}`];
  }
  return [];
}

interface ServerResolutionBudget {
  readonly maxServers: number;
  readonly maxVariables: number;
  readonly maxSchemes: number;
  readonly maxLocationLength: number;
}

interface ServerResolution {
  readonly urls: string[];
  readonly refusals: { target: string; reason: string }[];
  readonly truncated: boolean;
  readonly declared: boolean;
}

function resolveOpenApiServers(
  doc: Record<string, unknown>,
  budget?: ServerResolutionBudget
): ServerResolution {
  if (budget === undefined) {
    const urls = resolveOpenApiServersUnbounded(doc);
    return { urls, refusals: [], truncated: false, declared: urls.length > 0 };
  }
  const urls: string[] = [];
  const refusals: ServerResolution['refusals'] = [];
  let truncated = false;
  let declared = false;
  const refuse = (reason: string): void => {
    truncated = true;
    // No fragment of an oversized credentialed URL or variable value enters evidence.
    refusals.push({ target: 'Declared OpenAPI server', reason });
  };
  const servers: unknown = doc.servers;
  if (Array.isArray(servers) && servers.length > 0) {
    const count = Math.min(servers.length, budget.maxServers);
    if (servers.length > count) {
      truncated = true;
      declared = true;
    }
    for (let index = 0; index < count; index += 1) {
      const server = asRecord(servers[index]);
      const rawUrl = server?.url;
      if (server === null || typeof rawUrl !== 'string') continue;
      if (rawUrl.length > budget.maxLocationLength) {
        declared = true;
        refuse('The declared server exceeds the mapper location budget.');
        continue;
      }
      let resolved = rawUrl.trim();
      if (resolved.length === 0) continue;
      declared = true;
      const vars = asRecord(server.variables);
      let invalid = false;
      let visited = 0;
      if (vars !== null) {
        // Enumerate bounded keys without Object.entries allocating every property/value.
        for (const key in vars) {
          if (!Object.hasOwn(vars, key)) continue;
          if (visited >= budget.maxVariables) {
            refuse('The declared server exceeds the mapper variable budget.');
            invalid = true;
            break;
          }
          visited += 1;
          if (key.length + 2 > budget.maxLocationLength) {
            refuse('A declared server variable exceeds the mapper location budget.');
            invalid = true;
            break;
          }
          const variable = asRecord(vars[key]);
          const replacement = variable?.default;
          if (typeof replacement !== 'string') continue;
          if (replacement.length > budget.maxLocationLength) {
            refuse('A declared server variable default exceeds the mapper location budget.');
            invalid = true;
            break;
          }
          const token = `{${key}}`;
          let occurrences = 0;
          let offset = 0;
          for (;;) {
            const found = resolved.indexOf(token, offset);
            if (found < 0) break;
            occurrences += 1;
            offset = found + token.length;
          }
          const projected = resolved.length + occurrences * (replacement.length - token.length);
          if (projected > budget.maxLocationLength) {
            refuse('Expanded server variables exceed the mapper location budget.');
            invalid = true;
            break;
          }
          // OpenAPI defaults are literal text, never JavaScript replacement directives.
          if (occurrences > 0) resolved = resolved.replaceAll(token, () => replacement);
        }
      }
      if (!invalid && resolved.length > 0) urls.push(resolved);
    }
    return { urls, refusals, truncated, declared };
  }
  const rawHost = doc.host;
  if (typeof rawHost !== 'string' || rawHost.length === 0)
    return { urls, refusals, truncated, declared };
  if (rawHost.length > budget.maxLocationLength) {
    refuse('The Swagger host exceeds the mapper location budget.');
    return { urls, refusals, truncated, declared: true };
  }
  const host = rawHost.trim();
  if (host.length === 0) return { urls, refusals, truncated, declared };
  declared = true;
  if (budget.maxServers === 0) return { urls, refusals, truncated: true, declared };
  const rawSchemes: unknown = doc.schemes;
  let scheme = 'https';
  if (Array.isArray(rawSchemes)) {
    if (rawSchemes.length > budget.maxSchemes) {
      refuse('The Swagger server exceeds the mapper scheme budget.');
      return { urls, refusals, truncated, declared };
    }
    let first: string | undefined;
    let hasHttps = false;
    for (let index = 0; index < rawSchemes.length; index += 1) {
      const rawScheme: unknown = rawSchemes[index];
      if (typeof rawScheme !== 'string') continue;
      if (rawScheme.length > budget.maxLocationLength) {
        refuse('A Swagger scheme exceeds the mapper location budget.');
        return { urls, refusals, truncated, declared };
      }
      const lower = rawScheme.toLowerCase();
      first ??= lower;
      hasHttps ||= lower === 'https';
    }
    scheme = hasHttps ? 'https' : (first ?? 'https');
  }
  const rawBasePath = doc.basePath;
  const basePath = typeof rawBasePath === 'string' ? rawBasePath : '';
  if (scheme.length + 3 + host.length + basePath.length > budget.maxLocationLength) {
    refuse('The Swagger server exceeds the mapper location budget.');
    return { urls, refusals, truncated, declared };
  }
  urls.push(`${scheme}://${host}${basePath}`);
  return { urls, refusals, truncated, declared };
}

function extractOpenApiInputs(
  pathParams: unknown,
  opParams: unknown,
  requestBody: unknown,
  maxInputs = Number.POSITIVE_INFINITY
): { inputs: SurfaceInput[]; truncated: boolean } {
  const inputs: SurfaceInput[] = [];
  const seen = new Set<string>();
  let truncated = false;
  const bounded = Number.isFinite(maxInputs);
  const append = (input: SurfaceInput): boolean => {
    if (inputs.length >= maxInputs) {
      truncated = true;
      return false;
    }
    if (bounded) {
      if (input.name.length > 200 || (input.schemaType?.length ?? 0) > 80) truncated = true;
      input.name = input.name.slice(0, 200);
      if (input.schemaType !== undefined) input.schemaType = input.schemaType.slice(0, 80);
    }
    inputs.push(input);
    return true;
  };
  // Do not concatenate attacker-sized parameter arrays before applying the mapper's budget.
  for (const source of [pathParams, opParams]) {
    if (!Array.isArray(source)) continue;
    if (source.length > maxInputs) truncated = true;
    for (let index = 0; index < Math.min(source.length, maxInputs); index += 1) {
      const param = asRecord(source[index]);
      if (!param || typeof param.name !== 'string') continue;
      const rawIn = typeof param.in === 'string' ? param.in : 'query';
      let location: InputLocation = 'query';
      if (rawIn === 'path') location = 'path';
      else if (rawIn === 'header' || rawIn === 'cookie') location = 'header';
      else if (rawIn === 'body' || rawIn === 'formData') location = 'body';
      const key = `${location}:${param.name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const schema = asRecord(param.schema);
      const input: SurfaceInput = { name: param.name, location };
      if (typeof param.required === 'boolean') input.required = param.required;
      if (schema && typeof schema.type === 'string') input.schemaType = schema.type;
      else if (typeof param.type === 'string') input.schemaType = param.type;
      if (!append(input)) return { inputs, truncated };
    }
  }
  if (inputs.length >= maxInputs && requestBody !== undefined) return { inputs, truncated: true };
  const body = asRecord(requestBody);
  const content = body ? asRecord(body.content) : null;
  if (content) {
    let first: unknown;
    for (const name in content) {
      if (Object.hasOwn(content, name)) {
        first = content[name];
        break;
      }
    }
    const jsonMedia =
      asRecord(content['application/json']) ??
      asRecord(content['multipart/form-data']) ??
      asRecord(first);
    const schema = jsonMedia ? asRecord(jsonMedia.schema) : null;
    const properties = schema ? asRecord(schema.properties) : null;
    const required = Array.isArray(schema?.required) ? schema.required : [];
    if (required.length > maxInputs) truncated = true;
    const requiredList = new Set(
      required.slice(0, maxInputs).filter((r): r is string => typeof r === 'string')
    );
    if (properties) {
      let visited = 0;
      for (const propName in properties) {
        if (!Object.hasOwn(properties, propName)) continue;
        if (visited >= maxInputs) {
          truncated = true;
          break;
        }
        visited += 1;
        const key = `body:${propName}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const prop = asRecord(properties[propName]);
        const input: SurfaceInput = {
          name: propName,
          location: 'body',
          required: requiredList.has(propName),
        };
        if (prop && typeof prop.type === 'string') input.schemaType = prop.type;
        if (!append(input)) return { inputs, truncated };
      }
    } else if (schema && !seen.has('body:payload')) {
      const input: SurfaceInput = {
        name: 'payload',
        location: 'body',
        required: body?.required === true,
      };
      if (typeof schema.type === 'string') input.schemaType = schema.type;
      append(input);
    }
  }
  return { inputs, truncated };
}

function extractSecuritySchemes(
  securityField: unknown,
  maxSchemes = Number.POSITIVE_INFINITY
): { schemes: string[]; truncated: boolean } | undefined {
  if (!Array.isArray(securityField)) return undefined;
  const schemes: string[] = [];
  let truncated = securityField.length > maxSchemes;
  for (let index = 0; index < Math.min(securityField.length, maxSchemes); index += 1) {
    const rec = asRecord(securityField[index]);
    if (!rec) continue;
    for (const key in rec) {
      if (!Object.hasOwn(rec, key) || schemes.includes(key)) continue;
      if (schemes.length >= maxSchemes) return { schemes, truncated: true };
      if (Number.isFinite(maxSchemes) && key.length > 200) truncated = true;
      schemes.push(Number.isFinite(maxSchemes) ? key.slice(0, 200) : key);
    }
  }
  return { schemes, truncated };
}

export function importOpenApiSurface(
  docInput: string | Record<string, unknown>,
  scope: readonly ScopeEntry[],
  options: {
    source?: string;
    now?: string;
    maxSurfaces?: number;
    maxInputs?: number;
    maxTags?: number;
    maxSchemes?: number;
    maxLocationLength?: number;
    maxDescriptionLength?: number;
  } = {}
): SurfaceImportResult {
  const now = options.now ?? new Date().toISOString();
  const source = options.source ?? 'openapi';
  const maxSurfaces = Math.min(
    MAX_OPENAPI_SURFACES,
    Math.max(
      0,
      Math.floor(Number.isFinite(options.maxSurfaces) ? options.maxSurfaces! : MAX_OPENAPI_SURFACES)
    )
  );
  assertNoSecretLeak(source, 'openapi.source');

  let parsed: unknown;
  if (typeof docInput === 'string') {
    if (Buffer.byteLength(docInput, 'utf8') > MAX_IMPORT_BYTES) {
      throw new DogfoodValidationError(
        'FILE_TOO_LARGE',
        `OpenAPI document exceeds maximum size (${MAX_IMPORT_BYTES} bytes).`
      );
    }
    try {
      parsed = JSON.parse(docInput);
    } catch {
      throw new DogfoodValidationError('INVALID_INPUT', 'OpenAPI input is not valid JSON.');
    }
  } else {
    parsed = docInput;
  }

  const doc = asRecord(parsed);
  if (!doc) {
    throw new DogfoodValidationError('INVALID_INPUT', 'OpenAPI document must be a JSON object.');
  }
  const hasVersion =
    (typeof doc.openapi === 'string' && doc.openapi.startsWith('3.')) ||
    (typeof doc.swagger === 'string' && doc.swagger.startsWith('2.'));
  const pathsObj = asRecord(doc.paths);
  if (!hasVersion || !pathsObj) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      'Expected an OpenAPI 3.x or Swagger 2.x JSON object containing a paths map.'
    );
  }

  const nestedLimit = (value: number | undefined) =>
    Number.isFinite(value) ? Math.max(0, Math.floor(value!)) : Number.POSITIVE_INFINITY;
  const maxInputs = nestedLimit(options.maxInputs);
  const maxTags = nestedLimit(options.maxTags);
  const maxSchemes = nestedLimit(options.maxSchemes);
  const maxLocationLength = nestedLimit(options.maxLocationLength);
  const maxDescriptionLength = nestedLimit(options.maxDescriptionLength);
  const topSecurityResult = extractSecuritySchemes(doc.security, maxSchemes);
  const topSecurity = topSecurityResult?.schemes ?? [];
  const serverResolution = resolveOpenApiServers(
    doc,
    options.maxSurfaces === undefined && options.maxLocationLength === undefined
      ? undefined
      : {
          maxServers: maxSurfaces,
          maxVariables: Number.isFinite(maxInputs) ? maxInputs : 100,
          maxSchemes: Number.isFinite(maxSchemes) ? maxSchemes : 40,
          maxLocationLength: Number.isFinite(maxLocationLength) ? maxLocationLength : 2000,
        }
  );
  const rawServers = serverResolution.urls;
  const refusals: ScopeRefusal[] = serverResolution.refusals.map((refusal) =>
    makeRedactedRefusal(now, source, refusal.target, refusal.reason)
  );
  const enforceNetwork = hasNetworkScopes(scope);
  const enforceBarePath = hasBarePathPrefixScopes(scope);

  // Filter declared servers first so malformed, non-HTTP, credentialed, or out-of-scope
  // servers are explicitly refused and logged (redacted).
  const activeServers: ParsedServerOrigin[] = [];
  let truncated = (topSecurityResult?.truncated ?? false) || serverResolution.truncated;
  for (const rawUrl of rawServers) {
    if (activeServers.length + refusals.length >= maxSurfaces) {
      truncated = true;
      break;
    }
    if (rawUrl.length > maxLocationLength) {
      truncated = true;
      refusals.push(
        makeRedactedRefusal(
          now,
          source,
          rawUrl,
          'The declared server exceeds the mapper location budget.'
        )
      );
      continue;
    }
    const parsedServer = parseServerOrigin(rawUrl);
    if (parsedServer.invalidReason !== undefined) {
      refusals.push(makeRedactedRefusal(now, source, rawUrl, parsedServer.invalidReason));
      continue;
    }
    if (HTTP_SCHEME_RE.test(rawUrl) && enforceNetwork) {
      const check = checkUrlInScope(rawUrl, scope);
      if (!check.allowed && check.code !== 'PATH_OUT_OF_SCOPE') {
        // Only pass server through when host, protocol, and port are all allowed and
        // only the server base path differs from a deeper operation path-prefix scope.
        refusals.push(makeRedactedRefusal(now, source, rawUrl, check.reason));
        continue;
      }
    }
    activeServers.push(parsedServer);
  }

  // If OpenAPI explicitly declared servers and ALL were refused, drop all operations.
  const allServersRefused = serverResolution.declared && activeServers.length === 0;
  const effectiveServers: ParsedServerOrigin[] =
    activeServers.length > 0
      ? activeServers
      : allServersRefused
        ? []
        : [{ url: '', basePath: '/' }];

  const surfaces: SurfaceEntry[] = [];
  let scanned = 0;
  let refused = refusals.length;
  let expanded = 0;

  operations: for (const [rawPath, rawPathItem] of Object.entries(pathsObj)) {
    const pathItem = asRecord(rawPathItem);
    if (!pathItem) continue;
    for (const [rawMethod, rawOp] of Object.entries(pathItem)) {
      const method = rawMethod.toUpperCase();
      if (!HTTP_METHODS.has(method)) continue;
      const op = asRecord(rawOp);
      if (!op) continue;
      scanned += 1;
      if (rawPath.length > maxLocationLength) {
        truncated = true;
        refused += 1;
        refusals.push(
          makeRedactedRefusal(
            now,
            source,
            rawPath,
            'The operation exceeds the mapper location budget.'
          )
        );
        continue;
      }

      if (allServersRefused) {
        if (expanded >= maxSurfaces) {
          truncated = true;
          break operations;
        }
        expanded += 1;
        refused += 1;
        refusals.push(
          makeRedactedRefusal(
            now,
            source,
            `${method} ${rawPath}`,
            'All declared OpenAPI servers are outside configured scope.'
          )
        );
        continue;
      }

      // Operation metadata is shared across servers, rather than multiplied per server.
      if (expanded >= maxSurfaces) {
        truncated = true;
        break operations;
      }
      const opSecurity = extractSecuritySchemes(op.security, maxSchemes);
      const effectiveSchemes = opSecurity !== undefined ? opSecurity.schemes : topSecurity;
      const authDeclared = effectiveSchemes.length > 0;
      const extracted = extractOpenApiInputs(
        pathItem.parameters,
        op.parameters,
        op.requestBody,
        maxInputs
      );
      const inputs = extracted.inputs;
      truncated ||= extracted.truncated || (opSecurity?.truncated ?? false);
      const rawTags: unknown[] = Array.isArray(op.tags) ? op.tags : [];
      truncated ||= rawTags.length > maxTags;
      const tags = rawTags
        .slice(0, maxTags)
        .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
        .map((t) => {
          if (Number.isFinite(maxTags) && t.length > 100) truncated = true;
          return (Number.isFinite(maxTags) ? t.slice(0, 100) : t).trim().toLowerCase();
        });
      if (!tags.includes('openapi')) {
        if (tags.length >= maxTags) {
          tags.pop();
          truncated = true;
        }
        if (maxTags > 0) tags.push('openapi');
      }
      const rawDescription =
        typeof op.summary === 'string' && op.summary.trim().length > 0
          ? op.summary.trim()
          : typeof op.operationId === 'string' && op.operationId.trim().length > 0
            ? op.operationId.trim()
            : undefined;
      if ((rawDescription?.length ?? 0) > maxDescriptionLength) truncated = true;
      const description = rawDescription?.slice(0, maxDescriptionLength);

      for (const srv of effectiveServers) {
        // Count refused candidates too: a document with many out-of-scope server/path
        // combinations must not allocate an unbounded refusal list instead of surfaces.
        if (expanded >= maxSurfaces) {
          truncated = true;
          break operations;
        }
        expanded += 1;
        const fullPath = joinUrlPath(srv.basePath, rawPath);
        const fullUrl = srv.origin !== undefined ? `${srv.origin}${fullPath}` : undefined;
        if ((fullUrl?.length ?? fullPath.length) > maxLocationLength) {
          truncated = true;
          refused += 1;
          refusals.push(
            makeRedactedRefusal(
              now,
              source,
              fullUrl ?? fullPath,
              'The operation exceeds the mapper location budget.'
            )
          );
          continue;
        }

        if (fullUrl !== undefined && (enforceNetwork || enforceBarePath)) {
          const check = checkUrlInScope(fullUrl, scope);
          if (!check.allowed) {
            refused += 1;
            refusals.push(makeRedactedRefusal(now, source, `${method} ${fullUrl}`, check.reason));
            continue;
          }
        } else if (enforceBarePath) {
          const matched = scope.some(
            (s) =>
              s.kind === 'path-prefix' &&
              s.pattern.startsWith('/') &&
              matchPathPrefix(s.pattern, fullPath)
          );
          if (!matched) {
            refused += 1;
            refusals.push(
              makeRedactedRefusal(
                now,
                source,
                `${method} ${fullPath}`,
                `Path '${sanitizeRefusalText(fullPath, 160)}' is outside configured path-prefix scope.`
              )
            );
            continue;
          }
        }

        const isAdmin =
          ADMIN_HINT_RE.test(fullPath) ||
          tags.some((t) => t.includes('admin') || t.includes('internal'));
        const reach: ReachabilityLevel = !authDeclared
          ? 'internet'
          : isAdmin
            ? 'tenant-admin'
            : 'authenticated';

        const identifier = `${method} ${fullPath}`;
        const entry: SurfaceEntry = {
          id: deterministicSurfaceId(
            'http',
            srv.host ? `${srv.host}:${srv.port ?? ''} ${identifier}` : identifier
          ),
          kind: 'http',
          identifier,
          source,
          method,
          path: fullPath,
          reach,
          authDeclared,
          securitySchemes: effectiveSchemes,
          inputs,
          hasTenantParams: hasTenantIndicators(identifier, fullPath, inputs),
          tags,
          discoveredAt: now,
        };
        if (srv.host !== undefined) entry.host = srv.host;
        if (srv.port !== undefined) entry.port = srv.port;
        if (srv.protocol !== undefined) entry.protocol = srv.protocol;
        if (description !== undefined) entry.description = description;
        assertSurfaceNoSecretLeak(entry, 'openapi.surface');
        surfaces.push(entry);
      }
    }
  }

  return {
    surfaces: deduplicateAndSortSurfaces(surfaces),
    refusals,
    stats: {
      scanned,
      imported: surfaces.length,
      refused,
      skippedSymlinks: 0,
      skippedOversize: 0,
      truncated,
    },
  };
}

export function importJsonlSurface(
  text: string,
  scope: readonly ScopeEntry[],
  options: { source?: string; now?: string } = {}
): SurfaceImportResult {
  const now = options.now ?? new Date().toISOString();
  const source = options.source ?? 'jsonl';
  assertNoSecretLeak(source, 'jsonl.source');

  if (Buffer.byteLength(text, 'utf8') > MAX_IMPORT_BYTES) {
    throw new DogfoodValidationError(
      'FILE_TOO_LARGE',
      `JSONL surface import exceeds maximum size (${MAX_IMPORT_BYTES} bytes).`
    );
  }

  const lines = text.split(/\r?\n/);
  if (lines.length > MAX_JSONL_LINES) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `JSONL surface import exceeds maximum line limit (${MAX_JSONL_LINES}).`
    );
  }

  const enforceNetwork = hasNetworkScopes(scope);
  const enforceBarePath = hasBarePathPrefixScopes(scope);
  const enforceGlob = hasFileGlobScopes(scope);

  const surfaces: SurfaceEntry[] = [];
  const refusals: ScopeRefusal[] = [];
  let scanned = 0;
  let refused = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = (lines[i] ?? '').trim();
    if (rawLine.length === 0 || rawLine.startsWith('#')) continue;
    const lineNo = i + 1;
    scanned += 1;

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawLine);
    } catch {
      throw new DogfoodValidationError('INVALID_INPUT', `Malformed JSON on line ${lineNo}.`);
    }
    const obj = asRecord(parsed);
    if (!obj) {
      throw new DogfoodValidationError('INVALID_INPUT', `Expected JSON object on line ${lineNo}.`);
    }

    if (!isSurfaceKind(obj.kind)) {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        `Invalid or missing 'kind' on line ${lineNo}.`
      );
    }
    if (typeof obj.identifier !== 'string' || obj.identifier.trim().length === 0) {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        `Invalid or missing 'identifier' on line ${lineNo}.`
      );
    }

    const reach: ReachabilityLevel =
      obj.reach === undefined
        ? 'authenticated'
        : isReachabilityLevel(obj.reach)
          ? obj.reach
          : (() => {
              throw new DogfoodValidationError(
                'INVALID_INPUT',
                `Invalid 'reach' value on line ${lineNo}.`
              );
            })();

    const urlStr =
      typeof obj.url === 'string' && obj.url.trim().length > 0 ? obj.url.trim() : undefined;
    const rawHost =
      typeof obj.host === 'string' && obj.host.trim().length > 0 ? obj.host.trim() : undefined;
    let port: number | undefined;
    if (obj.port !== undefined) {
      if (
        typeof obj.port !== 'number' ||
        !Number.isInteger(obj.port) ||
        obj.port < 1 ||
        obj.port > 65535
      ) {
        throw new DogfoodValidationError(
          'INVALID_INPUT',
          `Invalid 'port' value on line ${lineNo}.`
        );
      }
      port = obj.port;
    }
    let pathStr =
      typeof obj.path === 'string' && obj.path.trim().length > 0 ? obj.path.trim() : undefined;
    const filePathRaw =
      typeof obj.filePath === 'string' && obj.filePath.trim().length > 0
        ? obj.filePath.trim()
        : undefined;

    let host: string | undefined;
    let protocol: 'http:' | 'https:' | undefined;

    if (rawHost !== undefined) {
      const normExplicitHost = normalizeHostname(rawHost);
      if (normExplicitHost === null) {
        refused += 1;
        refusals.push(
          makeRedactedRefusal(
            now,
            source,
            rawHost,
            `Invalid host '${sanitizeRefusalText(rawHost, 120)}' on line ${lineNo}.`
          )
        );
        continue;
      }
      host = normExplicitHost;
    }

    if (urlStr !== undefined) {
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(urlStr);
      } catch {
        throw new DogfoodValidationError('INVALID_INPUT', `Invalid 'url' on line ${lineNo}.`);
      }
      if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
        refused += 1;
        refusals.push(
          makeRedactedRefusal(
            now,
            source,
            urlStr,
            `Unsupported URL scheme '${parsedUrl.protocol}'.`
          )
        );
        continue;
      }
      if (parsedUrl.username !== '' || parsedUrl.password !== '') {
        refused += 1;
        refusals.push(
          makeRedactedRefusal(
            now,
            source,
            urlStr,
            'URL targets must not contain embedded credentials.'
          )
        );
        continue;
      }
      const urlProtocol: 'http:' | 'https:' = parsedUrl.protocol === 'https:' ? 'https:' : 'http:';
      const urlHost = normalizeHostname(parsedUrl.hostname);
      const urlPort =
        parsedUrl.port !== ''
          ? Number.parseInt(parsedUrl.port, 10)
          : urlProtocol === 'https:'
            ? 443
            : 80;
      const urlPath = normalizeUrlPath(parsedUrl.pathname || '/');
      if (urlHost === null || urlPath === null) {
        refused += 1;
        refusals.push(
          makeRedactedRefusal(
            now,
            source,
            urlStr,
            'URL target contains an invalid host, encoding, or path traversal segment.'
          )
        );
        continue;
      }

      // Enforce strict agreement when explicit host, port, or path are supplied alongside url.
      if (host !== undefined && host !== urlHost) {
        refused += 1;
        refusals.push(
          makeRedactedRefusal(
            now,
            source,
            `${urlStr} (host=${host})`,
            `JSONL line ${lineNo} 'url' host '${urlHost}' disagrees with explicit 'host' '${host}'.`
          )
        );
        continue;
      }
      if (port !== undefined && port !== urlPort) {
        refused += 1;
        refusals.push(
          makeRedactedRefusal(
            now,
            source,
            `${urlStr} (port=${port})`,
            `JSONL line ${lineNo} 'url' port ${urlPort} disagrees with explicit 'port' ${port}.`
          )
        );
        continue;
      }
      if (pathStr !== undefined) {
        const normExplicitPath = normalizeUrlPath(pathStr.split('?')[0] ?? '');
        if (normExplicitPath === null || normExplicitPath !== urlPath) {
          refused += 1;
          refusals.push(
            makeRedactedRefusal(
              now,
              source,
              `${urlStr} (path=${pathStr})`,
              `JSONL line ${lineNo} 'url' path '${urlPath}' disagrees with explicit 'path'.`
            )
          );
          continue;
        }
      }

      protocol = urlProtocol;
      host = urlHost;
      port = urlPort;
      pathStr = urlPath;
    }

    // Unconditionally validate the final resolved (host, port, pathStr, protocol) against scope
    // using matchNetworkEndpoint directly (no fake default port 443 injection, full IPv6 support).
    if (host !== undefined && enforceNetwork) {
      const res = matchNetworkEndpoint(host, port, pathStr, scope, protocol);
      if (!res.allowed) {
        refused += 1;
        const refusalTarget =
          urlStr ?? `${host}${port !== undefined ? `:${port}` : ''}${pathStr ?? ''}`;
        refusals.push(makeRedactedRefusal(now, source, refusalTarget, res.reason));
        continue;
      }
    } else if (pathStr !== undefined && enforceBarePath) {
      const checkedPath = pathStr;
      const matched = scope.some(
        (s) =>
          s.kind === 'path-prefix' &&
          s.pattern.startsWith('/') &&
          matchPathPrefix(s.pattern, checkedPath)
      );
      if (!matched) {
        refused += 1;
        refusals.push(
          makeRedactedRefusal(
            now,
            source,
            urlStr ?? pathStr,
            `Path '${sanitizeRefusalText(pathStr, 160)}' is outside configured path-prefix scope.`
          )
        );
        continue;
      }
    }

    let normalizedFile: string | undefined;
    if (filePathRaw !== undefined) {
      assertNoSecretLeak(filePathRaw, `jsonl[${lineNo}].filePath`);
      const norm = normalizeRepoRelativePath(filePathRaw);
      if (norm === null) {
        throw new DogfoodValidationError(
          'INVALID_INPUT',
          `Invalid repo-relative 'filePath' on line ${lineNo}.`
        );
      }
      normalizedFile = norm;
      if (enforceGlob) {
        const fileCheck = checkFileInScope(norm, scope);
        if (!fileCheck.allowed) {
          refused += 1;
          refusals.push(makeRedactedRefusal(now, source, norm, fileCheck.reason));
          continue;
        }
      }
    }

    const inputs: SurfaceInput[] = [];
    if (Array.isArray(obj.inputs)) {
      for (const rawInput of obj.inputs) {
        const rec = asRecord(rawInput);
        if (!rec || typeof rec.name !== 'string' || !isInputLocation(rec.location)) {
          throw new DogfoodValidationError(
            'INVALID_INPUT',
            `Invalid entry in 'inputs' on line ${lineNo}.`
          );
        }
        const item: SurfaceInput = { name: rec.name.trim(), location: rec.location };
        if (typeof rec.required === 'boolean') item.required = rec.required;
        if (typeof rec.schemaType === 'string') item.schemaType = rec.schemaType;
        inputs.push(item);
      }
    }

    const tags = Array.isArray(obj.tags)
      ? obj.tags
          .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
          .map((t) => t.trim().toLowerCase())
      : [];

    const identifier = obj.identifier.trim();
    if (typeof obj.id === 'string') {
      assertNoSecretLeak(obj.id, `jsonl[${lineNo}].id`);
    }
    const entry: SurfaceEntry = {
      id:
        typeof obj.id === 'string' && /^[A-Za-z0-9._:-]{3,80}$/.test(obj.id.trim())
          ? obj.id.trim()
          : deterministicSurfaceId(obj.kind, identifier, normalizedFile),
      kind: obj.kind,
      identifier,
      source,
      reach,
      authDeclared: typeof obj.authDeclared === 'boolean' ? obj.authDeclared : reach !== 'internet',
      inputs,
      hasTenantParams:
        typeof obj.hasTenantParams === 'boolean'
          ? obj.hasTenantParams
          : hasTenantIndicators(identifier, pathStr, inputs),
      tags,
      discoveredAt: now,
    };
    if (normalizedFile !== undefined) entry.filePath = normalizedFile;
    if (typeof obj.line === 'number' && Number.isInteger(obj.line) && obj.line > 0) {
      entry.line = obj.line;
    }
    if (typeof obj.method === 'string' && HTTP_METHODS.has(obj.method.toUpperCase())) {
      entry.method = obj.method.toUpperCase();
    }
    if (pathStr !== undefined) entry.path = pathStr;
    if (host !== undefined) entry.host = host;
    if (port !== undefined) entry.port = port;
    if (typeof obj.description === 'string' && obj.description.trim().length > 0) {
      entry.description = obj.description.trim();
    }
    assertSurfaceNoSecretLeak(entry, `jsonl[${lineNo}]`);
    surfaces.push(entry);
  }

  return {
    surfaces: deduplicateAndSortSurfaces(surfaces),
    refusals,
    stats: {
      scanned,
      imported: surfaces.length,
      refused,
      skippedSymlinks: 0,
      skippedOversize: 0,
      truncated: false,
    },
  };
}

function lineNumberAt(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function extractPathParamsFromPattern(routePath: string): SurfaceInput[] {
  const inputs: SurfaceInput[] = [];
  const seen = new Set<string>();
  for (const match of routePath.matchAll(
    /(?::([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\}|<(?:\w+:)?([A-Za-z_][A-Za-z0-9_]*)>|\[([A-Za-z_][A-Za-z0-9_]*)\])/g
  )) {
    const name = match[1] ?? match[2] ?? match[3] ?? match[4];
    if (name && !seen.has(name)) {
      seen.add(name);
      inputs.push({ name, location: 'path', required: true });
    }
  }
  return inputs;
}

function findMatchingParen(blanked: string, openIdx: number, maxScan = 8192): number {
  let depth = 0;
  const end = Math.min(blanked.length, openIdx + maxScan);
  for (let i = openIdx; i < end; i += 1) {
    const ch = blanked[i];
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return end;
}

/**
 * Fallback JS/TS route extractor used ONLY on files where `auth-parity`'s
 * `extractRoutes` did not detect a framework import/constructor (e.g. concise
 * standalone route snippets). Uses `blankJsCode` so comments and string literals
 * (including route paths like `/auth/login` or `// TODO: add auth`) can NEVER
 * trigger false `authDeclared: true` classifications.
 */
function extractFallbackJsTsRoutes(relPath: string, content: string, now: string): SurfaceEntry[] {
  const found: SurfaceEntry[] = [];
  const blanked = blankJsCode(content);
  const routeRe =
    /\b(?:app|router|server|api|hono|fastify|routes|subApp)\.(get|post|put|patch|delete|options|head)\s*\(\s*(['"`])/gi;

  for (const match of blanked.matchAll(routeRe)) {
    const rawMethod = match[1];
    const quote = match[2];
    if (!rawMethod || !quote || match.index === undefined) continue;
    const quoteStart = match.index + match[0].length - 1;
    const quoteEnd = blanked.indexOf(quote, quoteStart + 1);
    if (quoteEnd < 0 || quoteEnd - quoteStart > 242) continue;

    const routePath = content.slice(quoteStart + 1, quoteEnd);
    if (!routePath.startsWith('/') || routePath.includes('\n') || routePath.includes('\r')) {
      continue;
    }

    const openParen = blanked.indexOf('(', match.index);
    if (openParen < 0) continue;
    const closeParen = findMatchingParen(blanked, openParen);
    // Inspect ONLY comment- and string-blanked middleware/handler arguments AFTER the route path.
    const blankedArgsAfterPath = blanked.slice(quoteEnd + 1, closeParen);

    const method = rawMethod.toUpperCase();
    const line = lineNumberAt(content, match.index);
    const hasRoleGuard = STRICT_ROLE_GUARD_RE.test(blankedArgsAfterPath);
    const authDeclared = hasRoleGuard || STRICT_AUTH_GUARD_RE.test(blankedArgsAfterPath);
    const isAdmin = hasRoleGuard || ADMIN_HINT_RE.test(routePath);
    const inputs = extractPathParamsFromPattern(routePath);
    const identifier = `${method} ${routePath}`;

    found.push({
      id: deterministicSurfaceId('http', identifier, relPath),
      kind: 'http',
      identifier,
      source: 'repo-scan',
      filePath: relPath,
      line,
      method,
      path: routePath,
      reach: !authDeclared ? 'internet' : isAdmin ? 'tenant-admin' : 'authenticated',
      authDeclared,
      inputs,
      hasTenantParams: hasTenantIndicators(identifier, routePath, inputs),
      tags: ['http-route'],
      discoveredAt: now,
    });
  }

  return found;
}

function frameworkTagForRoute(framework: ExtractedRoute['framework']): string {
  switch (framework) {
    case 'nextjs-app':
    case 'nextjs-pages':
      return 'nextjs-route';
    case 'fastapi':
    case 'flask':
    case 'django':
      return 'python-http-route';
    case 'go-chi':
    case 'go-gin':
    case 'go-nethttp':
      return 'go-http-route';
    case 'rust-axum':
    case 'rust-actix':
      return 'rust-http-route';
    case 'supabase-edge':
      return 'supabase-edge-function';
    case 'hono':
    case 'express':
    case 'fastify':
      return 'http-route';
  }
}

function convertExtractedRouteToSurface(route: ExtractedRoute, now: string): SurfaceEntry {
  const isEdge = route.framework === 'supabase-edge';
  const method =
    route.method === 'ANY' || route.method === 'ALL' ? (isEdge ? 'POST' : 'GET') : route.method;
  const authDeclared =
    !route.explicitPublic && (route.authGuards.length > 0 || route.roleGuards.length > 0);
  const isAdmin = ADMIN_HINT_RE.test(route.path) || route.roleGuards.length > 0;
  const reach: ReachabilityLevel = !authDeclared
    ? 'internet'
    : isAdmin
      ? 'tenant-admin'
      : 'authenticated';

  const pathInputs = extractPathParamsFromPattern(route.path);
  const inputs: SurfaceInput[] =
    isEdge && pathInputs.length === 0 ? [{ name: 'payload', location: 'body' }] : pathInputs;
  const identifier = `${method} ${route.path}`;
  const tags = [frameworkTagForRoute(route.framework)];
  if (!tags.includes(route.framework)) tags.push(route.framework);
  if (isEdge) {
    tags.push(route.gatewayJwtDisabled === true ? 'verify-jwt-false' : 'verify-jwt-true');
    if (route.privilegedDataAccess === true) tags.push('privileged-data-access');
  }

  const entry: SurfaceEntry = {
    id: deterministicSurfaceId('http', isEdge ? `EDGE ${route.path}` : identifier, route.file),
    kind: 'http',
    identifier,
    source: 'repo-scan',
    filePath: route.file,
    line: route.line,
    method,
    path: route.path,
    reach,
    authDeclared,
    inputs,
    hasTenantParams:
      isEdge ||
      route.tenantParams.length > 0 ||
      hasTenantIndicators(identifier, route.path, inputs),
    tags,
    discoveredAt: now,
  };
  if (isEdge && route.handlerName !== undefined) {
    entry.description = `Supabase Edge Function '${route.handlerName}' (verify_jwt=${String(route.gatewayJwtDisabled !== true)})`;
  }
  return entry;
}

function stripTomlInlineComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i] ?? '';
    if (quote !== null) {
      if (quote === '"' && ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '#') return line.slice(0, i);
  }
  return line;
}

function supabaseRootForConfig(relPath: string): string {
  const idx = relPath.lastIndexOf('/config.toml');
  return idx >= 0 ? relPath.slice(0, idx) : 'supabase';
}

function supabaseRootForEdgeFile(relPath: string): string {
  const m = /^(.*(?:^|\/)supabase)\/functions\//.exec(relPath);
  return m?.[1] ?? 'supabase';
}

function extractSupabaseConfigOnlyFunctions(
  relPath: string,
  content: string,
  alreadyDiscoveredKeys: ReadonlySet<string>,
  now: string
): SurfaceEntry[] {
  const found: SurfaceEntry[] = [];
  const root = supabaseRootForConfig(relPath);
  const lines = content.split(/\r?\n/);
  let currentFn: string | null = null;
  let fnLine = 1;
  let verifyJwt: boolean | null = null;

  const flush = (): void => {
    if (currentFn === null) return;
    const routePath = `/functions/v1/${currentFn}`;
    if (!alreadyDiscoveredKeys.has(`${root}:${routePath}`)) {
      const authDeclared = verifyJwt !== false;
      const tags = [
        'supabase-edge-function',
        verifyJwt === false ? 'verify-jwt-false' : 'verify-jwt-true',
      ];
      found.push({
        id: deterministicSurfaceId('http', `EDGE ${routePath}`, relPath),
        kind: 'http',
        identifier: `POST ${routePath}`,
        source: 'repo-scan',
        filePath: relPath,
        line: fnLine,
        method: 'POST',
        path: routePath,
        reach: authDeclared ? 'authenticated' : 'internet',
        authDeclared,
        inputs: [{ name: 'payload', location: 'body' }],
        hasTenantParams: true,
        tags,
        description: `Supabase Edge Function '${currentFn}' (verify_jwt=${String(verifyJwt ?? true)})`,
        discoveredAt: now,
      });
    }
    currentFn = null;
    verifyJwt = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = stripTomlInlineComment(lines[i] ?? '').trim();
    if (trimmed.length === 0) continue;
    const sectionMatch = /^\[functions\.(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+))\]$/.exec(trimmed);
    const fnName = sectionMatch?.[1] ?? sectionMatch?.[2] ?? sectionMatch?.[3];
    if (fnName) {
      flush();
      currentFn = fnName;
      fnLine = i + 1;
      verifyJwt = true;
      continue;
    }
    if (trimmed.startsWith('[')) {
      flush();
      continue;
    }
    if (currentFn !== null) {
      const jwtMatch = /^verify_jwt\s*=\s*(true|false)\b/.exec(trimmed);
      if (jwtMatch?.[1]) {
        verifyJwt = jwtMatch[1] === 'true';
      }
    }
  }
  flush();
  return found;
}

function convertProxyRulesToSurfaces(
  rules: readonly ExtractedProxyRule[],
  now: string
): SurfaceEntry[] {
  const byKey = new Map<string, ExtractedProxyRule>();
  for (const rule of rules) {
    const key = `${rule.file}:${rule.proxy}:${rule.normalizedPath}:${rule.action}`;
    if (!byKey.has(key)) byKey.set(key, rule);
  }
  const found: SurfaceEntry[] = [];
  for (const rule of byKey.values()) {
    const identifier = `proxy:${rule.proxy}:${rule.normalizedPath}`;
    const authDeclared = rule.authGuards.length > 0 || rule.deniesAccess;
    const tags = ['proxy', rule.proxy, `action-${rule.action}`];
    if (rule.offBySlashRisk) tags.push('off-by-slash-risk');
    if (rule.aliasTraversalRisk) tags.push('alias-traversal-risk');
    if (rule.nonForcedRedirect) tags.push('non-forced-redirect');
    found.push({
      id: deterministicSurfaceId('config-parser', identifier, rule.file),
      kind: 'config-parser',
      identifier,
      source: 'repo-scan',
      filePath: rule.file,
      line: rule.line,
      path: rule.normalizedPath,
      reach: authDeclared ? 'authenticated' : 'internet',
      authDeclared,
      inputs: [{ name: 'request_path', location: 'path' }],
      hasTenantParams: false,
      tags,
      description: redactSecretText(
        `${rule.proxy} ${rule.action} rule for '${rule.rawPath}' (${rule.matchKind})`
      ),
      discoveredAt: now,
    });
  }
  return found;
}

function extractSqlDbPolicies(relPath: string, content: string, now: string): SurfaceEntry[] {
  const found: SurfaceEntry[] = [];
  const seenTables = new Set<string>();

  const rlsEnableRe =
    /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([A-Za-z0-9_."]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b/gi;
  for (const match of content.matchAll(rlsEnableRe)) {
    const table = (match[1] ?? '').replaceAll('"', '');
    if (!table || seenTables.has(table)) continue;
    seenTables.add(table);
    const line = lineNumberAt(content, match.index ?? 0);
    const identifier = `table:${table}`;
    found.push({
      id: deterministicSurfaceId('db-policy', identifier, relPath),
      kind: 'db-policy',
      identifier,
      source: 'repo-scan',
      filePath: relPath,
      line,
      reach: 'authenticated',
      authDeclared: true,
      inputs: [{ name: 'row', location: 'sql' }],
      hasTenantParams: true,
      tags: ['rls-enabled'],
      description: `Row Level Security enabled on ${table}`,
      discoveredAt: now,
    });
  }

  const createPolicyRe =
    /CREATE\s+POLICY\s+(?:"([^"]+)"|([A-Za-z0-9_]+))\s+ON\s+([A-Za-z0-9_."]+)/gi;
  for (const match of content.matchAll(createPolicyRe)) {
    const policyName = match[1] ?? match[2] ?? 'policy';
    const table = (match[3] ?? '').replaceAll('"', '');
    if (!table) continue;
    const line = lineNumberAt(content, match.index ?? 0);
    const identifier = `policy:${table}.${policyName}`;
    found.push({
      id: deterministicSurfaceId('db-policy', identifier, relPath),
      kind: 'db-policy',
      identifier,
      source: 'repo-scan',
      filePath: relPath,
      line,
      reach: 'authenticated',
      authDeclared: true,
      inputs: [{ name: 'policy_predicate', location: 'sql' }],
      hasTenantParams: true,
      tags: ['rls-policy'],
      description: `RLS policy '${policyName}' on ${table}`,
      discoveredAt: now,
    });
  }

  const definerRe =
    /CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([A-Za-z0-9_."]+)\s*\([^)]*\)[\s\S]{0,600}?SECURITY\s+DEFINER/gi;
  for (const match of content.matchAll(definerRe)) {
    const fnName = (match[1] ?? '').replaceAll('"', '');
    if (!fnName) continue;
    const line = lineNumberAt(content, match.index ?? 0);
    const snippet = match[0] ?? '';
    const hasSearchPath = /SET\s+search_path\b/i.test(snippet);
    const tags = ['security-definer', 'sql-function'];
    if (!hasSearchPath) tags.push('missing-search-path');
    const identifier = `rpc:${fnName}`;
    found.push({
      id: deterministicSurfaceId('db-policy', identifier, relPath),
      kind: 'db-policy',
      identifier,
      source: 'repo-scan',
      filePath: relPath,
      line,
      reach: 'authenticated',
      authDeclared: true,
      inputs: [{ name: 'rpc_args', location: 'sql' }],
      hasTenantParams: true,
      tags,
      description: `SECURITY DEFINER function ${fnName}`,
      discoveredAt: now,
    });
  }

  return found;
}

function extractPackageJsonSurfaces(relPath: string, content: string, now: string): SurfaceEntry[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content.replace(/^\uFEFF/, ''));
  } catch {
    return [];
  }
  const pkg = asRecord(parsed);
  if (!pkg) return [];
  const found: SurfaceEntry[] = [];
  const pkgName =
    typeof pkg.name === 'string' && pkg.name.trim().length > 0 ? pkg.name.trim() : relPath;

  // CLI bin entries
  if (typeof pkg.bin === 'string' && pkg.bin.trim().length > 0) {
    const identifier = `cli:${pkgName}`;
    found.push({
      id: deterministicSurfaceId('cli', identifier, relPath),
      kind: 'cli',
      identifier,
      source: 'repo-scan',
      filePath: relPath,
      reach: 'local-process',
      authDeclared: false,
      inputs: [
        { name: 'argv', location: 'arg' },
        { name: 'env', location: 'env' },
      ],
      hasTenantParams: false,
      tags: ['npm-bin'],
      description: `Node CLI bin -> ${pkg.bin.trim()}`,
      discoveredAt: now,
    });
  } else {
    const binObj = asRecord(pkg.bin);
    if (binObj) {
      for (const [binName, target] of Object.entries(binObj)) {
        if (typeof target !== 'string' || binName.trim().length === 0) continue;
        const identifier = `cli:${binName.trim()}`;
        found.push({
          id: deterministicSurfaceId('cli', identifier, relPath),
          kind: 'cli',
          identifier,
          source: 'repo-scan',
          filePath: relPath,
          reach: 'local-process',
          authDeclared: false,
          inputs: [
            { name: 'argv', location: 'arg' },
            { name: 'env', location: 'env' },
          ],
          hasTenantParams: false,
          tags: ['npm-bin'],
          description: `Node CLI bin '${binName.trim()}' -> ${target.trim()}`,
          discoveredAt: now,
        });
      }
    }
  }

  // Electron-builder config inside package.json "build"
  const buildCfg = asRecord(pkg.build);
  if (buildCfg) {
    if (buildCfg.publish !== undefined) {
      found.push({
        id: deterministicSurfaceId('update-channel', `electron-updater:${pkgName}`, relPath),
        kind: 'update-channel',
        identifier: `electron-updater:${pkgName}`,
        source: 'repo-scan',
        filePath: relPath,
        reach: 'internet',
        authDeclared: false,
        inputs: [{ name: 'release_feed', location: 'file' }],
        hasTenantParams: false,
        tags: ['electron-builder', 'updater'],
        description: 'Electron auto-updater publish configuration',
        discoveredAt: now,
      });
    }
    if (Array.isArray(buildCfg.protocols)) {
      for (const proto of buildCfg.protocols) {
        const rec = asRecord(proto);
        const schemes = Array.isArray(rec?.schemes)
          ? rec.schemes.filter((s): s is string => typeof s === 'string')
          : [];
        for (const scheme of schemes) {
          found.push({
            id: deterministicSurfaceId('url-scheme', `scheme:${scheme}://`, relPath),
            kind: 'url-scheme',
            identifier: `scheme:${scheme}://`,
            source: 'repo-scan',
            filePath: relPath,
            reach: 'internet',
            authDeclared: false,
            inputs: [{ name: 'deep_link_uri', location: 'arg' }],
            hasTenantParams: false,
            tags: ['electron-protocol'],
            discoveredAt: now,
          });
        }
      }
    }
  }

  // Dependency manifest surface
  const deps = asRecord(pkg.dependencies);
  const devDeps = asRecord(pkg.devDependencies);
  const depCount =
    (deps ? Object.keys(deps).length : 0) + (devDeps ? Object.keys(devDeps).length : 0);
  if (depCount > 0) {
    found.push({
      id: deterministicSurfaceId('dependency', `npm:${pkgName}`, relPath),
      kind: 'dependency',
      identifier: `npm:${pkgName}`,
      source: 'repo-scan',
      filePath: relPath,
      reach: 'ci-build',
      authDeclared: false,
      inputs: [{ name: 'dependencies', location: 'file' }],
      hasTenantParams: false,
      tags: ['npm-manifest'],
      description: `npm manifest with ${depCount} declared dependency entries`,
      discoveredAt: now,
    });
  }

  return found;
}

function extractPyprojectSurfaces(relPath: string, content: string, now: string): SurfaceEntry[] {
  const found: SurfaceEntry[] = [];
  const lines = content.split(/\r?\n/);
  let inScripts = false;
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = (lines[i] ?? '').trim();
    if (trimmed.startsWith('[')) {
      inScripts = trimmed === '[project.scripts]' || trimmed === '[tool.poetry.scripts]';
      continue;
    }
    if (inScripts && trimmed.length > 0 && !trimmed.startsWith('#')) {
      const m = /^([A-Za-z0-9._-]+)\s*=\s*['"]([^'"]+)['"]/.exec(trimmed);
      if (m?.[1]) {
        const identifier = `cli:${m[1]}`;
        found.push({
          id: deterministicSurfaceId('cli', identifier, relPath),
          kind: 'cli',
          identifier,
          source: 'repo-scan',
          filePath: relPath,
          line: i + 1,
          reach: 'local-process',
          authDeclared: false,
          inputs: [{ name: 'argv', location: 'arg' }],
          hasTenantParams: false,
          tags: ['python-cli'],
          description: redactSecretText(`Python script entrypoint -> ${m[2] ?? ''}`),
          discoveredAt: now,
        });
      }
    }
  }
  found.push({
    id: deterministicSurfaceId('dependency', `pypi:${relPath}`, relPath),
    kind: 'dependency',
    identifier: `pypi:${relPath}`,
    source: 'repo-scan',
    filePath: relPath,
    reach: 'ci-build',
    authDeclared: false,
    inputs: [{ name: 'dependencies', location: 'file' }],
    hasTenantParams: false,
    tags: ['pyproject'],
    discoveredAt: now,
  });
  return found;
}

function extractCargoSurfaces(relPath: string, content: string, now: string): SurfaceEntry[] {
  const found: SurfaceEntry[] = [];
  const lines = content.split(/\r?\n/);
  let inBin = false;
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = (lines[i] ?? '').trim();
    if (trimmed.startsWith('[')) {
      inBin = trimmed === '[[bin]]';
      continue;
    }
    if (inBin) {
      const m = /^name\s*=\s*["']([A-Za-z0-9._-]+)["']/.exec(trimmed);
      if (m?.[1]) {
        const identifier = `cli:${m[1]}`;
        found.push({
          id: deterministicSurfaceId('cli', identifier, relPath),
          kind: 'cli',
          identifier,
          source: 'repo-scan',
          filePath: relPath,
          line: i + 1,
          reach: 'local-process',
          authDeclared: false,
          inputs: [{ name: 'argv', location: 'arg' }],
          hasTenantParams: false,
          tags: ['cargo-bin'],
          discoveredAt: now,
        });
      }
    }
  }
  found.push({
    id: deterministicSurfaceId('dependency', `cargo:${relPath}`, relPath),
    kind: 'dependency',
    identifier: `cargo:${relPath}`,
    source: 'repo-scan',
    filePath: relPath,
    reach: 'ci-build',
    authDeclared: false,
    inputs: [{ name: 'crates', location: 'file' }],
    hasTenantParams: false,
    tags: ['cargo-manifest'],
    discoveredAt: now,
  });
  return found;
}

function hasDeclaredMcpAuth(cfg: Record<string, unknown>): boolean {
  if (cfg.auth !== undefined && cfg.auth !== false && cfg.auth !== null) {
    if (typeof cfg.auth === 'string' ? cfg.auth.trim().length > 0 : true) return true;
  }
  if (cfg.oauth !== undefined && cfg.oauth !== false && cfg.oauth !== null) return true;
  if (typeof cfg.bearer_token_env_var === 'string' && cfg.bearer_token_env_var.trim().length > 0) {
    return true;
  }
  if (typeof cfg.tokenEnvVar === 'string' && cfg.tokenEnvVar.trim().length > 0) return true;
  if (typeof cfg.apiKey === 'string' && cfg.apiKey.trim().length > 0) return true;

  for (const headerBagKey of ['headers', 'http_headers', 'env_http_headers'] as const) {
    const bag = asRecord(cfg[headerBagKey]);
    if (!bag) continue;
    for (const [key, val] of Object.entries(bag)) {
      if (MCP_AUTH_HEADER_KEY_RE.test(key.trim()) && typeof val === 'string' && val.trim() !== '') {
        return true;
      }
    }
  }
  return false;
}

function isLoopbackUrlString(rawUrl: unknown): boolean {
  if (typeof rawUrl !== 'string') return false;
  try {
    const parsed = new URL(rawUrl.trim());
    const host = parsed.hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  } catch {
    return false;
  }
}

function extractMcpConfigSurfaces(relPath: string, content: string, now: string): SurfaceEntry[] {
  const clean = content.replace(/^\uFEFF/, '');
  const isToml = relPath.toLowerCase().endsWith('.toml');
  const parsed: unknown = isToml ? parseSimpleToml(clean) : parseJsonc(clean);
  const obj = asRecord(parsed);
  if (!obj) return [];

  const mcpNested = asRecord(obj.mcp);
  const servers =
    asRecord(obj.mcpServers) ??
    asRecord(obj.servers) ??
    asRecord(obj.mcp_servers) ??
    asRecord(mcpNested?.servers) ??
    asRecord(obj['mcp.servers']);

  const found: SurfaceEntry[] = [];
  if (servers) {
    for (const [name, rawCfg] of Object.entries(servers)) {
      const cfg = asRecord(rawCfg);
      if (!cfg) continue;
      const rawType =
        typeof cfg.type === 'string'
          ? cfg.type.toLowerCase()
          : typeof cfg.transport === 'string'
            ? cfg.transport.toLowerCase()
            : typeof cfg.url === 'string'
              ? 'http'
              : 'stdio';
      const isRemote =
        rawType === 'http' ||
        rawType === 'sse' ||
        rawType === 'streamable-http' ||
        typeof cfg.url === 'string';
      // Never blindly mark remote HTTP/SSE MCP servers as authenticated; require declared auth config.
      const authDeclared = isRemote ? hasDeclaredMcpAuth(cfg) : false;
      const isLoopback = isRemote && isLoopbackUrlString(cfg.url);
      const reach: ReachabilityLevel = !isRemote
        ? 'local-process'
        : authDeclared
          ? 'authenticated'
          : isLoopback
            ? 'local-process'
            : 'internet';
      const identifier = `mcp:${name}`;
      const tags = ['mcp-server', `transport-${rawType}`];
      if (isRemote && !authDeclared) tags.push('mcp-unauthenticated-remote');
      found.push({
        id: deterministicSurfaceId('ai-mcp-tool', identifier, relPath),
        kind: 'ai-mcp-tool',
        identifier,
        source: 'repo-scan',
        filePath: relPath,
        reach,
        authDeclared,
        inputs: [{ name: 'tool_arguments', location: 'tool-param' }],
        hasTenantParams: isRemote,
        tags,
        description: redactSecretText(`MCP server '${name}' (${rawType} transport)`),
        discoveredAt: now,
      });
    }
  }

  // Support `*mcp-tools*.json` tool catalogs declaring a top-level `tools` array.
  if (found.length === 0 && Array.isArray(obj.tools) && obj.tools.length > 0) {
    const identifier = `mcp-tools:${relPath}`;
    found.push({
      id: deterministicSurfaceId('ai-mcp-tool', identifier, relPath),
      kind: 'ai-mcp-tool',
      identifier,
      source: 'repo-scan',
      filePath: relPath,
      reach: 'local-process',
      authDeclared: false,
      inputs: [{ name: 'tool_arguments', location: 'tool-param' }],
      hasTenantParams: false,
      tags: ['mcp-tool-catalog'],
      description: `MCP tool catalog (${obj.tools.length} tool definitions)`,
      discoveredAt: now,
    });
  }

  return found;
}

function extractWorkflowSurfaces(relPath: string, content: string, now: string): SurfaceEntry[] {
  const triggers: string[] = [];
  const lines = content.split(/\r?\n/);
  let inOnBlock = false;
  let onIndent = 0;

  for (const rawLine of lines) {
    const stripped = rawLine.replace(/#.*$/, '');
    if (stripped.trim().length === 0) continue;
    const indent = stripped.length - stripped.trimStart().length;

    if (!inOnBlock) {
      const onMatch = /^(\s*)on\s*:(.*)$/.exec(stripped);
      if (onMatch) {
        onIndent = (onMatch[1] ?? '').length;
        const rest = (onMatch[2] ?? '').trim();
        if (rest.startsWith('[') && rest.endsWith(']')) {
          for (const item of rest.slice(1, -1).split(',')) {
            const clean = item.trim().replace(/^['"]|['"]$/g, '');
            if (clean) triggers.push(clean);
          }
        } else if (rest.length > 0) {
          triggers.push(rest.replace(/^['"]|['"]$/g, ''));
        } else {
          inOnBlock = true;
        }
      }
      continue;
    }

    if (indent <= onIndent) {
      inOnBlock = false;
      continue;
    }
    const keyMatch = /^\s*([a-z_][a-z0-9_-]*)\s*:/i.exec(stripped);
    if (keyMatch?.[1] && indent <= onIndent + 4) {
      triggers.push(keyMatch[1]);
    }
  }

  const uniqueTriggers = [...new Set(triggers)];
  const hasUntrustedPrTrigger =
    uniqueTriggers.includes('pull_request_target') || uniqueTriggers.includes('issue_comment');
  const tags = ['ci-workflow', ...uniqueTriggers.map((t) => `trigger-${t.replaceAll('_', '-')}`)];
  if (hasUntrustedPrTrigger) tags.push('pull-request-target');

  const workflowName = basename(relPath);
  return [
    {
      id: deterministicSurfaceId('background-job', `workflow:${workflowName}`, relPath),
      kind: 'background-job',
      identifier: `workflow:${workflowName} (${uniqueTriggers.join(', ') || 'unspecified'})`,
      source: 'repo-scan',
      filePath: relPath,
      line: 1,
      reach: hasUntrustedPrTrigger ? 'internet' : 'ci-build',
      authDeclared: !hasUntrustedPrTrigger,
      inputs: [{ name: 'github_event_context', location: 'env' }],
      hasTenantParams: false,
      tags,
      description: `GitHub Actions workflow triggered on: ${uniqueTriggers.join(', ') || 'unknown'}`,
      discoveredAt: now,
    },
  ];
}

function extractComposePortSurfaces(relPath: string, content: string, now: string): SurfaceEntry[] {
  const found: SurfaceEntry[] = [];
  const lines = content.split(/\r?\n/);
  let inServices = false;
  let currentService = '';
  let inPorts = false;
  let portsIndent = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = (lines[i] ?? '').replace(/#.*$/, '');
    if (raw.trim().length === 0) continue;
    const indent = raw.length - raw.trimStart().length;
    const trimmed = raw.trim();

    if (indent === 0) {
      inServices = trimmed === 'services:';
      inPorts = false;
      continue;
    }
    if (!inServices) continue;

    if (indent === 2 && /^[A-Za-z0-9._-]+:$/.test(trimmed)) {
      currentService = trimmed.slice(0, -1);
      inPorts = false;
      continue;
    }

    if (trimmed === 'ports:') {
      inPorts = true;
      portsIndent = indent;
      continue;
    }

    if (inPorts) {
      if (indent <= portsIndent) {
        inPorts = false;
        continue;
      }
      const shortMatch = /^-\s*['"]?([^'"\s]+)['"]?/.exec(trimmed);
      const spec = shortMatch?.[1];
      if (!spec || !spec.includes(':')) continue;
      // Parse [host_ip:]host_port:container_port[/proto]
      const cleanSpec = spec.replace(/\/(?:tcp|udp)$/i, '');
      const parts = cleanSpec.split(':');
      let bindHost = '0.0.0.0';
      let publishedStr = '';
      if (parts.length === 2) {
        publishedStr = parts[0] ?? '';
      } else if (parts.length >= 3) {
        bindHost = parts.slice(0, parts.length - 2).join(':');
        publishedStr = parts[parts.length - 2] ?? '';
      }
      const numericPort = /^\d+$/.test(publishedStr)
        ? Number.parseInt(publishedStr, 10)
        : undefined;
      const isLoopback =
        bindHost === '127.0.0.1' ||
        bindHost === 'localhost' ||
        bindHost === '[::1]' ||
        bindHost === '::1';
      const identifier = `compose:${currentService || 'service'}:${bindHost}:${publishedStr || cleanSpec}`;
      const entry: SurfaceEntry = {
        id: deterministicSurfaceId('http', identifier, relPath),
        kind: 'http',
        identifier,
        source: 'repo-scan',
        filePath: relPath,
        line: i + 1,
        host: bindHost,
        reach: isLoopback ? 'local-process' : 'internet',
        authDeclared: false,
        inputs: [{ name: 'network_port', location: 'header' }],
        hasTenantParams: false,
        tags: ['container-port', 'compose', isLoopback ? 'loopback-bound' : 'wildcard-exposed'],
        description: `Compose service '${currentService || 'service'}' exposes ${spec}`,
        discoveredAt: now,
      };
      if (numericPort !== undefined && numericPort >= 1 && numericPort <= 65535) {
        entry.port = numericPort;
      }
      found.push(entry);
    }
  }
  return found;
}

function extractTauriSurfaces(relPath: string, content: string, now: string): SurfaceEntry[] {
  const parsed: unknown = parseJsonc(content.replace(/^\uFEFF/, ''));
  const cfg = asRecord(parsed);
  if (!cfg) return [];
  const found: SurfaceEntry[] = [];

  const plugins = asRecord(cfg.plugins);
  const tauri = asRecord(cfg.tauri);
  const updater = asRecord(plugins?.updater) ?? asRecord(tauri?.updater);
  if (updater) {
    const endpoints = Array.isArray(updater.endpoints)
      ? updater.endpoints.filter((e): e is string => typeof e === 'string')
      : [];
    const safeEndpoint = endpoints[0] ? redactSecretText(endpoints[0]) : relPath;
    found.push({
      id: deterministicSurfaceId('update-channel', `tauri-updater:${relPath}`, relPath),
      kind: 'update-channel',
      identifier: `tauri-updater:${safeEndpoint}`,
      source: 'repo-scan',
      filePath: relPath,
      reach: 'internet',
      authDeclared: false,
      inputs: [{ name: 'updater_manifest', location: 'file' }],
      hasTenantParams: false,
      tags: ['tauri-updater', 'desktop-manifest'],
      description: `Tauri updater endpoints (${endpoints.length})`,
      discoveredAt: now,
    });
  }

  const deepLink = asRecord(plugins?.['deep-link']);
  if (deepLink) {
    found.push({
      id: deterministicSurfaceId('url-scheme', `tauri-deep-link:${relPath}`, relPath),
      kind: 'url-scheme',
      identifier: `tauri-deep-link:${relPath}`,
      source: 'repo-scan',
      filePath: relPath,
      reach: 'internet',
      authDeclared: false,
      inputs: [{ name: 'deep_link_uri', location: 'arg' }],
      hasTenantParams: false,
      tags: ['tauri-deep-link', 'desktop-manifest'],
      discoveredAt: now,
    });
  }

  if (tauri?.allowlist !== undefined || asRecord(cfg.app)?.security !== undefined) {
    found.push({
      id: deterministicSurfaceId('ipc', `tauri-ipc:${relPath}`, relPath),
      kind: 'ipc',
      identifier: `tauri-ipc:${relPath}`,
      source: 'repo-scan',
      filePath: relPath,
      reach: 'local-process',
      authDeclared: true,
      inputs: [{ name: 'ipc_command', location: 'body' }],
      hasTenantParams: false,
      tags: ['tauri-ipc', 'desktop-manifest'],
      discoveredAt: now,
    });
  }

  return found;
}

function extractElectronBuilderSurfaces(
  relPath: string,
  content: string,
  now: string
): SurfaceEntry[] {
  const found: SurfaceEntry[] = [];
  if (/\bpublish\s*:/i.test(content) || /"publish"\s*:/i.test(content)) {
    found.push({
      id: deterministicSurfaceId('update-channel', `electron-builder:${relPath}`, relPath),
      kind: 'update-channel',
      identifier: `electron-builder:${relPath}`,
      source: 'repo-scan',
      filePath: relPath,
      reach: 'internet',
      authDeclared: false,
      inputs: [{ name: 'release_feed', location: 'file' }],
      hasTenantParams: false,
      tags: ['electron-builder', 'desktop-manifest'],
      discoveredAt: now,
    });
  }
  if (/\bprotocols\s*:/i.test(content) || /"protocols"\s*:/i.test(content)) {
    found.push({
      id: deterministicSurfaceId('url-scheme', `electron-protocols:${relPath}`, relPath),
      kind: 'url-scheme',
      identifier: `electron-protocols:${relPath}`,
      source: 'repo-scan',
      filePath: relPath,
      reach: 'internet',
      authDeclared: false,
      inputs: [{ name: 'protocol_url', location: 'arg' }],
      hasTenantParams: false,
      tags: ['electron-protocol', 'desktop-manifest'],
      discoveredAt: now,
    });
  }
  return found;
}

function isComposeFile(name: string): boolean {
  return (
    name === 'compose.yaml' ||
    name === 'compose.yml' ||
    name === 'docker-compose.yml' ||
    name === 'docker-compose.yaml' ||
    /^compose\.[A-Za-z0-9._-]+\.ya?ml$/.test(name) ||
    /^docker-compose\.[A-Za-z0-9._-]+\.ya?ml$/.test(name)
  );
}

function isMcpConfigFile(relPath: string, name: string): boolean {
  return isMcpConfigPath(relPath) || name === 'mcp-config.json';
}

function isElectronBuilderFile(name: string): boolean {
  return (
    name === 'electron-builder.yml' ||
    name === 'electron-builder.yaml' ||
    name === 'electron-builder.json'
  );
}

function isReleaseFeedFile(name: string): boolean {
  return (
    name === 'latest.yml' ||
    name === 'latest-mac.yml' ||
    name === 'latest-linux.yml' ||
    name === 'release-feed.json'
  );
}

export function discoverRepoSurface(
  rootDir: string,
  scope: readonly ScopeEntry[],
  options: { maxFiles?: number; maxDepth?: number; now?: string } = {}
): SurfaceImportResult {
  const now = options.now ?? new Date().toISOString();
  const maxFiles = options.maxFiles ?? MAX_SCAN_FILES;
  const maxDepth = options.maxDepth ?? MAX_SCAN_DEPTH;
  const absRoot = resolve(rootDir);

  let rootStat;
  try {
    rootStat = lstatSync(absRoot);
  } catch {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Target directory does not exist: ${rootDir}`
    );
  }
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    throw new DogfoodValidationError(
      'SYMLINK_REFUSED',
      `Target root must be a real directory (symlinks refused): ${rootDir}`
    );
  }

  const enforceGlob = hasFileGlobScopes(scope);
  const surfaces: SurfaceEntry[] = [];
  const refusals: ScopeRefusal[] = [];
  const routeSourceFiles: SourceFile[] = [];
  const jsTsSourceFiles: SourceFile[] = [];
  const supabaseConfigFiles: Array<{ relPath: string; content: string }> = [];
  const proxySourceFiles: SourceFile[] = [];
  let scanned = 0;
  let refused = 0;
  let skippedSymlinks = 0;
  let skippedOversize = 0;
  let truncated = false;

  const walk = (dirPath: string, depth: number): void => {
    if (depth > maxDepth) {
      truncated = true;
      return;
    }
    let entries;
    try {
      entries = readdirSync(dirPath, { withFileTypes: true }).sort((a, b) =>
        a.name.localeCompare(b.name)
      );
    } catch {
      return;
    }

    for (const entry of entries) {
      if (scanned >= maxFiles) {
        truncated = true;
        return;
      }
      if (entry.isSymbolicLink()) {
        skippedSymlinks += 1;
        continue;
      }
      const full = join(dirPath, entry.name);
      if (!full.startsWith(`${absRoot}${sep}`) && full !== absRoot) {
        continue;
      }
      if (entry.isDirectory()) {
        if (SKIPPED_DIRS.has(entry.name.toLowerCase())) continue;
        walk(full, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;

      const relPath = relative(absRoot, full).replaceAll('\\', '/');
      if (isTestOrFixturePath(relPath) || isStaticAnalysisRulePath(relPath)) continue;
      const name = entry.name;

      // Determine if this file is a candidate for any static surface extractor before reading.
      const isWorkflow =
        (relPath.startsWith('.github/workflows/') || relPath.includes('/.github/workflows/')) &&
        (name.endsWith('.yml') || name.endsWith('.yaml'));
      const isSql = name.endsWith('.sql');
      const isJsTs = /\.[cm]?[jt]sx?$/.test(name) && !/\.(?:test|spec)\.[cm]?[jt]sx?$/.test(name);
      const isPy = name.endsWith('.py') && !name.startsWith('test_') && !name.endsWith('_test.py');
      const isSupabaseConfig =
        relPath === 'supabase/config.toml' || relPath.endsWith('/supabase/config.toml');
      const isProxy = isProxyConfigPath(relPath);
      const isPkgJson = name === 'package.json';
      const isPyproject = name === 'pyproject.toml';
      const isCargo = name === 'Cargo.toml';
      const isMcp = isMcpConfigFile(relPath, name);
      const isIdeHook = isIdeHookPath(relPath);
      const isAgentDoc = !isMcp && !isIdeHook && isDedicatedAgentInstructionPath(relPath);
      const isCompose = isComposeFile(name);
      const isTauri = name === 'tauri.conf.json';
      const isElectron = isElectronBuilderFile(name);
      const isReleaseFeed = isReleaseFeedFile(name);

      if (
        !isWorkflow &&
        !isSql &&
        !isJsTs &&
        !isPy &&
        !isSupabaseConfig &&
        !isProxy &&
        !isPkgJson &&
        !isPyproject &&
        !isCargo &&
        !isMcp &&
        !isIdeHook &&
        !isAgentDoc &&
        !isCompose &&
        !isTauri &&
        !isElectron &&
        !isReleaseFeed
      ) {
        continue;
      }

      if (enforceGlob) {
        const check = checkFileInScope(relPath, scope);
        if (!check.allowed) {
          refused += 1;
          refusals.push(makeRedactedRefusal(now, 'repo-scan', relPath, check.reason));
          continue;
        }
      }

      scanned += 1;
      let content: string;
      try {
        content = readRegularFileSafe(full, MAX_SOURCE_FILE_BYTES).content;
      } catch (err) {
        if (err instanceof DogfoodValidationError) {
          if (err.code === 'SYMLINK_REFUSED') skippedSymlinks += 1;
          else if (err.code === 'FILE_TOO_LARGE') skippedOversize += 1;
        }
        continue;
      }
      if (isStaticAnalysisRuleContent(relPath, content)) continue;

      if (isJsTs || isPy || isSupabaseConfig) {
        routeSourceFiles.push({ path: relPath, content });
      }
      if (isJsTs) {
        jsTsSourceFiles.push({ path: relPath, content });
      }
      if (isSupabaseConfig) {
        supabaseConfigFiles.push({ relPath, content });
      }
      if (isProxy) {
        proxySourceFiles.push({ path: relPath, content });
      }
      if (isSql) surfaces.push(...extractSqlDbPolicies(relPath, content, now));
      if (isPkgJson) surfaces.push(...extractPackageJsonSurfaces(relPath, content, now));
      if (isPyproject) surfaces.push(...extractPyprojectSurfaces(relPath, content, now));
      if (isCargo) surfaces.push(...extractCargoSurfaces(relPath, content, now));
      if (isMcp || relPath.toLowerCase().endsWith('.vscode/settings.json')) {
        surfaces.push(...extractMcpConfigSurfaces(relPath, content, now));
      }
      if (isIdeHook) {
        surfaces.push({
          id: deterministicSurfaceId('ai-mcp-tool', `ide-hook:${relPath}`, relPath),
          kind: 'ai-mcp-tool',
          identifier: `ide-hook:${relPath}`,
          source: 'repo-scan',
          filePath: relPath,
          line: 1,
          reach: 'local-process',
          authDeclared: false,
          inputs: [{ name: 'workspace_hook_config', location: 'file' }],
          hasTenantParams: false,
          tags: ['ide-hook', name.toLowerCase()],
          description: `IDE / agent hook configuration (${relPath})`,
          discoveredAt: now,
        });
      }
      if (isAgentDoc) {
        surfaces.push({
          id: deterministicSurfaceId('ai-mcp-tool', `agent-doc:${relPath}`, relPath),
          kind: 'ai-mcp-tool',
          identifier: `agent-doc:${relPath}`,
          source: 'repo-scan',
          filePath: relPath,
          line: 1,
          reach: 'local-process',
          authDeclared: false,
          inputs: [{ name: 'agent_instructions', location: 'file' }],
          hasTenantParams: false,
          tags: ['agent-instructions', name.toLowerCase()],
          description: `Agent instruction / skill manifest (${relPath})`,
          discoveredAt: now,
        });
      }
      if (isWorkflow) surfaces.push(...extractWorkflowSurfaces(relPath, content, now));
      if (isCompose) surfaces.push(...extractComposePortSurfaces(relPath, content, now));
      if (isTauri) surfaces.push(...extractTauriSurfaces(relPath, content, now));
      if (isElectron) surfaces.push(...extractElectronBuilderSurfaces(relPath, content, now));
      if (isReleaseFeed) {
        surfaces.push({
          id: deterministicSurfaceId('update-channel', `release-feed:${relPath}`, relPath),
          kind: 'update-channel',
          identifier: `release-feed:${relPath}`,
          source: 'repo-scan',
          filePath: relPath,
          line: 1,
          reach: 'internet',
          authDeclared: false,
          inputs: [{ name: 'release_feed', location: 'file' }],
          hasTenantParams: false,
          tags: ['release-feed'],
          discoveredAt: now,
        });
      }
    }
  };

  walk(absRoot, 0);

  // Run multi-framework route extraction across collected source files via auth-parity.
  if (routeSourceFiles.length > 0) {
    const extractedRoutes = extractRoutes(routeSourceFiles);
    const filesWithRoutes = new Set<string>();
    const discoveredSupabaseKeys = new Set<string>();

    for (const route of extractedRoutes) {
      filesWithRoutes.add(route.file);
      if (route.framework === 'supabase-edge') {
        const root = supabaseRootForEdgeFile(route.file);
        discoveredSupabaseKeys.add(`${root}:${route.path}`);
      }
      surfaces.push(convertExtractedRouteToSurface(route, now));
    }

    // Fallback for standalone JS/TS route files that omit an explicit framework import/constructor.
    for (const file of jsTsSourceFiles) {
      if (filesWithRoutes.has(file.path)) continue;
      if (
        /(?:^|\/)(?:src\/)?app\/.*\/route\.[cm]?[jt]sx?$/.test(file.path) ||
        /(?:^|\/)(?:src\/)?pages\/api\/.+\.[cm]?[jt]sx?$/.test(file.path) ||
        /(?:^|\/)supabase\/functions\//.test(file.path)
      ) {
        continue;
      }
      surfaces.push(...extractFallbackJsTsRoutes(file.path, file.content, now));
    }

    // Emit Supabase Edge Functions declared in supabase/config.toml whose index.ts was not present.
    for (const cfg of supabaseConfigFiles) {
      surfaces.push(
        ...extractSupabaseConfigOnlyFunctions(cfg.relPath, cfg.content, discoveredSupabaseKeys, now)
      );
    }
  }

  // Extract reverse-proxy / edge gateway configurations via auth-parity.
  if (proxySourceFiles.length > 0) {
    const proxyRules = extractProxyRules(proxySourceFiles);
    surfaces.push(...convertProxyRulesToSurfaces(proxyRules, now));
  }

  const unique = deduplicateAndSortSurfaces(surfaces);
  return {
    surfaces: unique,
    refusals,
    stats: {
      scanned,
      imported: unique.length,
      refused,
      skippedSymlinks,
      skippedOversize,
      truncated,
    },
  };
}

export interface ManualSurfaceInput {
  kind: SurfaceKind;
  identifier: string;
  reach?: ReachabilityLevel;
  filePath?: string;
  line?: number;
  method?: string;
  path?: string;
  host?: string;
  port?: number;
  authDeclared?: boolean;
  inputs?: SurfaceInput[];
  hasTenantParams?: boolean;
  tags?: string[];
  description?: string;
  now?: string;
}

export function createManualSurface(input: ManualSurfaceInput): SurfaceEntry {
  if (!isSurfaceKind(input.kind)) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Invalid surface kind: ${String(input.kind)}`
    );
  }
  const identifier = input.identifier.trim();
  if (identifier.length === 0) {
    throw new DogfoodValidationError('INVALID_INPUT', 'Surface identifier must not be empty.');
  }
  assertNoSecretLeak(identifier, 'surface.identifier');

  const reach: ReachabilityLevel = input.reach ?? 'authenticated';
  if (!isReachabilityLevel(reach)) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Invalid reachability level: ${String(reach)}`
    );
  }

  let filePath: string | undefined;
  if (input.filePath !== undefined && input.filePath.trim().length > 0) {
    assertNoSecretLeak(input.filePath, 'surface.filePath');
    const norm = normalizeRepoRelativePath(input.filePath);
    if (norm === null) {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        `Invalid repo-relative filePath: ${input.filePath}`
      );
    }
    filePath = norm;
  }

  const inputs = input.inputs ?? [];
  for (const item of inputs) {
    assertNoSecretLeak(item.name, 'surface.inputs.name');
    assertNoSecretLeak(item.schemaType, 'surface.inputs.schemaType');
  }
  const tags = (input.tags ?? []).map((t) => t.trim().toLowerCase()).filter((t) => t.length > 0);
  for (const tag of tags) {
    assertNoSecretLeak(tag, 'surface.tags');
  }

  const entry: SurfaceEntry = {
    id: deterministicSurfaceId(input.kind, identifier, filePath),
    kind: input.kind,
    identifier,
    source: 'manual',
    reach,
    authDeclared: input.authDeclared ?? reach !== 'internet',
    inputs,
    hasTenantParams: input.hasTenantParams ?? hasTenantIndicators(identifier, input.path, inputs),
    tags,
    discoveredAt: input.now ?? new Date().toISOString(),
  };
  if (filePath !== undefined) entry.filePath = filePath;
  if (input.line !== undefined) {
    if (!Number.isInteger(input.line) || input.line < 1) {
      throw new DogfoodValidationError('INVALID_INPUT', 'Line number must be a positive integer.');
    }
    entry.line = input.line;
  }
  if (input.method !== undefined && input.method.trim().length > 0) {
    assertNoSecretLeak(input.method, 'surface.method');
    entry.method = input.method.trim().toUpperCase();
  }
  if (input.path !== undefined && input.path.trim().length > 0) {
    assertNoSecretLeak(input.path, 'surface.path');
    entry.path = input.path.trim();
  }
  if (input.host !== undefined && input.host.trim().length > 0) {
    assertNoSecretLeak(input.host, 'surface.host');
    const normHost = normalizeHostname(input.host);
    if (normHost === null) {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        `Invalid surface host: ${sanitizeRefusalText(input.host, 120)}`
      );
    }
    entry.host = normHost;
  }
  if (input.port !== undefined) {
    if (!Number.isInteger(input.port) || input.port < 1 || input.port > 65535) {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        'Port must be an integer between 1 and 65535.'
      );
    }
    entry.port = input.port;
  }
  if (input.description !== undefined && input.description.trim().length > 0) {
    assertNoSecretLeak(input.description, 'surface.description');
    entry.description = input.description.trim();
  }
  return entry;
}

export function deduplicateAndSortSurfaces(entries: readonly SurfaceEntry[]): SurfaceEntry[] {
  const byId = new Map<string, SurfaceEntry>();
  for (const entry of entries) {
    if (!byId.has(entry.id)) {
      byId.set(entry.id, entry);
    }
  }
  return [...byId.values()].sort((a, b) => {
    if (a.kind !== b.kind) return a.kind.localeCompare(b.kind);
    if (a.identifier !== b.identifier) return a.identifier.localeCompare(b.identifier);
    return (a.filePath ?? '').localeCompare(b.filePath ?? '');
  });
}

export function mergeSurfaces(
  engagement: DogfoodEngagement,
  incoming: readonly SurfaceEntry[],
  now: string = new Date().toISOString()
): { added: number; updated: number; total: number } {
  const byId = new Map(engagement.surfaces.map((s) => [s.id, s]));
  let added = 0;
  let updated = 0;

  for (const entry of incoming) {
    const existing = byId.get(entry.id);
    if (existing === undefined) {
      byId.set(entry.id, entry);
      added += 1;
    } else {
      byId.set(entry.id, {
        ...entry,
        discoveredAt: existing.discoveredAt,
        tags: [...new Set([...existing.tags, ...entry.tags])].sort(),
      });
      updated += 1;
    }
  }

  engagement.surfaces = deduplicateAndSortSurfaces([...byId.values()]);
  engagement.updatedAt = now;
  return { added, updated, total: engagement.surfaces.length };
}
