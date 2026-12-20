// Deterministic multi-surface static mapper for OpenAPI 3.x / Swagger 2.x,
// bounded JSONL surface imports, and symlink-safe single-fd (O_NOFOLLOW +
// fstatSync) static repository discovery across HTTP, RLS SQL, CLI, AI/MCP,
// CI/CD workflows, container ports, update channels, and dependencies.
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
  readFileSync,
} from 'node:fs';
import { basename, join, relative, resolve, sep } from 'node:path';
import {
  checkFileInScope,
  checkUrlInScope,
  hasBarePathPrefixScopes,
  hasFileGlobScopes,
  hasNetworkScopes,
  matchPathPrefix,
  normalizeRepoRelativePath,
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
  isInputLocation,
  isReachabilityLevel,
  isSurfaceKind,
} from './types.js';

export const MAX_SOURCE_FILE_BYTES = 512 * 1024;
export const MAX_IMPORT_BYTES = 4 * 1024 * 1024;
export const MAX_JSONL_LINES = 5000;
export const MAX_SCAN_FILES = 5000;
export const MAX_SCAN_DEPTH = 16;

const SKIPPED_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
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
]);

const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

const TENANT_PARAM_RE =
  /(?:^|[_/-])(?:id|uuid|org|org_?id|organization_?id|tenant|tenant_?id|account|account_?id|project|project_?id|workspace|workspace_?id|user|user_?id|member|member_?id|team|team_?id|owner|owner_?id|file_?id|doc_?id|document_?id|order_?id|invoice_?id|customer_?id|key_?id|share_?id)(?:$|[_/-])/i;

const AUTH_HINT_RE =
  /\b(?:auth|requireAuth|requireSession|requireUser|requireAdmin|verifyJwt|verifyToken|jwt|bearer|session|authenticated|login_required|Depends\s*\(\s*[a-zA-Z0-9_]*(?:user|auth|session|token|principal|admin)|Security\s*\(|guard|protect)\b/i;

const ADMIN_HINT_RE = /(?:^|\/)(?:admin|internal|ops|billing|system|manage|superuser)(?:\/|$)/i;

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

/**
 * Symlink-safe, bounded single-descriptor file reader using O_NOFOLLOW + fstatSync
 * to prevent TOCTOU swaps and symlink escapes.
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
    const content = readFileSync(fd, 'utf8');
    return { content, size: info.size };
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

function parseServerOrigin(rawUrl: string): {
  url: string;
  host?: string;
  port?: number;
  basePath: string;
} {
  const trimmed = rawUrl.trim();
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    try {
      const parsed = new URL(trimmed);
      const port =
        parsed.port !== ''
          ? Number.parseInt(parsed.port, 10)
          : parsed.protocol === 'https:'
            ? 443
            : 80;
      return {
        url: `${parsed.protocol}//${parsed.host}${parsed.pathname.replace(/\/+$/, '')}`,
        host: parsed.hostname.toLowerCase(),
        port,
        basePath: parsed.pathname || '/',
      };
    } catch {
      return { url: trimmed, basePath: '/' };
    }
  }
  return { url: trimmed, basePath: trimmed.startsWith('/') ? trimmed : '/' };
}

function resolveOpenApiServers(doc: Record<string, unknown>): string[] {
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
    const scheme = schemes.includes('https') ? 'https' : (schemes[0] ?? 'https');
    const basePath = typeof doc.basePath === 'string' ? doc.basePath : '';
    return [`${scheme}://${doc.host.trim()}${basePath}`];
  }
  return [];
}

function extractOpenApiInputs(
  pathParams: unknown,
  opParams: unknown,
  requestBody: unknown
): SurfaceInput[] {
  const inputs: SurfaceInput[] = [];
  const seen = new Set<string>();
  const allParams: unknown[] = [
    ...(Array.isArray(pathParams) ? (pathParams as unknown[]) : []),
    ...(Array.isArray(opParams) ? (opParams as unknown[]) : []),
  ];

  for (const raw of allParams) {
    const param = asRecord(raw);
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
    const input: SurfaceInput = {
      name: param.name,
      location,
    };
    if (typeof param.required === 'boolean') input.required = param.required;
    if (schema && typeof schema.type === 'string') input.schemaType = schema.type;
    else if (typeof param.type === 'string') input.schemaType = param.type;
    inputs.push(input);
  }

  const body = asRecord(requestBody);
  const content = body ? asRecord(body.content) : null;
  if (content) {
    const jsonMedia =
      asRecord(content['application/json']) ??
      asRecord(content['multipart/form-data']) ??
      asRecord(Object.values(content)[0]);
    const schema = jsonMedia ? asRecord(jsonMedia.schema) : null;
    const properties = schema ? asRecord(schema.properties) : null;
    const requiredList = Array.isArray(schema?.required)
      ? new Set(schema.required.filter((r): r is string => typeof r === 'string'))
      : new Set<string>();
    if (properties) {
      for (const [propName, rawProp] of Object.entries(properties)) {
        const key = `body:${propName}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const prop = asRecord(rawProp);
        const input: SurfaceInput = {
          name: propName,
          location: 'body',
          required: requiredList.has(propName),
        };
        if (prop && typeof prop.type === 'string') input.schemaType = prop.type;
        inputs.push(input);
      }
    } else if (schema) {
      const key = 'body:payload';
      if (!seen.has(key)) {
        const input: SurfaceInput = {
          name: 'payload',
          location: 'body',
          required: body?.required === true,
        };
        if (typeof schema.type === 'string') input.schemaType = schema.type;
        inputs.push(input);
      }
    }
  }

  return inputs;
}

function extractSecuritySchemes(securityField: unknown): string[] | undefined {
  if (!Array.isArray(securityField)) return undefined;
  const schemes: string[] = [];
  for (const item of securityField) {
    const rec = asRecord(item);
    if (!rec) continue;
    for (const key of Object.keys(rec)) {
      if (!schemes.includes(key)) schemes.push(key);
    }
  }
  return schemes;
}

export function importOpenApiSurface(
  docInput: string | Record<string, unknown>,
  scope: readonly ScopeEntry[],
  options: { source?: string; now?: string } = {}
): SurfaceImportResult {
  const now = options.now ?? new Date().toISOString();
  const source = options.source ?? 'openapi';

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

  const topSecurity = extractSecuritySchemes(doc.security) ?? [];
  const rawServers = resolveOpenApiServers(doc);
  const refusals: ScopeRefusal[] = [];
  const enforceNetwork = hasNetworkScopes(scope);
  const enforceBarePath = hasBarePathPrefixScopes(scope);

  // Filter declared absolute servers first so out-of-scope servers are explicitly logged.
  const activeServers: ReturnType<typeof parseServerOrigin>[] = [];
  for (const rawUrl of rawServers) {
    const parsedServer = parseServerOrigin(rawUrl);
    if ((rawUrl.startsWith('http://') || rawUrl.startsWith('https://')) && enforceNetwork) {
      const check = checkUrlInScope(rawUrl, scope);
      if (!check.allowed) {
        // Only reject at server level if host/port itself is out of scope;
        // path-prefix might match on a deeper operation path.
        const hostPortTarget =
          parsedServer.host !== undefined && parsedServer.port !== undefined
            ? `${parsedServer.host}:${parsedServer.port}`
            : rawUrl;
        const originCheck = checkUrlInScope(
          `${new URL(rawUrl).protocol}//${hostPortTarget}/`,
          scope
        );
        if (!originCheck.allowed && !check.reason.includes('path')) {
          refusals.push({
            timestamp: now,
            source,
            target: rawUrl,
            reason: check.reason,
            count: 1,
          });
          continue;
        }
      }
    }
    activeServers.push(parsedServer);
  }

  // If OpenAPI explicitly declared absolute servers and ALL were refused by scope, drop all operations.
  const allServersRefused = rawServers.length > 0 && activeServers.length === 0;
  const effectiveServers =
    activeServers.length > 0
      ? activeServers
      : allServersRefused
        ? []
        : [{ url: '', basePath: '/' }];

  const surfaces: SurfaceEntry[] = [];
  let scanned = 0;
  let refused = refusals.length;

  for (const [rawPath, rawPathItem] of Object.entries(pathsObj)) {
    const pathItem = asRecord(rawPathItem);
    if (!pathItem) continue;
    for (const [rawMethod, rawOp] of Object.entries(pathItem)) {
      const method = rawMethod.toUpperCase();
      if (!HTTP_METHODS.has(method)) continue;
      const op = asRecord(rawOp);
      if (!op) continue;
      scanned += 1;

      if (allServersRefused) {
        refused += 1;
        refusals.push({
          timestamp: now,
          source,
          target: `${method} ${rawPath}`,
          reason: 'All declared OpenAPI servers are outside configured scope.',
          count: 1,
        });
        continue;
      }

      for (const srv of effectiveServers) {
        const fullPath = joinUrlPath(srv.basePath, rawPath);
        const fullUrl =
          srv.url.startsWith('http://') || srv.url.startsWith('https://')
            ? `${new URL(srv.url).origin}${fullPath}`
            : undefined;

        if (fullUrl !== undefined && (enforceNetwork || enforceBarePath)) {
          const check = checkUrlInScope(fullUrl, scope);
          if (!check.allowed) {
            refused += 1;
            refusals.push({
              timestamp: now,
              source,
              target: `${method} ${fullUrl}`,
              reason: check.reason,
              count: 1,
            });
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
            refusals.push({
              timestamp: now,
              source,
              target: `${method} ${fullPath}`,
              reason: `Path '${fullPath}' is outside configured path-prefix scope.`,
              count: 1,
            });
            continue;
          }
        }

        const opSecurity = extractSecuritySchemes(op.security);
        // OpenAPI spec: `security: []` explicitly disables top-level security.
        const effectiveSchemes = opSecurity !== undefined ? opSecurity : topSecurity;
        const authDeclared = effectiveSchemes.length > 0;
        const inputs = extractOpenApiInputs(pathItem.parameters, op.parameters, op.requestBody);
        const tags = Array.isArray(op.tags)
          ? op.tags
              .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
              .map((t) => t.trim().toLowerCase())
          : [];
        if (!tags.includes('openapi')) tags.push('openapi');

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
        if (typeof op.summary === 'string' && op.summary.trim().length > 0) {
          entry.description = op.summary.trim();
        } else if (typeof op.operationId === 'string' && op.operationId.trim().length > 0) {
          entry.description = op.operationId.trim();
        }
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
      truncated: false,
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
    let host =
      typeof obj.host === 'string' && obj.host.trim().length > 0
        ? obj.host.trim().toLowerCase()
        : undefined;
    let port =
      typeof obj.port === 'number' &&
      Number.isInteger(obj.port) &&
      obj.port >= 1 &&
      obj.port <= 65535
        ? obj.port
        : undefined;
    let pathStr =
      typeof obj.path === 'string' && obj.path.trim().length > 0 ? obj.path.trim() : undefined;
    const filePathRaw =
      typeof obj.filePath === 'string' && obj.filePath.trim().length > 0
        ? obj.filePath.trim()
        : undefined;

    if (urlStr !== undefined) {
      if (enforceNetwork || enforceBarePath) {
        const res = checkUrlInScope(urlStr, scope);
        if (!res.allowed) {
          refused += 1;
          refusals.push({ timestamp: now, source, target: urlStr, reason: res.reason, count: 1 });
          continue;
        }
      }
      try {
        const parsedUrl = new URL(urlStr);
        host = host ?? parsedUrl.hostname.toLowerCase();
        port =
          port ??
          (parsedUrl.port !== ''
            ? Number.parseInt(parsedUrl.port, 10)
            : parsedUrl.protocol === 'https:'
              ? 443
              : 80);
        pathStr = pathStr ?? (parsedUrl.pathname || '/');
      } catch {
        throw new DogfoodValidationError('INVALID_INPUT', `Invalid 'url' on line ${lineNo}.`);
      }
    } else if (host !== undefined && enforceNetwork) {
      const target =
        port !== undefined
          ? `https://${host}:${port}${pathStr ?? '/'}`
          : `https://${host}${pathStr ?? '/'}`;
      const res = checkUrlInScope(target, scope);
      if (!res.allowed) {
        refused += 1;
        refusals.push({
          timestamp: now,
          source,
          target: host + (port ? `:${port}` : ''),
          reason: res.reason,
          count: 1,
        });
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
        refusals.push({
          timestamp: now,
          source,
          target: pathStr,
          reason: `Path '${pathStr}' is outside configured path-prefix scope.`,
          count: 1,
        });
        continue;
      }
    }

    let normalizedFile: string | undefined;
    if (filePathRaw !== undefined) {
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
          refusals.push({
            timestamp: now,
            source,
            target: norm,
            reason: fileCheck.reason,
            count: 1,
          });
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

function extractJsTsHttpRoutes(relPath: string, content: string, now: string): SurfaceEntry[] {
  const found: SurfaceEntry[] = [];
  // Express / Hono / Fastify shorthand routes
  const routeRe =
    /\b(?:app|router|server|api|hono|fastify|routes|subApp)\.(get|post|put|patch|delete|options|head)\s*\(\s*['"`]([^'"`\r\n]{1,240})['"`]/gi;
  for (const match of content.matchAll(routeRe)) {
    const rawMethod = match[1];
    const routePath = match[2];
    if (!rawMethod || !routePath || !routePath.startsWith('/')) continue;
    const method = rawMethod.toUpperCase();
    const idx = match.index ?? 0;
    const line = lineNumberAt(content, idx);
    const context = content.slice(Math.max(0, idx - 160), Math.min(content.length, idx + 280));
    const authDeclared = AUTH_HINT_RE.test(context);
    const isAdmin = ADMIN_HINT_RE.test(routePath);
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

  // Next.js App Router (app/**/route.ts)
  const nextAppMatch = /(?:^|\/)app(\/.*)?\/route\.[cm]?[jt]sx?$/.exec(relPath);
  if (nextAppMatch) {
    const rawRoute = (nextAppMatch[1] ?? '/').replace(/\/\([^)]+\)/g, '') || '/';
    const routePath = rawRoute
      .replace(/\[\.\.\.([^\]]+)\]/g, ':$1')
      .replace(/\[([^\]]+)\]/g, ':$1');
    const nextHandlerRe =
      /\bexport\s+(?:async\s+function|const)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g;
    for (const match of content.matchAll(nextHandlerRe)) {
      const method = match[1];
      if (!method) continue;
      const idx = match.index ?? 0;
      const line = lineNumberAt(content, idx);
      const context = content.slice(idx, Math.min(content.length, idx + 400));
      const authDeclared = AUTH_HINT_RE.test(context);
      const isAdmin = ADMIN_HINT_RE.test(routePath);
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
        tags: ['nextjs-route'],
        discoveredAt: now,
      });
    }
  }

  return found;
}

function extractPythonHttpRoutes(relPath: string, content: string, now: string): SurfaceEntry[] {
  const found: SurfaceEntry[] = [];
  // FastAPI / Flask decorators
  const pyRouteRe =
    /@(?:app|router|api|bp|blueprint)\.(get|post|put|patch|delete|options|head|route)\s*\(\s*['"]([^'"\r\n]{1,240})['"]([^)\r\n]{0,200})\)/gi;
  for (const match of content.matchAll(pyRouteRe)) {
    const verb = (match[1] ?? '').toLowerCase();
    const routePath = match[2];
    const extra = match[3] ?? '';
    if (!routePath || !routePath.startsWith('/')) continue;
    const idx = match.index ?? 0;
    const line = lineNumberAt(content, idx);
    const context = content.slice(idx, Math.min(content.length, idx + 400));
    const authDeclared = AUTH_HINT_RE.test(context);
    const isAdmin = ADMIN_HINT_RE.test(routePath);
    const inputs = extractPathParamsFromPattern(routePath);

    let methods: string[];
    if (verb === 'route') {
      const methodsMatch = /methods\s*=\s*\[([^\]]+)\]/.exec(extra);
      if (methodsMatch?.[1]) {
        methods = [...methodsMatch[1].matchAll(/['"]([A-Za-z]+)['"]/g)]
          .map((m) => (m[1] ?? '').toUpperCase())
          .filter((m) => HTTP_METHODS.has(m));
        if (methods.length === 0) methods = ['GET'];
      } else {
        methods = ['GET'];
      }
    } else {
      methods = [verb.toUpperCase()];
    }

    for (const method of methods) {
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
        tags: ['python-http-route'],
        discoveredAt: now,
      });
    }
  }
  return found;
}

function extractSupabaseEdgeFunctions(
  relPath: string,
  content: string,
  now: string
): SurfaceEntry[] {
  const found: SurfaceEntry[] = [];
  const lines = content.split(/\r?\n/);
  let currentFn: string | null = null;
  let fnLine = 1;
  let verifyJwt: boolean | null = null;

  const flush = (): void => {
    if (currentFn === null) return;
    const routePath = `/functions/v1/${currentFn}`;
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
    currentFn = null;
    verifyJwt = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = (lines[i] ?? '').trim();
    const sectionMatch = /^\[functions\.([A-Za-z0-9_-]+)\]$/.exec(trimmed);
    if (sectionMatch?.[1]) {
      flush();
      currentFn = sectionMatch[1];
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
    parsed = JSON.parse(content);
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
          description: `Python script entrypoint -> ${m[2] ?? ''}`,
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

function extractMcpConfigSurfaces(relPath: string, content: string, now: string): SurfaceEntry[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  const obj = asRecord(parsed);
  if (!obj) return [];
  const servers = asRecord(obj.mcpServers) ?? asRecord(obj.servers);
  if (!servers) return [];
  const found: SurfaceEntry[] = [];
  for (const [name, rawCfg] of Object.entries(servers)) {
    const cfg = asRecord(rawCfg);
    if (!cfg) continue;
    const rawType =
      typeof cfg.type === 'string'
        ? cfg.type.toLowerCase()
        : typeof cfg.url === 'string'
          ? 'http'
          : 'stdio';
    const isRemote = rawType === 'http' || rawType === 'sse' || typeof cfg.url === 'string';
    const identifier = `mcp:${name}`;
    found.push({
      id: deterministicSurfaceId('ai-mcp-tool', identifier, relPath),
      kind: 'ai-mcp-tool',
      identifier,
      source: 'repo-scan',
      filePath: relPath,
      reach: isRemote ? 'authenticated' : 'local-process',
      authDeclared: isRemote,
      inputs: [{ name: 'tool_arguments', location: 'tool-param' }],
      hasTenantParams: isRemote,
      tags: ['mcp-server', `transport-${rawType}`],
      description: `MCP server '${name}' (${rawType} transport)`,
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
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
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
    found.push({
      id: deterministicSurfaceId('update-channel', `tauri-updater:${relPath}`, relPath),
      kind: 'update-channel',
      identifier: `tauri-updater:${endpoints[0] ?? relPath}`,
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
  return (
    name === '.mcp.json' ||
    name === 'mcp.json' ||
    name === 'mcp-config.json' ||
    relPath === '.cursor/mcp.json' ||
    relPath.endsWith('/.cursor/mcp.json')
  );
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
        if (SKIPPED_DIRS.has(entry.name)) continue;
        walk(full, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;

      const relPath = relative(absRoot, full).replaceAll('\\', '/');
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
      const isPkgJson = name === 'package.json';
      const isPyproject = name === 'pyproject.toml';
      const isCargo = name === 'Cargo.toml';
      const isMcp = isMcpConfigFile(relPath, name);
      const isAgentDoc = name === 'AGENTS.md' || name === 'SKILL.md' || name === 'CLAUDE.md';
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
        !isPkgJson &&
        !isPyproject &&
        !isCargo &&
        !isMcp &&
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
          refusals.push({
            timestamp: now,
            source: 'repo-scan',
            target: relPath,
            reason: check.reason,
            count: 1,
          });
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

      if (isJsTs) surfaces.push(...extractJsTsHttpRoutes(relPath, content, now));
      if (isPy) surfaces.push(...extractPythonHttpRoutes(relPath, content, now));
      if (isSupabaseConfig) surfaces.push(...extractSupabaseEdgeFunctions(relPath, content, now));
      if (isSql) surfaces.push(...extractSqlDbPolicies(relPath, content, now));
      if (isPkgJson) surfaces.push(...extractPackageJsonSurfaces(relPath, content, now));
      if (isPyproject) surfaces.push(...extractPyprojectSurfaces(relPath, content, now));
      if (isCargo) surfaces.push(...extractCargoSurfaces(relPath, content, now));
      if (isMcp) surfaces.push(...extractMcpConfigSurfaces(relPath, content, now));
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
  const reach: ReachabilityLevel = input.reach ?? 'authenticated';
  if (!isReachabilityLevel(reach)) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Invalid reachability level: ${String(reach)}`
    );
  }

  let filePath: string | undefined;
  if (input.filePath !== undefined && input.filePath.trim().length > 0) {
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
  const entry: SurfaceEntry = {
    id: deterministicSurfaceId(input.kind, identifier, filePath),
    kind: input.kind,
    identifier,
    source: 'manual',
    reach,
    authDeclared: input.authDeclared ?? reach !== 'internet',
    inputs,
    hasTenantParams: input.hasTenantParams ?? hasTenantIndicators(identifier, input.path, inputs),
    tags: (input.tags ?? []).map((t) => t.trim().toLowerCase()).filter((t) => t.length > 0),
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
    entry.method = input.method.trim().toUpperCase();
  }
  if (input.path !== undefined && input.path.trim().length > 0) entry.path = input.path.trim();
  if (input.host !== undefined && input.host.trim().length > 0) {
    entry.host = input.host.trim().toLowerCase();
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
