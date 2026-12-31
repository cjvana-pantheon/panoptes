import { readFileSync } from 'node:fs';
import {
  mcpToolName,
  mcpTools,
  permitsOperation,
  registry,
  scopesForRole,
} from '@panoptes/capabilities';
import { ACCOUNT_ROLES, ERROR_CODES, SIEM_PARSER_FORMATS, serviceScopes } from '@panoptes/core';
import { describe, expect, it } from 'vitest';
import { inputJsonSchema } from '../apps/api/src/request.js';
import { cookieName } from '../apps/api/src/session.js';
import {
  buildOpenApiDocument,
  checkOpenApiFile,
  renderOpenApiJson,
  type OpenApiCapabilityExtension,
  type OpenApiDocument,
} from './openapi.js';
import { outputSchema } from './reference.js';

const VALID_HTTP_METHODS = new Set([
  'get',
  'put',
  'post',
  'delete',
  'options',
  'head',
  'patch',
  'trace',
]);

const publishedRaw = readFileSync(new URL('../docs/openapi.json', import.meta.url), 'utf8');
const publishedDoc = JSON.parse(publishedRaw) as OpenApiDocument;

function resolveJsonPointer(root: unknown, pointer: string): unknown {
  if (!pointer.startsWith('#/')) return undefined;
  const parts = pointer
    .slice(2)
    .split('/')
    .map((segment) => segment.replaceAll('~1', '/').replaceAll('~0', '~'));
  let current: unknown = root;
  for (const part of parts) {
    if (current === null || typeof current !== 'object' || !(part in current)) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

function collectRefs(node: unknown, refs: string[]): void {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) collectRefs(item, refs);
    return;
  }
  for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
    if (key === '$ref' && typeof val === 'string') {
      refs.push(val);
    } else {
      collectRefs(val, refs);
    }
  }
}

function containsNestedDollarSchema(node: unknown, depth = 0): boolean {
  if (!node || typeof node !== 'object') return false;
  if (Array.isArray(node)) {
    return node.some((item) => containsNestedDollarSchema(item, depth + 1));
  }
  for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
    if (key === '$schema' && depth > 0) return true;
    if (containsNestedDollarSchema(val, depth + 1)) return true;
  }
  return false;
}

function stripSchemaKeyword(node: unknown): unknown {
  if (!node || typeof node !== 'object') return node;
  if (Array.isArray(node)) return node.map((item) => stripSchemaKeyword(item));
  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
    if (key === '$schema' || val === undefined) continue;
    out[key] = stripSchemaKeyword(val);
  }
  return out;
}

describe('Panoptes OpenAPI 3.1.0 specification generator', () => {
  it('reproduces docs/openapi.json byte for byte and rejects drift', async () => {
    const rendered = await renderOpenApiJson();
    expect(publishedRaw).toBe(rendered);
    await expect(checkOpenApiFile(rendered)).resolves.toBeUndefined();
    await expect(checkOpenApiFile(rendered.slice(0, -1))).rejects.toThrow('scripts/openapi.ts');
  });

  it('generates deterministic output with stable key ordering across repeated calls', async () => {
    const first = await renderOpenApiJson();
    const second = await renderOpenApiJson();
    expect(first).toBe(second);
    const pathKeys = Object.keys(publishedDoc.paths);
    expect(pathKeys).toEqual([...pathKeys].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)));
  });

  it('satisfies OpenAPI 3.1.0 structural, tag, security, ref, and parameter invariants', () => {
    expect(publishedDoc.openapi).toBe('3.1.0');
    expect(publishedDoc.jsonSchemaDialect).toBe('https://json-schema.org/draft/2020-12/schema');
    expect(publishedDoc.info.title).toBe('Panoptes API');
    expect(publishedDoc.info.version).toMatch(/^\d+\.\d+\.\d+/);
    expect(publishedDoc.info.license).toEqual({ name: 'MIT', identifier: 'MIT' });
    expect(publishedDoc.servers.length).toBeGreaterThanOrEqual(2);
    for (const server of publishedDoc.servers) {
      expect(() => new URL(server.url)).not.toThrow();
    }

    const securitySchemes = publishedDoc.components.securitySchemes;
    expect(securitySchemes).toHaveProperty('BearerAuth');
    expect(securitySchemes).toHaveProperty('SessionCookie');
    expect(securitySchemes.BearerAuth).toMatchObject({ type: 'http', scheme: 'bearer' });
    expect(securitySchemes.SessionCookie).toMatchObject({
      type: 'apiKey',
      in: 'cookie',
      name: cookieName,
    });
    expect(publishedDoc.components.schemas.ErrorCode).toEqual({
      enum: [...ERROR_CODES],
      type: 'string',
    });

    const tagNames = publishedDoc.tags.map((tag) => tag.name);
    expect(new Set(tagNames).size).toBe(tagNames.length);
    expect(tagNames).toEqual([...tagNames].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)));
    const declaredTags = new Set(tagNames);
    const declaredSchemes = new Set(Object.keys(securitySchemes));

    const seenOperationIds = new Set<string>();
    for (const [pathKey, pathItem] of Object.entries(publishedDoc.paths)) {
      expect(pathKey.startsWith('/'), pathKey).toBe(true);
      const templateParams = [...pathKey.matchAll(/\{([^}]+)\}/g)].map((m) => m[1] ?? '');

      for (const [method, operation] of Object.entries(pathItem)) {
        expect(VALID_HTTP_METHODS.has(method), `${method} ${pathKey}`).toBe(true);
        const opId = operation.operationId;
        expect(typeof opId === 'string' && opId.length > 0, `${method} ${pathKey}`).toBe(true);
        const opIdStr = typeof opId === 'string' ? opId : '';
        expect(seenOperationIds.has(opIdStr), `duplicate operationId ${opIdStr}`).toBe(false);
        seenOperationIds.add(opIdStr);

        const opTags = operation.tags as string[] | undefined;
        expect(Array.isArray(opTags) && opTags.length > 0, `${method} ${pathKey}`).toBe(true);
        for (const tag of opTags ?? []) {
          expect(declaredTags.has(tag), `undeclared tag ${tag} on ${method} ${pathKey}`).toBe(true);
        }

        const opSecurity = operation.security as Array<Record<string, string[]>> | undefined;
        expect(Array.isArray(opSecurity), `explicit security on ${method} ${pathKey}`).toBe(true);
        for (const requirement of opSecurity ?? []) {
          for (const schemeName of Object.keys(requirement)) {
            expect(
              declaredSchemes.has(schemeName),
              `undeclared securityScheme ${schemeName} on ${method} ${pathKey}`
            ).toBe(true);
          }
        }

        const responses = operation.responses as Record<string, unknown> | undefined;
        expect(
          responses && Object.keys(responses).length > 0,
          `responses on ${method} ${pathKey}`
        ).toBe(true);

        const params = (operation.parameters as Array<Record<string, unknown>> | undefined) ?? [];
        for (const tplParam of templateParams) {
          expect(
            params.some(
              (param) => param.in === 'path' && param.name === tplParam && param.required === true
            ),
            `path parameter ${tplParam} on ${method} ${pathKey}`
          ).toBe(true);
        }
      }
    }

    const refs: string[] = [];
    collectRefs(publishedDoc, refs);
    expect(refs.length).toBeGreaterThan(0);
    for (const ref of refs) {
      expect(resolveJsonPointer(publishedDoc, ref), `unresolved $ref ${ref}`).toBeDefined();
    }

    expect(containsNestedDollarSchema(publishedDoc)).toBe(false);
  });

  it('covers all core HTTP/auth/MCP/OTLP routes and stays in exact sync with the capability registry', () => {
    const requiredCoreRoutes: Array<[string, string]> = [
      ['/healthz', 'get'],
      ['/auth/oidc/status', 'get'],
      ['/auth/oidc/start', 'get'],
      ['/auth/oidc/callback', 'get'],
      ['/api/v1/site-config', 'get'],
      ['/api/v1/auth/methods', 'get'],
      ['/api/v1/auth/oidc/test', 'post'],
      ['/api/v1/auth/passkey/login/options', 'post'],
      ['/api/v1/auth/passkey/login/verify', 'post'],
      ['/api/v1/session', 'get'],
      ['/api/v1/session', 'post'],
      ['/api/v1/session', 'delete'],
      ['/api/v1/session/access', 'post'],
      ['/api/v1/session/password', 'post'],
      ['/api/v1/account/security', 'get'],
      ['/api/v1/account/password', 'put'],
      ['/api/v1/account/password', 'delete'],
      ['/api/v1/account/passkeys/options', 'post'],
      ['/api/v1/account/passkeys/verify', 'post'],
      ['/api/v1/account/passkeys/{id}', 'delete'],
      ['/api/v1/mcp/onboarding', 'get'],
      ['/api/v1/capabilities', 'get'],
      ['/api/v1/usage', 'get'],
      ['/api/v1/usage/event', 'post'],
      ['/api/v1/chatgpt', 'post'],
      ['/mcp', 'post'],
      ['/v1/logs', 'post'],
      ['/v1/siem/ingest', 'post'],
      ['/v1/edr/ingest', 'post'],
      ['/v1/edr/heartbeat', 'post'],
    ];

    for (const [pathKey, method] of requiredCoreRoutes) {
      expect(
        publishedDoc.paths[pathKey]?.[method],
        `${method.toUpperCase()} ${pathKey}`
      ).toBeDefined();
    }

    for (const telemetryPath of ['/v1/siem/ingest', '/v1/edr/ingest', '/v1/edr/heartbeat']) {
      const op = publishedDoc.paths[telemetryPath]?.post;
      expect(op?.tags, telemetryPath).toEqual(['telemetry']);
      expect(op?.security, telemetryPath).toEqual([{ BearerAuth: [] }]);
    }

    expect(publishedDoc.paths['/mcp']?.post?.['x-panoptes-mcp']).toMatchObject({
      protocol_version: '2025-11-25',
      stateless: true,
      tool_count: mcpTools.size,
      transport: 'streamable-http',
    });

    const capabilityPaths = Object.keys(publishedDoc.paths).filter((p) =>
      p.startsWith('/api/v1/capabilities/')
    );
    expect(capabilityPaths.length).toBe(registry.length);

    for (const entry of registry) {
      const pathKey = `/api/v1/capabilities/${entry.name}`;
      const op = publishedDoc.paths[pathKey]?.post;
      expect(op, pathKey).toBeDefined();
      expect(op?.operationId).toBe(entry.name);
      expect(op?.summary).toBe(entry.title);

      const expectedToolName = mcpToolName(entry);
      const isMcp = mcpTools.get(expectedToolName) === entry;
      const expectedRoles = ACCOUNT_ROLES.filter((role) =>
        permitsOperation({ kind: 'account', id: '', scopes: scopesForRole(role) }, entry)
      );
      const expectedAccountOnly = entry.accountOnly === true;
      const expectedServiceAllowed =
        !expectedAccountOnly && serviceScopes.some((scope) => scope === entry.scope);

      const ext = op?.['x-panoptes-capability'] as unknown as OpenApiCapabilityExtension;
      expect(ext, entry.name).toEqual({
        account_only: expectedAccountOnly,
        mcp: isMcp,
        mcp_name: isMcp ? expectedToolName : null,
        name: entry.name,
        roles: expectedRoles,
        scope: entry.scope,
        service_token_allowed: expectedServiceAllowed,
        write: entry.write,
      });

      const expectedSecurity = expectedAccountOnly
        ? [{ SessionCookie: [] }]
        : [{ BearerAuth: [] }, { SessionCookie: [] }];
      expect(op?.security, entry.name).toEqual(expectedSecurity);

      const reqSchema = (
        op?.requestBody as { content: { 'application/json': { schema: unknown } } }
      ).content['application/json'].schema;
      expect(reqSchema, `${entry.name} input schema`).toEqual(
        stripSchemaKeyword(inputJsonSchema(entry))
      );

      const res200Schema = (
        op?.responses as Record<
          string,
          { content: { 'application/json': { schema: { properties: { result: unknown } } } } }
        >
      )['200']?.content['application/json'].schema.properties.result;
      expect(res200Schema, `${entry.name} output schema`).toEqual(
        stripSchemaKeyword(outputSchema(entry.output))
      );
    }

    const liveDoc = buildOpenApiDocument();
    expect(Object.keys(liveDoc.paths).length).toBe(Object.keys(publishedDoc.paths).length);
  });

  it('stays strictly ASCII-only with zero internal leaks or credential literals', () => {
    const nonAscii = [...publishedRaw].find((ch) => ch.charCodeAt(0) > 127);
    expect(nonAscii).toBeUndefined();

    const lower = publishedRaw.toLowerCase();
    for (const forbidden of ['even' + 'tools', 'cj-' + 'vana', 'ev' + 'sec', 'cj-' + 'vps']) {
      expect(lower).not.toContain(forbidden);
    }
    expect(/panoptes_[a-zA-Z0-9]{8}_[a-zA-Z0-9]{32}|pansl_[a-zA-Z0-9]{32}/.test(publishedRaw)).toBe(
      false
    );
    expect(/\/(?:Users|home|private|tmp)\//.test(publishedRaw)).toBe(false);
    expect(/"(?:handler|auditOk|_zod|token_hash|session_hash)"\s*:/.test(publishedRaw)).toBe(false);
  });

  it('documents SIEM/EDR ingest observability receipts, zstd compression, and all SIEM parser formats', () => {
    const liveDoc = buildOpenApiDocument();
    const expectedEncodings = ['identity', 'gzip', 'zstd'];
    const expectedFormats = ['auto', ...SIEM_PARSER_FORMATS];
    expect(expectedFormats).toContain('dns_query');
    expect(expectedFormats).toContain('scm_audit');

    const expectedReceiptProps = {
      elapsed_ms: { minimum: 0, type: 'integer' },
      content_encoding: { enum: expectedEncodings, type: 'string' },
      compressed_bytes: { minimum: 0, type: 'integer' },
      decompressed_bytes: { minimum: 0, type: 'integer' },
      deduplicated_in_batch: { minimum: 0, type: 'integer' },
    };
    const expectedReceiptRequired = [
      'elapsed_ms',
      'content_encoding',
      'compressed_bytes',
      'decompressed_bytes',
      'deduplicated_in_batch',
    ];

    for (const schemaName of ['SiemIngestResponse', 'EdrIngestResponse'] as const) {
      const schema = liveDoc.components.schemas[schemaName] as {
        additionalProperties: boolean;
        properties: Record<string, unknown>;
        required: string[];
      };
      expect(schema.additionalProperties, schemaName).toBe(false);
      for (const [field, fieldSchema] of Object.entries(expectedReceiptProps)) {
        expect(schema.properties[field], `${schemaName}.${field}`).toEqual(fieldSchema);
      }
      for (const reqField of expectedReceiptRequired) {
        expect(schema.required, `${schemaName} required ${reqField}`).toContain(reqField);
      }
    }

    for (const pathKey of ['/v1/siem/ingest', '/v1/edr/ingest'] as const) {
      const op = liveDoc.paths[pathKey]?.post as {
        description: string;
        parameters: Array<{
          in: string;
          name: string;
          description: string;
          schema: Record<string, unknown>;
        }>;
        responses: Record<string, { description: string }>;
      };
      expect(op.description, `${pathKey} description`).toContain('zstd');
      expect(op.description, `${pathKey} 415 description`).toContain('415');
      const ceParam = op.parameters.find(
        (param) => param.in === 'header' && param.name === 'Content-Encoding'
      );
      expect(ceParam, `${pathKey} Content-Encoding`).toBeDefined();
      expect(ceParam?.schema).toEqual({
        default: 'identity',
        enum: expectedEncodings,
        type: 'string',
      });
      expect(ceParam?.description).toContain('zstd');
      expect(ceParam?.description).toContain('415');
      expect(op.responses['415']?.description).toContain('Zstandard');
    }

    const siemOp = liveDoc.paths['/v1/siem/ingest']?.post as {
      parameters: Array<{ in: string; name: string; schema: Record<string, unknown> }>;
      requestBody: {
        content: {
          'application/json': {
            schema: {
              anyOf: Array<{ properties?: { format?: { enum?: string[]; type?: string } } }>;
            };
          };
        };
      };
    };
    const queryFormatParam = siemOp.parameters.find(
      (param) => param.in === 'query' && param.name === 'format'
    );
    expect(queryFormatParam?.schema).toEqual({
      default: 'auto',
      enum: expectedFormats,
      type: 'string',
    });
    const envelopeFormat =
      siemOp.requestBody.content['application/json'].schema.anyOf[0]?.properties?.format;
    expect(envelopeFormat).toEqual({
      enum: expectedFormats,
      type: 'string',
    });
  });
});
