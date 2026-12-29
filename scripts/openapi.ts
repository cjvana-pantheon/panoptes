import { readFile, writeFile } from 'node:fs/promises';
import { mcpTools, registry, scopesForRole } from '@panoptes/capabilities';
import {
  ACCOUNT_ROLES,
  ERROR_CODES,
  SIEM_PARSER_FORMATS,
  scopeAllows,
  serviceScopes,
} from '@panoptes/core';
import { format, resolveConfig } from 'prettier';
import { inputJsonSchema } from '../apps/api/src/request.js';
import { PANOPTES_VERSION } from '../apps/api/src/version.js';
import { isCommand } from './entrypoint.mjs';
import { outputSchema } from './reference.js';

const docsDir = new URL('../docs/', import.meta.url);
const OPENAPI_FILE = 'openapi.json';
const JSON_SCHEMA_DIALECT = 'https://json-schema.org/draft/2020-12/schema';
const MCP_PROTOCOL_VERSION = '2025-11-25';

type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
type JsonObject = { [key: string]: JsonValue };

export interface OpenApiTag {
  name: string;
  description: string;
}

export interface OpenApiCapabilityExtension {
  account_only: boolean;
  mcp: boolean;
  mcp_name: string | null;
  name: string;
  roles: string[];
  scope: string;
  service_token_allowed: boolean;
  write: boolean;
}

export interface OpenApiDocument {
  openapi: '3.1.0';
  jsonSchemaDialect: string;
  info: {
    title: string;
    version: string;
    summary: string;
    description: string;
    license: {
      name: string;
      identifier: string;
    };
  };
  servers: Array<{
    url: string;
    description: string;
  }>;
  tags: OpenApiTag[];
  paths: Record<string, Record<string, JsonObject>>;
  components: {
    securitySchemes: Record<string, JsonObject>;
    schemas: Record<string, JsonObject>;
    responses: Record<string, JsonObject>;
  };
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sortKeysDeep(value: unknown, stripSchemaKeyword = false): JsonValue {
  if (
    value === null ||
    typeof value === 'boolean' ||
    typeof value === 'number' ||
    typeof value === 'string'
  ) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sortKeysDeep(item, stripSchemaKeyword));
  }
  if (typeof value === 'object') {
    const out: JsonObject = {};
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([key, val]) => val !== undefined && !(stripSchemaKeyword && key === '$schema'))
      .sort(([a], [b]) => compareAscii(a, b));
    for (const [key, val] of entries) {
      out[key] = sortKeysDeep(val, stripSchemaKeyword);
    }
    return out;
  }
  throw new Error(`Unsupported value type in OpenAPI schema: ${typeof value}`);
}

function normalizeSchema(schema: unknown): JsonObject {
  const normalized = sortKeysDeep(schema, true);
  if (normalized === null || typeof normalized !== 'object' || Array.isArray(normalized)) {
    throw new Error('Expected a JSON Schema object.');
  }
  return normalized;
}

function ref(target: string): JsonObject {
  return { $ref: target };
}

function jsonContent(schema: JsonObject): JsonObject {
  return {
    'application/json': {
      schema,
    },
  };
}

function errorResponseRefs(codes: readonly string[]): JsonObject {
  const map: Record<string, string> = {
    '400': '#/components/responses/InvalidInput',
    '401': '#/components/responses/Unauthenticated',
    '403': '#/components/responses/Forbidden',
    '404': '#/components/responses/NotFound',
    '409': '#/components/responses/Conflict',
    '429': '#/components/responses/RateLimited',
    '500': '#/components/responses/InternalError',
    '503': '#/components/responses/ServiceUnavailable',
  };
  const out: JsonObject = {};
  for (const code of codes) {
    const target = map[code];
    if (!target) throw new Error(`Unknown error status ref: ${code}`);
    out[code] = ref(target);
  }
  return out;
}

function areaLabel(area: string): string {
  return area.charAt(0).toUpperCase() + area.slice(1).replaceAll('_', ' ');
}

function buildSecuritySchemes(): Record<string, JsonObject> {
  return {
    BearerAuth: {
      bearerFormat: 'Panoptes API Token',
      description:
        'Scoped API token sent in the Authorization: Bearer <PANOPTES_TOKEN> header. Supports service tokens (read, triage, run), CI intake/release tokens, and OTLP collector tokens. Cannot invoke account-only operations.',
      scheme: 'bearer',
      type: 'http',
    },
    SessionCookie: {
      description:
        'HttpOnly browser session cookie issued after sign-in via sign-in link, local password, WebAuthn passkey, OIDC SSO, or verified access gateway assertion. Required for account-only operations and browser-only routes.',
      in: 'cookie',
      name: 'panoptes_session',
      type: 'apiKey',
    },
  };
}

function buildComponentSchemas(): Record<string, JsonObject> {
  const schemas: Record<string, JsonObject> = {
    AccountProfile: {
      additionalProperties: false,
      properties: {
        display_name: { type: 'string' },
        email: { format: 'email', type: 'string' },
        id: { format: 'uuid', type: 'string' },
        role: { enum: [...ACCOUNT_ROLES], type: 'string' },
      },
      required: ['id', 'display_name', 'email', 'role'],
      type: 'object',
    },
    CapabilitySummary: {
      additionalProperties: false,
      properties: {
        description: { type: 'string' },
        input_schema: { type: 'object' },
        mcp: { type: 'boolean' },
        name: { type: 'string' },
        scope: { type: 'string' },
        title: { type: 'string' },
        write: { type: 'boolean' },
      },
      required: ['name', 'title', 'description', 'scope', 'write', 'mcp', 'input_schema'],
      type: 'object',
    },
    EdrHeartbeatRequest: {
      additionalProperties: false,
      description:
        'Uncompressed JSON heartbeat payload sent by an eBPF or kernel telemetry collector to register or refresh sensor fleet state (max 64 KiB).',
      properties: {
        arch: {
          anyOf: [
            { enum: ['amd64', 'arm64', 'x86_64', 'aarch64', 'unknown'], type: 'string' },
            { type: 'null' },
          ],
        },
        ebpf_programs: {
          default: [],
          items: { maxLength: 128, minLength: 1, type: 'string' },
          maxItems: 128,
          type: 'array',
        },
        events_dropped: { default: 0, minimum: 0, type: 'integer' },
        events_ingested: { default: 0, minimum: 0, type: 'integer' },
        hostname: { maxLength: 255, minLength: 1, type: 'string' },
        labels: { additionalProperties: true, default: {}, type: 'object' },
        os_kernel: {
          anyOf: [{ maxLength: 200, minLength: 1, type: 'string' }, { type: 'null' }],
        },
        producer: {
          enum: ['panoptes_ebpf', 'tetragon', 'falco', 'auditd', 'osquery'],
          type: 'string',
        },
        sensor_key: { maxLength: 200, minLength: 1, type: 'string' },
        sensor_version: { maxLength: 64, minLength: 1, type: 'string' },
        status: {
          default: 'online',
          enum: ['online', 'degraded', 'offline', 'retired'],
          type: 'string',
        },
      },
      required: ['sensor_key', 'producer', 'hostname', 'sensor_version'],
      type: 'object',
    },
    EdrHeartbeatResponse: {
      additionalProperties: false,
      properties: {
        last_heartbeat_at: { format: 'date-time', type: 'string' },
        sensor_id: { format: 'uuid', type: 'string' },
        sensor_key: { type: 'string' },
        status: {
          enum: ['online', 'degraded', 'offline', 'retired'],
          type: 'string',
        },
      },
      required: ['sensor_id', 'sensor_key', 'status', 'last_heartbeat_at'],
      type: 'object',
    },
    EdrIngestResponse: {
      additionalProperties: false,
      properties: {
        accepted: { minimum: 0, type: 'integer' },
        compressed_bytes: { minimum: 0, type: 'integer' },
        content_encoding: { enum: ['identity', 'gzip', 'zstd'], type: 'string' },
        decompressed_bytes: { minimum: 0, type: 'integer' },
        deduplicated_in_batch: { minimum: 0, type: 'integer' },
        detections_upserted: { minimum: 0, type: 'integer' },
        duplicates: { minimum: 0, type: 'integer' },
        elapsed_ms: { minimum: 0, type: 'integer' },
        inserted: { minimum: 0, type: 'integer' },
        received: { minimum: 0, type: 'integer' },
        rejected: { minimum: 0, type: 'integer' },
        runtime_finding_links: { minimum: 0, type: 'integer' },
      },
      required: [
        'received',
        'accepted',
        'inserted',
        'duplicates',
        'rejected',
        'detections_upserted',
        'runtime_finding_links',
        'elapsed_ms',
        'content_encoding',
        'compressed_bytes',
        'decompressed_bytes',
        'deduplicated_in_batch',
      ],
      type: 'object',
    },
    ErrorCode: {
      enum: [...ERROR_CODES],
      type: 'string',
    },
    ErrorEnvelope: {
      additionalProperties: false,
      properties: {
        error: {
          additionalProperties: false,
          properties: {
            code: ref('#/components/schemas/ErrorCode'),
            message: { type: 'string' },
          },
          required: ['code', 'message'],
          type: 'object',
        },
      },
      required: ['error'],
      type: 'object',
    },
    McpJsonRpcRequest: {
      additionalProperties: true,
      description:
        'JSON-RPC 2.0 request envelope for stateless Streamable HTTP MCP calls (initialize, tools/list, tools/call). Single object only; batch arrays are rejected.',
      properties: {
        id: {
          anyOf: [{ type: 'string' }, { type: 'integer' }, { type: 'null' }],
        },
        jsonrpc: { const: '2.0', type: 'string' },
        method: {
          description: 'MCP JSON-RPC method name.',
          examples: ['initialize', 'tools/list', 'tools/call'],
          type: 'string',
        },
        params: {
          additionalProperties: true,
          type: 'object',
        },
      },
      required: ['jsonrpc', 'method'],
      type: 'object',
    },
    McpJsonRpcResponse: {
      additionalProperties: true,
      description: 'JSON-RPC 2.0 response returned by the stateless Streamable HTTP MCP endpoint.',
      properties: {
        error: {
          additionalProperties: true,
          properties: {
            code: { type: 'integer' },
            message: { type: 'string' },
          },
          required: ['code', 'message'],
          type: 'object',
        },
        id: {
          anyOf: [{ type: 'string' }, { type: 'integer' }, { type: 'null' }],
        },
        jsonrpc: { const: '2.0', type: 'string' },
        result: { additionalProperties: true, type: 'object' },
      },
      required: ['jsonrpc'],
      type: 'object',
    },
    McpOnboardingInfo: {
      additionalProperties: false,
      properties: {
        has_allowed_origins: { type: 'boolean' },
        mcp_available: { type: 'boolean' },
        mcp_path: { const: '/mcp', type: 'string' },
        origin_check_required: { type: 'string' },
        private_client_port: { anyOf: [{ type: 'integer' }, { type: 'null' }] },
        protocol_version: { type: 'string' },
        public_mcp_enabled: { type: 'boolean' },
        public_url: { format: 'uri', type: 'string' },
        separate_client_listener: { type: 'boolean' },
        server_name: { const: 'panoptes', type: 'string' },
        server_version: { type: 'string' },
      },
      required: [
        'server_name',
        'server_version',
        'mcp_path',
        'protocol_version',
        'public_url',
        'private_client_port',
        'separate_client_listener',
        'public_mcp_enabled',
        'mcp_available',
        'origin_check_required',
        'has_allowed_origins',
      ],
      type: 'object',
    },
    OtlpErrorResponse: {
      additionalProperties: false,
      properties: {
        message: { type: 'string' },
      },
      required: ['message'],
      type: 'object',
    },
    OtlpLogsRequest: {
      additionalProperties: false,
      description:
        'OpenTelemetry OTLP/HTTP JSON log export payload. Each resource must declare service.name matching the collector token.',
      properties: {
        resourceLogs: {
          items: {
            additionalProperties: true,
            properties: {
              resource: {
                additionalProperties: true,
                properties: {
                  attributes: {
                    items: {
                      additionalProperties: true,
                      properties: {
                        key: { type: 'string' },
                        value: { additionalProperties: true, type: 'object' },
                      },
                      required: ['key', 'value'],
                      type: 'object',
                    },
                    type: 'array',
                  },
                },
                type: 'object',
              },
              scopeLogs: {
                items: {
                  additionalProperties: true,
                  properties: {
                    logRecords: {
                      items: { additionalProperties: true, type: 'object' },
                      type: 'array',
                    },
                  },
                  type: 'object',
                },
                type: 'array',
              },
            },
            type: 'object',
          },
          type: 'array',
        },
      },
      type: 'object',
    },
    OtlpLogsResponse: {
      additionalProperties: false,
      properties: {
        partialSuccess: {
          additionalProperties: false,
          properties: {
            errorMessage: { type: 'string' },
            rejectedLogRecords: { type: 'string' },
          },
          required: ['rejectedLogRecords', 'errorMessage'],
          type: 'object',
        },
      },
      type: 'object',
    },
    PasskeySummary: {
      additionalProperties: false,
      properties: {
        created_at: { format: 'date-time', type: 'string' },
        id: { format: 'uuid', type: 'string' },
        label: { type: 'string' },
        last_used_at: { anyOf: [{ format: 'date-time', type: 'string' }, { type: 'null' }] },
      },
      required: ['id', 'label', 'created_at', 'last_used_at'],
      type: 'object',
    },
    SiemIngestResponse: {
      additionalProperties: false,
      properties: {
        accepted: { minimum: 0, type: 'integer' },
        compressed_bytes: { minimum: 0, type: 'integer' },
        content_encoding: { enum: ['identity', 'gzip', 'zstd'], type: 'string' },
        decompressed_bytes: { minimum: 0, type: 'integer' },
        deduplicated_in_batch: { minimum: 0, type: 'integer' },
        duplicates: { minimum: 0, type: 'integer' },
        elapsed_ms: { minimum: 0, type: 'integer' },
        inserted: { minimum: 0, type: 'integer' },
        ioc_hits: { minimum: 0, type: 'integer' },
        received: { minimum: 0, type: 'integer' },
        rejected: { minimum: 0, type: 'integer' },
        rule_hits: { minimum: 0, type: 'integer' },
      },
      required: [
        'received',
        'accepted',
        'inserted',
        'duplicates',
        'rejected',
        'ioc_hits',
        'rule_hits',
        'elapsed_ms',
        'content_encoding',
        'compressed_bytes',
        'decompressed_bytes',
        'deduplicated_in_batch',
      ],
      type: 'object',
    },
    TelemetryErrorResponse: {
      additionalProperties: false,
      properties: {
        message: { type: 'string' },
      },
      required: ['message'],
      type: 'object',
    },
  };

  return Object.fromEntries(
    Object.entries(schemas)
      .sort(([a], [b]) => compareAscii(a, b))
      .map(([name, schema]) => [name, normalizeSchema(schema)])
  );
}

function buildComponentResponses(): Record<string, JsonObject> {
  const errorSchema = ref('#/components/schemas/ErrorEnvelope');
  const responses: Record<string, JsonObject> = {
    Conflict: {
      content: jsonContent(errorSchema),
      description: 'The target record changed concurrently or reached a limit. Refresh and retry.',
    },
    Forbidden: {
      content: jsonContent(errorSchema),
      description: 'The authenticated caller lacks permission or this route is unavailable here.',
    },
    InternalError: {
      content: jsonContent(errorSchema),
      description: 'The request could not be completed due to an internal error.',
    },
    InvalidInput: {
      content: jsonContent(errorSchema),
      description: 'The request payload or parameters failed validation.',
    },
    NotFound: {
      content: jsonContent(errorSchema),
      description: 'The requested record or endpoint was not found.',
    },
    RateLimited: {
      content: jsonContent(errorSchema),
      description: 'Rate limit exceeded. Wait before retrying.',
    },
    ServiceUnavailable: {
      content: jsonContent(errorSchema),
      description:
        'Upstream identity verification keys or OIDC settings are temporarily unavailable.',
    },
    Unauthenticated: {
      content: jsonContent(errorSchema),
      description: 'Authentication is required or the supplied credential is invalid or expired.',
      headers: {
        'WWW-Authenticate': {
          description: 'Authentication challenge scheme (Bearer).',
          schema: { type: 'string' },
        },
      },
    },
  };
  return Object.fromEntries(
    Object.entries(responses)
      .sort(([a], [b]) => compareAscii(a, b))
      .map(([name, response]) => [name, normalizeSchema(response)])
  );
}

function buildCorePaths(mcpToolCount: number): Record<string, Record<string, JsonObject>> {
  const bearerOrSession: JsonValue = [{ BearerAuth: [] }, { SessionCookie: [] }];
  const sessionOnly: JsonValue = [{ SessionCookie: [] }];
  const bearerOnly: JsonValue = [{ BearerAuth: [] }];
  const publicAccess: JsonValue = [];

  return {
    '/healthz': {
      get: {
        description:
          'Returns service readiness and the ordered list of applied PostgreSQL schema migrations. On a separated private client listener, includes client_for with the shared browser origin.',
        operationId: 'healthzGet',
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                client_for: { format: 'uri', type: 'string' },
                migrations: { items: { type: 'string' }, type: 'array' },
                ok: { const: true, type: 'boolean' },
              },
              required: ['ok', 'migrations'],
              type: 'object',
            }),
            description: 'Service is healthy and connected to PostgreSQL.',
          },
          ...errorResponseRefs(['403', '500']),
        },
        security: publicAccess,
        summary: 'Check service health and applied migrations',
        tags: ['system'],
      },
    },
    '/auth/oidc/status': {
      get: {
        description:
          'Reports whether OIDC SSO sign-in is currently enabled and returns its configured button label.',
        operationId: 'oidcStatusGet',
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                enabled: { type: 'boolean' },
                label: { type: 'string' },
              },
              required: ['enabled', 'label'],
              type: 'object',
            }),
            description: 'Current OIDC SSO availability.',
          },
          ...errorResponseRefs(['403', '500']),
        },
        security: publicAccess,
        summary: 'Get OIDC SSO status',
        tags: ['auth'],
      },
    },
    '/auth/oidc/start': {
      get: {
        description:
          'Initiates an OIDC Authorization Code flow with PKCE (S256), sets an HttpOnly state cookie, and redirects the browser to the identity provider.',
        operationId: 'oidcStartGet',
        responses: {
          '302': {
            description: 'Redirect to the configured OIDC authorization endpoint.',
            headers: {
              Location: {
                description: 'Identity provider authorization URL.',
                schema: { format: 'uri', type: 'string' },
              },
            },
          },
          ...errorResponseRefs(['403', '404', '429', '503']),
        },
        security: publicAccess,
        summary: 'Start OIDC SSO authorization flow',
        tags: ['auth'],
      },
    },
    '/auth/oidc/callback': {
      get: {
        description:
          'Validates the OIDC state cookie and authorization code, establishes a browser session cookie on success, and redirects to the application root.',
        operationId: 'oidcCallbackGet',
        parameters: [
          {
            description: 'Authorization code returned by the identity provider.',
            in: 'query',
            name: 'code',
            required: false,
            schema: { type: 'string' },
          },
          {
            description: 'Opaque anti-CSRF state token matching the HttpOnly OIDC state cookie.',
            in: 'query',
            name: 'state',
            required: false,
            schema: { type: 'string' },
          },
          {
            description: 'Error code returned by the identity provider when sign-in fails.',
            in: 'query',
            name: 'error',
            required: false,
            schema: { type: 'string' },
          },
        ],
        responses: {
          '302': {
            description: 'Session established; redirects browser to /.',
            headers: {
              Location: {
                description: 'Redirect target path (/).',
                schema: { type: 'string' },
              },
            },
          },
          ...errorResponseRefs(['401', '403', '404', '429', '503']),
        },
        security: publicAccess,
        summary: 'Complete OIDC SSO callback',
        tags: ['auth'],
      },
    },
    '/api/v1/site-config': {
      get: {
        description: 'Returns static client runtime configuration for the web console.',
        operationId: 'siteConfigGet',
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                analytics: { type: 'null' },
              },
              required: ['analytics'],
              type: 'object',
            }),
            description: 'Client runtime configuration.',
          },
        },
        security: publicAccess,
        summary: 'Get public web console configuration',
        tags: ['system'],
      },
    },
    '/api/v1/auth/methods': {
      get: {
        description:
          'Returns which authentication methods (local password, WebAuthn passkeys, upstream access gateway, OIDC SSO) are enabled on this installation.',
        operationId: 'authMethodsGet',
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                gateway: { type: 'boolean' },
                oidc: {
                  additionalProperties: false,
                  properties: {
                    enabled: { type: 'boolean' },
                    label: { type: 'string' },
                  },
                  required: ['enabled', 'label'],
                  type: 'object',
                },
                passkey: { type: 'boolean' },
                password: { type: 'boolean' },
              },
              required: ['password', 'passkey', 'gateway', 'oidc'],
              type: 'object',
            }),
            description: 'Available authentication methods.',
          },
          ...errorResponseRefs(['403', '500']),
        },
        security: publicAccess,
        summary: 'List enabled authentication methods',
        tags: ['auth'],
      },
    },
    '/api/v1/auth/oidc/test': {
      post: {
        description:
          'Runs an SSRF-guarded OIDC discovery probe against the supplied or configured issuer URL. Requires a signed-in administrator session and is unavailable when an upstream access gateway is active.',
        operationId: 'authOidcTest',
        requestBody: {
          content: jsonContent({
            additionalProperties: false,
            properties: {
              issuer: { maxLength: 2048, type: 'string' },
            },
            type: 'object',
          }),
          required: false,
        },
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: true,
              properties: {
                authorization_endpoint: { type: 'string' },
                error: { type: 'string' },
                issuer: { type: 'string' },
                jwks_uri: { type: 'string' },
                ok: { type: 'boolean' },
                token_endpoint: { type: 'string' },
              },
              required: ['ok'],
              type: 'object',
            }),
            description: 'OIDC discovery probe result.',
          },
          ...errorResponseRefs(['400', '401', '403', '429', '500']),
        },
        security: sessionOnly,
        summary: 'Test OIDC issuer discovery (admin only)',
        tags: ['auth'],
      },
    },
    '/api/v1/auth/passkey/login/options': {
      post: {
        description:
          'Generates single-use WebAuthn authentication challenge options for discoverable passkey sign-in when local authentication is enabled.',
        operationId: 'authPasskeyLoginOptions',
        requestBody: {
          content: jsonContent({
            additionalProperties: false,
            properties: {},
            type: 'object',
          }),
          required: false,
        },
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                allowCredentials: { items: { type: 'object' }, type: 'array' },
                challenge: { type: 'string' },
                rpId: { type: 'string' },
                timeout: { type: 'integer' },
                userVerification: { enum: ['preferred'], type: 'string' },
              },
              required: ['challenge', 'rpId', 'timeout', 'userVerification', 'allowCredentials'],
              type: 'object',
            }),
            description: 'WebAuthn authentication request options.',
          },
          ...errorResponseRefs(['400', '403', '429', '500']),
        },
        security: publicAccess,
        summary: 'Request WebAuthn passkey sign-in options',
        tags: ['auth'],
      },
    },
    '/api/v1/auth/passkey/login/verify': {
      post: {
        description:
          'Atomically consumes the WebAuthn authentication challenge, verifies the passkey signature, and issues the panoptes_session cookie.',
        operationId: 'authPasskeyLoginVerify',
        requestBody: {
          content: jsonContent({
            additionalProperties: false,
            properties: {
              id: { maxLength: 1400, minLength: 1, type: 'string' },
              response: {
                additionalProperties: false,
                properties: {
                  authenticatorData: { maxLength: 8192, minLength: 1, type: 'string' },
                  clientDataJSON: { maxLength: 8192, minLength: 1, type: 'string' },
                  signature: { maxLength: 2048, minLength: 1, type: 'string' },
                  userHandle: {
                    anyOf: [{ maxLength: 1024, type: 'string' }, { type: 'null' }],
                  },
                },
                required: ['clientDataJSON', 'authenticatorData', 'signature'],
                type: 'object',
              },
            },
            required: ['id', 'response'],
            type: 'object',
          }),
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                account: ref('#/components/schemas/AccountProfile'),
              },
              required: ['account'],
              type: 'object',
            }),
            description: 'Passkey verified and browser session cookie issued.',
          },
          ...errorResponseRefs(['400', '401', '403', '429', '500']),
        },
        security: publicAccess,
        summary: 'Verify WebAuthn passkey sign-in assertion',
        tags: ['auth'],
      },
    },
    '/api/v1/session': {
      delete: {
        description: 'Revokes the current browser session and clears the panoptes_session cookie.',
        operationId: 'sessionDelete',
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: { ok: { const: true, type: 'boolean' } },
              required: ['ok'],
              type: 'object',
            }),
            description: 'Session revoked.',
          },
          ...errorResponseRefs(['401', '403', '500']),
        },
        security: sessionOnly,
        summary: 'Sign out of the current browser session',
        tags: ['auth'],
      },
      get: {
        description:
          'Returns the currently signed-in account profile and running Panoptes server version.',
        operationId: 'sessionGet',
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                account: ref('#/components/schemas/AccountProfile'),
                app_version: { type: 'string' },
              },
              required: ['account', 'app_version'],
              type: 'object',
            }),
            description: 'Active session details.',
          },
          ...errorResponseRefs(['401', '403', '500']),
        },
        security: sessionOnly,
        summary: 'Inspect the active browser session',
        tags: ['auth'],
      },
      post: {
        description:
          'Exchanges a single-use administrator-issued sign-in link token for a panoptes_session cookie. Unavailable when an upstream access gateway is active.',
        operationId: 'sessionCreate',
        requestBody: {
          content: jsonContent({
            additionalProperties: false,
            properties: {
              signin_token: { maxLength: 200, minLength: 1, type: 'string' },
            },
            required: ['signin_token'],
            type: 'object',
          }),
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                account: ref('#/components/schemas/AccountProfile'),
              },
              required: ['account'],
              type: 'object',
            }),
            description: 'Sign-in link redeemed and browser session cookie issued.',
          },
          ...errorResponseRefs(['400', '401', '403', '429', '500']),
        },
        security: publicAccess,
        summary: 'Sign in with a one-time sign-in link token',
        tags: ['auth'],
      },
    },
    '/api/v1/session/access': {
      post: {
        description:
          'Opens a browser session from a verified upstream access gateway identity assertion (Cloudflare Access, Trusted Forward-Auth Proxy, or Gateway JWT). Requires an empty JSON object body.',
        operationId: 'sessionAccessCreate',
        requestBody: {
          content: jsonContent({
            additionalProperties: false,
            properties: {},
            type: 'object',
          }),
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                account: ref('#/components/schemas/AccountProfile'),
                app_version: { type: 'string' },
              },
              required: ['account', 'app_version'],
              type: 'object',
            }),
            description: 'Gateway identity verified and browser session cookie issued.',
          },
          ...errorResponseRefs(['400', '401', '403', '429', '503']),
        },
        security: publicAccess,
        summary: 'Exchange upstream access gateway assertion for a session',
        tags: ['auth'],
      },
    },
    '/api/v1/session/password': {
      post: {
        description:
          'Authenticates an account with email and local password when local authentication is enabled and issues the panoptes_session cookie.',
        operationId: 'sessionPasswordCreate',
        requestBody: {
          content: jsonContent({
            additionalProperties: false,
            properties: {
              email: { format: 'email', maxLength: 254, minLength: 1, type: 'string' },
              password: { format: 'password', maxLength: 128, minLength: 1, type: 'string' },
            },
            required: ['email', 'password'],
            type: 'object',
          }),
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                account: ref('#/components/schemas/AccountProfile'),
              },
              required: ['account'],
              type: 'object',
            }),
            description: 'Password verified and browser session cookie issued.',
          },
          ...errorResponseRefs(['400', '401', '403', '429', '500']),
        },
        security: publicAccess,
        summary: 'Sign in with local email and password',
        tags: ['auth'],
      },
    },
    '/api/v1/account/security': {
      get: {
        description:
          'Returns whether local authentication is enabled, whether the signed-in account has a local password set, and its registered WebAuthn passkeys.',
        operationId: 'accountSecurityGet',
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                has_password: { type: 'boolean' },
                local_auth_enabled: { const: true, type: 'boolean' },
                passkeys: {
                  items: ref('#/components/schemas/PasskeySummary'),
                  type: 'array',
                },
                password_updated_at: {
                  anyOf: [{ format: 'date-time', type: 'string' }, { type: 'null' }],
                },
              },
              required: ['local_auth_enabled', 'has_password', 'password_updated_at', 'passkeys'],
              type: 'object',
            }),
            description: 'Current account credential status.',
          },
          ...errorResponseRefs(['401', '403', '500']),
        },
        security: sessionOnly,
        summary: 'Get current account password and passkey security state',
        tags: ['account'],
      },
    },
    '/api/v1/account/password': {
      delete: {
        description:
          'Removes the signed-in account local password after verifying current_password.',
        operationId: 'accountPasswordDelete',
        requestBody: {
          content: jsonContent({
            additionalProperties: false,
            properties: {
              current_password: {
                format: 'password',
                maxLength: 128,
                minLength: 1,
                type: 'string',
              },
            },
            required: ['current_password'],
            type: 'object',
          }),
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: { ok: { const: true, type: 'boolean' } },
              required: ['ok'],
              type: 'object',
            }),
            description: 'Local password removed.',
          },
          ...errorResponseRefs(['400', '401', '403', '409', '500']),
        },
        security: sessionOnly,
        summary: 'Clear the signed-in account local password',
        tags: ['account'],
      },
      put: {
        description:
          'Sets or replaces the signed-in account local password. When replacing an existing password, current_password is required. Optionally revokes other sessions.',
        operationId: 'accountPasswordSet',
        requestBody: {
          content: jsonContent({
            additionalProperties: false,
            properties: {
              current_password: {
                format: 'password',
                maxLength: 128,
                minLength: 1,
                type: 'string',
              },
              new_password: { format: 'password', maxLength: 128, minLength: 1, type: 'string' },
              revoke_other_sessions: { type: 'boolean' },
            },
            required: ['new_password'],
            type: 'object',
          }),
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                ok: { const: true, type: 'boolean' },
                updated_at: { format: 'date-time', type: 'string' },
              },
              required: ['ok', 'updated_at'],
              type: 'object',
            }),
            description: 'Local password updated.',
          },
          ...errorResponseRefs(['400', '401', '403', '409', '500']),
        },
        security: sessionOnly,
        summary: 'Set or update the signed-in account local password',
        tags: ['account'],
      },
    },
    '/api/v1/account/passkeys/options': {
      post: {
        description:
          'Generates WebAuthn registration challenge options to add a new discoverable passkey (up to 10 per account).',
        operationId: 'accountPasskeysOptions',
        requestBody: {
          content: jsonContent({
            additionalProperties: false,
            properties: {},
            type: 'object',
          }),
          required: false,
        },
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: true,
              properties: {
                attestation: { const: 'none', type: 'string' },
                authenticatorSelection: { type: 'object' },
                challenge: { type: 'string' },
                excludeCredentials: { items: { type: 'object' }, type: 'array' },
                pubKeyCredParams: { items: { type: 'object' }, type: 'array' },
                rp: { type: 'object' },
                timeout: { type: 'integer' },
                user: { type: 'object' },
              },
              required: [
                'challenge',
                'rp',
                'user',
                'pubKeyCredParams',
                'authenticatorSelection',
                'excludeCredentials',
                'timeout',
                'attestation',
              ],
              type: 'object',
            }),
            description: 'WebAuthn credential creation options.',
          },
          ...errorResponseRefs(['400', '401', '403', '409', '429', '500']),
        },
        security: sessionOnly,
        summary: 'Request WebAuthn passkey registration options',
        tags: ['account'],
      },
    },
    '/api/v1/account/passkeys/verify': {
      post: {
        description:
          'Verifies a WebAuthn registration attestation and stores the new passkey for the signed-in account.',
        operationId: 'accountPasskeysVerify',
        requestBody: {
          content: jsonContent({
            additionalProperties: false,
            properties: {
              label: { maxLength: 80, minLength: 1, type: 'string' },
              response: {
                additionalProperties: false,
                properties: {
                  attestationObject: { maxLength: 24576, minLength: 1, type: 'string' },
                  clientDataJSON: { maxLength: 8192, minLength: 1, type: 'string' },
                  transports: {
                    items: { maxLength: 32, minLength: 1, type: 'string' },
                    maxItems: 16,
                    type: 'array',
                  },
                },
                required: ['clientDataJSON', 'attestationObject'],
                type: 'object',
              },
            },
            required: ['label', 'response'],
            type: 'object',
          }),
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                passkey: ref('#/components/schemas/PasskeySummary'),
              },
              required: ['passkey'],
              type: 'object',
            }),
            description: 'Passkey registered.',
          },
          ...errorResponseRefs(['400', '401', '403', '409', '500']),
        },
        security: sessionOnly,
        summary: 'Verify and register a new WebAuthn passkey',
        tags: ['account'],
      },
    },
    '/api/v1/account/passkeys/{id}': {
      delete: {
        description: 'Deletes a registered passkey belonging to the signed-in account.',
        operationId: 'accountPasskeyDelete',
        parameters: [
          {
            description: 'UUID of the registered passkey to remove.',
            in: 'path',
            name: 'id',
            required: true,
            schema: { format: 'uuid', type: 'string' },
          },
        ],
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: { ok: { const: true, type: 'boolean' } },
              required: ['ok'],
              type: 'object',
            }),
            description: 'Passkey deleted.',
          },
          ...errorResponseRefs(['400', '401', '403', '404', '500']),
        },
        security: sessionOnly,
        summary: 'Delete a registered passkey',
        tags: ['account'],
      },
    },
    '/api/v1/mcp/onboarding': {
      get: {
        description:
          'Returns live Streamable HTTP MCP connection details for the running installation, including exact active port, protocol version, dual-listener status, opt-in public proxied MCP status, and Origin header policy.',
        operationId: 'mcpOnboardingGet',
        responses: {
          '200': {
            content: jsonContent(ref('#/components/schemas/McpOnboardingInfo')),
            description: 'MCP onboarding and listener topology metadata.',
          },
          ...errorResponseRefs(['401', '403', '500']),
        },
        security: sessionOnly,
        summary: 'Get live MCP listener onboarding metadata',
        tags: ['mcp'],
      },
    },
    '/api/v1/capabilities': {
      get: {
        description:
          'Lists all capability operations discoverable by the authenticated caller along with required scope, write status, MCP exposure flag, and JSON input schema.',
        operationId: 'capabilitiesList',
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                capabilities: {
                  items: ref('#/components/schemas/CapabilitySummary'),
                  type: 'array',
                },
              },
              required: ['capabilities'],
              type: 'object',
            }),
            description: 'Capabilities permitted for the current caller.',
          },
          ...errorResponseRefs(['401', '403', '500']),
        },
        security: bearerOrSession,
        summary: 'List capabilities visible to the current caller',
        tags: ['capabilities'],
      },
    },
    '/api/v1/usage': {
      get: {
        description:
          'Returns whether optional browser usage sharing is active for the current same-origin session along with its revision token.',
        operationId: 'usageGet',
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                available: { type: 'boolean' },
                policy: { type: 'string' },
                revision: { type: 'string' },
              },
              required: ['available', 'revision', 'policy'],
              type: 'object',
            }),
            description: 'Browser usage sharing status.',
          },
          ...errorResponseRefs(['401', '403', '500']),
        },
        security: sessionOnly,
        summary: 'Get browser usage sharing state',
        tags: ['system'],
      },
    },
    '/api/v1/usage/event': {
      post: {
        description:
          'Submits a single pseudonymous browser usage signal when usage sharing is enabled and privacy signals (DNT/GPC) are absent.',
        operationId: 'usageEventCreate',
        requestBody: {
          content: jsonContent({
            additionalProperties: false,
            properties: {
              policy: { type: 'string' },
              revision: { type: 'string' },
              signal: { additionalProperties: true, type: 'object' },
            },
            required: ['revision', 'policy', 'signal'],
            type: 'object',
          }),
          required: true,
        },
        responses: {
          '204': {
            description: 'Usage signal accepted.',
          },
          ...errorResponseRefs(['400', '401', '403', '409', '429', '500']),
        },
        security: sessionOnly,
        summary: 'Submit an opt-in browser usage signal',
        tags: ['system'],
      },
    },
    '/api/v1/chatgpt': {
      post: {
        description:
          'Executes a local loopback-only Codex/ChatGPT plan action for the signed-in browser session.',
        operationId: 'localChatgptPlanAct',
        requestBody: {
          content: jsonContent({
            additionalProperties: false,
            properties: {
              action: { enum: ['status', 'connect', 'disconnect'], type: 'string' },
            },
            required: ['action'],
            type: 'object',
          }),
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: true,
              properties: {
                available: { type: 'boolean' },
                connected: { type: 'boolean' },
              },
              type: 'object',
            }),
            description: 'Current local plan connection state.',
          },
          ...errorResponseRefs(['400', '401', '403', '500']),
        },
        security: sessionOnly,
        summary: 'Manage local loopback Codex plan sign-in status',
        tags: ['system'],
      },
    },
    '/mcp': {
      post: {
        description:
          'Stateless Streamable HTTP Model Context Protocol (MCP) JSON-RPC 2.0 endpoint supporting initialize, tools/list, and tools/call. Requires a scoped Bearer API token (cookie sessions, CI tokens, and collector tokens cannot invoke MCP tools). Results are framed as untrusted data blocks. Unexpected Origin headers are rejected with 403.',
        operationId: 'mcpRequest',
        parameters: [
          {
            description: 'Optional MCP protocol version header (for example 2025-11-25).',
            in: 'header',
            name: 'MCP-Protocol-Version',
            required: false,
            schema: { default: MCP_PROTOCOL_VERSION, type: 'string' },
          },
        ],
        requestBody: {
          content: jsonContent(ref('#/components/schemas/McpJsonRpcRequest')),
          required: true,
        },
        responses: {
          '200': {
            content: {
              'application/json': {
                schema: ref('#/components/schemas/McpJsonRpcResponse'),
              },
              'text/event-stream': {
                schema: { type: 'string' },
              },
            },
            description: 'MCP JSON-RPC 2.0 response payload.',
          },
          '405': {
            description: 'Method not allowed. Only POST is supported on /mcp.',
          },
          ...errorResponseRefs(['400', '401', '403', '429', '500']),
        },
        security: bearerOnly,
        summary: 'Invoke stateless Streamable HTTP MCP JSON-RPC endpoint',
        tags: ['mcp'],
        'x-panoptes-mcp': {
          methods: ['initialize', 'tools/list', 'tools/call'],
          protocol_version: MCP_PROTOCOL_VERSION,
          stateless: true,
          tool_count: mcpToolCount,
          transport: 'streamable-http',
        },
      },
    },
    '/v1/logs': {
      post: {
        description:
          'Ingests structured application activity in OpenTelemetry OTLP/HTTP JSON format (uncompressed or gzip, max 1 MiB and 1,000 records per batch). Requires a collector Bearer token bound to the matching service.name.',
        operationId: 'otlpLogsIngest',
        parameters: [
          {
            description: 'Payload transfer compression (identity or gzip).',
            in: 'header',
            name: 'Content-Encoding',
            required: false,
            schema: { default: 'identity', enum: ['identity', 'gzip'], type: 'string' },
          },
        ],
        requestBody: {
          content: jsonContent(ref('#/components/schemas/OtlpLogsRequest')),
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent(ref('#/components/schemas/OtlpLogsResponse')),
            description: 'OTLP log batch accepted (with optional partialSuccess details).',
          },
          '400': {
            content: jsonContent(ref('#/components/schemas/OtlpErrorResponse')),
            description: 'Malformed OTLP envelope or no valid log records.',
          },
          '401': {
            content: jsonContent(ref('#/components/schemas/OtlpErrorResponse')),
            description: 'Missing or invalid collector bearer token.',
          },
          '403': {
            content: jsonContent(ref('#/components/schemas/OtlpErrorResponse')),
            description: 'Collector token required or resource service.name mismatch.',
          },
          '405': {
            content: jsonContent(ref('#/components/schemas/OtlpErrorResponse')),
            description: 'Only POST is supported on /v1/logs.',
          },
          '413': {
            content: jsonContent(ref('#/components/schemas/OtlpErrorResponse')),
            description: 'Payload exceeds 1 MiB or 1,000 log records.',
          },
          '415': {
            content: jsonContent(ref('#/components/schemas/OtlpErrorResponse')),
            description: 'Unsupported Content-Type or Content-Encoding.',
          },
          '429': {
            content: jsonContent(ref('#/components/schemas/OtlpErrorResponse')),
            description: 'Rate limit exceeded.',
          },
          '503': {
            content: jsonContent(ref('#/components/schemas/OtlpErrorResponse')),
            description: 'Ingestion temporarily unavailable.',
          },
        },
        security: bearerOnly,
        summary: 'Ingest OpenTelemetry OTLP/HTTP JSON activity logs',
        tags: ['telemetry'],
      },
    },
    '/v1/siem/ingest': {
      post: {
        description:
          'Ingests up to 10,000 OCSF, CEF, Syslog, Cloud Audit, WAF/HTTP, Kubernetes Audit, DNS Query, or SCM Audit telemetry records (uncompressed, gzip, or zstd, max 10 MiB before and after decompression; runtimes without Zstandard support return HTTP 415) into daily-partitioned PostgreSQL 17 SIEM storage, updates hourly rollups atomically, matches active IOCs, and evaluates declarative zero-regex correlation rules. Requires a collector or run-scoped non-CI Bearer token.',
        operationId: 'siemIngest',
        parameters: [
          {
            description:
              'Payload transfer compression (identity, gzip, or zstd; stacked encodings are rejected and runtimes without Zstandard support return HTTP 415).',
            in: 'header',
            name: 'Content-Encoding',
            required: false,
            schema: { default: 'identity', enum: ['identity', 'gzip', 'zstd'], type: 'string' },
          },
          {
            description: 'Optional SIEM parser format override (defaults to auto-detection).',
            in: 'query',
            name: 'format',
            required: false,
            schema: {
              default: 'auto',
              enum: ['auto', ...SIEM_PARSER_FORMATS],
              type: 'string',
            },
          },
          {
            description: 'Optional logical source name label (at most 120 characters).',
            in: 'query',
            name: 'source_name',
            required: false,
            schema: { maxLength: 120, minLength: 1, type: 'string' },
          },
        ],
        requestBody: {
          content: {
            'application/json': {
              schema: {
                anyOf: [
                  {
                    additionalProperties: true,
                    properties: {
                      format: {
                        enum: ['auto', ...SIEM_PARSER_FORMATS],
                        type: 'string',
                      },
                      records: {
                        items: {
                          anyOf: [
                            { maxLength: 16384, type: 'string' },
                            { additionalProperties: true, type: 'object' },
                          ],
                        },
                        maxItems: 10000,
                        minItems: 1,
                        type: 'array',
                      },
                      source_name: { maxLength: 120, minLength: 1, type: 'string' },
                    },
                    type: 'object',
                  },
                  {
                    items: {
                      anyOf: [
                        { maxLength: 16384, type: 'string' },
                        { additionalProperties: true, type: 'object' },
                      ],
                    },
                    maxItems: 10000,
                    minItems: 1,
                    type: 'array',
                  },
                ],
                description:
                  'JSON batch object ({ format, source_name, records }), CloudTrail { Records } envelope, array of records, or single SIEM event object.',
              },
            },
            'application/ndjson': {
              schema: {
                description: 'Newline-delimited SIEM records (up to 10,000 non-empty lines).',
                type: 'string',
              },
            },
            'application/x-ndjson': {
              schema: {
                description: 'Newline-delimited SIEM records (up to 10,000 non-empty lines).',
                type: 'string',
              },
            },
            'text/plain': {
              schema: {
                description:
                  'Newline-delimited raw CEF, Syslog, or JSON SIEM lines (up to 10,000 non-empty lines).',
                type: 'string',
              },
            },
          },
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent(ref('#/components/schemas/SiemIngestResponse')),
            description: 'SIEM telemetry batch processed and stored.',
          },
          '400': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Malformed payload, unsupported format, or empty record batch.',
          },
          '401': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Missing or invalid Bearer token.',
          },
          '403': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Collector or run-scoped non-CI Bearer token required.',
          },
          '405': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Only POST is supported on /v1/siem/ingest.',
          },
          '413': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description:
              'Payload exceeds 10 MiB before or after decompression or exceeds 10,000 records.',
          },
          '415': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description:
              'Unsupported Content-Type, unsupported or stacked Content-Encoding, or Zstandard compression requested on a runtime without Zstandard support.',
          },
          '429': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Rate limit exceeded.',
          },
          '503': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Ingestion temporarily unavailable.',
          },
        },
        security: bearerOnly,
        summary: 'Ingest high-volume SIEM telemetry batch',
        tags: ['telemetry'],
      },
    },
    '/v1/edr/ingest': {
      post: {
        description:
          'Ingests up to 5,000 kernel and container runtime telemetry events from Panoptes eBPF CO-RE, Cilium Tetragon, Falco, Linux auditd, or osquery sensors (uncompressed, gzip, or zstd, max 5 MiB before and after decompression; runtimes without Zstandard support return HTTP 415), stores deduplicated rows in daily-partitioned PostgreSQL 17 tables, evaluates 16 deterministic kernel rules with process lineage reconstruction, and correlates hits with open findings. Requires a collector or run-scoped non-CI Bearer token.',
        operationId: 'edrIngest',
        parameters: [
          {
            description:
              'Payload transfer compression (identity, gzip, or zstd; stacked encodings are rejected and runtimes without Zstandard support return HTTP 415).',
            in: 'header',
            name: 'Content-Encoding',
            required: false,
            schema: { default: 'identity', enum: ['identity', 'gzip', 'zstd'], type: 'string' },
          },
          {
            description: 'Optional sensor identifier override (at most 200 characters).',
            in: 'query',
            name: 'sensor_key',
            required: false,
            schema: { maxLength: 200, minLength: 1, type: 'string' },
          },
          {
            description: 'Optional EDR telemetry producer override.',
            in: 'query',
            name: 'producer',
            required: false,
            schema: {
              enum: ['panoptes_ebpf', 'tetragon', 'falco', 'auditd', 'osquery'],
              type: 'string',
            },
          },
        ],
        requestBody: {
          content: {
            'application/json': {
              schema: {
                anyOf: [
                  {
                    additionalProperties: true,
                    properties: {
                      events: {
                        items: {},
                        maxItems: 5000,
                        minItems: 1,
                        type: 'array',
                      },
                      producer: {
                        enum: ['panoptes_ebpf', 'tetragon', 'falco', 'auditd', 'osquery'],
                        type: 'string',
                      },
                      sensor_key: { maxLength: 200, minLength: 1, type: 'string' },
                    },
                    type: 'object',
                  },
                  {
                    items: {},
                    maxItems: 5000,
                    minItems: 1,
                    type: 'array',
                  },
                ],
                description:
                  'JSON batch envelope ({ sensor_key, producer, events }), array of events, or single EDR event object.',
              },
            },
            'application/ndjson': {
              schema: {
                description:
                  'Newline-delimited EDR JSON or Linux auditd records (up to 5,000 non-empty lines).',
                type: 'string',
              },
            },
            'application/x-ndjson': {
              schema: {
                description:
                  'Newline-delimited EDR JSON or Linux auditd records (up to 5,000 non-empty lines).',
                type: 'string',
              },
            },
          },
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent(ref('#/components/schemas/EdrIngestResponse')),
            description: 'EDR telemetry batch processed, evaluated, and stored.',
          },
          '400': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Malformed payload, unsupported producer, or empty event batch.',
          },
          '401': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Missing or invalid Bearer token.',
          },
          '403': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Collector or run-scoped non-CI Bearer token required.',
          },
          '405': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Only POST is supported on /v1/edr/ingest.',
          },
          '413': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description:
              'Payload exceeds 5 MiB before or after decompression or exceeds 5,000 events.',
          },
          '415': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description:
              'Unsupported Content-Type, unsupported or stacked Content-Encoding, or Zstandard compression requested on a runtime without Zstandard support.',
          },
          '429': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Rate limit exceeded.',
          },
          '503': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Ingestion temporarily unavailable.',
          },
        },
        security: bearerOnly,
        summary: 'Ingest eBPF kernel EDR telemetry batch',
        tags: ['telemetry'],
      },
    },
    '/v1/edr/heartbeat': {
      post: {
        description:
          'Registers or updates an eBPF or kernel telemetry sensor in the fleet registry with producer type, host metadata, active eBPF programs, ingestion and drop counters, and status (uncompressed application/json only, max 64 KiB). Requires a collector or run-scoped non-CI Bearer token.',
        operationId: 'edrHeartbeat',
        requestBody: {
          content: jsonContent(ref('#/components/schemas/EdrHeartbeatRequest')),
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent(ref('#/components/schemas/EdrHeartbeatResponse')),
            description: 'EDR sensor heartbeat recorded.',
          },
          '400': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Malformed JSON body or invalid heartbeat fields.',
          },
          '401': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Missing or invalid Bearer token.',
          },
          '403': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Collector or run-scoped non-CI Bearer token required.',
          },
          '405': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Only POST is supported on /v1/edr/heartbeat.',
          },
          '413': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Payload exceeds 64 KiB.',
          },
          '415': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Send uncompressed application/json for EDR heartbeats.',
          },
          '429': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Rate limit exceeded.',
          },
          '503': {
            content: jsonContent(ref('#/components/schemas/TelemetryErrorResponse')),
            description: 'Ingestion temporarily unavailable.',
          },
        },
        security: bearerOnly,
        summary: 'Record eBPF EDR sensor heartbeat',
        tags: ['telemetry'],
      },
    },
  };
}

export function buildOpenApiDocument(): OpenApiDocument {
  const toolByEntry = new Map([...mcpTools].map(([name, entry]) => [entry, name]));
  const sortedCapabilities = registry.toSorted((a, b) => compareAscii(a.name, b.name));

  const areaStats = new Map<string, { total: number; mcp: number }>();
  for (const entry of sortedCapabilities) {
    const dotIdx = entry.name.indexOf('.');
    const area = dotIdx > 0 ? entry.name.slice(0, dotIdx) : entry.name;
    const stats = areaStats.get(area) ?? { total: 0, mcp: 0 };
    stats.total += 1;
    if (toolByEntry.has(entry)) stats.mcp += 1;
    areaStats.set(area, stats);
  }

  const coreTags: OpenApiTag[] = [
    {
      name: 'account',
      description: 'Self-service local password and WebAuthn passkey management.',
    },
    {
      name: 'auth',
      description: 'Authentication methods, OIDC SSO, WebAuthn passkeys, and browser sessions.',
    },
    {
      name: 'capabilities',
      description: 'Runtime capability discovery and schema introspection.',
    },
    {
      name: 'mcp',
      description:
        'Stateless Streamable HTTP Model Context Protocol transport and onboarding metadata.',
    },
    {
      name: 'system',
      description: 'Service readiness, applied migrations, console config, and local utilities.',
    },
    {
      name: 'telemetry',
      description:
        'OpenTelemetry OTLP/HTTP JSON activity log ingestion, high-volume SIEM ingestion, and eBPF kernel EDR telemetry and sensor heartbeat intake.',
    },
  ];

  const capabilityTags: OpenApiTag[] = [...areaStats.entries()]
    .sort(([a], [b]) => compareAscii(a, b))
    .map(([area, stats]) => ({
      name: area,
      description: `${areaLabel(area)} capability operations (${stats.total} REST ${stats.total === 1 ? 'operation' : 'operations'}, ${stats.mcp} exposed over MCP).`,
    }));

  const tags = [...coreTags, ...capabilityTags].sort((a, b) => compareAscii(a.name, b.name));

  const rawPaths: Record<string, Record<string, JsonObject>> = buildCorePaths(mcpTools.size);

  for (const entry of sortedCapabilities) {
    const dotIdx = entry.name.indexOf('.');
    const area = dotIdx > 0 ? entry.name.slice(0, dotIdx) : entry.name;
    const mcpName = toolByEntry.get(entry) ?? null;
    const accountOnly = entry.accountOnly === true;
    const roles = ACCOUNT_ROLES.filter((role) => scopeAllows(scopesForRole(role), entry.scope));
    const serviceTokenAllowed = !accountOnly && scopeAllows(serviceScopes, entry.scope);

    const capabilityExt: OpenApiCapabilityExtension = {
      account_only: accountOnly,
      mcp: mcpName !== null,
      mcp_name: mcpName,
      name: entry.name,
      roles,
      scope: entry.scope,
      service_token_allowed: serviceTokenAllowed,
      write: entry.write,
    };

    const inputSchema = normalizeSchema(inputJsonSchema(entry));
    const resultSchema = normalizeSchema(outputSchema(entry.output));

    const security: JsonValue = accountOnly
      ? [{ SessionCookie: [] }]
      : [{ BearerAuth: [] }, { SessionCookie: [] }];

    const accessSummary = [
      `Scope: ${entry.scope}.`,
      entry.write ? 'Write operation (audited on success).' : 'Read-only operation.',
      accountOnly
        ? 'Account-only (requires a signed-in browser session; API tokens cannot call this operation).'
        : serviceTokenAllowed
          ? 'Callable with a scoped Bearer API token or signed-in browser session.'
          : 'Requires a signed-in session or dedicated runner with the required scope.',
      mcpName !== null ? `Exposed as MCP tool "${mcpName}".` : 'Not exposed as an MCP tool.',
    ].join(' ');

    rawPaths[`/api/v1/capabilities/${entry.name}`] = {
      post: {
        description: `${entry.description}\n\n${accessSummary}`,
        operationId: entry.name,
        requestBody: {
          content: jsonContent(inputSchema),
          required: true,
        },
        responses: {
          '200': {
            content: jsonContent({
              additionalProperties: false,
              properties: {
                result: resultSchema,
              },
              required: ['result'],
              type: 'object',
            }),
            description: 'Successful capability execution wrapped in a result envelope.',
          },
          ...errorResponseRefs(['400', '401', '403', '404', '409', '429', '500']),
        },
        security,
        summary: entry.title,
        tags: [area],
        'x-panoptes-capability': capabilityExt as unknown as JsonObject,
      },
    };
  }

  const paths: Record<string, Record<string, JsonObject>> = {};
  for (const pathKey of Object.keys(rawPaths).sort(compareAscii)) {
    const item = rawPaths[pathKey];
    if (!item) continue;
    const sortedMethods: Record<string, JsonObject> = {};
    for (const method of Object.keys(item).sort(compareAscii)) {
      const op = item[method];
      if (!op) continue;
      sortedMethods[method] = normalizeSchema(op);
    }
    paths[pathKey] = sortedMethods;
  }

  return {
    openapi: '3.1.0',
    jsonSchemaDialect: JSON_SCHEMA_DIALECT,
    info: {
      title: 'Panoptes API',
      version: PANOPTES_VERSION,
      summary: 'Self-hosted open-source security operations platform REST and MCP API.',
      description:
        'Authoritative OpenAPI 3.1.0 specification generated directly from the Panoptes capability registry and API route definitions. Covers health checks, local/passkey/OIDC/gateway authentication, self-service account security, OpenTelemetry OTLP, high-volume SIEM, and eBPF kernel EDR telemetry intake, stateless Streamable HTTP MCP (/mcp), and every registered /api/v1/capabilities/{name} operation.',
      license: {
        name: 'MIT',
        identifier: 'MIT',
      },
    },
    servers: [
      {
        url: 'http://127.0.0.1:58080',
        description: 'Default standalone local Panoptes desk (PANOPTES_PORT).',
      },
      {
        url: 'http://127.0.0.1:58081',
        description:
          'Separated private loopback client listener (PANOPTES_ACCESS_CLIENT_PORT) for bearer REST, MCP, and OTLP.',
      },
      {
        url: 'https://panoptes.example.com',
        description: 'Self-hosted deployment behind an HTTPS reverse proxy or access gateway.',
      },
    ],
    tags,
    paths,
    components: {
      securitySchemes: buildSecuritySchemes(),
      schemas: buildComponentSchemas(),
      responses: buildComponentResponses(),
    },
  };
}

export async function renderOpenApiJson(): Promise<string> {
  const document = buildOpenApiDocument();
  const options = await resolveConfig(import.meta.filename);
  return format(JSON.stringify(document), { ...options, parser: 'json' });
}

export async function checkOpenApiFile(expected?: string): Promise<void> {
  const target = new URL(OPENAPI_FILE, docsDir);
  const content = expected ?? (await renderOpenApiJson());
  const bytes = await readFile(target).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'ENOENT') throw error;
    return null;
  });
  if (!bytes?.equals(Buffer.from(content))) {
    throw new Error(
      `docs/${OPENAPI_FILE} is missing or out of date. Run pnpm exec tsx scripts/openapi.ts.`
    );
  }
}

if (isCommand(import.meta)) {
  const args = process.argv.slice(2);
  if (args.length > 1 || (args.length === 1 && args[0] !== '--check')) {
    throw new Error('Use pnpm exec tsx scripts/openapi.ts [--check].');
  }
  const content = await renderOpenApiJson();
  if (args[0] === '--check') {
    await checkOpenApiFile(content);
  } else {
    await writeFile(new URL(OPENAPI_FILE, docsDir), content, 'utf8');
    console.log(`Wrote docs/${OPENAPI_FILE} (${Buffer.byteLength(content, 'utf8')} bytes).`);
  }
}
