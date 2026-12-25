// Read-only GCP access using native node:crypto RS256 service-account JWT exchange (or a bearer
// token) and pure Node 24 fetch, and the Cloud Audit Logs reader (entries:list). The slower listing
// of what runs in a project is in gcp-inventory.ts.
import { sign } from 'node:crypto';
import { open } from 'node:fs/promises';
import type { EventAction, EventInput } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const GCP_OAUTH_AUDIENCE = 'https://oauth2.googleapis.com/token';
export const GCP_OAUTH_TOKEN_URI = GCP_OAUTH_AUDIENCE;
const GCP_LOGGING_ORIGIN = 'https://logging.googleapis.com';
const GCP_CRM_ORIGIN = 'https://cloudresourcemanager.googleapis.com';

export interface GoogleServiceAccount {
  readonly client_email: string;
  readonly private_key: string;
  readonly token_uri?: string;
}

const serviceAccountSchema = z.object({
  client_email: z.string().email().max(256),
  private_key: z.string().includes('PRIVATE KEY').max(16_384),
  token_uri: z.literal(GCP_OAUTH_AUDIENCE).optional(),
});

const oauthTokenResponse = z.object({
  access_token: z.string().min(10).max(4096),
  token_type: z.string().optional(),
  expires_in: z.number().optional(),
});

function base64Url(input: string | Buffer): string {
  return Buffer.from(input).toString('base64url');
}

/**
 * Signs a Google OAuth2 RS256 JWT assertion using `node:crypto` (`RSA-SHA256`) with zero
 * external JWT dependencies. Supports optional Workspace domain-wide delegation `subject`.
 */
export function createGoogleServiceAccountJwt(input: {
  readonly serviceAccount: GoogleServiceAccount;
  readonly scopes: readonly string[];
  readonly now: Date;
  readonly subject?: string;
}): string {
  const iat = Math.floor(input.now.getTime() / 1000);
  const exp = iat + 300;
  const header = base64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const aud = input.serviceAccount.token_uri ?? GCP_OAUTH_AUDIENCE;
  const claims: Record<string, unknown> = {
    iss: input.serviceAccount.client_email,
    scope: input.scopes.join(' '),
    aud,
    iat,
    exp,
    ...(input.subject ? { sub: input.subject } : {}),
  };
  const payload = base64Url(JSON.stringify(claims));
  const signingInput = `${header}.${payload}`;
  const signature = sign(
    'RSA-SHA256',
    Buffer.from(signingInput, 'utf8'),
    input.serviceAccount.private_key
  ).toString('base64url');
  return `${signingInput}.${signature}`;
}

export async function readGoogleServiceAccountFile(
  filePath: string
): Promise<GoogleServiceAccount> {
  let handle;
  try {
    handle = await open(filePath, 'r');
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size === 0 || stat.size > 32 * 1024) {
      throw new ReadError('invalid_setting');
    }
    const raw = JSON.parse(await handle.readFile('utf8')) as unknown;
    const parsed = serviceAccountSchema.safeParse(raw);
    if (!parsed.success) throw new ReadError('invalid_setting');
    return {
      client_email: parsed.data.client_email,
      private_key: parsed.data.private_key,
      ...(parsed.data.token_uri ? { token_uri: parsed.data.token_uri } : {}),
    };
  } catch (error) {
    if (error instanceof ReadError) throw error;
    throw new ReadError('invalid_setting');
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

export async function exchangeGoogleAccessToken(input: {
  readonly feed: RemoteFeed;
  readonly scopes: readonly string[];
  readonly now: Date;
  readonly fetcher: typeof fetch;
  readonly subject?: string;
  readonly signal?: AbortSignal;
}): Promise<string> {
  const saFile = input.feed.options?.saFile;
  if (!saFile) return input.feed.credential;
  const serviceAccount = await readGoogleServiceAccountFile(saFile);
  const assertion = createGoogleServiceAccountJwt({
    serviceAccount,
    scopes: input.scopes,
    now: input.now,
    ...(input.subject ? { subject: input.subject } : {}),
  });
  const tokenClient = createProviderHttpClient({
    allowedOrigins: ['https://oauth2.googleapis.com'],
    now: input.now,
    fetcher: input.fetcher,
    ...(input.signal ? { signal: input.signal } : {}),
    maxRequests: 1,
  });
  const body = new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
    assertion,
  }).toString();
  const token = await tokenClient.requestJson(
    GCP_OAUTH_AUDIENCE,
    {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body,
    },
    oauthTokenResponse
  );
  return token.access_token;
}

// The mask keeps request and response payloads, which can hold configuration, out of the worker.
// Nobody has confirmed against the live API that a mask may reach inside protoPayload, so a refusal
// is answered by reading without one, in pages small enough to carry the payloads.
const AUDIT_FIELDS =
  'nextPageToken,entries(insertId,timestamp,protoPayload(methodName,resourceName,' +
  'authenticationInfo/principalEmail,status/code))';
const AUDIT_PAGE = 1_000;
const UNMASKED_AUDIT_PAGE = 100;
// Reading stops after the page that reaches this. One insert carries every event of a poll, and
// PostgreSQL takes 65,535 parameters.
const MAX_AUDIT_ENTRIES = 2_000;
const MAX_AUDIT_PAGES = 15;

const gcpAuditResponse = z.object({
  entries: z
    .array(
      z.object({
        insertId: z.string().min(1).max(200),
        timestamp: z.iso.datetime({ offset: true }),
        protoPayload: z
          .object({
            methodName: z.string().optional(),
            resourceName: z.string().optional(),
            authenticationInfo: z.object({ principalEmail: z.string().optional() }).optional(),
            status: z.object({ code: z.number().optional() }).optional(),
          })
          .optional(),
      })
    )
    .max(AUDIT_PAGE)
    .optional(),
  nextPageToken: z.string().max(2048).optional(),
});
type AuditEntry = NonNullable<z.output<typeof gcpAuditResponse>['entries']>[number];

function classifyGcpAction(methodName: string): EventAction {
  const lower = methodName.toLowerCase();
  if (lower.includes('createkey') || lower.includes('serviceaccountkey')) return 'key_created';
  if (lower.includes('setiampolicy') || lower.includes('iam')) return 'iam_policy_changed';
  return 'cloud_config_changed';
}

const GCP_AUDIT_SCOPES = [
  'https://www.googleapis.com/auth/logging.read',
  'https://www.googleapis.com/auth/cloud-platform.read-only',
] as const;
// Compute, GKE and Cloud Run don't accept cloud-platform.read-only.
export const GCP_INVENTORY_SCOPES = [
  'https://www.googleapis.com/auth/cloud-platform.read-only',
  'https://www.googleapis.com/auth/compute.readonly',
  'https://www.googleapis.com/auth/container.read-only',
  'https://www.googleapis.com/auth/run.readonly',
] as const;
// Cloud SQL has no read-only scope. The service account's role is what limits this token, and it
// is only ever sent to the Cloud SQL API.
export const GCP_SQL_SCOPES = ['https://www.googleapis.com/auth/sqlservice.admin'] as const;

export const GCP_PROJECT_ID_RE = /^[a-z][a-z0-9-]{4,29}$/;

/** Reads the project's audit log. What runs in the project is read by collectGcpInventory. */
export async function collectGcp(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const project = feed.resource.trim();
  if (!GCP_PROJECT_ID_RE.test(project)) {
    throw new ReadError('invalid_setting');
  }
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const token = await exchangeGoogleAccessToken({
    feed,
    scopes: GCP_AUDIT_SCOPES,
    now,
    fetcher,
    ...(signal ? { signal } : {}),
  });
  const client = createProviderHttpClient({
    allowedOrigins: [GCP_LOGGING_ORIGIN],
    now,
    fetcher,
    timeoutMs: 25_000,
    maxRequests: 2 * MAX_AUDIT_PAGES + 1,
    ...(signal ? { signal } : {}),
  });

  let masked = true;
  const readPage = async (from: Date, pageToken: string | undefined) => {
    const request = () =>
      client.requestJson(
        `${GCP_LOGGING_ORIGIN}/v2/entries:list` +
          (masked ? `?fields=${encodeURIComponent(AUDIT_FIELDS)}` : ''),
        {
          method: 'POST',
          headers: { Authorization: 'Bearer ' + token, 'content-type': 'application/json' },
          body: JSON.stringify({
            resourceNames: [`projects/${project}`],
            filter: `logName:"cloudaudit.googleapis.com" AND timestamp>="${from.toISOString()}" AND timestamp<="${range.until.toISOString()}"`,
            orderBy: 'timestamp asc',
            pageSize: masked ? AUDIT_PAGE : UNMASKED_AUDIT_PAGE,
            ...(pageToken ? { pageToken } : {}),
          }),
        },
        gcpAuditResponse
      );
    try {
      return await request();
    } catch (error) {
      if (!masked || !(error instanceof ReadError) || error.status !== 400) throw error;
      masked = false;
      return request();
    }
  };
  const readWindow = async (from: Date) => {
    const entries: AuditEntry[] = [];
    const seen = new Set<string>();
    let pageToken: string | undefined;
    do {
      const page = await readPage(from, pageToken);
      entries.push(...(page.entries ?? []));
      pageToken = page.nextPageToken;
      if (pageToken !== undefined && seen.has(pageToken)) throw new ReadError('malformed');
      if (pageToken !== undefined) seen.add(pageToken);
    } while (pageToken && entries.length < MAX_AUDIT_ENTRIES && seen.size < MAX_AUDIT_PAGES);
    if (!pageToken) return { entries, through: range.until };
    // Entries come oldest first, so a window with more left ends at the last one read. A page can
    // be empty and still point to more.
    const last = entries.at(-1);
    if (last === undefined) throw new ReadError('window_full');
    return { entries, through: new Date(last.timestamp) };
  };
  let read = await readWindow(range.from);
  if (cursor !== null && read.through <= cursor) read = await readWindow(cursor);
  if (cursor !== null && read.through <= cursor) throw new ReadError('window_full');

  const events: EventInput[] = read.entries.map((entry) => {
    const method = entry.protoPayload?.methodName ?? 'cloud.admin';
    const principal = entry.protoPayload?.authenticationInfo?.principalEmail;
    const resourceName = entry.protoPayload?.resourceName;
    const failed = (entry.protoPayload?.status?.code ?? 0) !== 0;
    return {
      source: feed.source,
      event_id: digest(`gcp:audit:${entry.insertId}`),
      at: entry.timestamp,
      action: classifyGcpAction(method),
      outcome: failed ? 'failure' : 'success',
      actor: principal
        ? { kind: 'user', id: digest(feed.source + ':' + principal.toLowerCase()) }
        : { kind: 'system' },
      target: {
        kind: 'cloud_resource',
        ...(resourceName ? { id: digest(resourceName) } : {}),
      },
      detail: {
        method: method.slice(0, 100),
        project: digest(project).slice(0, 16),
      },
    };
  });
  return { events, through: read.through };
}

export async function checkGcpHealth(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const project = feed.resource.trim();
    if (!GCP_PROJECT_ID_RE.test(project)) {
      return { ok: false, provider: 'gcp', error: 'invalid_setting' };
    }
    const token = await exchangeGoogleAccessToken({
      feed,
      scopes: GCP_AUDIT_SCOPES,
      now,
      fetcher,
      ...(signal ? { signal } : {}),
    });
    const client = createProviderHttpClient({
      allowedOrigins: [GCP_CRM_ORIGIN],
      now,
      fetcher,
      ...(signal ? { signal } : {}),
      maxRequests: 1,
    });
    await client.requestJson(
      `${GCP_CRM_ORIGIN}/v1/projects/${encodeURIComponent(project)}`,
      { method: 'GET', headers: { Authorization: 'Bearer ' + token } },
      z.object({ projectId: z.string() })
    );
    return { ok: true, provider: 'gcp' };
  } catch (error) {
    return {
      ok: false,
      provider: 'gcp',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
