// Read-only GCP collector using native node:crypto RS256 service-account JWT exchange
// (or bearer token) and pure Node 24 fetch.
// Reads Cloud Audit Logs (entries:list), IAM policy bindings, GCS bucket public access,
// and Compute Engine firewall rules.
import { sign } from 'node:crypto';
import { open } from 'node:fs/promises';
import type { EventAction, EventInput } from '@panoptes/core';
import { z } from 'zod';
import type {
  CloudPostureCheckSnapshot,
  CloudResourceSnapshot,
  ProviderCollectionResult,
  ProviderHealthResult,
} from './cloud-types.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const GCP_OAUTH_AUDIENCE = 'https://oauth2.googleapis.com/token';
export const GCP_OAUTH_TOKEN_URI = GCP_OAUTH_AUDIENCE;
const GCP_LOGGING_ORIGIN = 'https://logging.googleapis.com';
const GCP_CRM_ORIGIN = 'https://cloudresourcemanager.googleapis.com';
const GCP_STORAGE_ORIGIN = 'https://storage.googleapis.com';
const GCP_COMPUTE_ORIGIN = 'https://compute.googleapis.com';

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
    .max(100)
    .optional(),
  nextPageToken: z.string().max(2048).optional(),
});

const gcpIamPolicyResponse = z.object({
  bindings: z
    .array(
      z.object({
        role: z.string(),
        members: z.array(z.string()).optional(),
      })
    )
    .optional(),
});

const gcpBucketsResponse = z.object({
  items: z
    .array(
      z.object({
        id: z.string().optional(),
        name: z.string().min(1).max(200),
        location: z.string().optional(),
        iamConfiguration: z
          .object({
            publicAccessPrevention: z.string().optional(),
            uniformBucketLevelAccess: z.object({ enabled: z.boolean().optional() }).optional(),
          })
          .optional(),
      })
    )
    .max(50)
    .optional(),
});

const gcpFirewallsResponse = z.object({
  items: z
    .array(
      z.object({
        id: z.string().optional(),
        name: z.string().min(1).max(200),
        direction: z.string().optional(),
        disabled: z.boolean().optional(),
        sourceRanges: z.array(z.string()).optional(),
        allowed: z
          .array(
            z.object({ IPProtocol: z.string().optional(), ports: z.array(z.string()).optional() })
          )
          .optional(),
      })
    )
    .max(50)
    .optional(),
});

function classifyGcpAction(methodName: string): EventAction {
  const lower = methodName.toLowerCase();
  if (lower.includes('createkey') || lower.includes('serviceaccountkey')) return 'key_created';
  if (lower.includes('setiampolicy') || lower.includes('iam')) return 'iam_policy_changed';
  return 'cloud_config_changed';
}

const GCP_SCOPES = [
  'https://www.googleapis.com/auth/logging.read',
  'https://www.googleapis.com/auth/cloud-platform.read-only',
] as const;

export async function collectGcp(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const project = feed.resource;
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const token = await exchangeGoogleAccessToken({
    feed,
    scopes: GCP_SCOPES,
    now,
    fetcher,
    ...(signal ? { signal } : {}),
  });
  const authHeader = { Authorization: 'Bearer ' + token };
  const client = createProviderHttpClient({
    allowedOrigins: [GCP_LOGGING_ORIGIN, GCP_CRM_ORIGIN, GCP_STORAGE_ORIGIN, GCP_COMPUTE_ORIGIN],
    now,
    fetcher,
    ...(signal ? { signal } : {}),
  });

  const events: EventInput[] = [];
  const resources: CloudResourceSnapshot[] = [];
  const checks: CloudPostureCheckSnapshot[] = [];

  // 1. Cloud Audit Logs (Admin Activity & Policy Denied)
  let pageToken: string | undefined;
  for (let page = 0; page < 2; page += 1) {
    const body = JSON.stringify({
      resourceNames: [`projects/${project}`],
      filter: `logName:"cloudaudit.googleapis.com" AND timestamp>="${range.from.toISOString()}" AND timestamp<="${range.until.toISOString()}"`,
      orderBy: 'timestamp asc',
      pageSize: 50,
      ...(pageToken ? { pageToken } : {}),
    });
    const res = await client.requestJson(
      `${GCP_LOGGING_ORIGIN}/v2/entries:list`,
      {
        method: 'POST',
        headers: { ...authHeader, 'content-type': 'application/json' },
        body,
      },
      gcpAuditResponse
    );
    for (const entry of res.entries ?? []) {
      const method = entry.protoPayload?.methodName ?? 'cloud.admin';
      const principal = entry.protoPayload?.authenticationInfo?.principalEmail;
      const resourceName = entry.protoPayload?.resourceName;
      const failed = (entry.protoPayload?.status?.code ?? 0) !== 0;
      events.push({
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
      });
    }
    pageToken = res.nextPageToken;
    if (!pageToken) break;
  }

  // 2. Project IAM Policy bindings
  try {
    const iam = await client.requestJson(
      `${GCP_CRM_ORIGIN}/v1/projects/${project}:getIamPolicy`,
      {
        method: 'POST',
        headers: { ...authHeader, 'content-type': 'application/json' },
        body: '{}',
      },
      gcpIamPolicyResponse
    );
    const publicBindings = (iam.bindings ?? []).filter((b) =>
      (b.members ?? []).some((m) => m === 'allUsers' || m === 'allAuthenticatedUsers')
    );
    const uid = `//cloudresourcemanager.googleapis.com/projects/${project}`;
    resources.push({
      resourceKind: 'iam_policy',
      resourceUid: uid,
      name: `${project}-iam-policy`,
      region: 'global',
      exposure: publicBindings.length > 0 ? 'public' : 'private',
      crownJewel: true,
      postureAttrs: {
        binding_count: iam.bindings?.length ?? 0,
        public_binding_count: publicBindings.length,
      },
    });
    checks.push({
      resourceUid: uid,
      checkId: 'cspm.gcp.iam_no_public_bindings',
      title: 'GCP project IAM policy has no allUsers/allAuthenticatedUsers bindings',
      severity: 'critical',
      status: publicBindings.length === 0 ? 'pass' : 'fail',
      evidence: { public_binding_count: publicBindings.length },
    });
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 3. GCS bucket public access prevention
  try {
    const buckets = await client.requestJson(
      `${GCP_STORAGE_ORIGIN}/storage/v1/b?project=${encodeURIComponent(project)}&maxResults=25`,
      { method: 'GET', headers: authHeader },
      gcpBucketsResponse
    );
    for (const bucket of buckets.items ?? []) {
      const enforced = bucket.iamConfiguration?.publicAccessPrevention === 'enforced';
      const uniform = bucket.iamConfiguration?.uniformBucketLevelAccess?.enabled === true;
      const uid = `gs://${bucket.name}`;
      resources.push({
        resourceKind: 'storage_bucket',
        resourceUid: uid,
        name: bucket.name,
        region: bucket.location?.toLowerCase() ?? null,
        exposure: enforced ? 'private' : 'unknown',
        postureAttrs: { public_access_prevention: enforced, uniform_access: uniform },
      });
      checks.push({
        resourceUid: uid,
        checkId: 'cspm.gcp.gcs_public_access_prevention',
        title: 'GCS bucket enforces public access prevention and uniform access',
        severity: 'high',
        status: enforced && uniform ? 'pass' : 'fail',
        evidence: { enforced, uniform },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 4. Compute Engine firewall rules exposing admin ports to 0.0.0.0/0
  try {
    const fws = await client.requestJson(
      `${GCP_COMPUTE_ORIGIN}/compute/v1/projects/${project}/global/firewalls?maxResults=25`,
      { method: 'GET', headers: authHeader },
      gcpFirewallsResponse
    );
    for (const fw of fws.items ?? []) {
      if (fw.disabled === true || fw.direction === 'EGRESS') continue;
      const openWorld = (fw.sourceRanges ?? []).some(
        (cidr) => cidr === '0.0.0.0/0' || cidr === '::/0'
      );
      const sensitive = (fw.allowed ?? []).some((rule) =>
        (rule.ports ?? []).some((p) => ['22', '3389', '5432', '3306', '6379'].includes(p))
      );
      const uid = `//compute.googleapis.com/projects/${project}/global/firewalls/${fw.name}`;
      resources.push({
        resourceKind: 'security_group',
        resourceUid: uid,
        name: fw.name,
        region: 'global',
        exposure: openWorld ? 'public' : 'private',
        postureAttrs: { open_world: openWorld, sensitive_port_exposed: openWorld && sensitive },
      });
      checks.push({
        resourceUid: uid,
        checkId: 'cspm.gcp.compute_firewall_admin_ports',
        title: 'GCP firewall restricts SSH/RDP/DB ports from 0.0.0.0/0',
        severity: 'high',
        status: openWorld && sensitive ? 'fail' : 'pass',
        evidence: { open_world: openWorld, sensitive_port: sensitive },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  return {
    events,
    through: range.until,
    cloudSnapshot: {
      provider: 'gcp',
      accountKey: project,
      displayName: `GCP ${feed.label}`,
      resources,
      checks,
    },
  };
}

export async function checkGcpHealth(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const token = await exchangeGoogleAccessToken({
      feed,
      scopes: GCP_SCOPES,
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
      `${GCP_CRM_ORIGIN}/v1/projects/${feed.resource}`,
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
