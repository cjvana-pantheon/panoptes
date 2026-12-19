// Read-only Azure & Entra ID collector using native OAuth2 client-credentials / bearer flow.
// Reads Microsoft Graph Entra ID Directory Audits, Sign-in Logs, Privileged Role Assignments,
// and optional Azure Resource Manager Network Security Group posture.
import { open } from 'node:fs/promises';
import { isAddress } from '@panoptes/capabilities';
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

const LOGIN_ORIGIN = 'https://login.microsoftonline.com';
const GRAPH_ORIGIN = 'https://graph.microsoft.com';
const ARM_ORIGIN = 'https://management.azure.com';

const azureCredsFileSchema = z.object({
  clientId: z.guid(),
  clientSecret: z.string().min(8).max(512),
  tenantId: z.guid().optional(),
  subscriptionId: z.guid().optional(),
});

const oauthTokenSchema = z.object({
  access_token: z.string().min(10).max(8192),
});

interface AzureCredentials {
  readonly tenantId: string;
  readonly subscriptionId?: string;
  readonly clientId?: string;
  readonly clientSecret?: string;
  readonly bearerToken?: string;
}

async function resolveAzureCredentials(feed: RemoteFeed): Promise<AzureCredentials> {
  const [tenantId, subscriptionFromResource] = feed.resource.split(':');
  if (!tenantId) throw new ReadError('invalid_setting');

  const credsFile = feed.options?.credsFile;
  if (credsFile) {
    let handle;
    try {
      handle = await open(credsFile, 'r');
      const stat = await handle.stat();
      if (!stat.isFile() || stat.size === 0 || stat.size > 16 * 1024) {
        throw new ReadError('invalid_setting');
      }
      const parsed = azureCredsFileSchema.safeParse(JSON.parse(await handle.readFile('utf8')));
      if (!parsed.success) throw new ReadError('invalid_setting');
      const subscriptionId = subscriptionFromResource ?? parsed.data.subscriptionId;
      return {
        tenantId,
        ...(subscriptionId ? { subscriptionId } : {}),
        clientId: parsed.data.clientId,
        clientSecret: parsed.data.clientSecret,
      };
    } catch (error) {
      if (error instanceof ReadError) throw error;
      throw new ReadError('invalid_setting');
    } finally {
      await handle?.close().catch(() => undefined);
    }
  }
  if (feed.options?.clientId) {
    return {
      tenantId,
      ...(subscriptionFromResource ? { subscriptionId: subscriptionFromResource } : {}),
      clientId: feed.options.clientId,
      clientSecret: feed.credential,
    };
  }
  return {
    tenantId,
    ...(subscriptionFromResource ? { subscriptionId: subscriptionFromResource } : {}),
    bearerToken: feed.credential,
  };
}

async function acquireAzureToken(
  creds: AzureCredentials,
  scope: string,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<string> {
  if (creds.bearerToken) return creds.bearerToken;
  if (!creds.clientId || !creds.clientSecret) throw new ReadError('invalid_setting');
  const client = createProviderHttpClient({
    allowedOrigins: [LOGIN_ORIGIN],
    now,
    fetcher,
    ...(signal ? { signal } : {}),
    maxRequests: 1,
  });
  const body = new URLSearchParams({
    client_id: creds.clientId,
    client_secret: creds.clientSecret,
    scope,
    grant_type: 'client_credentials',
  }).toString();
  const res = await client.requestJson(
    `${LOGIN_ORIGIN}/${creds.tenantId}/oauth2/v2.0/token`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body,
    },
    oauthTokenSchema
  );
  return res.access_token;
}

const directoryAuditsSchema = z.object({
  value: z
    .array(
      z.object({
        id: z.string().min(1).max(200),
        activityDateTime: z.iso.datetime({ offset: true }),
        activityDisplayName: z.string().min(1).max(200),
        result: z.string().optional(),
        initiatedBy: z
          .object({
            user: z
              .object({ id: z.string().optional(), ipAddress: z.string().optional() })
              .optional(),
            app: z.object({ appId: z.string().optional() }).optional(),
          })
          .optional(),
        targetResources: z
          .array(z.object({ id: z.string().optional(), type: z.string().optional() }))
          .optional(),
      })
    )
    .max(100),
});

const signInsSchema = z.object({
  value: z
    .array(
      z.object({
        id: z.string().min(1).max(200),
        createdDateTime: z.iso.datetime({ offset: true }),
        userId: z.string().optional(),
        ipAddress: z.string().optional(),
        conditionalAccessStatus: z.string().optional(),
        status: z.object({ errorCode: z.number().optional() }).optional(),
      })
    )
    .max(100),
});

const roleAssignmentsSchema = z.object({
  value: z
    .array(
      z.object({
        id: z.string().min(1).max(200),
        principalId: z.string().optional(),
        roleDefinitionId: z.string().optional(),
      })
    )
    .max(100),
});

const armNsgsSchema = z.object({
  value: z
    .array(
      z.object({
        id: z.string().min(1).max(400),
        name: z.string().min(1).max(200),
        location: z.string().optional(),
        properties: z
          .object({
            securityRules: z
              .array(
                z.object({
                  properties: z
                    .object({
                      access: z.string().optional(),
                      direction: z.string().optional(),
                      sourceAddressPrefix: z.string().optional(),
                      destinationPortRange: z.string().optional(),
                    })
                    .optional(),
                })
              )
              .optional(),
          })
          .optional(),
      })
    )
    .max(50),
});

function classifyEntraAuditAction(name: string): EventAction {
  const lower = name.toLowerCase();
  if (lower.includes('mfa') || lower.includes('conditional access')) return 'mfa_changed';
  if (lower.includes('role') || lower.includes('member')) return 'role_change';
  if (lower.includes('secret') || lower.includes('credential') || lower.includes('key')) {
    return 'key_created';
  }
  return 'iam_policy_changed';
}

export async function collectAzure(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const creds = await resolveAzureCredentials(feed);
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const graphToken = await acquireAzureToken(
    creds,
    'https://graph.microsoft.com/.default',
    now,
    fetcher,
    signal
  );
  const graphHeaders = { Authorization: 'Bearer ' + graphToken };
  const client = createProviderHttpClient({
    allowedOrigins: [GRAPH_ORIGIN, ARM_ORIGIN],
    now,
    fetcher,
    ...(signal ? { signal } : {}),
  });

  const events: EventInput[] = [];
  const resources: CloudResourceSnapshot[] = [];
  const checks: CloudPostureCheckSnapshot[] = [];

  // 1. Entra ID Directory Audits
  const auditFilter = `activityDateTime ge ${range.from.toISOString()} and activityDateTime le ${range.until.toISOString()}`;
  const audits = await client.requestJson(
    `${GRAPH_ORIGIN}/v1.0/auditLogs/directoryAudits?${new URLSearchParams({ $filter: auditFilter, $top: '50' }).toString()}`,
    { method: 'GET', headers: graphHeaders },
    directoryAuditsSchema
  );
  for (const row of audits.value) {
    const actorUser = row.initiatedBy?.user?.id;
    const ip = row.initiatedBy?.user?.ipAddress;
    const targetId = row.targetResources?.[0]?.id;
    events.push({
      source: feed.source,
      event_id: digest(`azure:audit:${row.id}`),
      at: row.activityDateTime,
      action: classifyEntraAuditAction(row.activityDisplayName),
      outcome: row.result?.toLowerCase() === 'failure' ? 'failure' : 'success',
      actor: actorUser
        ? { kind: 'user', id: digest(feed.source + ':' + actorUser) }
        : { kind: 'system' },
      target: {
        kind: (row.targetResources?.[0]?.type ?? 'directory_object').toLowerCase().slice(0, 64),
        ...(targetId ? { id: digest(targetId) } : {}),
      },
      ...(ip && isAddress(ip) ? { ip } : {}),
      detail: { activity: row.activityDisplayName.slice(0, 100) },
    });
  }

  // 2. Entra ID Sign-in Logs (failures and CA bypasses)
  try {
    const signInFilter = `createdDateTime ge ${range.from.toISOString()} and createdDateTime le ${range.until.toISOString()}`;
    const signIns = await client.requestJson(
      `${GRAPH_ORIGIN}/v1.0/auditLogs/signIns?${new URLSearchParams({ $filter: signInFilter, $top: '50' }).toString()}`,
      { method: 'GET', headers: graphHeaders },
      signInsSchema
    );
    for (const row of signIns.value) {
      const failed = (row.status?.errorCode ?? 0) !== 0;
      const caNotApplied = row.conditionalAccessStatus?.toLowerCase() === 'notapplied';
      if (!failed && !caNotApplied) continue;
      events.push({
        source: feed.source,
        event_id: digest(`azure:signin:${row.id}`),
        at: row.createdDateTime,
        action: failed ? 'sign_in_failed' : 'idp_mfa_bypassed',
        outcome: failed ? 'failure' : 'success',
        actor: row.userId
          ? { kind: 'user', id: digest(feed.source + ':' + row.userId) }
          : { kind: 'anonymous' },
        ...(row.userId
          ? { target: { kind: 'user', id: digest(feed.source + ':' + row.userId) } }
          : {}),
        ...(row.ipAddress && isAddress(row.ipAddress) ? { ip: row.ipAddress } : {}),
        detail: {
          error_code: row.status?.errorCode ?? 0,
          conditional_access: (row.conditionalAccessStatus ?? 'unknown').slice(0, 32),
        },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 3. Entra ID Privileged Role Assignments summary
  try {
    const roles = await client.requestJson(
      `${GRAPH_ORIGIN}/v1.0/roleManagement/directory/roleAssignments?$top=50`,
      { method: 'GET', headers: graphHeaders },
      roleAssignmentsSchema
    );
    const uid = `entra://tenant/${creds.tenantId}/role-assignments`;
    const count = roles.value.length;
    resources.push({
      resourceKind: 'iam_role',
      resourceUid: uid,
      name: `entra-privileged-roles-${creds.tenantId.slice(0, 8)}`,
      region: 'global',
      exposure: 'authenticated',
      crownJewel: true,
      postureAttrs: { privileged_assignment_count: count },
    });
    checks.push({
      resourceUid: uid,
      checkId: 'cspm.azure.entra_privileged_roles_bounded',
      title: 'Entra ID standing privileged role assignments stay bounded',
      severity: 'medium',
      status: count <= 10 ? 'pass' : 'warn',
      evidence: { privileged_assignment_count: count },
    });
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 4. Optional Azure ARM Network Security Groups posture
  if (creds.subscriptionId) {
    try {
      const armToken = creds.bearerToken
        ? creds.bearerToken
        : await acquireAzureToken(
            creds,
            'https://management.azure.com/.default',
            now,
            fetcher,
            signal
          );
      const nsgs = await client.requestJson(
        `${ARM_ORIGIN}/subscriptions/${creds.subscriptionId}/providers/Microsoft.Network/networkSecurityGroups?api-version=2023-11-01`,
        { method: 'GET', headers: { Authorization: 'Bearer ' + armToken } },
        armNsgsSchema
      );
      for (const nsg of nsgs.value) {
        const openAdmin = (nsg.properties?.securityRules ?? []).some((rule) => {
          const props = rule.properties;
          return (
            props?.access === 'Allow' &&
            props.direction === 'Inbound' &&
            (props.sourceAddressPrefix === '*' || props.sourceAddressPrefix === '0.0.0.0/0') &&
            ['22', '3389', '5432', '3306', '*'].includes(props.destinationPortRange ?? '')
          );
        });
        resources.push({
          resourceKind: 'security_group',
          resourceUid: nsg.id,
          name: nsg.name,
          region: nsg.location ?? null,
          exposure: openAdmin ? 'public' : 'private',
          postureAttrs: { open_admin_port: openAdmin },
        });
        checks.push({
          resourceUid: nsg.id,
          checkId: 'cspm.azure.nsg_open_admin_port',
          title: 'Azure NSG restricts inbound SSH/RDP/DB ports from Internet',
          severity: 'high',
          status: openAdmin ? 'fail' : 'pass',
          evidence: { open_admin_port: openAdmin },
        });
      }
    } catch (error) {
      if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
    }
  }

  return {
    events,
    through: range.until,
    cloudSnapshot: {
      provider: 'azure',
      accountKey: creds.tenantId,
      displayName: `Azure ${feed.label}`,
      resources,
      checks,
    },
  };
}

export async function checkAzureHealth(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const creds = await resolveAzureCredentials(feed);
    const token = await acquireAzureToken(
      creds,
      'https://graph.microsoft.com/.default',
      now,
      fetcher,
      signal
    );
    const client = createProviderHttpClient({
      allowedOrigins: [GRAPH_ORIGIN],
      now,
      fetcher,
      ...(signal ? { signal } : {}),
      maxRequests: 1,
    });
    await client.requestJson(
      `${GRAPH_ORIGIN}/v1.0/organization?$top=1&$select=id`,
      { method: 'GET', headers: { Authorization: 'Bearer ' + token } },
      z.object({ value: z.array(z.unknown()) })
    );
    return { ok: true, provider: 'azure' };
  } catch (error) {
    return {
      ok: false,
      provider: 'azure',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
