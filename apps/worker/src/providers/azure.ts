// Read-only Azure & Entra ID collector using native OAuth2 client-credentials / bearer flow.
// Reads Microsoft Graph Entra ID Directory Audits, Sign-in Logs, Privileged Role Assignments,
// and optional Azure Resource Manager Network Security Group posture.
import { open } from 'node:fs/promises';
import { isAddress } from '@panoptes/capabilities';
import type { EventAction, EventInput } from '@panoptes/core';
import { z } from 'zod';
import { EVERY_PORT, type IngressRule, judgeIngress } from './aws-azure-ingress.js';
import { isRefusal, logNotes, pauseFor } from './aws-azure-log.js';
import type {
  CloudPostureCheckSnapshot,
  CloudResourceSnapshot,
  ProviderCollectionResult,
  ProviderHealthResult,
  SnapshotSection,
} from './cloud-types.js';
import {
  collectionWindow,
  createProviderHttpClient,
  pacer,
  type PageClock,
  ReadError,
  readNewestFirst,
  systemClock,
} from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const LOGIN_ORIGIN = 'https://login.microsoftonline.com';
const GRAPH_ORIGIN = 'https://graph.microsoft.com';
const ARM_ORIGIN = 'https://management.azure.com';

// Graph answers one app five report requests in ten seconds for a tenant, across both logs. Each
// log may use five, so a poll that needs them all waits once, well inside the worker's one minute.
const LOG_REQUESTS = 5;
// One poll is stored in one statement, which holds about 3,400 rows. Both logs together stay below.
const LOG_PAGE = 300;
const LOG_TIMEOUT_MS = 25_000;
// The audits are read first. The sign-ins get what they leave, and at least the other half.
const AUDITS_TIMEOUT_MS = LOG_TIMEOUT_MS / 2;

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

// Graph sends null for much of what it does not know, and one row refused here stops the feed.
const optionalText = z.string().nullish();

const directoryAuditsSchema = z.object({
  value: z
    .array(
      z.object({
        id: z.string().min(1).max(200),
        activityDateTime: z.iso.datetime({ offset: true }),
        activityDisplayName: z.string().min(1).max(200),
        result: optionalText,
        initiatedBy: z
          .object({ user: z.object({ id: optionalText, ipAddress: optionalText }).nullish() })
          .nullish(),
        targetResources: z.array(z.object({ id: optionalText, type: optionalText })).nullish(),
      })
    )
    .max(LOG_PAGE),
  '@odata.nextLink': optionalText,
});

const signInsSchema = z.object({
  value: z
    .array(
      z.object({
        id: z.string().min(1).max(200),
        createdDateTime: z.iso.datetime({ offset: true }),
        userId: optionalText,
        ipAddress: optionalText,
        conditionalAccessStatus: optionalText,
        status: z.object({ errorCode: z.number().nullish() }).nullish(),
      })
    )
    .max(LOG_PAGE),
  '@odata.nextLink': optionalText,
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

// A rule holds one value or a list in each field pair, and the unused half may be empty or null.
const nsgRuleSchema = z.object({
  protocol: z.string().nullish(),
  access: z.string().nullish(),
  direction: z.string().nullish(),
  sourceAddressPrefix: z.string().nullish(),
  sourceAddressPrefixes: z.array(z.string()).nullish(),
  destinationPortRange: z.string().nullish(),
  destinationPortRanges: z.array(z.string()).nullish(),
});

const armNsgsSchema = z.object({
  value: z.array(
    z.object({
      id: z.string().min(1).max(400),
      name: z.string().min(1).max(200),
      location: z.string().optional(),
      properties: z
        .object({
          securityRules: z.array(z.object({ properties: nsgRuleSchema.optional() })).optional(),
        })
        .optional(),
    })
  ),
  nextLink: z.string().nullish(),
});

/** Paging links are not followed. Only the token is taken from one, for a URL built here. */
function skipTokenIn(link: string | null | undefined): string | undefined {
  if (!link) return undefined;
  const params = URL.canParse(link) ? new URL(link).searchParams : new URLSearchParams();
  for (const [name, value] of params) {
    if (name.toLowerCase() === '$skiptoken' && value !== '') return value;
  }
  throw new ReadError('malformed');
}

/** What an inbound allow rule lets in. Nothing for a deny rule or an outbound one. */
function ingressRules(rule: z.output<typeof nsgRuleSchema> | undefined): IngressRule[] {
  if (rule?.access?.toLowerCase() !== 'allow' || rule.direction?.toLowerCase() !== 'inbound') {
    return [];
  }
  const either = (one: string | null | undefined, list: string[] | null | undefined) => [
    ...(one ? [one] : []),
    ...(list ?? []),
  ];
  const sources = either(rule.sourceAddressPrefix, rule.sourceAddressPrefixes);
  const ranges = either(rule.destinationPortRange, rule.destinationPortRanges);
  const ports =
    ranges.length === 0 ? [EVERY_PORT] : ranges.map((r) => (r === '*' ? EVERY_PORT : r));
  const protocol = rule.protocol?.toLowerCase() ?? '*';
  // The posture scan takes `*` to open every port, but here such a rule can still name a few.
  if (protocol === '*') {
    return ['tcp', 'udp'].map((name) => ({ protocol: name, source_ranges: sources, ports }));
  }
  const hasPorts = protocol === 'tcp' || protocol === 'udp';
  return [{ protocol, source_ranges: sources, ports: hasPorts ? ports : [] }];
}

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
  signal?: AbortSignal,
  clock: PageClock = systemClock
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
  const logsEnd = clock.now() + LOG_TIMEOUT_MS;
  const turn = pacer(5, 10_000, clock);
  const readLog = <Row>(log: {
    readonly name: 'directoryAudits' | 'signIns';
    readonly schema: z.ZodType<{ value: Row[]; '@odata.nextLink'?: string | null | undefined }>;
    readonly timeField: string;
    readonly timeOf: (row: Row) => string;
    readonly params?: Readonly<Record<string, string>>;
    readonly timeMs: number;
  }) => {
    const timeMs = Math.max(1, Math.round(log.timeMs));
    const client = createProviderHttpClient({
      allowedOrigins: [GRAPH_ORIGIN],
      now,
      fetcher,
      maxRequests: LOG_REQUESTS,
      timeoutMs: timeMs,
      ...(signal ? { signal } : {}),
    });
    return readNewestFirst<Row>({
      range,
      cursor,
      now,
      requests: LOG_REQUESTS,
      pageSize: LOG_PAGE,
      clock,
      timeMs,
      turn,
      timeOf: (row) => Date.parse(log.timeOf(row)),
      page: async ({ from, until }, size, token) => {
        const query = new URLSearchParams({
          $filter: `${log.timeField} ge ${from.toISOString()} and ${log.timeField} le ${until.toISOString()}`,
          $top: String(size),
          ...log.params,
          ...(token === undefined ? {} : { $skiptoken: token }),
        });
        const answer = await client.requestJson(
          `${GRAPH_ORIGIN}/v1.0/auditLogs/${log.name}?${query.toString()}`,
          { method: 'GET', headers: graphHeaders },
          log.schema
        );
        return { rows: answer.value, next: skipTokenIn(answer['@odata.nextLink']) };
      },
    });
  };

  const events: EventInput[] = [];
  const resources: CloudResourceSnapshot[] = [];
  const checks: CloudPostureCheckSnapshot[] = [];

  // 1. Entra ID Directory Audits
  const audits = await readLog({
    name: 'directoryAudits',
    schema: directoryAuditsSchema,
    timeField: 'activityDateTime',
    timeOf: (row) => row.activityDateTime,
    params: { $orderby: 'activityDateTime desc' },
    timeMs: AUDITS_TIMEOUT_MS,
  });
  // An application that may not read the audits is set up wrong, and the feed says so. After
  // anything else the reads below still run, and the rows that were read are kept.
  if (isRefusal(audits.failure)) throw audits.failure;
  const failures: (ReadError | undefined)[] = [audits.failure];
  events.push(...logNotes(feed, 'directory_audits', audits));
  for (const row of audits.rows) {
    const actorUser = row.initiatedBy?.user?.id;
    const ip = row.initiatedBy?.user?.ipAddress;
    const targetId = row.targetResources?.[0]?.id;
    events.push({
      source: feed.source,
      event_id: digest(`azure:audit:${row.id}`),
      at: row.activityDateTime,
      action: classifyEntraAuditAction(row.activityDisplayName),
      outcome: ['failure', 'timeout'].includes(row.result?.toLowerCase() ?? '')
        ? 'failure'
        : 'success',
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

  // 2. Entra ID Sign-in Logs: failures, and successes that no Conditional Access policy covered.
  // Both logs share the checkpoint, so it stays at the one that was read less far.
  let through = audits.through;
  let logUnread = audits.failure !== undefined;
  const graphRefused = () => failures.some((failure) => failure?.kind === 'rate_limited');
  if (!graphRefused()) {
    const signIns = await readLog({
      name: 'signIns',
      schema: signInsSchema,
      timeField: 'createdDateTime',
      timeOf: (row) => row.createdDateTime,
      timeMs: logsEnd - clock.now(),
    });
    for (const row of signIns.rows) {
      const failed = (row.status?.errorCode ?? 0) !== 0;
      const caNotApplied = row.conditionalAccessStatus?.toLowerCase() === 'notapplied';
      if (!failed && !caNotApplied) continue;
      events.push({
        source: feed.source,
        event_id: digest(`azure:signin:${row.id}`),
        at: row.createdDateTime,
        // "Not applied" is every sign-in of a tenant with no policy, so it shows no MFA bypass.
        action: failed ? 'sign_in_failed' : 'sign_in',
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
    if (isRefusal(signIns.failure)) {
      // Without the licence or permission this log is never read, and the audits go on alone.
      checks.push({
        checkId: 'cspm.azure.entra_sign_in_log',
        title: 'Entra ID sign-in log can be read',
        severity: 'medium',
        status: 'skipped',
        evidence: { reason: signIns.failure.kind },
      });
    } else {
      // Any other failure keeps the checkpoint, or these sign-ins would never be asked for again.
      failures.push(signIns.failure);
      if (signIns.failure) logUnread = true;
      events.push(...logNotes(feed, 'sign_ins', signIns));
      if (signIns.through < through) through = signIns.through;
    }
  } else {
    through = cursor ?? range.from;
  }

  // The posture reads below share one client.
  const client = createProviderHttpClient({
    allowedOrigins: [GRAPH_ORIGIN, ARM_ORIGIN],
    now,
    fetcher,
    ...(signal ? { signal } : {}),
  });

  // 3. Entra ID Privileged Role Assignments summary. Leave Graph alone once it asked for a pause.
  try {
    if (graphRefused()) throw new ReadError('rate_limited');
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
    if (error instanceof ReadError && error.kind === 'rate_limited') failures.push(error);
  }

  // 4. Optional Azure ARM Network Security Groups posture
  let sections: Readonly<Record<string, SnapshotSection>> | undefined;
  if (creds.subscriptionId) {
    let groupsRead = 0;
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
      let skipToken: string | undefined;
      do {
        const query = new URLSearchParams({
          'api-version': '2023-11-01',
          ...(skipToken === undefined ? {} : { $skipToken: skipToken }),
        });
        const page = await client.requestJson(
          `${ARM_ORIGIN}/subscriptions/${creds.subscriptionId}/providers/Microsoft.Network/networkSecurityGroups?${query.toString()}`,
          { method: 'GET', headers: { Authorization: 'Bearer ' + armToken } },
          armNsgsSchema
        );
        for (const nsg of page.value) {
          const rules = (nsg.properties?.securityRules ?? []).flatMap((rule) =>
            ingressRules(rule.properties)
          );
          const { sensitivePort: openAdmin } = judgeIngress(rules);
          groupsRead += 1;
          resources.push({
            resourceKind: 'security_group',
            resourceUid: nsg.id,
            name: nsg.name,
            region: nsg.location ?? null,
            exposure: openAdmin ? 'public' : 'private',
            postureAttrs: { open_admin_port: openAdmin, ingress_rules: rules },
          });
          checks.push({
            resourceUid: nsg.id,
            checkId: 'cspm.azure.nsg_open_admin_port',
            title: 'No Azure NSG rule allows SSH, RDP or database ports from the internet',
            severity: 'high',
            status: openAdmin ? 'fail' : 'pass',
            evidence: {
              open_admin_port: openAdmin,
              ...(openAdmin
                ? { note: 'A rule allows this. A deny rule with a higher priority may still win.' }
                : {}),
            },
          });
        }
        skipToken = skipTokenIn(page.nextLink);
      } while (skipToken !== undefined);
    } catch (error) {
      const failure = error instanceof ReadError ? error : new ReadError('malformed');
      if (failure.kind === 'rate_limited') failures.push(failure);
      // Some groups were not read, or none when the role is missing or was taken away. Only a list
      // that says so keeps the groups stored before from reading as checked.
      sections = {
        security_groups: {
          status: 'partial',
          error: failure.kind,
          items: groupsRead,
          kinds: ['security_group'],
        },
      };
    }
  }

  return {
    events,
    through,
    ...pauseFor(failures),
    ...(logUnread ? { logUnread } : {}),
    cloudSnapshot: {
      provider: 'azure',
      accountKey: creds.tenantId,
      displayName: `Azure ${feed.label}`,
      resources,
      checks,
      ...(sections ? { sections } : {}),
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
