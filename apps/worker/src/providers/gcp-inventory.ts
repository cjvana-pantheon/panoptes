// Lists what runs in one GCP project: IAM policy, buckets, firewall rules, VMs, GKE clusters and
// node pools, Artifact Registry repositories, Cloud Run services and Cloud SQL instances. Each
// section succeeds or fails alone and says so, because only a complete listing can show that
// something is gone. The field masks keep startup scripts and other metadata values out.
import {
  type CloudExposure,
  type CloudResourceKind,
  type CollectionSection,
  formatOsBuild,
  parseOsBuild,
} from '@panoptes/core';
import { z } from 'zod';
import type {
  CloudAccountSnapshot,
  CloudPostureCheckSnapshot,
  CloudResourceSnapshot,
  LabelSet,
  SnapshotSection,
} from './cloud-types.js';
import {
  GCP_INVENTORY_SCOPES,
  GCP_PROJECT_ID_RE,
  GCP_SQL_SCOPES,
  exchangeGoogleAccessToken,
} from './gcp.js';
import { type ProviderHttpClient, ReadError, createProviderHttpClient } from './read.js';
import type { RemoteFeed } from './settings.js';

const CRM = 'https://cloudresourcemanager.googleapis.com';
const STORAGE = 'https://storage.googleapis.com';
const COMPUTE = 'https://compute.googleapis.com';
const CONTAINER = 'https://container.googleapis.com';
const ARTIFACT = 'https://artifactregistry.googleapis.com';
const RUN = 'https://run.googleapis.com';
const SQL = 'https://sqladmin.googleapis.com';

// The worker holds a one-minute claim per tick. A slow project gives up well inside its lease.
const TIMEOUT_MS = 45_000;
const MAX_REQUESTS = 1_000;
const MAX_PAGES = 500;
// A page over the response limit is read again in smaller pages.
const PAGE_SIZES = [500, 100, 20] as const;
const LOCATIONS_AT_ONCE = 8;

/** The project has this API turned off, so it runs nothing the API would list. */
class ApiDisabled extends ReadError {
  constructor() {
    super('not_permitted');
  }
}

const refusal = z.object({
  error: z.object({
    details: z.array(
      z.object({
        reason: z.string().optional(),
        metadata: z.object({ consumer: z.string().optional() }).optional(),
      })
    ),
  }),
});

/**
 * Google also answers SERVICE_DISABLED when the API is off in the caller's own project, which says
 * nothing about the project being read, so the consumer has to be the one asked about.
 */
function explainRefusal(consumers: readonly string[]) {
  return (body: string): ReadError | null => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      return null;
    }
    const details = refusal.safeParse(parsed);
    return details.success &&
      details.data.error.details.some(
        ({ reason, metadata }) =>
          reason === 'SERVICE_DISABLED' && consumers.includes(metadata?.consumer ?? '')
      )
      ? new ApiDisabled()
      : null;
  };
}

interface Page {
  readonly items: readonly unknown[];
  readonly next: string | undefined;
  /** The service said it left something out, for example a zone it could not reach. */
  readonly incomplete: boolean;
}
interface Listing<T> {
  readonly items: T[];
  /** Null only when every page was read, nothing was left out and every item made sense. */
  readonly error: ReadError | null;
}

function asReadError(error: unknown): ReadError {
  if (error instanceof ReadError) return error;
  throw error;
}

/** Reads every page. What was read before a failure is kept, with the failure beside it. */
async function listAll<T>(
  item: z.ZodType<T>,
  read: (pageSize: number, pageToken: string | undefined) => Promise<Page>
): Promise<Listing<T>> {
  let last: Listing<T> = { items: [], error: null };
  for (const size of PAGE_SIZES) {
    last = await listPages(item, (token) => read(size, token));
    if (last.error?.kind !== 'too_large') break;
  }
  return last;
}

async function listPages<T>(
  item: z.ZodType<T>,
  read: (pageToken: string | undefined) => Promise<Page>
): Promise<Listing<T>> {
  const items: T[] = [];
  const seen = new Set<string>();
  let problem: ReadError | null = null;
  let token: string | undefined;
  for (;;) {
    let page: Page;
    try {
      page = await read(token);
    } catch (error) {
      return { items, error: asReadError(error) };
    }
    for (const raw of page.items) {
      const parsed = item.safeParse(raw);
      if (parsed.success) items.push(parsed.data);
      else problem ??= new ReadError('malformed');
    }
    if (page.incomplete) problem ??= new ReadError('unreachable');
    if (!page.next) return { items, error: problem };
    if (seen.has(page.next)) return { items, error: new ReadError('malformed') };
    if (seen.size >= MAX_PAGES) return { items, error: new ReadError('window_full') };
    seen.add(page.next);
    token = page.next;
  }
}

async function eachAtMost<T>(
  values: readonly T[],
  limit: number,
  run: (value: T) => Promise<void>
): Promise<void> {
  const queue = values.values();
  await Promise.all(
    Array.from({ length: Math.min(limit, values.length) }, async () => {
      for (const value of queue) await run(value);
    })
  );
}

const labels = z.record(z.string(), z.string()).optional();
const token = z.string().max(4096).optional();
const list = z.array(z.unknown()).optional();

const projectResponse = z.object({ projectNumber: z.string().regex(/^[0-9]{1,20}$/), labels });
const tagsResponse = z.object({ effectiveTags: list, nextPageToken: token });
const tag = z.object({ namespacedTagKey: z.string(), namespacedTagValue: z.string() });

const iamResponse = z.object({
  bindings: z
    .array(z.object({ role: z.string(), members: z.array(z.string()).optional() }))
    .optional(),
});
const itemsResponse = z.object({ items: list, nextPageToken: token });
const bucket = z.object({
  name: z.string().min(1).max(300),
  location: z.string().optional(),
  labels,
  iamConfiguration: z
    .object({
      publicAccessPrevention: z.string().optional(),
      uniformBucketLevelAccess: z.object({ enabled: z.boolean().optional() }).optional(),
    })
    .optional(),
});
const firewall = z.object({
  name: z.string().min(1).max(200),
  direction: z.string().optional(),
  disabled: z.boolean().optional(),
  sourceRanges: z.array(z.string()).optional(),
  sourceTags: z.array(z.string()).optional(),
  sourceServiceAccounts: z.array(z.string()).optional(),
  allowed: z
    .array(z.object({ IPProtocol: z.string().optional(), ports: z.array(z.string()).optional() }))
    .optional(),
});

const aggregatedResponse = z.object({
  items: z
    .record(
      z.string(),
      z.looseObject({ warning: z.object({ code: z.string().optional() }).optional() })
    )
    .optional(),
  unreachables: z.array(z.string()).optional(),
  nextPageToken: token,
});
const instance = z.object({
  scope: z.string(),
  value: z.object({
    name: z.string().min(1).max(200),
    creationTimestamp: z.string().optional(),
    status: z.string().optional(),
    labels,
    tags: z.object({ items: z.array(z.string()).optional() }).optional(),
    metadata: z.object({ items: z.array(z.object({ key: z.string() })).optional() }).optional(),
    disks: z
      .array(
        z.object({
          boot: z.boolean().optional(),
          source: z.string().optional(),
          licenses: z.array(z.string()).optional(),
        })
      )
      .optional(),
    networkInterfaces: z
      .array(
        z.object({
          accessConfigs: z.array(z.object({ natIP: z.string().optional() })).optional(),
          ipv6AccessConfigs: z.array(z.object({ externalIpv6: z.string().optional() })).optional(),
        })
      )
      .optional(),
  }),
});
const disk = z.object({
  scope: z.string(),
  value: z.object({ selfLink: z.string(), sourceImage: z.string().optional() }),
});

const clustersResponse = z.object({
  clusters: list,
  missingZones: z.array(z.string()).optional(),
});
const cluster = z.object({
  name: z.string().min(1).max(200),
  location: z.string().optional(),
  currentMasterVersion: z.string().optional(),
  releaseChannel: z.object({ channel: z.string().optional() }).optional(),
  resourceLabels: labels,
  nodePools: z
    .array(
      z.object({
        name: z.string().min(1).max(200),
        version: z.string().optional(),
        initialNodeCount: z.number().optional(),
        config: z.object({ imageType: z.string().optional(), labels }).optional(),
        management: z.object({ autoUpgrade: z.boolean().optional() }).optional(),
      })
    )
    .optional(),
});

const locationsResponse = z.object({ locations: list, nextPageToken: token });
const location = z.object({ locationId: z.string().regex(/^[a-z0-9-]{1,60}$/) });
const repositoriesResponse = z.object({ repositories: list, nextPageToken: token });
const repository = z.object({
  name: z.string().min(1).max(300),
  format: z.string().optional(),
  labels,
});
const servicesResponse = z.object({
  services: list,
  unreachable: z.array(z.string()).optional(),
  nextPageToken: token,
});
const service = z.object({
  name: z.string().min(1).max(300),
  ingress: z.string().optional(),
  labels,
  template: z
    .object({ containers: z.array(z.object({ image: z.string().optional() })).optional() })
    .optional(),
});
const sqlResponse = z.object({
  items: list,
  warnings: z.array(z.object({ code: z.string().optional() })).optional(),
  nextPageToken: token,
});
const sqlInstance = z.object({
  name: z.string().min(1).max(200),
  region: z.string().optional(),
  databaseVersion: z.string().optional(),
  maintenanceVersion: z.string().optional(),
  settings: z
    .object({
      userLabels: labels,
      ipConfiguration: z
        .object({
          ipv4Enabled: z.boolean().optional(),
          authorizedNetworks: z.array(z.object({ value: z.string().optional() })).optional(),
        })
        .optional(),
    })
    .optional(),
});

const COS_IMAGE = /(?:^|[/-])cos-(?:[a-z][a-z0-9]*-)*(\d{2,3}-\d{5,6}-\d{1,5}-\d{1,5})(?!\d)/i;

/** The Container-Optimized OS build a label or an image name states, in the stored spelling. */
export function extractCosBuildId(candidates: readonly (string | undefined)[]): string | null {
  for (const raw of candidates) {
    if (!raw) continue;
    const build = parseOsBuild(COS_IMAGE.exec(raw)?.[1] ?? raw);
    if (build !== null) return formatOsBuild(build);
  }
  return null;
}

const patchVersion = (version: string | undefined): number[] | null =>
  /^(\d+)\.(\d+)\.(\d+)/
    .exec(version ?? '')
    ?.slice(1)
    .map(Number) ?? null;

/** Whether nodes run an older patch release than the control plane, or null if either is unread. */
function lagsBehind(node: string | undefined, control: string | undefined): boolean | null {
  const [older, newer] = [patchVersion(node), patchVersion(control)];
  if (older === null || newer === null) return null;
  const at = older.findIndex((part, index) => part !== newer[index]);
  return at !== -1 && older[at]! < newer[at]!;
}

/** SSH, RDP, PostgreSQL, MySQL and Redis. */
const SENSITIVE_PORTS = [22, 3389, 5432, 3306, 6379];
const PORT_PROTOCOLS = ['all', 'tcp', 'udp', 'sctp', '6', '17', '132'];

/** The ports a rule's allow entry opens. One that lists none opens all, unless it can't have any. */
function portsOf(entry: { IPProtocol?: string | undefined; ports?: string[] | undefined }) {
  if (!PORT_PROTOCOLS.includes((entry.IPProtocol ?? 'all').toLowerCase())) return [];
  return entry.ports !== undefined && entry.ports.length > 0 ? entry.ports : ['0-65535'];
}

/** Whether a port or range such as `20-25` covers a port. One that can't be read counts as if. */
function covers(range: string, port: number): boolean {
  const [from = NaN, to = from] = range.split('-').map(Number);
  return !(port < from || port > to);
}

const pathOf = (url: string) => url.slice(url.indexOf('/projects/'));

/** What each section lists. A section with no kinds only adds detail to other sections. */
const SECTIONS = {
  project: [],
  project_tags: [],
  iam_policy: ['iam_policy'],
  buckets: ['storage_bucket'],
  firewalls: ['security_group'],
  instances: ['vm_instance'],
  disks: [],
  clusters: ['k8s_cluster', 'gke_node_pool'],
  repositories: ['artifact_repository'],
  cloud_run: ['cloud_run_service'],
  cloud_sql: ['database_instance'],
} as const satisfies Record<string, readonly CloudResourceKind[]>;
type SectionName = keyof typeof SECTIONS;

function sectionOf({ items, error }: Listing<unknown>): CollectionSection {
  if (error === null) return { status: 'ok', error: null, items: items.length };
  if (error instanceof ApiDisabled && items.length === 0) {
    return { status: 'disabled', error: null, items: 0 };
  }
  return { status: items.length > 0 ? 'partial' : 'error', error: error.kind, items: items.length };
}

export async function collectGcpInventory(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<CloudAccountSnapshot> {
  const project = feed.resource.trim();
  if (!GCP_PROJECT_ID_RE.test(project)) throw new ReadError('invalid_setting');
  const resources: CloudResourceSnapshot[] = [];
  const checks: CloudPostureCheckSnapshot[] = [];
  const sections: Partial<Record<SectionName, SnapshotSection>> = {};
  let labelSet: LabelSet = { values: {}, complete: false };
  let tagSet: LabelSet = { values: {}, complete: false };
  let retryAfterMs = 0;
  const record = (name: SectionName, listing: Listing<unknown>) => {
    sections[name] = { ...sectionOf(listing), kinds: SECTIONS[name] };
    retryAfterMs = Math.max(retryAfterMs, listing.error?.retryMs ?? 0);
  };
  const snapshot = (): CloudAccountSnapshot => ({
    provider: 'gcp',
    accountKey: project,
    displayName: `GCP ${feed.label}`,
    resources,
    checks,
    sections,
    accountLabels: { labels: labelSet, tags: tagSet },
    retryAfterMs,
  });

  const consumers = [`projects/${project}`];
  const client = createProviderHttpClient({
    allowedOrigins: [CRM, STORAGE, COMPUTE, CONTAINER, ARTIFACT, RUN, SQL],
    now,
    fetcher,
    maxRequests: MAX_REQUESTS,
    timeoutMs: TIMEOUT_MS,
    explain: explainRefusal(consumers),
    ...(signal ? { signal } : {}),
  });
  const accessToken = (scopes: readonly string[]) =>
    exchangeGoogleAccessToken({ feed, scopes, now, fetcher, ...(signal ? { signal } : {}) });
  let bearer: string;
  try {
    bearer = await accessToken(GCP_INVENTORY_SCOPES);
  } catch (error) {
    const failed = { items: [], error: asReadError(error) };
    for (const name of Object.keys(SECTIONS) as SectionName[]) record(name, failed);
    return snapshot();
  }
  const reader =
    (bearer: string) =>
    <S extends z.ZodType>(
      url: string,
      params: Record<string, string | number | undefined>,
      schema: S
    ) =>
      get(client, bearer, url, params, schema);
  const read = reader(bearer);

  try {
    const info = await read(
      `${CRM}/v1/projects/${project}`,
      { fields: 'projectNumber,labels' },
      projectResponse
    );
    consumers.push(`projects/${info.projectNumber}`);
    record('project', { items: [info], error: null });
    labelSet = { values: info.labels ?? {}, complete: true };
    const tags = await listAll(tag, async (pageSize, pageToken) => {
      const page = await read(
        `${CRM}/v3/effectiveTags`,
        {
          parent: `//cloudresourcemanager.googleapis.com/projects/${info.projectNumber}`,
          pageSize: Math.min(pageSize, 300),
          pageToken,
        },
        tagsResponse
      );
      return { items: page.effectiveTags ?? [], next: page.nextPageToken, incomplete: false };
    });
    record('project_tags', tags);
    tagSet = {
      complete: tags.error === null,
      values: Object.fromEntries(
        tags.items
          .filter((entry) => entry.namespacedTagValue.startsWith(`${entry.namespacedTagKey}/`))
          .map((entry) => [
            entry.namespacedTagKey.slice(entry.namespacedTagKey.lastIndexOf('/') + 1),
            entry.namespacedTagValue.slice(entry.namespacedTagKey.length + 1),
          ])
      ),
    };
  } catch (error) {
    const failed = { items: [], error: asReadError(error) };
    record('project', failed);
    record('project_tags', failed);
  }

  const aggregated =
    (kind: 'instances' | 'disks', fields: string) =>
    async (pageSize: number, pageToken: string | undefined): Promise<Page> => {
      const page = await read(
        `${COMPUTE}/compute/v1/projects/${project}/aggregated/${kind}`,
        {
          maxResults: pageSize,
          pageToken,
          fields: `nextPageToken,unreachables,items/*/warning/code,items/*/${kind}(${fields})`,
        },
        aggregatedResponse
      );
      const scopes = Object.entries(page.items ?? {});
      return {
        items: scopes.flatMap(([scope, entry]) => {
          const values = entry[kind];
          return Array.isArray(values) ? values.map((value: unknown) => ({ scope, value })) : [];
        }),
        next: page.nextPageToken,
        incomplete:
          (page.unreachables?.length ?? 0) > 0 ||
          scopes.some(([, { warning }]) => warning && warning.code !== 'NO_RESULTS_ON_PAGE'),
      };
    };
  /** Both services refuse a wildcard location or don't document one, so each is asked in turn. */
  const everyLocation = async <T>(
    origin: string,
    item: z.ZodType<T>,
    readOne: (parent: string, pageSize: number, pageToken: string | undefined) => Promise<Page>
  ): Promise<Listing<T>> => {
    const places = await listAll(location, async (pageSize, pageToken) => {
      const page = await read(
        `${origin}/v1/projects/${project}/locations`,
        { pageSize, pageToken },
        locationsResponse
      );
      return { items: page.locations ?? [], next: page.nextPageToken, incomplete: false };
    });
    const items: T[] = [];
    let error = places.error;
    await eachAtMost(places.items, LOCATIONS_AT_ONCE, async ({ locationId }) => {
      const found = await listAll(item, (pageSize, pageToken) =>
        readOne(`projects/${project}/locations/${locationId}`, pageSize, pageToken)
      );
      items.push(...found.items);
      error ??= found.error;
    });
    return { items, error };
  };

  const work: Promise<void>[] = [
    (async () => {
      let listing: Listing<z.output<typeof iamResponse>>;
      try {
        const policy = await client.requestJson(
          `${CRM}/v1/projects/${project}:getIamPolicy`,
          {
            method: 'POST',
            headers: { Authorization: 'Bearer ' + bearer, 'content-type': 'application/json' },
            body: '{}',
          },
          iamResponse
        );
        listing = { items: [policy], error: null };
      } catch (error) {
        listing = { items: [], error: asReadError(error) };
      }
      record('iam_policy', listing);
      for (const policy of listing.items) addIamPolicy(policy);
    })(),
    (async () => {
      const found = await listAll(bucket, async (pageSize, pageToken) => {
        const page = await read(
          `${STORAGE}/storage/v1/b`,
          {
            project,
            maxResults: pageSize,
            pageToken,
            fields:
              'nextPageToken,items(name,location,labels,iamConfiguration(publicAccessPrevention,' +
              'uniformBucketLevelAccess/enabled))',
          },
          itemsResponse
        );
        return { items: page.items ?? [], next: page.nextPageToken, incomplete: false };
      });
      record('buckets', found);
      found.items.forEach(addBucket);
    })(),
    (async () => {
      const found = await listAll(firewall, async (pageSize, pageToken) => {
        const page = await read(
          `${COMPUTE}/compute/v1/projects/${project}/global/firewalls`,
          {
            maxResults: pageSize,
            pageToken,
            fields:
              'nextPageToken,items(name,direction,disabled,sourceRanges,sourceTags,' +
              'sourceServiceAccounts,allowed(IPProtocol,ports))',
          },
          itemsResponse
        );
        return { items: page.items ?? [], next: page.nextPageToken, incomplete: false };
      });
      record('firewalls', found);
      found.items.forEach(addFirewall);
    })(),
    (async () => {
      const [vms, disks] = await Promise.all([
        listAll(
          instance,
          aggregated(
            'instances',
            'name,creationTimestamp,status,labels,tags/items,metadata/items/key,' +
              'disks(boot,source,licenses),networkInterfaces(accessConfigs/natIP,' +
              'ipv6AccessConfigs/externalIpv6)'
          )
        ),
        listAll(disk, aggregated('disks', 'selfLink,sourceImage')),
      ]);
      record('instances', vms);
      record('disks', disks);
      const images = new Map(
        disks.items.map(({ value }) => [pathOf(value.selfLink), value.sourceImage])
      );
      for (const vm of vms.items) addInstance(vm, images, disks.error === null);
    })(),
    (async () => {
      const found = await listPages(cluster, async () => {
        const page = await read(
          `${CONTAINER}/v1/projects/${project}/locations/-/clusters`,
          {
            fields:
              'missingZones,clusters(name,location,currentMasterVersion,releaseChannel/channel,' +
              'resourceLabels,nodePools(name,version,initialNodeCount,config(imageType,labels),' +
              'management/autoUpgrade))',
          },
          clustersResponse
        );
        return {
          items: page.clusters ?? [],
          next: undefined,
          incomplete: (page.missingZones?.length ?? 0) > 0,
        };
      });
      record('clusters', found);
      found.items.forEach(addCluster);
    })(),
    (async () => {
      const found = await everyLocation(
        ARTIFACT,
        repository,
        async (parent, pageSize, pageToken) => {
          const page = await read(
            `${ARTIFACT}/v1/${parent}/repositories`,
            { pageSize, pageToken, fields: 'nextPageToken,repositories(name,format,labels)' },
            repositoriesResponse
          );
          return { items: page.repositories ?? [], next: page.nextPageToken, incomplete: false };
        }
      );
      record('repositories', found);
      found.items.forEach(addRepository);
    })(),
    (async () => {
      const found = await everyLocation(RUN, service, async (parent, pageSize, pageToken) => {
        const page = await read(
          `${RUN}/v2/${parent}/services`,
          {
            pageSize: Math.min(pageSize, 100),
            pageToken,
            fields:
              'nextPageToken,unreachable,services(name,ingress,labels,template/containers/image)',
          },
          servicesResponse
        );
        return {
          items: page.services ?? [],
          next: page.nextPageToken,
          incomplete: (page.unreachable?.length ?? 0) > 0,
        };
      });
      record('cloud_run', found);
      found.items.forEach(addService);
    })(),
    (async () => {
      let found: Listing<z.output<typeof sqlInstance>>;
      try {
        const readSql = reader(feed.options?.saFile ? await accessToken(GCP_SQL_SCOPES) : bearer);
        found = await listAll(sqlInstance, async (pageSize, pageToken) => {
          const page = await readSql(
            `${SQL}/v1/projects/${project}/instances`,
            {
              maxResults: pageSize,
              pageToken,
              fields:
                'nextPageToken,warnings/code,items(name,region,databaseVersion,maintenanceVersion,' +
                'settings(userLabels,ipConfiguration(ipv4Enabled,authorizedNetworks/value)))',
            },
            sqlResponse
          );
          return {
            items: page.items ?? [],
            next: page.nextPageToken,
            incomplete: (page.warnings?.length ?? 0) > 0,
          };
        });
      } catch (error) {
        found = { items: [], error: asReadError(error) };
      }
      record('cloud_sql', found);
      found.items.forEach(addSqlInstance);
    })(),
  ];
  await Promise.all(work);
  return snapshot();

  function addIamPolicy(policy: z.output<typeof iamResponse>) {
    const open = (policy.bindings ?? []).filter((binding) =>
      (binding.members ?? []).some((m) => m === 'allUsers' || m === 'allAuthenticatedUsers')
    ).length;
    const uid = `//cloudresourcemanager.googleapis.com/projects/${project}`;
    resources.push({
      resourceKind: 'iam_policy',
      resourceUid: uid,
      name: `${project}-iam-policy`,
      region: 'global',
      exposure: open > 0 ? 'public' : 'private',
      crownJewel: true,
      postureAttrs: { binding_count: policy.bindings?.length ?? 0, public_binding_count: open },
    });
    checks.push({
      resourceUid: uid,
      checkId: 'cspm.gcp.iam_no_public_bindings',
      title: 'GCP project IAM policy has no allUsers/allAuthenticatedUsers bindings',
      severity: 'critical',
      status: open === 0 ? 'pass' : 'fail',
      evidence: { public_binding_count: open },
    });
  }

  function addBucket(entry: z.output<typeof bucket>) {
    const enforced = entry.iamConfiguration?.publicAccessPrevention === 'enforced';
    const uniform = entry.iamConfiguration?.uniformBucketLevelAccess?.enabled === true;
    const uid = `gs://${entry.name}`;
    resources.push({
      resourceKind: 'storage_bucket',
      resourceUid: uid,
      name: entry.name,
      region: entry.location?.toLowerCase() ?? null,
      exposure: enforced ? 'private' : 'unknown',
      tags: entry.labels ?? {},
      postureAttrs: {
        public_access_prevention: enforced,
        uniform_bucket_level_access: entry.iamConfiguration?.uniformBucketLevelAccess?.enabled,
      },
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

  function addFirewall(rule: z.output<typeof firewall>) {
    if (rule.disabled === true || rule.direction === 'EGRESS') return;
    const allowed = rule.allowed ?? [];
    // A rule that names no source at all applies to every address.
    const unlimited = [rule.sourceRanges, rule.sourceTags, rule.sourceServiceAccounts].every(
      (sources) => (sources ?? []).length === 0
    );
    const sources = unlimited ? ['0.0.0.0/0'] : (rule.sourceRanges ?? []);
    const openWorld =
      allowed.length > 0 && sources.some((cidr) => cidr === '0.0.0.0/0' || cidr === '::/0');
    const sensitive = allowed
      .flatMap(portsOf)
      .some((range) => SENSITIVE_PORTS.some((port) => covers(range, port)));
    const uid = `//compute.googleapis.com/projects/${project}/global/firewalls/${rule.name}`;
    resources.push({
      resourceKind: 'security_group',
      resourceUid: uid,
      name: rule.name,
      region: 'global',
      exposure: openWorld ? 'public' : 'private',
      postureAttrs: {
        open_world: openWorld,
        sensitive_port_exposed: openWorld && sensitive,
        ingress_rules: allowed.map((entry) => ({
          protocol: entry.IPProtocol ?? 'all',
          source_ranges: sources,
          ports: portsOf(entry),
        })),
      },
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

  function addInstance(
    { scope, value: vm }: z.output<typeof instance>,
    images: ReadonlyMap<string, string | undefined>,
    everyImage: boolean
  ) {
    const zone = scope.replace(/^zones\//, '');
    const external = (vm.networkInterfaces ?? []).flatMap((ni) => [
      ...(ni.accessConfigs ?? []).map((config) => config.natIP),
      ...(ni.ipv6AccessConfigs ?? []).map((config) => config.externalIpv6),
    ]);
    const hasExternalIp = external.some(Boolean);
    // A stopped VM keeps its external access but loses the address until it starts again.
    const unsure = vm.networkInterfaces === undefined || external.length > 0;
    const metadataKeys = (vm.metadata?.items ?? []).map((entry) => entry.key);
    const boot = (vm.disks ?? []).find((entry) => entry.boot === true);
    const labelBuild = extractCosBuildId([vm.labels?.['cos-build-id'], vm.labels?.['os-build-id']]);
    const image = boot?.source === undefined ? undefined : images.get(pathOf(boot.source));
    const imageBuild = extractCosBuildId([image, ...(boot?.licenses ?? [])]);
    const build = labelBuild ?? imageBuild;
    resources.push({
      resourceKind: 'vm_instance',
      resourceUid: `//compute.googleapis.com/projects/${project}/zones/${zone}/instances/${vm.name}`,
      name: vm.name,
      region: zone,
      exposure: hasExternalIp ? 'public' : unsure ? 'unknown' : 'private',
      tags: vm.labels ?? {},
      postureAttrs: {
        cloud_project: project,
        status: vm.status ?? 'UNKNOWN',
        created_at: vm.creationTimestamp ?? null,
        has_external_ip: hasExternalIp,
        has_runtime_userdata: ['startup-script', 'startup-script-url', 'user-data'].some((key) =>
          metadataKeys.includes(key)
        ),
        // Left out when the disks could not be read, so a stored build is not taken for a wrong one.
        ...(build !== null || everyImage
          ? {
              os_build_id: build,
              os_build_source: build === null ? null : labelBuild === null ? 'image' : 'label',
            }
          : {}),
        network_tags: vm.tags?.items ?? [],
      },
    });
  }

  function addCluster(entry: z.output<typeof cluster>) {
    const region = entry.location ?? 'global';
    const uid = `//container.googleapis.com/projects/${project}/locations/${region}/clusters/${entry.name}`;
    resources.push({
      resourceKind: 'k8s_cluster',
      resourceUid: uid,
      name: entry.name,
      region,
      exposure: 'unknown',
      resourceGroup: entry.name,
      tags: entry.resourceLabels ?? {},
      postureAttrs: {
        cloud_project: project,
        master_version: entry.currentMasterVersion ?? null,
        release_channel: entry.releaseChannel?.channel ?? null,
      },
    });
    for (const pool of entry.nodePools ?? []) {
      const poolUid = `${uid}/nodePools/${pool.name}`;
      const lag = lagsBehind(pool.version, entry.currentMasterVersion);
      const versions = {
        master_version: entry.currentMasterVersion ?? null,
        auto_upgrade: pool.management?.autoUpgrade ?? false,
      };
      resources.push({
        resourceKind: 'gke_node_pool',
        resourceUid: poolUid,
        name: `${entry.name}/${pool.name}`,
        region,
        exposure: 'unknown',
        resourceGroup: entry.name,
        tags: pool.config?.labels ?? {},
        postureAttrs: {
          cloud_project: project,
          cluster: entry.name,
          version: pool.version ?? null,
          ...versions,
          image_type: pool.config?.imageType ?? null,
          initial_node_count: pool.initialNodeCount ?? null,
        },
      });
      checks.push({
        resourceUid: poolUid,
        checkId: 'cspm.gcp.gke_node_pool_version_lag',
        title: 'GKE node pool runs the patch release of its control plane',
        severity: 'medium',
        status: lag === null ? 'skipped' : lag ? 'warn' : 'pass',
        evidence: { pool_version: pool.version ?? null, ...versions },
      });
    }
  }

  function addRepository(entry: z.output<typeof repository>) {
    resources.push({
      resourceKind: 'artifact_repository',
      resourceUid: `//artifactregistry.googleapis.com/${entry.name}`,
      name: entry.name.split('/').at(-1) ?? entry.name,
      region: entry.name.split('/')[3] ?? null,
      exposure: 'unknown',
      tags: entry.labels ?? {},
      postureAttrs: {
        cloud_project: project,
        format: entry.format ?? 'DOCKER',
        repository_path: entry.name,
      },
    });
  }

  function addService(entry: z.output<typeof service>) {
    resources.push({
      resourceKind: 'cloud_run_service',
      resourceUid: `//run.googleapis.com/${entry.name}`,
      name: entry.name.split('/').at(-1) ?? entry.name,
      region: entry.name.split('/')[3] ?? null,
      // Traffic from a load balancer can be internal or from the internet.
      exposure:
        entry.ingress === 'INGRESS_TRAFFIC_ALL'
          ? 'public'
          : entry.ingress === 'INGRESS_TRAFFIC_INTERNAL_ONLY'
            ? 'private'
            : 'unknown',
      tags: entry.labels ?? {},
      postureAttrs: {
        cloud_project: project,
        ingress: entry.ingress ?? null,
        active_images: (entry.template?.containers ?? []).flatMap(({ image }) => image || []),
      },
    });
  }

  function addSqlInstance(entry: z.output<typeof sqlInstance>) {
    const ip = entry.settings?.ipConfiguration;
    const publicWorld = (ip?.authorizedNetworks ?? []).some(
      (network) => network.value === '0.0.0.0/0' || network.value === '::/0'
    );
    const publicIp = ip?.ipv4Enabled;
    const exposure: CloudExposure = publicWorld
      ? 'public'
      : publicIp === undefined
        ? 'unknown'
        : publicIp
          ? 'authenticated'
          : 'private';
    const uid = `//sqladmin.googleapis.com/projects/${project}/instances/${entry.name}`;
    resources.push({
      resourceKind: 'database_instance',
      resourceUid: uid,
      name: entry.name,
      region: entry.region ?? null,
      exposure,
      tags: entry.settings?.userLabels ?? {},
      postureAttrs: {
        cloud_project: project,
        database_version: entry.databaseVersion ?? null,
        maintenance_version: entry.maintenanceVersion ?? null,
        public_ipv4: publicIp ?? null,
        ...(ip === undefined
          ? {}
          : { authorized_networks: (ip.authorizedNetworks ?? []).map(({ value }) => value ?? '') }),
      },
    });
    checks.push({
      resourceUid: uid,
      checkId: 'cspm.gcp.cloudsql_no_public_world',
      title: 'Cloud SQL instance does not authorize 0.0.0.0/0',
      severity: 'critical',
      status: publicWorld ? 'fail' : ip === undefined ? 'skipped' : 'pass',
      evidence: { public_world: publicWorld, public_ipv4: publicIp ?? null },
    });
  }
}

function get<S extends z.ZodType>(
  client: ProviderHttpClient,
  bearer: string,
  url: string,
  params: Record<string, string | number | undefined>,
  schema: S
): Promise<z.output<S>> {
  const target = new URL(url);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) target.searchParams.set(key, String(value));
  }
  return client.requestJson(target, { headers: { Authorization: 'Bearer ' + bearer } }, schema);
}
