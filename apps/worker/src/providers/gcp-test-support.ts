// A stand-in for the Google Cloud APIs one project's collector calls. It pages, honours page sizes
// and field masks, checks token scopes, and refuses what the real services refuse.

export interface FakeVm {
  name: string;
  zone?: string;
  labels?: Record<string, string>;
  created?: string;
  publicIp?: string;
  publicIpv6?: string;
  /** Has external access configured, but no address while it is off. */
  stopped?: boolean;
  /** Stored as the user-data metadata value, which no request should ever pull. */
  userData?: string;
  image?: string;
}

export type FakeSection =
  | 'logging'
  | 'project'
  | 'tags'
  | 'iam'
  | 'buckets'
  | 'firewalls'
  | 'instances'
  | 'disks'
  | 'clusters'
  | 'repositories'
  | 'run'
  | 'sql';

export interface FakeGcp {
  project: string;
  labels?: Record<string, string>;
  tags?: Record<string, string>;
  audit?: { insertId: string; timestamp: string; methodName?: string }[];
  buckets?: (string | { name: string; iamConfiguration: Record<string, unknown> })[];
  firewalls?: Record<string, unknown>[];
  vms?: FakeVm[];
  clusters?: Record<string, unknown>[];
  missingZones?: string[];
  /** Repository and service names by location. */
  repositories?: Record<string, string[]>;
  services?: Record<string, (string | { name: string; ingress: string | undefined })[]>;
  sql?: (string | { name: string; settings: Record<string, unknown> })[];
  /** Answers 400 to an audit log read that names fields, as for a mask it does not accept. */
  refuseAuditMask?: boolean;
  /** How a section answers instead of listing: a status, or the API being turned off. */
  fail?: Partial<Record<FakeSection, number | 'disabled' | 'disabled_for_caller'>>;
  /** Fails only the page after this many items. */
  failAfter?: Partial<Record<FakeSection, number>>;
  /** Answers with every field, as a proxy that drops the mask would. */
  ignoreMasks?: boolean;
}

const NUMBER = '123456789012';
const READ_ONLY = 'cloud-platform.read-only';
/** The scopes each API accepts besides cloud-platform, from Google's published API definitions. */
const SCOPES: Record<string, readonly string[]> = {
  'logging.googleapis.com': ['logging.read', READ_ONLY],
  'cloudresourcemanager.googleapis.com': [READ_ONLY],
  'storage.googleapis.com': ['devstorage.read_only', READ_ONLY],
  'compute.googleapis.com': ['compute', 'compute.readonly'],
  'container.googleapis.com': ['container', 'container.read-only'],
  'artifactregistry.googleapis.com': [READ_ONLY],
  'run.googleapis.com': ['run', 'run.readonly'],
  'sqladmin.googleapis.com': ['sqlservice.admin'],
};

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  Promise.resolve(Response.json(body, { status, headers }));

export const urlOf = (input: Parameters<typeof fetch>[0]): URL =>
  new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);

export function fakeGcp(state: FakeGcp): { fetch: typeof fetch; requests: URL[] } {
  const requests: URL[] = [];
  const base = `/projects/${state.project}`;

  function refuse(section: FakeSection): Promise<Response> | null {
    const failure = state.fail?.[section];
    if (failure === undefined) return null;
    if (typeof failure === 'number') {
      return json({}, failure, failure === 429 ? { 'retry-after': '1200' } : {});
    }
    return json(
      {
        error: {
          code: 403,
          status: 'PERMISSION_DENIED',
          details: [
            {
              reason: 'SERVICE_DISABLED',
              metadata: {
                consumer: failure === 'disabled' ? `projects/${NUMBER}` : 'projects/999',
              },
            },
          ],
        },
      },
      403
    );
  }

  function page<T>(url: URL, section: FakeSection, all: readonly T[], most: number) {
    const asked = Number(url.searchParams.get('maxResults') ?? url.searchParams.get('pageSize'));
    const size = Math.min(asked || most, most);
    const from = Number(url.searchParams.get('pageToken') ?? 0);
    const limit = state.failAfter?.[section];
    if (limit !== undefined && from >= limit) return null;
    const end = from + size;
    return {
      items: all.slice(from, end),
      ...(end < all.length ? { nextPageToken: String(end) } : {}),
    };
  }

  function listed<T>(
    url: URL,
    section: FakeSection,
    all: readonly T[],
    most: number,
    shape: (items: T[], next: { nextPageToken?: string }) => unknown
  ): Promise<Response> {
    const refused = refuse(section);
    if (refused) return refused;
    const found = page(url, section, all, most);
    if (found === null) return json({}, 503);
    const { items, ...next } = found;
    return json(shape(items, next));
  }

  const scoped = <T>(kind: string, items: readonly (readonly [string, T])[]) => {
    const scopes: Record<string, Record<string, unknown>> = {
      'zones/asia-east1-a': { warning: { code: 'NO_RESULTS_ON_PAGE' } },
    };
    for (const [zone, value] of items) {
      const scope = (scopes[`zones/${zone}`] ??= { [kind]: [] });
      (scope[kind] as T[]).push(value);
    }
    return scopes;
  };

  const compute = 'https://www.googleapis.com/compute/v1';
  const vmsOf = (url: URL) => {
    const keysOnly =
      state.ignoreMasks !== true && url.searchParams.get('fields')?.includes('metadata/items/key');
    const asksForIpv6 = url.searchParams.get('fields')?.includes('ipv6AccessConfigs/externalIpv6');
    return (state.vms ?? []).map((vm) => {
      const zone = vm.zone ?? 'us-central1-a';
      return [
        zone,
        {
          name: vm.name,
          status: vm.stopped ? 'TERMINATED' : 'RUNNING',
          creationTimestamp: vm.created ?? '2026-01-05T08:00:00.000-08:00',
          labels: vm.labels ?? {},
          metadata: {
            items:
              vm.userData === undefined
                ? []
                : [{ key: 'user-data', ...(keysOnly ? {} : { value: vm.userData }) }],
          },
          disks: [
            {
              boot: true,
              source: `${compute}${base}/zones/${zone}/disks/${vm.name}`,
              licenses: [`${compute}/projects/cos-cloud/global/licenses/cos-pcid`],
            },
          ],
          networkInterfaces: [
            {
              accessConfigs: vm.publicIp ? [{ natIP: vm.publicIp }] : vm.stopped ? [{}] : [],
              ...(vm.publicIpv6 && asksForIpv6
                ? { ipv6AccessConfigs: [{ externalIpv6: vm.publicIpv6 }] }
                : {}),
            },
          ],
        },
      ] as const;
    });
  };

  const answer = (url: URL): Promise<Response> => {
    const { hostname, pathname } = url;
    if (hostname === 'cloudresourcemanager.googleapis.com') {
      if (pathname === `/v1${base}:getIamPolicy`) return refuse('iam') ?? json({ bindings: [] });
      if (pathname === `/v1${base}`) {
        return (
          refuse('project') ??
          json({ projectId: state.project, projectNumber: NUMBER, labels: state.labels ?? {} })
        );
      }
      if (
        pathname === '/v3/effectiveTags' &&
        url.searchParams.get('parent') ===
          `//cloudresourcemanager.googleapis.com/projects/${NUMBER}`
      ) {
        const tags = Object.entries(state.tags ?? {}).map(([key, value]) => ({
          namespacedTagKey: `456/${key}`,
          namespacedTagValue: `456/${key}/${value}`,
        }));
        return listed(url, 'tags', tags, 300, (effectiveTags, next) => ({
          effectiveTags,
          ...next,
        }));
      }
    }
    if (hostname === 'storage.googleapis.com' && pathname === '/storage/v1/b') {
      const buckets = (state.buckets ?? []).map((entry) => ({
        location: 'US',
        ...(typeof entry === 'string' ? { name: entry } : entry),
      }));
      return listed(url, 'buckets', buckets, 1000, (items, next) => ({ items, ...next }));
    }
    if (hostname === 'compute.googleapis.com') {
      if (pathname === `/compute/v1${base}/global/firewalls`) {
        return listed(url, 'firewalls', state.firewalls ?? [], 500, (items, next) => ({
          items,
          ...next,
        }));
      }
      if (pathname === `/compute/v1${base}/aggregated/instances`) {
        return listed(url, 'instances', vmsOf(url), 500, (items, next) => ({
          items: scoped('instances', items),
          ...next,
        }));
      }
      if (pathname === `/compute/v1${base}/aggregated/disks`) {
        const disks = (state.vms ?? []).map((vm) => {
          const zone = vm.zone ?? 'us-central1-a';
          return [
            zone,
            {
              selfLink: `${compute}${base}/zones/${zone}/disks/${vm.name}`,
              ...(vm.image ? { sourceImage: `${compute}/${vm.image}` } : {}),
            },
          ] as const;
        });
        return listed(url, 'disks', disks, 500, (items, next) => ({
          items: scoped('disks', items),
          ...next,
        }));
      }
    }
    if (hostname === 'container.googleapis.com' && pathname === `/v1${base}/locations/-/clusters`) {
      return (
        refuse('clusters') ??
        json({ clusters: state.clusters ?? [], missingZones: state.missingZones ?? [] })
      );
    }
    for (const [host, section, version, noun, places] of [
      ['artifactregistry.googleapis.com', 'repositories', 'v1', 'repositories', state.repositories],
      ['run.googleapis.com', 'run', 'v2', 'services', state.services],
    ] as const) {
      if (hostname !== host) continue;
      const locations = Object.keys(places ?? {}).map((locationId) => ({ locationId }));
      if (pathname === `/v1${base}/locations`) {
        return listed(url, section, locations, 100, (items, next) => ({
          locations: items,
          ...next,
        }));
      }
      const within = `/${version}${base}/locations/`;
      const place =
        pathname.startsWith(within) && pathname.endsWith(`/${noun}`)
          ? pathname.slice(within.length, -`/${noun}`.length)
          : '-';
      if (!/^[a-z0-9-]+$/.test(place) || place === '-') {
        return json({ error: { code: 400, status: 'INVALID_ARGUMENT' } }, 400);
      }
      const items = (places?.[place] ?? []).map((entry) => {
        const { name, ingress } =
          typeof entry === 'string' ? { name: entry, ingress: 'INGRESS_TRAFFIC_ALL' } : entry;
        return {
          name: `projects/${state.project}/locations/${place}/${noun}/${name}`,
          ...(noun === 'services'
            ? { ingress, template: { containers: [{ image: `${name}:1` }] } }
            : { format: 'DOCKER' }),
        };
      });
      return listed(url, section, items, noun === 'services' ? 100 : 1000, (found, next) => ({
        [noun]: found,
        ...next,
      }));
    }
    if (hostname === 'sqladmin.googleapis.com' && pathname === `/v1${base}/instances`) {
      const instances = (state.sql ?? []).map((entry) => ({
        region: 'us-central1',
        ...(typeof entry === 'string'
          ? { name: entry, settings: { ipConfiguration: { ipv4Enabled: false } } }
          : entry),
      }));
      return listed(url, 'sql', instances, 1000, (items, next) => ({ items, ...next }));
    }
    return json({}, 404);
  };

  const fetcher: typeof fetch = (input, init) => {
    const url = urlOf(input);
    requests.push(url);
    if (url.hostname === 'oauth2.googleapis.com') {
      const assertion = new URLSearchParams(init?.body as string).get('assertion') ?? '';
      const claims = JSON.parse(
        Buffer.from(assertion.split('.')[1] ?? '', 'base64url').toString('utf8')
      ) as { scope: string };
      return json({ access_token: `scoped ${claims.scope}`.replaceAll(' ', '|') });
    }
    const bearer = new Headers(init?.headers).get('authorization') ?? '';
    if (bearer.startsWith('Bearer scoped|')) {
      const held = bearer.split('|').map((scope) => scope.split('/').at(-1));
      if (!(SCOPES[url.hostname] ?? []).some((scope) => held.includes(scope))) {
        return json({ error: { code: 403, status: 'PERMISSION_DENIED' } }, 403);
      }
    }
    if (url.hostname === 'logging.googleapis.com') {
      const refused = refuse('logging');
      if (refused) return refused;
      if (state.refuseAuditMask && url.searchParams.has('fields')) {
        return json({ error: { code: 400, status: 'INVALID_ARGUMENT' } }, 400);
      }
      const query = JSON.parse(init?.body as string) as {
        filter: string;
        pageSize: number;
        pageToken?: string;
      };
      const [from, until] = [...query.filter.matchAll(/timestamp[<>]="([^"]+)"/g)].map((match) =>
        Date.parse(match[1]!)
      );
      const entries = (state.audit ?? []).filter(({ timestamp }) => {
        const at = Date.parse(timestamp);
        return at >= from! && at <= until!;
      });
      const start = Number(query.pageToken ?? 0);
      const end = start + query.pageSize;
      return json({
        entries: entries.slice(start, end).map(({ insertId, timestamp, methodName }) => ({
          insertId,
          timestamp,
          protoPayload: { methodName: methodName ?? 'v1.compute.instances.insert' },
        })),
        ...(end < entries.length ? { nextPageToken: String(end) } : {}),
      });
    }
    return answer(url);
  };
  return { fetch: fetcher, requests };
}
