import { describe, expect, it } from 'vitest';
import { collectGcpInventory, extractCosBuildId } from './gcp-inventory.js';
import { type FakeGcp, fakeGcp } from './gcp-test-support.js';
import { collectGcp } from './gcp.js';
import type { RemoteFeed } from './settings.js';

const project = 'acme-prod';
const feed: RemoteFeed = {
  provider: 'gcp',
  source: 'gcp:acme-prod',
  label: 'Acme Prod',
  configured: true,
  resource: project,
  credential: 'synthetic-gcp-bearer-token-1234567890',
};
const now = new Date('2026-12-23T12:00:00.000Z');
const vms = (count: number, fields: { userData?: string } = {}) =>
  Array.from({ length: count }, (_, index) => ({
    name: `app-${String(index).padStart(4, '0')}`,
    zone: ['us-central1-a', 'us-central1-b', 'us-east1-b'][index % 3]!,
    ...fields,
  }));

async function collect(state: Omit<FakeGcp, 'project'>) {
  const { fetch, requests } = fakeGcp({ project, ...state });
  const snapshot = await collectGcpInventory(feed, now, fetch);
  const of = (kind: string) => snapshot.resources.filter((row) => row.resourceKind === kind);
  const section = (name: string) => {
    const { status, error, items } = snapshot.sections![name]!;
    return [status, error, items];
  };
  return { snapshot, requests, of, section };
}

it('reads a Container-Optimized OS build from a label, an image name or a dotted build', () => {
  for (const raw of [
    'cos-125-19216-104-126',
    '125-19216-104-126',
    '125.19216.104.126',
    'https://www.googleapis.com/compute/v1/projects/cos-cloud/global/images/cos-stable-125-19216-104-126',
    'projects/node-images/global/images/gke-1358-gke1500000-cos-125-19216-104-126-c-pre',
  ]) {
    expect(extractCosBuildId([undefined, 'debian-12', raw]), raw).toBe('125.19216.104.126');
  }
  for (const raw of ['debian-12', '19216.104.126', '192.168.1.1', 'cos-pcid', 'cos-125', '']) {
    expect(extractCosBuildId([raw]), raw).toBeNull();
  }
});

describe('collectGcpInventory', () => {
  it('lists every kind, with the build from the boot image and nothing from a startup script', async () => {
    const { snapshot, of } = await collect({
      labels: { owner: 'platform-eng' },
      tags: { environment: 'staging' },
      buckets: ['acme-logs'],
      firewalls: [
        { name: 'ssh', sourceRanges: ['0.0.0.0/0'], allowed: [{ ports: ['22'] }] },
        { name: 'off', disabled: true },
      ],
      vms: [
        {
          name: 'app-01',
          publicIp: '203.0.113.10',
          userData: '#!/bin/sh\necho cos-129-19506-1-1',
          image: 'projects/cos-cloud/global/images/cos-125-19216-104-43',
        },
        { name: 'app-02', labels: { 'cos-build-id': '125-19216-104-47' } },
      ],
      clusters: [
        {
          name: 'edge',
          location: 'us-central1',
          currentMasterVersion: '1.35.8-gke.1796000',
          nodePools: [
            { name: 'behind', version: '1.34.7-gke.1055000', initialNodeCount: 3 },
            { name: 'same-patch', version: '1.35.8-gke.1500000' },
            { name: 'no-version' },
          ],
        },
      ],
      repositories: { us: ['internal'], 'us-central1': ['public'] },
      services: { 'us-central1': ['public-api'], 'europe-west1': ['public-api'] },
      sql: ['orders-db'],
    });
    expect(Object.values(snapshot.sections!).map(({ status, error }) => [status, error])).toEqual(
      Array.from({ length: 11 }, () => ['ok', null])
    );
    expect(snapshot).toMatchObject({
      accountLabels: {
        labels: { values: { owner: 'platform-eng' }, complete: true },
        tags: { values: { environment: 'staging' }, complete: true },
      },
      retryAfterMs: 0,
    });
    expect(of('vm_instance').map((vm) => [vm.name, vm.exposure, vm.postureAttrs])).toEqual([
      [
        'app-01',
        'public',
        expect.objectContaining({
          os_build_id: '125.19216.104.43',
          os_build_source: 'image',
          has_runtime_userdata: true,
        }),
      ],
      [
        'app-02',
        'private',
        expect.objectContaining({
          os_build_id: '125.19216.104.47',
          os_build_source: 'label',
          has_runtime_userdata: false,
        }),
      ],
    ]);
    expect(of('k8s_cluster')[0]).toMatchObject({ exposure: 'unknown', resourceGroup: 'edge' });
    expect(of('gke_node_pool')[0]).toMatchObject({
      resourceGroup: 'edge',
      postureAttrs: { initial_node_count: 3 },
    });
    expect(
      snapshot.checks
        .filter((check) => check.checkId === 'cspm.gcp.gke_node_pool_version_lag')
        .map((check) => check.status)
    ).toEqual(['warn', 'pass', 'skipped']);
    expect(of('security_group').map((rule) => rule.name)).toEqual(['ssh']);
    expect(of('artifact_repository').map((row) => row.region)).toEqual(['us', 'us-central1']);
    expect(of('cloud_run_service').map((row) => row.resourceUid)).toEqual([
      '//run.googleapis.com/projects/acme-prod/locations/us-central1/services/public-api',
      '//run.googleapis.com/projects/acme-prod/locations/europe-west1/services/public-api',
    ]);
    expect(of('database_instance')).toHaveLength(1);
    expect(of('iam_policy')).toHaveLength(1);
  });

  it('follows every page of every listing', async () => {
    const names = (prefix: string, count: number) =>
      Array.from({ length: count }, (_, index) => `${prefix}-${index}`);
    const { of, section, requests } = await collect({
      vms: vms(1500),
      buckets: names('bucket', 1200),
      repositories: { us: names('repo', 1100) },
      services: { 'us-central1': names('svc', 250) },
      sql: names('db', 1010),
      firewalls: names('fw', 600).map((name) => ({ name })),
    });
    expect(of('vm_instance')).toHaveLength(1500);
    expect(new Set(of('vm_instance').map((vm) => vm.resourceUid)).size).toBe(1500);
    expect(of('storage_bucket')).toHaveLength(1200);
    expect(of('artifact_repository')).toHaveLength(1100);
    expect(of('cloud_run_service')).toHaveLength(250);
    expect(of('database_instance')).toHaveLength(1010);
    expect(of('security_group')).toHaveLength(600);
    expect(section('instances')).toEqual(['ok', null, 1500]);
    expect(requests.length).toBeLessThan(40);
  });

  it('never asks for metadata values, and still lists VMs when a mask is ignored', async () => {
    const startup = 'x'.repeat(110_000);
    const { of, requests } = await collect({ vms: vms(40, { userData: startup }) });
    expect(of('vm_instance')).toHaveLength(40);
    const asked = requests
      .filter((url) => url.pathname.endsWith('/aggregated/instances'))
      .map((url) => url.searchParams.get('fields'));
    expect(asked).toHaveLength(1);
    expect(asked[0]).toContain('metadata/items/key');

    const unmasked = await collect({ vms: vms(40, { userData: startup }), ignoreMasks: true });
    expect(unmasked.of('vm_instance')).toHaveLength(40);
    expect(unmasked.section('instances')).toEqual(['ok', null, 40]);
    expect(JSON.stringify(unmasked.snapshot)).not.toContain('xxxx');
  });

  it('keeps the other sections when one is refused, limited or cut short', async () => {
    const { snapshot, of, section } = await collect({
      vms: vms(1200),
      sql: ['orders-db'],
      services: { 'us-central1': ['api'] },
      repositories: { us: ['internal'] },
      clusters: [{ name: 'edge' }],
      missingZones: ['us-east1-b'],
      fail: { run: 403, sql: 429, iam: 500, buckets: 'disabled', firewalls: 'disabled_for_caller' },
      failAfter: { instances: 500 },
    });
    expect(section('instances')).toEqual(['partial', 'http_error', 500]);
    expect(section('cloud_run')).toEqual(['error', 'not_permitted', 0]);
    expect(section('cloud_sql')).toEqual(['error', 'rate_limited', 0]);
    expect(section('iam_policy')).toEqual(['error', 'http_error', 0]);
    expect(section('buckets')).toEqual(['disabled', null, 0]);
    expect(section('firewalls')).toEqual(['error', 'not_permitted', 0]);
    expect(section('clusters')).toEqual(['partial', 'unreachable', 1]);
    expect(section('repositories')).toEqual(['ok', null, 1]);
    expect(of('vm_instance')).toHaveLength(500);
    expect(snapshot.retryAfterMs).toBe(1_200_000);
  });

  it('keeps the entries that make sense and says some did not', async () => {
    const { of, section } = await collect({
      firewalls: [{ name: 'good' }, { name: '' }, { sourceRanges: 'all' }, { name: 'also-good' }],
    });
    expect(of('security_group').map((rule) => rule.name)).toEqual(['good', 'also-good']);
    expect(section('firewalls')).toEqual(['partial', 'malformed', 2]);
  });

  it('leaves the OS build out when the disks could not be read', async () => {
    const image = 'projects/cos-cloud/global/images/cos-125-19216-104-43';
    const { of, section } = await collect({
      vms: [{ name: 'app-01', image }],
      fail: { disks: 403 },
    });
    expect(section('disks')).toEqual(['error', 'not_permitted', 0]);
    expect(of('vm_instance')[0]!.postureAttrs).not.toHaveProperty('os_build_id');
  });

  it('fails a rule that opens an admin port in any spelling, and no other', async () => {
    const world = { sourceRanges: ['0.0.0.0/0'] };
    const cases: [string, Record<string, unknown>, string][] = [
      ['exact', { ...world, allowed: [{ IPProtocol: 'tcp', ports: ['22'] }] }, 'fail'],
      ['every-tcp-port', { ...world, allowed: [{ IPProtocol: 'tcp' }] }, 'fail'],
      ['every-protocol', { ...world, allowed: [{ IPProtocol: 'all' }] }, 'fail'],
      ['wide', { ...world, allowed: [{ IPProtocol: 'tcp', ports: ['80', '20-9999'] }] }, 'fail'],
      ['by-number', { ...world, allowed: [{ IPProtocol: '6', ports: ['5000-6000'] }] }, 'fail'],
      [
        'edge-of-range',
        { ...world, allowed: [{ IPProtocol: 'tcp', ports: ['3389-4000'] }] },
        'fail',
      ],
      ['ipv6', { sourceRanges: ['::/0'], allowed: [{ IPProtocol: 'tcp' }] }, 'fail'],
      ['no-source', { allowed: [{ IPProtocol: 'tcp', ports: ['22'] }] }, 'fail'],
      [
        'web',
        { ...world, allowed: [{ IPProtocol: 'tcp', ports: ['80', '443', '8000-9000'] }] },
        'pass',
      ],
      ['ping', { ...world, allowed: [{ IPProtocol: 'icmp' }] }, 'pass'],
      ['inside', { sourceRanges: ['10.0.0.0/8'], allowed: [{ IPProtocol: 'all' }] }, 'pass'],
      ['tagged', { sourceTags: ['bastion'], allowed: [{ IPProtocol: 'tcp' }] }, 'pass'],
      ['deny', { ...world, denied: [{ IPProtocol: 'all' }] }, 'pass'],
    ];
    const { snapshot, of } = await collect({
      firewalls: cases.map(([name, rule]) => ({ name, ...rule })),
    });
    expect(
      snapshot.checks
        .filter((check) => check.checkId === 'cspm.gcp.compute_firewall_admin_ports')
        .map((check) => [check.resourceUid!.split('/').at(-1), check.status])
    ).toEqual(cases.map(([name, , status]) => [name, status]));
    const exposed = of('security_group').filter((rule) => rule.postureAttrs.sensitive_port_exposed);
    expect(exposed.map((rule) => rule.name)).toEqual(
      cases.filter(([, , status]) => status === 'fail').map(([name]) => name)
    );
    expect(of('security_group').find((rule) => rule.name === 'deny')!.exposure).toBe('private');
  });

  it('calls exposure private only when the answer shows it', async () => {
    const { snapshot, of } = await collect({
      vms: [
        { name: 'inside' },
        { name: 'ipv6', publicIpv6: '2001:db8::1' },
        { name: 'stopped', stopped: true },
      ],
      services: {
        'us-central1': [
          { name: 'internal', ingress: 'INGRESS_TRAFFIC_INTERNAL_ONLY' },
          { name: 'balanced', ingress: 'INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER' },
          { name: 'unsaid', ingress: undefined },
        ],
      },
      sql: [
        'inside-db',
        { name: 'unread-db', settings: {} },
        {
          name: 'open-db',
          settings: { ipConfiguration: { authorizedNetworks: [{ value: '0.0.0.0/0' }] } },
        },
      ],
    });
    const exposure = (kind: string) => of(kind).map((row) => [row.name, row.exposure]);
    expect(exposure('vm_instance')).toEqual([
      ['inside', 'private'],
      ['ipv6', 'public'],
      ['stopped', 'unknown'],
    ]);
    expect(exposure('cloud_run_service')).toEqual([
      ['internal', 'private'],
      ['balanced', 'unknown'],
      ['unsaid', 'unknown'],
    ]);
    expect(exposure('database_instance')).toEqual([
      ['inside-db', 'private'],
      ['unread-db', 'unknown'],
      ['open-db', 'public'],
    ]);
    expect(
      snapshot.checks
        .filter((check) => check.checkId === 'cspm.gcp.cloudsql_no_public_world')
        .map((check) => check.status)
    ).toEqual(['pass', 'skipped', 'fail']);
  });

  it('gives up on a page token that repeats', async () => {
    const { fetch } = fakeGcp({ project, vms: vms(3) });
    const looping: typeof fetch = async (input, init) => {
      const response = await fetch(input, init);
      const url = new URL(input instanceof Request ? input.url : input);
      if (!url.pathname.endsWith('/aggregated/instances')) return response;
      return Response.json({ ...((await response.json()) as object), nextPageToken: 'again' });
    };
    const snapshot = await collectGcpInventory(feed, now, looping);
    expect(snapshot.sections!.instances).toMatchObject({ status: 'partial', error: 'malformed' });
  });
});

describe('collectGcp', () => {
  const createdAt = new Date('2026-12-23T11:00:00.000Z');
  const entries = (count: number, from: string, stepMs: number) =>
    Array.from({ length: count }, (_, index) => ({
      insertId: `entry-${index}`,
      timestamp: new Date(Date.parse(from) + index * stepMs).toISOString(),
    }));

  it('rejects a malformed project id before any request', async () => {
    const { fetch, requests } = fakeGcp({ project });
    const bad = { ...feed, resource: '../other-project' };
    await expect(collectGcp(bad, now, null, createdAt, fetch)).rejects.toThrow('invalid_setting');
    await expect(collectGcpInventory(bad, now, fetch)).rejects.toThrow('invalid_setting');
    expect(requests).toEqual([]);
  });

  it('reads a busy log to its end over several polls without skipping an entry', async () => {
    const audit = entries(9000, '2026-12-23T10:30:00.000Z', 500);
    const { fetch, requests } = fakeGcp({ project, audit });
    const seen = new Set<unknown>();
    let cursor: Date | null = null;
    let polls = 0;
    do {
      const batch = await collectGcp(feed, now, cursor, createdAt, fetch);
      for (const event of batch.events) seen.add(event.event_id);
      expect(cursor === null || batch.through > cursor).toBe(true);
      cursor = batch.through;
      polls += 1;
    } while (cursor < new Date('2026-12-23T11:58:00.000Z') && polls < 20);
    expect(seen.size).toBe(9000);
    expect(requests.every((url) => url.searchParams.get('fields')?.includes('insertId'))).toBe(
      true
    );
  });

  it('reads the log without a field mask when the service refuses the mask', async () => {
    const audit = entries(250, '2026-12-23T11:30:00.000Z', 1000);
    const { fetch, requests } = fakeGcp({ project, audit, refuseAuditMask: true });
    const batch = await collectGcp(feed, now, null, createdAt, fetch);
    expect(batch.events).toHaveLength(250);
    expect(batch.through).toEqual(new Date('2026-12-23T11:58:00.000Z'));
    expect(requests.map((url) => url.searchParams.has('fields'))).toEqual([
      true,
      false,
      false,
      false,
    ]);
    const broken = fakeGcp({ project, audit, fail: { logging: 500 } });
    await expect(collectGcp(feed, now, null, createdAt, broken.fetch)).rejects.toThrow(
      'http_error'
    );
    expect(broken.requests).toHaveLength(1);
  });

  it('leaves the checkpoint alone when one instant holds more than it can read', async () => {
    const audit = entries(5000, '2026-12-23T11:30:00.000Z', 0);
    const { fetch } = fakeGcp({ project, audit });
    const cursor = new Date('2026-12-23T11:30:00.000Z');
    await expect(collectGcp(feed, now, cursor, createdAt, fetch)).rejects.toThrow('window_full');
  });

  it('does not take empty pages that point to more for the end of the log', async () => {
    let pages = 0;
    const fetcher: typeof fetch = () => {
      pages += 1;
      return Promise.resolve(Response.json({ nextPageToken: `page-${pages}` }));
    };
    await expect(collectGcp(feed, now, null, createdAt, fetcher)).rejects.toThrow('window_full');
    expect(pages).toBeLessThanOrEqual(30);
  });
});
