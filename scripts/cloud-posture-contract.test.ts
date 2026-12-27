import { expect, it } from 'vitest';
import { evaluateCloudResource } from '../apps/scanner/src/posture/cloud-cspm.js';
import { collectGcpInventory } from '../apps/worker/src/providers/gcp-inventory.js';
import { fakeGcp } from '../apps/worker/src/providers/gcp-test-support.js';

it('evaluates what the GCP collector stores, and passes nothing the collector never read', async () => {
  const world = { sourceRanges: ['0.0.0.0/0'] };
  const { fetch } = fakeGcp({
    project: 'acme-prod',
    vms: [{ name: 'app-01' }],
    firewalls: [
      { name: 'ssh', ...world, allowed: [{ IPProtocol: 'tcp', ports: ['22'] }] },
      { name: 'every-tcp-port', ...world, allowed: [{ IPProtocol: 'tcp' }] },
      { name: 'every-protocol', ...world, allowed: [{ IPProtocol: 'all' }] },
      { name: 'ping', ...world, allowed: [{ IPProtocol: 'icmp' }] },
      { name: 'inside', sourceRanges: ['10.0.0.0/8'], allowed: [{ IPProtocol: 'all' }] },
    ],
    buckets: [
      'acme-open',
      {
        name: 'acme-closed',
        iamConfiguration: {
          publicAccessPrevention: 'enforced',
          uniformBucketLevelAccess: { enabled: true },
        },
      },
    ],
    sql: [
      'inside-db',
      { name: 'unread-db', settings: {} },
      {
        name: 'open-db',
        settings: { ipConfiguration: { authorizedNetworks: [{ value: '0.0.0.0/0' }] } },
      },
    ],
  });
  const snapshot = await collectGcpInventory(
    {
      provider: 'gcp',
      source: 'gcp:acme-prod',
      label: 'Acme Prod',
      configured: true,
      resource: 'acme-prod',
      credential: 'synthetic-gcp-bearer-token-1234567890',
    },
    new Date('2026-12-23T12:00:00.000Z'),
    fetch
  );
  const outcomes = snapshot.resources.flatMap((resource) =>
    evaluateCloudResource('gcp', {
      resource_kind: resource.resourceKind,
      resource_uid: resource.resourceUid,
      name: resource.name,
      exposure: resource.exposure,
      posture_attrs: JSON.parse(JSON.stringify(resource.postureAttrs)) as Record<string, unknown>,
    }).map((check) => [check.checkId, resource.name, check.status] as const)
  );
  const of = (checkId: string) =>
    Object.fromEntries(
      outcomes.filter(([id]) => id === checkId).map(([, name, status]) => [name, status] as const)
    );
  expect(of('cspm_gcp_firewall_open')).toEqual({
    ssh: 'fail',
    'every-tcp-port': 'fail',
    'every-protocol': 'fail',
    ping: 'pass',
    inside: 'pass',
  });
  expect(of('cspm_gcp_gcs_public')).toEqual({ 'acme-open': 'skipped', 'acme-closed': 'pass' });
  expect(of('cspm_gcp_gcs_uniform_access')).toEqual({ 'acme-open': 'fail', 'acme-closed': 'pass' });
  expect(of('cspm_gcp_sql_public_network')).toEqual({
    'inside-db': 'pass',
    'unread-db': 'skipped',
    'open-db': 'fail',
  });
  expect(of('cspm_gcp_default_sa')).toEqual({ 'app-01': 'skipped' });
});
