import { describe, expect, it } from 'vitest';
import { evaluateCloudResource } from '../apps/scanner/src/posture/cloud-cspm.js';
import { collectAws } from '../apps/worker/src/providers/aws.js';
import { collectAzure } from '../apps/worker/src/providers/azure.js';
import type { ProviderCollectionResult } from '../apps/worker/src/providers/cloud-types.js';
import type { RemoteFeed } from '../apps/worker/src/providers/settings.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const TENANT = '11111111-1111-4111-8111-111111111111';
const SUBSCRIPTION = '22222222-2222-4222-8222-222222222222';
const base = {
  label: 'Northwind Ledger',
  configured: true,
  credential: 'synthetic-credential',
} as const;

/** What the posture scan makes of the attributes a collector stores, by resource name. */
function scan(
  provider: 'aws' | 'azure',
  ruleId: string,
  { cloudSnapshot }: ProviderCollectionResult
) {
  return Object.fromEntries(
    (cloudSnapshot?.resources ?? []).flatMap((resource) =>
      evaluateCloudResource(provider, {
        resource_kind: resource.resourceKind,
        resource_uid: resource.resourceUid,
        name: resource.name,
        exposure: resource.exposure,
        posture_attrs: JSON.parse(JSON.stringify(resource.postureAttrs)) as Record<string, unknown>,
      })
        .filter((outcome) => outcome.ruleId === ruleId)
        .map((outcome) => [resource.name, outcome.status] as const)
    )
  );
}

describe('the posture scan over what a collector stores', () => {
  it('evaluates AWS security groups and buckets', async () => {
    const feed: RemoteFeed = {
      ...base,
      provider: 'aws',
      source: 'provider-aws-aaaaaaaaaaaaaaaa',
      resource: '123456789012:us-east-1',
      options: { accessKeyId: 'AKIAIOSFODNN7EXAMPLE', s3Buckets: 'acme-ledger' },
    };
    const rule = (protocol: string, ports: string, cidr: string) =>
      `<item><ipProtocol>${protocol}</ipProtocol>${ports}<ipRanges><item><cidrIp>${cidr}</cidrIp></item></ipRanges></item>`;
    const ports = (from: number, to: number) =>
      `<fromPort>${from}</fromPort><toPort>${to}</toPort>`;
    const prefixList = (port: number) =>
      `<item><ipProtocol>tcp</ipProtocol>${ports(port, port)}<prefixListIds><item><prefixListId>pl-1</prefixListId></item></prefixListIds></item>`;
    const group = (name: string, ...rules: string[]) =>
      `<item><groupId>sg-${name}</groupId><groupName>${name}</groupName><ipPermissions>${rules.join('')}</ipPermissions></item>`;
    const groups = [
      group(
        'second-rule',
        rule('tcp', ports(443, 443), '0.0.0.0/0'),
        rule('tcp', ports(22, 22), '0.0.0.0/0')
      ),
      group('all-traffic', rule('-1', '', '0.0.0.0/0')),
      group('mongo', rule('tcp', ports(27017, 27017), '0.0.0.0/0')),
      group('ping', rule('icmp', ports(-1, -1), '0.0.0.0/0')),
      group('inside', rule('-1', '', '10.0.0.0/8')),
      group('no-inbound'),
      group('prefix-list', prefixList(22)),
      group('prefix-list-https', prefixList(443)),
      group('prefix-list-and-open', prefixList(22), rule('tcp', ports(22, 22), '0.0.0.0/0')),
    ];
    const result = await collectAws(feed, NOW, null, NOW, (input) => {
      const { hostname } = new URL(input instanceof Request ? input.url : input);
      if (hostname.startsWith('cloudtrail.')) return Promise.resolve(Response.json({ Events: [] }));
      if (hostname.startsWith('ec2.')) {
        return Promise.resolve(
          new Response(
            `<DescribeSecurityGroupsResponse><securityGroupInfo>${groups.join('')}</securityGroupInfo></DescribeSecurityGroupsResponse>`
          )
        );
      }
      const missing = '<Error><Code>NoSuchPublicAccessBlockConfiguration</Code></Error>';
      return Promise.resolve(
        hostname.includes('.s3.')
          ? new Response(missing, { status: 404 })
          : new Response('', { status: 403 })
      );
    });
    expect(scan('aws', 'cspm:aws:sg_open_sensitive', result)).toEqual({
      'second-rule': 'fail',
      'all-traffic': 'fail',
      mongo: 'fail',
      ping: 'pass',
      inside: 'pass',
      'no-inbound': 'pass',
      // The list may hold every address, so the scan does not answer for the group.
      'prefix-list': 'skipped',
      'prefix-list-https': 'pass',
      'prefix-list-and-open': 'fail',
    });
    // A missing bucket-level block does not show that the bucket is public.
    expect(scan('aws', 'cspm:aws:s3_public', result)).toEqual({ 'acme-ledger': 'skipped' });
  });

  it('evaluates Azure network security groups', async () => {
    const feed: RemoteFeed = {
      ...base,
      provider: 'azure',
      source: 'provider-azure-aaaaaaaaaaaaaaaa',
      resource: `${TENANT}:${SUBSCRIPTION}`,
    };
    const group = (name: string, rule: Record<string, unknown>) => ({
      id: `/subscriptions/${SUBSCRIPTION}/${name}`,
      name,
      properties: {
        securityRules: [{ properties: { access: 'Allow', direction: 'Inbound', ...rule } }],
      },
    });
    const value = [
      group('internet-tag', {
        protocol: 'Tcp',
        sourceAddressPrefix: 'Internet',
        destinationPortRange: '20-25',
      }),
      group('every-port', { protocol: '*', sourceAddressPrefix: '*', destinationPortRange: '*' }),
      group('any-protocol-https', {
        protocol: '*',
        sourceAddressPrefix: 'Internet',
        destinationPortRange: '443',
      }),
      group('ping', { protocol: 'Icmp', sourceAddressPrefix: '*', destinationPortRange: '*' }),
      group('inside', {
        protocol: '*',
        sourceAddressPrefix: 'VirtualNetwork',
        destinationPortRange: '22',
      }),
    ];
    const result = await collectAzure(feed, NOW, null, NOW, (input) => {
      const { hostname } = new URL(input instanceof Request ? input.url : input);
      return Promise.resolve(
        Response.json({ value: hostname === 'management.azure.com' ? value : [] })
      );
    });
    expect(scan('azure', 'cspm:azure:nsg_open', result)).toEqual({
      'internet-tag': 'fail',
      'every-port': 'fail',
      'any-protocol-https': 'pass',
      ping: 'pass',
      inside: 'pass',
    });
  });
});
