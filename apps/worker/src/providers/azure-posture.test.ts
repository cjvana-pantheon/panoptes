import { describe, expect, it } from 'vitest';
import { collectAzure } from './azure.js';
import type { CloudAccountSnapshot } from './cloud-types.js';
import type { RemoteFeed } from './settings.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const TENANT = '11111111-1111-4111-8111-111111111111';
const SUBSCRIPTION = '22222222-2222-4222-8222-222222222222';
const LIST = `https://management.azure.com/subscriptions/${SUBSCRIPTION}/providers/Microsoft.Network/networkSecurityGroups`;
const feed: RemoteFeed = {
  provider: 'azure',
  source: 'provider-azure-aaaaaaaaaaaaaaaa',
  label: 'Northwind Ledger',
  configured: true,
  resource: `${TENANT}:${SUBSCRIPTION}`,
  credential: 'synthetic-bearer-token',
};

/** A group as Resource Manager answers it, with the unused half of each field pair left empty. */
const group = (name: string, ...rules: Record<string, unknown>[]) => ({
  id: `/subscriptions/${SUBSCRIPTION}/resourceGroups/ledger/providers/Microsoft.Network/networkSecurityGroups/${name}`,
  name,
  location: 'eastus',
  properties: {
    securityRules: rules.map((rule, index) => ({
      name: `rule-${index}`,
      properties: {
        protocol: 'Tcp',
        access: 'Allow',
        direction: 'Inbound',
        priority: 100 + index,
        sourcePortRange: '*',
        destinationAddressPrefix: '*',
        sourceAddressPrefixes: [],
        destinationPortRanges: [],
        ...rule,
      },
    })),
  },
});

async function collect(
  answer: (url: URL) => Response
): Promise<{ snapshot: CloudAccountSnapshot; groups: CloudAccountSnapshot['checks'] }> {
  const { cloudSnapshot: snapshot } = await collectAzure(feed, NOW, null, NOW, (input) => {
    const url = new URL(input instanceof Request ? input.url : input);
    return Promise.resolve(
      url.hostname === 'management.azure.com' ? answer(url) : Response.json({ value: [] })
    );
  });
  if (!snapshot) throw new Error('No snapshot');
  return {
    snapshot,
    groups: snapshot.checks.filter((check) => check.checkId === 'cspm.azure.nsg_open_admin_port'),
  };
}

const judge = async (rule: Record<string, unknown>) => {
  const { snapshot, groups } = await collect(() =>
    Response.json({ value: [group('nsg-1', rule)] })
  );
  const stored = snapshot.resources.find((entry) => entry.resourceKind === 'security_group');
  return { status: groups[0]?.status, attrs: stored?.postureAttrs };
};

describe('Azure network security groups', () => {
  it.each<[string, Record<string, unknown>]>([
    ['* to 22', { sourceAddressPrefix: '*', destinationPortRange: '22' }],
    ['the Internet tag to 22', { sourceAddressPrefix: 'Internet', destinationPortRange: '22' }],
    ['every IPv6 address to 22', { sourceAddressPrefix: '::/0', destinationPortRange: '22' }],
    ['* to a range', { sourceAddressPrefix: '*', destinationPortRange: '20-25' }],
    ['* to every port', { sourceAddressPrefix: '*', destinationPortRange: '0-65535' }],
    ['* to a list', { sourceAddressPrefix: '*', destinationPortRanges: ['443', '22'] }],
    [
      'a list of sources to 3389',
      { sourceAddressPrefixes: ['10.0.0.0/8', '0.0.0.0/0'], destinationPortRange: '3389' },
    ],
    ['* to Redis', { sourceAddressPrefix: '*', destinationPortRange: '6379' }],
  ])('fails a group that allows %s', async (_name, rule) => {
    expect(await judge(rule)).toMatchObject({ status: 'fail', attrs: { open_admin_port: true } });
  });

  it.each<[string, Record<string, unknown>]>([
    ['its own network', { sourceAddressPrefix: 'VirtualNetwork', destinationPortRange: '22' }],
    ['HTTPS', { sourceAddressPrefix: 'Internet', destinationPortRange: '443' }],
    ['HTTPS', { protocol: '*', sourceAddressPrefix: '*', destinationPortRange: '443' }],
    ['ping', { protocol: 'Icmp', sourceAddressPrefix: '*', destinationPortRange: '*' }],
    [
      'only outbound traffic',
      { direction: 'Outbound', sourceAddressPrefix: '*', destinationPortRange: '*' },
    ],
    [
      'nothing, by a deny rule',
      { access: 'Deny', sourceAddressPrefix: '*', destinationPortRange: '*' },
    ],
  ])('passes a group that allows %s', async (_name, rule) => {
    expect(await judge(rule)).toMatchObject({ status: 'pass', attrs: { open_admin_port: false } });
  });

  it('keeps inbound allow rules in the shape the posture scan reads', async () => {
    const { attrs } = await judge({
      protocol: '*',
      sourceAddressPrefixes: ['Internet', '10.0.0.0/8'],
      destinationPortRanges: ['443', '8000-8100'],
    });
    const rule = { source_ranges: ['Internet', '10.0.0.0/8'], ports: ['443', '8000-8100'] };
    expect(attrs?.ingress_rules).toEqual([
      // The posture scan takes a rule for any protocol to open every port, whatever it lists.
      { protocol: 'tcp', ...rule },
      { protocol: 'udp', ...rule },
    ]);
  });

  const open = { sourceAddressPrefix: '*', destinationPortRange: '22' };
  const many = (prefix: string, count: number) =>
    Array.from({ length: count }, (_, index) => group(`${prefix}-${index}`, open));

  it('checks a subscription with 51 groups', async () => {
    const { snapshot, groups } = await collect(() => Response.json({ value: many('a', 51) }));
    expect(groups).toHaveLength(51);
    expect(snapshot.sections).toBeUndefined();
  });

  it('asks for the next page itself instead of following the link', async () => {
    const asked: URL[] = [];
    const { groups } = await collect((url) => {
      asked.push(url);
      return Response.json(
        url.searchParams.has('$skipToken')
          ? { value: many('b', 2) }
          : {
              value: many('a', 2),
              nextLink: `https://elsewhere.example.com/?api-version=1&%24skipToken=page%2Btwo`,
            }
      );
    });
    expect(groups).toHaveLength(4);
    expect(asked.map((url) => url.origin + url.pathname)).toEqual([LIST, LIST]);
    expect(asked[1]?.searchParams.get('$skipToken')).toBe('page+two');
  });

  it.each<[string, (page: number) => Response, string]>([
    [
      'runs out of requests',
      (page) =>
        Response.json({
          value: many(`p${page}`, 1),
          nextLink: `${LIST}?$skipToken=t${page}`,
        }),
      'window_full',
    ],
    ['fails', () => new Response('', { status: 503 }), 'http_error'],
    ['is refused', () => new Response('', { status: 403 }), 'not_permitted'],
    ['is limited', () => new Response('', { status: 429 }), 'rate_limited'],
    ['has a link without a token', () => Response.json({ value: [], nextLink: LIST }), 'malformed'],
  ])('says the list is partial when it %s', async (_name, answer, error) => {
    let page = 0;
    const { snapshot, groups } = await collect(() => answer(++page));
    expect(snapshot.sections).toEqual({
      security_groups: {
        status: 'partial',
        error,
        items: groups.length,
        kinds: ['security_group'],
      },
    });
  });
});
