import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { runInboxCycle } from '../inbox.js';
import { discordRelay } from '../inbox-discord.js';
import { noticeStillOpen } from '../notifications/notices.js';
import { collectProviders } from '../providers.js';
import { collectAws } from './aws.js';
import type { CloudAccountSnapshot } from './cloud-types.js';
import type { RemoteFeed } from './settings.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const feed: RemoteFeed = {
  provider: 'aws',
  source: 'provider-aws-aaaaaaaaaaaaaaaa',
  label: 'Northwind Ledger',
  configured: true,
  resource: '123456789012:us-east-1',
  credential: 'synthetic-secret-access-key',
  options: { accessKeyId: 'AKIAIOSFODNN7EXAMPLE', s3Buckets: 'acme-ledger' },
};

interface Rule {
  readonly protocol: string;
  readonly ports?: readonly [number, number];
  readonly v4?: readonly string[];
  readonly v6?: readonly string[];
  readonly groups?: readonly string[];
  readonly lists?: readonly string[];
}

/** One rule, nested as in the EC2 API reference: every list is a run of <item>. */
const permission = ({ protocol, ports, v4 = [], v6 = [], groups = [], lists = [] }: Rule) => `
        <item>
          <ipProtocol>${protocol}</ipProtocol>${
            ports ? `<fromPort>${ports[0]}</fromPort><toPort>${ports[1]}</toPort>` : ''
          }
          <groups>${groups
            .map((id) => `<item><userId>123456789012</userId><groupId>${id}</groupId></item>`)
            .join('')}</groups>
          <ipRanges>${v4.map((cidr) => `<item><cidrIp>${cidr}</cidrIp></item>`).join('')}</ipRanges>
          <ipv6Ranges>${v6
            .map((cidr) => `<item><cidrIpv6>${cidr}</cidrIpv6></item>`)
            .join('')}</ipv6Ranges>
          <prefixListIds>${lists
            .map((id) => `<item><prefixListId>${id}</prefixListId></item>`)
            .join('')}</prefixListIds>
        </item>`;

const group = (id: string, rules: readonly Rule[]) => `
    <item>
      <ownerId>123456789012</ownerId>
      <groupId>${id}</groupId>
      <groupName>${id}-name</groupName>
      <vpcId>vpc-1a2b3c4d</vpcId>
      <ipPermissions>${rules.map(permission).join('')}</ipPermissions>
      <ipPermissionsEgress>${permission({ protocol: '-1', v4: ['0.0.0.0/0'] })}</ipPermissionsEgress>
      <tagSet><item><key>Name</key><value>${id}</value></item></tagSet>
    </item>`;

const answer = (groups: readonly string[], next?: string) =>
  `<?xml version="1.0" encoding="UTF-8"?>
<DescribeSecurityGroupsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
  <requestId>r-1</requestId>
  <securityGroupInfo>${groups.join('')}</securityGroupInfo>${
    next === undefined ? '' : `<nextToken>${next}</nextToken>`
  }
</DescribeSecurityGroupsResponse>`;

interface World {
  readonly ec2?: (form: URLSearchParams) => Response;
  readonly s3?: () => Response;
  readonly trail?: () => Response;
  readonly asked?: string[];
}

async function collect(world: World): Promise<CloudAccountSnapshot> {
  const stub = (input: string | URL | Request, init?: RequestInit) => {
    const { hostname } = new URL(input instanceof Request ? input.url : input);
    world.asked?.push(hostname.split('.')[0]!);
    if (hostname.startsWith('cloudtrail.')) {
      return Promise.resolve(world.trail?.() ?? Response.json({ Events: [] }));
    }
    if (hostname.startsWith('ec2.') && world.ec2) {
      return Promise.resolve(world.ec2(new URLSearchParams(init?.body as string)));
    }
    if (hostname.includes('.s3.') && world.s3) return Promise.resolve(world.s3());
    return Promise.resolve(new Response('', { status: 403 }));
  };
  const { cloudSnapshot } = await collectAws(feed, NOW, null, NOW, stub);
  if (!cloudSnapshot) throw new Error('No snapshot');
  return cloudSnapshot;
}

/** What is stored and checked for one group with these inbound rules. */
async function judge(rules: readonly Rule[]) {
  const { resources, checks } = await collect({
    ec2: () => new Response(answer([group('sg-1', rules)])),
  });
  const [stored] = resources;
  return {
    check: checks[0]?.status,
    exposure: stored?.exposure,
    ingress: stored?.postureAttrs.ingress_rules,
    unresolved: stored?.postureAttrs.unresolved_ingress_rules,
  };
}

const ssh = [22, 22] as const;
const world = ['0.0.0.0/0'];

describe('AWS security groups', () => {
  it.each<[string, Rule[]]>([
    ['one rule', [{ protocol: 'tcp', ports: ssh, v4: world }]],
    [
      'a second rule',
      [
        { protocol: 'tcp', ports: [443, 443], v4: world },
        { protocol: 'tcp', ports: ssh, v4: world },
      ],
    ],
    ['a second address range', [{ protocol: 'tcp', ports: ssh, v4: ['10.0.0.0/8', ...world] }]],
    ['an IPv6 range', [{ protocol: 'tcp', ports: ssh, v4: ['10.0.0.0/8'], v6: ['::/0'] }]],
    [
      'a rule after one that names a group',
      [
        { protocol: '-1', groups: ['sg-1'] },
        { protocol: 'tcp', ports: ssh, v4: world },
      ],
    ],
    ['all traffic', [{ protocol: '-1', v4: world }]],
    ['every TCP port', [{ protocol: 'tcp', ports: [0, 65535], v4: world }]],
    ['a range that covers a port', [{ protocol: 'tcp', ports: [20, 25], v4: world }]],
    ['a MongoDB port', [{ protocol: 'tcp', ports: [27017, 27017], v4: world }]],
  ])('fails a group that opens a sensitive port with %s', async (_name, rules) => {
    expect(await judge(rules)).toMatchObject({ check: 'fail', exposure: 'public' });
  });

  it('keeps every rule in the shape the posture scan reads', async () => {
    const { ingress } = await judge([
      { protocol: 'tcp', ports: [443, 443], v4: world, v6: ['::/0'] },
      { protocol: 'tcp', ports: [20, 25], v4: ['10.0.0.0/8'] },
      { protocol: '-1', v4: ['192.0.2.0/24'] },
      { protocol: 'icmp', ports: [-1, -1], v4: world },
    ]);
    expect(ingress).toEqual([
      { protocol: 'tcp', source_ranges: ['0.0.0.0/0', '::/0'], ports: ['443'] },
      { protocol: 'tcp', source_ranges: ['10.0.0.0/8'], ports: ['20-25'] },
      { protocol: '-1', source_ranges: ['192.0.2.0/24'], ports: ['0-65535'] },
      { protocol: 'icmp', source_ranges: ['0.0.0.0/0'], ports: [] },
    ]);
  });

  it.each<[string, Rule[], string]>([
    ['no inbound rule', [], 'private'],
    ['SSH from one network', [{ protocol: 'tcp', ports: ssh, v4: ['10.0.0.0/8'] }], 'private'],
    ['HTTPS from anywhere', [{ protocol: 'tcp', ports: [443, 443], v4: world }], 'public'],
    ['ping from anywhere', [{ protocol: 'icmp', ports: [8, -1], v4: world }], 'public'],
  ])('passes a group with %s', async (_name, rules, exposure) => {
    expect(await judge(rules)).toMatchObject({ check: 'pass', exposure });
  });

  it('does not pass a group that opens SSH to a prefix list, which it cannot read', async () => {
    expect(await judge([{ protocol: 'tcp', ports: ssh, lists: ['pl-1'] }])).toEqual({
      check: 'warn',
      exposure: 'unknown',
      // The posture scan would pass a group whose `ingress_rules` name no public address.
      ingress: undefined,
      unresolved: [{ protocol: 'tcp', source_ranges: ['pl-1'], ports: ['22'] }],
    });
  });

  it.each<[string, Rule[], string, string]>([
    [
      'fails one that also opens SSH to everybody',
      [{ protocol: 'tcp', ports: ssh, v4: world, lists: ['pl-1'] }],
      'fail',
      'public',
    ],
    [
      'passes one that opens only HTTPS to a prefix list',
      [{ protocol: 'tcp', ports: [443, 443], lists: ['pl-1'] }],
      'pass',
      'unknown',
    ],
    ['passes one that names a group', [{ protocol: '-1', groups: ['sg-1'] }], 'pass', 'private'],
  ])('%s', async (_name, rules, check, exposure) => {
    const judged = await judge(rules);
    expect(judged).toMatchObject({ check, exposure, unresolved: undefined });
    expect(judged.ingress).toHaveLength(rules.length);
  });

  it('reads Security Hub before a list of groups that may use up the time', async () => {
    const asked: string[] = [];
    await collect({ asked, ec2: () => new Response(answer([])) });
    expect(asked).toEqual(['cloudtrail', 'iam', 'acme-ledger', 'securityhub', 'ec2']);
  });

  it.each([
    ['fails', () => new Response('', { status: 500 })],
    ['asks for a pause', () => new Response('', { status: 429 })],
  ])('checks the groups when CloudTrail %s', async (_name, trail) => {
    const rules = [{ protocol: 'tcp', ports: ssh, v4: world }];
    const { checks } = await collect({
      trail,
      ec2: () => new Response(answer([group('sg-1', rules)])),
    });
    expect(checks).toMatchObject([{ status: 'fail' }]);
  });

  const typical = (id: string) =>
    group(id, [
      { protocol: 'tcp', ports: [443, 443], v4: world },
      { protocol: 'tcp', ports: [80, 80], v4: world },
    ]);
  const ids = (prefix: string, count: number) =>
    Array.from({ length: count }, (_, index) => `sg-${prefix}${index}`);

  it('stores every group in the answer', async () => {
    const snapshot = await collect({
      ec2: () => new Response(answer(ids('a', 30).map(typical))),
    });
    expect(snapshot.resources).toHaveLength(30);
    expect(snapshot.checks).toHaveLength(30);
    // Without sections nothing is taken to be gone, as before.
    expect(snapshot.sections).toBeUndefined();
  });

  it('follows the paging token', async () => {
    const asked: (string | null)[] = [];
    const snapshot = await collect({
      ec2: (form) => {
        asked.push(form.get('NextToken'));
        return new Response(
          form.get('NextToken') === null
            ? answer(ids('a', 2).map(typical), 'next+/=')
            : answer(ids('b', 2).map(typical))
        );
      },
    });
    expect(asked).toEqual([null, 'next+/=']);
    expect(snapshot.resources).toHaveLength(4);
    expect(snapshot.sections).toBeUndefined();
  });

  it.each<[string, (page: number) => Response, string]>([
    [
      'runs out of requests',
      (page) => new Response(answer([typical(`sg-${page}`)], `t${page}`)),
      'window_full',
    ],
    [
      'fails on a later page',
      (page) =>
        page === 1
          ? new Response(answer([typical('sg-1')], 't1'))
          : new Response('', { status: 503 }),
      'http_error',
    ],
    [
      'cannot be read',
      () => new Response('<DescribeSecurityGroupsResponse><securityGroupInfo>'),
      'malformed',
    ],
    ['is refused', () => new Response('', { status: 403 }), 'not_permitted'],
    ['is limited', () => new Response('', { status: 429 }), 'rate_limited'],
  ])('says the list is partial when it %s', async (_name, respond, error) => {
    let page = 0;
    const snapshot = await collect({ ec2: () => respond(++page) });
    expect(snapshot.sections).toEqual({
      security_groups: {
        status: 'partial',
        error,
        items: snapshot.resources.length,
        kinds: ['security_group'],
      },
    });
  });

  it('shows the account as partly collected until every group is read again', () =>
    withRuntimeTestDb(async (db) => {
      const env = {
        PANOPTES_PROVIDER_AWS_ACCOUNTS: 'Prod=123456789012:us-east-1',
        PANOPTES_PROVIDER_AWS_ACCESS_KEY_ID: 'AKIAIOSFODNN7EXAMPLE',
        PANOPTES_PROVIDER_AWS_SECRET_ACCESS_KEY: 'synthetic-secret-access-key',
      };
      const poll = async (
        minutes: number,
        secondPage: () => Response,
        firstPage = () => new Response(answer([typical('sg-1')], 'more'))
      ) => {
        await collectProviders(
          db,
          new Date(NOW.getTime() + minutes * 60_000),
          env,
          (input, init) => {
            const { hostname } = new URL(input instanceof Request ? input.url : input);
            if (hostname.startsWith('cloudtrail.')) {
              return Promise.resolve(Response.json({ Events: [] }));
            }
            if (!hostname.startsWith('ec2.'))
              return Promise.resolve(new Response('', { status: 403 }));
            const next = new URLSearchParams(init?.body as string).get('NextToken');
            return Promise.resolve(next === null ? firstPage() : secondPage());
          }
        );
        const accounts = await db`select last_status, collection_sections from cloud_accounts`;
        const groups = await db<{ name: string }[]>`
          select name from cloud_resources
          where resource_kind = 'security_group'
            and coalesce((posture_attrs ->> 'panoptes_retired')::boolean, false) = false
          order by name`;
        return { accounts: [...accounts], groups: groups.map(({ name }) => name) };
      };
      const complete = () => new Response(answer([typical('sg-2')]));
      const both = ['sg-1-name', 'sg-2-name'];

      expect(await poll(0, complete)).toEqual({
        accounts: [{ last_status: 'ok', collection_sections: {} }],
        groups: both,
      });
      expect(await poll(10, () => new Response('', { status: 503 }))).toEqual({
        accounts: [
          {
            last_status: 'partial',
            collection_sections: {
              security_groups: { status: 'partial', error: 'http_error', items: 1 },
            },
          },
        ],
        // The group that was not read is kept, not taken to be gone.
        groups: both,
      });
      expect(await poll(20, complete)).toEqual({
        accounts: [{ last_status: 'ok', collection_sections: {} }],
        groups: both,
      });
      // The permission is taken away. What was stored before must not read as checked.
      const refused = () => new Response('', { status: 403 });
      expect(await poll(30, refused, refused)).toEqual({
        accounts: [
          {
            last_status: 'partial',
            collection_sections: {
              security_groups: { status: 'partial', error: 'not_permitted', items: 0 },
            },
          },
        ],
        groups: both,
      });
    }));
});

describe('the notice about a feed that has not updated', () => {
  const env = {
    PANOPTES_PROVIDER_AWS_ACCOUNTS: 'Prod=123456789012:us-east-1',
    PANOPTES_PROVIDER_AWS_ACCESS_KEY_ID: 'AKIAIOSFODNN7EXAMPLE',
    PANOPTES_PROVIDER_AWS_SECRET_ACCESS_KEY: 'synthetic-secret-access-key',
  };
  // The inbox starts when it is installed, which is now.
  const started = Math.ceil(Date.now() / 60_000) * 60_000 + 60_000;
  const at = (minutes: number) => new Date(started + minutes * 60_000);

  /** One poll and one inbox check, as the worker does. */
  const poll = async (db: Sql, minutes: number, trail: () => Response) => {
    await collectProviders(db, at(minutes), env, (input) => {
      const { hostname } = new URL(input instanceof Request ? input.url : input);
      if (hostname.startsWith('cloudtrail.')) return Promise.resolve(trail());
      return Promise.resolve(
        hostname.startsWith('ec2.')
          ? new Response(answer([group(`sg-${minutes}`, [])]))
          : new Response('', { status: 403 })
      );
    });
    await runInboxCycle(db, at(minutes), discordRelay({}));
    const [state] = await db`
      select last_error, last_ok_at, collected_through from provider_feeds where provider = 'aws'`;
    const notices = await db<{ open: boolean }[]>`
      select ${noticeStillOpen(db, at(minutes))} as open from inbox_notices n
      where n.kind = 'provider_stale'`;
    return { ...state, notices: notices.map(({ open }) => open) };
  };
  const quiet = () => Response.json({ Events: [] });

  it('is sent when CloudTrail stays down, and is resolved when it answers again', () =>
    withRuntimeTestDb(async (db) => {
      expect(await poll(db, 0, quiet)).toMatchObject({ last_error: null, last_ok_at: at(0) });
      const down = { last_error: 'rate_limited', last_ok_at: at(0), collected_through: at(-7) };
      for (let minutes = 5; minutes <= 40; minutes += 5) {
        expect(await poll(db, minutes, () => new Response('', { status: 500 }))).toEqual({
          ...down,
          notices: minutes < 30 ? [] : [true],
        });
      }
      // The groups were still read and stored at the last of those polls.
      expect(await db`select 1 from cloud_resources where name = 'sg-40-name'`).toHaveLength(1);
      expect(await poll(db, 45, quiet)).toEqual({
        last_error: null,
        last_ok_at: at(45),
        collected_through: at(38),
        notices: [false],
      });
    }));

  it('stays open for a feed that never read its log, when a refusal turns into an outage', () =>
    withRuntimeTestDb(async (db) => {
      for (let minutes = 0; minutes <= 50; minutes += 5) {
        // The key had no permission at first, and now has it, but CloudTrail is down.
        const status = minutes <= 35 ? 403 : 500;
        expect(await poll(db, minutes, () => new Response('', { status }))).toMatchObject({
          last_error: status === 403 ? 'not_permitted' : 'rate_limited',
          last_ok_at: null,
          notices: minutes < 30 ? [] : [true],
        });
      }
      expect(await poll(db, 55, quiet)).toMatchObject({
        last_error: null,
        last_ok_at: at(55),
        notices: [false],
      });
    }));

  it('is not sent for a log that fails after part of it was read', { timeout: 30_000 }, () =>
    withRuntimeTestDb(async (db) => {
      await poll(db, 0, quiet);
      let before = at(-7);
      for (const minutes of [15, 30, 45]) {
        const answers = [
          // More than fits, so the worker asks for the oldest minute alone, and then for more.
          () =>
            Response.json({
              Events: [
                {
                  EventId: `event-${minutes}`,
                  EventName: 'CreateAccessKey',
                  EventTime: at(minutes - 3).getTime() / 1_000,
                },
              ],
              NextToken: 'more',
            }),
          quiet,
        ];
        const state = await poll(
          db,
          minutes,
          () => answers.shift()?.() ?? new Response('', { status: 500 })
        );
        expect(state).toMatchObject({
          last_error: 'rate_limited',
          last_ok_at: at(minutes),
          notices: [],
        });
        const through = (state as unknown as { collected_through: Date }).collected_through;
        expect(through.getTime()).toBeGreaterThan(before.getTime());
        before = through;
      }
    })
  );
});

describe('AWS bucket public access block', () => {
  const refuse = (code: string) => () =>
    new Response(`<?xml version="1.0"?><Error><Code>${code}</Code></Error>`, { status: 404 });

  it('fails a bucket with no block of its own, without calling it public', async () => {
    const { resources, checks } = await collect({
      s3: refuse('NoSuchPublicAccessBlockConfiguration'),
    });
    expect(resources).toMatchObject([
      {
        resourceUid: 'arn:aws:s3:::acme-ledger',
        // The account may still block public access, which this read cannot see.
        exposure: 'unknown',
        postureAttrs: {
          block_public_acls: false,
          ignore_public_acls: false,
          block_public_policy: false,
          restrict_public_buckets: false,
        },
      },
    ]);
    expect(checks).toMatchObject([
      {
        checkId: 'cspm.aws.s3_public_access_block',
        status: 'fail',
        evidence: { bucket_block_configured: false },
      },
    ]);
  });

  it('stores nothing for a bucket that does not exist', async () => {
    const { resources, checks } = await collect({ s3: refuse('NoSuchBucket') });
    expect({ resources, checks }).toEqual({ resources: [], checks: [] });
  });
});
