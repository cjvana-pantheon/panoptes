import { describe, expect, it } from 'vitest';
import { BUILTIN_SIEM_RULES, compileSiemRule, evaluateSiemRules, parseSiemBatch } from './siem.js';

const START = Date.parse('2026-12-28T12:00:00.000Z');
const RULES = BUILTIN_SIEM_RULES.map(compileSiemRule);
const iso = (at: number) => new Date(START + at * 1000).toISOString();
const times = <T>(n: number, make: (i: number) => T) =>
  Array.from({ length: n }, (_, i) => make(i));
const keys = (records: unknown[]) => {
  const parsed = parseSiemBatch(
    records.map((r) => (typeof r === 'string' ? r : JSON.stringify(r)))
  );
  expect(parsed.rejected).toEqual([]);
  return evaluateSiemRules(parsed.events, RULES).map((match) => match.rule_key);
};

const ssh = (at: number, text: string, tag = 'sshd') =>
  `<38>1 ${iso(at)} bastion.example.com ${tag} 4242 - - ${text} port 50022 ssh2`;
const failed = (at: number, user = 'alice', ip = '203.0.113.9') =>
  ssh(at, `Failed password for ${user} from ${ip}`);
const accepted = (at: number, user = 'alice', ip = '203.0.113.9') =>
  ssh(at, `Accepted password for ${user} from ${ip}`);

interface ConsoleLogin {
  /** Where IAM keeps the user. AWS leaves the whole ARN out of a failed sign-in. */
  path?: string;
  account?: string;
  region?: string;
  user?: string;
  ip?: string;
}

const consoleLogin = (at: number, success: boolean, options: ConsoleLogin = {}) => {
  const { path = '/', account = '000000000000', region = 'us-east-1', user = 'alice' } = options;
  const partition = region.startsWith('us-gov-')
    ? 'aws-us-gov'
    : region.startsWith('cn-')
      ? 'aws-cn'
      : 'aws';
  return {
    eventTime: iso(at),
    eventSource: 'signin.amazonaws.com',
    eventName: 'ConsoleLogin',
    awsRegion: region,
    sourceIPAddress: options.ip ?? '203.0.113.9',
    userIdentity: {
      type: 'IAMUser',
      accountId: account,
      userName: user,
      ...(success ? { arn: `arn:${partition}:iam::${account}:user${path}${user}` } : {}),
    },
    responseElements: { ConsoleLogin: success ? 'Success' : 'Failure' },
  };
};

const rootLogin = (at: number, success: boolean) => ({
  ...consoleLogin(at, success),
  userIdentity: {
    type: 'Root',
    accountId: '000000000000',
    arn: 'arn:aws:iam::000000000000:root',
  },
});

describe('an AWS user who signs in to the console', () => {
  const event = (record: unknown) => parseSiemBatch([JSON.stringify(record)]).events[0];

  it('keeps the name that AWS gives', () => {
    const options = { path: '/engineering/' };
    expect(event(consoleLogin(0, true, options))?.actor).toBe(
      'arn:aws:iam::000000000000:user/engineering/alice'
    );
    expect(event(consoleLogin(0, false, options))?.actor).toBe('alice');
  });

  it.each<[string, ConsoleLogin, string]>([
    ['without a path', {}, 'aws:000000000000:alice'],
    ['with a path', { path: '/engineering/eu/' }, 'aws:000000000000:alice'],
    ['in China', { region: 'cn-north-1' }, 'aws-cn:000000000000:alice'],
    ['in GovCloud', { region: 'us-gov-west-1' }, 'aws-us-gov:000000000000:alice'],
  ])('is one account %s, whether the sign-in failed or not', (_name, options, account) => {
    for (const success of [true, false]) {
      expect(event(consoleLogin(0, success, options))?.attrs.console_user).toBe(account);
    }
  });

  it.each<[string, Record<string, unknown>]>([
    ['the root user', { type: 'Root', accountId: '000000000000' }],
    ['a role', { type: 'AssumedRole', accountId: '000000000000', userName: 'alice' }],
    ['no account number', { type: 'IAMUser', accountId: 'anonymous', userName: 'alice' }],
    ['a longer account number', { type: 'IAMUser', accountId: '0000000000001', userName: 'alice' }],
    ['no user name', { type: 'IAMUser', accountId: '000000000000' }],
  ])('has no such account for %s', (_name, userIdentity) => {
    const attrs = event({ ...consoleLogin(0, false), userIdentity })?.attrs;
    expect(attrs).toBeDefined();
    expect(attrs).not.toHaveProperty('console_user');
  });

  it('has no such account in other events of the user', () => {
    const record = { ...consoleLogin(0, true), eventName: 'ListUsers' };
    expect(event(record)?.attrs).not.toHaveProperty('console_user');
  });
});

describe('an AWS console sign-in that follows many wrong passwords', () => {
  const rule = 'siem:aws_sign_in_after_guessing';
  const guesses = (n: number, options?: ConsoleLogin) =>
    times(n, (i) => consoleLogin(i, false, options));
  const path = { path: '/engineering/' };

  it.each<[string, unknown[]]>([
    ['a user', [...guesses(10), consoleLogin(60, true)]],
    ['a user with a path', [...guesses(10, path), consoleLogin(60, true, path)]],
    ['many failures', [...guesses(200, path), consoleLogin(400, true, path)]],
  ])('matches once for %s, and not as an SSH sign-in too', (_name, records) => {
    expect(keys(records).filter((key) => key.includes('sign_in_after_guessing'))).toEqual([rule]);
  });

  it('matches once when the failed sign-ins have an ARN as well', () => {
    const failures = guesses(10).map((record, i) => ({
      ...record,
      userIdentity: consoleLogin(i, true).userIdentity,
    }));
    const found = keys([...failures, consoleLogin(60, true)]);
    expect(found.filter((key) => key.includes('sign_in_after_guessing'))).toEqual([rule]);
  });

  it.each<[string, unknown[]]>([
    ['nine failures', [...guesses(9), consoleLogin(60, true)]],
    [
      'a sign-in from another address',
      [...guesses(10), consoleLogin(60, true, { ip: '203.0.113.10' })],
    ],
    ['another user', [...guesses(10), consoleLogin(60, true, { user: 'bob' })]],
    [
      'a user of that name in another account',
      [...guesses(10), consoleLogin(60, true, { account: '111111111111' })],
    ],
    [
      'a user of that name in China',
      [...guesses(10), consoleLogin(60, true, { region: 'cn-north-1' })],
    ],
    ['a sign-in before the failures', [consoleLogin(-5, true), ...guesses(10)]],
    ['a sign-in half an hour later', [...guesses(10), consoleLogin(1900, true)]],
  ])('stays quiet about %s', (_name, records) => {
    expect(keys(records)).not.toContain(rule);
  });

  it('leaves the root user to the general rule', () => {
    const matched = keys([...times(10, (i) => rootLogin(i, false)), rootLogin(60, true)]);
    expect(matched).toContain('siem:sign_in_after_guessing');
    expect(matched).not.toContain(rule);
  });
});

describe('a sign-in that follows many wrong passwords', () => {
  const rule = 'siem:sign_in_after_guessing';
  it.each<[string, unknown[]]>([
    ['ten failures', [...times(10, (i) => failed(i)), accepted(60)]],
    ['many failures', [...times(200, (i) => failed(i)), accepted(400)]],
    [
      'a key after wrong passwords',
      [...times(10, (i) => failed(i)), ssh(60, 'Accepted publickey for alice from 203.0.113.9')],
    ],
    [
      'another account in between',
      [...times(10, (i) => failed(i)), failed(11, 'bob'), accepted(60)],
    ],
    [
      'IPv6',
      [
        ...times(10, (i) => failed(i, 'alice', '2001:db8::9')),
        accepted(60, 'alice', '2001:db8::9'),
      ],
    ],
    [
      'a one-time code after wrong passwords',
      [
        ...times(10, (i) => failed(i)),
        ssh(60, 'Accepted keyboard-interactive/pam for alice from 203.0.113.9'),
      ],
    ],
    ['the AWS root user', [...times(10, (i) => rootLogin(i, false)), rootLogin(60, true)]],
  ])('matches %s', (_name, records) => {
    expect(keys(records)).toContain(rule);
  });

  it.each<[string, unknown[]]>([
    ['nine failures', [...times(9, (i) => failed(i)), accepted(60)]],
    ['only failures', times(60, (i) => failed(i))],
    ['only sign-ins', times(60, (i) => accepted(i))],
    ['the sign-in first', [accepted(0), ...times(20, (i) => failed(i + 1))]],
    [
      'a sign-in from another address',
      [...times(20, (i) => failed(i)), accepted(60, 'alice', '198.51.100.7')],
    ],
    ['a sign-in to another account', [...times(20, (i) => failed(i)), accepted(60, 'bob')]],
    ['a sign-in 31 minutes later', [...times(10, (i) => failed(i)), accepted(1900)]],
    [
      'failures of ten people behind one address',
      [...times(10, (i) => failed(i, `user${i}`)), accepted(60, 'user1')],
    ],
    [
      'lines without an address',
      [
        ...times(20, (i) => ssh(i, 'pam_unix(sshd:auth): authentication failure; user=alice')),
        accepted(60),
      ],
    ],
    ['a host that reports other things', times(40, (i) => ssh(i, 'Server listening on 0.0.0.0'))],
  ])('leaves out %s', (_name, records) => {
    expect(keys(records)).not.toContain(rule);
  });
});

describe('one address that signs in to many accounts over SSH', () => {
  const rule = 'siem:ssh_sign_in_to_many_accounts';
  const many = (n: number, step = 10, ip = '203.0.113.9') =>
    times(n, (i) => accepted(i * step, `site${i}`, ip));
  it.each<[string, unknown[]]>([
    ['20 accounts', many(20)],
    ['keys', times(25, (i) => ssh(i, `Accepted publickey for site${i} from 203.0.113.9`))],
    ['an internal address', many(20, 10, '10.0.0.4')],
    [
      'the session program of newer OpenSSH',
      times(20, (i) => ssh(i, `Accepted publickey for site${i} from 203.0.113.9`, 'sshd-session')),
    ],
    ['IPv6', many(30, 10, '2001:db8::9')],
  ])('matches %s', (_name, records) => {
    expect(keys(records)).toEqual([rule]);
  });

  it.each<[string, unknown[]]>([
    ['19 accounts', many(19)],
    ['one account many times', times(300, (i) => accepted(i))],
    ['20 accounts over a day', many(20, 4000)],
    ['20 accounts from 20 addresses', times(20, (i) => accepted(i, `site${i}`, `203.0.113.${i}`))],
    ['20 accounts that were refused', times(20, (i) => failed(i, `site${i}`))],
    [
      'sign-ins to another program',
      times(40, (i) => ssh(i, `Accepted password for site${i} from 203.0.113.9`, 'vpn')),
    ],
    [
      'session lines without an address',
      times(40, (i) => ssh(i, `pam_unix(sshd:session): session opened for user site${i} by root`)),
    ],
    ['the same account in another case', times(40, (i) => accepted(i, i % 2 ? 'Alice' : 'alice'))],
    [
      'sudo lines',
      times(40, (i) => ssh(i, `session opened for site${i} from 203.0.113.9`, 'sudo')),
    ],
    [
      'nothing but disconnects',
      times(40, (i) => ssh(i, `Disconnected from user site${i} 203.0.113.9`)),
    ],
  ])('leaves out %s', (_name, records) => {
    expect(keys(records)).not.toContain(rule);
  });
});

describe('one account that adds many keys or tokens', () => {
  const rule = 'siem:scm_access_key_burst';
  const github = (action: string, at: number, actor = 'alice') => ({
    '@timestamp': START + at * 1000,
    action,
    actor,
    org: 'northwind',
    repo: `northwind/repo-${at}`,
    actor_ip: '203.0.113.9',
  });
  const gitlab = (event_type: string, at: number) => ({
    created_at: iso(at),
    event_type,
    author_name: 'alice',
    entity_type: 'Project',
    entity_path: 'northwind/ledger',
    ip_address: '203.0.113.9',
  });
  it.each<[string, unknown[]]>([
    ['five SSH keys', times(5, (i) => github('public_key.create', i * 60))],
    ['deploy keys', times(8, (i) => github('deploy_key.create', i))],
    ['token grants', times(5, (i) => github('personal_access_token.access_granted', i))],
    [
      'a mix',
      [
        github('public_key.create', 0),
        github('public_key.create', 1),
        github('deploy_key.create', 2),
        github('personal_access_token.request_created', 3),
        github('personal_access_token.access_granted', 4),
      ],
    ],
    ['five within an hour', times(5, (i) => github('public_key.create', i * 890))],
    ['GitLab SSH keys', times(5, (i) => gitlab('add_ssh_key', i))],
    ['GitLab deploy tokens', times(5, (i) => gitlab('deploy_token_created', i))],
    ['GitLab group tokens', times(5, (i) => gitlab('group_access_token_created', i))],
  ])('matches %s', (_name, records) => {
    expect(keys(records)).toContain(rule);
  });

  it.each<[string, unknown[]]>([
    ['four keys', times(4, (i) => github('public_key.create', i))],
    ['five keys over a day', times(5, (i) => github('public_key.create', i * 4000))],
    ['five people with one key each', times(5, (i) => github('public_key.create', i, `user${i}`))],
    ['deleted keys', times(20, (i) => github('public_key.delete', i))],
    ['verified keys', times(20, (i) => github('public_key.verify', i))],
    ['revoked tokens', times(20, (i) => github('personal_access_token.access_revoked', i))],
    ['removed deploy keys', times(20, (i) => github('deploy_key.destroy', i))],
    ['new repositories', times(20, (i) => github('repo.create', i))],
    ['pushes', times(20, (i) => github('git.push', i))],
    ['new teams', times(20, (i) => github('team.create', i))],
  ])('leaves out %s', (_name, records) => {
    expect(keys(records)).not.toContain(rule);
  });
});

describe('the Jenkins script console', () => {
  const rule = 'siem:ci_script_console_used';
  const web = (uri: string, over: Record<string, unknown> = {}) => ({
    RayID: `ray-${uri}`,
    EdgeStartTimestamp: iso(0),
    ClientIP: '203.0.113.9',
    ClientRequestHost: 'ci.example.com',
    ClientRequestMethod: 'POST',
    ClientRequestURI: uri,
    EdgeResponseStatus: 200,
    ...over,
  });
  it.each([
    ['/scriptText'],
    ['/scriptText?script=println(1)'],
    ['/jenkins/scriptText'],
    ['/computer/(built-in)/scriptText'],
    ['/manage/script'],
    ['/jenkins/script'],
    ['/SCRIPTTEXT'],
    ['/scriptText/'],
    ['/script'],
    ['/script/'],
    ['/script?x=1'],
    ['/manage/script?x=1'],
    ['/jenkins/script/'],
    ['/computer/agent-1/script'],
    ['/computer/agent-1/script/?x=1'],
    ['/manage/script/?x=1'],
    ['/jenkins//script'],
    ['/manage/./script;a=b'],
    ['/%73criptText'],
  ])('matches a POST to %s', (uri) => {
    expect(keys([web(uri)])).toContain(rule);
  });

  it.each<[string, unknown]>([
    ['a page view', web('/manage/script', { ClientRequestMethod: 'GET' })],
    ['a refused request', web('/scriptText', { EdgeResponseStatus: 403 })],
    ['a blocked request', web('/scriptText', { Action: 'block' })],
    ['a sign-in redirect', web('/scriptText', { EdgeResponseStatus: 302 })],
    ['a server error', web('/scriptText', { EdgeResponseStatus: 500 })],
    ['a script folder', web('/assets/script/app.js')],
    ['an API called script', web('/api/v1/script')],
    ['a folder at the root', web('/script/analytics')],
    ['a name that ends the same', web('/typescript')],
    ['a page below the name', web('/api/v1/scriptText/other')],
    ['an agent of another product', web('/computer/script')],
    ['a name that starts the same', web('/scriptTextures')],
    ['the name in a query', web('/search?q=scripttext')],
    ['a build', web('/job/ledger/build')],
    ['a file with the name', web('/docs/scripttext.html')],
  ])('leaves out %s', (_name, record) => {
    expect(keys([record])).not.toContain(rule);
  });

  it('matches once for each address', () => {
    expect(keys(times(40, (i) => web('/scriptText', { RayID: `ray-${i}` })))).toEqual([rule]);
  });
});

describe('a Kubernetes service account used from a public address', () => {
  const rule = 'siem:k8s_service_account_from_outside';
  const call = (user: string, ip: string | undefined, code = 200, id = '1') => ({
    apiVersion: 'audit.k8s.io/v1',
    kind: 'Event',
    auditID: id,
    requestReceivedTimestamp: iso(0),
    verb: 'list',
    user: { username: user },
    ...(ip ? { sourceIPs: [ip] } : {}),
    objectRef: { resource: 'pods', namespace: 'demo', apiVersion: 'v1' },
    responseStatus: { code },
  });
  const account = 'system:serviceaccount:demo:ledger-sync';
  it.each<[string, unknown]>([
    ['a list', call(account, '203.0.113.9')],
    ['a refused call', call(account, '203.0.113.9', 403)],
    ['IPv6', call(account, '2001:db8::9')],
    ['a system account', call('system:serviceaccount:kube-system:metrics', '198.51.100.7')],
    ['the default account', call('system:serviceaccount:default:default', '203.0.113.9')],
  ])('matches %s', (_name, record) => {
    expect(keys([record])).toEqual([rule]);
  });

  it.each<[string, unknown]>([
    ['a pod address', call(account, '10.8.4.5')],
    ['a shared address range', call(account, '100.64.3.4')],
    ['the API server itself', call(account, '::1')],
    ['a private IPv6 address', call(account, 'fd00::5')],
    ['another private range', call(account, '172.20.1.1')],
    ['no address', call(account, undefined)],
    ['a person', call('alice@example.com', '203.0.113.9')],
    ['a node', call('system:node:ledger-1', '203.0.113.9')],
    ['nobody', call('system:anonymous', '203.0.113.9', 403)],
    ['a look-alike name', call('not-system:serviceaccount:demo:x', '203.0.113.9')],
    [
      'a name in capitals, which is another account',
      call('System:ServiceAccount:demo:x', '203.0.113.9'),
    ],
  ])('leaves out %s', (_name, record) => {
    expect(keys([record])).not.toContain(rule);
  });

  it('matches once for each account and address', () => {
    expect(keys(times(40, (i) => call(account, '203.0.113.9', 200, `id-${i}`)))).toEqual([rule]);
  });
});
