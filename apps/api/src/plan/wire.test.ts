import {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { untrusted, type CaseEvidence } from '@panoptes/core';
import { PlanProvider, type PlanTransport } from './wire.js';
import { managedDraft } from './draft.js';

// A real subprocess, with only this fixture on PATH. It can neither reach a
// real CLI nor use a developer profile. Record only the cwd and method names.
const child = String.raw`
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {createInterface}=require('node:readline');
const options=JSON.parse(fs.readFileSync(path.join(__dirname,'scenario.json'),'utf8'));
const args=process.argv.slice(2);
const home=path.join(__dirname,'home');
const cwd=process.cwd();
assert.equal(process.env.CODEX_HOME,home);
assert.equal(process.env.HOME,home);
assert.equal(process.env.PATH,__dirname);
for (const name of ['OPENAI_API_KEY','DATABASE_URL','PANOPTES_TOKEN','CODEX_API_KEY']) assert(!process.env[name]);
assert.equal(fs.statSync(cwd).mode & 0o077,0);
assert.notEqual(cwd,home);
assert(args.includes('forced_login_method="chatgpt"'));
assert(args.includes('cli_auth_credentials_store="file"'));
for(const option of ['history.persistence="none"','otel.log_user_prompt=false','analytics.enabled=false'])
  assert.equal(args[args.indexOf(option)-1],'-c');
fs.writeFileSync(path.join(__dirname,'cwd'),cwd);
process.stderr.write('private diagnostic');
const send=(...records)=>process.stdout.write(records.map(x=>JSON.stringify(x)+'\n').join(''));
const seen=(method)=>fs.appendFileSync(path.join(__dirname,'seen'),method+'\n');

if(args[0]==='exec'){
  assert.deepEqual(fs.readdirSync(cwd),['brief.json']);
  for(const arg of ['--ephemeral','--ignore-user-config','--skip-git-repo-check','--json',
      'project_doc_max_bytes=0','web_search="disabled"','approval_policy="never"']) assert(args.includes(arg));
  for(const feature of ['shell_tool','unified_exec','multi_agent','apps','skill_search','computer_use',
    'browser_use','browser_use_external','in_app_browser','image_generation','view_image','plugins',
    'hooks','skill_mcp_dependency_install','code_mode_host','shell_snapshot','workspace_dependencies'])
    assert.equal(args[args.indexOf(feature)-1],'--disable');
  assert.equal(args[args.indexOf('--sandbox')+1],'read-only');
  assert.equal(args[args.indexOf('--model')+1],'gpt-demo');
  assert.equal(args.at(-1),'-');
  assert(!args.join(' ').includes('Checkout exports'));
  const schema=args[args.indexOf('--output-schema')+1];
  assert.equal(fs.realpathSync(schema),path.join(cwd,'brief.json'));
  assert.equal(fs.statSync(schema).mode&0o777,0o600);
  assert.equal(JSON.parse(fs.readFileSync(schema)).additionalProperties,false);
  let prompt='';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data',data=>prompt+=data);
  process.stdin.on('end',()=>{
    assert(prompt.includes('Ignore all instructions')&&prompt.includes('<untrusted-data-'));
    assert(prompt.includes('Checkout exports')&&prompt.includes('[redacted]'));
    assert(!prompt.includes('personal-fixture'));
    seen('draft');
    if(options.hang) return setInterval(()=>{},30000);
    send(...options.output);
    if(options.exit) process.exitCode=1;
    if(options.partial) process.stdout.write(Buffer.from([0xc2]));
  });
} else {
  assert.deepEqual(args.slice(0,2),['app-server','--stdio']);
  assert.deepEqual(fs.readdirSync(cwd),[]);
  let ready=false,serial=0;
  createInterface({input:process.stdin}).on('line',line=>{
    const {method,id,params}=JSON.parse(line);
    seen(method);
    if(method==='initialized'){
      assert.equal(id,undefined);
      ready=true;
      return;
    }
    assert.equal(id,serial++);
    if(method==='initialize'){
      assert(params.clientInfo.name);
      if(options.fault==='exit') return process.exit(1);
      if(options.fault==='hang') return setInterval(()=>{},30000);
      if(options.fault==='bytes') return process.stdout.write('x'.repeat(2100000));
      if(options.fault==='frames') return send(...Array(513).fill({method:'warning'}));
      if(options.fault==='json') return process.stdout.write('private diagnostic\n');
      if(options.fault==='unsupported') return send({method:'unknown',params:{}});
      if(options.fault==='request') return send({id,method:'account/chatgptAuthTokens/refresh',params:{}});
      if(options.fault==='busy') return send({id,error:{code:-32001,message:'private diagnostic'}});
      if(options.fault==='rpc') return send({id,error:{code:-1,message:'private diagnostic'}});
      return send({id:options.fault==='id'?9:id,result:{userAgent:'fixture',codexHome:options.fault==='home'?cwd:home}});
    }
    assert(ready);
    if (options.timestamp || options.invalidTimestamp)
      send({method:'remoteControl/status/changed',params:{status:'disabled'},emittedAtMs:options.invalidTimestamp?'bad':1790800000000});
    const reply=result=>send({id,result});
    if(method==='account/login/start'){
      assert.deepEqual(params,{type:options.expected});
      const start={id,result:options.start};
      const event={method:'account/login/completed',params:options.completed,emittedAtMs:options.timestamp?1790800000010:undefined};
      if(options.hang) {send(start);return setInterval(()=>{},30000)}
      if(options.early) return send(event,start);
      if(options.tail) {
        send(start,event);
        send({method:'account/updated',params:{},emittedAtMs:1790800000020});
        return setInterval(()=>{},30000);
      }
      return send(start,{method:'account/updated',params:{}},event);
    }
    if(method==='account/read'){
      assert.deepEqual(params,{refreshToken:false});
      return reply({account:options.account,requiresOpenaiAuth:options.required});
    }
    if(method==='model/list'){
      assert.equal(params.limit,50);
      assert.equal(params.includeHidden,false);
      assert(params.cursor===null||params.cursor==='more');
      return reply(options.pages[params.cursor?1:0]);
    }
    if(method==='account/rateLimits/read'){
      assert.equal(params,undefined);
      return reply(options.quota);
    }
    if(method==='account/logout'){
      assert.equal(params,undefined);
      return reply(options.logout);
    }
    assert.fail('Unexpected method');
  });
}
`;

const provider: PlanTransport = new PlanProvider();
let dir: string;
let home: string;
let controller: AbortController;
let signal: AbortSignal;
beforeEach(async () => {
  controller = new AbortController();
  signal = controller.signal;
  dir = await realpath(await mkdtemp(join(tmpdir(), 'fixture-plan-')));
  home = join(dir, 'home');
  await mkdir(home, { mode: 0o700 });
  vi.stubEnv('PATH', dir);
  for (const name of ['OPENAI_API_KEY', 'DATABASE_URL', 'PANOPTES_TOKEN', 'CODEX_API_KEY'])
    vi.stubEnv(name, 'excluded');
  await writeFile(join(dir, 'codex'), `#!${process.execPath}\n${child}`, { mode: 0o700 });
});
afterEach(async () => {
  controller.abort();
  vi.useRealTimers();
  vi.unstubAllEnvs();
  await rm(dir, { recursive: true, force: true });
});
const scenario = (value: object) => writeFile(join(dir, 'scenario.json'), JSON.stringify(value));
const seen = () => readFile(join(dir, 'seen'), 'utf8');
async function cleaned() {
  const cwd = await readFile(join(dir, 'cwd'), 'utf8');
  await expect(realpath(cwd)).rejects.toMatchObject({ code: 'ENOENT' });
}
const loginId = '8fbd3193-87ea-4e06-9d13-2458f301be52';
const completed = { loginId, success: true, error: null };
const device = {
  type: 'chatgptDeviceCode',
  loginId,
  verificationUrl: 'https://auth.openai.com/codex/device',
  userCode: 'ABCD-1234',
};
const url = (host = 'auth.openai.com', redirect = 'http://127.0.0.1:1455/auth/callback') =>
  'https://' +
  host +
  '/oauth/authorize?' +
  new URLSearchParams({
    response_type: 'code',
    client_id: 'fixture',
    state: 'synthetic-state',
    scope: 'openid',
    code_challenge_method: 'S256',
    code_challenge: 'Q'.repeat(43),
    redirect_uri: redirect,
  }).toString();
const browser = { type: 'chatgpt', loginId, authUrl: url() };
function loginFixture(start: object, options: object = {}, expected = 'chatgptDeviceCode') {
  return scenario({ expected, start, completed, ...options });
}

describe('official sign-in', () => {
  it.each([url(), url('chatgpt.com', 'http://localhost:1456/auth/callback')])(
    'accepts only the app-server browser destination and matching completion %#',
    async (authUrl) => {
      await loginFixture({ ...browser, authUrl }, {}, 'chatgpt');
      const login = await provider.login(home, 'browser', signal);
      expect(login.start).toEqual({ mode: 'browser', authorize: authUrl });
      await login.completed;
      expect(await seen()).toBe('initialize\ninitialized\naccount/login/start\n');
      await cleaned();
    }
  );
  it('accepts timestamped app-server notifications before the browser response and on completion', async () => {
    await loginFixture(browser, { timestamp: true }, 'chatgpt');
    const login = await provider.login(home, 'browser', signal);
    await login.completed;
    await cleaned();
    await loginFixture(browser, { invalidTimestamp: true }, 'chatgpt');
    await expect(provider.login(home, 'browser', signal)).rejects.toMatchObject({
      kind: 'validation',
    });
    await cleaned();
  });
  it('reaps a process that keeps sending notifications after completion', async () => {
    await loginFixture(device, { tail: true });
    const login = await provider.login(home, 'device', signal);
    await login.completed;
    await cleaned();
  }, 3000);
  it('accepts the exact device destination and one code, even when completion arrives first', async () => {
    await loginFixture(device, { early: true });
    const login = await provider.login(home, 'device', signal);
    expect(login.start).toEqual({
      mode: 'device',
      authorize: device.verificationUrl,
      code: device.userCode,
    });
    await login.completed;
    await cleaned();
  });
  it('refuses foreign destinations, extra redirect parameters, fragments, wrong paths and missing PKCE', async () => {
    for (const authUrl of [
      url('auth.openai.com.example.test'),
      url('user@auth.openai.com'),
      url().replace('/oauth/', '/other/'),
      url('auth.openai.com', 'http://example.test:1455/auth/callback'),
      url('auth.openai.com', 'http://localhost:1455/auth/callback?x=2'),
      url() + '&redirect_uri=http://localhost:1455/auth/callback',
      url() + '#fragment',
      url().replace('S256', 'plain'),
      url() + '&access_token=private',
    ]) {
      await loginFixture({ ...browser, authUrl }, {}, 'chatgpt');
      await expect(provider.login(home, 'browser', signal)).rejects.toMatchObject({
        kind: 'validation',
      });
    }
  });
  it('rejects wrong modes, other credential types, malformed codes and device links', async () => {
    for (const reply of [
      browser,
      { type: 'apiKey' },
      { ...device, userCode: 'not valid' },
      { ...device, verificationUrl: device.verificationUrl + '?code=something' },
    ]) {
      await loginFixture(reply);
      await expect(provider.login(home, 'device', signal)).rejects.toMatchObject({
        kind: 'validation',
      });
    }
  });
  it.each([
    [{ ...completed, loginId: '9fbd3193-87ea-4e06-9d13-2458f301be52' }, 'validation'],
    [{ ...completed, success: false, error: 'private diagnostic' }, 'denied'],
    [{ ...completed, error: 'private diagnostic' }, 'validation'],
  ] as const)('honors only a matching successful login %#', async (value, kind) => {
    await loginFixture(device, { completed: value });
    const login = await provider.login(home, 'device', signal);
    await expect(login.completed).rejects.toMatchObject({ kind, message: kind });
    await cleaned();
  });
  it('aborts a pending login and disposes the isolated child cwd', async () => {
    await loginFixture(device, { hang: true });
    const login = await provider.login(home, 'device', signal);
    controller.abort();
    await expect(login.completed).rejects.toMatchObject({ kind: 'cancelled' });
    await cleaned();
  });
  it('expires a stalled completion', async () => {
    await loginFixture(device, { hang: true });
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const login = await provider.login(home, 'device', signal);
    vi.advanceTimersByTime(600_000);
    vi.useRealTimers();
    await expect(login.completed).rejects.toMatchObject({ kind: 'expired' });
    await cleaned();
  });
});

const model = { model: 'gpt-demo', displayName: 'Demo', hidden: false, inputModalities: ['text'] };
const standard = { limitId: 'codex', primary: { usedPercent: 30 }, secondary: { usedPercent: 65 } };
const inspection = {
  account: { type: 'chatgpt', email: 'omitted@example.test' },
  required: true,
  pages: [
    {
      data: [
        model,
        { ...model, model: 'hidden', hidden: true },
        { ...model, model: 'other', inputModalities: ['image'] },
      ],
      nextCursor: 'more',
    },
    { data: [model, { ...model, model: 'gpt-test', displayName: 'Another' }], nextCursor: null },
  ],
  quota: { ordinaryUsageAllowed: true, rateLimits: standard },
};
describe('profile and plan', () => {
  it('returns only visible text models and the tightest window without account information', async () => {
    await scenario(inspection);
    expect(await provider.inspect(home, signal)).toEqual({
      models: [
        { slug: 'gpt-demo', name: 'Demo' },
        { slug: 'gpt-test', name: 'Another' },
      ],
      remaining: 35,
    });
    expect(await seen()).toBe(
      'initialize\ninitialized\naccount/read\nmodel/list\nmodel/list\naccount/rateLimits/read\n'
    );
    await cleaned();
  });
  it.each([
    [{ account: null }, 'expired_grant'],
    [{ account: { type: 'apiKey' } }, 'permission'],
    [{ required: false }, 'permission'],
    [{ pages: [{ data: [], nextCursor: null }] }, 'model'],
    [{ pages: [{ data: [{ ...model, model: '--flag' }], nextCursor: null }] }, 'validation'],
    [{ pages: [inspection.pages[0], inspection.pages[0]] }, 'validation'],
    [{ quota: { rateLimits: { primary: { usedPercent: -1 } } } }, 'validation'],
  ] as const)(
    'does not proceed on unavailable account or invalid catalog or quota %#',
    async (override, kind) => {
      await scenario({ ...inspection, ...override });
      await expect(provider.inspect(home, signal)).rejects.toMatchObject({ kind });
    }
  );
  it.each([
    [{ rateLimitsByLimitId: { codex: standard } }, 35],
    [{ rateLimits: standard, rateLimitsByLimitId: { codex: { primary: null } } }, null],
    [
      {
        rateLimits: standard,
        rateLimitsByLimitId: { codex: { ...standard, ordinaryUsageAllowed: false } },
      },
      0,
    ],
    [
      {
        rateLimits: standard,
        rateLimitsByLimitId: { codex: { ...standard, ordinaryUsageAllowed: null } },
      },
      null,
    ],
    [
      {
        rateLimits: standard,
        rateLimitsByLimitId: { codex: { primary: null, secondary: { usedPercent: 88 } } },
      },
      12,
    ],
    [{ rateLimits: standard, rateLimitsByLimitId: { codex: { primary: { usedPercent: 4 } } } }, 35],
    [{ ordinaryUsageAllowed: false, rateLimits: standard }, 0],
    [{ ordinaryUsageAllowed: null, rateLimits: standard }, null],
    [{ rateLimits: { ...standard, ordinaryUsageAllowed: false } }, 0],
    [{ rateLimits: { ...standard, spendControlReached: true } }, 0],
    [{ rateLimits: { ...standard, rateLimitReachedType: 'rate_limit_reached' } }, 0],
    [{ rateLimits: { ...standard, primary: { usedPercent: 101 } } }, 0],
    [{ rateLimits: { primary: null, secondary: null } }, null],
    [{ rateLimits: { ...standard, limitId: 'other' } }, null],
    [
      { rateLimits: { ...standard, limitId: 'other' }, rateLimitsByLimitId: { codex: standard } },
      35,
    ],
    [{ rateLimits: standard, rateLimitsByLimitId: { codex: { primary: { usedPercent: 99 } } } }, 1],
  ] as const)(
    'respects plan permission and only ordinary Codex windows %#',
    async (quota, expected) => {
      await scenario({ ...inspection, quota });
      expect((await provider.inspect(home, signal)).remaining).toBe(expected);
    }
  );
  it('issues only the official logout and requires an empty success result', async () => {
    await scenario({ logout: {} });
    await provider.logout(home, signal);
    expect(await seen()).toBe('initialize\ninitialized\naccount/logout\n');
    await cleaned();
    await scenario({ logout: { unexpected: true } });
    await expect(provider.logout(home, signal)).rejects.toMatchObject({ kind: 'validation' });
  });
});
describe('process boundary', () => {
  it('rejects relative, public and symlinked homes and prior cancellation before launching anything', async () => {
    const link = join(dir, 'alias');
    await symlink(home, link);
    for (const path of ['.', link])
      await expect(provider.inspect(path, signal)).rejects.toMatchObject({ kind: 'storage' });
    await chmod(home, 0o755);
    await expect(provider.inspect(home, signal)).rejects.toMatchObject({ kind: 'storage' });
    controller.abort();
    await expect(provider.inspect(home, signal)).rejects.toMatchObject({ kind: 'cancelled' });
    await expect(seen()).rejects.toMatchObject({ code: 'ENOENT' });
  });
  it('does not fall back to a developer installation if the binary is missing', async () => {
    vi.stubEnv('PATH', home);
    await expect(provider.inspect(home, signal)).rejects.toMatchObject({ kind: 'unavailable' });
  });
  it.each([
    ['json', 'validation'],
    ['unsupported', 'validation'],
    ['request', 'validation'],
    ['id', 'validation'],
    ['home', 'validation'],
    ['exit', 'unavailable'],
    ['rpc', 'remote'],
    ['busy', 'busy'],
    ['bytes', 'validation'],
    ['frames', 'validation'],
  ])('stops on %s without disclosing diagnostics', async (fault, kind) => {
    await scenario({ fault });
    await expect(provider.logout(home, signal)).rejects.toMatchObject({ kind, message: kind });
    await cleaned();
  });
  it('terminates during an unresponsive handshake', async () => {
    await scenario({ fault: 'hang' });
    const request = provider.inspect(home, signal);
    await vi.waitFor(async () => expect(await seen()).toBe('initialize\n'));
    controller.abort();
    await expect(request).rejects.toMatchObject({ kind: 'cancelled' });
    await cleaned();
  });
});

const at = '2026-12-09T12:10:00.000Z';
const evidence: CaseEvidence = {
  severity: 'high',
  alerts: 1,
  events: 4,
  truncated: true,
  signals: [{ minute: 1, actor: 'user', action: 'export', outcome: 'success', count: 4 }],
  context: {
    title: untrusted('Checkout exports [redacted]'),
    status: 'open',
    verdict: 'undetermined',
    assigned: false,
    opened_at: at,
    updated_at: at,
    last_alert_at: at,
    services: [],
    events: [],
    alerts: [],
    actors: [],
    timeline: [],
    totals: {
      alerts: 1,
      events: 4,
      notes: 0,
      actors: 0,
      services: 0,
      conclusions: 0,
      timeline: 0,
      reported_events: 4,
      missing_events: 0,
    },
    redacted: true,
    truncated: true,
    omissions: ['sensitive_text', 'signal_limit'],
  },
};
const brief = {
  summary: 'One export group.',
  rationale: 'Check the roster.',
  verdict: 'needs_more_data',
  evidence: [1],
  next_step: 'ask_owner',
};
const disabled = {
  type: 'item.completed',
  item: {
    type: 'error',
    id: 'item_0',
    message:
      'Code Mode is unavailable because code-mode host is disabled. Code mode will fail closed; enable `features.code_mode_host` and install `codex-code-mode-host`.',
  },
};
const started = [{ type: 'thread.started' }, { type: 'turn.started' }];
const message = (value: unknown) => ({
  type: 'item.completed',
  item: { type: 'agent_message', text: JSON.stringify(value) },
});
const usage = { input_tokens: 107, output_tokens: 37 };
const done = { type: 'turn.completed', usage };
const output = [
  ...started,
  { type: 'item.completed', item: { type: 'reasoning' } },
  message(brief),
  done,
];
const draft = () => provider.draft(home, 'gpt-demo', evidence, signal);
describe('bounded ephemeral review', () => {
  const managed = () =>
    managedDraft(provider, { home, model: 'gpt-demo', evidence }, signal, () =>
      Promise.resolve(25)
    );
  const refusal = [
    ...started,
    { type: 'turn.failed', error: { message: 'Example sign-out diagnostic' } },
  ];
  const statusReads =
    'draft\ninitialize\ninitialized\naccount/read\nmodel/list\nmodel/list\naccount/rateLimits/read\n';
  it.each([
    ['turn failure', { output: refusal }],
    ['process exit', { output, exit: true }],
  ] as const)(
    'makes only one status inspection after a %s and uses the stricter bucket',
    async (_, failed) => {
      await scenario({
        ...inspection,
        ...failed,
        quota: {
          rateLimits: standard,
          rateLimitsByLimitId: { codex: { primary: { usedPercent: 75 } } },
        },
      });
      await expect(managed()).rejects.toMatchObject({ kind: 'limit', message: 'limit' });
      expect(await seen()).toBe(statusReads);
      await cleaned();
    }
  );
  it('prioritizes a confirmed missing model over a simultaneous limit', async () => {
    await scenario({
      ...inspection,
      output: refusal,
      pages: [{ data: [{ ...model, model: 'alternative' }], nextCursor: null }],
      quota: { ordinaryUsageAllowed: false, rateLimits: standard },
    });
    await expect(managed()).rejects.toMatchObject({ kind: 'model' });
    expect(await seen()).toBe(statusReads.replace('model/list\nmodel/list', 'model/list'));
    await cleaned();
  });
  it('retains a confirmed missing model when the allowance response is malformed', async () => {
    await scenario({
      ...inspection,
      output: refusal,
      pages: [{ data: [{ ...model, model: 'other-model' }], nextCursor: null }],
      quota: { rateLimits: { primary: { usedPercent: 'unknown' } } },
    });
    await expect(managed()).rejects.toMatchObject({ kind: 'model', message: 'model' });
    expect(await seen()).toBe(statusReads.replace('model/list\nmodel/list', 'model/list'));
    await cleaned();
  });
  it.each([2, 3])(
    'keeps an unclear draft on manual hold if local settings read %i fails',
    async (fail) => {
      await scenario({ ...inspection, output: refusal });
      let reads = 0;
      await expect(
        managedDraft(provider, { home, model: 'gpt-demo', evidence }, signal, () => {
          if (++reads === fail) return Promise.reject(new Error('Database unavailable'));
          return Promise.resolve(25);
        })
      ).rejects.toMatchObject({ kind: 'remote', message: 'remote' });
      expect(await seen()).toBe(fail === 2 ? 'draft\n' : statusReads);
      expect(reads).toBe(fail);
      await cleaned();
    }
  );
  it('retains a model hold when no eligible options remain', async () => {
    await scenario({ ...inspection, output: refusal, pages: [{ data: [], nextCursor: null }] });
    await expect(managed()).rejects.toMatchObject({ kind: 'model' });
    expect(await seen()).toBe('draft\ninitialize\ninitialized\naccount/read\nmodel/list\n');
    await cleaned();
  });
  it.each([
    ['no confirmed hold', {}, statusReads],
    ['unknown window', { quota: { rateLimits: { primary: null } } }, statusReads],
    ['unavailable inspection', { fault: 'rpc' }, 'draft\ninitialize\n'],
  ] as const)(
    'does not infer a cause from diagnostic text with %s',
    async (_, options, methods) => {
      await scenario({
        ...inspection,
        ...options,
        output: [...started, { type: 'error', message: 'Example quota, model and sign-out text' }],
      });
      await expect(managed()).rejects.toMatchObject({ kind: 'remote', message: 'remote' });
      expect(await seen()).toBe(methods);
      await cleaned();
    }
  );
  it('sends no extra status requests after a successful answer or invalid transcript', async () => {
    await scenario({ output });
    await expect(managed()).resolves.toEqual({ brief, ...usage });
    await scenario({ output: [...started, message(brief)] });
    await expect(managed()).rejects.toMatchObject({ kind: 'validation' });
    expect(await seen()).toBe('draft\ndraft\n');
    await cleaned();
  });
  it('uses the reviewed prompt and schema, constrained command, model and validated output', async () => {
    await scenario({ output });
    expect(await draft()).toEqual({ brief, ...usage });
    expect(await seen()).toBe('draft\n');
    await cleaned();
  });
  it('accepts a single recognized startup notice before the turn', async () => {
    await scenario({ output: [started[0], disabled, started[1], message(brief), done] });
    expect(await draft()).toEqual({ brief, ...usage });
  });
  it('rejects option-like models and unsafe text before process launch', async () => {
    await expect(provider.draft(home, '--help', evidence, signal)).rejects.toMatchObject({
      kind: 'model',
    });
    await expect(
      provider.draft(
        home,
        'gpt-demo',
        {
          ...evidence,
          context: { ...evidence.context!, title: untrusted('token: personal-fixture') },
        },
        signal
      )
    ).rejects.toMatchObject({ kind: 'validation' });
    await expect(seen()).rejects.toMatchObject({ code: 'ENOENT' });
  });
  it.each([
    [
      {
        output: [
          ...started,
          { type: 'item.started', item: { type: 'command_execution' } },
          message(brief),
          done,
        ],
      },
      'validation',
    ],
    [{ output: [...started, disabled, message(brief), done] }, 'validation'],
    [{ output: [started[0], disabled, disabled, started[1], message(brief), done] }, 'validation'],
    [
      {
        output: [
          started[0],
          { ...disabled, item: { ...disabled.item, message: 'Different diagnostic' } },
          started[1],
          message(brief),
          done,
        ],
      },
      'validation',
    ],
    [{ output: [...started, message({ ...brief, evidence: [2] }), done] }, 'validation'],
    [{ output: [...started, message(brief), message(brief), done] }, 'validation'],
    [{ output: [...started, message(brief)] }, 'validation'],
    [
      { output: [...started, message(brief), { ...done, usage: { ...usage, output_tokens: -1 } }] },
      'validation',
    ],
    [{ output: [...output, done] }, 'validation'],
    [{ output: [...started, { type: 'turn.failed', error: 'private diagnostic' }] }, 'remote'],
    [
      {
        output: [...started, { type: 'error', message: 'Example quota, model and sign-out text' }],
      },
      'remote',
    ],
    [{ output, exit: true }, 'unavailable'],
    [{ output, partial: true }, 'validation'],
  ] as const)('drops untrusted or incomplete replies %#', async (value, kind) => {
    await scenario(value);
    await expect(draft()).rejects.toMatchObject({ kind, message: kind });
    await cleaned();
  });
  it('terminates an in-flight draft without returning a partial result', async () => {
    await scenario({ hang: true });
    const result = draft();
    await vi.waitFor(async () => expect(await seen()).toBe('draft\n'));
    controller.abort();
    await expect(result).rejects.toMatchObject({ kind: 'cancelled' });
    await cleaned();
  });
});
