import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { afterEach, beforeEach, it, expect } from 'vitest';
import { providerSnapshotSchema } from '@panoptes/core/providers';
import {
  collectAll,
  reportStatus,
  composeFile,
  launchFile,
  publish,
  readTargets,
  run,
  serviceLabel,
  stage,
} from './provider-sync.js';
import { cliFailure, sourceFor, syncConfig } from './provider-source.js';

const config = syncConfig.parse({
  version: 1,
  github_account_id: 15,
  dependabot: [{ alias: 'Store', repository: 'demo/shop', repository_id: 18 }],
  netlify: [
    {
      alias: 'App',
      repository: 'demo/shop',
      site_id: 'd315215c-c6c5-428a-b5b5-c5a0ad570f1b',
      site_name: 'demo',
      branch: 'main',
      environment: 'production',
      team_sha256: 'b'.repeat(64),
    },
  ],
});
const source = sourceFor('dependabot', 'demo/shop');
const saved = providerSnapshotSchema.parse({
  version: 1,
  observed_at: '2026-05-01T09:00:00Z',
  source,
  provider: 'dependabot',
  repository: 'demo/shop',
  alerts: [],
});
const executable = '/opt/homebrew/bin/node';
let home: string;
beforeEach(() => {
  home = realpathSync(mkdtempSync(join(tmpdir(), 'test provider & reader $')));
  mkdirSync(join(home, 'Library', 'Application Support'), { recursive: true });
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

it('stages a self-contained owner-only service without launching or replacing another installation', () => {
  const folder = stage(home, executable, Buffer.from('test'), config);
  expect(lstatSync(folder).mode & 0o777).toBe(0o700);
  expect(readTargets(join(folder, 'targets.private'))).toEqual(config);
  expect(existsSync(join(home, 'Library', 'LaunchAgents'))).toBe(false);
  for (const item of readdirSync(folder)) {
    expect(lstatSync(join(folder, item)).mode & 0o777).toBe(item === 'inbox' ? 0o755 : 0o600);
  }
  expect(() => stage(home, executable, Buffer.from('other'), config)).toThrow('already installed');
  expect(readFileSync(join(folder, 'provider-sync.mjs'), 'utf8')).toBe('test');
  if (process.platform === 'darwin') {
    const result = spawnSync('/usr/bin/plutil', ['-lint', join(folder, serviceLabel + '.plist')]);
    expect(result.status).toBe(0);
  }
});
it('limits the background job and worker to the intended local boundary', () => {
  const plist = launchFile(home, executable);
  expect(plist).toContain('RunAtLoad</key><true/>');
  expect(plist).toContain('StartInterval</key><integer>300</integer>');
  expect(plist).toContain('/usr/bin/lockf');
  expect(plist).toContain('&amp;');
  expect(plist).toContain('provider-sync.mjs</string>\n<string>collect</string>');
  expect(plist).not.toMatch(/SSH_AUTH_SOCK|provider-relay|<string>cycle<\/string>/);
  expect(plist).not.toContain('demo/shop');
  const override = composeFile(home, config);
  expect(JSON.parse(override)).toEqual({
    services: {
      worker: {
        environment: {
          PANOPTES_PROVIDER_DEPENDABOT_REPOS: 'Store=demo/shop',
          PANOPTES_PROVIDER_NETLIFY_LOCAL_SITES: 'App=' + config.netlify[0]?.site_id,
        },
        volumes: [
          {
            type: 'bind',
            source: join(
              home.replaceAll('$', () => '$$'),
              'Library',
              'Application Support',
              'Panoptes',
              'Provider sync',
              'inbox'
            ),
            target: '/run/panoptes/providers',
            read_only: true,
            bind: { create_host_path: false },
          },
        ],
      },
    },
  });
  expect(override).not.toContain('github_account_id');
  expect(override).not.toContain('team_sha256');
});
it('opts in to one locked relay schedule without embedding the login agent address', () => {
  const local = launchFile(home, executable);
  const relay = launchFile(home, executable, 'desk-host');
  const agent = '<string>-S</string>\n<string>SSH_AUTH_SOCK=${SSH_AUTH_SOCK}</string>\n';
  expect(relay).toBe(
    local
      .replace('<string>HOME=', agent + '<string>HOME=')
      .replace('provider-sync.mjs', 'provider-relay.mjs')
      .replace('<string>collect</string>', '<string>cycle</string>\n<string>desk-host</string>')
  );
  for (const alias of ['', '-p', 'another host', '$host', 'alias\n', 'host<', 'user@host'])
    expect(() => launchFile(home, executable, alias)).toThrow('SSH alias');
  if (process.platform === 'darwin') {
    const result = spawnSync('/usr/bin/plutil', ['-lint', '-'], { input: relay });
    expect(result.status).toBe(0);
  }
});
function inspectFileSync(filePath: string): { mode: number; ino: number; text: string } {
  const fd = openSync(filePath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const info = fstatSync(fd);
    return { mode: info.mode, ino: info.ino, text: readFileSync(fd, 'utf8') };
  } finally {
    closeSync(fd);
  }
}

it('atomically replaces one validated snapshot and leaves no staging files in the inbox', () => {
  const folder = stage(home, executable, Buffer.from('test'), config);
  const inbox = join(folder, 'inbox');
  publish(folder, saved);
  const target = join(inbox, source + '.json');
  const before = inspectFileSync(target);
  expect(before.mode & 0o777).toBe(0o444);
  const first = before.ino;
  const snapshot = providerSnapshotSchema.parse({
    version: 1,
    provider: 'dependabot',
    source,
    error: 'rate_limited',
    observed_at: '2026-05-01T09:05:00Z',
  });
  publish(folder, snapshot);
  const after = inspectFileSync(target);
  expect(after.ino).not.toBe(first);
  expect(() => publish(folder, { ...saved, source: '../wrong' })).toThrow();
  expect(JSON.parse(inspectFileSync(target).text)).toEqual(snapshot);
  expect(readdirSync(inbox)).toEqual([source + '.json']);
  chmodSync(folder, 0o755);
  expect(() => publish(folder, saved)).toThrow('permissions');
});
it('fails closed on a linked, malformed, oversized or non-private configuration', () => {
  const path = join(home, 'targets.private');
  writeFileSync(path, JSON.stringify(config), { mode: 0o600 });
  symlinkSync(path, path + '.link');
  expect(() => readTargets(path + '.link')).toThrow();
  chmodSync(path, 0o644);
  expect(() => readTargets(path)).toThrow('permissions');
  chmodSync(path, 0o600);
  writeFileSync(path, '{}');
  expect(() => run(['check', path])).toThrow('target list');
  expect(() => run(['collect', path])).toThrow('Mac provider reader');
  writeFileSync(path, ' '.repeat(33000) + JSON.stringify(config));
  expect(() => readTargets(path)).toThrow('size');
});

function github(cli: string, args: string[]) {
  const route = args[args.indexOf('--include') + 1];
  if (cli === 'netlify') throw cliFailure('HTTP 403');
  const body =
    route === '/user'
      ? { id: 15 }
      : route === '/repos/demo/shop'
        ? { id: 18, private: true, full_name: 'demo/shop' }
        : [];
  return 'HTTP/2.0 200 OK\n\n' + JSON.stringify(body);
}
it('continues writing and checking other targets when the first file is unavailable', () => {
  const folder = stage(home, executable, Buffer.from('test'), config);
  const inbox = join(folder, 'inbox');
  const broken = join(inbox, sourceFor('netlify', config.netlify[0]!.site_id) + '.json');
  mkdirSync(broken);
  const logs: string[] = [];
  const log = (line: string) => {
    logs.push(line);
  };
  const published = new Set<string>();
  expect(collectAll(config, folder, true, github, undefined, log, published)).toBe(1);
  expect([...published]).toEqual([source]);
  expect(logs[0]).toContain('App');
  expect(existsSync(join(inbox, source + '.json'))).toBe(true);
  expect(reportStatus(config, folder, log)).toBe(1);
  expect(logs[1]).toContain('App has no current');
  expect(logs[2]).toContain('dependabot Store');
  expect(logs[2]).toContain('0 open of 0 saved alerts');
  const wrong = providerSnapshotSchema.parse({
    ...saved,
    observed_at: new Date().toISOString(),
    repository: 'demo/other',
  });
  publish(folder, wrong);
  expect(reportStatus(config, folder, log)).toBe(1);
  expect(logs.at(-1)).toContain('Store has no current');
  expect(logs.join(' ')).not.toContain('demo/other');
});
it('resumes a persisted cooldown across invocations without copying headers into the inbox', () => {
  const folder = stage(home, executable, Buffer.from('test'), config);
  const selected = { ...config, netlify: [] };
  const time = Date.now();
  const fail = () => {
    throw cliFailure('429 Retry Later\nRetry-After: 2400\nprivate header', time);
  };
  expect(collectAll(selected, folder, true, fail, () => new Date(time))).toBe(1);
  const retry = join(folder, 'retry.private');
  const firstRetry = inspectFileSync(retry);
  expect(firstRetry.mode & 0o777).toBe(0o600);
  expect(JSON.parse(firstRetry.text)).toEqual({
    dependabot: { attempts: 1, until: time + 2400000 },
  });
  expect(collectAll(selected, folder, true, github, () => new Date(time + 1000))).toBe(1);
  expect(readFileSync(join(folder, 'inbox', source + '.json'), 'utf8')).not.toContain(
    'private header'
  );
  expect(collectAll(selected, folder, true, github, () => new Date(time + 2400000))).toBe(0);
  expect(JSON.parse(inspectFileSync(retry).text)).toEqual({});
  expect(readdirSync(join(folder, 'inbox'))).toEqual([source + '.json']);
});
