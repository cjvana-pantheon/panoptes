import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import {
  PROVIDER_FRESH_MS,
  PROVIDER_SNAPSHOT_LIMIT,
  providerSnapshotSchema,
} from '@panoptes/core/providers';
import { buildSync } from 'esbuild';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { cycle, send, receive } from './provider-relay.js';
import { cliFailure, sourceFor, syncConfig } from './provider-source.js';
import { publish, stage } from './provider-sync.js';

const sha256 = (input: string) => createHash('sha256').update(input).digest('hex');
const repository = 'demo/shop';
const site = 'd315215c-c6c5-428a-b5b5-c5a0ad570f1b';
const config = syncConfig.parse({
  version: 1,
  github_account_id: 15,
  dependabot: [{ alias: 'Store', repository, repository_id: 18 }],
  netlify: [
    {
      alias: 'Beta',
      site_id: site,
      site_name: 'demo-site',
      repository,
      team_sha256: sha256('team'),
      branch: 'staging',
      environment: 'staging',
    },
  ],
});
const at = (offset = 0) => new Date(Date.now() + offset).toISOString();
const report = {
  version: 1,
  provider: 'dependabot',
  source: sourceFor('dependabot', repository),
  observed_at: at(-1000),
  repository,
  alerts: [],
};
const siteData = {
  version: 1,
  provider: 'netlify',
  source: sourceFor('netlify', site),
  observed_at: at(-1000),
  site: {
    id: site,
    published_deploy: {
      site_id: site,
      id: 'deployment1',
      state: 'ready',
      context: 'staging',
      commit_ref: null,
      published_at: at(-5000),
    },
  },
};
const failure = {
  version: 1,
  provider: 'dependabot',
  source: report.source,
  observed_at: at(),
  error: 'not_permitted',
};

let home: string;
let sender: string;
let recipient: string;
const file = (folder: string, source = report.source) => join(folder, 'inbox', source + '.json');
const write = (folder: string, value: unknown) =>
  publish(folder, providerSnapshotSchema.parse(value));
const selection = sha256(
  JSON.stringify({
    ...config,
    netlify: [JSON.stringify(config.netlify[0])],
    dependabot: [JSON.stringify(config.dependabot[0])],
  })
);
const bytes = (...records: unknown[]) =>
  [{ relay: 1, selection, count: records.length }, ...records]
    .map((r) => JSON.stringify(r) + '\n')
    .join('');
function payload(input: unknown) {
  if (typeof input !== 'string') throw Error('missing input');
  return input;
}
function stream(value: string | Buffer) {
  const buffer = Buffer.from(value);
  return Readable.from([buffer.subarray(0, 7), buffer.subarray(7)]);
}
beforeEach(() => {
  home = realpathSync(mkdtempSync('/tmp/evr-'));
  mkdirSync(join(home, '.ssh'), { mode: 0o700 });
  mkdirSync(join(home, 'Library', 'Application Support'), { recursive: true });
  sender = stage(home, process.execPath, Buffer.from('test'), config);
  recipient = join(home, '.local', 'share', 'panoptes-shared-desk', 'reader');
  mkdirSync(recipient, { recursive: true, mode: 0o700 });
  mkdirSync(join(recipient, 'inbox'));
  chmodSync(join(recipient, 'inbox'), 0o755);
  writeFileSync(join(recipient, 'targets.private'), JSON.stringify(config), { mode: 0o600 });
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

it('uses one noninteractive private transport with only the selected projections on stdin', async () => {
  write(sender, report);
  write(sender, siteData);
  writeFileSync(join(sender, 'inbox', 'other.json'), 'unselected');
  let body = '';
  const status = send(home, 'desk-host', (program, args, options) => {
    expect(program).toBe('/usr/bin/ssh');
    expect(args.slice(-2)).toEqual([
      'desk-host',
      'exec "$HOME/.local/share/panoptes-shared-desk/reader/receive"',
    ]);
    expect(args).toEqual(
      expect.arrayContaining([
        '-T',
        '-oStrictHostKeyChecking=yes',
        '-oUpdateHostKeys=no',
        '-oBatchMode=yes',
        '-oClearAllForwardings=yes',
        '-oForwardAgent=no',
        '-oForwardX11=no',
        '-oControlMaster=auto',
        '-oControlPersist=600',
        join(home, '.ssh', 'panoptes-%C'),
      ])
    );
    expect(options).toMatchObject({
      cwd: home,
      shell: false,
      timeout: 120000,
      stdio: ['pipe', 'ignore', 'ignore'],
    });
    expect(
      Object.keys(options.env ?? {}).every((k) => ['HOME', 'PATH', 'SSH_AUTH_SOCK'].includes(k))
    ).toBe(true);
    body = payload(options.input);
    expect(body).toBe(
      bytes(providerSnapshotSchema.parse(siteData), providerSnapshotSchema.parse(report))
    );
    return 0;
  });
  expect(status).toBe(0);
  await receive(home, stream(body));
  expect(JSON.parse(readFileSync(file(recipient), 'utf8'))).toEqual(report);
  expect(JSON.parse(readFileSync(file(recipient, siteData.source), 'utf8'))).toEqual(siteData);
  expect(lstatSync(file(recipient)).mode & 0o777).toBe(0o444);
  expect(readdirSync(join(recipient, 'inbox'))).toHaveLength(2);
  expect(readdirSync(recipient).sort()).toEqual(['inbox', 'targets.private']);
});

it('validates the SSH alias, refuses transport failures and skips multiplexing without a private directory', () => {
  let calls = 0;
  const fake = () => {
    calls++;
    return 0;
  };
  for (const alias of ['', '-p', 'other host', 'user@host', 'one/host', 'host\n', 'a'.repeat(64)])
    expect(() => send(home, alias, fake)).toThrow();
  expect(send(home, 'example', fake)).toBe(1);
  expect(calls).toBe(0);
  write(sender, siteData);
  chmodSync(join(home, '.ssh'), 0o755);
  for (const result of [null, 255, 2])
    expect(() =>
      send(home, 'example', (_binary, args) => {
        expect(args).toContain('-oControlMaster=no');
        expect(args).toContain('none');
        return result;
      })
    ).toThrow('private connection');
});

it('delivers provider errors and healthy results separately from connection failures', async () => {
  write(sender, siteData);
  write(sender, failure);
  let body = '';
  expect(
    send(home, 'example', (_b, _a, o) => {
      body = payload(o.input);
      return 0;
    })
  ).toBe(1);
  await receive(home, stream(body));
  expect(JSON.parse(readFileSync(file(recipient), 'utf8'))).toEqual(failure);
  expect(JSON.parse(readFileSync(file(recipient, siteData.source), 'utf8'))).toEqual(siteData);
  const inode = lstatSync(file(recipient)).ino;
  await receive(home, stream(body));
  expect(lstatSync(file(recipient)).ino).toBe(inode);
  await expect(receive(home, stream(bytes(report)))).rejects.toThrow();
  await expect(
    receive(home, stream(bytes({ ...report, observed_at: failure.observed_at })))
  ).rejects.toThrow();
  expect(lstatSync(file(recipient)).ino).toBe(inode);
  const recovered = { ...report, observed_at: at(1000) };
  await receive(home, stream(bytes(recovered)));
  expect(lstatSync(file(recipient)).ino).not.toBe(inode);
  expect(JSON.parse(readFileSync(file(recipient), 'utf8'))).toEqual(recovered);
});

it('continues sending and receiving unaffected targets when a file cannot be used', async () => {
  write(sender, report);
  const other = file(sender, siteData.source);
  for (const value of [
    bytes({ ...siteData, description: 'raw' }),
    bytes({ ...siteData, observed_at: at(-PROVIDER_FRESH_MS - 1) }),
    ' '.repeat(PROVIDER_SNAPSHOT_LIMIT + 1),
  ]) {
    writeFileSync(other, value, { mode: 0o444 });
    expect(
      send(home, 'example', (_b, _a, o) => {
        expect(o.input).toBe(bytes(providerSnapshotSchema.parse(report)));
        return 0;
      })
    ).toBe(1);
    rmSync(other);
  }
  symlinkSync(file(sender), other);
  expect(
    send(home, 'example', (_b, _a, o) => {
      expect(o.input).toBe(bytes(providerSnapshotSchema.parse(report)));
      return 0;
    })
  ).toBe(1);
  mkdirSync(file(recipient, siteData.source));
  await expect(receive(home, stream(bytes(siteData, report)))).rejects.toThrow();
  expect(JSON.parse(readFileSync(file(recipient), 'utf8'))).toEqual(report);
});

it('rejects truncation at a complete line and selection drift before touching the inbox', async () => {
  const full = bytes(siteData, report);
  const headerEnd = full.indexOf('\n') + 1;
  for (const invalid of [
    full.slice(0, full.indexOf('\n', headerEnd) + 1),
    full.slice(headerEnd),
    full.replace('"count":2', '"count":1'),
    full.replace('"relay":1', '"relay":1,"other":true'),
    full.replace(selection, '0'.repeat(64)),
    bytes(),
  ])
    await expect(receive(home, stream(invalid))).rejects.toThrow();
  const path = join(recipient, 'targets.private');
  for (const other of [
    { ...config, netlify: [] },
    { ...config, github_account_id: 16 },
    { ...config, netlify: [{ ...config.netlify[0], branch: 'other' }] },
    { ...config, dependabot: [{ ...config.dependabot[0], repository_id: 19 }] },
  ]) {
    writeFileSync(path, JSON.stringify(other));
    await expect(receive(home, stream(bytes(report)))).rejects.toThrow();
  }
  rmSync(path);
  await expect(receive(home, stream(full))).rejects.toThrow();
  expect(readdirSync(join(recipient, 'inbox'))).toEqual([]);
});

it('rechecks the selection if it changes while the transfer is in progress', async () => {
  function* transfer() {
    yield Buffer.from(bytes(siteData, report));
    writeFileSync(
      join(recipient, 'targets.private'),
      JSON.stringify({ ...config, github_account_id: 17 })
    );
  }
  await expect(receive(home, Readable.from(transfer()))).rejects.toThrow();
  expect(readdirSync(join(recipient, 'inbox'))).toEqual([]);
});

it('allows a different order of the same approved targets on each host', async () => {
  const other = { alias: 'Notes', repository: 'demo/notes', repository_id: 20 };
  const selected = { ...config, dependabot: [...config.dependabot, other] };
  writeFileSync(join(sender, 'targets.private'), JSON.stringify(selected));
  writeFileSync(
    join(recipient, 'targets.private'),
    JSON.stringify({ ...selected, dependabot: selected.dependabot.toReversed() })
  );
  write(sender, siteData);
  write(sender, report);
  write(sender, {
    ...report,
    repository: other.repository,
    source: sourceFor('dependabot', other.repository),
  });
  let body = '';
  expect(
    send(home, 'desk-host', (_program, _args, options) => {
      body = payload(options.input);
      return 0;
    })
  ).toBe(0);
  expect(await receive(home, stream(body))).toBe(0);
  expect(readdirSync(join(recipient, 'inbox'))).toHaveLength(3);
});

it('marks an intentional omission partial and keeps the last observation for that source', async () => {
  write(recipient, siteData);
  const previous = lstatSync(file(recipient, siteData.source)).ino;
  write(sender, report);
  let body = '';
  expect(
    send(home, 'desk-host', (_program, _args, options) => {
      body = payload(options.input);
      return 1;
    })
  ).toBe(1);
  expect(body).toBe(bytes(providerSnapshotSchema.parse(report)));
  expect(await receive(home, stream(body))).toBe(1);
  expect(JSON.parse(readFileSync(file(recipient), 'utf8'))).toEqual(report);
  expect(lstatSync(file(recipient, siteData.source)).ino).toBe(previous);
  write(sender, siteData);
  expect(() => send(home, 'desk-host', () => 1)).toThrow('private connection');
});

function healthy(cli: string, args: string[]) {
  if (cli === 'netlify')
    return JSON.stringify({
      id: site,
      name: 'demo-site',
      account_id: 'team',
      published_deploy: null,
      build_settings: {
        provider: 'github',
        repo_url: 'https://github.com/demo/shop',
        repo_branch: 'staging',
      },
    });
  const route = args[args.indexOf('--include') + 1];
  const body =
    route === '/user'
      ? { id: 15 }
      : route === '/repos/demo/shop'
        ? { id: 18, private: true, full_name: repository }
        : [];
  return 'HTTP/2.0 200 OK\n\n' + JSON.stringify(body);
}

it('forwards a partial cycle, respects cooldowns after restart and reports transport failure', async () => {
  let requests = 0;
  let wire = '';
  const run = (status: number) =>
    cycle(
      home,
      'desk-host',
      (_program, _args, options) => {
        wire = payload(options.input);
        return status;
      },
      (cli, args) => {
        if (cli === 'gh') {
          requests++;
          throw cliFailure('429 Retry Later\nRetry-After: 2400\nsensitive response');
        }
        return healthy(cli, args);
      }
    );
  expect(run(0)).toBe(1);
  expect(wire).not.toMatch(/sensitive response|team_sha256|github_account_id|repository_id/);
  expect(await receive(home, stream(wire))).toBe(0);
  expect(JSON.parse(readFileSync(file(recipient), 'utf8'))).toMatchObject({
    error: 'rate_limited',
  });
  expect(JSON.parse(readFileSync(file(recipient, siteData.source), 'utf8'))).toMatchObject({
    site: { id: site, published_deploy: null },
  });
  expect(run(0)).toBe(1);
  expect(requests).toBe(1);
  expect(() => run(255)).toThrow('private connection');
  expect(requests).toBe(1);
  writeFileSync(
    join(sender, 'retry.private'),
    JSON.stringify({ dependabot: { attempts: 1, until: 1 } })
  );
  expect(
    cycle(
      home,
      'desk-host',
      (_program, _args, options) => {
        wire = payload(options.input);
        return 0;
      },
      healthy
    )
  ).toBe(0);
  expect(await receive(home, stream(wire))).toBe(0);
  expect(JSON.parse(readFileSync(file(recipient), 'utf8'))).toMatchObject({ alerts: [] });
});

it('validates cycle configuration before work and forwards only files published this cycle', async () => {
  let calls = 0;
  const read = (cli: string, args: string[]) => {
    calls++;
    return healthy(cli, args);
  };
  expect(() => cycle(home, '-p', () => 0, read)).toThrow();
  const path = join(sender, 'targets.private');
  chmodSync(path, 0o644);
  expect(() => cycle(home, 'desk-host', () => 0, read)).toThrow();
  expect(calls).toBe(0);
  chmodSync(path, 0o600);
  const other = file(sender, siteData.source);
  mkdirSync(other);
  let body = '';
  expect(
    cycle(
      home,
      'desk-host',
      (_program, _args, options) => {
        body = payload(options.input);
        return 1;
      },
      read
    )
  ).toBe(1);
  expect(calls).toBe(4);
  expect(await receive(home, stream(body))).toBe(1);
  expect(readdirSync(join(recipient, 'inbox'))).toEqual([report.source + '.json']);
});

it('checks scope and observation limits again at the destination before publishing', async () => {
  const badSite = {
    ...siteData,
    site: {
      ...siteData.site,
      published_deploy: { ...siteData.site.published_deploy, context: 'production' },
    },
  };
  const invalid = [
    { ...report, repository: 'demo/different' },
    { ...report, source: sourceFor('dependabot', 'demo/different') },
    { ...report, observed_at: at(-PROVIDER_FRESH_MS - 1000) },
    { ...report, observed_at: at(120000) },
    { ...report, extra: 'unselected' },
    badSite,
    { ...failure, error: 'not_an_allowed_category' },
  ];
  for (const value of invalid) await expect(receive(home, stream(bytes(value)))).rejects.toThrow();
  const wrong = bytes(report) + JSON.stringify(siteData);
  for (const value of [
    '',
    wrong,
    bytes(report, report),
    bytes(report, siteData, report),
    ' '.repeat(PROVIDER_SNAPSHOT_LIMIT + 1) + '\n',
    Buffer.alloc(2 * PROVIDER_SNAPSHOT_LIMIT + 3),
    Buffer.from([255, 10]),
  ])
    await expect(receive(home, stream(value))).rejects.toThrow();
  expect(readdirSync(join(recipient, 'inbox'))).toEqual([]);
  write(sender, badSite);
  expect(
    send(home, 'example', () => {
      throw Error('no usable snapshots');
    })
  ).toBe(1);
});

it('keeps a later result when one provider expires in transit', async () => {
  const expired = {
    ...siteData,
    observed_at: at(-PROVIDER_FRESH_MS - 1000),
    site: { id: site, published_deploy: null },
  };
  await expect(receive(home, stream(bytes(expired, report)))).rejects.toThrow();
  expect(readdirSync(join(recipient, 'inbox'))).toEqual([report.source + '.json']);
  expect(JSON.parse(readFileSync(file(recipient), 'utf8'))).toEqual(report);
});

it('requires privately owned folders and an intact current projection', async () => {
  const valid = bytes(report);
  const configFile = join(recipient, 'targets.private');
  chmodSync(configFile, 0o644);
  await expect(receive(home, stream(valid))).rejects.toThrow();
  chmodSync(configFile, 0o600);
  chmodSync(recipient, 0o755);
  await expect(receive(home, stream(valid))).rejects.toThrow();
  chmodSync(recipient, 0o700);
  chmodSync(join(recipient, 'inbox'), 0o777);
  await expect(receive(home, stream(valid))).rejects.toThrow();
  chmodSync(join(recipient, 'inbox'), 0o755);
  symlinkSync(configFile, file(recipient));
  await expect(receive(home, stream(valid))).rejects.toThrow();
  expect(lstatSync(file(recipient)).isSymbolicLink()).toBe(true);
  chmodSync(sender, 0o755);
  expect(() => send(home, 'example', () => 0)).toThrow();
});

it('runs separate bundled reader and relay commands in direct and symlinked directories', () => {
  const outdir = join(home, 'bundle');
  buildSync({
    entryPoints: ['scripts/provider-relay.ts', 'scripts/provider-sync.ts'],
    outdir,
    bundle: true,
    platform: 'node',
    target: 'node24',
    format: 'esm',
    outExtension: { '.js': '.mjs' },
  });
  const linked = join(home, 'linked');
  symlinkSync(outdir, linked, 'dir');
  for (const location of [outdir, linked]) {
    const run = (script: string, args: string[], input = '') =>
      spawnSync(process.execPath, [join(location, script + '.mjs'), ...args], {
        cwd: home,
        env: { HOME: home },
        input,
        timeout: 10000,
        encoding: 'utf8',
      });
    const original = run('provider-sync', ['--help']);
    expect(original.status).toBe(0);
    expect(original.stdout).toContain('Mac provider reader');
    const missing = run('provider-relay', ['send', 'demo']);
    expect(missing.status).toBe(1);
    expect(missing.stderr).toContain('Mac reader');
    expect(missing.stdout).toBe('');
    const schedule = run('provider-relay', ['launch-file', 'desk-host']);
    if (process.platform === 'darwin') {
      expect(schedule.status).toBe(0);
      expect(schedule.stdout).toContain('provider-relay.mjs</string>');
      expect(schedule.stdout).toContain('<string>cycle</string>');
      expect(schedule.stdout).toContain('<string>desk-host</string>');
      expect(schedule.stderr).toBe('');
    } else expect(schedule.status).toBe(2);
    for (const args of [
      ['cycle', 'desk-host'],
      ['launch-file', '-p'],
      ['launch-file', 'desk-host', 'other'],
    ]) {
      const bad = run('provider-relay', args);
      expect(bad.status).toBe(2);
      expect(bad.stdout).toBe('');
    }
    expect(run('provider-relay', ['receive'], bytes(report)).status).toBe(1);
    const result = run('provider-relay', ['receive'], bytes(siteData, report));
    expect(result.status).toBe(0);
    expect(result.stdout + result.stderr).toBe('');
    expect(JSON.parse(readFileSync(file(recipient), 'utf8'))).toEqual(report);
    const invalid = run(
      'provider-relay',
      ['receive'],
      bytes({ ...report, unknown: 'not for output' })
    );
    expect(invalid.status).toBe(2);
    expect(invalid.stdout + invalid.stderr).not.toContain('not for output');
    expect(invalid.stderr).toContain('private connection');
    expect(run('provider-relay', ['receive', 'extra']).status).toBe(2);
  }
});
