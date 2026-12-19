import { once } from 'node:events';
import { mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { expect, it, onTestFinished, vi } from 'vitest';
import { devicePath, pairComputer } from './pair-computer.js';

const ordinary = { ok: true, migrations: ['initial'] };
const healthy = { ...ordinary, client_for: 'https://desk.example.test' };
const connected = { result: { available: false, revision: 1, reserve_percent: 25 } };
type Reply = 'drop' | 'drop-body' | 'stall' | 'malformed' | number | object;

// Use real sockets for dropped connections and a single-use loopback callback.
// Record only request types. Never retain the pairing address or credential.
async function desk(replies: Reply[], health: Reply = healthy, local = false) {
  const dir = await mkdtemp(join(tmpdir(), 'pair-test-'));
  const requests: string[] = [];
  const pending = Promise.withResolvers<void>();
  const server = createServer((req, res) => {
    let reply: Reply;
    if (req.method === 'GET' && req.url === '/healthz' && !req.headers.authorization) {
      requests.push('health');
      reply = health;
    } else if (
      req.method === 'POST' &&
      req.url === '/api/v1/capabilities/investigator.sync' &&
      req.headers.authorization
    ) {
      requests.push('sync');
      reply = replies.shift() ?? 400;
    } else {
      requests.push('unexpected');
      reply = 400;
    }
    req.resume();
    if (reply === 'drop') return res.destroy();
    if (reply === 'stall') {
      pending.resolve();
      return;
    }
    res.writeHead(typeof reply === 'number' ? reply : 200, {
      'content-type': 'application/json',
      ...(reply === 302 ? { location: '/unexpected' } : {}),
    });
    if (reply === 'drop-body') {
      res.write('{"result":');
      setTimeout(() => res.destroy(), 15);
      return;
    }
    res.end(reply === 'malformed' ? '{' : JSON.stringify(reply));
  });
  const log = vi.spyOn(console, 'log').mockImplementation(() => {});
  onTestFinished(async () => {
    log.mockRestore();
    server.close();
    server.closeAllConnections();
    await rm(dir, { recursive: true, force: true });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Missing test port');
  const api = 'http://127.0.0.1:' + addr.port;
  const target = local ? api : { api, browser: 'https://desk.example.test' };
  const file = devicePath(target, dir);
  await writeFile(file, 'previous', { mode: 0o600 });
  const launch = async (address: string) => {
    requests.push('browser');
    const [fingerprint, , port] = new URL(address).hash.slice('#connect='.length).split('.');
    const res = await fetch('http://127.0.0.1:' + port + '/connected/' + fingerprint, {
      redirect: 'manual',
      signal: AbortSignal.timeout(3000),
    });
    await res.body?.cancel();
  };
  return {
    requests,
    pending: pending.promise,
    pair: (signal = AbortSignal.timeout(6000)) => pairComputer(target, signal, launch, dir),
    verify: async (changed: boolean) => {
      expect(await readdir(dir)).toEqual([basename(file)]);
      expect((await readFile(file, 'utf8')) !== 'previous').toBe(changed);
      expect((await stat(file)).mode & 0o777).toBe(0o600);
    },
  };
}

it.each([
  'drop',
  302,
  503,
  'malformed',
  ordinary,
  { ...healthy, client_for: 'https://other.example.test' },
  { ...healthy, ok: false },
  { ...healthy, migrations: [] },
  { ...healthy, migrations: [1] },
] as const)('requires a working private desk before launching the browser (%#)', async (health) => {
  const client = await desk([connected], health);
  await expect(client.pair()).rejects.toThrow();
  expect(client.requests).toEqual(['health']);
  await client.verify(false);
});

it('recovers from a dropped connection and a temporary outage without another confirmation', async () => {
  const client = await desk(['drop', 503, connected]);
  await client.pair();
  expect(client.requests).toEqual(['health', 'browser', 'sync', 'sync', 'sync']);
  await client.verify(true);
});

it('recovers when the sync response stream is interrupted', async () => {
  const client = await desk(['drop-body', connected]);
  await client.pair();
  expect(client.requests).toEqual(['health', 'browser', 'sync', 'sync']);
  await client.verify(true);
});

it.each([
  302,
  401,
  403,
  429,
  'malformed',
  { ok: true },
  { result: { ...connected.result, available: 'yes' } },
  { result: { ...connected.result, revision: 0 } },
  { result: { ...connected.result, reserve_percent: 96 } },
] as const)('rejects a refused or invalid sync without replay (%#)', async (reply) => {
  const client = await desk([reply, connected]);
  await expect(client.pair()).rejects.toThrow();
  expect(client.requests).toEqual(['health', 'browser', 'sync']);
  await client.verify(false);
});

it('stops after three failed sync attempts', async () => {
  const client = await desk([503, 503, 503, connected]);
  await expect(client.pair()).rejects.toThrow();
  expect(client.requests).toEqual(['health', 'browser', 'sync', 'sync', 'sync']);
  await client.verify(false);
});

it('cancels a stalled sync immediately without installing the pending grant', async () => {
  const client = await desk(['stall', connected]);
  const stop = new AbortController();
  const pairing = client.pair(stop.signal);
  await client.pending;
  stop.abort();
  await expect(pairing).rejects.toThrow();
  expect(client.requests).toEqual(['health', 'browser', 'sync']);
  await client.verify(false);
});

it('keeps the single-address workflow without a private preflight', async () => {
  const client = await desk([connected], 404, true);
  await client.pair();
  expect(client.requests).toEqual(['browser', 'sync']);
  await client.verify(true);
});

it('keeps a local grant when the single-address service sends a malformed reply', async () => {
  const client = await desk(['malformed', connected], 404, true);
  await expect(client.pair()).rejects.toThrow('Invalid pairing reply');
  expect(client.requests).toEqual(['browser', 'sync']);
  await client.verify(false);
});
