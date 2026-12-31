import { randomBytes } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import type { RequestOptions } from 'node:https';
import { type AddressInfo, type Server, createServer } from 'node:net';
import { type TlsOptions, createServer as createTlsServer } from 'node:tls';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { neverSent, pinnedSinkPost } from './ssrf.js';

// The transport only dials port 443. These tests send it to a local server instead, with a shared
// key where the handshake has to succeed, so no certificate is needed.
const local = vi.hoisted((): { port: number; options: object } => ({ port: 0, options: {} }));
vi.mock('node:https', async (original) => {
  const actual = await original<typeof import('node:https')>();
  return {
    ...actual,
    request: (options: RequestOptions, callback: (response: IncomingMessage) => void) =>
      actual.request({ ...options, port: local.port, ...local.options }, callback),
  };
});

const servers: Server[] = [];
async function listen(server: Server): Promise<void> {
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  local.port = (server.address() as AddressInfo).port;
}
afterEach(async () => {
  local.options = {};
  for (const server of servers.splice(0)) {
    await new Promise((resolve) => server.close(resolve));
  }
});

const post = (timeoutMs = 5_000) =>
  pinnedSinkPost(
    {
      url: new URL('https://acme-cloud.atlassian.net/rest/api/3/issue'),
      hostname: 'acme-cloud.atlassian.net',
      addresses: [{ address: '127.0.0.1', family: 4 }],
    },
    { headers: {}, body: '{}', timeoutMs }
  ).then(
    () => null,
    (error: unknown) => error
  );

describe('telling a request that was never sent from a lost answer', () => {
  it('knows a refused connection', async () => {
    const server = createServer();
    await listen(server);
    await new Promise((resolve) => servers.pop()!.close(resolve));
    const error = await post();
    expect(neverSent(error)).toBe(true);
    expect((error as Error).cause).toMatchObject({ code: 'ECONNREFUSED' });
  });

  it('knows a connection that closes during the handshake', async () => {
    await listen(createServer((socket) => socket.once('data', () => socket.destroy())));
    expect(neverSent(await post())).toBe(true);
  });

  it('knows a handshake that never gets an answer', async () => {
    await listen(createServer((socket) => socket.on('error', () => undefined).resume()));
    expect(neverSent(await post(200))).toBe(true);
  });

  it.each([
    ['closes', 5_000],
    ['stays silent', 300],
  ])('counts a server that got the request and %s as a lost answer', async (behavior, timeout) => {
    const psk = randomBytes(32);
    const shared: TlsOptions = { ciphers: 'PSK-AES128-GCM-SHA256', maxVersion: 'TLSv1.2' };
    local.options = {
      ...shared,
      pskCallback: () => ({ psk, identity: 'panoptes' }),
      checkServerIdentity: () => undefined,
    };
    let received = '';
    await listen(
      createTlsServer({ ...shared, pskCallback: () => psk }, (socket) => {
        socket.on('error', () => undefined);
        socket.on('data', (chunk: Buffer) => {
          received += chunk.toString();
          if (behavior === 'closes') socket.destroy();
        });
      })
    );
    const error = await post(timeout);
    expect(error).toBeInstanceOf(Error);
    expect(received).toContain('POST /rest/api/3/issue');
    expect(neverSent(error)).toBe(false);
  });
});
