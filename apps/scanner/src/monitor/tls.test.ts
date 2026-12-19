// The collector checks the database certificate. A certificate authority and a leaf for
// `localhost` are made with openssl at test time, and a stand-in Postgres server answers the
// SSLRequest, completes the TLS handshake with the leaf and then refuses every login (28P01): a
// refused login proves the handshake was trusted. Trusted: the login is reached (auth_failed);
// another authority: refused as certificate_untrusted; the right authority under a host name the
// certificate does not carry: refused as certificate_wrong_host.

import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_CA_FILE, type SourceConnection, readMonitorSettings } from './settings.js';
import { SourceError, openSource } from './source.js';

const run = promisify(execFile);

interface Pki {
  ca: string;
  otherCa: string;
  key: string;
  cert: string;
}

async function makePki(): Promise<Pki> {
  const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-tls-'));
  const file = (name: string): string => path.join(dir, name);
  const openssl = (args: string[]) => run('openssl', args, { env: { PATH: process.env.PATH } });
  try {
    for (const name of ['ca', 'other']) {
      await openssl([
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-days',
        '2',
        '-keyout',
        file(`${name}.key`),
        '-out',
        file(`${name}.pem`),
        '-subj',
        `/CN=panoptes test ${name}`,
        '-addext',
        'basicConstraints=critical,CA:TRUE',
        '-addext',
        'keyUsage=critical,keyCertSign,cRLSign',
      ]);
    }
    await openssl([
      'req',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      file('leaf.key'),
      '-out',
      file('leaf.csr'),
      '-subj',
      '/CN=localhost',
    ]);
    await writeFile(file('leaf.ext'), 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n');
    await openssl([
      'x509',
      '-req',
      '-in',
      file('leaf.csr'),
      '-CA',
      file('ca.pem'),
      '-CAkey',
      file('ca.key'),
      '-CAcreateserial',
      '-out',
      file('leaf.pem'),
      '-days',
      '2',
      '-extfile',
      file('leaf.ext'),
    ]);
    return {
      ca: await readFile(file('ca.pem'), 'utf8'),
      otherCa: await readFile(file('other.pem'), 'utf8'),
      key: await readFile(file('leaf.key'), 'utf8'),
      cert: await readFile(file('leaf.pem'), 'utf8'),
    };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** An ErrorResponse: FATAL, 28P01. */
function loginRefused(): Buffer {
  const fields = Buffer.from('SFATAL\0C28P01\0Mlogin refused\0\0');
  const head = Buffer.alloc(5);
  head.write('E', 0);
  head.writeInt32BE(fields.length + 4, 1);
  return Buffer.concat([head, fields]);
}

let pki: Pki;
let server: net.Server;
let port = 0;
const sockets = new Set<net.Socket>();

beforeAll(async () => {
  pki = await makePki();
  server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => undefined);
    socket.once('data', () => {
      // The SSLRequest: yes, then TLS with the leaf, then a refused login.
      socket.write('S');
      const secure = new tls.TLSSocket(socket, { isServer: true, key: pki.key, cert: pki.cert });
      secure.on('error', () => undefined);
      secure.once('data', () => secure.end(loginRefused()));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const address = server.address();
  port = typeof address === 'object' && address !== null ? address.port : 0;
}, 60_000);

afterAll(async () => {
  for (const socket of sockets) socket.destroy();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

const connection = (host: string, ca: string): SourceConnection => ({
  host,
  port,
  database: 'postgres',
  username: 'monitor',
  password: 'not-a-real-one',
  ssl: 'verify-full',
  ca,
});

async function classOf(work: Promise<unknown>): Promise<string> {
  try {
    await work;
    return 'connected';
  } catch (error) {
    return error instanceof SourceError ? error.errorClass : 'other';
  }
}

describe('the collector checks the database certificate', () => {
  it('connects through a certificate its authority signed for the host', async () => {
    expect(
      await classOf(openSource(connection('localhost', pki.ca), { connectTimeoutSeconds: 5 }))
    ).toBe('auth_failed');
  });

  it('refuses a certificate no trusted authority signed', async () => {
    expect(
      await classOf(openSource(connection('localhost', pki.otherCa), { connectTimeoutSeconds: 5 }))
    ).toBe('certificate_untrusted');
  });

  it('refuses a certificate that does not name the host', async () => {
    expect(
      await classOf(openSource(connection('127.0.0.1', pki.ca), { connectTimeoutSeconds: 5 }))
    ).toBe('certificate_wrong_host');
  });

  it('verifies by default against the shipped authority, and refuses when it cannot be read', () => {
    const url = 'postgresql://monitor:x@db.abcdefghijklmnop.supabase.co:5432/postgres';
    const read = (file: string): string | undefined =>
      file === DEFAULT_CA_FILE ? pki.ca : undefined;
    expect(readMonitorSettings({ PANOPTES_MONITOR_DATABASE_URL: url }, read)).toMatchObject({
      connection: { ssl: 'verify-full', ca: pki.ca },
    });
    expect(
      readMonitorSettings(
        { PANOPTES_MONITOR_DATABASE_URL: url, PANOPTES_MONITOR_CA_FILE: '/nowhere.crt' },
        read
      )
    ).toEqual({ configured: true, label: null, source: 'monitor', error: 'ca_missing' });
    expect(
      readMonitorSettings(
        { PANOPTES_MONITOR_DATABASE_URL: url, PANOPTES_MONITOR_CA_FILE: 'system' },
        read
      )
    ).toMatchObject({ connection: { ssl: 'verify-full', ca: null } });
    expect(
      readMonitorSettings({ PANOPTES_MONITOR_DATABASE_URL: `${url}?sslmode=require` }, read)
    ).toMatchObject({ connection: { ssl: 'require', ca: null } });
  });
});
