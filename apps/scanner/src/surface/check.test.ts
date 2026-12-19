// The surface.check job end to end, against a real database as the runtime role, with a local
// stand-in website (an https server with a certificate made for the test and a plain-http server on
// 127.0.0.1) and a stand-in resolver. Never the real site.

import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  type Actor,
  SURFACE_CHECK,
  fileFinding,
  invoke,
  launchScans,
} from '@panoptes/capabilities';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { type LogLine, runLoop } from '../loop.js';
import {
  type Resolver,
  SURFACE_USER_AGENT,
  isPrivateAddress,
  readMailRecords,
  surfaceCheck,
} from './check.js';

const run = promisify(execFile);
const NAME = 'site.panoptes-test.com';
const BODY_MARKER = 'BODY-MARKER-7f3a9c';

interface Seen {
  host: string | undefined;
  agent: string | undefined;
  path: string | undefined;
}

type Answer = (host: string) => { status: number; headers: Record<string, string> };

function dnsError(code: string): Error {
  return Object.assign(new Error(code), { code });
}

async function drain(db: Sql, handler: ReturnType<typeof surfaceCheck>): Promise<void> {
  const controller = new AbortController();
  const logs: LogLine[] = [];
  const loop = runLoop({
    db,
    worker: 'test-worker',
    pollMs: 20,
    signal: controller.signal,
    handlers: new Map([[SURFACE_CHECK, handler]]),
    log: (line) => logs.push(line),
  });
  const deadline = Date.now() + 30_000;
  for (;;) {
    const live = await db`
      select count(*)::int as n from scan_jobs
      where kind = ${SURFACE_CHECK} and state in ('queued', 'claimed')`;
    if (z.object({ n: z.number() }).parse(live[0]).n === 0) break;
    if (Date.now() > deadline) {
      const jobs =
        await db`select state, attempts, error from scan_jobs where kind = ${SURFACE_CHECK}`;
      controller.abort('SIGTERM');
      await loop;
      throw new Error(
        `the check did not finish in 30 s: ${JSON.stringify(jobs)} ${JSON.stringify(logs.slice(-5))}`
      );
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  controller.abort('SIGTERM');
  await loop;
  expect(
    await db`select error from scan_jobs where kind = ${SURFACE_CHECK} and state = 'failed'`
  ).toEqual([]);
}

const openSchema = z.object({ rule_id: z.string(), status: z.string() });

async function statuses(db: Sql): Promise<Record<string, string>> {
  const rows = (
    await db`
      select f.rule_id, f.status from findings f join assets a on a.id = f.asset_id
      where a.key = ${`domain:${NAME}`} order by f.rule_id`
  ).map((row) => openSchema.parse(row));
  return Object.fromEntries(rows.map((row) => [row.rule_id, row.status]));
}

async function checkState(db: Sql): Promise<Record<string, unknown>> {
  return z
    .object({ check_state: z.record(z.string(), z.unknown()) })
    .parse((await db`select check_state from domains where name = ${NAME}`)[0]).check_state;
}

describe('private addresses', () => {
  it('names loopback, private, link-local and mapped addresses', () => {
    for (const address of [
      '127.0.0.1',
      '10.1.2.3',
      '172.20.0.5',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.1',
      '0.0.0.0',
      '::1',
      '::',
      'fd00::1',
      'fe80::1',
      '::ffff:10.0.0.1',
      '::ffff:7f00:1',
      '::ffff:a9fe:a9fe',
    ]) {
      expect({ address, private: isPrivateAddress(address) }).toEqual({ address, private: true });
    }
    for (const address of ['93.184.216.34', '1.1.1.1', '2606:4700:4700::1111']) {
      expect({ address, private: isPrivateAddress(address) }).toEqual({ address, private: false });
    }
  });
});

describe('the mail and CAA records, read where they apply', () => {
  const records = (
    txt: Record<string, string[][]>,
    caa: Record<string, unknown[]>,
    mx: Record<string, unknown[]>
  ): Resolver => ({
    lookup: () => Promise.reject(dnsError('ENOTFOUND')),
    resolveTxt: (host) => {
      const found = txt[host];
      return found === undefined ? Promise.reject(dnsError('ENODATA')) : Promise.resolve(found);
    },
    resolveCaa: (host) => {
      const found = caa[host];
      return found === undefined ? Promise.reject(dnsError('ENODATA')) : Promise.resolve(found);
    },
    resolveMx: (host) => {
      const found = mx[host];
      return found === undefined ? Promise.reject(dnsError('ENODATA')) : Promise.resolve(found);
    },
  });

  it('places a watched subdomain under the watched name that is its suffix', async () => {
    const watched = ['example.org', 'hub.example.org', 'other.net'];
    const resolver = records(
      { '_dmarc.example.org': [['v=DMARC1; p=none']] },
      { 'example.org': [{ critical: 0, issue: 'letsencrypt.org' }] },
      {}
    );
    expect(await readMailRecords(resolver, 'hub.example.org', watched)).toEqual({
      top: 'example.org',
      dmarc: [],
      dmarcOwn: false,
      spf: [],
      mx: 0,
      caa: 1,
      caaAt: 'example.org',
    });
    expect(await readMailRecords(resolver, 'example.org', watched)).toEqual({
      dmarc: ['v=DMARC1; p=none'],
      spf: [],
      caa: 1,
    });
    const own = records({ '_dmarc.hub.example.org': [['v=DMARC1; p=reject']] }, {}, {});
    expect(await readMailRecords(own, 'hub.example.org', watched)).toMatchObject({
      dmarc: ['v=DMARC1; p=reject'],
      dmarcOwn: true,
      caa: 0,
    });
  });

  it('reads CAA as unread when a lookup up the tree fails', async () => {
    const failing: Resolver = {
      ...records({}, {}, {}),
      resolveCaa: (host) =>
        host === 'example.org'
          ? Promise.reject(dnsError('ESERVFAIL'))
          : Promise.reject(dnsError('ENODATA')),
    };
    expect((await readMailRecords(failing, 'hub.example.org', ['hub.example.org'])).caa).toBe(null);
  });
});

describe('surface.check, end to end against a stand-in site', () => {
  it('reads headers, certificate and DNS, files and closes findings, and stays on the site', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-surface-'));
    const seen: Seen[] = [];
    let answer: Answer = () => ({ status: 200, headers: {} });
    let plain: () => { status: number; headers: Record<string, string> } = () => ({
      status: 200,
      headers: {},
    });
    const servers: (http.Server | https.Server)[] = [];
    try {
      await run(
        'openssl',
        [
          'req',
          '-x509',
          '-newkey',
          'rsa:2048',
          '-nodes',
          '-keyout',
          path.join(base, 'key.pem'),
          '-out',
          path.join(base, 'cert.pem'),
          '-days',
          '10',
          '-subj',
          `/CN=${NAME}`,
          '-addext',
          `subjectAltName=DNS:${NAME},DNS:www.${NAME}`,
        ],
        { env: { PATH: process.env.PATH } }
      );
      const cert = await readFile(path.join(base, 'cert.pem'), 'utf8');
      const key = await readFile(path.join(base, 'key.pem'), 'utf8');
      const secure = https.createServer({ cert, key }, (req, res) => {
        seen.push({ host: req.headers.host, agent: req.headers['user-agent'], path: req.url });
        const reply = answer(req.headers.host ?? '');
        res.writeHead(reply.status, reply.headers);
        res.end(`<html>${BODY_MARKER}${'x'.repeat(200_000)}</html>`);
      });
      const insecure = http.createServer((_req, res) => {
        const reply = plain();
        res.writeHead(reply.status, reply.headers);
        res.end(BODY_MARKER);
      });
      servers.push(secure, insecure);
      await new Promise<void>((resolve) => secure.listen(0, '127.0.0.1', resolve));
      await new Promise<void>((resolve) => insecure.listen(0, '127.0.0.1', resolve));
      const ports = {
        https: (secure.address() as AddressInfo).port,
        http: (insecure.address() as AddressInfo).port,
      };

      let txt: Record<string, string[][] | Error> = {};
      let caa: unknown[] | Error = dnsError('ENODATA');
      const resolver: Resolver = {
        lookup: (host) =>
          host === NAME || host === `www.${NAME}`
            ? Promise.resolve([{ address: '127.0.0.1', family: 4 }])
            : Promise.reject(dnsError('ENOTFOUND')),
        resolveTxt: (host) => {
          const found = txt[host];
          if (found === undefined) return Promise.reject(dnsError('ENODATA'));
          return found instanceof Error ? Promise.reject(found) : Promise.resolve(found);
        },
        resolveCaa: () => (caa instanceof Error ? Promise.reject(caa) : Promise.resolve(caa)),
        resolveMx: () => Promise.reject(dnsError('ENODATA')),
      };
      const config = {
        resolver,
        ports,
        ca: [cert],
        allowPrivateAddresses: true,
        timeoutMs: 5_000,
      };

      await withRuntimeTestDb(async (db, owner) => {
        const [account] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'operator@example.test', 'Operator') returning id`;
        const admin: Actor = { kind: 'account', id: account!.id, scopes: ['admin'] };
        const adminCtx = { db, actor: admin, now: () => new Date() };
        const queueCall = () => ({ db, actor: { kind: 'system' as const }, now: new Date() });

        // A site with most things missing, and plain http served as is.
        answer = () => ({
          status: 200,
          headers: {
            'content-type': 'text/html',
            'content-security-policy-report-only': "default-src 'self'",
          },
        });
        txt = { [`_dmarc.${NAME}`]: [['v=DMARC1; ', 'p=none']] };
        await invoke(adminCtx, 'domains.add', { name: NAME });
        // A finding stored before p=none had an id of its own, under the missing-record id.
        await owner.begin(async (tx) => {
          await tx`
            insert into assets (kind, key, name, first_seen_at, last_seen_at)
            values ('domain', ${`domain:${NAME}`}, ${NAME}, now(), now())`;
          await fileFinding(tx, new Date(), {
            source: 'posture',
            rule_id: 'surface:dmarc-missing',
            asset_key: `domain:${NAME}`,
            title: `${NAME}'s DMARC policy is p=none`,
            severity: 'medium',
            anchor: NAME,
            location: { domain: NAME },
            evidence: { check: 'surface:dmarc-missing', present: true, policy: 'none' },
          });
        });
        await drain(db, surfaceCheck(config));
        expect(await statuses(db)).toEqual({
          'surface:caa-missing': 'open',
          'surface:cert-expiring': 'open',
          'surface:csp-missing': 'open',
          'surface:dmarc-missing': 'fixed',
          'surface:dmarc-p-none': 'open',
          'surface:hsts-missing': 'open',
          'surface:http-not-redirected': 'open',
          'surface:nosniff-missing': 'open',
          'surface:spf-missing': 'open',
        });
        const notes = await db<{ body: string }[]>`
          select c.body from finding_comments c join findings f on f.id = c.finding_id
          where f.rule_id = 'surface:dmarc-missing'`;
        expect(notes.map((note) => note.body)).toEqual([
          expect.stringContaining('surface:dmarc-p-none'),
        ]);
        expect(seen).toEqual([{ host: NAME, agent: SURFACE_USER_AGENT, path: '/' }]);
        expect(SURFACE_USER_AGENT).not.toMatch(/@/);
        const state = await checkState(db);
        expect(state).toMatchObject({
          not_read: null,
          status: 200,
          csp: null,
          csp_report_only: "default-src 'self'",
        });
        expect(state.header_names).toEqual(
          expect.arrayContaining(['content-security-policy-report-only', 'content-type'])
        );

        // Fixed: the name redirects to www on the same site, which sends every header; plain http
        // redirects; DNS has every record. The certificate still ends within 21 days.
        seen.length = 0;
        answer = (host) =>
          host === NAME
            ? { status: 301, headers: { location: `https://www.${NAME}/` } }
            : {
                status: 200,
                headers: {
                  'strict-transport-security': 'max-age=63072000',
                  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
                  'x-content-type-options': 'nosniff',
                },
              };
        plain = () => ({ status: 301, headers: { location: `https://${NAME}/` } });
        txt = {
          [`_dmarc.${NAME}`]: [['v=DMARC1; p=reject']],
          [NAME]: [['v=spf1 -all']],
        };
        caa = [{ critical: 0, issue: 'letsencrypt.org' }];
        await launchScans(queueCall(), { kind: 'surface', domain: NAME });
        await drain(db, surfaceCheck(config));
        expect(seen.map((one) => one.host)).toEqual([NAME, `www.${NAME}`]);
        expect(await statuses(db)).toEqual({
          'surface:caa-missing': 'fixed',
          'surface:cert-expiring': 'open',
          'surface:csp-missing': 'fixed',
          'surface:dmarc-missing': 'fixed',
          'surface:dmarc-p-none': 'fixed',
          'surface:hsts-missing': 'fixed',
          'surface:http-not-redirected': 'fixed',
          'surface:nosniff-missing': 'fixed',
          'surface:spf-missing': 'fixed',
        });

        // A redirect to another site or another port is not followed.
        seen.length = 0;
        answer = () => ({ status: 302, headers: { location: 'https://other.example.net/' } });
        txt = {};
        caa = dnsError('ESERVFAIL');
        await launchScans(queueCall(), { kind: 'surface', domain: NAME });
        await drain(db, surfaceCheck(config));
        expect(seen.map((one) => one.host)).toEqual([NAME]);
        expect((await checkState(db)).not_read).toBe('redirected to another site');
        expect(await statuses(db)).toMatchObject({
          'surface:cert-expiring': 'open',
          'surface:hsts-missing': 'fixed',
          'surface:dmarc-missing': 'open',
          'surface:spf-missing': 'open',
          'surface:caa-missing': 'fixed',
        });

        // Redirect to another port on the same site is refused.
        seen.length = 0;
        answer = () => ({ status: 302, headers: { location: `https://www.${NAME}:8443/` } });
        await launchScans(queueCall(), { kind: 'surface', domain: NAME });
        await drain(db, surfaceCheck(config));
        expect(seen.map((one) => one.host)).toEqual([NAME]);
        expect((await checkState(db)).not_read).toBe('redirected to another port');

        // Without the test's authority the stand-in's certificate is refused.
        await launchScans(queueCall(), { kind: 'surface', domain: NAME });
        await drain(db, surfaceCheck({ ...config, ca: [] }));
        expect((await checkState(db)).not_read).toBe('the certificate was refused');
        expect(await statuses(db)).toMatchObject({
          'surface:cert-invalid': 'open',
          'surface:hsts-missing': 'fixed',
        });
        const invalid = z
          .object({ evidence: z.object({ error: z.string() }) })
          .parse(
            (await db`select evidence from findings where rule_id = 'surface:cert-invalid'`)[0]
          );
        expect(invalid.evidence.error).toMatch(/SELF_SIGNED/);

        // A name on a private address is not connected to unless allowed.
        seen.length = 0;
        await launchScans(queueCall(), { kind: 'surface', domain: NAME });
        await drain(db, surfaceCheck({ ...config, allowPrivateAddresses: false }));
        expect(seen).toEqual([]);
        expect((await checkState(db)).not_read).toBe('the name resolves to a private address');

        // A same-site redirect whose target resolves to a private address is refused before connect.
        const contacted: string[] = [];
        await launchScans(queueCall(), { kind: 'surface', domain: NAME });
        await drain(
          db,
          surfaceCheck({
            allowPrivateAddresses: false,
            resolver: {
              lookup: (host) =>
                host === NAME
                  ? Promise.resolve([{ address: '93.184.216.34', family: 4 }])
                  : Promise.resolve([{ address: '169.254.169.254', family: 4 }]),
              resolveTxt: () => Promise.reject(dnsError('ENODATA')),
              resolveCaa: () => Promise.reject(dnsError('ENODATA')),
              resolveMx: () => Promise.reject(dnsError('ENODATA')),
            },
            request: (options) => {
              contacted.push(
                `${options.secure ? 'https' : 'http'}://${options.host}@${options.address}`
              );
              return Promise.resolve({
                status: 301,
                headers: { location: `https://www.${NAME}/` },
                location: `https://www.${NAME}/`,
                certNotAfter: new Date(Date.now() + 90 * 86_400_000),
              });
            },
          })
        );
        expect(contacted).toEqual([
          `http://${NAME}@93.184.216.34`,
          `https://${NAME}@93.184.216.34`,
        ]);
        expect((await checkState(db)).not_read).toBe('the name resolves to a private address');

        // No body text anywhere in the database.
        const tables = await owner<{ name: string }[]>`
          select table_name as name from information_schema.tables
          where table_schema = 'public' and table_type = 'BASE TABLE'`;
        for (const { name } of tables) {
          const hits = await owner<{ n: number }[]>`
            select count(*)::int as n from ${owner(name)} t where strpos(t::text, ${BODY_MARKER}) > 0`;
          expect({ table: name, hits: hits[0]?.n }).toEqual({ table: name, hits: 0 });
        }
      });
    } finally {
      for (const server of servers) {
        server.closeAllConnections();
        await new Promise((resolve) => server.close(resolve));
      }
      await rm(base, { recursive: true, force: true });
    }
  }, 60_000);

  it('preserves TLS cert expiry on Cloudflare Access 302 redirects and rethrows abort cleanly', () =>
    withRuntimeTestDb(async (db, owner) => {
      const [account] = await owner<{ id: string }[]>`
        insert into accounts (role, email, display_name)
        values ('admin', 'operator2@example.test', 'Operator 2') returning id`;
      const admin: Actor = { kind: 'account', id: account!.id, scopes: ['admin'] };
      const adminCtx = { db, actor: admin, now: () => new Date() };
      await invoke(adminCtx, 'domains.add', { name: NAME });

      const now = new Date('2026-12-10T12:00:00.000Z');
      const expiringSoon = new Date(now.getTime() + 5 * 86_400_000);
      const handler = surfaceCheck({
        allowPrivateAddresses: false,
        now: () => now,
        resolver: {
          lookup: () =>
            Promise.resolve([
              { address: '2606:4700:4700::1111', family: 6 },
              { address: '93.184.216.34', family: 4 },
            ]),
          resolveTxt: () => Promise.reject(dnsError('ENODATA')),
          resolveCaa: () => Promise.resolve([{ critical: 0, issue: 'letsencrypt.org' }]),
          resolveMx: () => Promise.reject(dnsError('ENODATA')),
        },
        request: (opts) => {
          expect(opts.addresses).toEqual([
            { address: '2606:4700:4700::1111', family: 6 },
            { address: '93.184.216.34', family: 4 },
          ]);
          return Promise.resolve({
            status: 302,
            headers: {
              location: 'https://team.cloudflareaccess.com/cdn-cgi/access/login/ops',
            },
            location: 'https://team.cloudflareaccess.com/cdn-cgi/access/login/ops',
            certNotAfter: opts.secure ? expiringSoon : null,
          });
        },
      });
      await drain(db, handler);
      const st = await statuses(db);
      expect(st['surface:cert-expiring']).toBe('open');
      expect(st['surface:csp-missing']).toBeUndefined();
      expect(st['surface:hsts-missing']).toBeUndefined();
      const cs = await checkState(db);
      expect(cs.not_read).toBe('redirected to another site');
      expect(cs.cert_not_after).toBe(expiringSoon.toISOString());

      // Aborting during HTTPS request rethrows instead of writing not_read.
      const abort = new AbortController();
      const abortHandler = surfaceCheck({
        allowPrivateAddresses: false,
        resolver: {
          lookup: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
          resolveTxt: () => Promise.reject(new Error('should not run DNS after abort')),
          resolveCaa: () => Promise.reject(new Error('should not run DNS after abort')),
          resolveMx: () => Promise.reject(new Error('should not run DNS after abort')),
        },
        request: (opts) => {
          if (opts.secure) {
            abort.abort(new Error('cancelled'));
            return Promise.reject(new Error('aborted'));
          }
          return Promise.resolve({ status: 301, headers: {}, location: null, certNotAfter: null });
        },
      });
      const fakeJob = {
        id: '00000000-0000-4000-8000-000000000001',
        kind: 'surface.check',
        payload: { text: JSON.stringify({ domain: NAME }) },
      };
      await expect(
        abortHandler(fakeJob as never, {
          db,
          heartbeat: () => Promise.resolve(),
          signal: abort.signal,
        })
      ).rejects.toThrow(/aborted|cancelled/);
    }));
});
