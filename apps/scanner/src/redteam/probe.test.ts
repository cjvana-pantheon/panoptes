import { describe, expect, it } from 'vitest';
import http from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sealOpaqueSecret } from '@panoptes/models';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import type { Job } from '@panoptes/core';
import { redteamProbe, redteamProbeInternals } from './probe.js';
import type { JobContext } from '../loop.js';

const NOW = new Date('2026-12-05T12:00:00.000Z');

async function seed(owner: Sql): Promise<string> {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic probe', 'Example', 'gray_box', 'example.test') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, rate_limit, write_acknowledged,
       execution_mode, auto_advance)
    values (${engagement!.id}, 'Probe workflow', 'internal', 'local', null, 100, true, 'scans', false)
    returning id`;
  await owner`insert into redteam_scope_rules (workflow_id, pattern) values (${workflow!.id}, 'example.test')`;
  const [allowed] = await owner<{ id: string }[]>`
    insert into redteam_surfaces (workflow_id, dedupe_key, kind, location, reach, source)
    values (${workflow!.id}, 'allowed-service', 'service', 'https://example.test', 'unknown', 'test') returning id`;
  const [outside] = await owner<{ id: string }[]>`
    insert into redteam_surfaces (workflow_id, dedupe_key, kind, location, reach, source)
    values (${workflow!.id}, 'outside-service', 'service', 'https://other.test', 'unknown', 'test') returning id`;
  await owner`
    insert into redteam_checks
      (workflow_id, surface_id, check_class, risk_score, priority, rationale, required_principals, auto_probe)
    values
      (${workflow!.id}, ${allowed!.id}, 'transport', 90, 'critical', 'TLS probe', 'none', 'tls'),
      (${workflow!.id}, ${outside!.id}, 'exposure', 80, 'high', 'Exposure probe', 'none', 'http')`;
  return workflow!.id;
}

async function oneRoute(
  owner: Sql,
  workflowId: string,
  options: {
    method?: 'GET' | 'HEAD' | null;
    classes?: string[];
    rate?: number;
    execution?: 'scans' | 'agents';
  } = {}
): Promise<void> {
  await owner`delete from redteam_checks where workflow_id = ${workflowId}`;
  await owner`delete from redteam_surfaces where workflow_id = ${workflowId}`;
  await owner`
    update redteam_workflows set rate_limit = ${options.rate ?? 100},
      execution_mode = ${options.execution ?? 'scans'}, base_url = null where id = ${workflowId}`;
  const [surface] = await owner<{ id: string }[]>`
    insert into redteam_surfaces (workflow_id, dedupe_key, kind, location, method, reach, source)
    values (${workflowId}, 'one-route', 'route', 'https://example.test/probe', ${options.method === undefined ? 'GET' : options.method}, 'user', 'test')
    returning id`;
  const classes = options.classes ?? ['exposure'];
  for (const [index, checkClass] of classes.entries()) {
    await owner`
      insert into redteam_checks
        (workflow_id, surface_id, check_class, risk_score, priority, rationale, required_principals, auto_probe)
      values (${workflowId}, ${surface!.id}, ${checkClass}, ${90 - index}, 'high', 'Synthetic check', 'none', 'http')`;
  }
}

function probeJob(workflowId: string, manual = false): Job {
  return {
    payload: {
      text: JSON.stringify({ workflow_id: workflowId, ...(manual ? { manual: true } : {}) }),
    },
  } as unknown as Job;
}

function probeContext(db: Sql): JobContext {
  return { db, signal: new AbortController().signal, heartbeat: () => Promise.resolve() };
}

describe('red-team scoped probes', () => {
  it('recognizes equivalent literal IP scope while refusing an unscoped private address', async () => {
    const target = new URL('http://[::1]/probe');
    const scope = {
      id: '00000000-0000-4000-8000-000000000001',
      workflow_id: '00000000-0000-4000-8000-000000000002',
      pattern: '0:0:0:0:0:0:0:1',
      exclude: false,
      note: null,
      created_at: NOW,
    };
    expect(
      await redteamProbeInternals.validatedAddresses(target, [scope], 'local', () =>
        Promise.resolve([])
      )
    ).toEqual([{ address: '::1', family: 6 }]);
    await expect(
      redteamProbeInternals.validatedAddresses(target, [], 'local', () => Promise.resolve([]))
    ).rejects.toThrow('private address requires explicit IP scope');
  });

  it('enforces a total request deadline even while a target keeps streaming', async () => {
    const server = http.createServer((_request, response) => {
      response.writeHead(200);
      response.write('synthetic');
      const stream = setInterval(() => response.write('.'), 10);
      const finish = setTimeout(() => response.end('done'), 500);
      response.once('close', () => {
        clearInterval(stream);
        clearTimeout(finish);
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const address = server.address();
      if (address === null || typeof address === 'string') throw new Error('Missing fixture port');
      await expect(
        redteamProbeInternals.defaultRequest({
          url: new URL(`http://127.0.0.1:${address.port}/probe`),
          addresses: [{ address: '127.0.0.1', family: 4 }],
          method: 'GET',
          signal: new AbortController().signal,
          timeoutMs: 100,
        })
      ).rejects.toThrow('probe timeout');
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((error) => (error === undefined ? resolve() : reject(error)))
      );
    }
  });

  it('refuses HTTP credentials at the real request boundary without opening a connection', async () => {
    let requests = 0;
    const server = http.createServer((_request, response) => {
      requests += 1;
      response.end('synthetic');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const address = server.address();
      if (address === null || typeof address === 'string') throw new Error('Missing fixture port');
      await expect(
        redteamProbeInternals.defaultRequest({
          url: new URL(`http://127.0.0.1:${address.port}/probe`),
          addresses: [{ address: '127.0.0.1', family: 4 }],
          method: 'GET',
          authorization: 'Bearer synthetic',
          signal: new AbortController().signal,
          timeoutMs: 1000,
        })
      ).rejects.toThrow('Credentialed probes require HTTPS');
      expect(requests).toBe(0);
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((error) => (error === undefined ? resolve() : reject(error)))
      );
    }
  });

  it('records evidence for an allowed target and sends nothing outside scope', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      let requests = 0;
      const handler = redteamProbe({
        now: () => NOW,
        sleep: async () => {},
        resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
        request: () => {
          requests += 1;
          return Promise.resolve({
            status: 200,
            headers: { 'content-type': 'text/plain' },
            body: new TextEncoder().encode('synthetic'),
          });
        },
      });
      const job = {
        payload: { text: JSON.stringify({ workflow_id: workflowId }) },
      } as unknown as Job;
      const ctx: JobContext = {
        db: scanner,
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
      };
      await handler(job, ctx);
      expect(requests).toBe(1);
      const checks = await scanner`
        select c.check_class, c.status, c.unblock_reason from redteam_checks c
        join redteam_surfaces s on s.id = c.surface_id where c.workflow_id = ${workflowId}
        order by c.risk_score desc`;
      expect(checks).toEqual([
        { check_class: 'transport', status: 'pass', unblock_reason: null },
        {
          check_class: 'exposure',
          status: 'blocked',
          unblock_reason: 'Target is outside_scope; no request was sent.',
        },
      ]);
      const evidence = await scanner`
        select kind, summary, response_meta from redteam_evidence where workflow_id = ${workflowId}`;
      expect(evidence).toHaveLength(2);
      expect(JSON.stringify(evidence)).not.toContain('synthetic');
    }));

  it('executes the real HTTP probe interface and stores bounded, redacted metadata', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId);
      let requests = 0;
      const server = http.createServer((_request, response) => {
        requests += 1;
        response.writeHead(302, { location: '/callback?code=fixture-secret#fragment' });
        response.end('private fixture body');
      });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      try {
        const address = server.address();
        if (address === null || typeof address === 'string')
          throw new Error('Missing fixture port');
        const url = `http://127.0.0.1:${address.port}/probe`;
        await owner`delete from redteam_scope_rules where workflow_id = ${workflowId}`;
        await owner`insert into redteam_scope_rules (workflow_id, pattern) values (${workflowId}, ${url})`;
        await owner`update redteam_surfaces set location = ${url} where workflow_id = ${workflowId}`;
        await redteamProbe()(probeJob(workflowId), probeContext(scanner));
        expect(
          requests,
          JSON.stringify(
            await scanner`select status, unblock_reason from redteam_checks where workflow_id = ${workflowId}`
          )
        ).toBe(1);
        const [evidence] =
          await scanner`select response_meta from redteam_evidence where workflow_id = ${workflowId}`;
        expect(evidence?.response_meta).toMatchObject({
          status: 302,
          headers: { location: '/callback' },
          body_bytes: 20,
        });
        expect(JSON.stringify(evidence)).not.toContain('fixture-secret');
        expect(JSON.stringify(evidence)).not.toContain('private fixture body');
      } finally {
        await new Promise<void>((resolve, reject) =>
          server.close((error) => (error === undefined ? resolve() : reject(error)))
        );
      }
    }));

  it('uses HEAD only for a HEAD surface and enforces the shared rolling rate cap', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId, {
        method: 'HEAD',
        classes: ['exposure', 'authn'],
        rate: 1,
      });
      const methods: string[] = [];
      const handler = redteamProbe({
        now: () => NOW,
        sleep: async () => {},
        resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
        request: (options) => {
          methods.push(options.method);
          return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
        },
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(methods).toEqual(['HEAD']);
      const checks = await scanner`
        select check_class, status from redteam_checks where workflow_id = ${workflowId}
        order by risk_score desc`;
      expect(checks).toEqual([
        { check_class: 'exposure', status: 'pass' },
        { check_class: 'authn', status: 'blocked' },
      ]);
    }));

  it('allows an explicit manual probe in agents-only mode but skips automatic probe jobs', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId, { execution: 'agents' });
      let requests = 0;
      const handler = redteamProbe({
        now: () => NOW,
        sleep: async () => {},
        resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
        request: () => {
          requests += 1;
          return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
        },
      });
      expect(await handler(probeJob(workflowId), probeContext(scanner))).toMatchObject({
        skipped: 1,
        reason: 'agents_only',
      });
      expect(requests).toBe(0);
      await handler(probeJob(workflowId, true), probeContext(scanner));
      expect(requests).toBe(1);
    }));

  it('requires sealed authorization for both principals in a dual-tenant check', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId, { classes: ['authz-object'] });
      await owner`update redteam_checks set required_principals = 'two' where workflow_id = ${workflowId}`;
      await owner`
        insert into redteam_principals
          (workflow_id, name, role, tenant, authorization_iv, authorization_ciphertext,
           authorization_auth_tag, authorization_masked, authorization_fingerprint)
        values
          (${workflowId}, 'user-a', 'user', 'tenant-a', decode('01', 'hex'), decode('02', 'hex'),
           decode('03', 'hex'), 'Configured', repeat('0', 64)),
          (${workflowId}, 'user-b', 'user', 'tenant-b', null, null, null, null, null)`;
      let requests = 0;
      const handler = redteamProbe({
        now: () => NOW,
        sleep: async () => {},
        resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
        request: () => {
          requests += 1;
          return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
        },
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(requests).toBe(0);
      const [check] =
        await scanner`select status, unblock_reason from redteam_checks where workflow_id = ${workflowId}`;
      expect(check).toMatchObject({ status: 'blocked' });
      expect(check?.unblock_reason).toContain('sealed authorization');
    }));

  it('does not send principal authorization over HTTP', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId, { classes: ['authn'] });
      await owner`update redteam_checks set required_principals = 'one' where workflow_id = ${workflowId}`;
      await owner`
        insert into redteam_principals
          (workflow_id, name, role, tenant, authorization_iv, authorization_ciphertext,
           authorization_auth_tag, authorization_masked, authorization_fingerprint)
        values (${workflowId}, 'user-a', 'user', 'tenant-a', decode('01', 'hex'), decode('02', 'hex'),
          decode('03', 'hex'), 'Configured', repeat('0', 64))`;
      await owner`update redteam_surfaces set location = 'http://example.test/probe' where workflow_id = ${workflowId}`;
      let requests = 0;
      const handler = redteamProbe({
        now: () => NOW,
        sleep: async () => {},
        resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
        request: () => {
          requests += 1;
          return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
        },
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(requests).toBe(0);
      const [check] =
        await scanner`select status from redteam_checks where workflow_id = ${workflowId}`;
      expect(check?.status).toBe('blocked');
    }));

  it('refreshes the rolling rate window while reservation retries wait', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      let current = NOW;
      const sleep = () => {
        current = new Date(current.getTime() + 1001);
        return Promise.resolve();
      };
      const first = await redteamProbeInternals.reserveSlot(
        scanner,
        workflowId,
        'example.test',
        1,
        () => current,
        sleep
      );
      const second = await redteamProbeInternals.reserveSlot(
        scanner,
        workflowId,
        'example.test',
        1,
        () => current,
        sleep
      );
      expect(first).not.toBeNull();
      expect(second).not.toBeNull();
    }));

  it('applies current forbidden classes without sending target traffic', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId, { classes: ['exposure'] });
      await owner`update redteam_workflows set forbidden_classes = array['exposure'] where id = ${workflowId}`;
      let requests = 0;
      const handler = redteamProbe({
        now: () => NOW,
        sleep: async () => {},
        resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
        request: () => {
          requests += 1;
          return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
        },
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(requests).toBe(0);
      expect(
        await scanner`select status from redteam_checks where workflow_id = ${workflowId}`
      ).toEqual([{ status: 'na' }]);
    }));

  it('applies a method forbidden during the final admission refresh', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId, { method: null, classes: ['exposure'] });
      let requests = 0;
      const handler = redteamProbe({
        now: () => NOW,
        sleep: async () => {},
        resolve: async () => {
          await owner`update redteam_workflows set forbidden_methods = array['GET'] where id = ${workflowId}`;
          return [{ address: '93.184.216.34', family: 4 }];
        },
        request: () => {
          requests += 1;
          return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
        },
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(requests).toBe(0);
      expect(
        await scanner`select status from redteam_checks where workflow_id = ${workflowId}`
      ).toEqual([{ status: 'na' }]);
    }));

  it('blocks rate policy changes during DNS admission before sending', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId, { rate: 100 });
      await owner`insert into redteam_request_slots (workflow_id, host, slot) values (${workflowId}, 'example.test', ${NOW})`;
      let requests = 0;
      const handler = redteamProbe({
        now: () => NOW,
        sleep: async () => {},
        resolve: async () => {
          await owner`update redteam_workflows set rate_limit = 1 where id = ${workflowId}`;
          return [{ address: '93.184.216.34', family: 4 }];
        },
        request: () => {
          requests += 1;
          return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
        },
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(requests).toBe(0);
      const [check] =
        await scanner`select status, unblock_reason from redteam_checks where workflow_id = ${workflowId}`;
      expect(check).toMatchObject({ status: 'blocked' });
      expect(check?.unblock_reason).toContain('request policy changed');
    }));

  it('blocks environment changes during DNS admission before sending', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId);
      let requests = 0;
      const handler = redteamProbe({
        now: () => NOW,
        resolve: async () => {
          await owner`update redteam_workflows set environment = 'prod' where id = ${workflowId}`;
          return [{ address: '93.184.216.34', family: 4 }];
        },
        request: () => {
          requests += 1;
          return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
        },
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(requests).toBe(0);
      const [check] =
        await scanner`select status, unblock_reason from redteam_checks where workflow_id = ${workflowId}`;
      expect(check?.unblock_reason).toContain('request policy changed');
    }));

  it('preserves a check decision made during DNS without dispatching', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId);
      let requests = 0;
      const handler = redteamProbe({
        now: () => NOW,
        resolve: async () => {
          await owner`update redteam_checks set status = 'na', review_status = 'rejected' where workflow_id = ${workflowId}`;
          return [{ address: '93.184.216.34', family: 4 }];
        },
        request: () => {
          requests += 1;
          return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
        },
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(requests).toBe(0);
      expect(
        await scanner`select status, review_status from redteam_checks where workflow_id = ${workflowId}`
      ).toEqual([{ status: 'na', review_status: 'rejected' }]);
    }));

  it('does not dispatch a principal authorization cleared during admission', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId, { classes: ['authn'] });
      const key = Buffer.alloc(32, 7);
      const sealed = sealOpaqueSecret(
        `redteam-principal:${workflowId}:user-a`,
        'Bearer synthetic-principal',
        key
      );
      const directory = await mkdtemp(join(tmpdir(), 'redteam-probe-key-'));
      const path = join(directory, 'key');
      const previous = process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE;
      await writeFile(path, key, { mode: 0o400 });
      process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE = path;
      try {
        await owner`update redteam_checks set required_principals = 'one' where workflow_id = ${workflowId}`;
        await owner`
          insert into redteam_principals (workflow_id, name, role, tenant, authorization_iv, authorization_ciphertext,
            authorization_auth_tag, authorization_masked, authorization_fingerprint)
          values (${workflowId}, 'user-a', 'user', 'tenant-a', ${sealed.iv}, ${sealed.ciphertext},
            ${sealed.authTag}, 'Configured', ${sealed.secretFingerprint})`;
        let requests = 0;
        const handler = redteamProbe({
          now: () => NOW,
          resolve: async () => {
            await owner`update redteam_principals set authorization_iv = null, authorization_ciphertext = null,
              authorization_auth_tag = null, authorization_masked = null, authorization_fingerprint = null where workflow_id = ${workflowId}`;
            return [{ address: '93.184.216.34', family: 4 }];
          },
          request: () => {
            requests += 1;
            return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
          },
        });
        await handler(probeJob(workflowId), probeContext(scanner));
        expect(requests).toBe(0);
        const [check] =
          await scanner`select status, unblock_reason from redteam_checks where workflow_id = ${workflowId}`;
        expect(check?.unblock_reason).toContain('principal authorization changed');
      } finally {
        if (previous === undefined) delete process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE;
        else process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE = previous;
        key.fill(0);
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('stops dispatch when the job loses its claim during DNS', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId);
      const abort = new AbortController();
      let requests = 0;
      const handler = redteamProbe({
        now: () => NOW,
        resolve: () => {
          abort.abort();
          return Promise.resolve([{ address: '93.184.216.34', family: 4 }]);
        },
        request: () => {
          requests += 1;
          return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
        },
      });
      await handler(probeJob(workflowId), { ...probeContext(scanner), signal: abort.signal });
      expect(requests).toBe(0);
      const [check] =
        await scanner`select status, unblock_reason from redteam_checks where workflow_id = ${workflowId}`;
      expect(check?.unblock_reason).toContain('cancelled');
    }));

  it('blocks missing, pending, and rejected surfaces during final admission', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      for (const state of ['pending', 'rejected', 'missing'] as const) {
        await oneRoute(owner, workflowId, { classes: ['exposure'] });
        let requests = 0;
        const handler = redteamProbe({
          now: () => NOW,
          sleep: async () => {},
          resolve: async () => {
            if (state === 'missing') {
              await owner`delete from redteam_surfaces where workflow_id = ${workflowId}`;
            } else {
              await owner`update redteam_surfaces set review_status = ${state} where workflow_id = ${workflowId}`;
            }
            return [{ address: '93.184.216.34', family: 4 }];
          },
          request: () => {
            requests += 1;
            return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
          },
        });
        const result = await handler(probeJob(workflowId), probeContext(scanner));
        expect(requests).toBe(0);
        expect(result).toMatchObject({ results: [{ status: 'blocked' }] });
        const checks = await scanner`
          select status, unblock_reason from redteam_checks where workflow_id = ${workflowId}`;
        if (state === 'missing') {
          expect(checks).toEqual([]);
        } else {
          expect(checks).toHaveLength(1);
          expect(checks[0]?.status).toBe('blocked');
          expect(checks[0]?.unblock_reason).toContain('surface review changed');
        }
      }
    }));

  it('rechecks scope after the reservation wait and sends no request', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId, { rate: 1 });
      await owner`insert into redteam_request_slots (workflow_id, host, slot) values (${workflowId}, 'example.test', ${NOW})`;
      let current = NOW;
      let requests = 0;
      const handler = redteamProbe({
        now: () => current,
        sleep: async () => {
          current = new Date(current.getTime() + 1001);
          await owner`delete from redteam_scope_rules where workflow_id = ${workflowId}`;
        },
        resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
        request: () => {
          requests += 1;
          return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
        },
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(requests).toBe(0);
      const [check] =
        await scanner`select status, unblock_reason from redteam_checks where workflow_id = ${workflowId}`;
      expect(check?.status).toBe('blocked');
      expect(check?.unblock_reason).toContain('outside_scope');
    }));

  it('preserves a human decision made while a request is running', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId, { classes: ['exposure'] });
      const handler = redteamProbe({
        now: () => NOW,
        sleep: async () => {},
        resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
        request: async () => {
          await owner`update redteam_checks set status = 'na', review_status = 'rejected' where workflow_id = ${workflowId}`;
          return { status: 200, headers: {}, body: new Uint8Array() };
        },
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(
        await scanner`select status, review_status from redteam_checks where workflow_id = ${workflowId}`
      ).toEqual([{ status: 'na', review_status: 'rejected' }]);
    }));

  it('preserves human notes saved without changing the execution state', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId);
      const handler = redteamProbe({
        now: () => NOW,
        resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
        request: async () => {
          await owner`update redteam_checks set note = 'Human investigation continues.' where workflow_id = ${workflowId}`;
          return { status: 200, headers: {}, body: new Uint8Array() };
        },
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(
        await scanner`select status, note from redteam_checks where workflow_id = ${workflowId}`
      ).toEqual([{ status: 'todo', note: 'Human investigation continues.' }]);
    }));

  it('clears a blocked state after a successful non-transport retry', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId, { classes: ['authn'] });
      await owner`update redteam_checks set status = 'blocked', unblock_reason = 'old block' where workflow_id = ${workflowId}`;
      const handler = redteamProbe({
        now: () => NOW,
        sleep: async () => {},
        resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
        request: () => Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() }),
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(
        await scanner`select status, unblock_reason from redteam_checks where workflow_id = ${workflowId}`
      ).toEqual([{ status: 'todo', unblock_reason: null }]);
    }));

  it('redacts URL and credential values from stored response metadata', () => {
    const meta = redteamProbeInternals.responseMeta({
      status: 302,
      headers: {
        location: 'https://example.test/callback?code=secret#fragment',
        'www-authenticate': 'Bearer token=secret',
        authorization: 'Bearer secret',
      },
      body: new Uint8Array(),
    });
    expect(meta.headers).toEqual({
      location: 'https://example.test/callback',
      'www-authenticate': 'Bearer token=[redacted]',
      authorization: '[redacted]',
    });
    expect(
      redteamProbeInternals.responseMeta({
        status: 401,
        headers: { 'www-authenticate': 'Bearer token="violet garden", nonce=q' },
        body: new Uint8Array(),
      }).headers
    ).toEqual({ 'www-authenticate': 'Bearer token=[redacted], nonce=[redacted]' });
  });

  it('rechecks replaced scope after DNS and sends no request', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seed(owner);
      await oneRoute(owner, workflowId);
      let requests = 0;
      const handler = redteamProbe({
        now: () => NOW,
        sleep: async () => {},
        resolve: async () => {
          await owner`delete from redteam_scope_rules where workflow_id = ${workflowId}`;
          return [{ address: '93.184.216.34', family: 4 }];
        },
        request: () => {
          requests += 1;
          return Promise.resolve({ status: 200, headers: {}, body: new Uint8Array() });
        },
      });
      await handler(probeJob(workflowId), probeContext(scanner));
      expect(requests).toBe(0);
      const [check] =
        await scanner`select status, unblock_reason from redteam_checks where workflow_id = ${workflowId}`;
      expect(check).toMatchObject({ status: 'blocked' });
      expect(check?.unblock_reason).toContain('outside_scope');
    }));
});
