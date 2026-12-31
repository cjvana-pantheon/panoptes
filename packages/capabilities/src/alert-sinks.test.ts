import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { withRuntimeTestDb } from '@panoptes/db';
import { MODEL_KEY_ENCRYPTION_KEY_ENV } from '@panoptes/models';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  alertSinksCapabilities,
  alertSinksDelete,
  alertSinksDeliveries,
  alertSinksList,
  alertSinksTest,
  alertSinksUpsert,
} from './alert-sinks.js';
import { type Actor, exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import {
  NOW,
  adversarialCursors,
  auditRows,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

let tempDir: string;
let masterKeyFile: string;

beforeEach(async () => {
  tempDir = await mkdtemp(join(tmpdir(), 'panoptes-cap-sinks-'));
  masterKeyFile = join(tempDir, 'master.key');
  await writeFile(masterKeyFile, randomBytes(32).toString('hex') + '\n', { mode: 0o600 });
});

afterEach(async () => {
  await rm(tempDir, { recursive: true, force: true });
});

describe('alert-sinks capability metadata and MCP boundary', () => {
  it('marks secret-bearing admin mutations accountOnly and mcp=false while exposing read ops', () => {
    expect(exposedOverMcp(alertSinksList)).toBe(true);
    expect(exposedOverMcp(alertSinksDeliveries)).toBe(true);
    expect(exposedOverMcp(alertSinksUpsert)).toBe(false);
    expect(exposedOverMcp(alertSinksDelete)).toBe(false);
    expect(exposedOverMcp(alertSinksTest)).toBe(false);
    for (const cap of alertSinksCapabilities) {
      expect(cap.name).toMatch(/^sinks\.[a-z_]+$/);
      expect(cap.description).not.toMatch(/127\.0\.0\.1|localhost|@/);
    }
  });
});

describe('alert-sinks encrypted CRUD, test queueing, and deliveries pagination', () => {
  it.each([
    ['jira', { site_url: 'https://acme-cloud.atlassian.net', project_key: 'SEC' }],
    ['linear', { team_id: 'team-sec' }],
  ])('keeps reminders out of %s, where each would open a ticket', (kind, target_config) =>
    withRuntimeTestDb(async (db) => {
      const admin: Actor = {
        kind: 'account',
        id: await insertAccount(db, { role: 'admin' }),
        scopes: ['admin', 'read'],
      };
      const save = (topics?: string[]) =>
        invokeWith(alertSinksCapabilities, ctxFor(db, admin), 'sinks.upsert', {
          kind,
          name: 'Northwind Ledger',
          target_config,
          ...(topics ? { topics } : {}),
        });
      expect(await save()).toMatchObject({
        sink: { topics: ['finding', 'alert', 'case_opened', 'overdue'] },
      });
      await expectCode(save(['unanswered']), 'invalid_input');
    })
  );

  it('enforces admin-only mutations, encrypts secrets via AES-256-GCM, and never leaks plaintext', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const memberId = await insertAccount(db, { role: 'member' });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'read'] };
      const member: Actor = { kind: 'account', id: memberId, scopes: ['read', 'triage'] };
      const adminToken = tokenActor(randomUUID(), ['admin']);
      const readToken = tokenActor(randomUUID(), ['read']);
      const env = { [MODEL_KEY_ENCRYPTION_KEY_ENV]: masterKeyFile };

      const slackWebhook =
        'https://hooks.slack.com/services/T00000000/B00000000/SuperSecretSlackToken9999';

      // Non-admin and API tokens cannot mutate sinks.
      await expectCode(
        invokeWith(alertSinksCapabilities, { ...ctxFor(db, member), env }, 'sinks.upsert', {
          kind: 'slack',
          name: 'SecOps',
          enabled: true,
          secret: slackWebhook,
        }),
        'forbidden'
      );
      await expectCode(
        invokeWith(alertSinksCapabilities, { ...ctxFor(db, adminToken), env }, 'sinks.upsert', {
          kind: 'slack',
          name: 'SecOps',
          enabled: true,
          secret: slackWebhook,
        }),
        'forbidden'
      );

      // Missing host encryption key refuses saving secret cleanly.
      await expectCode(
        invokeWith(alertSinksCapabilities, { ...ctxFor(db, admin), env: {} }, 'sinks.upsert', {
          kind: 'slack',
          name: 'SecOps',
          enabled: true,
          secret: slackWebhook,
        }),
        'conflict'
      );

      // Invalid SSRF/scheme targets are rejected at input boundary.
      await expectCode(
        invokeWith(alertSinksCapabilities, { ...ctxFor(db, admin), env }, 'sinks.upsert', {
          kind: 'webhook',
          name: 'Bad Hook',
          enabled: true,
          target_config: { url: 'http://169.254.169.254/latest/meta-data' },
          secret: 'test-webhook-hmac-signing-key-0001',
        }),
        'invalid_input'
      );

      // Admin upserts Slack + Webhook sinks cleanly.
      const created = (await invokeWith(
        alertSinksCapabilities,
        { ...ctxFor(db, admin), env },
        'sinks.upsert',
        {
          kind: 'slack',
          name: 'SecOps Slack',
          enabled: true,
          min_severity: 'high',
          topics: ['finding', 'case_opened'],
          secret: slackWebhook,
        }
      )) as { sink: { id: string; secret_present: boolean; secret_masked: string | null } };

      expect(created.sink.secret_present).toBe(true);
      expect(created.sink.secret_masked).toBe('https://hooks.slack.com/...9999');
      expect(JSON.stringify(created)).not.toContain('SuperSecretSlackToken9999');

      // Ciphertext stored in DB must not contain plaintext.
      const [storedSecret] = await db<{ ciphertext: Buffer; secret_masked: string }[]>`
        select ciphertext, secret_masked from alert_sink_secrets where sink_id = ${created.sink.id}`;
      expect(storedSecret?.secret_masked).toBe('https://hooks.slack.com/...9999');
      expect(storedSecret?.ciphertext.toString('utf8')).not.toContain('SuperSecretSlackToken9999');

      // Audit log must never contain plaintext webhook URL.
      const audits = await auditRows(db);
      expect(JSON.stringify(audits)).not.toContain('SuperSecretSlackToken9999');

      // Read token can list sinks without seeing plaintext secrets.
      const listed = (await invokeWith(
        alertSinksCapabilities,
        { ...ctxFor(db, readToken), env },
        'sinks.list',
        {}
      )) as { ui_key_available: boolean; items: { id: string; secret_masked: string | null }[] };
      expect(listed.ui_key_available).toBe(true);
      expect(listed.items).toHaveLength(1);
      expect(listed.items[0]?.secret_masked).toBe('https://hooks.slack.com/...9999');

      // Queue test delivery and enforce 30-second rate limit.
      const testQueued = (await invokeWith(
        alertSinksCapabilities,
        { ...ctxFor(db, admin, NOW), env },
        'sinks.test',
        { id: created.sink.id }
      )) as { delivery_id: string; status: string };
      expect(testQueued.status).toBe('queued');

      await expectCode(
        invokeWith(alertSinksCapabilities, { ...ctxFor(db, admin, NOW), env }, 'sinks.test', {
          id: created.sink.id,
        }),
        'rate_limited'
      );

      // List deliveries & validate adversarial cursors never cause internal error.
      const deliveries = (await invokeWith(
        alertSinksCapabilities,
        ctxFor(db, readToken),
        'sinks.deliveries',
        { sink_id: created.sink.id }
      )) as { items: { id: string; status: string }[] };
      expect(deliveries.items).toHaveLength(1);
      expect(deliveries.items[0]?.status).toBe('queued');

      for (const badCursor of adversarialCursors().slice(0, 25)) {
        await expectCode(
          invokeWith(alertSinksCapabilities, ctxFor(db, readToken), 'sinks.deliveries', {
            cursor: badCursor,
          }),
          'invalid_input'
        );
      }

      // Delete sink clears secret row and hides sink under panoptes_app least-privilege grants.
      const removed = (await invokeWith(
        alertSinksCapabilities,
        { ...ctxFor(db, admin), env },
        'sinks.delete',
        { id: created.sink.id }
      )) as { deleted: boolean; secret_cleared: boolean };
      expect(removed).toEqual({ id: created.sink.id, deleted: true, secret_cleared: true });

      expect(
        await db`select 1 from alert_sink_secrets where sink_id = ${created.sink.id}`
      ).toHaveLength(0);
      const afterDelete = (await invokeWith(
        alertSinksCapabilities,
        { ...ctxFor(db, readToken), env },
        'sinks.list',
        {}
      )) as { items: unknown[] };
      expect(afterDelete.items).toHaveLength(0);

      // Immutable delivery history remains intact after sink deletion.
      const history = (await invokeWith(
        alertSinksCapabilities,
        ctxFor(db, readToken),
        'sinks.deliveries',
        { sink_id: created.sink.id }
      )) as { items: unknown[] };
      expect(history.items).toHaveLength(1);

      // Deleted sinks cannot be resurrected by ID or by (kind, name).
      await expectCode(
        invokeWith(alertSinksCapabilities, { ...ctxFor(db, admin), env }, 'sinks.upsert', {
          id: created.sink.id,
          kind: 'slack',
          name: 'SecOps Slack',
          enabled: true,
        }),
        'not_found'
      );
      await expectCode(
        invokeWith(alertSinksCapabilities, { ...ctxFor(db, admin), env }, 'sinks.upsert', {
          kind: 'slack',
          name: 'SecOps Slack',
          enabled: true,
        }),
        'conflict'
      );

      // Strict target_config validation rejects unknown keys on Slack, Discord, and PagerDuty sinks.
      for (const kind of ['slack', 'discord', 'pagerduty'] as const) {
        await expectCode(
          invokeWith(alertSinksCapabilities, { ...ctxFor(db, admin), env }, 'sinks.upsert', {
            kind,
            name: `Strict ${kind}`,
            target_config: { unexpected_field: 'nope' },
          }),
          'invalid_input'
        );
      }
    }));
});
