import { randomBytes } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { InboxNotice } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import {
  MODEL_KEY_ENCRYPTION_KEY_ENV,
  alertSinkSecretAad,
  sealOpaqueSecret,
} from '@panoptes/models';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { discordRelay } from '../inbox-discord.js';
import { runInboxCycle } from '../inbox.js';
import { deliverToSink, noticeToSinkMessage, runAlertSinksCycle } from './dispatch.js';
import { sendJiraNotification } from './jira.js';
import { sendLinearNotification } from './linear.js';
import { buildPagerDutyPayload, sendPagerDutyNotification } from './pagerduty.js';
import { buildSlackBlockKitPayload, sendSlackNotification } from './slack.js';
import { isPrivateIpAddress, validateSinkUrl } from './ssrf.js';
import type { SinkMessage } from './types.js';
import { sendGenericWebhookNotification, verifyWebhookSignature } from './webhook.js';

const NOW = new Date('2026-12-10T14:00:00.000Z');
const PUBLIC_RESOLVE = () => Promise.resolve(['93.184.216.34']);
const bodyText = (init?: RequestInit): string => (typeof init?.body === 'string' ? init.body : '');

const SAMPLE_MESSAGE: SinkMessage = {
  subjectKind: 'case',
  subjectId: '11111111-1111-4111-8111-111111111111',
  noticeId: '22222222-2222-4222-8222-222222222222',
  topic: 'case_opened',
  severity: 'critical',
  title: 'Privileged IAM policy modification <script>&alert',
  summary: 'Detected root MFA disabled on production AWS account.',
  dedupKey: 'panoptes:case:11111111-1111-4111-8111-111111111111:case_opened',
  deepLink: 'https://desk.example.com/cases/11111111-1111-4111-8111-111111111111',
  occurredAt: NOW,
};

let tempDir: string;

beforeEach(async () => {
  tempDir = await mkdtemp(join(tmpdir(), 'panoptes-sinks-'));
});

afterEach(async () => {
  await rm(tempDir, { recursive: true, force: true });
});

describe('SSRF IPv4+IPv6 guard and redirect refusal', () => {
  it('blocks private, loopback, link-local, metadata, and IPv4-mapped IPv6 addresses', () => {
    for (const blocked of [
      '127.0.0.1',
      '10.0.0.1',
      '172.16.0.1',
      '192.168.1.1',
      '169.254.169.254',
      '0.0.0.0',
      '100.64.0.1',
      '::1',
      'fe80::1',
      'fc00::1',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
    ]) {
      expect(isPrivateIpAddress(blocked), blocked).toBe(true);
    }
    expect(isPrivateIpAddress('93.184.216.34')).toBe(false);
    expect(isPrivateIpAddress('2606:2800:220:1:248:1893:25c8:1946')).toBe(false);
  });

  it('refuses non-HTTPS, IP literals, internal hostnames, embedded credentials, and private DNS resolutions', async () => {
    await expect(
      validateSinkUrl('http://hooks.example.com/hook', { resolve: PUBLIC_RESOLVE })
    ).rejects.toThrow();
    await expect(
      validateSinkUrl('https://169.254.169.254/latest', { resolve: PUBLIC_RESOLVE })
    ).rejects.toThrow();
    await expect(
      validateSinkUrl('https://localhost/hook', { resolve: PUBLIC_RESOLVE })
    ).rejects.toThrow();
    await expect(
      validateSinkUrl('https://internal.local/hook', { resolve: PUBLIC_RESOLVE })
    ).rejects.toThrow();
    await expect(
      validateSinkUrl('https://user:pass@hooks.example.com/hook', { resolve: PUBLIC_RESOLVE })
    ).rejects.toThrow();
    await expect(
      validateSinkUrl('https://hooks.example.com/hook', {
        resolve: () => Promise.resolve(['169.254.169.254']),
      })
    ).rejects.toThrow();
    await expect(
      validateSinkUrl('https://hooks.example.com/hook', {
        resolve: () => Promise.resolve(['::ffff:10.0.0.5']),
      })
    ).rejects.toThrow();
  });
});

describe('5 individual alert & ticketing sink adapters', () => {
  it('Slack formats Block Kit safely, escapes mrkdwn, and rejects non-Slack hosts', async () => {
    const blockPayload = buildSlackBlockKitPayload(SAMPLE_MESSAGE);
    expect(JSON.stringify(blockPayload)).toContain('[CRITICAL]');
    expect(JSON.stringify(blockPayload)).toContain('&lt;script&gt;&amp;alert');
    expect(JSON.stringify(blockPayload)).toContain('Open evidence in Panoptes');

    let seenBody = '';
    const res = await sendSlackNotification(
      'https://hooks.slack.com/services/T00000000/B00000000/abcdefghijklmnop1234',
      SAMPLE_MESSAGE,
      NOW,
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: (_url, init) => {
          seenBody = bodyText(init);
          return Promise.resolve(new Response('ok', { status: 200 }));
        },
      }
    );
    expect(res).toMatchObject({ status: 'sent', httpStatus: 200 });
    expect(seenBody).toContain('blocks');

    const blockedHost = await sendSlackNotification(
      'https://evil.example.com/services/T00000000/B00000000/abcdefghijklmnop1234',
      SAMPLE_MESSAGE,
      NOW,
      { resolve: PUBLIC_RESOLVE }
    );
    expect(blockedHost).toMatchObject({ status: 'failed', errorClass: 'host_not_allowlisted' });
  });

  it('PagerDuty sends trigger and resolve events with deterministic dedup_key', async () => {
    const bodies: Record<string, unknown>[] = [];
    const fetcher: typeof fetch = (_url, init) => {
      bodies.push(JSON.parse(bodyText(init)) as Record<string, unknown>);
      return Promise.resolve(
        Response.json({ status: 'success', dedup_key: SAMPLE_MESSAGE.dedupKey }, { status: 202 })
      );
    };

    const triggerRes = await sendPagerDutyNotification(
      'pd-routing-key-0123456789abcdef',
      SAMPLE_MESSAGE,
      NOW,
      { resolve: PUBLIC_RESOLVE, fetcher }
    );
    expect(triggerRes).toMatchObject({
      status: 'sent',
      httpStatus: 202,
      externalRef: SAMPLE_MESSAGE.dedupKey,
    });
    expect(bodies[0]).toMatchObject({
      event_action: 'trigger',
      dedup_key: SAMPLE_MESSAGE.dedupKey,
      payload: { severity: 'critical', source: 'panoptes' },
    });

    const resolveRes = await sendPagerDutyNotification(
      'pd-routing-key-0123456789abcdef',
      { ...SAMPLE_MESSAGE, action: 'resolve' },
      NOW,
      { resolve: PUBLIC_RESOLVE, fetcher }
    );
    expect(resolveRes.status).toBe('sent');
    expect(bodies[1]).toEqual({
      routing_key: 'pd-routing-key-0123456789abcdef',
      event_action: 'resolve',
      dedup_key: SAMPLE_MESSAGE.dedupKey,
    });
  });

  it('Linear sends GraphQL issueCreate with mapped priority, teamId, labelIds, and captures issue URL', async () => {
    let seenBody: Record<string, unknown> | undefined;
    const res = await sendLinearNotification(
      'lin_api_fixture_token_123456',
      { team_id: 'team-sec', label_ids: ['lbl-1'] },
      SAMPLE_MESSAGE,
      NOW,
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: (_url, init) => {
          seenBody = JSON.parse(bodyText(init)) as Record<string, unknown>;
          return Promise.resolve(
            Response.json({
              data: {
                issueCreate: {
                  success: true,
                  issue: {
                    id: 'iss-1',
                    identifier: 'SEC-42',
                    url: 'https://linear.app/acme/issue/SEC-42',
                  },
                },
              },
            })
          );
        },
      }
    );
    expect(res).toMatchObject({
      status: 'sent',
      httpStatus: 200,
      externalRef: 'https://linear.app/acme/issue/SEC-42',
    });
    const variables = seenBody?.variables as { input: Record<string, unknown> };
    expect(variables.input).toMatchObject({
      teamId: 'team-sec',
      labelIds: ['lbl-1'],
      priority: 1,
    });
  });

  it('Jira sends REST v3 ADF issue payload with Basic auth and records Jira issue key', async () => {
    let seenUrl = '';
    let seenAuth = '';
    let seenBody: Record<string, unknown> | undefined;

    const res = await sendJiraNotification(
      'jira-api-token-fixture-123456',
      {
        site_url: 'https://acme-sec.atlassian.net',
        project_key: 'SEC',
        issue_type: 'Bug',
        email: 'bot@example.com',
      },
      SAMPLE_MESSAGE,
      NOW,
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: (input, init) => {
          seenUrl =
            typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
          seenAuth = new Headers(init?.headers).get('authorization') ?? '';
          seenBody = JSON.parse(bodyText(init)) as Record<string, unknown>;
          return Promise.resolve(Response.json({ id: '10001', key: 'SEC-108' }, { status: 201 }));
        },
      }
    );
    expect(res).toMatchObject({ status: 'sent', httpStatus: 201, externalRef: 'SEC-108' });
    expect(seenUrl).toBe('https://acme-sec.atlassian.net/rest/api/3/issue');
    expect(seenAuth).toBe(
      'Basic ' + Buffer.from('bot@example.com:jira-api-token-fixture-123456').toString('base64')
    );
    expect(seenBody?.fields).toMatchObject({
      project: { key: 'SEC' },
      issuetype: { name: 'Bug' },
      priority: { name: 'Highest' },
      description: { type: 'doc', version: 1 },
    });
  });

  it('Generic Webhook signs payload with HMAC-SHA256 + timestamp, refuses 3xx redirects, and retries 503', async () => {
    const signingSecret = 'test-webhook-hmac-signing-key-0002';
    let capturedBody = '';
    let capturedSig = '';
    let capturedSigV1 = '';
    let capturedTs = '';
    let calls = 0;

    const retryResult = await deliverToSink(
      {
        id: '33333333-3333-4333-8333-333333333333',
        kind: 'webhook',
        name: 'SIEM Webhook',
        enabled: true,
        minSeverity: 'high',
        topics: ['case_opened'],
        targetConfig: { url: 'https://receiver.example.com/panoptes' },
      },
      signingSecret,
      SAMPLE_MESSAGE,
      NOW,
      {
        resolve: PUBLIC_RESOLVE,
        sleep: () => Promise.resolve(),
        fetcher: (_url, init) => {
          calls += 1;
          const headers = new Headers(init?.headers);
          capturedBody = bodyText(init);
          capturedSig = headers.get('x-panoptes-signature-256') ?? '';
          capturedSigV1 = headers.get('x-panoptes-signature') ?? '';
          capturedTs = headers.get('x-panoptes-timestamp') ?? '';
          if (calls === 1) return Promise.resolve(new Response('retry', { status: 503 }));
          return Promise.resolve(new Response('ok', { status: 200 }));
        },
      }
    );
    expect(calls).toBe(2);
    expect(retryResult).toMatchObject({ status: 'sent', httpStatus: 200, attempts: 2 });
    expect(capturedSigV1).toMatch(/^v1=[0-9a-f]{64}$/);
    expect(
      verifyWebhookSignature(signingSecret, Number(capturedTs), capturedBody, capturedSig)
    ).toBe(true);
    expect(
      verifyWebhookSignature({
        payload: capturedBody,
        timestamp: capturedTs,
        signature: capturedSigV1,
        secret: signingSecret,
        toleranceSeconds: 300,
        now: NOW,
      })
    ).toBe(true);
    expect(
      verifyWebhookSignature(signingSecret, Number(capturedTs), capturedBody + ' ', capturedSig)
    ).toBe(false);

    // 3xx redirects must be refused immediately without following.
    const redirected = await sendGenericWebhookNotification(
      signingSecret,
      { url: 'https://receiver.example.com/panoptes' },
      SAMPLE_MESSAGE,
      NOW,
      {
        resolve: PUBLIC_RESOLVE,
        fetcher: () =>
          Promise.resolve(
            new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/' } })
          ),
      }
    );
    expect(redirected).toMatchObject({
      status: 'failed',
      httpStatus: 302,
      errorClass: 'redirect_refused',
    });
  });
});

describe('what a notice says in each destination', () => {
  const notice = (fields: Partial<InboxNotice>): InboxNotice => ({
    id: '44444444-4444-4444-8444-444444444444',
    kind: 'case_opened',
    event_key: '55555555-5555-4555-8555-555555555555',
    subject: 'case',
    subject_id: '7d020c4e-1111-4111-8111-111111111111',
    severity: 'critical',
    outcome: null,
    total: 1,
    cases: 0,
    overdue: 0,
    created_at: NOW,
    delivery: 'off',
    attempts: 0,
    retry_at: null,
    grouped: 0,
    ...fields,
  });
  const pagerDutySummary = (fields: Partial<InboxNotice>) =>
    (
      buildPagerDutyPayload('key', noticeToSinkMessage(notice(fields), undefined)).payload as {
        summary: string;
      }
    ).summary;

  it.each([
    [{}, 'A new case has opened. Case 7d020c4e, severity critical'],
    [
      { subject_id: '8e131d5f-1111-4111-8111-111111111111' },
      'A new case has opened. Case 8e131d5f, severity critical',
    ],
    [
      { kind: 'alert', subject: 'detection', severity: 'high' },
      'New runtime detection with 1 event. Runtime detection 7d020c4e, severity high',
    ],
    [
      { kind: 'proposal', subject: 'response', severity: null },
      'A manual response needs approval. Response 7d020c4e, severity medium',
    ],
    [
      { kind: 'unanswered', subject: 'summary', subject_id: null, total: 7 },
      'Nobody has picked up 7 high or critical items. Unanswered work, severity critical',
    ],
    [
      { kind: 'provider_stale', subject: 'provider', severity: null },
      'A provider feed has not updated for 30 minutes. Stale provider feeds, severity medium',
    ],
    [
      { kind: 'log_source_stopped', subject: 'log_source', severity: null },
      'A SIEM log source has stopped sending events. Stopped log sources, severity medium',
    ],
  ] as const)('PagerDuty: %j reads "%s"', (fields, summary) => {
    expect(pagerDutySummary(fields)).toBe(summary);
  });

  it('says it once in Slack, Discord and a ticket, and names the record in the ticket title', async () => {
    const message = noticeToSinkMessage(notice({}), undefined);
    const sentence = 'A new case has opened.';
    const { blocks } = buildSlackBlockKitPayload(message) as { blocks: object[] };
    expect(JSON.stringify(blocks).split(sentence)).toHaveLength(2);
    const sent: string[] = [];
    const options = {
      resolve: PUBLIC_RESOLVE,
      fetcher: ((_url, init) => {
        sent.push(bodyText(init));
        return Promise.resolve(Response.json({ key: 'SEC-1' }));
      }) as typeof fetch,
    };
    const sink = {
      id: '33333333-3333-4333-8333-333333333333',
      name: 'Acme Cloud',
      enabled: true,
      minSeverity: 'high',
      topics: ['case_opened'],
    } as const;
    await deliverToSink(
      { ...sink, kind: 'discord', targetConfig: {} },
      `https://discord.com/api/webhooks/${'2'.repeat(18)}/${'sample_'.repeat(4)}`,
      message,
      NOW,
      options
    );
    await deliverToSink(
      {
        ...sink,
        kind: 'jira',
        targetConfig: { site_url: 'https://acme-cloud.atlassian.net', project_key: 'SEC' },
      },
      'jira-api-token-fixture-123456',
      message,
      NOW,
      options
    );
    await deliverToSink(
      { ...sink, kind: 'linear', targetConfig: { team_id: 'team-sec' } },
      'lin_api_fixture_token_123456',
      message,
      NOW,
      options
    );
    expect(sent).toHaveLength(3);
    for (const body of sent) expect(body.split(sentence)).toHaveLength(2);
    const title = '[CRITICAL] A new case has opened. (case 7d020c4e)';
    expect(JSON.parse(sent[1]!)).toMatchObject({ fields: { summary: title } });
    expect(JSON.parse(sent[2]!)).toMatchObject({ variables: { input: { title } } });
  });
});

describe('inbox.ts multi-sink DB fan-out, deduplication & encryption', () => {
  it('routes cases and queued tests to encrypted alert_sinks alongside Discord and deduplicates repeats', () =>
    withRuntimeTestDb(async (db) => {
      const masterKey = randomBytes(32);
      const keyFile = join(tempDir, 'master.key');
      await writeFile(keyFile, masterKey.toString('hex') + '\n', { mode: 0o600 });

      // Seed Slack + Generic Webhook sinks with AES-256-GCM encrypted secrets.
      const [slackRow] = await db<{ id: string }[]>`
        insert into alert_sinks (kind, name, enabled, min_severity, topics, target_config)
        values ('slack', 'SecOps Slack', true, 'high', array['case_opened'], '{}'::jsonb)
        returning id`;
      const [webhookRow] = await db<{ id: string }[]>`
        insert into alert_sinks (kind, name, enabled, min_severity, topics, target_config)
        values ('webhook', 'SIEM Receiver', true, 'medium', array['case_opened'],
                ${db.json({ url: 'https://siem.example.com/ingest' })})
        returning id`;

      const slackSecret = sealOpaqueSecret(
        alertSinkSecretAad(slackRow!.id),
        'https://hooks.slack.com/services/T11111111/B11111111/secretTokenValue1234',
        masterKey
      );
      const whSecret = sealOpaqueSecret(
        alertSinkSecretAad(webhookRow!.id),
        'test-webhook-hmac-signing-key-0001',
        masterKey
      );
      await db`
        insert into alert_sink_secrets
          (sink_id, key_version, iv, ciphertext, auth_tag, secret_masked, secret_fingerprint)
        values
          (${slackRow!.id}, ${slackSecret.keyVersion}, ${slackSecret.iv}, ${slackSecret.ciphertext},
           ${slackSecret.authTag}, ${slackSecret.secretMasked}, ${slackSecret.secretFingerprint}),
          (${webhookRow!.id}, ${whSecret.keyVersion}, ${whSecret.iv}, ${whSecret.ciphertext},
           ${whSecret.authTag}, ${whSecret.secretMasked}, ${whSecret.secretFingerprint})`;

      // Queue one synthetic test on Slack AND create a high-severity case notice.
      await db`
        insert into alert_sink_deliveries (sink_id, subject_kind, dedup_key, status, attempts, delivered_at)
        values (${slackRow!.id}, 'test', 'test:slack:1', 'queued', 1, ${NOW})`;
      await db`
        insert into cases (title, written_by_kind, severity)
        values ('Suspicious IAM key creation', 'system', 'high')`;

      const deliveredUrls: string[] = [];
      const fetcher: typeof fetch = (input) => {
        deliveredUrls.push(
          typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
        );
        return Promise.resolve(new Response('ok', { status: 200 }));
      };
      const env = {
        [MODEL_KEY_ENCRYPTION_KEY_ENV]: keyFile,
        PANOPTES_PUBLIC_URL: 'https://panoptes.example.com',
        PANOPTES_SINK_WEBHOOK_HOSTS: 'siem.example.com',
      };

      // Run full inbox cycle (Discord off, alert_sinks enabled).
      await runInboxCycle(db, NOW, discordRelay({}), undefined, {
        env,
        dispatch: { fetcher, resolve: PUBLIC_RESOLVE, sleep: () => Promise.resolve() },
      });
      // Expected: Slack test + Slack case + Webhook case = 3 outbound POSTs.
      expect(deliveredUrls).toHaveLength(3);

      // Re-running must deduplicate everything (0 additional POSTs).
      const secondRun = await runAlertSinksCycle(db, NOW, env, {
        fetcher,
        resolve: PUBLIC_RESOLVE,
        sleep: () => Promise.resolve(),
      });
      expect(secondRun).toBe(0);
      expect(deliveredUrls).toHaveLength(3);

      // Verify immutable deliveries & audit rows contain ZERO plaintext secrets.
      const deliveries = await db`select * from alert_sink_deliveries where status = 'sent'`;
      expect(deliveries).toHaveLength(3);
      const audits =
        await db`select * from audit_log where capability = 'notifications.sink_delivery'`;
      expect(audits).toHaveLength(3);
      const dumped = JSON.stringify([deliveries, audits]);
      expect(dumped).not.toContain('secretTokenValue1234');
      expect(dumped).not.toContain('test-webhook-hmac-signing-key-0001');

      // Malformed PANOPTES_SINK_WEBHOOK_HOSTS must fail closed (never skip allowlist).
      await db`
        insert into alert_sink_deliveries (sink_id, subject_kind, dedup_key, status, attempts, delivered_at)
        values (${webhookRow!.id}, 'test', 'test:webhook:bad-allowlist', 'queued', 1, ${NOW})`;
      let badAllowlistFetched = false;
      const failClosedCount = await runAlertSinksCycle(
        db,
        NOW,
        {
          [MODEL_KEY_ENCRYPTION_KEY_ENV]: keyFile,
          PANOPTES_SINK_WEBHOOK_HOSTS: 'localhost,127.0.0.1',
        },
        {
          fetcher: () => {
            badAllowlistFetched = true;
            return Promise.resolve(new Response('ok', { status: 200 }));
          },
          resolve: PUBLIC_RESOLVE,
          sleep: () => Promise.resolve(),
        }
      );
      expect(failClosedCount).toBe(1);
      expect(badAllowlistFetched).toBe(false);
      const [failedRow] = await db<{ status: string; error_class: string }[]>`
        select status, error_class from alert_sink_deliveries
        where dedup_key = 'test:webhook:bad-allowlist' and status <> 'queued'`;
      expect(failedRow).toEqual({ status: 'failed', error_class: 'invalid_allowlist' });

      // Concurrent multi-replica cycles serialize via advisory lock and never double-deliver!
      await db`
        insert into alert_sink_deliveries (sink_id, subject_kind, dedup_key, status, attempts, delivered_at)
        values (${slackRow!.id}, 'test', 'test:slack:concurrent-1', 'queued', 1, ${NOW})`;
      let concurrentPosts = 0;
      const slowFetcher: typeof fetch = async () => {
        concurrentPosts += 1;
        await new Promise((resolve) => setTimeout(resolve, 60));
        return new Response('ok', { status: 200 });
      };
      const [c1, c2] = await Promise.all([
        runAlertSinksCycle(db, NOW, env, {
          fetcher: slowFetcher,
          resolve: PUBLIC_RESOLVE,
          sleep: () => Promise.resolve(),
        }),
        runAlertSinksCycle(db, NOW, env, {
          fetcher: slowFetcher,
          resolve: PUBLIC_RESOLVE,
          sleep: () => Promise.resolve(),
        }),
      ]);
      expect([c1, c2].sort()).toEqual([0, 1]);
      expect(concurrentPosts).toBe(1);
      const concurrentRows = await db`
        select id from alert_sink_deliveries
        where dedup_key = 'test:slack:concurrent-1' and status = 'sent'`;
      expect(concurrentRows).toHaveLength(1);
    }));
});
