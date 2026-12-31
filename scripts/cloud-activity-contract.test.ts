import { expect, it } from 'vitest';
import { collectAws } from '../apps/worker/src/providers/aws.js';
import type { RemoteFeed } from '../apps/worker/src/providers/settings.js';
import { asEvent } from '../packages/capabilities/src/detect/engine.js';
import { evaluateRule } from '../packages/capabilities/src/detect/language.js';
import { platformRules } from '../packages/capabilities/src/detect/registry.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const feed: RemoteFeed = {
  provider: 'aws',
  source: 'provider-aws-aaaaaaaaaaaaaaaa',
  label: 'Northwind Ledger',
  configured: true,
  resource: '123456789012:us-east-1',
  credential: 'synthetic-credential',
  options: { accessKeyId: 'AKIAIOSFODNN7EXAMPLE' },
};

/** The shipped rules that fire on what the AWS collector stores for these calls. */
async function fired(calls: readonly { name: string; user: string; record: object }[]) {
  const rows = calls.map(({ name, user, record }, index) => ({
    EventId: `event-${index}`,
    EventName: name,
    EventTime: NOW.getTime() / 1_000 - 1_200 + index * 10,
    Username: user,
    ReadOnly: 'false',
    CloudTrailEvent: JSON.stringify({ sourceIPAddress: '203.0.113.9', ...record }),
  }));
  const { events } = await collectAws(feed, NOW, null, NOW, (input) => {
    const { hostname } = new URL(input instanceof Request ? input.url : input);
    return Promise.resolve(
      hostname.startsWith('cloudtrail.')
        ? Response.json({ Events: rows.toReversed() })
        : new Response('', { status: 403 })
    );
  });
  const judged = events
    .map((event, index) =>
      asEvent({
        id: String(index),
        at: new Date(event.at),
        action: event.action,
        outcome: event.outcome ?? 'success',
        source: feed.source,
        actor_kind: event.actor.kind,
        actor_id: event.actor.id ?? null,
        target_kind: event.target?.kind ?? null,
        target_id: event.target?.id ?? null,
        ip: event.ip ?? null,
        country: null,
        asn: null,
        user_agent: null,
        address_lists: [],
      })
    )
    .toSorted((a, b) => a.at - b.at);
  const accepted = new Set(judged.map((event) => event.id));
  return platformRules()
    .filter((rule) =>
      [
        'cloud_iam_privilege_escalation',
        'credential_stuffing_spray',
        'persistence_key_after_role_change',
      ].includes(rule.key)
    )
    .filter((rule) => {
      const options = { accepted, lists: () => false, admins: new Set<string>() };
      return evaluateRule(rule, judged, options).alerts.length > 0;
    })
    .map((rule) => rule.key);
}

it('does not take calls AWS refused for changes that were made', async () => {
  const calls = ['AttachUserPolicy', 'PutUserPolicy', 'AttachRolePolicy', 'CreateAccessKey'];
  const attempt = (record: object) =>
    fired(calls.map((name) => ({ name, user: 'mallory', record })));
  expect(await attempt({ errorCode: 'AccessDenied' })).toEqual([]);
  // The same calls, allowed.
  expect(await attempt({})).toEqual([
    'cloud_iam_privilege_escalation',
    'persistence_key_after_role_change',
  ]);
});

it('sees a password spray against the AWS console', async () => {
  const users = Array.from({ length: 12 }, (_, index) => `user-${index}`);
  expect(
    await fired(
      users.map((user) => ({
        name: 'ConsoleLogin',
        user,
        record: {
          errorMessage: 'Failed authentication',
          responseElements: { ConsoleLogin: 'Failure' },
        },
      }))
    )
  ).toEqual(['credential_stuffing_spray']);
});
