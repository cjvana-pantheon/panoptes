// Read-only Okta collector (https://<tenant>.okta.com/api/v1/*).
// Reads System Log events (/api/v1/logs), admin role assignments, and MFA policy checks.
import { isAddress } from '@panoptes/capabilities';
import type { EventAction, EventInput } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const oktaLogSchema = z
  .array(
    z.object({
      uuid: z.string().min(1).max(128),
      published: z.iso.datetime({ offset: true }),
      eventType: z.string().min(1).max(160),
      outcome: z
        .object({ result: z.string().optional(), reason: z.string().optional() })
        .optional(),
      actor: z.object({ id: z.string().optional(), type: z.string().optional() }).optional(),
      client: z.object({ ipAddress: z.string().optional() }).optional(),
      target: z
        .array(z.object({ id: z.string().optional(), type: z.string().optional() }))
        .optional(),
    })
  )
  .max(200);

const oktaPoliciesSchema = z
  .array(
    z.object({
      id: z.string().min(1).max(128),
      name: z.string().optional(),
      status: z.string().optional(),
      type: z.string().optional(),
    })
  )
  .max(50);

const oktaUsersSchema = z
  .array(
    z.object({
      id: z.string().min(1).max(128),
      status: z.string().optional(),
    })
  )
  .max(50);

const oktaRolesSchema = z
  .array(
    z.object({
      id: z.string().min(1).max(128),
      type: z.string().min(1).max(128),
      status: z.string().optional(),
    })
  )
  .max(50);

function oktaAuthHeader(credential: string): string {
  return credential.startsWith('Bearer ') ? credential : `SSWS ${credential}`;
}

function classifyOktaEvent(eventType: string, outcomeResult: string | undefined): EventAction {
  const lower = eventType.toLowerCase();
  if (lower === 'user.session.start') {
    return outcomeResult?.toUpperCase() === 'SUCCESS' ? 'sign_in' : 'sign_in_failed';
  }
  if (lower.includes('mfa.factor.deactivate') || lower.includes('mfa.bypass')) {
    return 'idp_mfa_bypassed';
  }
  if (lower.includes('mfa') || lower.includes('factor')) return 'mfa_changed';
  if (
    lower.includes('privilege.grant') ||
    lower.includes('privilege.revoke') ||
    lower.includes('role')
  ) {
    return 'role_change';
  }
  if (lower.includes('api_token.create') || lower.includes('oauth2.token')) return 'key_created';
  if (lower.includes('api_token.revoke')) return 'key_revoked';
  if (lower.includes('policy')) return 'iam_policy_changed';
  return 'provider_change';
}

export async function collectOkta(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const origin = feed.origin ?? `https://${feed.resource}`;
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const headers = { Authorization: oktaAuthHeader(feed.credential) };
  const client = createProviderHttpClient({
    allowedOrigins: [origin],
    now,
    fetcher,
    ...(signal ? { signal } : {}),
  });

  const events: EventInput[] = [];

  // 1. System Log (/api/v1/logs)
  const params = new URLSearchParams({
    since: range.from.toISOString(),
    until: range.until.toISOString(),
    limit: '100',
    sortOrder: 'ASCENDING',
  });
  const logs = await client.requestJson(
    `${origin}/api/v1/logs?${params.toString()}`,
    { method: 'GET', headers },
    oktaLogSchema
  );
  for (const row of logs) {
    const result = row.outcome?.result?.toUpperCase();
    const outcome = result === 'FAILURE' ? 'failure' : result === 'DENY' ? 'denied' : 'success';
    const action = classifyOktaEvent(row.eventType, result);
    const actorId = row.actor?.id;
    const target = row.target?.[0];
    const ip = row.client?.ipAddress;
    events.push({
      source: feed.source,
      event_id: digest(`okta:log:${row.uuid}`),
      at: row.published,
      action,
      outcome,
      actor: actorId
        ? { kind: 'user', id: digest(`${feed.source}:${actorId}`) }
        : { kind: 'system' },
      ...(target?.id
        ? {
            target: {
              kind: (target.type ?? 'identity').toLowerCase().slice(0, 48),
              id: digest(`${feed.source}:${target.id}`),
            },
          }
        : {}),
      ...(ip && isAddress(ip) ? { ip } : {}),
      detail: { event_type: row.eventType.slice(0, 100) },
    });
  }

  // 2. MFA Enrollment Policy check (detect inactive MFA policies)
  try {
    const policies = await client.requestJson(
      `${origin}/api/v1/policies?type=MFA_ENROLL`,
      { method: 'GET', headers },
      oktaPoliciesSchema
    );
    const activeMfaPolicies = policies.filter((p) => p.status?.toUpperCase() === 'ACTIVE');
    if (policies.length > 0 && activeMfaPolicies.length === 0) {
      events.push({
        source: feed.source,
        event_id: digest(
          `okta:mfa-policy-inactive:${feed.resource}:${range.until.toISOString().slice(0, 10)}`
        ),
        at: range.until.toISOString(),
        action: 'idp_mfa_bypassed',
        outcome: 'failure',
        actor: { kind: 'system' },
        target: { kind: 'iam_principal', id: digest(feed.resource) },
        detail: { check: 'okta_mfa_enroll_active', active_policies: 0 },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 3. Super-admin role assignments check (sample top users' assigned admin roles)
  try {
    const admins = await client.requestJson(
      `${origin}/api/v1/users?limit=10&filter=${encodeURIComponent('status eq "ACTIVE"')}`,
      { method: 'GET', headers },
      oktaUsersSchema
    );
    for (const user of admins.slice(0, 3)) {
      const roles = await client.requestJson(
        `${origin}/api/v1/users/${encodeURIComponent(user.id)}/roles`,
        { method: 'GET', headers },
        oktaRolesSchema
      );
      for (const role of roles) {
        if (role.type === 'SUPER_ADMIN' && role.status === 'ACTIVE') {
          events.push({
            source: feed.source,
            event_id: digest(
              `okta:super-admin:${user.id}:${role.id}:${range.until.toISOString().slice(0, 10)}`
            ),
            at: range.until.toISOString(),
            action: 'role_change',
            outcome: 'success',
            actor: { kind: 'system' },
            target: { kind: 'user', id: digest(`${feed.source}:${user.id}`) },
            detail: { role_type: 'SUPER_ADMIN', posture: 'observed' },
          });
        }
      }
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  return { events, through: range.until };
}

export async function checkOktaHealth(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const origin = feed.origin ?? `https://${feed.resource}`;
    const client = createProviderHttpClient({
      allowedOrigins: [origin],
      now,
      fetcher,
      ...(signal ? { signal } : {}),
      maxRequests: 1,
    });
    await client.requestJson(
      `${origin}/api/v1/logs?limit=1`,
      { method: 'GET', headers: { Authorization: oktaAuthHeader(feed.credential) } },
      oktaLogSchema
    );
    return { ok: true, provider: 'okta' };
  } catch (error) {
    return {
      ok: false,
      provider: 'okta',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
