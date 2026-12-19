// Read-only Auth0 Management API collector (https://<tenant>.auth0.com/api/v2/*).
// Reads tenant logs (/api/v2/logs), Guardian MFA factors, and connection security settings.
import { isAddress } from '@panoptes/capabilities';
import type { EventAction, EventInput } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const auth0LogsSchema = z
  .array(
    z.object({
      log_id: z.string().min(1).max(160),
      date: z.iso.datetime({ offset: true }),
      type: z.string().min(1).max(32),
      user_id: z.string().optional(),
      ip: z.string().optional(),
      client_id: z.string().optional(),
    })
  )
  .max(100);

const auth0FactorsSchema = z
  .array(
    z.object({
      name: z.string().min(1).max(64),
      enabled: z.boolean(),
    })
  )
  .max(50);

const auth0ConnectionsSchema = z
  .array(
    z.object({
      id: z.string().min(1).max(128),
      name: z.string().min(1).max(160),
      strategy: z.string().min(1).max(64),
      options: z
        .object({
          brute_force_protection: z.boolean().optional(),
          disable_signup: z.boolean().optional(),
        })
        .optional(),
    })
  )
  .max(50);

function classifyAuth0LogType(type: string): {
  action: EventAction;
  outcome: 'success' | 'failure' | 'denied';
} {
  switch (type) {
    case 's':
    case 'seacft':
    case 'sapi':
      return { action: 'sign_in', outcome: 'success' };
    case 'f':
    case 'fp':
    case 'fu':
    case 'fcoa':
      return { action: 'sign_in_failed', outcome: 'failure' };
    case 'limit_wc':
    case 'limit_mu':
      return { action: 'sign_in_failed', outcome: 'denied' };
    case 'gd_unenroll':
    case 'gd_recovery_failed':
      return { action: 'idp_mfa_bypassed', outcome: 'failure' };
    case 'gd_enrollment_complete':
      return { action: 'mfa_changed', outcome: 'success' };
    case 'sdu':
      return { action: 'delete', outcome: 'success' };
    case 'fapi':
      return { action: 'admin_action', outcome: 'failure' };
    default:
      return { action: 'provider_change', outcome: type.startsWith('f') ? 'failure' : 'success' };
  }
}

export async function collectAuth0(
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

  const headers = { Authorization: 'Bearer ' + feed.credential };
  const client = createProviderHttpClient({
    allowedOrigins: [origin],
    now,
    fetcher,
    ...(signal ? { signal } : {}),
  });

  const events: EventInput[] = [];

  // 1. Tenant Logs (/api/v2/logs)
  const query = `date:[${range.from.toISOString()} TO ${range.until.toISOString()}]`;
  const params = new URLSearchParams({
    q: query,
    per_page: '100',
    sort: 'date:1',
  });
  const logs = await client.requestJson(
    `${origin}/api/v2/logs?${params.toString()}`,
    { method: 'GET', headers },
    auth0LogsSchema
  );
  for (const row of logs) {
    const classified = classifyAuth0LogType(row.type);
    events.push({
      source: feed.source,
      event_id: digest(`auth0:log:${row.log_id}`),
      at: row.date,
      action: classified.action,
      outcome: classified.outcome,
      actor: row.user_id
        ? { kind: 'user', id: digest(`${feed.source}:${row.user_id}`) }
        : { kind: 'anonymous' },
      ...(row.client_id
        ? { target: { kind: 'api_key', id: digest(`${feed.source}:${row.client_id}`) } }
        : {}),
      ...(row.ip && isAddress(row.ip) ? { ip: row.ip } : {}),
      detail: { log_type: row.type },
    });
  }

  // 2. Guardian MFA factors check
  try {
    const factors = await client.requestJson(
      `${origin}/api/v2/guardian/factors`,
      { method: 'GET', headers },
      auth0FactorsSchema
    );
    const enabledCount = factors.filter((f) => f.enabled).length;
    if (factors.length > 0 && enabledCount === 0) {
      events.push({
        source: feed.source,
        event_id: digest(
          `auth0:mfa-disabled:${feed.resource}:${range.until.toISOString().slice(0, 10)}`
        ),
        at: range.until.toISOString(),
        action: 'idp_mfa_bypassed',
        outcome: 'failure',
        actor: { kind: 'system' },
        target: { kind: 'iam_principal', id: digest(feed.resource) },
        detail: { check: 'auth0_guardian_mfa_enabled', enabled_factors: 0 },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 3. Connection settings (detect disabled brute-force protection on db connections)
  try {
    const connections = await client.requestJson(
      `${origin}/api/v2/connections?per_page=25`,
      { method: 'GET', headers },
      auth0ConnectionsSchema
    );
    for (const conn of connections) {
      if (conn.strategy === 'auth0' && conn.options?.brute_force_protection === false) {
        events.push({
          source: feed.source,
          event_id: digest(`auth0:conn-bfp:${conn.id}:${range.until.toISOString().slice(0, 10)}`),
          at: range.until.toISOString(),
          action: 'iam_policy_changed',
          outcome: 'failure',
          actor: { kind: 'system' },
          target: { kind: 'connection', id: digest(conn.id) },
          detail: { strategy: conn.strategy, brute_force_protection: false },
        });
      }
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  return { events, through: range.until };
}

export async function checkAuth0Health(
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
      `${origin}/api/v2/logs?per_page=1`,
      { method: 'GET', headers: { Authorization: 'Bearer ' + feed.credential } },
      auth0LogsSchema
    );
    return { ok: true, provider: 'auth0' };
  } catch (error) {
    return {
      ok: false,
      provider: 'auth0',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
