// Read-only Datadog collector (https://api.<site>/api/v2/*).
// Reads Cloud SIEM Security Monitoring Signals (/api/v2/security_monitoring/signals/search)
// and Audit Logs (/api/v2/audit/events/search) using DD-API-KEY + DD-APPLICATION-KEY headers.
import type { EventAction, EventInput } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const datadogSignalsSchema = z.object({
  data: z
    .array(
      z.object({
        id: z.string().min(1).max(200),
        attributes: z.object({
          timestamp: z.iso.datetime({ offset: true }),
          severity: z.string().optional(),
          status: z.string().optional(),
          workflow: z
            .object({ rule: z.object({ id: z.string().optional() }).optional() })
            .optional(),
        }),
      })
    )
    .max(100)
    .optional(),
});

const datadogAuditSchema = z.object({
  data: z
    .array(
      z.object({
        id: z.string().min(1).max(200),
        attributes: z.object({
          timestamp: z.iso.datetime({ offset: true }),
          attributes: z
            .object({
              evt: z
                .object({ name: z.string().optional(), outcome: z.string().optional() })
                .optional(),
              usr: z.object({ id: z.string().optional() }).optional(),
              asset: z
                .object({ type: z.string().optional(), id: z.string().optional() })
                .optional(),
            })
            .optional(),
        }),
      })
    )
    .max(100)
    .optional(),
});

function datadogHeaders(feed: RemoteFeed): Record<string, string> {
  const appKey = feed.options?.appKey;
  if (!appKey) throw new ReadError('invalid_setting');
  return {
    'DD-API-KEY': feed.credential,
    'DD-APPLICATION-KEY': appKey,
    'content-type': 'application/json',
  };
}

function classifyDatadogAudit(name: string): EventAction {
  const lower = name.toLowerCase();
  if (lower.includes('api_key') || lower.includes('application_key') || lower.includes('token')) {
    return 'key_created';
  }
  if (lower.includes('role') || lower.includes('permission')) return 'role_change';
  return 'provider_change';
}

export async function collectDatadog(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const origin = feed.origin ?? `https://api.${feed.resource}`;
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const headers = datadogHeaders(feed);
  const client = createProviderHttpClient({
    allowedOrigins: [origin],
    now,
    fetcher,
    ...(signal ? { signal } : {}),
  });

  const events: EventInput[] = [];

  // 1. Security Monitoring Signals
  const signalBody = JSON.stringify({
    filter: {
      from: range.from.toISOString(),
      to: range.until.toISOString(),
      query: 'status:(high OR critical OR medium)',
    },
    sort: 'timestamp',
    page: { limit: 50 },
  });
  const signals = await client.requestJson(
    `${origin}/api/v2/security_monitoring/signals/search`,
    { method: 'POST', headers, body: signalBody },
    datadogSignalsSchema
  );
  for (const row of signals.data ?? []) {
    const severity = (row.attributes.severity ?? row.attributes.status ?? 'medium')
      .toLowerCase()
      .slice(0, 20);
    const ruleId = row.attributes.workflow?.rule?.id;
    events.push({
      source: feed.source,
      event_id: digest(`datadog:signal:${row.id}`),
      at: row.attributes.timestamp,
      action: 'risk_score_crossed',
      outcome: 'failure',
      actor: { kind: 'system' },
      target: {
        kind: 'security_signal',
        id: digest(ruleId ?? row.id),
      },
      detail: { severity, signal_source: 'datadog_siem' },
    });
  }

  // 2. Audit Logs
  try {
    const auditBody = JSON.stringify({
      filter: {
        from: range.from.toISOString(),
        to: range.until.toISOString(),
      },
      sort: 'timestamp',
      page: { limit: 50 },
    });
    const audits = await client.requestJson(
      `${origin}/api/v2/audit/events/search`,
      { method: 'POST', headers, body: auditBody },
      datadogAuditSchema
    );
    for (const row of audits.data ?? []) {
      const inner = row.attributes.attributes;
      const evtName = inner?.evt?.name ?? 'audit';
      const outcome = inner?.evt?.outcome?.toLowerCase() === 'failure' ? 'failure' : 'success';
      const userId = inner?.usr?.id;
      const assetId = inner?.asset?.id;
      events.push({
        source: feed.source,
        event_id: digest(`datadog:audit:${row.id}`),
        at: row.attributes.timestamp,
        action: classifyDatadogAudit(evtName),
        outcome,
        actor: userId
          ? { kind: 'user', id: digest(`${feed.source}:${userId}`) }
          : { kind: 'system' },
        target: {
          kind: (inner?.asset?.type ?? 'datadog_asset').toLowerCase().slice(0, 48),
          ...(assetId ? { id: digest(assetId) } : {}),
        },
        detail: { event_name: evtName.slice(0, 80) },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  return { events, through: range.until };
}

export async function checkDatadogHealth(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const origin = feed.origin ?? `https://api.${feed.resource}`;
    const headers = datadogHeaders(feed);
    const client = createProviderHttpClient({
      allowedOrigins: [origin],
      now,
      fetcher,
      ...(signal ? { signal } : {}),
      maxRequests: 1,
    });
    await client.requestJson(
      `${origin}/api/v1/validate`,
      { method: 'GET', headers },
      z.object({ valid: z.literal(true) })
    );
    return { ok: true, provider: 'datadog' };
  } catch (error) {
    return {
      ok: false,
      provider: 'datadog',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
