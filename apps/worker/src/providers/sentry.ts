// Read-only Sentry collector (https://sentry.io/api/0/* or verified regional origin).
// Collects security/error spike issues, release/deploy markers, and organization audit logs.
import type { EventAction, EventInput } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const sentryIssuesSchema = z
  .array(
    z.object({
      id: z.string().min(1).max(64),
      level: z.string().optional(),
      status: z.string().optional(),
      count: z.union([z.string(), z.number()]).optional(),
      lastSeen: z.iso.datetime({ offset: true }),
      project: z.object({ slug: z.string().optional() }).optional(),
      metadata: z.object({ type: z.string().optional() }).optional(),
    })
  )
  .max(50);

const sentryReleasesSchema = z
  .array(
    z.object({
      version: z.string().min(1).max(200),
      dateCreated: z.iso.datetime({ offset: true }),
      lastDeploy: z
        .object({
          environment: z.string().optional(),
          dateFinished: z.iso.datetime({ offset: true }).nullish(),
        })
        .nullish(),
    })
  )
  .max(20);

const sentryAuditSchema = z.object({
  rows: z
    .array(
      z.object({
        id: z.union([z.string(), z.number()]),
        event: z.string().min(1).max(120),
        dateCreated: z.iso.datetime({ offset: true }),
        actor: z.object({ id: z.string().optional() }).optional(),
        ipAddress: z.string().nullish(),
      })
    )
    .max(50),
});

function classifySentryAudit(event: string): EventAction {
  const lower = event.toLowerCase();
  if (lower.includes('token') || lower.includes('key')) return 'key_created';
  if (lower.includes('member') || lower.includes('role')) return 'role_change';
  return 'provider_change';
}

export async function collectSentry(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const origin = feed.origin ?? 'https://sentry.io';
  const [orgSlug, projectSlug] = feed.resource.split('/');
  if (!orgSlug) throw new ReadError('invalid_setting');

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

  // 1. Security / high-severity error spike issues
  const issueUrl = projectSlug
    ? `${origin}/api/0/projects/${encodeURIComponent(orgSlug)}/${encodeURIComponent(projectSlug)}/issues/?query=${encodeURIComponent('is:unresolved level:error')}&limit=25`
    : `${origin}/api/0/organizations/${encodeURIComponent(orgSlug)}/issues/?query=${encodeURIComponent('is:unresolved level:error')}&limit=25`;
  const issues = await client.requestJson(issueUrl, { method: 'GET', headers }, sentryIssuesSchema);
  for (const issue of issues) {
    const seenMs = Date.parse(issue.lastSeen);
    if (
      !Number.isFinite(seenMs) ||
      seenMs < range.from.getTime() ||
      seenMs > range.until.getTime()
    ) {
      continue;
    }
    const count = Number(issue.count ?? 1);
    events.push({
      source: feed.source,
      event_id: digest(`sentry:issue:${issue.id}:${issue.lastSeen}`),
      at: issue.lastSeen,
      action: 'risk_score_crossed',
      outcome: 'failure',
      actor: { kind: 'system' },
      target: {
        kind: (issue.project?.slug ?? 'sentry_project').slice(0, 64),
        id: digest(issue.id),
      },
      detail: {
        level: (issue.level ?? 'error').slice(0, 20),
        occurrences: Number.isFinite(count) ? count : 1,
      },
    });
  }

  // 2. Release & deploy tracking
  try {
    const releases = await client.requestJson(
      `${origin}/api/0/organizations/${encodeURIComponent(orgSlug)}/releases/?per_page=10`,
      { method: 'GET', headers },
      sentryReleasesSchema
    );
    for (const rel of releases) {
      const at = rel.lastDeploy?.dateFinished ?? rel.dateCreated;
      const atMs = Date.parse(at);
      if (!Number.isFinite(atMs) || atMs < range.from.getTime() || atMs > range.until.getTime()) {
        continue;
      }
      events.push({
        source: feed.source,
        event_id: digest(`sentry:release:${orgSlug}:${rel.version}:${at}`),
        at,
        action: rel.lastDeploy ? 'deployment_published' : 'deployment_recorded',
        outcome: 'success',
        actor: { kind: 'system' },
        target: { kind: 'release', id: digest(rel.version) },
        detail: {
          environment: (rel.lastDeploy?.environment ?? 'other').slice(0, 32),
        },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 3. Organization audit log
  try {
    const audit = await client.requestJson(
      `${origin}/api/0/organizations/${encodeURIComponent(orgSlug)}/audit-logs/`,
      { method: 'GET', headers },
      sentryAuditSchema
    );
    for (const row of audit.rows) {
      const atMs = Date.parse(row.dateCreated);
      if (!Number.isFinite(atMs) || atMs < range.from.getTime() || atMs > range.until.getTime()) {
        continue;
      }
      events.push({
        source: feed.source,
        event_id: digest(`sentry:audit:${String(row.id)}`),
        at: row.dateCreated,
        action: classifySentryAudit(row.event),
        outcome: 'success',
        actor: row.actor?.id
          ? { kind: 'user', id: digest(`${feed.source}:${row.actor.id}`) }
          : { kind: 'system' },
        target: { kind: 'sentry_org', id: digest(orgSlug) },
        detail: { event_type: row.event.slice(0, 80) },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  return { events, through: range.until };
}

export async function checkSentryHealth(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const origin = feed.origin ?? 'https://sentry.io';
    const orgSlug = feed.resource.split('/')[0];
    if (!orgSlug) return { ok: false, provider: 'sentry', error: 'invalid_setting' };
    const client = createProviderHttpClient({
      allowedOrigins: [origin],
      now,
      fetcher,
      ...(signal ? { signal } : {}),
      maxRequests: 1,
    });
    await client.requestJson(
      `${origin}/api/0/organizations/${encodeURIComponent(orgSlug)}/`,
      { method: 'GET', headers: { Authorization: 'Bearer ' + feed.credential } },
      z.object({ slug: z.string() })
    );
    return { ok: true, provider: 'sentry' };
  } catch (error) {
    return {
      ok: false,
      provider: 'sentry',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
