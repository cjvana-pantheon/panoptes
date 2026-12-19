// Read-only Google Workspace Admin SDK Reports API collector
// (https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/*).
// Collects login, admin, token (OAuth grants), and Drive external sharing audit logs.
import { isAddress } from '@panoptes/capabilities';
import type { EventAction, EventInput } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import { exchangeGoogleAccessToken } from './gcp.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const ADMIN_ORIGIN = 'https://admin.googleapis.com';
const GWORKSPACE_SCOPES = ['https://www.googleapis.com/auth/admin.reports.audit.readonly'] as const;

const APPLICATIONS = ['login', 'admin', 'token', 'drive'] as const;
type WorkspaceApplication = (typeof APPLICATIONS)[number];

const reportsActivitySchema = z.object({
  nextPageToken: z.string().max(2048).optional(),
  items: z
    .array(
      z.object({
        id: z.object({
          time: z.iso.datetime({ offset: true }),
          uniqueQualifier: z.string().min(1).max(160),
          applicationName: z.string().optional(),
        }),
        actor: z
          .object({
            email: z.string().optional(),
            profileId: z.string().optional(),
          })
          .optional(),
        ipAddress: z.string().optional(),
        events: z
          .array(
            z.object({
              type: z.string().optional(),
              name: z.string().min(1).max(120),
              parameters: z
                .array(
                  z.object({
                    name: z.string(),
                    value: z.string().optional(),
                    boolValue: z.boolean().optional(),
                  })
                )
                .optional(),
            })
          )
          .max(50),
      })
    )
    .max(100)
    .optional(),
});

function classifyWorkspaceEvent(
  app: WorkspaceApplication,
  eventName: string
): { action: EventAction; outcome: 'success' | 'failure' } {
  const lower = eventName.toLowerCase();
  if (app === 'login') {
    if (lower.includes('failure') || lower.includes('suspicious')) {
      return { action: 'sign_in_failed', outcome: 'failure' };
    }
    if (lower.includes('2sv_disable') || lower.includes('gov_attack')) {
      return { action: 'idp_mfa_bypassed', outcome: 'failure' };
    }
    if (lower.includes('2sv') || lower.includes('mfa')) {
      return { action: 'mfa_changed', outcome: 'success' };
    }
    return { action: 'sign_in', outcome: 'success' };
  }
  if (app === 'admin') {
    if (lower.includes('role') || lower.includes('privilege')) {
      return { action: 'role_change', outcome: 'success' };
    }
    return { action: 'admin_action', outcome: 'success' };
  }
  if (app === 'token') {
    if (lower.includes('revoke')) return { action: 'key_revoked', outcome: 'success' };
    return { action: 'key_created', outcome: 'success' };
  }
  // Drive sharing events
  if (lower.includes('change_user_access') || lower.includes('change_document_visibility')) {
    return { action: 'share_created', outcome: 'success' };
  }
  return { action: 'provider_change', outcome: 'success' };
}

export async function collectGoogleWorkspace(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const token = await exchangeGoogleAccessToken({
    feed,
    scopes: GWORKSPACE_SCOPES,
    now,
    fetcher,
    ...(feed.options?.subject ? { subject: feed.options.subject } : {}),
    ...(signal ? { signal } : {}),
  });
  const headers = { Authorization: 'Bearer ' + token };
  const client = createProviderHttpClient({
    allowedOrigins: [ADMIN_ORIGIN],
    now,
    fetcher,
    ...(signal ? { signal } : {}),
  });

  const events: EventInput[] = [];
  for (const app of APPLICATIONS) {
    const params = new URLSearchParams({
      startTime: range.from.toISOString(),
      endTime: range.until.toISOString(),
      maxResults: '50',
      ...(feed.resource !== 'my_customer' ? { customerId: feed.resource.toUpperCase() } : {}),
    });
    const res = await client.requestJson(
      `${ADMIN_ORIGIN}/admin/reports/v1/activity/users/all/applications/${app}?${params.toString()}`,
      { method: 'GET', headers },
      reportsActivitySchema
    );
    for (const item of res.items ?? []) {
      const actorRaw = item.actor?.profileId ?? item.actor?.email?.toLowerCase();
      for (const [idx, ev] of item.events.entries()) {
        if (
          app === 'drive' &&
          ![
            'change_user_access',
            'change_document_visibility',
            'change_document_access_scope',
          ].includes(ev.name)
        ) {
          continue;
        }
        const classified = classifyWorkspaceEvent(app, ev.name);
        const visibility = ev.parameters?.find((p) => p.name === 'visibility')?.value;
        events.push({
          source: feed.source,
          event_id: digest(`gws:${app}:${item.id.uniqueQualifier}:${idx}`),
          at: item.id.time,
          action: classified.action,
          outcome: classified.outcome,
          actor: actorRaw
            ? { kind: 'user', id: digest(`${feed.source}:${actorRaw}`) }
            : { kind: 'system' },
          target: { kind: `workspace_${app}` },
          ...(item.ipAddress && isAddress(item.ipAddress) ? { ip: item.ipAddress } : {}),
          detail: {
            application: app,
            event_name: ev.name.slice(0, 80),
            ...(visibility ? { visibility: visibility.slice(0, 48) } : {}),
          },
        });
      }
    }
  }

  return { events, through: range.until };
}

export async function checkGoogleWorkspaceHealth(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const token = await exchangeGoogleAccessToken({
      feed,
      scopes: GWORKSPACE_SCOPES,
      now,
      fetcher,
      ...(feed.options?.subject ? { subject: feed.options.subject } : {}),
      ...(signal ? { signal } : {}),
    });
    const client = createProviderHttpClient({
      allowedOrigins: [ADMIN_ORIGIN],
      now,
      fetcher,
      ...(signal ? { signal } : {}),
      maxRequests: 1,
    });
    await client.requestJson(
      `${ADMIN_ORIGIN}/admin/reports/v1/activity/users/all/applications/login?maxResults=1`,
      { method: 'GET', headers: { Authorization: 'Bearer ' + token } },
      reportsActivitySchema
    );
    return { ok: true, provider: 'google_workspace' };
  } catch (error) {
    return {
      ok: false,
      provider: 'google_workspace',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
