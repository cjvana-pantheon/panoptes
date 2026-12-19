import { describe, expect, it } from 'vitest';
import {
  deploymentPill,
  desktopFeedItemSchema,
  desktopFeedTone,
  desktopManifestPill,
  monitorSourcesKpi,
  monitorSourcesSchema,
  githubMatchMeta,
  groupMonitorViews,
  parseDesktopSnapshot,
} from './desktop-feeds-api.js';

describe('desktop-feeds-api helpers and contracts', () => {
  it('parses desktop_feeds.list items with untrusted wrappers and extracts per-arch manifest summary', () => {
    const parsed = desktopFeedItemSchema.parse({
      id: '11111111-1111-4111-8111-111111111111',
      app_key: 'acme-console',
      repo_name: 'acme.example',
      tag_prefix: 'acme-console-v',
      feed_base_url: 'https://downloads.example.com/acme-console/latest',
      manifest_files: ['latest-arm64-mac.yml', 'latest-x64-mac.yml', 'latest-x64.yml'],
      enabled: true,
      last_checked_at: '2026-12-19T08:00:00.000Z',
      last_version: { untrusted: true, text: '1.5.0' },
      last_status: 'ok',
      last_snapshot: { untrusted: true, text: '{}' },
      created_at: '2026-12-19T00:00:00.000Z',
      updated_at: '2026-12-19T08:00:00.000Z',
      latest_check: {
        id: '22222222-2222-4222-8222-222222222222',
        feed_id: '11111111-1111-4111-8111-111111111111',
        checked_at: '2026-12-19T08:00:00.000Z',
        status: 'ok',
        live_version: { untrusted: true, text: '1.5.0' },
        github_release_tag: { untrusted: true, text: 'acme-console-v1.5.0' },
        diffs: { untrusted: true, text: '[]' },
        observed: {
          untrusted: true,
          text: JSON.stringify({
            github_release: { status: 'ok', tag: 'acme-console-v1.5.0' },
            manifests: {
              'latest-arm64-mac.yml': {
                status: 'ok',
                version: '1.5.0',
                github_manifest: 'matched',
                files: [{ url: 'AcmeConsole-1.5.0-arm64.zip', sha512_present: true }],
              },
              'latest-x64-mac.yml': {
                status: 'ok',
                version: '1.5.0',
                github_manifest: 'matched',
                files: [{ url: 'AcmeConsole-1.5.0-x64.zip', sha512_present: true }],
              },
              'latest-x64.yml': {
                status: 'drifted',
                version: '1.5.0',
                github_manifest: 'mismatch',
                files: [{ url: 'AcmeConsole-1.5.0.exe', sha512_present: false }],
              },
            },
          }),
        },
      },
    });

    const summary = parseDesktopSnapshot(parsed);
    expect(summary.githubStatus).toBe('ok');
    expect(summary.githubTag).toBe('acme-console-v1.5.0');
    expect(summary.manifests).toEqual([
      {
        file: 'latest-arm64-mac.yml',
        version: '1.5.0',
        status: 'ok',
        sha512Ok: true,
        githubMatch: 'matched',
      },
      {
        file: 'latest-x64-mac.yml',
        version: '1.5.0',
        status: 'ok',
        sha512Ok: true,
        githubMatch: 'matched',
      },
      {
        file: 'latest-x64.yml',
        version: '1.5.0',
        status: 'drifted',
        sha512Ok: false,
        githubMatch: 'mismatch',
      },
    ]);
    expect(desktopFeedTone('ok')).toBe('go');
    expect(desktopFeedTone('drifted')).toBe('stop');
    expect(desktopFeedTone('not_run')).toBe('warn');
    expect(githubMatchMeta('ok')).toEqual({ label: 'Matched', tone: 'go' });
    expect(githubMatchMeta('mismatch')).toEqual({ label: 'Hash mismatch', tone: 'stop' });
  });

  it('groups multi-env security_monitor views into Telemetry, Catalog, Webhooks, Cron and Shares', () => {
    const payload = monitorSourcesSchema.parse({
      as_of: '2026-12-19T08:00:00.000Z',
      sources: [
        {
          source: 'monitor-staging',
          label: 'staging',
          configured: true,
          last_run_at: '2026-12-19T07:59:00.000Z',
          last_outcome: 'collected',
          last_error_class: null,
          tls: 'verify-full',
          catalog_repo: 'acme.example',
          catalog_branch: 'staging',
          catalog_taken_at: '2026-12-19T07:55:00.000Z',
          catalog_run_at: '2026-12-19T07:55:00.000Z',
          catalog_outcome: 'read',
          catalog_error_class: null,
          catalog_counts: { tables: 20 },
          updated_at: '2026-12-19T07:59:00.000Z',
          views: [
            {
              view: 'auth_audit_entries',
              group: 'telemetry',
              last_collected_at: '2026-12-19T07:59:00.000Z',
              rows_read_last: 5,
              rows_read_total: '50',
              watermark_at: null,
              lag_seconds: 1,
              missing: false,
              error_class: null,
              initialised: true,
            },
            {
              view: 'catalog_rls_status',
              group: 'catalog',
              last_collected_at: '2026-12-19T07:59:00.000Z',
              rows_read_last: 10,
              rows_read_total: '10',
              watermark_at: null,
              lag_seconds: 0,
              missing: false,
              error_class: null,
              initialised: true,
            },
            {
              view: 'webhook_receipts',
              group: 'webhooks',
              last_collected_at: null,
              rows_read_last: 0,
              rows_read_total: '0',
              watermark_at: null,
              lag_seconds: null,
              missing: true,
              error_class: null,
              initialised: false,
            },
            {
              view: 'cron_jobs',
              group: 'cron',
              last_collected_at: null,
              rows_read_last: 0,
              rows_read_total: '0',
              watermark_at: null,
              lag_seconds: null,
              missing: false,
              error_class: 'timeout',
              initialised: false,
            },
            {
              view: 'share_lookup_events',
              group: 'shares',
              last_collected_at: '2026-12-19T07:59:00.000Z',
              rows_read_last: 2,
              rows_read_total: '12',
              watermark_at: null,
              lag_seconds: 3,
              missing: false,
              error_class: null,
              initialised: true,
            },
          ],
        },
      ],
    });
    const grouped = groupMonitorViews(payload.sources[0]!.views);
    expect(grouped.map((g) => [g.label, g.live, g.missing, g.failed])).toEqual([
      ['Telemetry', 1, 0, 0],
      ['Catalog', 1, 0, 0],
      ['Webhooks', 0, 1, 0],
      ['Cron', 0, 0, 1],
      ['Shares', 1, 0, 0],
    ]);
  });

  it('maps finding deployment_status to compact Prod/Staging/Ahead-of-prod pills and hides unknown', () => {
    expect(deploymentPill('live_in_prod')).toMatchObject({ label: 'Prod', tone: 'stop' });
    expect(deploymentPill('staging_only')).toMatchObject({ label: 'Staging', tone: 'warn' });
    expect(deploymentPill('ahead_of_prod')).toMatchObject({
      label: 'Ahead of prod',
      tone: 'neutral',
    });
    expect(deploymentPill('unknown')).toBeNull();
    expect(deploymentPill(undefined)).toBeNull();
  });

  it('branches per-arch manifest pills on status before sha512Ok and flags failing monitor sources', () => {
    const base = {
      file: 'latest-mac.yml',
      version: '1.5.0',
      sha512Ok: false,
      githubMatch: null,
    };
    expect(desktopManifestPill({ ...base, status: 'pending' })).toEqual({
      label: 'Pending',
      tone: 'neutral',
    });
    expect(
      desktopManifestPill({ ...base, status: 'not_run', reason: 'cloudflare_challenge' })
    ).toEqual({
      label: 'Not run (Cloudflare challenge)',
      tone: 'neutral',
    });
    expect(desktopManifestPill({ ...base, status: 'challenge' })).toEqual({
      label: 'Not run (Cloudflare challenge)',
      tone: 'neutral',
    });
    expect(desktopManifestPill({ ...base, status: 'not_run' })).toEqual({
      label: 'Not run',
      tone: 'neutral',
    });
    expect(desktopManifestPill({ ...base, status: 'missing' })).toEqual({
      label: 'Missing',
      tone: 'stop',
    });
    expect(desktopManifestPill({ ...base, status: 'off_origin' })).toEqual({
      label: 'Off-origin',
      tone: 'stop',
    });
    expect(desktopManifestPill({ ...base, status: 'invalid' })).toEqual({
      label: 'Invalid',
      tone: 'stop',
    });
    expect(desktopManifestPill({ ...base, status: 'too_large' })).toEqual({
      label: 'Invalid',
      tone: 'stop',
    });
    expect(desktopManifestPill({ ...base, status: 'error' })).toEqual({
      label: 'Fetch error',
      tone: 'stop',
    });
    expect(desktopManifestPill({ ...base, status: 'read_error' })).toEqual({
      label: 'Fetch error',
      tone: 'stop',
    });
    expect(desktopManifestPill({ ...base, status: 'drifted', sha512Ok: true })).toEqual({
      label: 'Hygiene drift',
      tone: 'stop',
    });
    expect(
      desktopManifestPill({ ...base, status: 'ok', sha512Ok: true, githubMatch: 'matched' })
    ).toEqual({
      label: 'SHA-512 OK',
      tone: 'go',
    });
    expect(
      desktopManifestPill({ ...base, status: 'ok', sha512Ok: true, githubMatch: 'mismatch' })
    ).toEqual({
      label: 'SHA-512 mismatch',
      tone: 'stop',
    });
    expect(
      desktopManifestPill({ ...base, status: 'ok', sha512Ok: true, githubMatch: 'not_run:timeout' })
    ).toEqual({
      label: 'SHA-512 OK (GH unverified)',
      tone: 'warn',
    });

    // Multi-env sources KPI reflects failure and partial health accurately.
    expect(
      monitorSourcesKpi(
        [
          { last_outcome: 'failed', catalog_outcome: 'failed' },
          { last_outcome: 'failed', catalog_outcome: 'read' },
        ],
        null
      )
    ).toEqual({ value: '2 failing', tone: 'stop' });
    expect(
      monitorSourcesKpi(
        [
          { last_outcome: 'collected', catalog_outcome: 'failed' },
          { last_outcome: 'collected', catalog_outcome: 'read' },
        ],
        null
      )
    ).toEqual({ value: '1/2 healthy', tone: 'stop' });
    expect(
      monitorSourcesKpi(
        [
          { last_outcome: 'collected', catalog_outcome: 'read' },
          { last_outcome: 'collected', catalog_outcome: null },
        ],
        null
      )
    ).toEqual({ value: '2 active', tone: 'go' });
    expect(monitorSourcesKpi([{ last_outcome: 'not_run', catalog_outcome: null }], null)).toEqual({
      value: '0/1 active',
      tone: 'warn',
    });
    expect(monitorSourcesKpi([], { configured: true, outcome: 'failed' })).toEqual({
      value: 'failed',
      tone: 'stop',
    });
    expect(monitorSourcesKpi([], null)).toEqual({ value: 'Off', tone: 'neutral' });
  });

  it('parses Cloudflare-challenged desktop feed checks cleanly as not_run with neutral challenge pills', () => {
    const parsed = desktopFeedItemSchema.parse({
      id: '33333333-3333-4333-8333-333333333333',
      app_key: 'acme-studio',
      repo_name: 'acme.example',
      tag_prefix: 'acme-studio-v',
      feed_base_url: 'https://downloads.example.com/acme-studio/latest',
      manifest_files: ['latest-mac.yml', 'latest.yml'],
      enabled: true,
      last_checked_at: '2026-12-19T09:00:00.000Z',
      last_version: null,
      last_status: 'not_run',
      last_snapshot: { untrusted: true, text: '{}' },
      created_at: '2026-12-19T00:00:00.000Z',
      updated_at: '2026-12-19T09:00:00.000Z',
      latest_check: {
        id: '44444444-4444-4444-8444-444444444444',
        feed_id: '33333333-3333-4333-8333-333333333333',
        checked_at: '2026-12-19T09:00:00.000Z',
        status: 'not_run',
        live_version: null,
        github_release_tag: null,
        diffs: { untrusted: true, text: '[]' },
        observed: {
          untrusted: true,
          text: JSON.stringify({
            github_release: { status: 'not_run' },
            manifests: {
              'latest-mac.yml': {
                status: 'not_run',
                reason: 'cloudflare_challenge',
                http_status: 403,
              },
              'latest.yml': {
                status: 'not_run',
                reason: 'cloudflare_challenge',
                http_status: 403,
              },
            },
          }),
        },
      },
    });
    const summary = parseDesktopSnapshot(parsed);
    expect(summary.githubStatus).toBe('not_run');
    expect(summary.manifests).toEqual([
      {
        file: 'latest-mac.yml',
        version: null,
        status: 'not_run',
        reason: 'cloudflare_challenge',
        sha512Ok: false,
        githubMatch: null,
      },
      {
        file: 'latest.yml',
        version: null,
        status: 'not_run',
        reason: 'cloudflare_challenge',
        sha512Ok: false,
        githubMatch: null,
      },
    ]);
    for (const manifest of summary.manifests) {
      expect(desktopManifestPill(manifest)).toEqual({
        label: 'Not run (Cloudflare challenge)',
        tone: 'neutral',
      });
    }
  });
});
