import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { findingStatusLabel, findingStatusTitle, findingStatusTone } from './finding-status.js';
import {
  buildRetireAnnouncement,
  generateRetirementIdempotencyKey,
  retireFindingsResultSchema,
  retirementPreviewSchema,
  validateRetirementReason,
} from './repositories-retirement.js';

const ut = (text: string) => ({ untrusted: true as const, text });

describe('finding status presentation', () => {
  it('renders retired with a neutral/muted tone distinct from green fixed', () => {
    expect(findingStatusTone('fixed')).toBe('go');
    expect(findingStatusTone('retired')).toBe('neutral');
    expect(findingStatusTone('retired')).not.toBe('go');
    expect(findingStatusLabel('retired')).toBe('Retired');
    expect(findingStatusLabel('fixed')).toBe('Fixed');
    expect(findingStatusTitle('retired')).toContain('not a code fix');
    expect(findingStatusTitle('fixed')).toBeUndefined();
  });
});

describe('repository retirement UI client helpers', () => {
  it('validates preview and execute responses including unwatched repos and detached PRs', () => {
    const digest = 'a'.repeat(64);
    const preview = retirementPreviewSchema.parse({
      repo: 'acme/postshow',
      watched: false,
      watch_enabled: null,
      include_pulls: true,
      counts: {
        repo_active: 2,
        pull_active: 3,
        detached_pull_active: 2,
        total_active: 5,
        overdue_active: 2,
        already_closed: 4,
        already_retired: 1,
      },
      by_severity: { critical: 1, high: 2, medium: 2, low: 0, info: 0 },
      linked_pulls: [
        {
          asset_key: 'pull:acme/postshow#42',
          pull_number: 42,
          detached: true,
          active_count: 2,
          overdue_count: 1,
        },
      ],
      overdue_finding_ids: ['00000000-0000-4000-8000-000000000001'],
      overdue_truncated: false,
      items: [
        {
          id: '00000000-0000-4000-8000-000000000001',
          title: ut('Legacy secret exposure'),
          severity: 'critical',
          status: 'open',
          asset_key: 'pull:acme/postshow#42',
          overdue: true,
          due_at: '2026-12-01T00:00:00.000Z',
          source: 'scanner',
          rule_id: 'gitleaks:generic-api-key',
        },
      ],
      next_cursor: null,
      scope_digest: digest,
    });
    expect(preview.watched).toBe(false);
    expect(preview.counts.detached_pull_active).toBe(2);

    const result = retireFindingsResultSchema.parse({
      run_id: '00000000-0000-4000-8000-000000000010',
      repo: 'acme/postshow',
      include_pulls: true,
      replayed: false,
      retired_count: 5,
      skipped_already_closed: 4,
      retired_finding_ids: ['00000000-0000-4000-8000-000000000001'],
      scope_digest: digest,
      reason: ut('Repository decommissioned after Q4 migration'),
      retired_at: '2026-12-20T18:00:00.000Z',
    });
    expect(buildRetireAnnouncement(result)).toBe(
      'Retired 5 active findings for acme/postshow (4 already closed left untouched).'
    );
    expect(buildRetireAnnouncement({ ...result, replayed: true, skipped_already_closed: 0 })).toBe(
      'Replayed retirement for acme/postshow: 5 active findings retired.'
    );
  });

  it('validates retirement reasons and produces safe idempotency keys', () => {
    expect(validateRetirementReason('   short ')).not.toBeNull();
    expect(validateRetirementReason('a'.repeat(501))).not.toBeNull();
    expect(validateRetirementReason('Repository archived after sunset.')).toBeNull();

    const key = generateRetirementIdempotencyKey();
    expect(key.length).toBeGreaterThanOrEqual(8);
    expect(key.length).toBeLessThanOrEqual(128);
    expect(key).toMatch(/^retire-[A-Za-z0-9-]+$/);
  });

  it('keeps every HTML5 input pattern attribute across site screens valid under RegExp /v mode', () => {
    const screensDir = dirname(fileURLToPath(import.meta.url));
    const tsxFiles = readdirSync(screensDir).filter((name) => name.endsWith('.tsx'));
    let checked = 0;
    for (const file of tsxFiles) {
      const source = readFileSync(join(screensDir, file), 'utf8');
      for (const match of source.matchAll(/pattern="([^"]+)"/g)) {
        const raw = match[1];
        if (raw === undefined) continue;
        checked += 1;
        expect(() => new RegExp(raw, 'v'), `${file}: invalid /v pattern ${raw}`).not.toThrow();
      }
    }
    expect(checked).toBeGreaterThan(0);
    const repoPattern = new RegExp('^[A-Za-z0-9._\\-]+(?:\\/[A-Za-z0-9._\\-]+)*$', 'v');
    expect(repoPattern.test('acme/legacy-app')).toBe(true);
    expect(repoPattern.test('acme/web_app.v2')).toBe(true);
    expect(repoPattern.test('acme/legacy app')).toBe(false);
    expect(repoPattern.test('/acme/legacy-app')).toBe(false);
  });
});
