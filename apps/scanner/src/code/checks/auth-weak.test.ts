// D4: supabase-auth-weak is information, and says supabase/config.toml drives the local stack only;
// a finding stored at medium before moves to info at the next scan, it does not double.

import { fileFinding } from '@panoptes/capabilities';
import type { Severity } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { CHECKS } from './platform.js';
import { checkFiles } from './files.js';

const CONFIG = ['[auth]', 'minimum_password_length = 6', ''].join('\n');

describe('supabase-auth-weak (D4)', () => {
  it('is information that names the local stack', () => {
    expect(CHECKS['supabase-auth-weak'].severity).toBe('info');
    expect(CHECKS['supabase-auth-weak'].description).toContain('drives the local stack only');
  });

  it('moves a finding stored at medium to info instead of filing a second one', () =>
    withRuntimeTestDb(async (db) => {
      const [hit] = await checkFiles({
        paths: ['supabase/config.toml'],
        read: () => Promise.resolve(CONFIG),
      });
      if (hit === undefined) throw new Error('no hit');
      const at = new Date('2026-12-11T15:00:00.000Z');
      await db`
        insert into assets (kind, key, name, first_seen_at, last_seen_at)
        values ('branch', 'branch:repo1:main', 'repo1 main', ${at}, ${at})`;
      const filing = (severity: Severity) =>
        db.begin((tx) =>
          fileFinding(tx, at, {
            source: 'scanner',
            rule_id: `panoptes:${hit.check}`,
            asset_key: 'branch:repo1:main',
            title: hit.title,
            severity,
            anchor: hit.anchor,
          })
        );
      await filing('medium');
      // As the scan files it now: with the check's own severity.
      await filing(CHECKS['supabase-auth-weak'].severity);
      const rows = await db<{ severity: string }[]>`
        select severity from findings where rule_id = 'panoptes:supabase-auth-weak'`;
      expect(rows).toEqual([{ severity: 'info' }]);
    }));
});
