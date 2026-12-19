import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { fileFinding } from './findings.js';
import { invoke } from './index.js';
import { repositoryAsset } from './intake.js';
import { NOW, ctxFor, expectCode, tokenActor } from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000a1', ['read']);
const TRIAGER = tokenActor('00000000-0000-4000-8000-0000000000a2', ['triage']);

describe('intel capabilities', () => {
  it('searches advisories with signals, match counts, filters and pagination, and reads detail', () =>
    withRuntimeTestDb(async (app) => {
      const [repo] = await app<{ id: string }[]>`
        insert into repos (name, url, branches)
        values ('lantern/shop', '/srv/git/shop.git', ${['main']}) returning id`;
      const [crit] = await app<{ id: string }[]>`
        insert into intel_items (key, identifiers, title, summary, affected, severity, sources, review_state)
        values ('GHSA-crit-0001-0001', ${app.json(['GHSA-crit-0001-0001', 'CVE-2026-1001'])}::jsonb,
          'Critical flaw in lodash', 'Details about lodash',
          ${app.json([{ ecosystem: 'npm', package: 'lodash', ranges: [], versions: ['4.17.20'] }])}::jsonb,
          'critical', ${app.json(['osv'])}::jsonb, 'matched')
        returning id`;
      const [med] = await app<{ id: string }[]>`
        insert into intel_items (key, identifiers, title, summary, affected, severity, sources, review_state)
        values ('GHSA-med-0002-0002', ${app.json(['GHSA-med-0002-0002', 'CVE-2026-1002'])}::jsonb,
          'Moderate flaw in glob', null, '[]'::jsonb, 'medium', ${app.json(['osv'])}::jsonb, 'matched')
        returning id`;
      await app`
        insert into intel_items (key, identifiers, title, severity, review_state)
        values ('GHSA-unmatched-0003', '["GHSA-unmatched-0003"]'::jsonb, 'Unused advisory', 'low', 'matched')`;
      await app`
        insert into intel_signals (cve, kev, epss, exploit_sources, exploit_at)
        values ('CVE-2026-1001', true, 0.85, ${['exploit_db', 'nuclei_templates']}::text[], ${NOW}),
               ('CVE-2026-1002', false, 0.02, '{}'::text[], null)`;
      let findingId = '';
      await app.begin(async (tx) => {
        await repositoryAsset(tx, 'lantern/shop', NOW);
        const filed = await fileFinding(
          tx,
          NOW,
          {
            source: 'intel',
            rule_id: 'GHSA-crit-0001-0001',
            asset_key: 'repo:lantern/shop',
            severity: 'high',
            title: 'lodash is affected',
            anchor: 'npm/lodash',
            evidence: {
              scope: 'dev',
              shipped_in: ['tools/dev'],
              fixed_version: '4.17.21',
              lowered: { from: 'critical', reason: 'dev_only' },
            },
          },
          true
        );
        findingId = filed.filed.id;
      });
      await app`
        insert into intel_matches (repo_id, intel_item_id, ecosystem, package, state, versions, finding_id)
        values (${repo!.id}, ${crit!.id}, 'npm', 'lodash', 'open', '{"main":["4.17.20"]}'::jsonb, ${findingId}),
               (${repo!.id}, ${med!.id}, 'npm', 'glob', 'suppressed', '{"main":["7.0.0"]}'::jsonb, null)`;

      const listSchema = z.object({
        items: z.array(
          z.object({
            key: z.string(),
            title: z.object({ untrusted: z.literal(true), text: z.string() }),
            kev: z.boolean(),
            epss: z.number().nullable(),
            matches: z.object({
              open: z.int(),
              awaiting_promotion: z.int(),
              suppressed: z.int(),
              gone: z.int(),
            }),
          })
        ),
        next_cursor: z.string().nullable(),
      });

      const matched = listSchema.parse(await invoke(ctxFor(app, READER), 'intel.search', {}));
      expect(matched.items.map((i) => i.key)).toEqual([
        'GHSA-crit-0001-0001',
        'GHSA-med-0002-0002',
      ]);
      expect(matched.items[0]).toMatchObject({
        kev: true,
        epss: 0.85,
        matches: { open: 1, awaiting_promotion: 0, suppressed: 0, gone: 0 },
      });

      const page1 = listSchema.parse(
        await invoke(ctxFor(app, READER), 'intel.search', { matched_only: false, limit: 2 })
      );
      expect(page1.items).toHaveLength(2);
      expect(page1.next_cursor).not.toBeNull();
      const page2 = listSchema.parse(
        await invoke(ctxFor(app, READER), 'intel.search', {
          matched_only: false,
          limit: 2,
          cursor: page1.next_cursor ?? undefined,
        })
      );
      expect(page2.items.map((i) => i.key)).toEqual(['GHSA-unmatched-0003']);
      expect(page2.next_cursor).toBeNull();

      expect(
        listSchema.parse(
          await invoke(ctxFor(app, READER), 'intel.search', { exploited: true, q: 'lodash' })
        ).items
      ).toHaveLength(1);

      const detail = z
        .object({
          key: z.string(),
          title: z.object({ untrusted: z.literal(true), text: z.string() }),
          signals: z.array(
            z.object({ cve: z.string(), kev: z.boolean(), exploit_sources: z.array(z.string()) })
          ),
          matches: z.array(
            z.object({
              repo: z.string(),
              finding_severity: z.string().nullable(),
              scope: z.string().nullable(),
              fixed_version: z.object({ untrusted: z.literal(true), text: z.string() }).nullable(),
              lowered_from: z.string().nullable(),
              lowered_reason: z.string().nullable(),
            })
          ),
        })
        .parse(await invoke(ctxFor(app, READER), 'intel.get', { key: 'GHSA-crit-0001-0001' }));
      expect(detail.signals).toEqual([
        { cve: 'CVE-2026-1001', kev: true, exploit_sources: ['exploit_db', 'nuclei_templates'] },
      ]);
      expect(detail.matches[0]).toMatchObject({
        repo: 'lantern/shop',
        finding_severity: 'high',
        scope: 'dev',
        fixed_version: { untrusted: true, text: '4.17.21' },
        lowered_from: 'critical',
        lowered_reason: 'dev_only',
      });

      await expectCode(
        invoke(ctxFor(app, READER), 'intel.get', { key: 'GHSA-missing' }),
        'not_found'
      );
      await expectCode(invoke(ctxFor(app, TRIAGER), 'intel.search', {}), 'forbidden');
    }));
});
