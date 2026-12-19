// findings.file and the rule names kept for the desk scanner: a person or a token cannot file
// under them, the platform itself can, and every other rule of the posture source is still open.

import { randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { Actor } from './define.js';
import {
  DEEP_AUDIT_RULE_KEPT,
  SCANNER_RULE_KEPT,
  findingsGet,
  findingsSearch,
  isScannerRule,
} from './findings.js';
import { invoke } from './index.js';
import { NOW, SYSTEM, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

const filed = z.object({ id: z.guid(), created: z.boolean(), status: z.string() });
const item = (rule: string, extra: Record<string, unknown> = {}) => ({
  source: 'posture',
  rule_id: rule,
  asset_key: 'repo:lantern/shop',
  severity: 'medium',
  title: 'Filed by hand',
  ...extra,
});

async function actors(db: Sql): Promise<{ admin: Actor; member: Actor; token: Actor }> {
  const admin: Actor = { kind: 'account', id: await insertAccount(db), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(db, { role: 'member' }),
    scopes: ['run', 'read'],
  };
  await invoke(ctxFor(db, admin), 'assets.upsert', {
    kind: 'repo',
    key: 'repo:lantern/shop',
    name: 'lantern/shop',
  });
  return { admin, member, token: tokenActor(randomUUID(), ['run']) };
}

describe('findings.file and the scanner rule names', () => {
  it('tells the rule names the scanner files under from every other', () => {
    for (const rule of [
      'dependabot:alerts_enabled',
      'github:visibility',
      'inventory:not_parsed',
      'surface:hsts-missing',
      'discovery:repo-not-watched',
      'discovery:host-not-watched',
      'drift:rls_off_live',
      'ciem:table_missing_rls',
      'dspm:exposed_pii',
      'probe:unauthenticated_access',
      'hosted_drift:missing_csp',
      'crawl:missing_csp',
    ])
      expect(isScannerRule('posture', rule), rule).toBe(true);
    for (const rule of [
      'GitHub:Visibility',
      'INVENTORY:not_parsed',
      'Dependabot:x',
      'SURFACE:csp-missing',
      'DISCOVERY:host-not-watched',
      'DRIFT:not_live',
      'CIEM:definer_missing_search_path',
      'DSPM:exposed_credentials',
      'Probe:server_error',
      'Hosted_Drift:supabase_auth',
      'CRAWL:server_error',
    ])
      expect(isScannerRule('posture', rule), rule).toBe(true);
    for (const rule of ['eol:nodejs', 'EOL:python', 'supply:yanked', 'SUPPLY:removed'])
      expect(isScannerRule('scanner', rule), rule).toBe(true);
    expect(isScannerRule('intel', 'GHSA-1111-2222-3333')).toBe(true);
    for (const rule of [
      'manual:review',
      'github.dependabot',
      'githubs:x',
      'inventory',
      'x:github:y',
    ])
      expect(isScannerRule('posture', rule), rule).toBe(false);
    // The posture names are kept under posture; code, eol and supply names are kept under scanner.
    expect(isScannerRule('scanner', 'github:visibility')).toBe(false);
    expect(isScannerRule('scanner', 'ci:example')).toBe(false);
    for (const rule of [
      'opengrep:panoptes-ts-eval',
      'gitleaks:generic-api-key',
      'panoptes:supabase-rls-missing',
      'history:generic-api-key',
      'OpenGrep:panoptes-ts-eval',
      'PANOPTES:ai-no-kill-switch',
    ])
      expect(isScannerRule('scanner', rule), rule).toBe(true);
    for (const rule of ['ci:opengrep-rule', 'custom:rule', 'opengreps:x'])
      expect(isScannerRule('scanner', rule), rule).toBe(false);
    expect(isScannerRule('posture', 'opengrep:panoptes-ts-eval')).toBe(false);
    // Deep audit rule names are kept under deep_analysis for the scanner only.
    expect(isScannerRule('deep_analysis', 'deep_audit:missing-auth')).toBe(true);
    expect(isScannerRule('deep_analysis', 'DEEP_AUDIT:sqli')).toBe(true);
    expect(isScannerRule('deep_analysis', 'manual:review')).toBe(false);
    expect(isScannerRule('scanner', 'deep_audit:missing-auth')).toBe(false);
  });

  it('refuses deep_audit: under deep_analysis for people and tokens, and allows system', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member, token } = await actors(db);
      for (const actor of [admin, member, token]) {
        const refused = await expectCode(
          invoke(ctxFor(db, actor), 'findings.file', {
            ...item('deep_audit:missing-auth'),
            source: 'deep_analysis',
          }),
          'invalid_input'
        );
        expect(refused.message, actor.kind).toBe(DEEP_AUDIT_RULE_KEPT);
      }
      const own = filed.parse(
        await invoke(ctxFor(db, SYSTEM, NOW), 'findings.file', {
          ...item('deep_audit:missing-auth'),
          source: 'deep_analysis',
        })
      );
      expect(own.created).toBe(true);
    }));

  it('clears scanner suppressed_by marker when a human triages a finding', () =>
    withRuntimeTestDb(async (db) => {
      const { admin } = await actors(db);
      const created = filed.parse(
        await invoke(ctxFor(db, SYSTEM, NOW), 'findings.file', {
          ...item('panoptes:supabase-rls-missing'),
          source: 'scanner',
          evidence: { suppressed_by: 'mark', note: 'scanner mark' },
        })
      );
      await invoke(ctxFor(db, admin, NOW), 'findings.triage', {
        id: created.id,
        status: 'false_positive',
        reason: 'Human analyst verified safe',
      });
      const [row] = await db<{ status: string; evidence: Record<string, unknown> }[]>`
        select status, evidence from findings where id = ${created.id}`;
      expect(row).toEqual({
        status: 'false_positive',
        evidence: { note: 'scanner mark' },
      });
    }));

  it('refuses a scanner rule name for a person and for a token, and stores nothing', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member, token } = await actors(db);
      for (const actor of [admin, member, token]) {
        for (const [source, rule] of [
          ['posture', 'github:visibility'],
          ['posture', 'dependabot:alerts_enabled'],
          ['posture', 'inventory:not_parsed'],
          ['posture', 'surface:hsts-missing'],
          ['posture', 'discovery:repo-not-watched'],
          ['posture', 'drift:rls_off_live'],
          ['posture', 'ciem:table_missing_rls'],
          ['posture', 'dspm:exposed_pii'],
          ['posture', 'probe:unauthenticated_access'],
          ['posture', 'hosted_drift:missing_csp'],
          ['posture', 'crawl:missing_csp'],
          ['posture', 'GitHub:visibility'],
          ['scanner', 'opengrep:panoptes-ts-eval'],
          ['scanner', 'gitleaks:generic-api-key'],
          ['scanner', 'panoptes:supabase-rls-missing'],
          ['scanner', 'history:generic-api-key'],
        ] as const) {
          const refused = await expectCode(
            invoke(
              ctxFor(db, actor),
              'findings.file',
              item(rule, { source, anchor: 'reviewed 12 Dec' })
            ),
            'invalid_input'
          );
          expect(refused.message, `${actor.kind} ${source} ${rule}`).toBe(SCANNER_RULE_KEPT);
        }
        for (const [source, rule] of [
          ['scanner', 'eol:nodejs'],
          ['scanner', 'supply:deprecated'],
          ['intel', 'GHSA-1111-2222-3333'],
        ] as const) {
          const refused = await expectCode(
            invoke(ctxFor(db, actor), 'findings.file', item(rule, { source })),
            'invalid_input'
          );
          expect(refused.message, `${actor.kind} ${source} ${rule}`).toBe(SCANNER_RULE_KEPT);
        }
      }
      expect(await db`select id from findings`).toEqual([]);
    }));

  it('still files every other posture rule for them, and the kept names for the system', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member, token } = await actors(db);
      for (const [actor, rule] of [
        [admin, 'manual:review'],
        [member, 'manual:second'],
        [token, 'pipeline:check'],
      ] as const) {
        const saved = filed.parse(await invoke(ctxFor(db, actor), 'findings.file', item(rule)));
        expect(saved, rule).toMatchObject({ created: true, status: 'open' });
      }
      // The same rule name under another source is a report's own business.
      const report = filed.parse(
        await invoke(ctxFor(db, token), 'findings.file', {
          ...item('github:visibility'),
          source: 'scanner',
        })
      );
      expect(report.created).toBe(true);
      // The platform itself (the scanner files this way, through the same save).
      const own = filed.parse(
        await invoke(ctxFor(db, SYSTEM, NOW), 'findings.file', item('github:visibility'))
      );
      expect(own.created).toBe(true);
      const rows = await db`select source, rule_id from findings order by rule_id, source`;
      expect(rows.map((row) => `${String(row.source)} ${String(row.rule_id)}`)).toEqual([
        'posture github:visibility',
        'scanner github:visibility',
        'posture manual:review',
        'posture manual:second',
        'posture pipeline:check',
      ]);
    }));
});

describe('findings deployment_status correlation', () => {
  const READER = tokenActor('00000000-0000-4000-8000-0000000000f1', ['read']);
  const PROD_SHA = '1'.repeat(40);
  const STAGING_SHA = '2'.repeat(40);
  const NEW_MAIN_SHA = '3'.repeat(40);

  it('computes live_in_prod, staging_only, ahead_of_prod, and unknown cleanly', () =>
    withRuntimeTestDb(async (db) => {
      const [repoAsset] = await db<{ id: string }[]>`
        insert into assets(key, kind, name)
        values ('repo:acme.example', 'repo', 'acme.example')
        returning id`;
      const [childAsset] = await db<{ id: string }[]>`
        insert into assets(key, kind, name, parent_id)
        values ('pkg:acme.example/zod', 'package', 'zod', ${repoAsset!.id})
        returning id`;
      const [domainAsset] = await db<{ id: string }[]>`
        insert into assets(key, kind, name)
        values ('domain:acme.example', 'domain', 'acme.example')
        returning id`;
      await db`
        insert into repos(name, url, branches, sync_state)
        values (
          'acme.example',
          'https://github.com/acme/app',
          array['main', 'staging'],
          ${db.json({
            main: { commit: PROD_SHA, complete: true, files_skipped: 0 },
            staging: { commit: STAGING_SHA, complete: true, files_skipped: 0 },
          })}
        )`;
      await db`
        insert into deployed_commits(repo_name, environment, commit_sha, provider, deployed_at)
        values
          ('acme.example', 'production', ${PROD_SHA}, 'netlify', ${NOW}),
          ('acme.example', 'staging', ${STAGING_SHA}, 'netlify', ${NOW})`;

      const insertFinding = async (
        assetId: string,
        fp: string,
        title: string,
        seenOn: Record<string, string>,
        evidence: Record<string, unknown> = {}
      ) => {
        const [row] = await db<{ id: string }[]>`
          insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status,
            seen_on, evidence, first_seen_at, last_seen_at)
          values (${assetId}, ${fp}, 'scanner', 'panoptes:test', 'high', ${title}, 'open',
            ${db.json(seenOn)}, ${db.json(evidence)}, ${NOW}, ${NOW})
          returning id`;
        return row!.id;
      };

      const onMain = await insertFinding(repoAsset!.id, 'fp-main', 'Main branch issue', {
        main: NOW.toISOString(),
        staging: NOW.toISOString(),
      });
      const onStaging = await insertFinding(repoAsset!.id, 'fp-staging', 'Staging only issue', {
        staging: NOW.toISOString(),
      });
      const onChildMain = await insertFinding(
        childAsset!.id,
        'fp-child-main',
        'Child asset issue on main',
        { main: NOW.toISOString() }
      );
      const onEvidenceCommit = await insertFinding(
        repoAsset!.id,
        'fp-commit-prod',
        'Commit-matched prod issue',
        {},
        { commit: PROD_SHA }
      );
      const onDomain = await insertFinding(domainAsset!.id, 'fp-domain', 'Domain issue', {
        main: NOW.toISOString(),
      });

      const searched = findingsSearch.output.parse(
        await invoke(ctxFor(db, READER, NOW), 'findings.search', { limit: 50 })
      );
      const byId = new Map(searched.items.map((entry) => [entry.id, entry.deployment_status]));
      expect(byId.get(onMain)).toBe('live_in_prod');
      expect(byId.get(onStaging)).toBe('staging_only');
      expect(byId.get(onChildMain)).toBe('live_in_prod');
      expect(byId.get(onEvidenceCommit)).toBe('live_in_prod');
      expect(byId.get(onDomain)).toBe('unknown');

      const detailMain = findingsGet.output.parse(
        await invoke(ctxFor(db, READER, NOW), 'findings.get', { id: onMain })
      );
      expect(detailMain.deployment_status).toBe('live_in_prod');
      const detailStaging = findingsGet.output.parse(
        await invoke(ctxFor(db, READER, NOW), 'findings.get', { id: onStaging })
      );
      expect(detailStaging.deployment_status).toBe('staging_only');

      // Advance main ahead of deployed production commit -> main findings become ahead_of_prod.
      await db`
        update repos
        set sync_state = ${db.json({
          main: { commit: NEW_MAIN_SHA, complete: true, files_skipped: 0 },
          staging: { commit: STAGING_SHA, complete: true, files_skipped: 0 },
        })}
        where name = 'acme.example'`;

      const afterAdvance = findingsSearch.output.parse(
        await invoke(ctxFor(db, READER, NOW), 'findings.search', { limit: 50 })
      );
      const afterById = new Map(
        afterAdvance.items.map((entry) => [entry.id, entry.deployment_status])
      );
      expect(afterById.get(onMain)).toBe('ahead_of_prod');
      expect(afterById.get(onChildMain)).toBe('ahead_of_prod');
      expect(afterById.get(onStaging)).toBe('staging_only');
      expect(afterById.get(onDomain)).toBe('unknown');
    }));
});
