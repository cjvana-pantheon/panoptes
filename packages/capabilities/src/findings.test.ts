// findings.file and the rule names kept for the desk scanner: a person or a token cannot file
// under them, the platform itself can, and every other rule of the posture source is still open.

import { randomUUID } from 'node:crypto';
import { FINDING_FAMILIES, findingFamilyOf } from '@panoptes/core';
import { type Sql, withRuntimeTestDb, withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { type Actor, exposedOverMcp } from './define.js';
import {
  DEEP_AUDIT_RULE_KEPT,
  SCANNER_RULE_KEPT,
  fileFinding,
  findingsBulkTriage,
  findingsGet,
  findingsSearch,
  isScannerRule,
  setStatus,
} from './findings.js';
import { invoke } from './index.js';
import { findingsGroups } from './refined.js';
import {
  NOW,
  SYSTEM,
  auditRows,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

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

describe('findings.bulk_triage reviewed per-record bulk triage', () => {
  it('enforces accountOnly/non-MCP contract, validates per-record reasons and duplicate IDs, previews via dry_run, and commits atomically with comments and audit trail', () =>
    withRuntimeTestDb(async (app, owner) => {
      expect(findingsBulkTriage.accountOnly).toBe(true);
      expect(exposedOverMcp(findingsBulkTriage)).toBe(false);

      const adminId = await insertAccount(owner);
      const memberId = await insertAccount(owner, { role: 'member' });
      const disabledId = await insertAccount(owner, { role: 'member', disabled: true });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin'] };
      const member: Actor = { kind: 'account', id: memberId, scopes: ['read', 'triage', 'run'] };
      const adminToken = tokenActor(randomUUID(), ['admin'], { ownerAccountId: adminId });
      const triageToken = tokenActor(randomUUID(), ['triage']);

      await invoke(ctxFor(app, admin, NOW), 'assets.upsert', {
        kind: 'repo',
        key: 'repo:acme/bulk-triage',
        name: 'acme/bulk-triage',
      });
      const f1 = filed.parse(
        await invoke(ctxFor(app, SYSTEM, NOW), 'findings.file', {
          source: 'scanner',
          rule_id: 'opengrep:bulk-1',
          asset_key: 'repo:acme/bulk-triage',
          severity: 'high',
          title: 'First bulk triage finding',
        })
      );
      const f2 = filed.parse(
        await invoke(ctxFor(app, SYSTEM, NOW), 'findings.file', {
          source: 'scanner',
          rule_id: 'opengrep:bulk-2',
          asset_key: 'repo:acme/bulk-triage',
          severity: 'medium',
          title: 'Second bulk triage finding',
        })
      );
      const fCrit = filed.parse(
        await invoke(ctxFor(app, SYSTEM, NOW), 'findings.file', {
          source: 'scanner',
          rule_id: 'opengrep:bulk-crit',
          asset_key: 'repo:acme/bulk-triage',
          severity: 'critical',
          title: 'Critical bulk triage finding',
        })
      );

      // Tokens (even admin tokens) and SYSTEM are rejected because accountOnly: true.
      for (const forbiddenActor of [adminToken, triageToken, SYSTEM]) {
        await expectCode(
          invoke(ctxFor(app, forbiddenActor, NOW), 'findings.bulk_triage', {
            items: [
              {
                finding_id: f1.id,
                status: 'triaged',
                reason: 'Reviewed by token should fail',
              },
            ],
          }),
          'forbidden'
        );
      }

      // Disabled account is rejected.
      await expectCode(
        invoke(
          ctxFor(app, { kind: 'account', id: disabledId, scopes: ['read', 'triage'] }, NOW),
          'findings.bulk_triage',
          {
            items: [
              {
                finding_id: f1.id,
                status: 'triaged',
                reason: 'Disabled user cannot triage',
              },
            ],
          }
        ),
        'forbidden'
      );

      // Invalid inputs: empty items, blank/short reason, duplicate IDs, invalid status ('fixed').
      for (const badInput of [
        { items: [] },
        { items: [{ finding_id: f1.id, status: 'triaged', reason: '   short   ' }] },
        { items: [{ finding_id: f1.id, status: 'triaged', reason: '1234567' }] },
        { items: [{ finding_id: f1.id, status: 'fixed', reason: 'Invalid bulk target status' }] },
        {
          items: [
            { finding_id: f1.id, status: 'triaged', reason: 'First duplicate finding entry' },
            {
              finding_id: f1.id.toUpperCase(),
              status: 'false_positive',
              reason: 'Second duplicate finding entry',
            },
          ],
        },
      ]) {
        await expectCode(
          invoke(ctxFor(app, admin, NOW), 'findings.bulk_triage', badInput),
          'invalid_input'
        );
      }

      // dry_run: true preview returns per-record results and mutates ZERO findings, comments, or ok audit rows.
      const missingId = randomUUID();
      const preview = findingsBulkTriage.output.parse(
        await invoke(ctxFor(app, member, NOW), 'findings.bulk_triage', {
          dry_run: true,
          items: [
            {
              finding_id: f1.id,
              status: 'triaged',
              reason: 'Confirmed reproducible in billing worker handler.',
              owner_account_id: memberId,
            },
            {
              finding_id: f2.id,
              status: 'accepted_risk',
              reason: 'Member attempting risk acceptance should be blocked.',
            },
            {
              finding_id: missingId,
              status: 'open',
              reason: 'Missing finding ID should preview as blocked.',
            },
          ],
        })
      );
      expect(preview).toMatchObject({
        dry_run: true,
        total: 3,
        allowed_count: 1,
        blocked_count: 2,
        updated_count: 0,
      });
      expect(preview.results[0]).toEqual({
        finding_id: f1.id,
        current_status: 'open',
        target_status: 'triaged',
        allowed: true,
        warning: null,
        admin_bypass_used: false,
        exception_review_recorded: false,
        review_evidence: null,
      });
      expect(preview.results[1]).toMatchObject({
        finding_id: f2.id,
        current_status: 'open',
        target_status: 'accepted_risk',
        allowed: false,
        admin_bypass_used: false,
      });
      expect(preview.results[1]?.warning).toContain('administrator');
      expect(preview.results[2]).toEqual({
        finding_id: missingId,
        current_status: null,
        target_status: 'open',
        allowed: false,
        warning: 'Finding not found.',
        admin_bypass_used: false,
        exception_review_recorded: false,
        review_evidence: null,
      });

      // Confirm zero mutations happened during dry_run.
      const commentsBefore = await owner`select id from finding_comments`;
      expect(commentsBefore).toHaveLength(0);
      const okAuditsBefore = (await auditRows(owner)).filter(
        (r) => r.capability === 'findings.bulk_triage' && r.outcome === 'ok'
      );
      expect(okAuditsBefore).toHaveLength(0);

      // Member attempting mixed batch containing accepted_risk is refused atomically (f1 stays open!).
      await expectCode(
        invoke(ctxFor(app, member, NOW), 'findings.bulk_triage', {
          items: [
            {
              finding_id: f1.id,
              status: 'triaged',
              reason: 'Should roll back when sibling item is forbidden.',
            },
            {
              finding_id: f2.id,
              status: 'accepted_risk',
              reason: 'Members cannot record accepted_risk directly.',
            },
          ],
        }),
        'forbidden'
      );
      const [f1AfterRefused] = await owner<{ status: string }[]>`
        select status from findings where id = ${f1.id}`;
      expect(f1AfterRefused?.status).toBe('open');

      // Member commits valid triaged + false_positive batch with distinct per-record reasons and owner assignment.
      const memberCommit = findingsBulkTriage.output.parse(
        await invoke(ctxFor(app, member, NOW), 'findings.bulk_triage', {
          items: [
            {
              finding_id: f1.id,
              status: 'triaged',
              reason: 'Confirmed query path in billing invoice export.',
              owner_account_id: memberId,
            },
            {
              finding_id: f2.id,
              status: 'false_positive',
              reason: 'Input is strictly bounded integer enum validated by Zod.',
            },
          ],
        })
      );
      expect(memberCommit).toMatchObject({
        dry_run: false,
        total: 2,
        allowed_count: 2,
        blocked_count: 0,
        updated_count: 2,
      });

      const [f1Row] = await owner<
        { status: string; owner_account_id: string | null; suppressed_reason: string | null }[]
      >`select status, owner_account_id, suppressed_reason from findings where id = ${f1.id}`;
      const [f2Row] = await owner<
        {
          status: string;
          suppressed_reason: string | null;
          false_positive_severity: string | null;
        }[]
      >`select status, suppressed_reason, false_positive_severity from findings where id = ${f2.id}`;
      expect(f1Row).toEqual({
        status: 'triaged',
        owner_account_id: memberId,
        suppressed_reason: null,
      });
      expect(f2Row).toEqual({
        status: 'false_positive',
        suppressed_reason: 'Input is strictly bounded integer enum validated by Zod.',
        false_positive_severity: 'medium',
      });

      const comments = await owner<{ finding_id: string; body: string }[]>`
        select finding_id, body from finding_comments`;
      expect(new Map(comments.map((c) => [c.finding_id, c.body]))).toEqual(
        new Map([
          [f1.id, 'triaged - Confirmed query path in billing invoice export.'],
          [f2.id, 'false_positive - Input is strictly bounded integer enum validated by Zod.'],
        ])
      );

      // Complete audit_log entry records capability, all finding IDs, and per-record reasons.
      const bulkAudits = (await auditRows(owner)).filter(
        (r) => r.capability === 'findings.bulk_triage' && r.outcome === 'ok'
      );
      expect(bulkAudits).toHaveLength(1);
      const serializedAudit = JSON.stringify(bulkAudits[0]?.args);
      expect(serializedAudit).toContain(f1.id);
      expect(serializedAudit).toContain(f2.id);
      expect(serializedAudit).toContain('Confirmed query path in billing invoice export.');
      expect(serializedAudit).toContain('Input is strictly bounded integer enum validated by Zod.');

      // Admin bypass WITHOUT extra review evidence still succeeds and logs honest provenance!
      const adminBypassNoRef = findingsBulkTriage.output.parse(
        await invoke(ctxFor(app, admin, NOW), 'findings.bulk_triage', {
          items: [
            {
              finding_id: fCrit.id,
              status: 'accepted_risk',
              reason: 'Compensating WAF and network isolation verified by security lead.',
            },
          ],
        })
      );
      expect(adminBypassNoRef).toMatchObject({
        dry_run: false,
        updated_count: 1,
        admin_bypass_used: true,
        exception_review_recorded: false,
      });
      expect(adminBypassNoRef.results[0]?.warning).toContain(
        'Critical finding marked accepted_risk'
      );
      expect(adminBypassNoRef.results[0]).toMatchObject({
        admin_bypass_used: true,
        exception_review_recorded: false,
        review_evidence: null,
      });
      const [critRow] = await owner<{ status: string; suppressed_reason: string | null }[]>`
        select status, suppressed_reason from findings where id = ${fCrit.id}`;
      expect(critRow).toEqual({
        status: 'accepted_risk',
        suppressed_reason: 'Compensating WAF and network isolation verified by security lead.',
      });
      const [critComment] = await owner<{ body: string }[]>`
        select body from finding_comments where finding_id = ${fCrit.id} order by created_at desc, id desc limit 1`;
      expect(critComment?.body).toContain(
        'admin_bypass_used=true; exception_review_recorded=false'
      );

      // Admin bypass WITH structured exception-review evidence succeeds and records full provenance!
      const fWithReview = filed.parse(
        await invoke(ctxFor(app, SYSTEM, NOW), 'findings.file', {
          source: 'scanner',
          rule_id: 'opengrep:bulk-bypass-review',
          asset_key: 'repo:acme/bulk-triage',
          severity: 'high',
          title: 'High finding for admin bypass with review evidence',
        })
      );
      const adminBypassWithRef = findingsBulkTriage.output.parse(
        await invoke(ctxFor(app, admin, NOW), 'findings.bulk_triage', {
          items: [
            {
              finding_id: fWithReview.id,
              status: 'accepted_risk',
              reason: 'Temporary acceptance during scheduled API gateway cutover.',
              review_reference: 'EXC-2026-042',
              review_evidence: 'CAB change ticket and compensating mTLS policy verified.',
              reviewer_note: 'Re-evaluate after Q1 gateway migration.',
            },
          ],
        })
      );
      expect(adminBypassWithRef).toMatchObject({
        dry_run: false,
        updated_count: 1,
        admin_bypass_used: true,
        exception_review_recorded: true,
      });
      expect(adminBypassWithRef.results[0]).toMatchObject({
        admin_bypass_used: true,
        exception_review_recorded: true,
        review_evidence: {
          reference: 'EXC-2026-042',
          evidence: 'CAB change ticket and compensating mTLS policy verified.',
          reviewer_note: 'Re-evaluate after Q1 gateway migration.',
        },
      });
      const [reviewComment] = await owner<{ body: string }[]>`
        select body from finding_comments where finding_id = ${fWithReview.id} order by created_at desc, id desc limit 1`;
      expect(reviewComment?.body).toContain('admin_bypass_used=true');
      expect(reviewComment?.body).toContain('exception_review_recorded=true');
      expect(reviewComment?.body).toContain('review_reference=EXC-2026-042');

      const allBulkAudits = (await auditRows(owner)).filter(
        (r) => r.capability === 'findings.bulk_triage' && r.outcome === 'ok'
      );
      expect(allBulkAudits).toHaveLength(3);
      expect(allBulkAudits[1]?.args).toMatchObject({
        admin_bypass_used: true,
        exception_review_recorded: false,
      });
      expect(allBulkAudits[2]?.args).toMatchObject({
        admin_bypass_used: true,
        exception_review_recorded: true,
      });
      expect(JSON.stringify(allBulkAudits[2]?.args)).toContain('EXC-2026-042');

      // When workflow_policy.require_review is enabled (dual control), single-admin accepted_risk is blocked!
      await owner`update workflow_policy set require_review = true`;
      await expectCode(
        invoke(ctxFor(app, admin, NOW), 'findings.bulk_triage', {
          items: [
            {
              finding_id: f1.id,
              status: 'accepted_risk',
              reason: 'Single admin cannot bypass dual-control review.',
            },
          ],
        }),
        'forbidden'
      );
      await owner`update workflow_policy set require_review = false`;

      // Demoted admin with stale admin scope cannot record accepted_risk.
      await owner`update accounts set role = 'member' where id = ${adminId}`;
      await expectCode(
        invoke(ctxFor(app, admin, NOW), 'findings.bulk_triage', {
          items: [
            {
              finding_id: f1.id,
              status: 'accepted_risk',
              reason: 'Demoted admin must not retain accepted_risk authority.',
            },
          ],
        }),
        'forbidden'
      );
    }));
});

describe('accepted risk and a later report at another severity', () => {
  const later = new Date(NOW.getTime() + 86_400_000);
  const rule = 'manual:review';

  async function accepted(db: Sql, admin: Actor, severity: string, how: 'bulk' | 'exception') {
    const { id } = filed.parse(
      await invoke(ctxFor(db, SYSTEM), 'findings.file', item(rule, { severity }))
    );
    if (how === 'bulk')
      await invoke(ctxFor(db, admin), 'findings.bulk_triage', {
        items: [{ finding_id: id, status: 'accepted_risk', reason: 'Accepted in review' }],
      });
    else
      await invoke(ctxFor(db, admin), 'workflow.exceptions_accept', {
        finding_id: id,
        days: 30,
        reason: 'Accepted in review',
      });
    return id;
  }
  const report = async (db: Sql, severity: string) =>
    filed.parse(await invoke(ctxFor(db, SYSTEM, later), 'findings.file', item(rule, { severity })));
  const read = async (db: Sql, admin: Actor, id: string) =>
    findingsGet.output.parse(await invoke(ctxFor(db, admin, later), 'findings.get', { id }));

  it('reopens a bulk-accepted finding when a later report raises its severity', () =>
    withRuntimeTestDb(async (db) => {
      const { admin } = await actors(db);
      const id = await accepted(db, admin, 'low', 'bulk');
      // The scanner branches on the status that filing returns, so it must be the new one.
      expect(await report(db, 'critical')).toEqual({ id, created: false, status: 'open' });
      const found = await read(db, admin, id);
      expect(found).toMatchObject({
        status: 'open',
        severity: 'critical',
        resolved_at: null,
        reopened_at: later,
        suppressed_reason: null,
        comments_total: 2,
      });
      expect(found.due_at).not.toBeNull();
      expect(found.comments[0]).toMatchObject({ author_kind: 'system' });
      expect(found.comments[0]?.body.text).toBe(
        'open - Risk acceptance ended: severity was low and is now critical.'
      );
      const open = findingsSearch.output.parse(
        await invoke(ctxFor(db, admin, later), 'findings.search', { status: 'open' })
      );
      expect(open.items.map((row) => row.id)).toEqual([id]);
    }));

  it('keeps a bulk acceptance until a report exceeds the severity that was accepted', () =>
    withRuntimeTestDb(async (db) => {
      const { admin } = await actors(db);
      const id = await accepted(db, admin, 'high', 'bulk');
      // Two branches can report the same finding at different severities on every upload.
      for (const next of ['high', 'medium', 'high', 'low', 'high']) {
        expect((await report(db, next)).status, next).toBe('accepted_risk');
        const found = await read(db, admin, id);
        // The accepted severity stays on record, because the next report is compared with it.
        expect(found, next).toMatchObject({ severity: 'high', comments_total: 1 });
        expect(found.suppressed_reason?.text).toBe('Accepted in review');
      }
      expect((await report(db, 'low')).status).toBe('accepted_risk');
      expect((await report(db, 'critical')).status).toBe('open');
      const found = await read(db, admin, id);
      expect(found).toMatchObject({ severity: 'critical', comments_total: 2 });
      expect(found.comments[0]?.body.text).toBe(
        'open - Risk acceptance ended: severity was high and is now critical.'
      );
      // Once the acceptance is over, a lower report counts again.
      await report(db, 'low');
      expect(await read(db, admin, id)).toMatchObject({ status: 'open', severity: 'low' });
    }));

  it.each(['high', 'low'])('says why a formal exception at medium ended at %s', (next) =>
    withRuntimeTestDb(async (db) => {
      const { admin } = await actors(db);
      const { id } = filed.parse(
        await invoke(ctxFor(db, SYSTEM), 'findings.file', item(rule, { severity: 'medium' }))
      );
      await invoke(ctxFor(db, admin), 'findings.triage', {
        id,
        status: 'triaged',
        reason: 'Working on it',
      });
      await accepted(db, admin, 'medium', 'exception');
      // The database ends the exception and restores the status the finding had before it.
      expect((await report(db, next)).status).toBe('triaged');
      const found = await read(db, admin, id);
      expect(found).toMatchObject({ status: 'triaged', request_state: null, comments_total: 3 });
      expect(found.comments[0]).toMatchObject({ author_kind: 'system' });
      expect(found.comments[0]?.body.text).toBe(
        `Risk exception ended: severity was medium and is now ${next}.`
      );
    })
  );

  it('leaves the end of a license policy waiver to its own comment', () =>
    withRuntimeTestDb(async (db) => {
      const { admin } = await actors(db);
      const { id } = filed.parse(
        await invoke(ctxFor(db, SYSTEM), 'findings.file', item(rule, { severity: 'low' }))
      );
      await db`update findings set status='accepted_risk',resolved_at=${NOW},
        evidence='{"suppressed_by":"license_policy"}'::jsonb where id=${id}`;
      expect((await report(db, 'high')).status).toBe('open');
      const found = await read(db, admin, id);
      expect(found.comments_total).toBe(1);
      expect(found.comments[0]?.body.text).not.toContain('Risk');
    }));

  it.each([
    ['bulk', 'critical', 'open', 'critical'],
    ['bulk', 'info', 'accepted_risk', 'low'],
    ['exception', 'critical', 'open', 'critical'],
    ['exception', 'info', 'open', 'info'],
  ] as const)(
    'settles a low %s acceptance under the scanner role when it reports %s',
    (how, next, status, severity) =>
      withScannerTestDb(async (scanner, owner) => {
        const { admin } = await actors(owner);
        const id = await accepted(owner, admin, 'low', how);
        const result = await scanner.begin((tx) =>
          fileFinding(tx, later, item(rule, { severity: next }), true)
        );
        expect(result.filed).toMatchObject({ id, status });
        expect(await read(owner, admin, id)).toMatchObject({ status, severity });
      })
  );
});

describe('scanner family filter', () => {
  const rules = {
    'agent-guard': [
      'panoptes:agent-guardrail-bypass-directive',
      'panoptes:mcp-cross-tool-poisoning',
      'ci:ide-vscode-folder-open-exec',
    ],
    'intent-drift': ['supply:intent-drift-patch-install-script'],
    'auth-parity': ['panoptes:auth-parity-sibling-outlier', 'ci:auth-parity-sibling-outlier'],
    'attack-delta': ['ci:panoptes-attack-delta:new-attack-path', 'ci:attack-delta:new-route'],
    'hndl-pqc': ['pqc_tls:no_pqc_kex', 'ci:pqc_hndl:long-lived-data', 'pqc:classical_rsa_key'],
    dogfood: ['pentest:panoptes-dogfood-headers', 'ci:panoptes-dogfood-headers'],
  };
  const others = [
    'panoptes:mcp-tool-poisoning-pattern',
    'host_cis:sshd_pqc_kex',
    'opengrep:sql-injection',
  ];

  it('returns exactly the findings of the family it names', () =>
    withRuntimeTestDb(async (db) => {
      const { admin } = await actors(db);
      for (const rule of [...Object.values(rules).flat(), ...others])
        await invoke(ctxFor(db, SYSTEM), 'findings.file', item(rule, { title: `Seen by ${rule}` }));
      const search = async (args: object) =>
        findingsSearch.output
          .parse(await invoke(ctxFor(db, admin), 'findings.search', args))
          .items.map((row) => row.rule_id)
          .sort();
      const groups = async (args: object) =>
        findingsGroups.output.parse(await invoke(ctxFor(db, admin), 'findings.groups', args));

      expect(Object.keys(rules)).toEqual([...FINDING_FAMILIES]);
      for (const family of FINDING_FAMILIES) {
        const expected = [...rules[family]].sort();
        expect(await search({ family }), family).toEqual(expected);
        const grouped = await groups({ family });
        expect(grouped.items.map((row) => row.rule_id).sort(), family).toEqual(expected);
        expect(grouped.total_findings, family).toBe(expected.length);
        // The badge and the filter read the same pattern.
        for (const rule of expected) expect(findingFamilyOf(rule), rule).toBe(family);
      }
      for (const rule of others) expect(findingFamilyOf(rule), rule).toBeNull();

      // Search text narrows the family instead of replacing it.
      expect(await search({ family: 'agent-guard', q: 'poisoning' })).toEqual([
        'panoptes:mcp-cross-tool-poisoning',
      ]);
      expect(await search({ family: 'intent-drift', q: 'poisoning' })).toEqual([]);
      await expectCode(search({ family: 'unknown' }), 'invalid_input');
    }));

  it('changes a group that was opened through the family filter', () =>
    withRuntimeTestDb(async (db) => {
      const { admin } = await actors(db);
      const rule = rules['agent-guard'][0] ?? '';
      const { id } = filed.parse(await invoke(ctxFor(db, SYSTEM), 'findings.file', item(rule, {})));
      const filters = { family: 'agent-guard' } as const;
      const [group] = findingsGroups.output.parse(
        await invoke(ctxFor(db, admin), 'findings.groups', filters)
      ).items;
      await invoke(ctxFor(db, admin), 'findings.group_action', {
        key: group?.key,
        revision: group?.revision,
        filters,
        change: { action: 'status', status: 'triaged', reason: 'Working on it' },
      });
      expect(
        findingsGet.output.parse(await invoke(ctxFor(db, admin), 'findings.get', { id })).status
      ).toBe('triaged');
    }));
});

describe('findings.get dual-clock reconciliation across all 5 lifecycle states', () => {
  it('reconciles triaged, fixed-pending-verification (24h retest), dismissed, reopened, and PR-only records cleanly', () =>
    withRuntimeTestDb(async (app, owner) => {
      const adminId = await insertAccount(owner);
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin'] };
      const reader = tokenActor(randomUUID(), ['read']);

      const [repoAsset] = await owner<{ id: string }[]>`
        insert into assets(key, kind, name)
        values ('repo:acme/dual-clock', 'repo', 'acme/dual-clock')
        returning id`;
      const [prAsset] = await owner<{ id: string }[]>`
        insert into assets(key, kind, name, parent_id)
        values ('pull:acme/dual-clock#77', 'pull_request', 'PR #77', ${repoAsset!.id})
        returning id`;

      const sixtyHoursAgo = new Date(NOW.getTime() - 60 * 3_600_000);
      const tenHoursAgo = new Date(NOW.getTime() - 10 * 3_600_000);

      // 1) Triaged critical (60h old -> workflow due +7d/168h, framework SLA 72h at_risk at 57.6h)
      const [triagedRow] = await owner<{ id: string }[]>`
        insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status, first_seen_at, last_seen_at)
        values (${repoAsset!.id}, 'dc-triaged', 'scanner', 'osv:GHSA-dc-1', 'critical', 'Triaged critical vuln', 'triaged', ${sixtyHoursAgo}, ${NOW})
        returning id`;

      // 2) Fixed pending verification (awaiting_promotion -> active + 24h retest window)
      const [awaitingRow] = await owner<{ id: string }[]>`
        insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status, first_seen_at, last_seen_at)
        values (${repoAsset!.id}, 'dc-awaiting', 'scanner', 'opengrep:dc-2', 'critical', 'Fixed on staging awaiting prod promotion', 'awaiting_promotion', ${tenHoursAgo}, ${NOW})
        returning id`;

      // 3) Dismissed (false_positive, accepted_risk, retired -> all excluded from both clocks)
      const [fpRow] = await owner<{ id: string }[]>`
        insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status, resolved_at, suppressed_reason, first_seen_at, last_seen_at)
        values (${repoAsset!.id}, 'dc-fp', 'scanner', 'gitleaks:dc-fp', 'critical', 'Dismissed false positive', 'false_positive', ${NOW}, 'Synthetic fixture', ${sixtyHoursAgo}, ${NOW})
        returning id`;
      const [arRow] = await owner<{ id: string }[]>`
        insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status, resolved_at, suppressed_reason, first_seen_at, last_seen_at)
        values (${repoAsset!.id}, 'dc-ar', 'scanner', 'gitleaks:dc-ar', 'critical', 'Dismissed accepted risk', 'accepted_risk', ${NOW}, 'Compensating control', ${sixtyHoursAgo}, ${NOW})
        returning id`;
      const [retRow] = await owner<{ id: string }[]>`
        insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status, resolved_at, suppressed_reason, first_seen_at, last_seen_at)
        values (${repoAsset!.id}, 'dc-ret', 'scanner', 'gitleaks:dc-ret', 'critical', 'Retired repo finding', 'retired', ${NOW}, 'Repo retired', ${sixtyHoursAgo}, ${NOW})
        returning id`;

      // 4) Reopened critical (originally seen 80h ago -> breached 72h SLA even though reopened 2h ago!)
      const eightyHoursAgo = new Date(NOW.getTime() - 80 * 3_600_000);
      const twoHoursAgo = new Date(NOW.getTime() - 2 * 3_600_000);
      const [reopenedRow] = await owner<{ id: string }[]>`
        insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status, first_seen_at, last_seen_at, reopened_at)
        values (${repoAsset!.id}, 'dc-reopened', 'scanner', 'opengrep:dc-reopen', 'critical', 'Reopened critical finding', 'open', ${eightyHoursAgo}, ${NOW}, ${twoHoursAgo})
        returning id`;

      // 5) PR-only record (pull:acme/dual-clock#77)
      const [prRow] = await owner<{ id: string }[]>`
        insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status, first_seen_at, last_seen_at)
        values (${prAsset!.id}, 'dc-pr', 'scanner', 'auth-parity:dc-pr', 'critical', 'PR-only auth parity finding', 'open', ${tenHoursAgo}, ${NOW})
        returning id`;

      // 1) Triaged checks
      const triaged = findingsGet.output.parse(
        await invoke(ctxFor(app, reader, NOW), 'findings.get', { id: triagedRow!.id })
      );
      expect(triaged.dual_clocks).toMatchObject({
        lifecycle_state: 'triaged',
        is_pr_only: false,
        governing_clock: 'framework_sla',
        policy_divergence_warning: true,
        workflow_clock: {
          window_hours: 168,
          start_at: sixtyHoursAgo,
          included: true,
          overdue: false,
        },
        framework_sla_clock: {
          remediate_within_hours: 72,
          retest_within_hours: 24,
          escalate_at_pct: 80,
          at_risk_after_hours: 57.6,
          start_at: sixtyHoursAgo,
          included: true,
          breached: false,
          at_risk: true,
          retest_due_at: null,
        },
      });
      expect(triaged.dual_clocks.earliest_applicable_due_at).toEqual(
        triaged.dual_clocks.framework_sla_clock.due_at
      );
      expect(triaged.dual_clocks.mapped_frameworks).toContain('soc2');
      expect(triaged.dual_clocks.policy_divergence_note).toContain('168h');
      expect(triaged.dual_clocks.policy_divergence_note).toContain('72h');

      // 2) Fixed pending verification (awaiting_promotion -> 24h retest window populated)
      const awaiting = findingsGet.output.parse(
        await invoke(ctxFor(app, reader, NOW), 'findings.get', { id: awaitingRow!.id })
      );
      expect(awaiting.dual_clocks.lifecycle_state).toBe('fixed_pending_verification');
      expect(awaiting.dual_clocks.framework_sla_clock.retest_within_hours).toBe(24);
      expect(awaiting.dual_clocks.framework_sla_clock.retest_due_at).toEqual(
        new Date(NOW.getTime() + 24 * 3_600_000)
      );
      expect(awaiting.dual_clocks.governing_clock).toBe('framework_sla');

      // 3) Dismissed (false_positive, accepted_risk, retired -> both clocks excluded cleanly)
      for (const [dismissedId, expectedToken] of [
        [fpRow!.id, 'false_positive'],
        [arRow!.id, 'accepted_risk'],
        [retRow!.id, 'retired'],
      ] as const) {
        const dismissed = findingsGet.output.parse(
          await invoke(ctxFor(app, reader, NOW), 'findings.get', { id: dismissedId })
        );
        expect(dismissed.dual_clocks.lifecycle_state).toBe('dismissed');
        expect(dismissed.dual_clocks.governing_clock).toBe('none');
        expect(dismissed.dual_clocks.earliest_applicable_due_at).toBeNull();
        expect(dismissed.dual_clocks.workflow_clock.included).toBe(false);
        expect(dismissed.dual_clocks.workflow_clock.exclusion_reason).toContain(expectedToken);
        expect(dismissed.dual_clocks.framework_sla_clock.included).toBe(false);
        expect(dismissed.dual_clocks.framework_sla_clock.exclusion_reason).toContain(expectedToken);
      }

      // 4) Reopened (preserves original first_seen_at 80h ago -> breached 72h SLA while not yet overdue on 168h workflow!)
      const reopened = findingsGet.output.parse(
        await invoke(ctxFor(app, reader, NOW), 'findings.get', { id: reopenedRow!.id })
      );
      expect(reopened.dual_clocks).toMatchObject({
        lifecycle_state: 'reopened',
        reopened_at: twoHoursAgo,
        governing_clock: 'framework_sla',
        workflow_clock: { start_at: eightyHoursAgo, included: true, overdue: false },
        framework_sla_clock: { start_at: eightyHoursAgo, included: true, breached: true },
      });
      expect(reopened.dual_clocks.reopen_rule_note).toContain(eightyHoursAgo.toISOString());

      // 5) PR-only record (pull:acme/dual-clock#77)
      const prFinding = findingsGet.output.parse(
        await invoke(ctxFor(app, admin, NOW), 'findings.get', { id: prRow!.id })
      );
      expect(prFinding.dual_clocks).toMatchObject({
        is_pr_only: true,
        governing_clock: 'framework_sla',
        workflow_clock: { start_at: tenHoursAgo, included: true },
        framework_sla_clock: { start_at: tenHoursAgo, included: true },
      });
      expect(prFinding.dual_clocks.pr_scope_note).toContain('pull:acme/dual-clock#77');
    }));
});

describe('findings.triage WAF cleanup sync and panoptes_scanner isolation', () => {
  it('marks remediation_followups.waf_cleanup_required when findings.triage sets fixed on a finding with active mitigations', () =>
    withRuntimeTestDb(async (db) => {
      const { admin } = await actors(db);
      const created = filed.parse(
        await invoke(ctxFor(db, SYSTEM, NOW), 'findings.file', {
          ...item('opengrep:sqli-query'),
          source: 'scanner',
        })
      );
      const expiresAt = new Date(NOW.getTime() + 14 * 86_400_000);
      const [mit] = await db<{ id: string }[]>`
        insert into finding_mitigations (
          finding_id, mitigation_kind, provider, rule_name, rule_expression,
          rule_mode, target_scope, false_positive_risk, deployed_at, expires_at,
          created_by_kind, created_by_id, created_at, updated_at
        )
        values (
          ${created.id}::uuid, 'waf_rule', 'cloudflare', 'cf_sqli_temp', '(http.request.uri.path eq "/api/orders")',
          'enforcing', 'GET /api/orders', 'low', ${NOW}::timestamptz, ${expiresAt}::timestamptz,
          'account', ${admin.kind === 'account' ? admin.id : null}::uuid, ${NOW}::timestamptz, ${NOW}::timestamptz
        )
        returning id`;
      const [rf] = await db<{ id: string }[]>`
        insert into remediation_followups (
          finding_id, mitigation_id, title, root_cause_summary, fix_plan, verification_criteria,
          remediation_kind, status, priority, due_at, waf_cleanup_required,
          created_by_kind, created_by_id, created_at, updated_at
        )
        values (
          ${created.id}::uuid, ${mit!.id}::uuid, 'Parameterize orders query',
          'Concatenated SQL query.', 'Use bind parameters.', 'Integration test passes.',
          'code_fix', 'open', 'p1_urgent', ${expiresAt}::timestamptz, false,
          'account', ${admin.kind === 'account' ? admin.id : null}::uuid, ${NOW}::timestamptz, ${NOW}::timestamptz
        )
        returning id`;

      await invoke(ctxFor(db, admin, NOW), 'findings.triage', {
        id: created.id,
        status: 'fixed',
        reason: 'Parameterized query merged',
      });

      const [updatedRf] = await db<{ waf_cleanup_required: boolean }[]>`
        select waf_cleanup_required from remediation_followups where id = ${rf!.id}::uuid`;
      expect(updatedRf?.waf_cleanup_required).toBe(true);
    }));

  it('keeps setStatus working under panoptes_scanner with zero DB privileges on mitigation and follow-up tables', () =>
    withScannerTestDb(async (scanner, owner) => {
      const adminId = await insertAccount(owner);
      const [asset] = await owner<{ id: string }[]>`
        insert into assets (key, kind, name)
        values ('repo:northwind/scanner-close', 'repo', 'northwind/scanner-close')
        returning id`;
      const [finding] = await owner<{ id: string }[]>`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title, status, first_seen_at, last_seen_at)
        values (${asset!.id}, 'scanner-close-fp', 'scanner', 'opengrep:sqli-close', 'high', 'Scanner auto-close SQLi', 'open', ${NOW}, ${NOW})
        returning id`;
      const expiresAt = new Date(NOW.getTime() + 14 * 86_400_000);
      const [mit] = await owner<{ id: string }[]>`
        insert into finding_mitigations (
          finding_id, mitigation_kind, provider, rule_name, rule_expression,
          rule_mode, target_scope, false_positive_risk, deployed_at, expires_at,
          created_by_kind, created_by_id, created_at, updated_at
        )
        values (
          ${finding!.id}::uuid, 'waf_rule', 'cloudflare', 'cf_scanner_close', '(http.request.uri.path eq "/api/items")',
          'audit_only', 'GET /api/items', 'low', ${NOW}::timestamptz, ${expiresAt}::timestamptz,
          'account', ${adminId}::uuid, ${NOW}::timestamptz, ${NOW}::timestamptz
        )
        returning id`;
      await owner`
        insert into remediation_followups (
          finding_id, mitigation_id, title, root_cause_summary, fix_plan, verification_criteria,
          remediation_kind, status, priority, due_at, waf_cleanup_required,
          created_by_kind, created_by_id, created_at, updated_at
        )
        values (
          ${finding!.id}::uuid, ${mit!.id}::uuid, 'Fix SQLi in items handler',
          'Concatenated SQL.', 'Use parameterized query.', 'Tests pass.',
          'code_fix', 'open', 'p1_urgent', ${expiresAt}::timestamptz, false,
          'account', ${adminId}::uuid, ${NOW}::timestamptz, ${NOW}::timestamptz
        )`;

      // Verify panoptes_scanner truly has zero access to finding_mitigations and remediation_followups.
      await expect(scanner`select id from finding_mitigations limit 1`).rejects.toThrow();
      await expect(scanner`select id from remediation_followups limit 1`).rejects.toThrow();

      // Scanner auto-closure via setStatus succeeds cleanly without touching restricted tables!
      await scanner.begin(async (tx) => {
        await setStatus(
          tx,
          [finding!.id],
          'fixed',
          'Verified absent in scanner run',
          { kind: 'system' },
          NOW,
          { verifiedAbsentAt: NOW }
        );
      });

      const [closed] = await owner<{ status: string; verified_absent_at: Date | null }[]>`
        select status, verified_absent_at from findings where id = ${finding!.id}::uuid`;
      expect(closed).toEqual({ status: 'fixed', verified_absent_at: NOW });
    }));
});
