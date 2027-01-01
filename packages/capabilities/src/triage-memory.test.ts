// Institutional triage memory (`findings.precedents`) and compensating-control drift
// (`workflow.exceptions_drift`) tests against real PostgreSQL via runtime role `panoptes_app`.

import { randomUUID } from 'node:crypto';
import { TRIAGE_MEMORY_ADVISORY_NOTE } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { type Actor, exposedOverMcp } from './define.js';
import { fileFinding, invoke, mcpTools, repositoryAsset } from './index.js';
import { ctxFor, expectCode, insertAccount, NOW, tokenActor } from './test-support.js';
import {
  findingsPrecedents,
  workflowExceptionsDrift,
  type FindingsPrecedentsOutput,
  type WorkflowExceptionsDriftOutput,
} from './triage-memory.js';

async function setupActors(owner: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read', 'triage', 'run'],
  };
  const readToken = tokenActor(randomUUID(), ['read'], { ownerAccountId: admin.id });
  return { admin, member, readToken };
}

describe('institutional triage memory and compensating-control drift capabilities', () => {
  it('registers findings.precedents and workflow.exceptions_drift as read-only MCP-enabled tools', () => {
    expect(findingsPrecedents.scope).toBe('read');
    expect(findingsPrecedents.write).toBe(false);
    expect(exposedOverMcp(findingsPrecedents)).toBe(true);
    expect(mcpTools.has('findings_precedents')).toBe(true);

    expect(workflowExceptionsDrift.scope).toBe('read');
    expect(workflowExceptionsDrift.write).toBe(false);
    expect(exposedOverMcp(workflowExceptionsDrift)).toBe(true);
    expect(mcpTools.has('workflow_exceptions_drift')).toBe(true);
  });

  it('matches historical false_positive precedents, recommends suppression promotion at >=3 FP, and never auto-closes findings', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { member, readToken } = await setupActors(owner);
      const t0 = NOW;
      const t1 = new Date(NOW.getTime() + 60_000);
      const t2 = new Date(NOW.getTime() + 120_000);

      const seeded = await app.begin(async (tx) => {
        await repositoryAsset(tx, 'demo/api-service', t0);
        await repositoryAsset(tx, 'demo/web-app', t0);

        const target = await fileFinding(tx, t0, {
          source: 'scanner',
          rule_id: 'opengrep:javascript.express.security.audit.xss',
          asset_key: 'repo:demo/api-service',
          severity: 'high',
          title: 'Reflected XSS in search response handler',
          anchor: 'apps/api/src/routes/search.ts:42',
          location: { path: 'apps/api/src/routes/search.ts', line: 42 },
          evidence: { snippet: 'res.send(req.query.q)' },
        });

        const fp1 = await fileFinding(tx, t0, {
          source: 'scanner',
          rule_id: 'opengrep:javascript.express.security.audit.xss',
          asset_key: 'repo:demo/api-service',
          severity: 'high',
          title: 'Reflected XSS in filter response handler',
          anchor: 'apps/api/src/routes/filter.ts:18',
          location: { path: 'apps/api/src/routes/filter.ts', line: 18 },
          evidence: { snippet: 'res.send(req.query.filter)' },
        });
        const fp2 = await fileFinding(tx, t0, {
          source: 'scanner',
          rule_id: 'opengrep:javascript.express.security.audit.xss',
          asset_key: 'repo:demo/api-service',
          severity: 'high',
          title: 'Reflected XSS in export response handler',
          anchor: 'apps/api/src/routes/export.ts:27',
          location: { path: 'apps/api/src/routes/export.ts', line: 27 },
          evidence: { snippet: 'res.send(req.query.export)' },
        });
        const fp3 = await fileFinding(tx, t0, {
          source: 'scanner',
          rule_id: 'opengrep:javascript.express.security.audit.xss',
          asset_key: 'repo:demo/api-service',
          severity: 'high',
          title: 'Reflected XSS in preview response handler',
          anchor: 'apps/api/src/routes/preview.ts:31',
          location: { path: 'apps/api/src/routes/preview.ts', line: 31 },
          evidence: { snippet: 'res.send(req.query.preview)' },
        });
        // Open finding must not appear as a precedent.
        const openNoise = await fileFinding(tx, t0, {
          source: 'scanner',
          rule_id: 'opengrep:javascript.express.security.audit.xss',
          asset_key: 'repo:demo/api-service',
          severity: 'high',
          title: 'Reflected XSS in search response handler duplicate',
          anchor: 'apps/api/src/routes/search.ts:99',
          location: { path: 'apps/api/src/routes/search.ts', line: 99 },
        });

        return {
          targetId: target.filed.id,
          fp1Id: fp1.filed.id,
          fp2Id: fp2.filed.id,
          fp3Id: fp3.filed.id,
          openNoiseId: openNoise.filed.id,
        };
      });

      // Triage the 3 historical findings as false_positive.
      await invoke(ctxFor(app, member, t1), 'findings.triage', {
        id: seeded.fp1Id,
        status: 'false_positive',
        reason: 'JSON serializer sets application/json header.',
      });
      await invoke(ctxFor(app, member, t1), 'findings.triage', {
        id: seeded.fp2Id,
        status: 'false_positive',
        reason: 'Output is JSON-encoded by strict middleware.',
      });
      await invoke(ctxFor(app, member, t2), 'findings.triage', {
        id: seeded.fp3Id,
        status: 'false_positive',
        reason: 'Preview endpoint enforces attachment disposition.',
      });

      const result = (await invoke(ctxFor(app, readToken, t2), 'findings.precedents', {
        finding_id: seeded.targetId,
        limit: 5,
      })) as FindingsPrecedentsOutput;

      expect(result.finding_id).toBe(seeded.targetId);
      expect(result.advisory_note).toBe(TRIAGE_MEMORY_ADVISORY_NOTE);
      expect(result.precedents).toHaveLength(3);
      expect(result.precedents.map((p) => p.finding_id)).not.toContain(seeded.openNoiseId);
      expect(result.precedents.map((p) => p.finding_id)).not.toContain(seeded.targetId);

      // Untrusted text fields must carry explicit origin markers.
      for (const p of result.precedents) {
        expect(p.status).toBe('false_positive');
        expect(p.similarity_score).toBeGreaterThanOrEqual(85);
        expect(p.matched_signals).toContain('exact_rule_id');
        expect(p.matched_signals).toContain('same_repo');
        expect(p.matched_signals).toContain('same_directory');
        expect(p.title.untrusted).toBe(true);
        expect(p.repo).toEqual({ untrusted: true, text: 'demo/api-service' });
        expect(p.path?.untrusted).toBe(true);
        expect(p.rationale?.untrusted).toBe(true);
        expect(p.decided_at).toBeInstanceOf(Date);
      }

      expect(result.suggestion).toEqual({
        kind: 'promote_suppression_rule',
        message:
          '3 similar findings were marked false positive; consider creating a scoped workspace suppression rule.',
      });

      // Strict safety check: target finding MUST remain open.
      const [after] = await app<{ status: string }[]>`
        select status from findings where id = ${seeded.targetId}::uuid`;
      expect(after?.status).toBe('open');

      // Unknown finding_id returns not_found; out-of-range limit returns invalid_input.
      await expectCode(
        invoke(ctxFor(app, readToken, t2), 'findings.precedents', { finding_id: randomUUID() }),
        'not_found'
      );
      await expectCode(
        invoke(ctxFor(app, readToken, t2), 'findings.precedents', {
          finding_id: seeded.targetId,
          limit: 11,
        }),
        'invalid_input'
      );
    }));

  it('detects likely_real_regression from previously fixed comments and prior_risk_acceptance across PR assets', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, readToken } = await setupActors(owner);
      const t0 = NOW;
      const t1 = new Date(NOW.getTime() + 60_000);
      const t2 = new Date(NOW.getTime() + 120_000);

      const seeded = await app.begin(async (tx) => {
        const repoAsset = await repositoryAsset(tx, 'demo/api-service', t0);
        await tx`
          insert into assets (parent_id, key, name, kind, first_seen_at, last_seen_at)
          values (${repoAsset.id}::uuid, 'pull:demo/api-service#55', 'PR #55', 'pull_request', ${t0}, ${t0})`;

        const fixedHistoric = await fileFinding(tx, t0, {
          source: 'scanner',
          rule_id: 'opengrep:sql.raw-query',
          asset_key: 'repo:demo/api-service',
          severity: 'high',
          title: 'Raw SQL string interpolation in ledger query',
          anchor: 'apps/api/src/ledger/query.ts:14',
          location: { path: 'apps/api/src/ledger/query.ts', line: 14 },
          evidence: { snippet: 'db.query(`SELECT * FROM ledger WHERE id=${id}`)' },
        });

        const newPrFinding = await fileFinding(tx, t2, {
          source: 'scanner',
          rule_id: 'opengrep:sql.raw-query',
          asset_key: 'pull:demo/api-service#55',
          severity: 'high',
          title: 'Raw SQL string interpolation in ledger query',
          anchor: 'apps/api/src/ledger/query.ts:19',
          location: { path: 'apps/api/src/ledger/query.ts', line: 19 },
          evidence: { snippet: 'db.query(`SELECT * FROM ledger WHERE id=${id}`)' },
        });

        const acceptedHistoric = await fileFinding(tx, t0, {
          source: 'scanner',
          rule_id: 'checkov:CKV_AWS_19',
          asset_key: 'repo:demo/api-service',
          severity: 'medium',
          title: 'Legacy bucket server-side encryption configuration',
          anchor: 'infra/storage/archive.tf:12',
          location: { path: 'infra/storage/archive.tf', line: 12 },
        });

        const similarBucketFinding = await fileFinding(tx, t2, {
          source: 'scanner',
          rule_id: 'checkov:CKV_AWS_19',
          asset_key: 'repo:demo/api-service',
          severity: 'medium',
          title: 'Legacy bucket server-side encryption configuration',
          anchor: 'infra/storage/backup.tf:8',
          location: { path: 'infra/storage/backup.tf', line: 8 },
        });

        return {
          fixedId: fixedHistoric.filed.id,
          newPrId: newPrFinding.filed.id,
          acceptedId: acceptedHistoric.filed.id,
          similarBucketId: similarBucketFinding.filed.id,
        };
      });

      await invoke(ctxFor(app, member, t1), 'findings.triage', {
        id: seeded.fixedId,
        status: 'fixed',
        reason: 'Migrated ledger query to parameterized SQL binding.',
      });

      await invoke(ctxFor(app, admin, t1), 'workflow.exceptions_accept', {
        finding_id: seeded.acceptedId,
        days: 30,
        reason: 'Archive bucket scheduled for decommission next quarter.',
        compensating_controls: 'Restricted by private VPC endpoint and KMS bucket policy.',
      });

      const regressionResult = (await invoke(ctxFor(app, readToken, t2), 'findings.precedents', {
        finding_id: seeded.newPrId,
      })) as FindingsPrecedentsOutput;

      expect(regressionResult.precedents).toHaveLength(1);
      expect(regressionResult.precedents[0]?.finding_id).toBe(seeded.fixedId);
      expect(regressionResult.precedents[0]?.status).toBe('fixed');
      expect(regressionResult.precedents[0]?.matched_signals).toContain('same_repo');
      expect(regressionResult.precedents[0]?.matched_signals).toContain('same_path');
      expect(regressionResult.precedents[0]?.rationale?.text).toContain(
        'Migrated ledger query to parameterized SQL binding.'
      );
      expect(regressionResult.suggestion?.kind).toBe('likely_real_regression');

      const acceptedResult = (await invoke(ctxFor(app, readToken, t2), 'findings.precedents', {
        finding_id: seeded.similarBucketId,
      })) as FindingsPrecedentsOutput;

      expect(acceptedResult.precedents).toHaveLength(1);
      expect(acceptedResult.precedents[0]?.finding_id).toBe(seeded.acceptedId);
      expect(acceptedResult.precedents[0]?.status).toBe('accepted_risk');
      expect(acceptedResult.suggestion?.kind).toBe('prior_risk_acceptance');
    }));

  it('evaluates compensating-control drift across approved exceptions with repo scoping and zero false drift', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, readToken } = await setupActors(owner);
      const tBefore = new Date(NOW.getTime() - 86_400_000);
      const tApprove = NOW;
      const tAfter = new Date(NOW.getTime() + 3_600_000);

      const seeded = await app.begin(async (tx) => {
        await repositoryAsset(tx, 'demo/api-service', tBefore);
        await repositoryAsset(tx, 'demo/api-service-web', tBefore);
        // Detached PR asset on demo/api-service (parent_id = null).
        await tx`
          insert into assets (parent_id, key, name, kind, first_seen_at, last_seen_at)
          values (null, 'pull:demo/api-service#99', 'Detached PR #99', 'pull_request', ${tAfter}, ${tAfter})`;

        // 1. Excepted finding on demo/api-service whose control path will be touched post-approval.
        const fDriftedPath = await fileFinding(tx, tBefore, {
          source: 'scanner',
          rule_id: 'opengrep:legacy.tls-compat',
          asset_key: 'repo:demo/api-service',
          severity: 'critical',
          title: 'Legacy downstream client requires TLS fallback',
          anchor: 'apps/api/src/client.ts:10',
          location: { path: 'apps/api/src/client.ts', line: 10 },
        });

        // 2. Excepted finding on demo/api-service whose RLS keyword is touched by a detached PR finding.
        const fDriftedKeyword = await fileFinding(tx, tBefore, {
          source: 'scanner',
          rule_id: 'opengrep:sql.dynamic-filter',
          asset_key: 'repo:demo/api-service',
          severity: 'medium',
          title: 'Dynamic filter column in admin search',
          anchor: 'apps/api/src/admin/search.ts:44',
          location: { path: 'apps/api/src/admin/search.ts', line: 44 },
        });

        // 3. Clean excepted finding on demo/api-service-web (no post-approval matching findings).
        const fCleanWeb = await fileFinding(tx, tBefore, {
          source: 'scanner',
          rule_id: 'opengrep:csp.inline-style',
          asset_key: 'repo:demo/api-service-web',
          severity: 'low',
          title: 'Inline style tag in legacy marketing banner',
          anchor: 'apps/web/src/banner.tsx:7',
          location: { path: 'apps/web/src/banner.tsx', line: 7 },
        });

        // 4. Pre-approval finding touching nginx/tls.conf -> must NOT trigger drift.
        await fileFinding(tx, tBefore, {
          source: 'scanner',
          rule_id: 'checkov:CKV_NGINX_PRE',
          asset_key: 'repo:demo/api-service',
          severity: 'high',
          title: 'Historical pre-approval nginx warning',
          anchor: 'nginx/tls.conf:4',
          location: { path: 'nginx/tls.conf', line: 4 },
        });

        // 5. Post-approval finding on demo/api-service touching nginx/tls.conf -> HIGH drift.
        await fileFinding(tx, tAfter, {
          source: 'scanner',
          rule_id: 'checkov:CKV_NGINX_TLS11',
          asset_key: 'repo:demo/api-service',
          severity: 'high',
          title: 'Deprecated TLS 1.1 protocol enabled in proxy config',
          anchor: 'infra/nginx/tls.conf:19',
          location: { path: 'infra/nginx/tls.conf', line: 19 },
        });

        // 6. Post-approval finding on detached PR of demo/api-service mentioning RLS -> MEDIUM drift.
        await fileFinding(tx, tAfter, {
          source: 'scanner',
          rule_id: 'panoptes:supabase.rls-gap',
          asset_key: 'pull:demo/api-service#99',
          severity: 'medium',
          title: 'Permissive RLS policy on audit export table',
          anchor: 'supabase/migrations/0099_export.sql:12',
          location: { path: 'supabase/migrations/0099_export.sql', line: 12 },
        });

        // 7. Post-approval unrelated finding on demo/api-service-web (substring trap, no CSP/WAF overlap).
        await fileFinding(tx, tAfter, {
          source: 'scanner',
          rule_id: 'opengrep:logging.author-urls',
          asset_key: 'repo:demo/api-service-web',
          severity: 'high',
          title: 'Unencoded author URLs logged in utility helper',
          anchor: 'apps/web/src/utils/author-urls.ts:22',
          location: { path: 'apps/web/src/utils/author-urls.ts', line: 22 },
        });

        // 8. Post-approval finding on demo/api-service-web touching waf, later closed as false_positive.
        const fClosedWebFp = await fileFinding(tx, tAfter, {
          source: 'scanner',
          rule_id: 'checkov:CKV_WAF_TEST',
          asset_key: 'repo:demo/api-service-web',
          severity: 'high',
          title: 'Test fixture WAF rule warning',
          anchor: 'apps/web/test/waf-fixture.tf:3',
          location: { path: 'apps/web/test/waf-fixture.tf', line: 3 },
        });

        return {
          fDriftedPathId: fDriftedPath.filed.id,
          fDriftedKeywordId: fDriftedKeyword.filed.id,
          fCleanWebId: fCleanWeb.filed.id,
          fClosedWebFpId: fClosedWebFp.filed.id,
        };
      });

      // Mark the web WAF test fixture as false_positive so it does not trigger drift.
      await invoke(ctxFor(app, member, tAfter), 'findings.triage', {
        id: seeded.fClosedWebFpId,
        status: 'false_positive',
        reason: 'Synthetic test fixture only.',
      });

      // Approve formal risk exceptions at tApprove (with compensating_controls from migration 0078).
      const exPath = (await invoke(ctxFor(app, admin, tApprove), 'workflow.exceptions_accept', {
        finding_id: seeded.fDriftedPathId,
        days: 14,
        reason: 'Temporary migration window for legacy TLS partner.',
        compensating_controls:
          'Edge termination pinned in nginx/tls.conf behind Cloudflare Access.',
      })) as { id: string };

      const exKeyword = (await invoke(ctxFor(app, admin, tApprove), 'workflow.exceptions_accept', {
        finding_id: seeded.fDriftedKeywordId,
        days: 30,
        reason: 'Internal admin search refactor queued for next sprint.',
        compensating_controls: 'Enforced by Postgres RLS tenant isolation policies.',
      })) as { id: string };

      const exClean = (await invoke(ctxFor(app, admin, tApprove), 'workflow.exceptions_accept', {
        finding_id: seeded.fCleanWebId,
        days: 45,
        reason: 'Marketing banner retiring next month.',
        compensating_controls: 'Mitigated by WAF rules and Content-Security-Policy header.',
      })) as { id: string };

      // The token belongs to the administrator who asked for all three exceptions.
      const allDrift = (await invoke(ctxFor(app, readToken, tAfter), 'workflow.exceptions_drift', {
        limit: 50,
      })) as WorkflowExceptionsDriftOutput;

      expect(allDrift.checked_count).toBe(3);
      expect(allDrift.drifted_count).toBe(2);
      expect(allDrift.items.map((item) => item.exception_id)).toEqual([
        exPath.id,
        exKeyword.id,
        exClean.id,
      ]);

      const pathItem = allDrift.items[0]!;
      expect(pathItem.drifted).toBe(true);
      expect(pathItem.drift_severity).toBe('high');
      expect(pathItem.title.untrusted).toBe(true);
      expect(pathItem.repo).toEqual({ untrusted: true, text: 'demo/api-service' });
      expect(pathItem.compensating_controls?.untrusted).toBe(true);
      expect(pathItem.drift_signals.length).toBeGreaterThanOrEqual(1);
      expect(pathItem.drift_signals[0]?.untrusted).toBe(true);
      expect(pathItem.drift_signals[0]?.text).toContain('nginx/tls.conf');

      const keywordItem = allDrift.items[1]!;
      expect(keywordItem.drifted).toBe(true);
      expect(keywordItem.drift_severity).toBe('medium');
      expect(keywordItem.drift_signals[0]?.text).toContain('"rls"');

      const cleanItem = allDrift.items[2]!;
      expect(cleanItem.drifted).toBe(false);
      expect(cleanItem.drift_severity).toBe('none');
      expect(cleanItem.drift_signals).toEqual([]);

      // Exact repo filter must not collide between demo/api-service and demo/api-service-web.
      const scopedRepo = (await invoke(
        ctxFor(app, readToken, tAfter),
        'workflow.exceptions_drift',
        { repo: 'demo/api-service' }
      )) as WorkflowExceptionsDriftOutput;
      expect(scopedRepo.checked_count).toBe(2);
      expect(scopedRepo.drifted_count).toBe(2);
      expect(scopedRepo.items.every((i) => i.repo?.text === 'demo/api-service')).toBe(true);

      // Single finding_id filter for Finding Detail badge.
      const singleFinding = (await invoke(
        ctxFor(app, readToken, tAfter),
        'workflow.exceptions_drift',
        { finding_id: seeded.fDriftedPathId }
      )) as WorkflowExceptionsDriftOutput;
      expect(singleFinding.checked_count).toBe(1);
      expect(singleFinding.drifted_count).toBe(1);
      expect(singleFinding.items[0]?.exception_id).toBe(exPath.id);

      // Revoking an exception removes it from active approved drift checks.
      await invoke(ctxFor(app, admin, tAfter), 'workflow.exceptions_revoke', {
        id: exPath.id,
        note: 'Revoked after compensating-control drift was detected in nginx/tls.conf.',
      });

      const afterRevoke = (await invoke(
        ctxFor(app, readToken, tAfter),
        'workflow.exceptions_drift',
        { finding_id: seeded.fDriftedPathId }
      )) as WorkflowExceptionsDriftOutput;
      expect(afterRevoke.checked_count).toBe(0);
      expect(afterRevoke.drifted_count).toBe(0);
      expect(afterRevoke.items).toEqual([]);
    }));

  it('checks only your own exceptions for drift unless you are an administrator', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, readToken } = await setupActors(owner);
      const other: Actor = {
        kind: 'account',
        id: await insertAccount(owner, { role: 'member' }),
        scopes: ['read', 'triage', 'run'],
      };
      const findingIds = await app.begin(async (tx) => {
        await repositoryAsset(tx, 'demo/api-service', NOW);
        const ids: string[] = [];
        for (const line of [10, 20]) {
          const { filed } = await fileFinding(tx, NOW, {
            source: 'scanner',
            rule_id: 'opengrep:legacy.tls-compat',
            asset_key: 'repo:demo/api-service',
            severity: 'medium',
            title: 'Legacy downstream client requires TLS fallback',
            anchor: `apps/api/src/client.ts:${line}`,
            location: { path: 'apps/api/src/client.ts', line },
          });
          ids.push(filed.id);
        }
        return ids;
      });
      const terms = {
        days: 14,
        reason: 'Temporary migration window for a synthetic partner.',
        compensating_controls: 'Edge termination pinned in nginx/tls.conf.',
      };
      const requested = (await invoke(ctxFor(app, member, NOW), 'workflow.exceptions_request', {
        finding_id: findingIds[0],
        ...terms,
      })) as { id: string };
      await invoke(ctxFor(app, admin, NOW), 'workflow.exceptions_decide', {
        id: requested.id,
        decision: 'approve',
        note: 'Reviewed with the synthetic partner.',
      });
      const accepted = (await invoke(ctxFor(app, admin, NOW), 'workflow.exceptions_accept', {
        finding_id: findingIds[1],
        ...terms,
      })) as { id: string };

      const seenBy = async (actor: Actor, input = {}): Promise<string[]> => {
        const drift = (await invoke(
          ctxFor(app, actor, NOW),
          'workflow.exceptions_drift',
          input
        )) as WorkflowExceptionsDriftOutput;
        expect(drift.checked_count).toBe(drift.items.length);
        const register = (await invoke(ctxFor(app, actor, NOW), 'workflow.exceptions_list', {
          state: 'approved',
          ...input,
        })) as { items: { id: string }[] };
        const ids = drift.items.map((item) => item.exception_id).sort();
        expect(ids).toEqual(register.items.map((item) => item.id).sort());
        return ids;
      };

      expect(await seenBy(admin)).toEqual([requested.id, accepted.id].sort());
      expect(await seenBy({ kind: 'system' })).toEqual([requested.id, accepted.id].sort());
      expect(await seenBy(member)).toEqual([requested.id]);
      expect(await seenBy(other)).toEqual([]);
      expect(await seenBy(other, { finding_id: findingIds[0] })).toEqual([]);
      // A token acts for its owner, without the administrator role its scopes do not carry.
      expect(await seenBy(readToken)).toEqual([accepted.id]);
      const memberToken = tokenActor(randomUUID(), ['read'], { ownerAccountId: member.id });
      expect(await seenBy(memberToken)).toEqual([requested.id]);
    }));
});
