// Unit and real-Postgres tests for CTEM blast-radius/crown-jewel risk scoring,
// MITRE ATT&CK detection coverage matrix, defensive STRIDE threat model &
// purple-team tabletop generator, and OWASP LLM/MCP guardrail auditor.

import { randomUUID } from 'node:crypto';
import { type Sql, type TransactionSql, withRuntimeTestDb, withTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import {
  computeCtemScore,
  ctemCrownJewelsSummary,
  ctemPrioritiesList,
  ctemRecompute,
  ctemThreatCapabilities,
  enrichThreatModelWithLlm,
  guardrailsLlmMcpAudit,
  mitreCoverageGet,
  mitreCoverageRefresh,
  threatModelGenerate,
  threatModelGet,
  threatModelList,
} from './ctem-threat.js';
import { type Actor, mcpToolName } from './define.js';
import { platformRules } from './detect/registry.js';
import { ensureDetectionRows } from './detections.js';
import { computeBlastRadius } from './graph/paths.js';
import type { ChainFinding, GraphEdgeInput, GraphNodeInput } from './graph/model.js';
import { invoke, storeGraph } from './index.js';
import { invokeWith } from './invoke.js';
import {
  NOW,
  SYSTEM,
  adversarialCursors,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

async function setupActors(owner: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read', 'triage', 'run'],
  };
  const readToken = tokenActor(randomUUID(), ['read']);
  const runToken = tokenActor(randomUUID(), ['run']);
  return { admin, member, readToken, runToken };
}

function call(db: Sql, actor: Actor, name: string, input: unknown, now = NOW) {
  return invokeWith(ctemThreatCapabilities, ctxFor(db, actor, now), name, input);
}

describe('Pure blast-radius & CTEM composite score unit tests', () => {
  it('computes downstream blast radius, crown-jewel reachability, and internet exposure on graph', () => {
    const nodes: GraphNodeInput[] = [
      { natural: 'entry:anonymous', kind: 'entry', label: 'Anonymous visitor', attrs: {} },
      { natural: 'edge_function:checkout', kind: 'edge_function', label: 'checkout', attrs: {} },
      { natural: 'role:service_role', kind: 'role', label: 'service_role', attrs: {} },
      {
        natural: 'table:public.invoices',
        kind: 'table',
        label: 'public.invoices',
        attrs: {},
        target: { value: 9, reason: 'holds financial billing data' },
      },
      {
        natural: 'table:public.customers',
        kind: 'table',
        label: 'public.customers',
        attrs: {},
        target: { value: 8, reason: 'holds customer PII' },
      },
    ];
    const edges: GraphEdgeInput[] = [
      {
        kind: 'may_call',
        from: 'entry:anonymous',
        to: 'edge_function:checkout',
        strength: 1,
        inferred: false,
        evidence: {},
        attrs: { verify_jwt: false },
      },
      {
        kind: 'acts_as',
        from: 'edge_function:checkout',
        to: 'role:service_role',
        strength: 1,
        inferred: false,
        evidence: {},
        attrs: {},
      },
      {
        kind: 'may_read',
        from: 'role:service_role',
        to: 'table:public.invoices',
        strength: 1,
        inferred: false,
        evidence: {},
        attrs: {},
      },
      {
        kind: 'may_write',
        from: 'role:service_role',
        to: 'table:public.customers',
        strength: 1,
        inferred: false,
        evidence: {},
        attrs: {},
      },
    ];
    const finding: ChainFinding = {
      id: randomUUID(),
      source: 'scanner',
      rule_id: 'panoptes:supabase-verify-jwt-off',
      status: 'open',
      severity: 'high',
      title: 'JWT verification disabled on checkout',
      evidence: { function: 'checkout' },
      location: null,
    };

    const map = computeBlastRadius({ nodes, edges, findings: [finding] });
    const br = map.get(finding.id);
    expect(br).toMatchObject({
      start_node: 'edge_function:checkout',
      blast_radius_nodes: 3,
      reachable_crown_jewels: 2,
      internet_exposed: true,
    });
    expect(br?.crown_jewel_names).toEqual(['public.customers', 'public.invoices']);
  });

  it('weights KEV, EPSS, crown jewels, exposure, secrets, PQC, and SLA breaches deterministically', () => {
    const lowPrivate = computeCtemScore({
      severity: 'low',
      source: 'scanner',
      rule_id: 'opengrep:minor-style',
      internet_exposed: false,
      live_in_prod: false,
      staging_only: false,
      authenticated_exposure: false,
      direct_crown_jewel: false,
      blast_radius_nodes: 0,
      reachable_crown_jewels: 0,
      kev: false,
      malicious_package: false,
      epss: null,
      sla_breached: false,
      sla_at_risk: false,
      pqc_deprecated: false,
      pqc_vulnerable_2030: false,
    });
    const criticalCrown = computeCtemScore({
      severity: 'critical',
      source: 'intel',
      rule_id: 'osv:CVE-2026-0001',
      internet_exposed: true,
      live_in_prod: true,
      staging_only: false,
      authenticated_exposure: false,
      direct_crown_jewel: true,
      blast_radius_nodes: 5,
      reachable_crown_jewels: 2,
      kev: true,
      malicious_package: false,
      epss: 0.92,
      sla_breached: true,
      sla_at_risk: false,
      pqc_deprecated: false,
      pqc_vulnerable_2030: false,
    });
    expect(lowPrivate.composite_score).toBe(10);
    expect(criticalCrown.composite_score).toBe(100);
    expect(criticalCrown.exposure_multiplier).toBe(1.75);
    expect(criticalCrown.crown_jewel_weight).toBe(1.75);
  });

  it('uses valid area.verb capability names', () => {
    const names = ctemThreatCapabilities.map((c) => c.name);
    expect(new Set(names).size).toBe(names.length);
    for (const cap of ctemThreatCapabilities) {
      expect(cap.name).toMatch(/^[a-z0-9]+\.[a-z][a-z0-9_]*$/);
      expect(mcpToolName(cap)).not.toContain('.');
    }
  });
});

describe('CTEM, MITRE ATT&CK, Defensive STRIDE & OWASP LLM/MCP (Real Postgres)', () => {
  it('computes and ranks CTEM blast-radius scores and summarizes crown jewels', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, readToken } = await setupActors(owner);

      // Only admin may recompute CTEM scores.
      await expectCode(call(app, member, 'ctem.recompute', {}), 'forbidden');

      // Seed repo, deployed prod commit, graph, DSPM crown jewel, cloud crown jewel, and findings.
      const repo = (await invoke(ctxFor(app, admin, NOW), 'repos.add', {
        name: 'acme/billing',
        url: 'https://github.com/acme/billing.git',
      })) as { id: string };
      await invoke(ctxFor(app, admin, NOW), 'assets.upsert', {
        kind: 'repo',
        key: 'repo:acme/billing',
        name: 'acme/billing',
      });
      await app`
        insert into deployed_commits (repo_name, environment, commit_sha, provider, deployed_at)
        values ('acme/billing', 'production', ${'c'.repeat(40)}, 'github', ${NOW})`;

      await app.begin((tx) =>
        storeGraph(tx, {
          repo: 'acme/billing',
          branch: 'main',
          commit: 'c'.repeat(40),
          complete: true,
          at: NOW,
          counts: { nodes: {}, edges: {}, not_read: {} },
          nodes: [
            { natural: 'entry:anonymous', kind: 'entry', label: 'Anonymous', attrs: {} },
            { natural: 'edge_function:pay', kind: 'edge_function', label: 'pay', attrs: {} },
            {
              natural: 'table:public.ledger',
              kind: 'table',
              label: 'public.ledger',
              attrs: {},
              target: { value: 9, reason: 'financial ledger' },
            },
          ],
          edges: [
            {
              kind: 'may_call',
              from: 'entry:anonymous',
              to: 'edge_function:pay',
              strength: 1,
              inferred: false,
              evidence: {},
              attrs: { verify_jwt: false },
            },
            {
              kind: 'may_write',
              from: 'edge_function:pay',
              to: 'table:public.ledger',
              strength: 1,
              inferred: false,
              evidence: {},
              attrs: { as: 'service_role' },
            },
          ],
        })
      );

      await invoke(ctxFor(app, admin, NOW), 'dspm.classify', {
        resource_kind: 'table',
        resource_key: 'public.ledger',
        data_class: 'financial',
        exposure: 'public',
        encryption: 'encrypted',
        repo: 'acme/billing',
        reason: 'Primary billing ledger',
      });

      const [cloudAcct] = await app<{ id: string }[]>`
        insert into cloud_accounts (provider, account_key, display_name, environment)
        values ('aws', 'aws_prod_ledger', 'Acme Cloud Production', 'production')
        returning id`;
      await app`
        insert into cloud_resources
          (cloud_account_id, provider, resource_kind, resource_uid, name, exposure, crown_jewel,
           posture_attrs)
        values
          (${cloudAcct!.id}, 'aws', 'database_instance', 'rds:prod-ledger', 'prod-ledger-db',
           'private', true, '{}'),
          (${cloudAcct!.id}, 'aws', 'database_instance', 'rds:old-ledger', 'old-ledger-db',
           'public', true, '{"panoptes_retired": true}')`;

      const oldTime = new Date(NOW.getTime() - 120 * 3_600_000);
      const highRiskFinding = (await invoke(ctxFor(app, SYSTEM, oldTime), 'findings.file', {
        source: 'scanner',
        rule_id: 'panoptes:supabase-verify-jwt-off',
        asset_key: 'repo:acme/billing',
        severity: 'critical',
        title: 'Anonymous edge function writes financial ledger',
        evidence: { function: 'pay', kev: true, epss: 0.85 },
      })) as { id: string };

      const lowRiskFinding = (await invoke(ctxFor(app, SYSTEM, NOW), 'findings.file', {
        source: 'scanner',
        rule_id: 'opengrep:info-note',
        asset_key: 'repo:acme/billing',
        severity: 'low',
        title: 'Minor code note',
      })) as { id: string };

      const recomputed = ctemRecompute.output.parse(await call(app, admin, 'ctem.recompute', {}));
      expect(recomputed.scored).toBe(2);
      expect(recomputed.critical_priority).toBeGreaterThanOrEqual(1);
      expect(recomputed.sla_breached).toBe(1);
      expect(recomputed.crown_jewel_exposed).toBeGreaterThanOrEqual(1);

      const page1 = ctemPrioritiesList.output.parse(
        await call(app, readToken, 'ctem.priorities_list', { limit: 1 })
      );
      expect(page1.items).toHaveLength(1);
      expect(page1.items[0]?.finding_id).toBe(highRiskFinding.id);
      expect(page1.items[0]?.composite_score).toBeGreaterThan(80);
      expect(page1.items[0]?.sla_breached).toBe(true);
      expect(page1.next_cursor).not.toBeNull();

      const page2 = ctemPrioritiesList.output.parse(
        await call(app, readToken, 'ctem.priorities_list', {
          limit: 1,
          cursor: page1.next_cursor!,
        })
      );
      expect(page2.items[0]?.finding_id).toBe(lowRiskFinding.id);
      expect(page2.next_cursor).toBeNull();

      const summary = ctemCrownJewelsSummary.output.parse(
        await call(app, readToken, 'ctem.crown_jewels_summary', {})
      );
      expect(summary.counts.cloud_crown_jewels).toBe(1);
      expect(summary.counts.dspm_sensitive_stores).toBe(1);
      expect(summary.counts.sla_breached_findings).toBe(1);
      expect(summary.top_risks[0]?.finding_id).toBe(highRiskFinding.id);
      expect(repo.id).toBeTruthy();

      for (const bad of adversarialCursors().slice(0, 35)) {
        await expectCode(
          call(app, readToken, 'ctem.priorities_list', { cursor: bad }),
          'invalid_input'
        );
      }
    }));

  describe('with 2,500 open findings', () => {
    /** Adds the findings and returns a count of the statements that wrote scores for them. */
    async function manyFindings(owner: Sql) {
      const [asset] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name) values ('repo', 'repo:acme/app', 'acme/app')
        returning id`;
      await owner`
        insert into findings
          (fingerprint, source, rule_id, asset_id, severity, title, first_seen_at, last_seen_at)
        select encode(sha256(i::text::bytea), 'hex'), 'scanner', 'opengrep:example', ${asset!.id},
               (array['critical', 'high', 'low'])[1 + i % 3], 'Example finding', ${NOW}, ${NOW}
        from generate_series(1, 2500) as x(i)`;
      await owner.unsafe(`
        create table score_writes (n int);
        create function log_score_write() returns trigger language plpgsql security definer as
          $$ begin insert into public.score_writes values (1); return null; end $$;
        create trigger log_score_write after insert on ctem_risk_scores
          for each statement execute function log_score_write();
        create table score_order (n int generated always as identity, finding_id uuid);
        create function log_score_order() returns trigger language plpgsql security definer as
          $$ begin insert into public.score_order (finding_id) values (new.finding_id); return new; end $$;
        create trigger log_score_order before insert on ctem_risk_scores
          for each row execute function log_score_order();`);
      return async (db: Sql | TransactionSql) =>
        (await db<{ n: number }[]>`select count(*)::int as n from score_writes`)[0]!.n;
    }

    it('writes the scores in batches', () =>
      withRuntimeTestDb(async (db, owner) => {
        const { admin } = await setupActors(owner);
        const writes = await manyFindings(owner);
        expect(await call(db, admin, 'ctem.recompute', {})).toMatchObject({ scored: 2500 });
        expect(await writes(owner)).toBeLessThan(20);
        // Two recomputes at once cannot block each other if both write in the same order.
        const written = await owner<{ finding_id: string }[]>`
          select finding_id from score_order order by n`;
        const ids = written.map((row) => row.finding_id);
        expect(ids).toEqual([...ids].sort());
        const stored = await owner`
          select f.severity, count(*)::int as findings, count(distinct s.composite_score)::int as scores,
                 count(s.sla_due_at)::int as due
          from ctem_risk_scores s join findings f on f.id = s.finding_id
          where s.composite_score > 0 and s.computed_at = ${NOW}
          group by f.severity order by f.severity`;
        expect(stored).toEqual([
          { severity: 'critical', findings: 833, scores: 1, due: 833 },
          { severity: 'high', findings: 834, scores: 1, due: 834 },
          { severity: 'low', findings: 833, scores: 1, due: 833 },
        ]);
      }));

    it('stops at the next batch once the caller has gone', () =>
      withTestDb(async (db) => {
        const writes = await manyFindings(db);
        await db.begin(async (tx) => {
          let checks = 0;
          const recompute = ctemRecompute.handler(
            {
              ...ctxFor(db, SYSTEM),
              db: tx,
              track: () => {},
              assertActive: () => {
                checks += 1;
                if (checks === 2) throw new Error('the caller has gone');
              },
            },
            { include_resolved: false }
          );
          await expect(recompute).rejects.toThrow('the caller has gone');
          expect(await writes(tx)).toBe(1);
        });
      }));
  });

  it('maps all 39 YAML detection rules onto MITRE ATT&CK v16, detects blind spots, and updates coverage when rules activate', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { readToken, runToken } = await setupActors(owner);

      const yamlCount = platformRules().length;
      expect(yamlCount).toBe(39);

      // Before any refresh, mitre.coverage_get returns live read-only evaluation.
      const initial = mitreCoverageGet.output.parse(
        await call(app, readToken, 'mitre.coverage_get', {})
      );
      expect(initial.stored).toBe(false);
      expect(initial.coverage.total_rules_yaml).toBe(yamlCount);
      expect(initial.coverage.unmapped_rules).toEqual([]);
      expect(initial.coverage.covered_techniques).toBe(0);
      expect(initial.coverage.partial_techniques).toBeGreaterThan(0);
      expect(initial.coverage.blind_spot_techniques).toBeGreaterThan(0);
      expect(
        initial.coverage.blind_spot_recommendations.some((b) => b.technique_id === 'T1059')
      ).toBe(true);

      // Enable two detection rules in DB and refresh snapshot.
      await ensureDetectionRows(app);
      await app`
        update detections set enabled = true, enabled_at = ${NOW}
        where key in ('role_then_export', 'agent_key_anomaly_burst')`;

      const refreshed = mitreCoverageRefresh.output.parse(
        await call(app, runToken, 'mitre.coverage_refresh', {})
      );
      expect(refreshed.snapshot.covered_techniques).toBeGreaterThanOrEqual(4);
      expect(refreshed.coverage.techniques.find((t) => t.id === 'T1567')?.status).toBe('covered');
      expect(refreshed.coverage.techniques.find((t) => t.id === 'T1110')?.status).toBe('covered');

      // Enable the 6 deepened cloud/CI/secret/PQC/K8s rules and verify expanded technique coverage.
      await app`
        update detections set enabled = true, enabled_at = ${NOW}
        where key in (
          'cloud_iam_privilege_escalation',
          'public_storage_exposure',
          'ci_workflow_tampering',
          'secret_leak_to_deploy_chain',
          'pqc_tls_downgrade_drift',
          'kubernetes_privileged_workload_drift'
        )`;
      const deepened = mitreCoverageRefresh.output.parse(
        await call(app, runToken, 'mitre.coverage_refresh', {}, new Date(NOW.getTime() + 1_000))
      );
      for (const id of ['T1098', 'T1530', 'T1195.002', 'T1552.001', 'T1557', 'T1600', 'T1611']) {
        expect(deepened.coverage.techniques.find((t) => t.id === id)?.status).toBe('covered');
      }

      const stored = mitreCoverageGet.output.parse(
        await call(app, readToken, 'mitre.coverage_get', {})
      );
      expect(stored.stored).toBe(true);
      expect(stored.snapshot?.id).toBe(deepened.snapshot.id);

      // Append-only verified.
      await expect(app`delete from mitre_coverage_snapshots`).rejects.toMatchObject({
        code: '42501',
      });
    }));

  it('audits OWASP LLM/MCP guardrails and generates defensive STRIDE threat models & tabletop exercises', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken, runToken } = await setupActors(owner);

      // Seed repo with AI write tool (no kill switches) & risky MCP tool name, plus non-ZDR provider metadata.
      const repo = (await invoke(ctxFor(app, admin, NOW), 'repos.add', {
        name: 'acme/ai-assistant',
        url: 'https://github.com/acme/ai-assistant.git',
      })) as { id: string };
      await invoke(ctxFor(app, admin, NOW), 'assets.upsert', {
        kind: 'repo',
        key: 'repo:acme/ai-assistant',
        name: 'acme/ai-assistant',
      });
      await app`
        update repos
        set ai_state = ${app.json({
          main: {
            projects: [
              {
                functions: [{ name: 'summarize' }],
                keys: [{ name: 'ANTHROPIC_API_KEY' }],
                tools: [{ name: 'update_billing', access: 'write' }],
                switches: [],
              },
            ],
            mcp_tools: [{ name: 'run_shell_exec', description: 'Run command' }],
          },
        })}
        where id = ${repo.id}`;

      await app`
        insert into model_provider_secrets
          (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, zdr_enforced)
        values
          ('openai', 1, ${Buffer.alloc(12, 1)}, ${Buffer.alloc(16, 2)}, ${Buffer.alloc(16, 3)},
           'sk-proj-...1234', ${'f'.repeat(64)}, false)`;

      const audit = guardrailsLlmMcpAudit.output.parse(
        await call(app, runToken, 'guardrails.llm_mcp_audit', {
          record_findings: true,
          asset_key: 'repo:acme/ai-assistant',
        })
      );
      expect(audit.checks_recorded).toBe(12);
      expect(
        audit.scorecard.checks.find((c) => c.check_id === 'owasp_llm:llm02_zdr_data_privacy')
          ?.status
      ).toBe('fail');
      expect(
        audit.scorecard.checks.find((c) => c.check_id === 'owasp_llm:llm06_excessive_agency')
          ?.status
      ).toBe('warn');
      expect(
        audit.scorecard.checks.find((c) => c.check_id === 'mcp_guard:mcp03_tool_least_privilege')
          ?.status
      ).toBe('warn');
      expect(audit.findings_recorded).toBeGreaterThanOrEqual(1);

      const checksInDb = await app<{ n: number }[]>`
        select count(*)::int as n from posture_checks where engine = 'owasp_llm_mcp'`;
      expect(checksInDb[0]?.n).toBe(12);

      // Generate strictly defensive STRIDE threat model + tabletop brief.
      const tm = threatModelGenerate.output.parse(
        await call(app, runToken, 'threatmodel.generate', {
          scope_kind: 'repo',
          scope_key: 'acme/ai-assistant',
        })
      );
      expect(tm.snapshot.generator).toBe('deterministic');
      expect(tm.stride_matrix.categories).toHaveLength(6);
      expect(tm.tabletop_scenarios.length).toBeGreaterThanOrEqual(4);
      for (const scenario of tm.tabletop_scenarios) {
        expect(scenario.safety_boundary).toBe('defensive_tabletop_only');
      }

      const fetched = threatModelGet.output.parse(
        await call(app, readToken, 'threatmodel.get', { id: tm.snapshot.id })
      );
      expect(fetched.snapshot.evidence_hash).toBe(tm.snapshot.evidence_hash);

      const listed = threatModelList.output.parse(
        await call(app, readToken, 'threatmodel.list', { scope_kind: 'repo', limit: 10 })
      );
      expect(listed.items).toHaveLength(1);

      // A cloud resource changes the evidence, unless a complete listing no longer returned it.
      const evidence = async () =>
        threatModelGenerate.output.parse(
          await call(app, runToken, 'threatmodel.generate', {
            scope_kind: 'repo',
            scope_key: 'acme/ai-assistant',
          })
        ).snapshot.evidence_hash;
      await app`
        with account as (
          insert into cloud_accounts (provider, account_key, display_name)
          values ('aws', 'aws_assistant', 'Acme Cloud') returning id
        )
        insert into cloud_resources
          (cloud_account_id, provider, resource_kind, resource_uid, name, exposure, posture_attrs)
        select id, 'aws', 'storage_bucket', 'gone', 'gone', 'public', '{"panoptes_retired": true}'
        from account`;
      expect(await evidence()).toBe(tm.snapshot.evidence_hash);
      await app`update cloud_resources set posture_attrs = '{}'`;
      expect(await evidence()).not.toBe(tm.snapshot.evidence_hash);
      await app`update cloud_resources set posture_attrs = '{"panoptes_retired": true}'`;

      // Optional LLM enrichment falls back cleanly to deterministic when no provider is configured.
      const fallback = await enrichThreatModelWithLlm({
        db: app,
        actor: admin,
        now: () => new Date(NOW.getTime() + 1000),
        scope_kind: 'workspace',
        scope_key: 'default',
      });
      expect(fallback.enriched).toBe(false);
      expect(fallback.snapshot.generator).toBe('deterministic');

      for (const bad of adversarialCursors().slice(0, 30)) {
        await expectCode(
          call(app, readToken, 'threatmodel.list', { cursor: bad }),
          'invalid_input'
        );
      }
    }));
});
