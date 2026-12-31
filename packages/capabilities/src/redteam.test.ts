import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import type { Actor } from './define.js';
import { invokeWith } from './invoke.js';
import { planRedteamWorkflow, redteamCapabilities } from './redteam.js';
import { ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

function call(
  db: Sql,
  actor: Actor,
  name: string,
  input: unknown,
  env?: Readonly<Record<string, string | undefined>>
) {
  return invokeWith(
    redteamCapabilities,
    { ...ctxFor(db, actor), ...(env === undefined ? {} : { env }) },
    name,
    input
  );
}

async function seedWorkflow(owner: Sql): Promise<string> {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic red-team capability', 'Example', 'gray_box', 'example.test') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows (engagement_id, name, mode, environment, write_acknowledged)
    values (${engagement!.id}, 'Synthetic workflow', 'internal', 'local', true) returning id`;
  return workflow!.id;
}

describe('authorized red-team capabilities', () => {
  it('uses valid capability names', () => {
    const names = redteamCapabilities.map((capability) => capability.name);
    expect(new Set(names).size).toBe(names.length);
    for (const name of names) expect(name).toMatch(/^redteam\.[a-z][a-z0-9_]*$/);
  });

  it('publishes administrator scope for administrator-only operations', () => {
    const scopes = Object.fromEntries(
      redteamCapabilities.map((capability) => [capability.name, capability.scope])
    );
    for (const name of [
      'redteam.workflow_create',
      'redteam.workflow_update',
      'redteam.workflow_scopes_set',
      'redteam.principal_upsert',
      'redteam.workflow_start',
      'redteam.workflow_test',
      'redteam.offensive_queue',
      'redteam.agent_queue',
    ])
      expect(scopes[name]).toBe('admin');
    expect(scopes['redteam.surface_review']).toBe('triage');
    expect(scopes['redteam.agent_review']).toBe('triage');
  });

  it('seals principals, gates execution, plans checks and reviews agent findings', () =>
    withRuntimeTestDb(async (app, owner) => {
      const directory = await mkdtemp(join(tmpdir(), 'redteam-capability-'));
      const keyFile = join(directory, 'host-key');
      await writeFile(keyFile, Buffer.alloc(32, 7), { mode: 0o400 });
      const env = { ...process.env, PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: keyFile };
      try {
        const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
        const triage = tokenActor(randomUUID(), ['read', 'triage', 'run']);
        const [engagement] = await owner<{ id: string }[]>`
          insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
          values ('Northwind Ledger assessment', 'Synthetic Security', 'gray_box', 'example.test API')
          returning id`;
        const engagementId = engagement!.id;
        const secret = 'Bearer synthetic-principal-secret';
        const created = await call(
          app,
          admin,
          'redteam.workflow_create',
          {
            engagement_id: engagementId,
            name: 'Northwind red team',
            environment: 'local',
            base_url: 'https://example.test',
            scopes: [{ pattern: 'example.test', exclude: false }],
            principals: [
              { name: 'user-a', role: 'user', tenant: 'tenant-a', authorization: secret },
              {
                name: 'user-b',
                role: 'user',
                tenant: 'tenant-b',
                authorization: 'Bearer second-secret',
              },
            ],
            write_acknowledged: true,
            execution_mode: 'hybrid',
          },
          env
        );
        const workflow = created as { id: string };
        expect(JSON.stringify(created)).not.toContain(secret);
        const storedPrincipal = await app`
          select authorization_ciphertext is not null as sealed, authorization_masked
          from redteam_principals where workflow_id = ${workflow.id} order by name`;
        expect(storedPrincipal).toHaveLength(2);
        expect(storedPrincipal.every((row) => row.sealed)).toBe(true);
        expect(JSON.stringify(storedPrincipal)).not.toContain(secret);

        await expectCode(
          call(app, triage, 'redteam.workflow_start', { id: workflow.id, acknowledge: true }, env),
          'forbidden'
        );
        await call(
          app,
          admin,
          'redteam.workflow_start',
          { id: workflow.id, acknowledge: true },
          env
        );
        await call(
          app,
          triage,
          'redteam.surface_create',
          {
            workflow_id: workflow.id,
            surface: {
              kind: 'route',
              location: '/invoices/{id}',
              method: 'GET',
              reach: 'user',
              params: [{ name: 'id', in: 'path', tags: ['tenant'] }],
              tags: ['tenant-param'],
              source: 'code:routes.ts:10',
            },
          },
          env
        );
        await planRedteamWorkflow(app, workflow.id);
        const detail = await call(app, triage, 'redteam.workflow_get', { id: workflow.id }, env);
        const checks = (
          detail as { checks: { check_class: string; required_principals: string }[] }
        ).checks;
        expect(
          checks.some(
            (check) => check.check_class === 'authz-object' && check.required_principals === 'two'
          )
        ).toBe(true);
        const check = checks.find((item) => item.check_class === 'authz-object')!;
        const checkId = (detail as { checks: { id: string; check_class: string }[] }).checks.find(
          (item) => item.check_class === 'authz-object'
        )!.id;
        expect(check.required_principals).toBe('two');

        const queued = await call(
          app,
          admin,
          'redteam.agent_queue',
          {
            workflow_id: workflow.id,
            role: 'hunt',
            check_id: checkId,
            provider: 'ollama',
            profile: 'investigation',
          },
          env
        );
        const runId = (queued as { run: { id: string } }).run.id;
        const output = {
          assessment: 'confirmed',
          summary: 'Synthetic cross-tenant draft',
          note: 'Human review required',
          finding: {
            title: 'Synthetic tenant isolation draft',
            severity: 'high',
            confidence: 'likely',
            reproduction: 'Synthetic reproduction only; no real tenant data.',
            impact: 'Synthetic impact statement.',
            remediation: 'Enforce tenant authorization in the synthetic route.',
          },
          new_surfaces: [],
        };
        await app`
          update redteam_agent_runs set state = 'done', output = ${app.json(output)}, review_status = 'pending',
            provider = 'ollama', model_used = 'ollama/synthetic', finished_at = now() where id = ${runId}`;
        const reviewed = await call(
          app,
          admin,
          'redteam.agent_review',
          {
            id: runId,
            decision: 'accepted',
            note: 'Reviewed synthetic draft',
          },
          env
        );
        const finding = (reviewed as { finding: { id: string; finding_id: string | null } })
          .finding;
        expect(finding.finding_id).not.toBeNull();
        const linked = await app`
          select r.title, f.source from redteam_findings r join findings f on f.id = r.finding_id
          where r.id = ${finding.id}`;
        expect(linked[0]?.source).toBe('pentest');
        const run = await app`select review_note from redteam_agent_runs where id = ${runId}`;
        expect(run[0]?.review_note).toBe('Reviewed synthetic draft');
        const linkedEvidence = await app`
          select evidence->>'engagement_id' as engagement_id from findings where id = ${finding.finding_id}`;
        expect(linkedEvidence[0]?.engagement_id).toBe(engagementId);
        const retried = await call(
          app,
          admin,
          'redteam.agent_review',
          { id: runId, decision: 'accepted' },
          env
        );
        expect(retried).toMatchObject({ finding: { id: finding.id } });
        await expectCode(
          call(app, admin, 'redteam.agent_review', { id: runId, decision: 'rejected' }, env),
          'conflict'
        );
        expect(
          await app`select count(*)::int as count from redteam_findings where agent_run_id = ${runId}`
        ).toEqual([{ count: 1 }]);

        const report = await call(app, triage, 'redteam.workflow_report', { id: workflow.id }, env);
        expect((report as { report: { text: string } }).report.text).toContain('Red team report');
        const artifact = await call(
          app,
          admin,
          'redteam.artifact_create',
          {
            workflow_id: workflow.id,
            description: 'Synthetic probe artifact',
            cleanup: 'Remove the synthetic artifact.',
          },
          env
        );
        expect(artifact).toMatchObject({ status: 'open' });
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('keeps a linked check pending until the last pending draft is rejected', () =>
    withRuntimeTestDb(async (app, owner) => {
      const workflowId = await seedWorkflow(owner);
      const [surface] = await owner<{ id: string }[]>`
        insert into redteam_surfaces (workflow_id, dedupe_key, kind, location, method, reach, source)
        values (${workflowId}, ${`redteam:review:${workflowId}`}, 'route',
          'https://example.test/probe', 'GET', 'user', 'test') returning id`;
      const [check] = await owner<{ id: string }[]>`
        insert into redteam_checks
          (workflow_id, surface_id, check_class, risk_score, priority, rationale,
           required_principals, auto_probe, review_status)
        values (${workflowId}, ${surface!.id}, 'exposure', 80, 'high', 'Synthetic review',
          'none', 'http', 'pending') returning id`;
      const output = {
        assessment: 'needs_evidence',
        summary: 'Synthetic draft',
        note: 'No finding is supported.',
        new_surfaces: [],
      };
      const runs = await owner<{ id: string }[]>`
        insert into redteam_agent_runs
          (workflow_id, check_id, surface_id, role, state, output, review_status)
        values
          (${workflowId}, ${check!.id}, ${surface!.id}, 'hunt', 'done', ${owner.json(output)}, 'pending'),
          (${workflowId}, ${check!.id}, ${surface!.id}, 'hunt', 'done', ${owner.json(output)}, 'pending')
        returning id`;
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      await call(app, admin, 'redteam.agent_review', {
        id: runs[0]!.id,
        decision: 'rejected',
      });
      expect(
        await app`select review_status, status from redteam_checks where id = ${check!.id}`
      ).toEqual([{ review_status: 'pending', status: 'todo' }]);
      await call(app, admin, 'redteam.agent_review', {
        id: runs[1]!.id,
        decision: 'rejected',
      });
      expect(
        await app`select review_status, status from redteam_checks where id = ${check!.id}`
      ).toEqual([{ review_status: 'not_required', status: 'todo' }]);
    }));

  it('preserves the current check outcome unless acceptance explicitly replaces it', () =>
    withRuntimeTestDb(async (app, owner) => {
      const workflowId = await seedWorkflow(owner);
      const [surface] = await owner<{ id: string }[]>`
        insert into redteam_surfaces (workflow_id, dedupe_key, kind, location, method, reach, source)
        values (${workflowId}, ${`redteam:status:${workflowId}`}, 'route',
          'https://example.test/probe', 'GET', 'user', 'test') returning id`;
      const [check] = await owner<{ id: string }[]>`
        insert into redteam_checks
          (workflow_id, surface_id, check_class, risk_score, priority, rationale,
           required_principals, auto_probe, review_status, status)
        values (${workflowId}, ${surface!.id}, 'exposure', 80, 'high', 'Synthetic review',
          'none', 'http', 'pending', 'finding') returning id`;
      const output = {
        assessment: 'needs_evidence',
        summary: 'Synthetic draft',
        note: 'No finding is supported.',
        new_surfaces: [],
      };
      const runs = await owner<{ id: string }[]>`
        insert into redteam_agent_runs
          (workflow_id, check_id, surface_id, role, state, output, review_status)
        values
          (${workflowId}, ${check!.id}, ${surface!.id}, 'hunt', 'done', ${owner.json(output)}, 'pending'),
          (${workflowId}, ${check!.id}, ${surface!.id}, 'hunt', 'done', ${owner.json(output)}, 'pending')
        returning id`;
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      await call(app, admin, 'redteam.agent_review', {
        id: runs[0]!.id,
        decision: 'accepted',
      });
      expect(await app`select status from redteam_checks where id = ${check!.id}`).toEqual([
        { status: 'finding' },
      ]);
      await call(app, admin, 'redteam.agent_review', {
        id: runs[1]!.id,
        decision: 'accepted',
        check_status: 'blocked',
      });
      expect(await app`select status from redteam_checks where id = ${check!.id}`).toEqual([
        { status: 'blocked' },
      ]);
    }));

  it('pages agent runs newest first without losing older drafts', () =>
    withRuntimeTestDb(async (app, owner) => {
      const workflowId = await seedWorkflow(owner);
      await owner`
        insert into redteam_agent_runs
          (id, workflow_id, role, state, review_status, created_at, updated_at)
        select
          ('00000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid,
          ${workflowId}, 'hunt', 'done', 'pending',
          '2026-01-01T00:00:00Z'::timestamptz + n * interval '1 second',
          '2026-01-01T00:00:00Z'::timestamptz + n * interval '1 second'
        from generate_series(1, 501) as n`;
      const triage = tokenActor(randomUUID(), ['read']);
      const first = (await call(app, triage, 'redteam.workflow_get', {
        id: workflowId,
      })) as {
        agent_runs: { id: string }[];
        agent_runs_next_cursor: string | null;
        truncated: boolean;
      };
      expect(first.agent_runs).toHaveLength(500);
      expect(first.agent_runs[0]?.id).toBe('00000000-0000-4000-8000-000000000501');
      expect(first.agent_runs.at(-1)?.id).toBe('00000000-0000-4000-8000-000000000002');
      expect(first.agent_runs_next_cursor).not.toBeNull();
      expect(first.truncated).toBe(true);
      const second = (await call(app, triage, 'redteam.workflow_get', {
        id: workflowId,
        agent_limit: 1,
        agent_cursor: first.agent_runs_next_cursor!,
      })) as typeof first;
      expect(second.agent_runs.map((run) => run.id)).toEqual([
        '00000000-0000-4000-8000-000000000001',
      ]);
      expect(second.agent_runs_next_cursor).toBeNull();
      expect(second.truncated).toBe(false);
    }));

  it('persists a complete report beyond the former column limit', () =>
    withRuntimeTestDb(async (app, owner) => {
      const workflowId = await seedWorkflow(owner);
      await owner`
        insert into redteam_findings
          (workflow_id, title, severity, confidence, reproduction, impact, remediation, review_status)
        select ${workflowId}, 'Synthetic finding ' || i, 'low', 'likely',
          repeat('x', 10000), repeat('y', 10000), repeat('z', 10000), 'accepted'
        from generate_series(1, 40) as i`;
      const triage = tokenActor(randomUUID(), ['read', 'triage']);
      const result = (await call(app, triage, 'redteam.workflow_report', {
        id: workflowId,
      })) as { report: { text: string } };
      expect(result.report.text).toContain('Red team report');
      const [stored] = await app<{ length: number }[]>`
        select length(report_markdown) as length from redteam_workflows where id = ${workflowId}`;
      expect(stored?.length).toBeGreaterThan(1_000_000);
    }));
});
