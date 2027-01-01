import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { openOpaqueSecret } from '@panoptes/models';
import { describe, expect, it } from 'vitest';
import { encodeCursor, type Actor } from './define.js';
import { invokeWith } from './invoke.js';
import { planRedteamWorkflow, redteamCapabilities, redteamWorkflowGet } from './redteam.js';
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

  it('validates ledger cursor parts and page bounds before querying', () => {
    const id = randomUUID();
    for (const field of [
      'surface_cursor',
      'evidence_cursor',
      'finding_cursor',
      'artifact_cursor',
    ]) {
      expect(redteamWorkflowGet.input.safeParse({ id, [field]: 'not-a-cursor' }).success).toBe(
        false
      );
      expect(
        redteamWorkflowGet.input.safeParse({
          id,
          [field]: encodeCursor(['2026-02-30T00:00:00.000000Z', id]),
        }).success
      ).toBe(false);
    }
    for (const risk of ['-1', '101', '2147483648', '1.5', '01']) {
      expect(
        redteamWorkflowGet.input.safeParse({ id, check_cursor: encodeCursor([risk, id]) }).success
      ).toBe(false);
    }
    expect(
      redteamWorkflowGet.input.safeParse({ id, check_cursor: encodeCursor(['0', id]) }).success
    ).toBe(true);
    for (const field of [
      'surface_limit',
      'check_limit',
      'evidence_limit',
      'finding_limit',
      'artifact_limit',
    ]) {
      expect(redteamWorkflowGet.input.safeParse({ id, [field]: 0 }).success).toBe(false);
      expect(redteamWorkflowGet.input.parse({ id, [field]: 201 })).toMatchObject({ [field]: 200 });
    }
  });

  it('refuses duplicate normalized principal names and blank artifact edits before storage', () =>
    withRuntimeTestDb(async (app, owner) => {
      const workflowId = await seedWorkflow(owner);
      const [workflow] = await app<{ engagement_id: string }[]>`
        select engagement_id from redteam_workflows where id = ${workflowId}`;
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      await expectCode(
        call(app, admin, 'redteam.workflow_create', {
          engagement_id: workflow!.engagement_id,
          name: 'Synthetic duplicate principals',
          principals: [
            { name: 'user-a', role: 'user', tenant: 'tenant-a' },
            { name: ' user-a ', role: 'user', tenant: 'tenant-b' },
          ],
        }),
        'invalid_input'
      );
      expect(await app`select count(*)::int as count from redteam_workflows`).toEqual([
        { count: 1 },
      ]);
      const artifact = (await call(app, admin, 'redteam.artifact_create', {
        workflow_id: workflowId,
        description: 'Synthetic artifact',
        cleanup: 'Remove the synthetic artifact.',
      })) as { id: string };
      for (const field of ['description', 'cleanup']) {
        await expectCode(
          call(app, admin, 'redteam.artifact_update', { id: artifact.id, [field]: ' \n\t ' }),
          'invalid_input'
        );
      }
      expect(
        await app`select description, cleanup from redteam_artifacts where id = ${artifact.id}`
      ).toEqual([{ description: 'Synthetic artifact', cleanup: 'Remove the synthetic artifact.' }]);
    }));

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
        const secret = 'Bearer ab';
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
              { name: ' user-a ', role: 'user', tenant: 'tenant-a', authorization: secret },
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
        const storedPrincipal = await app<{ sealed: boolean; authorization_masked: string }[]>`
          select authorization_ciphertext is not null as sealed, authorization_masked
          from redteam_principals where workflow_id = ${workflow.id} order by name`;
        expect(storedPrincipal).toHaveLength(2);
        expect(storedPrincipal.every((row) => row.sealed)).toBe(true);
        expect(storedPrincipal.map((row) => row.authorization_masked)).toEqual([
          'Configured',
          'Configured',
        ]);
        expect(JSON.stringify(storedPrincipal)).not.toContain(secret);
        for (const authorization of [secret, undefined]) {
          const principal = await call(
            app,
            admin,
            'redteam.principal_upsert',
            {
              workflow_id: workflow.id,
              name: ' user-a ',
              role: 'user',
              tenant: 'tenant-a',
              ...(authorization === undefined ? {} : { authorization }),
            },
            env
          );
          expect(principal).toMatchObject({ authorization_masked: { text: 'Configured' } });
        }
        const [sealedPrincipal] = await app<
          {
            name: string;
            authorization_iv: Buffer;
            authorization_ciphertext: Buffer;
            authorization_auth_tag: Buffer;
          }[]
        >`
          select name, authorization_iv, authorization_ciphertext, authorization_auth_tag
          from redteam_principals where workflow_id = ${workflow.id} and name = 'user-a'`;
        expect(
          openOpaqueSecret(
            `redteam-principal:${workflow.id}:${sealedPrincipal!.name}`,
            {
              keyVersion: 1,
              iv: sealedPrincipal!.authorization_iv,
              ciphertext: sealedPrincipal!.authorization_ciphertext,
              authTag: sealedPrincipal!.authorization_auth_tag,
            },
            Buffer.alloc(32, 7)
          )
        ).toBe(secret);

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
        const principals = (detail as { principals: { authorization_masked: { text: string } }[] })
          .principals;
        expect(principals.map((principal) => principal.authorization_masked.text)).toEqual([
          'Configured',
          'Configured',
        ]);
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

  it('serializes concurrent rejections before deciding whether sibling drafts remain pending', () =>
    withRuntimeTestDb(async (app, owner) => {
      const workflowId = await seedWorkflow(owner);
      const [surface] = await owner<{ id: string }[]>`
        insert into redteam_surfaces (workflow_id, dedupe_key, kind, location, method, reach, source)
        values (${workflowId}, ${`redteam:concurrent:${workflowId}`}, 'route',
          'https://example.test/probe', 'GET', 'user', 'test') returning id`;
      const [check] = await owner<{ id: string }[]>`
        insert into redteam_checks
          (workflow_id, surface_id, check_class, risk_score, priority, rationale,
           required_principals, auto_probe, review_status)
        values (${workflowId}, ${surface!.id}, 'exposure', 80, 'high', 'Synthetic review',
          'none', 'http', 'pending') returning id`;
      const runs = await owner<{ id: string }[]>`
        insert into redteam_agent_runs
          (workflow_id, check_id, surface_id, role, state, review_status)
        values
          (${workflowId}, ${check!.id}, ${surface!.id}, 'hunt', 'done', 'pending'),
          (${workflowId}, ${check!.id}, ${surface!.id}, 'hunt', 'done', 'pending')
        returning id`;
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      let reviews: Promise<unknown>[] = [];
      // Hold the check so both transactions reach its decision boundary before either
      // can commit. Without locking before the sibling read both retain `pending`.
      await owner.begin(async (tx) => {
        await tx`select id from redteam_checks where id = ${check!.id} for update`;
        reviews = runs.map((run) =>
          call(app, admin, 'redteam.agent_review', { id: run.id, decision: 'rejected' })
        );
        await expect
          .poll(
            async () => {
              const [waiting] = await owner<{ count: number }[]>`
                select count(*)::int as count from pg_stat_activity
                where datname = current_database() and wait_event_type = 'Lock'
                  and query like '%redteam_checks%'`;
              return waiting?.count ?? 0;
            },
            { timeout: 5_000, interval: 10 }
          )
          .toBe(2);
      });
      await Promise.all(reviews);
      expect(
        await app`select review_status, status from redteam_checks where id = ${check!.id}`
      ).toEqual([{ review_status: 'not_required', status: 'todo' }]);
      expect(
        await app`select distinct review_status from redteam_agent_runs where workflow_id = ${workflowId}`
      ).toEqual([{ review_status: 'rejected' }]);
    }));

  it('retrieves and reviews every ledger page beyond 500 rows', () =>
    withRuntimeTestDb(async (app, owner) => {
      const workflowId = await seedWorkflow(owner);
      await owner`
        insert into redteam_surfaces
          (id, workflow_id, dedupe_key, kind, location, method, reach, source, review_status, created_at)
        select ('00000000-0000-4000-8001-' || lpad(n::text, 12, '0'))::uuid,
          ${workflowId}, 'surface:' || n, 'route', '/probe/' || n, 'GET', 'user', 'test', 'pending',
          '2026-01-01T00:00:00Z'::timestamptz + n * interval '1 microsecond'
        from generate_series(1, 501) as n`;
      await owner`
        insert into redteam_checks
          (id, workflow_id, surface_id, check_class, risk_score, priority, rationale,
           required_principals, auto_probe)
        select ('00000000-0000-4000-8002-' || lpad(n::text, 12, '0'))::uuid,
          ${workflowId}, ('00000000-0000-4000-8001-' || lpad(n::text, 12, '0'))::uuid,
          'exposure', n % 101, 'low', 'Synthetic paginated review', 'none', 'http'
        from generate_series(1, 501) as n`;
      await owner`
        insert into redteam_evidence
          (id, workflow_id, kind, summary, digest_sha256, created_at)
        select ('00000000-0000-4000-8003-' || lpad(n::text, 12, '0'))::uuid,
          ${workflowId}, 'manual', 'Synthetic evidence ' || n, ${'a'.repeat(64)},
          '2026-01-01T00:00:00Z'::timestamptz + n * interval '1 microsecond'
        from generate_series(1, 501) as n`;
      await owner`
        insert into redteam_findings
          (id, workflow_id, title, severity, confidence, reproduction, impact, remediation, created_at)
        select ('00000000-0000-4000-8004-' || lpad(n::text, 12, '0'))::uuid,
          ${workflowId}, 'Synthetic finding ' || n, 'low', 'likely', 'Synthetic steps',
          'Synthetic impact', 'Synthetic remediation',
          '2026-01-01T00:00:00Z'::timestamptz + n * interval '1 microsecond'
        from generate_series(1, 501) as n`;
      await owner`
        insert into redteam_artifacts (id, workflow_id, description, cleanup, created_at)
        select ('00000000-0000-4000-8005-' || lpad(n::text, 12, '0'))::uuid,
          ${workflowId}, 'Synthetic artifact ' || n, 'Remove the synthetic artifact.',
          '2026-01-01T00:00:00Z'::timestamptz + n * interval '1 microsecond'
        from generate_series(1, 501) as n`;
      const reader = tokenActor(randomUUID(), ['read']);
      type Page = {
        surfaces: { id: string }[];
        surfaces_next_cursor: string | null;
        checks: { id: string }[];
        checks_next_cursor: string | null;
        evidence: { id: string }[];
        evidence_next_cursor: string | null;
        findings: { id: string }[];
        findings_next_cursor: string | null;
        artifacts: { id: string }[];
        artifacts_next_cursor: string | null;
        truncated: boolean;
      };
      const first = (await call(app, reader, 'redteam.workflow_get', { id: workflowId })) as Page;
      for (const collection of [
        'surfaces',
        'checks',
        'evidence',
        'findings',
        'artifacts',
      ] as const) {
        expect(first[collection]).toHaveLength(500);
        expect(first[`${collection}_next_cursor`]).not.toBeNull();
      }
      expect(first.truncated).toBe(true);
      const second = (await call(app, reader, 'redteam.workflow_get', {
        id: workflowId,
        surface_limit: 1,
        surface_cursor: first.surfaces_next_cursor!,
        check_limit: 1,
        check_cursor: first.checks_next_cursor!,
        evidence_limit: 1,
        evidence_cursor: first.evidence_next_cursor!,
        finding_limit: 1,
        finding_cursor: first.findings_next_cursor!,
        artifact_limit: 1,
        artifact_cursor: first.artifacts_next_cursor!,
      })) as Page;
      for (const collection of [
        'surfaces',
        'checks',
        'evidence',
        'findings',
        'artifacts',
      ] as const) {
        expect(second[collection]).toHaveLength(1);
        expect(second[`${collection}_next_cursor`]).toBeNull();
        expect(
          new Set([...first[collection], ...second[collection]].map((row) => row.id)).size
        ).toBe(501);
      }
      expect(second.truncated).toBe(false);
      const expectedChecks = await app<{ id: string }[]>`
        select id from redteam_checks where workflow_id = ${workflowId} order by risk_score desc, id`;
      expect([...first.checks, ...second.checks].map((row) => row.id)).toEqual(
        expectedChecks.map((row) => row.id)
      );
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      await call(app, admin, 'redteam.surface_review', {
        id: second.surfaces[0]!.id,
        decision: 'accepted',
      });
      await call(app, admin, 'redteam.check_update', {
        id: second.checks[0]!.id,
        status: 'pass',
      });
      await call(app, admin, 'redteam.artifact_update', {
        id: second.artifacts[0]!.id,
        status: 'done',
      });
      expect(
        await app`select review_status from redteam_surfaces where id = ${second.surfaces[0]!.id}`
      ).toEqual([{ review_status: 'accepted' }]);
      expect(
        await app`select status from redteam_checks where id = ${second.checks[0]!.id}`
      ).toEqual([{ status: 'pass' }]);
      expect(
        await app`select status from redteam_artifacts where id = ${second.artifacts[0]!.id}`
      ).toEqual([{ status: 'done' }]);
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
