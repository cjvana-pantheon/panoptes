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

describe('authorized red-team capabilities', () => {
  it('uses valid capability names', () => {
    const names = redteamCapabilities.map((capability) => capability.name);
    expect(new Set(names).size).toBe(names.length);
    for (const name of names) expect(name).toMatch(/^redteam\.[a-z][a-z0-9_]*$/);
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
});
