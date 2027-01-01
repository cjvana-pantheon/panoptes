import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import type { Actor } from './define.js';
import { invokeWith } from './invoke.js';
import { redteamCapabilities } from './redteam.js';
import { ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

function call(db: Sql, actor: Actor, name: string, input: unknown) {
  return invokeWith(redteamCapabilities, { ...ctxFor(db, actor) }, name, input);
}

async function seed(owner: Sql) {
  await owner`
    insert into repos (name, url, branches, enabled)
    values ('demo/api-service', 'https://github.com/example/demo.git', array['main'], true)`;
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic offensive capability', 'Example', 'gray_box', 'example.test') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, write_acknowledged, execution_mode,
       source_repo, source_branch)
    values
      (${engagement!.id}, 'Offensive capability', 'internal', 'local', 'https://example.test', true,
       'offensive', 'https://github.com/example/demo.git', 'main') returning id`;
  await owner`insert into redteam_scope_rules (workflow_id, pattern) values (${workflow!.id}, 'example.test')`;
  const [surface] = await owner<{ id: string }[]>`
    insert into redteam_surfaces
      (workflow_id, dedupe_key, kind, location, method, reach, source)
    values (${workflow!.id}, 'offensive-capability-surface', 'route', '/login', 'POST', 'user', 'test')
    returning id`;
  return { workflowId: workflow!.id, surfaceId: surface!.id };
}

describe('offensive red-team capabilities', () => {
  it('requires an active admin and queues offensive work without retries', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { workflowId } = await seed(owner);
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      const triage = tokenActor(randomUUID(), ['read', 'triage', 'run']);
      const input = {
        workflow_id: workflowId,
        action: 'repository_build',
        command: 'pnpm build',
        acknowledged: true,
      };
      await expectCode(call(app, triage, 'redteam.offensive_queue', input), 'forbidden');
      const result = (await call(app, admin, 'redteam.offensive_queue', input)) as {
        scan_job: { id: string; kind: string };
      };
      expect(result.scan_job.kind).toBe('redteam.offensive');
      const [queued] = await app<{ kind: string; max_attempts: number }[]>`
        select kind, max_attempts from scan_jobs where id = ${result.scan_job.id}`;
      expect(queued).toEqual({ kind: 'redteam.offensive', max_attempts: 1 });
      await expectCode(
        call(app, admin, 'redteam.offensive_queue', {
          workflow_id: workflowId,
          action: 'exploit_chain',
          acknowledged: true,
          steps: [{ method: 'POST', path: '/api/login' }],
        }),
        'invalid_input'
      );
    }));

  it('admits builds only from enabled watched repositories and branches', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { workflowId } = await seed(owner);
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      const input = {
        workflow_id: workflowId,
        action: 'repository_build',
        command: 'pnpm build',
        acknowledged: true,
      };
      for (const source of [
        { repo: 'https://example.test/unwatched.git', branch: 'main' },
        { repo: 'demo/api-service', branch: 'unwatched' },
      ]) {
        await owner`update redteam_workflows set source_repo = ${source.repo}, source_branch = ${source.branch}
          where id = ${workflowId}`;
        await expectCode(call(app, admin, 'redteam.offensive_queue', input), 'invalid_input');
      }
      await owner`update redteam_workflows set source_repo = 'demo/api-service', source_branch = 'main'
        where id = ${workflowId}`;
      await owner`update repos set enabled = false where name = 'demo/api-service'`;
      await expectCode(call(app, admin, 'redteam.offensive_queue', input), 'invalid_input');
      expect(await app`select count(*)::int as count from scan_jobs`).toEqual([{ count: 0 }]);
      await owner`update repos set enabled = true where name = 'demo/api-service'`;
      await expect(call(app, admin, 'redteam.offensive_queue', input)).resolves.toMatchObject({
        scan_job: { kind: 'redteam.offensive' },
      });
      await owner`
        insert into repos (name, url, branches, enabled)
        values ('demo/worker-service', 'https://github.com/example/demo.git', array['staging'], true)`;
      await owner`update redteam_workflows set source_repo = 'https://github.com/example/demo.git',
        source_branch = 'staging' where id = ${workflowId}`;
      await expect(call(app, admin, 'redteam.offensive_queue', input)).resolves.toMatchObject({
        scan_job: { kind: 'redteam.offensive' },
      });
    }));

  it('audits only validated action metadata on successful, invalid and denied requests', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      const reader = tokenActor(randomUUID(), ['read']);
      const safePath = '/api/action?trace=synthetic-request-marker';
      const safeBody =
        '{"authorization":"{{authorization}}","name":"{{principal}}","role":"{{role}}","tenant":"{{tenant}}","data":"synthetic-request-content"}';
      const input = {
        workflow_id: workflowId,
        surface_id: surfaceId,
        action: 'exploit_chain',
        acknowledged: true,
        steps: [{ method: 'POST', path: safePath, body_template: safeBody }],
      };
      const queued = (await call(app, admin, 'redteam.offensive_queue', input)) as {
        scan_job: { id: string };
      };
      const [job] = await app<{ payload: unknown }[]>`
        select payload from scan_jobs where id = ${queued.scan_job.id}`;
      expect(job?.payload).toEqual(input);
      const invalid = {
        ...input,
        acknowledged: false,
        steps: [{ method: 'POST', path: '/api/action?token=qz', body_template: 'password=rw' }],
      };
      await expectCode(call(app, admin, 'redteam.offensive_queue', invalid), 'invalid_input');
      await expectCode(call(app, reader, 'redteam.offensive_queue', invalid), 'forbidden');
      // Invalid metadata fields themselves may contain secrets; allowlisting field names
      // alone is insufficient when the refused input never passed the operation schema.
      await expectCode(
        call(app, admin, 'redteam.offensive_queue', {
          workflow_id: 'synthetic-invalid-id-secret',
          action: 'synthetic-invalid-action-secret',
          command: 'synthetic-invalid-command-secret',
          principal_ids: ['synthetic-invalid-principal-secret'],
          body_template: 'synthetic-invalid-body-secret',
        }),
        'invalid_input'
      );
      const audits = await app<{ args: { input: unknown }; outcome: string }[]>`
        select args, outcome from audit_log where capability = 'redteam.offensive_queue' order by id`;
      expect(audits.map((row) => row.outcome)).toEqual(['ok', 'error', 'denied', 'error']);
      for (const audit of audits.slice(0, 3)) {
        expect(audit.args.input).toEqual({
          workflow_id: workflowId,
          surface_id: surfaceId,
          action: 'exploit_chain',
          principal_ids: [],
          attempts: null,
          command: null,
          acknowledged: audit.outcome === 'ok',
        });
      }
      expect(audits[3]?.args.input).toEqual({
        workflow_id: null,
        surface_id: null,
        action: null,
        principal_ids: [],
        attempts: null,
        command: null,
        acknowledged: false,
      });
      const auditText = JSON.stringify(audits);
      for (const prohibited of [safePath, safeBody, 'qz', 'rw', 'synthetic-invalid-'])
        expect(auditText).not.toContain(prohibited);
    }));

  it('rejects literal request credentials before durable enqueue', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      for (const step of [
        { method: 'POST', path: '/login', body_template: '{"password":"qz"}' },
        { method: 'POST', path: '/login', body_template: 'password=rw' },
        { method: 'POST', path: '/login', body_template: 'Bearer sx' },
        { method: 'POST', path: '/login?code=ty' },
        { method: 'POST', path: '/login?token=synthetic-literal-secret' },
      ]) {
        const error = await expectCode(
          call(app, admin, 'redteam.offensive_queue', {
            workflow_id: workflowId,
            surface_id: surfaceId,
            action: 'exploit_chain',
            acknowledged: true,
            steps: [step],
          }),
          'invalid_input'
        );
        expect(error.message).toContain('{{authorization}}');
      }
      const bodyError = await expectCode(
        call(app, admin, 'redteam.offensive_queue', {
          workflow_id: workflowId,
          surface_id: surfaceId,
          action: 'brute_force',
          acknowledged: true,
          principal_ids: [randomUUID()],
          body_template: 'password=vz',
        }),
        'invalid_input'
      );
      expect(bodyError.message).toContain('{{authorization}}');
      expect(await app`select count(*)::int as count from scan_jobs`).toEqual([{ count: 0 }]);
      const audits = await app<{ args: unknown }[]>`
        select args from audit_log where capability = 'redteam.offensive_queue'`;
      const stored = JSON.stringify(audits);
      for (const secret of ['qz', 'rw', 'sx', 'ty', 'vz', 'synthetic-literal-secret'])
        expect(stored).not.toContain(secret);
      expect(stored).not.toContain('body_template');
      expect(stored).not.toContain('steps');
    }));

  it('returns agent offensive drafts as untrusted browser text', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      const output = {
        assessment: 'needs_evidence',
        summary: 'Synthetic offensive draft',
        note: 'Human review required.',
        new_surfaces: [],
        offensive_actions: [
          {
            action: 'exploit_chain',
            surface_id: surfaceId,
            steps: [{ method: 'POST', path: '/api/login', body_template: '{{authorization}}' }],
          },
        ],
      };
      await owner`
        insert into redteam_agent_runs (workflow_id, role, state, output, review_status)
        values (${workflowId}, 'recon', 'done', ${owner.json(output)}, 'accepted')`;
      const triage = tokenActor(randomUUID(), ['read', 'triage']);
      const detail = (await call(app, triage, 'redteam.workflow_get', { id: workflowId })) as {
        agent_runs: {
          output: {
            offensive_actions: {
              steps: { path: { untrusted: true; text: string }; body_template: { text: string } }[];
            }[];
          };
        }[];
      };
      expect(detail.agent_runs[0]?.output.offensive_actions[0]?.steps[0]?.path).toEqual({
        untrusted: true,
        text: '/api/login',
      });
      expect(detail.agent_runs[0]?.output.offensive_actions[0]?.steps[0]?.body_template).toEqual({
        untrusted: true,
        text: '{{authorization}}',
      });
      expect(detail.agent_runs[0]).not.toHaveProperty('pending_settlement');
    }));
});
