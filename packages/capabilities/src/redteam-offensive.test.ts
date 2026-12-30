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
    }));
});
