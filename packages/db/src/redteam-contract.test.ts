import { describe, expect, it } from 'vitest';
import { withRuntimeTestDb, withScannerTestDb } from './testing.js';

async function seedWorkflow(owner: Parameters<Parameters<typeof withScannerTestDb>[0]>[1]) {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic red-team DB', 'Example', 'gray_box', 'example.test') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows (engagement_id, name, mode, environment, write_acknowledged)
    values (${engagement!.id}, 'Synthetic workflow', 'internal', 'local', true) returning id`;
  await owner`insert into redteam_scope_rules (workflow_id, pattern) values (${workflow!.id}, 'example.test')`;
  return workflow!.id;
}

describe('red-team database roles', () => {
  it('lets the scanner execute mapped work without granting workflow or principal deletion', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seedWorkflow(owner);
      expect(await scanner`select id from redteam_workflows where id = ${workflowId}`).toHaveLength(
        1
      );
      expect(
        await scanner`select id from redteam_scope_rules where workflow_id = ${workflowId}`
      ).toHaveLength(1);
      await scanner`
        insert into redteam_surfaces (workflow_id, dedupe_key, kind, location, reach, source)
        values (${workflowId}, 'synthetic-surface', 'service', 'https://example.test', 'unknown', 'test')`;
      await scanner`
        insert into redteam_request_slots (workflow_id, host, slot) values (${workflowId}, 'example.test', now())`;
      await expect(
        scanner`delete from redteam_workflows where id = ${workflowId}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        scanner`delete from redteam_principals where workflow_id = ${workflowId}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        scanner`update redteam_principals set role = 'changed' where workflow_id = ${workflowId}`
      ).rejects.toMatchObject({ code: '42501' });
    }));

  it('keeps ephemeral request slots away from the API role', () =>
    withRuntimeTestDb(async (app) => {
      await expect(app`select * from redteam_request_slots`).rejects.toMatchObject({
        code: '42501',
      });
    }));

  it('bounds internal retry metadata to a small object', () =>
    withRuntimeTestDb(async (app, owner) => {
      const workflowId = await seedWorkflow(owner);
      const [run] = await owner<{ id: string }[]>`
        insert into redteam_agent_runs (workflow_id, role) values (${workflowId}, 'recon') returning id`;
      await app`update redteam_agent_runs set pending_settlement=${app.json({ state: 'settled' })}
        where id=${run!.id}`;
      await expect(app`update redteam_agent_runs set pending_settlement='[]'::jsonb
        where id=${run!.id}`).rejects.toMatchObject({ code: '23514' });
      await expect(app`update redteam_agent_runs set pending_settlement=${app.json({ oversized: 'x'.repeat(20000) })}
        where id=${run!.id}`).rejects.toMatchObject({ code: '23514' });
      await app`update redteam_agent_runs set pending_settlement=null where id=${run!.id}`;
    }));

  it('requeues nonterminal receipts without duplicating the activity row', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seedWorkflow(owner);
      const [run] = await owner<{ id: string }[]>`
        insert into redteam_agent_runs (workflow_id, role) values (${workflowId}, 'recon') returning id`;
      const handoff = () =>
        scanner<
          {
            job_id: string;
            job_kind: string;
            job_state: string;
            deduplicated: boolean;
          }[]
        >`
          select job_id, job_kind, job_state, deduplicated
          from public.handoff_redteam_agent(${workflowId}, ${run!.id})`;
      const [first] = await handoff();
      if (!first) throw new Error('Missing handoff receipt');
      await owner`update jobs set state = 'failed', attempts = 3 where id = ${first.job_id}`;
      const [recovered] = await handoff();
      expect(recovered).toMatchObject({
        job_id: first.job_id,
        job_state: 'queued',
        deduplicated: true,
      });
      expect(await owner`select state, attempts from jobs where id = ${first.job_id}`).toEqual([
        { state: 'queued', attempts: 0 },
      ]);

      await owner`update jobs set state = 'done' where id = ${first.job_id}`;
      const [reopened] = await handoff();
      expect(reopened).toMatchObject({ job_state: 'queued', deduplicated: true });
      await owner`update redteam_agent_runs set state = 'failed' where id = ${run!.id}`;
      await owner`update jobs set state = 'failed', attempts = 10 where id = ${first.job_id}`;
      const [terminal] = await handoff();
      expect(terminal).toMatchObject({ job_state: 'failed', deduplicated: true });
      expect(await owner`select count(*)::int as count from jobs`).toEqual([{ count: 1 }]);
    }));

  it('grants only the narrow handoff and validates the workflow/run pair', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflowId = await seedWorkflow(owner);
      const [run] = await owner<{ id: string }[]>`
        insert into redteam_agent_runs (workflow_id, role) values (${workflowId}, 'recon') returning id`;
      const [privileges] = await owner`
        select
          has_function_privilege(
            'panoptes_scanner', 'public.handoff_redteam_agent(uuid,uuid)', 'EXECUTE'
          ) as scanner,
          has_function_privilege(
            'panoptes_app', 'public.handoff_redteam_agent(uuid,uuid)', 'EXECUTE'
          ) as app,
          has_table_privilege('panoptes_scanner', 'public.jobs', 'INSERT') as jobs_insert`;
      expect(privileges).toEqual({ scanner: true, app: false, jobs_insert: false });
      const [receipt] = await scanner`
        select job_id, job_kind, job_state, deduplicated
        from public.handoff_redteam_agent(${workflowId}, ${run!.id})`;
      expect(receipt).toMatchObject({
        job_kind: 'redteam.agent',
        job_state: 'queued',
        deduplicated: false,
      });
      const otherWorkflowId = await seedWorkflow(owner);
      await expect(
        scanner`select * from public.handoff_redteam_agent(${otherWorkflowId}, ${run!.id})`
      ).rejects.toMatchObject({ code: '22023' });
    }));
});
