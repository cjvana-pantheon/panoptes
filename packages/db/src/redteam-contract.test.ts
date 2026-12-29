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
});
