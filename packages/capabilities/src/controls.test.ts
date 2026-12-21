import { randomUUID } from 'node:crypto';
import { controlOwners, controlPacket, controlsRecords } from '@panoptes/core/controls';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { controlsCapabilities, controlsRegister, controlsHistory } from './controls.js';
import { type Actor, exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import {
  NOW,
  SYSTEM,
  auditRows,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

const framework = 'NIST CSF 2.0';
const alternate = 'NIST SP 800-53 Rev. 5';
const target = { framework, control_id: 'ID.AM-02' };
const record = {
  action: 'submit',
  reference: 'Review 14',
  summary: 'Inventory checked',
  valid_through: '2026-12-31',
};
const review = { action: 'approve', slot: 1, review_note: 'Record matches the inventory.' };

async function setup(db: Sql, owner: Sql) {
  const admin: Actor = { kind: 'account', scopes: ['admin'], id: await insertAccount(owner) };
  const member: Actor = {
    kind: 'account',
    scopes: ['read'],
    id: await insertAccount(owner, { role: 'member' }),
  };
  await owner`update accounts set display_name=case when id=${admin.id} then 'Reviewer' else 'Custodian' end`;
  let now = NOW;
  const call = (name: string, input: object = {}, actor: Actor = admin) =>
    invokeWith(controlsCapabilities, ctxFor(db, actor, now), 'controls.' + name, input);
  const register = async (name = framework, actor?: Actor) =>
    controlsRegister.output.parse(await call('register', { framework: name }, actor));
  const history = async (params: object = {}) =>
    controlsHistory.output.parse(await call('history', { ...target, ...params }));
  const update = (revision: number, params: object, actor?: Actor) =>
    call('update', { ...target, revision, ...params }, actor);
  const current = async () => {
    const row = (await register()).controls[0];
    if (!row) throw new Error('Expected a control');
    return row;
  };
  const packet = async (actor?: Actor) =>
    controlPacket.parse(await call('packet', { framework }, actor)).json.text;
  return {
    admin,
    member,
    register,
    history,
    update,
    call,
    current,
    packet,
    at: (moment: string) => {
      now = new Date(moment);
    },
  };
}

it('declares each mapped and unmapped control and starts with no implied approvals', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { register, member, call, history } = await setup(db, owner);
    const data = await register(framework, member);
    expect(data.frameworks).toEqual([framework, alternate]);
    expect(data.controls).toHaveLength(6);
    expect(data.controls.every((c) => !c.owner && !c.evidence.length && c.revision === 0)).toBe(
      true
    );
    expect(data.can_edit).toBe(false);
    expect(data.controls.at(-1)).toMatchObject({ id: 'RC.RP-03', area: null });
    expect((await register(alternate)).controls.at(-1)).toMatchObject({ id: 'CP-9', area: null });
    expect(await history()).toEqual({ items: [], next_cursor: null });
    await expectCode(call('register', { framework: 'Unknown' }), 'invalid_input');
    await expectCode(call('history', { ...target, framework: alternate }), 'invalid_input');
  }));

it('assigns, reassigns and clears existing accounts with bounded lookup and append-only history', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { admin, member, current, update, history, call, register } = await setup(db, owner);
    const disabled = await insertAccount(owner, { disabled: true });
    const assignment = (id: string | null) => ({ action: 'assign', owner_account_id: id });
    await expectCode(update(0, assignment(disabled)), 'invalid_input');
    await expectCode(update(0, assignment(randomUUID())), 'invalid_input');
    await update(0, assignment(member.id));
    expect(await current()).toMatchObject({
      owner: { text: 'Custodian' },
      owner_active: true,
      owner_id: member.id,
    });
    expect((await register(framework, member)).controls[0]?.owner_id).toBeNull();
    await owner`update accounts set disabled_at=now() where id=${member.id}`;
    expect((await current()).owner_active).toBe(false);
    await update(1, assignment(admin.id));
    await update(2, assignment(null));
    expect((await current()).owner).toBeNull();
    const events = await history({ limit: 2 });
    expect(events.items.map((r) => [r.revision, r.actor.text, r.owner?.text ?? null])).toEqual([
      [3, 'Reviewer', null],
      [2, 'Reviewer', 'Reviewer'],
    ]);
    const older = await history({ cursor: events.next_cursor });
    expect(older.items.map((r) => r.owner?.text)).toEqual(['Custodian']);
    expect(older.next_cursor).toBeNull();
    await expectCode(
      call('history', { framework, control_id: 'ID.RA-06', cursor: events.next_cursor }),
      'invalid_input'
    );
    await expectCode(call('history', { ...target, cursor: 'invalid' }), 'invalid_input');
    await expect(db`update control_changes set revision=20`).rejects.toMatchObject({
      code: '42501',
    });
    await expect(db`delete from control_changes`).rejects.toMatchObject({ code: '42501' });
    expect((await auditRows(db)).filter((r) => r.outcome === 'ok').map((r) => r.actor_id)).toEqual([
      admin.id,
      admin.id,
      admin.id,
    ]);
    await owner`insert into accounts(display_name,email,role)
 select 'Candidate '||n,'person-'||n||'@example.test','member' from generate_series(1,27)n`;
    const full = controlOwners.parse(await call('owners'));
    expect(full.items).toHaveLength(25);
    expect(full.more).toBe(true);
    const lookup = async (search: string) => controlOwners.parse(await call('owners', { search }));
    expect((await lookup('candIDate 27')).items).toHaveLength(1);
    expect((await lookup('Custodian')).items).toEqual([]);
    expect((await lookup('%')).items).toEqual([]);
  }));

it('preserves corrections and review notes while requiring a new approval for every changed reference', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { update, current, history } = await setup(db, owner);
    await update(0, record);
    expect((await current()).evidence[0]).toMatchObject({
      status: 'pending',
      reference: { text: 'Review 14', untrusted: true },
    });
    await update(1, review);
    expect((await current()).evidence[0]?.status).toBe('approved');
    await expectCode(update(2, review), 'conflict');
    await update(2, { ...review, action: 'return', review_note: 'Provide the next schedule' });
    await expectCode(update(3, review), 'conflict');
    await expectCode(update(3, { ...record, action: 'correct', slot: 1 }), 'invalid_input');
    await update(3, {
      ...record,
      action: 'correct',
      slot: 1,
      summary: 'A <date> is attached to the record.',
    });
    expect((await current()).evidence[0]).toMatchObject({ status: 'pending', review_note: null });
    await update(4, review);
    await update(5, { ...review, action: 'expire', review_note: 'Superseded' });
    expect((await current()).evidence[0]).toMatchObject({ status: 'expired', expires_at: NOW });
    await expectCode(update(6, review), 'conflict');
    await update(6, { ...record, action: 'correct', slot: 1, reference: 'Review 15' });
    expect((await current()).evidence[0]?.status).toBe('pending');
    const trail = await history();
    expect(trail.items.map((r) => r.action)).toEqual([
      'correct',
      'expire',
      'approve',
      'correct',
      'return',
      'approve',
      'submit',
    ]);
    expect(trail.items[4]?.review_note).toEqual({
      text: 'Provide the next schedule',
      untrusted: true,
    });
    const [raw] = await db`select * from control_changes where revision=2`;
    const mapped = controlsRecords.control_changes.fromRow(raw);
    expect(controlsRecords.control_changes.schema.parse(mapped).summary?.text).toEqual(
      record.summary
    );
  }));

it('computes expiry at UTC midnight and refreshes the selected framework packet independently of a stale page', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { update, current, packet, register, member, admin, at } = await setup(db, owner);
    await update(0, { action: 'assign', owner_account_id: member.id });
    await update(1, record);
    await update(2, review);
    at('2026-12-31T23:59:59.999Z');
    expect((await current()).evidence[0]?.status).toBe('approved');
    at('2027-01-01T00:00:00.000Z');
    const json = await packet(member);
    expect(json).not.toContain(member.id);
    expect(json).not.toContain(admin.id);
    expect(json).not.toContain('email');
    expect(json).not.toContain(alternate);
    const contents = JSON.parse(json) as { controls: unknown[] };
    expect(contents.controls).toHaveLength(6);
    expect(contents.controls[0]).toMatchObject({
      owner: 'Custodian',
      evidence: [
        {
          reference: 'Review 14',
          status: 'expired',
          changed_by: 'Reviewer',
          review_note: review.review_note,
        },
      ],
    });
    expect(contents.controls.at(-1)).toMatchObject({ id: 'RC.RP-03', evidence: [] });
    expect((await current()).evidence[0]?.status).toBe('expired');
    await expectCode(update(3, { ...review, action: 'return' }), 'conflict');
    expect((await register(alternate)).controls[0]?.revision).toBe(0);
  }));

it('rejects missing, duplicate, unsupported and oversized evidence, expired dates and excess slots', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { update, current } = await setup(db, owner);
    for (const bad of [
      { reference: '' },
      { reference: 'https://example.test' },
      { reference: 'Z'.repeat(97) },
      { summary: ' ' },
      { summary: 'a'.repeat(301) },
      { valid_through: '2026-02-29' },
      { valid_through: '2026-12-04' },
      { valid_through: '2027-12-05' },
      { control_id: 'unlisted' },
      { attachment: 'placeholder' },
    ])
      await expectCode(update(0, { ...record, ...bad }), 'invalid_input');
    await expectCode(update(0, review), 'conflict');
    await update(0, { ...record, valid_through: '2027-12-04' });
    await expectCode(update(1, { ...record, reference: ' review 14 ' }), 'invalid_input');
    await expectCode(update(1, { ...review, review_note: ' ' }), 'invalid_input');
    await expectCode(update(1, { ...review, slot: 6 }), 'invalid_input');
    for (let i = 1; i < 5; i++) await update(i, { ...record, reference: 'Example #' + i });
    await expectCode(update(5, { ...record, reference: 'Extra' }), 'conflict');
    expect((await current()).evidence).toHaveLength(5);
    await update(5, { ...record, slot: 5, action: 'correct', reference: 'Updated' });
    expect((await current()).evidence[4]?.reference.text).toBe('Updated');
  }));

it('denies member edits, machine callers, disabled actors and demoted administrators with stale scopes', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { admin, member, update, register, call, packet } = await setup(db, owner);
    expect(controlsCapabilities.every((c) => !exposedOverMcp(c))).toBe(true);
    for (const actor of [SYSTEM, tokenActor(randomUUID(), ['admin'])]) {
      await expectCode(call('register', {}, actor), 'forbidden');
      await expectCode(update(0, record, actor), 'forbidden');
    }
    await expectCode(update(0, record, member), 'forbidden');
    await expectCode(call('owners', {}, member), 'forbidden');
    await owner`update accounts set role='member' where id=${admin.id}`;
    expect((await register()).can_edit).toBe(false);
    await expectCode(update(0, record), 'forbidden');
    await expectCode(call('owners'), 'forbidden');
    await owner`update accounts set disabled_at=now() where id=${admin.id}`;
    await expectCode(packet(), 'forbidden');
    await expectCode(update(0, record), 'forbidden');
    expect(await db`select revision from control_changes`).toHaveLength(0);
    expect((await auditRows(db)).every((r) => r.outcome === 'denied')).toBe(true);
  }));

it('serializes first assignments and competing reviews, then audits only accepted versions as successful', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { admin, member, current, update } = await setup(db, owner);
    const settled = await Promise.allSettled(
      [admin.id, member.id].map((id) => update(0, { action: 'assign', owner_account_id: id }))
    );
    expect(settled.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    await update(1, record);
    const conflict = await Promise.allSettled([
      update(2, review),
      update(2, { ...review, action: 'return' }),
    ]);
    expect(conflict.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect((await current()).revision).toBe(3);
    const log = await auditRows(db);
    expect(log.filter((r) => r.outcome === 'ok')).toHaveLength(3);
    expect(log.filter((r) => r.error_code === 'conflict')).toHaveLength(2);
  }));

it('isolates service-scoped control evidence, tracks evidence owner/kind/review/expiry/drill metadata, and enforces honest non-attestation wording', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { admin, member, call, at } = await setup(db, owner);
    const [svc] = await owner<{ id: string }[]>`
      insert into services (name, owner_account_id, criticality, sensitivity, created_at, changed_at, changed_by)
      values ('Payments API', ${admin.id}, 'high', 'confidential', ${NOW}, ${NOW}, ${admin.id})
      returning id`;
    const serviceId = svc!.id;

    // Submit installation-wide evidence and distinct service-scoped drill evidence on the same control.
    await call('update', {
      ...target,
      revision: 0,
      action: 'submit',
      reference: 'Global-Policy-01',
      summary: 'Installation-wide inventory review.',
      valid_through: '2027-06-01',
      evidence_kind: 'policy',
      evidence_owner_account_id: member.id,
    });

    // Reject drill_outcome on non-drill evidence kinds.
    await expectCode(
      call('update', {
        ...target,
        service_id: serviceId,
        revision: 0,
        action: 'submit',
        reference: 'Bad-Outcome',
        summary: 'Should fail validation.',
        valid_through: '2027-01-15',
        evidence_kind: 'document',
        drill_outcome: 'passed',
      }),
      'invalid_input'
    );

    // Record service-scoped drill evidence with owner, outcome, and next due date.
    await call('update', {
      ...target,
      service_id: serviceId,
      revision: 0,
      action: 'submit',
      reference: 'DRILL-PAY-Q4',
      summary: 'Payments API failover and restore tabletop drill.',
      valid_through: '2026-12-20',
      evidence_kind: 'drill',
      evidence_owner_account_id: member.id,
      drill_outcome: 'passed',
      next_due_date: '2027-03-15',
    });

    const scopedPending = controlsRegister.output.parse(
      await call('register', { framework, service_id: serviceId }, admin)
    );
    expect(scopedPending.service_scope).toMatchObject({
      mode: 'service',
      service_id: serviceId,
      service_name: { untrusted: true, text: 'Payments API' },
    });
    expect(scopedPending.not_audit_attestation_notice.toLowerCase()).toContain('not');

    const pendingCtrl = scopedPending.controls[0]!;
    expect(pendingCtrl.evidence).toHaveLength(1);
    expect(pendingCtrl.evidence[0]).toMatchObject({
      reference: { untrusted: true, text: 'DRILL-PAY-Q4' },
      status: 'pending',
      evidence_kind: 'drill',
      evidence_owner: { untrusted: true, text: 'Custodian' },
      evidence_owner_active: true,
      reviewed_at: null,
      expiring_soon: true,
      drill_outcome: 'passed',
    });
    expect(pendingCtrl.evidence[0]?.next_due_at).not.toBeNull();

    // Approve service-scoped drill evidence -> sets reviewed_at.
    at('2026-12-06T09:30:00Z');
    await call('update', {
      ...target,
      service_id: serviceId,
      revision: pendingCtrl.revision,
      action: 'approve',
      slot: 1,
      review_note: 'Restore RTO verified under 15 minutes.',
    });

    const scopedApproved = controlsRegister.output.parse(
      await call('register', { framework, service_id: serviceId }, member)
    );
    const approvedSlot = scopedApproved.controls[0]!.evidence[0]!;
    expect(approvedSlot.status).toBe('approved');
    expect(approvedSlot.reviewed_at).toEqual(new Date('2026-12-06T09:30:00Z'));
    expect(approvedSlot.evidence_owner_id).toBeNull();

    // Installation-wide register does NOT include the service-scoped drill evidence.
    const globalReg = controlsRegister.output.parse(await call('register', { framework }, admin));
    expect(globalReg.service_scope).toEqual({
      mode: 'installation',
      service_id: null,
      service_name: null,
    });
    expect(globalReg.controls[0]!.evidence).toHaveLength(1);
    expect(globalReg.controls[0]!.evidence[0]!.reference.text).toBe('Global-Policy-01');
    expect(globalReg.controls[0]!.evidence[0]!.expiring_soon).toBe(false);

    // Scoped packet contains the service name and drill metadata, never internal account IDs.
    const scopedJson = controlPacket.parse(
      await call('packet', { framework, service_id: serviceId }, member)
    ).json.text;
    expect(scopedJson).not.toContain(admin.id);
    expect(scopedJson).not.toContain(member.id);
    const parsedPacket = JSON.parse(scopedJson) as {
      scope_mode: string;
      service_name: string | null;
      not_audit_attestation_notice: string;
      controls: Array<{
        evidence: Array<{
          reference: string;
          evidence_kind: string;
          evidence_owner: string;
          drill_outcome: string;
          reviewed_at: string;
        }>;
      }>;
    };
    expect(parsedPacket.scope_mode).toBe('service');
    expect(parsedPacket.service_name).toBe('Payments API');
    expect(parsedPacket.not_audit_attestation_notice.toLowerCase()).toContain('not');
    expect(parsedPacket.controls[0]?.evidence[0]).toMatchObject({
      reference: 'DRILL-PAY-Q4',
      evidence_kind: 'drill',
      evidence_owner: 'Custodian',
      drill_outcome: 'passed',
      reviewed_at: '2026-12-06T09:30:00.000Z',
    });

    // Scoped history only shows service-scoped revisions.
    const scopedHistory = controlsHistory.output.parse(
      await call('history', { ...target, service_id: serviceId }, admin)
    );
    expect(scopedHistory.items.map((i) => i.action)).toEqual(['approve', 'submit']);

    // Unknown or archived service rejected cleanly.
    await expectCode(call('register', { framework, service_id: randomUUID() }, admin), 'not_found');
    await owner`update services set archived_at = ${NOW} where id = ${serviceId}`;
    await expectCode(
      call('update', {
        ...target,
        service_id: serviceId,
        revision: scopedApproved.controls[0]!.revision,
        action: 'assign',
        owner_account_id: member.id,
      }),
      'invalid_input'
    );
  }));
