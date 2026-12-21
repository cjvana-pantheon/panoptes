import { PanoptesError } from '@panoptes/core';
import { reportInput } from '@panoptes/core/intake';
import {
  SERVICE_CRITICALITY,
  SERVICE_SENSITIVITY,
  serviceReference,
} from '@panoptes/core/services';
import { z } from 'zod';
import { auditText } from './audit.js';
import { defineCapability, type HandlerCtx, storedTextSchema } from './define.js';
import {
  servicesList,
  servicesMappingPreview,
  servicesOwners,
  servicesWorkspaces,
} from './services-catalog.js';
export { servicesList, servicesMappingPreview, servicesOwners, servicesWorkspaces };

const manual = { scope: 'admin', accountOnly: true, mcp: false, write: true } as const;
const scope = reportInput.pick({ repository: true, workspace: true });
const settings = z.strictObject({
  name: storedTextSchema(1, 80)
    .transform((s) => s.trim().replace(/\s+/gu, ' '))
    .refine((s) => !!s && s === auditText(s)),
  owner_account_id: z.guid().toLowerCase(),
  criticality: z.enum(SERVICE_CRITICALITY),
  sensitivity: z.enum(SERVICE_SENSITIVITY),
});
const reference = serviceReference.strict();
const edit = reference.extend(settings.shape);
type Ref = z.output<typeof reference>;
type Workspace = z.output<typeof scope>;

function conflict(): never {
  throw new PanoptesError('conflict', 'The assignment or service changed. Refresh and try again.');
}

// Serialize the small number of catalog changes, then lock account rows in
// the same order as team administration. Privileges are rechecked after waits.
async function editor({ actor, db }: HandlerCtx, owner?: string, serviceId?: string) {
  if (actor.kind !== 'account')
    throw new PanoptesError('forbidden', 'An administrator must sign in.');
  await db`select pg_advisory_xact_lock(hashtextextended('service-catalog',0))`;
  const rows =
    await db`select id,role from accounts where (id in (${actor.id},${owner ?? null}) or id=(select owner_account_id from services where id=${serviceId ?? null})) and disabled_at is null order by id for share`;
  if (!rows.some((a) => a.id === actor.id && a.role === 'admin'))
    throw new PanoptesError('forbidden', 'An active administrator is required.');
  if (owner && !rows.some((a) => a.id === owner))
    throw new PanoptesError('invalid_input', 'Select an active owner.');
  return actor.id;
}
async function current({ db }: HandlerCtx, ref: Ref, archived = false) {
  const [row] =
    await db`select owner_account_id from services where id=${ref.id} and revision=${ref.revision} and (archived_at is not null)=${archived} for update`;
  if (!row) return conflict();
  return z.guid().parse(row.owner_account_id);
}
async function uniqueName({ db }: HandlerCtx, name: string, id?: string) {
  const rows =
    await db`select id from services where lower(name)=lower(${name}) and id is distinct from ${id ?? null}::uuid`;
  if (rows.length)
    throw new PanoptesError(
      'invalid_input',
      'Use a unique service name, including archived services.'
    );
}
async function attach({ db, now }: HandlerCtx, id: string, by: string, input: Workspace) {
  const { repository, workspace } = input;
  const [receipt] =
    await db`select id from intake_reports where repository=${repository} and workspace=${workspace}
  order by created_at desc,id desc limit 1`;
  if (!receipt) throw new PanoptesError('invalid_input', 'Choose an imported workspace.');
  const [row] =
    await db`insert into service_workspaces(service_id,report_id,repository,workspace,added_by,added_at)
  values(${id},${z.guid().parse(receipt.id)},${repository},${workspace},${by},${now()})
  on conflict do nothing returning id`;
  if (!row) return conflict();
}

export const servicesRegister = defineCapability({
  name: 'services.register',
  title: 'Register a service',
  ...manual,
  description:
    'Declare the business context and active owner of a service. Optionally attach a single unassigned imported workspace in the same transaction.',
  input: settings.extend({ initial_workspace: scope.optional() }),
  output: serviceReference,
  async handler(ctx, input) {
    const { db, now } = ctx;
    const by = await editor(ctx, input.owner_account_id);
    await uniqueName(ctx, input.name);
    const at = now();
    const [row] =
      await db`insert into services(name,owner_account_id,criticality,sensitivity,created_at,changed_at,changed_by)
    values(${input.name},${input.owner_account_id},${input.criticality},${input.sensitivity},${at},${at},${by}) returning id,revision`;
    const saved = serviceReference.parse(row);
    if (input.initial_workspace) await attach(ctx, saved.id, by, input.initial_workspace);
    return saved;
  },
});
async function revise(ctx: HandlerCtx, input: z.output<typeof edit>, restore: boolean) {
  const by = await editor(ctx, input.owner_account_id);
  await current(ctx, input, restore);
  await uniqueName(ctx, input.name, input.id);
  const { db } = ctx;
  const [row] =
    await db`update services set name=${input.name},owner_account_id=${input.owner_account_id},
   criticality=${input.criticality},sensitivity=${input.sensitivity},changed_at=${ctx.now()},changed_by=${by},
   archived_at=null,revision=gen_random_uuid() where id=${input.id} returning id,revision`;
  return serviceReference.parse(row);
}
export const servicesEdit = defineCapability({
  name: 'services.edit',
  title: 'Update service ownership',
  ...manual,
  description:
    'Save a current service revision with an active owner and declared business context. Existing finding assignments are unchanged.',
  input: edit,
  output: serviceReference,
  handler: (ctx, input) => revise(ctx, input, false),
});
export const servicesRestore = defineCapability({
  name: 'services.restore',
  title: 'Restore an archived service',
  ...manual,
  description:
    'Restore the declared service and confirm an active owner. Workspaces must be explicitly reassigned.',
  input: edit,
  output: serviceReference,
  handler: (ctx, input) => revise(ctx, input, true),
});
export const servicesArchive = defineCapability({
  name: 'services.archive',
  title: 'Archive a service',
  ...manual,
  description:
    'Archive the current revision and release all workspace memberships. Imported reports and finding records are preserved.',
  input: reference,
  output: serviceReference,
  async handler(ctx, input) {
    const by = await editor(ctx);
    await current(ctx, input);
    const { db } = ctx,
      at = ctx.now();
    await db`update service_workspaces set removed_at=${at},removed_by=${by} where service_id=${input.id} and removed_at is null`;
    const [saved] =
      await db`update services set archived_at=${at},changed_at=${at},changed_by=${by},
      revision=gen_random_uuid() where id=${input.id} returning id,revision`;
    return serviceReference.parse(saved);
  },
});
export const servicesMembership = defineCapability({
  name: 'services.membership',
  title: 'Change workspace ownership',
  ...manual,
  description:
    'Attach or release one exact repository and workspace pair. Reassigning requires first removing the previous mapping.',
  input: reference.extend({ ...scope.shape, action: z.enum(['add', 'remove']) }),
  output: serviceReference,
  async handler(ctx, input) {
    const { db } = ctx;
    const by = await editor(ctx, undefined, input.id);
    const owner = await current(ctx, input);
    if (input.action === 'add') {
      const [active] =
        await db`select id from accounts where id=${owner} and disabled_at is null for share`;
      if (!active) return conflict();
      await attach(ctx, input.id, by, input);
    } else {
      const [removed] =
        await db`update service_workspaces set removed_at=${ctx.now()},removed_by=${by}
       where service_id=${input.id} and repository=${input.repository} and workspace=${input.workspace}
        and removed_at is null returning id`;
      if (!removed) return conflict();
    }
    const [saved] =
      await db`update services set changed_at=${ctx.now()},changed_by=${by},revision=gen_random_uuid() where id=${input.id} returning id,revision`;
    return serviceReference.parse(saved);
  },
});

export const servicesCapabilities = [
  servicesList,
  servicesWorkspaces,
  servicesMappingPreview,
  servicesOwners,
  servicesRegister,
  servicesEdit,
  servicesMembership,
  servicesArchive,
  servicesRestore,
] as const;
