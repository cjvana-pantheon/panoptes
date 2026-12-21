import { z } from 'zod';
import { ACCOUNT_ROLES } from './enums.js';
import { INTAKE_FORMATS } from './intake.js';
import { untrusted, untrustedTextSchema as label } from './untrusted.js';

export const SERVICE_CRITICALITY = ['unassessed', 'low', 'medium', 'high', 'critical'] as const;
export const SERVICE_SENSITIVITY = [
  'unassessed',
  'public',
  'internal',
  'confidential',
  'restricted',
] as const;
export const SERVICE_FILTERS = [
  'active',
  'attention',
  'overdue',
  'urgent',
  'archived',
  'assignable',
] as const;
export const SERVICE_EVIDENCE = ['recent', 'missing', 'empty', 'partial', 'stale'] as const;
const business = {
  criticality: z.enum(SERVICE_CRITICALITY),
  sensitivity: z.enum(SERVICE_SENSITIVITY),
};
const id = z.guid();
const service = z.object({
  id,
  name: z.string().min(1).max(80),
  owner_account_id: id,
  ...business,
  revision: id,
  created_at: z.date(),
  changed_at: z.date(),
  changed_by: id,
  archived_at: z.date().nullable(),
});
const membership = z.object({
  id,
  service_id: id,
  report_id: id,
  repository: z.string(),
  workspace: z.string(),
  added_at: z.date(),
  added_by: id,
  removed_at: z.date().nullable(),
  removed_by: id.nullable(),
});
export const servicesRecords = {
  services: {
    row: service,
    schema: service.extend({ name: label }),
    untrusted: ['name'],
    fromRow(input: unknown) {
      const row = service.parse(input);
      return { ...row, name: untrusted(row.name) };
    },
  },
  service_workspaces: {
    row: membership,
    schema: membership.extend({ repository: label, workspace: label }),
    untrusted: ['repository', 'workspace'],
    fromRow(input: unknown) {
      const row = membership.parse(input);
      return { ...row, repository: untrusted(row.repository), workspace: untrusted(row.workspace) };
    },
  },
} as const;

const count = z.int().nonnegative();
const instant = z.iso.datetime({ offset: true });
const tally = { active: count, urgent: count, overdue: count, unassigned: count };
export const serviceReference = z.object({ id, revision: id });
export const serviceOwner = z.object({ id, name: label, role: z.enum(ACCOUNT_ROLES) });
export const serviceEntry = serviceReference.extend({
  name: label,
  owner: serviceOwner,
  owner_active: z.boolean(),
  ...business,
  ...tally,
  workspace_count: count,
  coverage_gaps: count,
  archived_at: instant.nullable(),
  last_report_at: instant.nullable(),
  last_report_id: id.nullable(),
  needs_review: z.boolean(),
});
export const serviceWorkspace = z.object({
  repository: label,
  workspace: label,
  ...tally,
  report_id: id,
  reported_at: instant,
  branch: label,
  commit_sha: label,
  format: z.enum(INTAKE_FORMATS),
  evidence: z.enum(SERVICE_EVIDENCE),
  issues_at: instant.nullable(),
});
const page = { next_cursor: z.string().nullable() };
export const servicePage = z.object({
  ...page,
  items: z.array(serviceEntry),
  registered: count,
  workspaces: count,
  available: count,
  attention: count,
});
export const serviceWorkspacePage = z.object({ ...page, items: z.array(serviceWorkspace) });
export const serviceOwnerPage = z.object({ ...page, items: z.array(serviceOwner) });
export const serviceMappingPreviewItem = z.object({
  repository: label,
  workspace: label,
  suggested_service_name: label,
  source: z.enum(['intake_report', 'findings_asset']),
  can_register_with_workspace: z.boolean(),
  ...tally,
  latest_report_id: id.nullable(),
  branch: label.nullable(),
  commit_sha: label.nullable(),
  format: z.enum(INTAKE_FORMATS).nullable(),
  evidence: z.enum(SERVICE_EVIDENCE).nullable(),
  issues_at: instant.nullable(),
  reported_at: instant.nullable(),
});
export const serviceMappingPreview = z.object({
  registered_services: count,
  unmapped_workspaces: count,
  unmapped_active_findings: count,
  items: z.array(serviceMappingPreviewItem),
});
export type ServiceEntry = z.infer<typeof serviceEntry>;
export type ServiceWorkspace = z.infer<typeof serviceWorkspace>;
export type ServiceOwner = z.infer<typeof serviceOwner>;
export type ServiceMappingPreviewItem = z.infer<typeof serviceMappingPreviewItem>;
export type ServiceMappingPreview = z.infer<typeof serviceMappingPreview>;
