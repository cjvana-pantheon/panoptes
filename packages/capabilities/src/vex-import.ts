// Inbound OpenVEX v0.2.0 and CycloneDX 1.4-1.6 VEX ingestion and advisory correlation (`vex.*`).
// Vendor VEX statements provide advisory provenance and NEVER auto-close findings.

import {
  PanoptesError,
  VEX_ADVISORY_NOTE,
  VEX_MAX_BYTES,
  extractAdvisoryIdsFromFinding,
  parseVexDocument,
  sanitizeVexText,
  untrusted,
  untrustedTextSchema,
  vexFormatSchema,
  vexStatementFromRow,
  vexStatementSchema,
  vexStatusSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  type HandlerCtx,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';

const ACTIVE_FINDINGS_CORRELATION_LIMIT = 10_000;
const FINDING_VEX_LIST_LIMIT = 100;

const activeFindingCandidateSchema = z.object({
  id: z.guid(),
  rule_id: z.string(),
  evidence: z.unknown(),
});

async function resolveImporterAccountId(ctx: HandlerCtx): Promise<string | null> {
  if (ctx.actor.kind === 'account') {
    const [account] = await ctx.db<{ id: string }[]>`
      select id from accounts where id = ${ctx.actor.id}::uuid and disabled_at is null for share`;
    if (!account) {
      throw new PanoptesError('forbidden', 'An active account is required.');
    }
    return account.id;
  }
  if (ctx.actor.kind === 'token') {
    const [owner] = await ctx.db<{ id: string }[]>`
      select id from accounts
      where id = ${ctx.actor.ownerAccountId}::uuid and disabled_at is null
      for share`;
    return owner?.id ?? null;
  }
  return null;
}

async function requireActiveAdmin(ctx: HandlerCtx): Promise<string> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  const [account] = await ctx.db<{ id: string; role: string }[]>`
    select id, role from accounts where id = ${ctx.actor.id}::uuid and disabled_at is null for share`;
  if (!account || account.role !== 'admin') {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  return account.id;
}

/**
 * Correlates canonical uppercase vulnerability IDs against active findings without mutating
 * any finding status. Uses SQL substring pre-filtering followed by exact token-boundary parsing.
 */
async function findMatchingActiveFindings(
  db: TransactionSql,
  vulnIds: readonly string[]
): Promise<Map<string, Set<string>>> {
  const uniqueIds = [...new Set(vulnIds.map((id) => id.trim().toUpperCase()).filter(Boolean))];
  const matchesByVuln = new Map<string, Set<string>>();
  if (uniqueIds.length === 0) return matchesByVuln;

  const targetSet = new Set(uniqueIds);
  const rows = await db`
    select f.id, f.rule_id, f.evidence
    from findings f
    where f.status in ('open', 'triaged', 'awaiting_promotion')
      and exists (
        select 1
        from unnest(${uniqueIds}::text[]) as v(id)
        where position(v.id in upper(f.rule_id)) > 0
           or (f.evidence is not null and position(v.id in upper(f.evidence::text)) > 0)
      )
    order by f.id asc
    limit ${ACTIVE_FINDINGS_CORRELATION_LIMIT}`;

  for (const raw of rows) {
    const row = activeFindingCandidateSchema.parse(raw);
    const extracted = extractAdvisoryIdsFromFinding(row.rule_id, row.evidence);
    for (const advisoryId of extracted) {
      if (!targetSet.has(advisoryId)) continue;
      let bucket = matchesByVuln.get(advisoryId);
      if (!bucket) {
        bucket = new Set<string>();
        matchesByVuln.set(advisoryId, bucket);
      }
      bucket.add(row.id);
    }
  }

  return matchesByVuln;
}

export const vexStatementListItemSchema = vexStatementSchema.extend({
  matched_findings_count: z.int().nonnegative(),
});

export const vexImportResultSchema = z.object({
  format: vexFormatSchema,
  document_id: untrustedTextSchema,
  imported: z.int().nonnegative(),
  skipped_duplicates: z.int().nonnegative(),
  matched_findings_count: z.int().nonnegative(),
  matched_finding_ids: z.array(z.guid()),
  advisory_note: z.string(),
  statements: z.array(vexStatementSchema),
});

export const vexForFindingResultSchema = z.object({
  finding_id: z.guid(),
  advisory_ids: z.array(z.string()),
  advisory_note: z.string(),
  statements: z.array(vexStatementSchema),
});

export const vexImport = defineCapability({
  name: 'vex.import',
  title: 'Import VEX document',
  scope: 'triage',
  write: true,
  description:
    'Imports an OpenVEX v0.2.0 or CycloneDX 1.4-1.6 VEX JSON document, deduplicates active statements, and counts correlated active findings. Vendor VEX statements are advisory provenance and never auto-close findings.',
  input: z.strictObject({
    document: z
      .string()
      .min(1)
      .max(VEX_MAX_BYTES)
      .describe(
        'Raw OpenVEX v0.2.0 or CycloneDX 1.4-1.6 VEX JSON document (up to 2 MiB, max 500 statements).'
      ),
  }),
  output: vexImportResultSchema,
  async handler(ctx, input) {
    const parsed = parseVexDocument(input.document);
    const importerAccountId = await resolveImporterAccountId(ctx);
    const at = ctx.now();

    let imported = 0;
    let skippedDuplicates = 0;
    const insertedStatements = [];

    for (const stmt of parsed.statements) {
      const [saved] = await ctx.db`
        insert into vex_statements (
          format,
          document_id,
          author,
          issued_at,
          vuln_id,
          product_id,
          status,
          justification,
          impact_statement,
          action_statement,
          imported_by_account_id,
          imported_at
        )
        values (
          ${stmt.format},
          ${stmt.document_id},
          ${stmt.author},
          ${stmt.issued_at}::timestamptz,
          ${stmt.vuln_id},
          ${stmt.product_id},
          ${stmt.status},
          ${stmt.justification},
          ${stmt.impact_statement},
          ${stmt.action_statement},
          ${importerAccountId}::uuid,
          ${at}::timestamptz
        )
        on conflict (format, document_id, vuln_id, product_id) where revoked_at is null
        do nothing
        returning *`;

      if (saved) {
        imported += 1;
        insertedStatements.push(vexStatementFromRow(saved));
      } else {
        skippedDuplicates += 1;
      }
    }

    const vulnIds = [...new Set(parsed.statements.map((stmt) => stmt.vuln_id))];
    const matchesByVuln = await findMatchingActiveFindings(ctx.db, vulnIds);
    const uniqueFindingIds = new Set<string>();
    for (const ids of matchesByVuln.values()) {
      for (const id of ids) uniqueFindingIds.add(id);
    }
    const matchedFindingIds = [...uniqueFindingIds].sort();

    return {
      format: parsed.format,
      document_id: untrusted(parsed.document_id),
      imported,
      skipped_duplicates: skippedDuplicates,
      matched_findings_count: matchedFindingIds.length,
      matched_finding_ids: matchedFindingIds,
      advisory_note: VEX_ADVISORY_NOTE,
      statements: insertedStatements,
    };
  },
});

export const vexList = defineCapability({
  name: 'vex.list',
  title: 'List VEX statements',
  scope: 'read',
  write: false,
  repeatableRead: true,
  description:
    'Lists imported OpenVEX and CycloneDX VEX statements with optional vulnerability, status, and revocation filters plus matched active finding counts. Imported vendor text fields are returned as untrusted text.',
  input: z.strictObject({
    vuln_id: storedTextSchema(1, 120)
      .refine((v) => sanitizeVexText(v).length > 0, 'Provide a non-empty vulnerability ID filter.')
      .optional(),
    status: vexStatusSchema.optional(),
    include_revoked: z.boolean().default(false),
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([cursorTimePart, cursorUuidPart])).optional(),
  }),
  output: pageSchema(vexStatementListItemSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const vulnFilter =
      input.vuln_id === undefined ? null : sanitizeVexText(input.vuln_id).toUpperCase();

    const rows = await db`
      select v.*,
             to_char(v.imported_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as pointer
      from vex_statements v
      where true
        ${input.include_revoked ? db`` : db`and v.revoked_at is null`}
        ${vulnFilter === null ? db`` : db`and upper(v.vuln_id) = ${vulnFilter}`}
        ${input.status === undefined ? db`` : db`and v.status = ${input.status}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (v.imported_at, v.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by v.imported_at desc, v.id desc
      limit ${input.limit + 1}`;

    ctx.assertActive?.();

    const pageRows = rows.slice(0, input.limit);
    const vulnIds = [
      ...new Set(
        pageRows
          .map((row) => (typeof row.vuln_id === 'string' ? row.vuln_id.toUpperCase() : ''))
          .filter(Boolean)
      ),
    ];
    const matchesByVuln = await findMatchingActiveFindings(db, vulnIds);

    return pageFrom(
      rows,
      input.limit,
      (row) => {
        const statement = vexStatementFromRow(row);
        return {
          ...statement,
          matched_findings_count: matchesByVuln.get(statement.vuln_id.toUpperCase())?.size ?? 0,
        };
      },
      (row) => [z.string().parse(row.pointer), z.guid().parse(row.id)]
    );
  },
});

export const vexRevoke = defineCapability({
  name: 'vex.revoke',
  title: 'Revoke VEX statement',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  description:
    'Soft-revokes an active imported VEX statement with a mandatory reason while preserving the immutable audit trail. Requires a signed-in administrator account.',
  input: z.strictObject({
    id: z.guid(),
    reason: storedTextSchema(1, 500).refine(
      (value) => sanitizeVexText(value).length > 0,
      'Provide a non-empty revocation reason.'
    ),
  }),
  output: vexStatementSchema,
  async handler(ctx, input) {
    const adminId = await requireActiveAdmin(ctx);
    const cleanReason = sanitizeVexText(input.reason);
    const at = ctx.now();

    const [updated] = await ctx.db`
      update vex_statements
      set revoked_at = ${at}::timestamptz,
          revoked_by_account_id = ${adminId}::uuid,
          revocation_reason = ${cleanReason}
      where id = ${input.id}::uuid
        and revoked_at is null
      returning *`;

    if (!updated) {
      const [existing] = await ctx.db<{ id: string }[]>`
        select id from vex_statements where id = ${input.id}::uuid`;
      if (existing) {
        throw new PanoptesError('conflict', 'VEX statement is already revoked.');
      }
      throw new PanoptesError('not_found', 'VEX statement not found.');
    }

    return vexStatementFromRow(updated);
  },
});

export const vexForFinding = defineCapability({
  name: 'vex.for_finding',
  title: 'Get VEX provenance for finding',
  scope: 'read',
  write: false,
  repeatableRead: true,
  description:
    'Extracts CVE, GHSA, and OSV identifiers from a finding rule ID and evidence and returns correlated active vendor VEX statements as advisory provenance without mutating finding status.',
  input: z.strictObject({
    finding_id: z.guid(),
  }),
  output: vexForFindingResultSchema,
  async handler(ctx, input) {
    const [finding] = await ctx.db<{ id: string; rule_id: string; evidence: unknown }[]>`
      select id, rule_id, evidence
      from findings
      where id = ${input.finding_id}::uuid`;

    if (!finding) {
      throw new PanoptesError('not_found', 'Finding not found.');
    }

    const advisoryIds = extractAdvisoryIdsFromFinding(finding.rule_id, finding.evidence);
    if (advisoryIds.length === 0) {
      return {
        finding_id: finding.id,
        advisory_ids: [],
        advisory_note: VEX_ADVISORY_NOTE,
        statements: [],
      };
    }

    ctx.assertActive?.();

    const rows = await ctx.db`
      select *
      from vex_statements
      where revoked_at is null
        and upper(vuln_id) = any(${advisoryIds}::text[])
      order by issued_at desc, imported_at desc, id desc
      limit ${FINDING_VEX_LIST_LIMIT}`;

    return {
      finding_id: finding.id,
      advisory_ids: advisoryIds,
      advisory_note: VEX_ADVISORY_NOTE,
      statements: rows.map((row) => vexStatementFromRow(row)),
    };
  },
});

export const vexCapabilities = [vexImport, vexList, vexRevoke, vexForFinding] as const;
