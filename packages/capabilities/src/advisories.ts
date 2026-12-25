// Private drafts of public vulnerability advisories. Drafting checks the text for internal details,
// and an administrator approves the exact text they read. Nothing here publishes anything.
import { createHash } from 'node:crypto';
import {
  ADVISORY_APPROVAL_STATES,
  type AdvisorySettings,
  DEFAULT_ADVISORY_SETTINGS,
  PUBLIC_TRACKER_STATUSES,
  PanoptesError,
  TICKET_PREFIX_PATTERN,
  advisorySettingsFromRow,
  buildPublicAdvisoryMarkdown,
  isSafePublicReference,
  publicAdvisoryDraftFromRow,
  publicAdvisoryDraftSchema,
  validatePublicAdvisoryDraft,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  type Actor,
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  storedTextSchema,
} from './define.js';

async function assertActiveAdmin(db: TransactionSql, actor: Actor): Promise<string> {
  const actorId = actor.kind === 'account' ? actor.id : null;
  const [account] = await db<{ active: boolean }[]>`
    select role = 'admin' and disabled_at is null as active
    from accounts
    where id = ${actorId}
    for update`;
  if (actorId === null || account?.active !== true) {
    throw new PanoptesError('forbidden', 'administrator access changed');
  }
  return actorId;
}

const cveIdSchema = z.string().regex(/^CVE-\d{4}-\d{4,19}$/);
const trimmedText = (min: number, max: number) =>
  storedTextSchema(min, max).refine((v) => v.trim().length >= min, {
    message: `must contain at least ${min} non-whitespace character(s)`,
  });
const oneLine = (min: number, max: number) =>
  trimmedText(min, max).refine((v) => !/[\r\n]/.test(v), { message: 'must be one line' });
const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

async function advisorySettings(db: TransactionSql): Promise<AdvisorySettings> {
  const [row] = await db`select * from advisory_settings`;
  if (row === undefined) return DEFAULT_ADVISORY_SETTINGS;
  const saved = advisorySettingsFromRow(row);
  return {
    ticket_prefixes: saved.ticket_prefixes,
    host_patterns: saved.host_patterns,
    allowed_text: saved.allowed_text,
    headings: {
      what_is_it: saved.heading_what_is_it,
      are_systems_affected: saved.heading_are_systems_affected,
      what_we_did: saved.heading_what_we_did,
      what_to_do: saved.heading_what_to_do,
    },
  };
}

const headingSchema = oneLine(3, 120).refine((v) => !v.trim().startsWith('#'), {
  message: 'leave out the leading #',
});
const settingsSchema = z.object({
  ticket_prefixes: z.array(z.string()),
  host_patterns: z.array(z.string()),
  allowed_text: z.array(z.string()),
  headings: z.object({
    what_is_it: z.string(),
    are_systems_affected: z.string(),
    what_we_did: z.string(),
    what_to_do: z.string(),
  }),
});

export const advisoriesSettingsGet = defineCapability({
  name: 'advisories.settings_get',
  title: 'Read the advisory draft settings',
  description:
    'Returns the ticket prefixes, internal host patterns, allowed text and section headings that ' +
    'advisory drafts are checked against and built with.',
  scope: 'triage',
  write: false,
  mcp: false,
  input: z.strictObject({}),
  output: settingsSchema,
  async handler(ctx) {
    return settingsSchema.parse(await advisorySettings(ctx.db));
  },
});

export const advisoriesSettingsSet = defineCapability({
  name: 'advisories.settings_set',
  title: 'Change the advisory draft settings',
  description:
    'Replaces the lists given and leaves the rest. ticket_prefixes catches those tickets in any ' +
    'letter case. host_patterns are globs for internal host names. allowed_text is exact text the ' +
    'checks skip, such as a public contact address, and never skips the secret check. A draft is ' +
    'checked again with these settings when it is approved. Signed-in administrators only, never ' +
    'exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    ticket_prefixes: z
      .array(
        z
          .string()
          .transform((v) => v.trim().toUpperCase())
          .pipe(z.string().regex(TICKET_PREFIX_PATTERN))
      )
      .max(50)
      .optional(),
    host_patterns: z
      .array(
        z
          .string()
          .regex(/^[A-Za-z0-9_.*?-]{3,120}$/)
          .refine((v) => v.replace(/[^A-Za-z0-9]/g, '').length >= 2, {
            message: 'needs at least two letters or digits',
          })
      )
      .max(50)
      .optional(),
    allowed_text: z.array(oneLine(4, 200)).max(100).optional(),
    headings: z
      .strictObject({
        what_is_it: headingSchema,
        are_systems_affected: headingSchema,
        what_we_did: headingSchema,
        what_to_do: headingSchema,
      })
      .partial()
      .optional(),
  }),
  output: settingsSchema,
  async handler(ctx, input) {
    const adminId = await assertActiveAdmin(ctx.db, ctx.actor);
    await ctx.db`select pg_advisory_xact_lock(hashtextextended('advisory_settings', 0))`;
    const before = await advisorySettings(ctx.db);
    const heading = (name: keyof AdvisorySettings['headings']): string =>
      (input.headings?.[name] ?? before.headings[name]).trim();
    const next = {
      ticket_prefixes: [...new Set(input.ticket_prefixes ?? before.ticket_prefixes)],
      host_patterns: [...new Set(input.host_patterns ?? before.host_patterns)],
      allowed_text: [...new Set((input.allowed_text ?? before.allowed_text).map((v) => v.trim()))],
      heading_what_is_it: heading('what_is_it'),
      heading_are_systems_affected: heading('are_systems_affected'),
      heading_what_we_did: heading('what_we_did'),
      heading_what_to_do: heading('what_to_do'),
      updated_by: adminId,
      updated_at: ctx.now(),
    };
    await ctx.db`
      insert into advisory_settings ${ctx.db(next)}
      on conflict (singleton) do update set ${ctx.db(next)}`;
    return settingsSchema.parse(await advisorySettings(ctx.db));
  },
});

export const advisoriesTrackerDraft = defineCapability({
  name: 'advisories.tracker_draft',
  title: 'Draft a private vulnerability advisory',
  description:
    'Builds the Markdown of a vulnerability advisory, checks it and stores it as a private draft. ' +
    'Saving the same slug replaces the draft and clears its approval. redaction_warnings says what ' +
    'failed and on which line: a missing identifier, title or heading, a link that is not public, ' +
    'a ticket, internal host, private address, email address, cloud path, secret or HTML. The ' +
    'checks match patterns and miss names of people, customers and projects. Nothing is published.',
  scope: 'triage',
  write: true,
  mcp: false,
  input: z.strictObject({
    slug: z.string().regex(/^[a-z0-9][a-z0-9-]{2,120}$/),
    published_date: z.iso.date(),
    status: z.enum(PUBLIC_TRACKER_STATUSES).default('under_review'),
    cve_ids: z.array(cveIdSchema).max(25).default([]),
    advisory_ids: z.array(oneLine(1, 80)).max(25).default([]),
    title: trimmedText(3, 240),
    affects: trimmedText(1, 400),
    customer_action: trimmedText(1, 400).default('None'),
    description: trimmedText(3, 1000),
    what_is_it: trimmedText(3, 8000),
    are_systems_affected: trimmedText(3, 8000),
    what_we_did: trimmedText(3, 8000),
    what_to_do: trimmedText(3, 8000),
    references: z
      .array(
        trimmedText(1, 400).refine(isSafePublicReference, {
          message: 'reference must be a public https:// URL or Markdown link to one',
        })
      )
      .max(20)
      .default([]),
  }),
  output: publicAdvisoryDraftSchema,
  async handler(ctx, input) {
    const now = ctx.now();
    const actorId = ctx.actor.kind === 'account' ? ctx.actor.id : null;
    await ctx.db`select pg_advisory_xact_lock(hashtextextended(${'advisory:' + input.slug}::text, 0))`;
    const [existing] = await ctx.db<{ approval_state: string }[]>`
      select approval_state from public_advisory_drafts where slug = ${input.slug} for update`;
    if (existing?.approval_state === 'approved') await assertActiveAdmin(ctx.db, ctx.actor);

    const settings = await advisorySettings(ctx.db);
    const markdown = buildPublicAdvisoryMarkdown(
      {
        publishedDate: input.published_date,
        slug: input.slug,
        status: input.status,
        cves: input.cve_ids,
        advisories: input.advisory_ids,
        title: input.title,
        affects: input.affects,
        customerAction: input.customer_action,
        description: input.description,
        whatIsIt: input.what_is_it,
        areSystemsAffected: input.are_systems_affected,
        whatWeDid: input.what_we_did,
        whatToDo: input.what_to_do,
        references: input.references,
      },
      settings.headings
    );
    const validation = validatePublicAdvisoryDraft({
      slug: input.slug,
      title: input.title,
      cves: input.cve_ids,
      advisories: input.advisory_ids,
      markdown,
      references: input.references,
      settings,
    });
    const next = {
      published_date: input.published_date,
      cve_ids: input.cve_ids,
      advisory_ids: input.advisory_ids,
      status: input.status,
      title: input.title,
      affects: input.affects,
      customer_action: input.customer_action,
      description: input.description,
      markdown_body: markdown,
      content_hash: sha256(markdown),
      redaction_passed: validation.passed,
      redaction_warnings: [...validation.warnings],
      approval_state: 'draft',
      approved_by: null,
      approved_at: null,
      updated_at: now,
    };
    const [saved] = await ctx.db`
      insert into public_advisory_drafts
        ${ctx.db({ slug: input.slug, created_by: actorId, created_at: now, ...next })}
      on conflict (slug) do update set ${ctx.db(next)}
      returning *`;
    return publicAdvisoryDraftFromRow(saved);
  },
});

export const advisoriesTrackerList = defineCapability({
  name: 'advisories.tracker_list',
  title: 'List vulnerability advisory drafts',
  description:
    'Lists private advisory drafts and approved wording, most recently changed first, with the ' +
    'result of the text checks and the content_hash an approval has to name.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    approval_state: z.enum(ADVISORY_APPROVAL_STATES).optional(),
    status: z.enum(PUBLIC_TRACKER_STATUSES).optional(),
    limit: z.int().min(1).max(200).default(50),
    cursor: cursorSchema(z.tuple([cursorTimePart, cursorUuidPart])).optional(),
  }),
  output: z.object({
    as_of: z.date(),
    items: z.array(publicAdvisoryDraftSchema),
    next_cursor: z.string().nullable(),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select d.*, to_char(d.updated_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as pointer
      from public_advisory_drafts d
      where true
        ${input.approval_state === undefined ? db`` : db`and d.approval_state = ${input.approval_state}`}
        ${input.status === undefined ? db`` : db`and d.status = ${input.status}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (d.updated_at, d.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by d.updated_at desc, d.id desc
      limit ${input.limit + 1}`;
    return {
      as_of: ctx.now(),
      ...pageFrom(rows, input.limit, publicAdvisoryDraftFromRow, (row) => [
        z.string().parse(row.pointer),
        z.guid().parse(row.id),
      ]),
    };
  },
});

export const advisoriesTrackerApprove = defineCapability({
  name: 'advisories.tracker_approve',
  title: 'Approve the wording of a vulnerability advisory',
  description:
    'Records that an administrator approved one exact text, named by the content_hash of the draft ' +
    'they read. Refused when the draft changed since, or when the text fails the checks under the ' +
    'current settings. Publishes nothing. Signed-in administrators only, never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
    content_hash: z.string().regex(/^[0-9a-f]{64}$/),
  }),
  output: publicAdvisoryDraftSchema,
  async handler(ctx, input) {
    const adminId = await assertActiveAdmin(ctx.db, ctx.actor);
    const now = ctx.now();
    const [row] = await ctx.db`
      select * from public_advisory_drafts where id = ${input.id}::uuid for update`;
    if (!row) throw new PanoptesError('not_found', 'advisory draft not found');
    const draft = publicAdvisoryDraftFromRow(row);
    const markdown = draft.markdown_body.text;
    if (input.content_hash !== draft.content_hash || sha256(markdown) !== draft.content_hash) {
      throw new PanoptesError('conflict', 'the draft is not the text you read, so read it again');
    }
    if (draft.approval_state === 'approved') {
      throw new PanoptesError('conflict', 'this text is already approved');
    }
    const { passed, warnings } = validatePublicAdvisoryDraft({
      slug: draft.slug,
      title: draft.title.text,
      cves: draft.cve_ids,
      advisories: draft.advisory_ids.map((id) => id.text),
      markdown,
      settings: await advisorySettings(ctx.db),
    });
    if (!passed) {
      throw new PanoptesError(
        'conflict',
        `the draft can't be approved until its warnings are fixed: ${warnings.join(' ')}`
      );
    }
    const [updated] = await ctx.db`
      update public_advisory_drafts
      set approval_state = 'approved', approved_by = ${adminId}::uuid, approved_at = ${now},
          redaction_passed = true, redaction_warnings = '{}', updated_at = ${now}
      where id = ${input.id}::uuid
      returning *`;
    return publicAdvisoryDraftFromRow(updated);
  },
});

export const advisoryCapabilities = [
  advisoriesSettingsGet,
  advisoriesSettingsSet,
  advisoriesTrackerDraft,
  advisoriesTrackerList,
  advisoriesTrackerApprove,
] as const;
