// Standalone multi-channel alert & ticketing sink management capabilities:
//   sinks.list, sinks.upsert, sinks.delete, sinks.test, sinks.deliveries
//
// Secrets (webhook URLs, routing keys, API tokens, HMAC signing secrets) are encrypted at rest
// using AES-256-GCM in `alert_sink_secrets` under PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE with
// context-bound AAD (`panoptes:alert_sink_secret:v1:<sinkId>`). Plaintext secrets are never
// returned, logged, or included in backups.
import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import {
  ALERT_SINK_DELIVERY_STATUSES,
  ALERT_SINK_KINDS,
  type AlertSinkKind,
  PanoptesError,
  SEVERITIES,
  alertSinkDeliveryFromRow,
  alertSinkDeliverySchema,
  alertSinkFromRow,
  alertSinkSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import {
  alertSinkSecretAad,
  hasModelKeyEncryptionKey,
  readModelKeyEncryptionKey,
  sealOpaqueSecret,
} from '@panoptes/models';
import { z } from 'zod';
import {
  type Actor,
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  jsonObjectSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';

const ALLOWED_TOPICS = [
  'finding',
  'alert',
  'case_opened',
  'case_raised',
  'overdue',
  'proposal',
  'response',
  'provider_stale',
  'log_source_stopped',
  'job_failed',
  'digest',
  'unanswered',
  'autoupdate',
] as const;

const SLACK_WEBHOOK_SHAPE =
  /^https:\/\/hooks\.slack\.com\/services\/[A-Z0-9]{6,32}\/[A-Z0-9]{6,32}\/[A-Za-z0-9]{16,64}$/;
const DISCORD_WEBHOOK_SHAPE =
  /^https:\/\/discord\.com\/api\/(?:v10\/)?webhooks\/[1-9][0-9]{15,19}\/[A-Za-z0-9_.-]{16,256}$/;
const PAGERDUTY_KEY_SHAPE = /^[A-Za-z0-9_-]{16,128}$/;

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

function validatePublicHttpsUrl(raw: unknown, requireOriginOnly: boolean): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (
    trimmed.length < 10 ||
    trimmed.length > 2048 ||
    trimmed.includes('\0') ||
    trimmed.includes('#')
  ) {
    return null;
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }
  if (
    url.protocol !== 'https:' ||
    (url.port !== '' && url.port !== '443') ||
    url.username !== '' ||
    url.password !== '' ||
    url.hash !== ''
  ) {
    return null;
  }
  if (requireOriginOnly && url.pathname !== '/' && url.pathname !== '') return null;
  if (requireOriginOnly && url.search !== '') return null;
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (
    bare === '' ||
    isIP(bare) !== 0 ||
    !bare.includes('.') ||
    bare.endsWith('.local') ||
    bare.endsWith('.internal') ||
    bare.endsWith('.lan') ||
    bare.endsWith('.localhost') ||
    bare === 'localhost'
  ) {
    return null;
  }
  return requireOriginOnly ? url.origin : url.toString();
}

function validateTargetConfig(
  kind: AlertSinkKind,
  rawConfig: Record<string, unknown>
): Record<string, unknown> {
  if ('deleted' in rawConfig) {
    throw new PanoptesError('invalid_input', 'target configuration contains a reserved key');
  }
  if (kind === 'linear') {
    const parsed = z
      .strictObject({
        team_id: storedTextSchema(1, 120),
        label_ids: z.array(storedTextSchema(1, 120)).max(10).optional(),
        project_id: storedTextSchema(1, 120).optional(),
      })
      .safeParse(rawConfig);
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'Linear sink requires a valid team_id');
    }
    return parsed.data;
  }
  if (kind === 'jira') {
    const parsed = z
      .strictObject({
        site_url: storedTextSchema(10, 260),
        project_key: z.string().regex(/^[A-Z][A-Z0-9_]{1,15}$/),
        issue_type: storedTextSchema(1, 64).optional(),
        email: storedTextSchema(3, 254).optional(),
        labels: z
          .array(z.string().regex(/^[A-Za-z0-9._-]{1,64}$/))
          .max(10)
          .optional(),
      })
      .safeParse(rawConfig);
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'Jira sink requires site_url and project_key');
    }
    const origin = validatePublicHttpsUrl(parsed.data.site_url, true);
    if (origin === null) {
      throw new PanoptesError('invalid_input', 'Jira site_url must be a public HTTPS origin');
    }
    return { ...parsed.data, site_url: origin };
  }
  if (kind === 'webhook') {
    const parsed = z.strictObject({ url: storedTextSchema(10, 2048) }).safeParse(rawConfig);
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'Webhook sink requires a target HTTPS url');
    }
    const safeUrl = validatePublicHttpsUrl(parsed.data.url, false);
    if (safeUrl === null) {
      throw new PanoptesError('invalid_input', 'Webhook url must be a public HTTPS URL');
    }
    return { url: safeUrl };
  }
  if (kind === 'slack') {
    const parsed = z
      .strictObject({
        channel: storedTextSchema(1, 80).optional(),
        username: storedTextSchema(1, 80).optional(),
      })
      .safeParse(rawConfig);
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'Slack target_config contains invalid fields');
    }
    return parsed.data;
  }
  if (kind === 'discord') {
    const parsed = z
      .strictObject({
        username: storedTextSchema(1, 80).optional(),
        thread_name: storedTextSchema(1, 100).optional(),
      })
      .safeParse(rawConfig);
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'Discord target_config contains invalid fields');
    }
    return parsed.data;
  }
  if (kind === 'pagerduty') {
    const parsed = z
      .strictObject({
        service_name: storedTextSchema(1, 120).optional(),
        component: storedTextSchema(1, 120).optional(),
        group: storedTextSchema(1, 120).optional(),
      })
      .safeParse(rawConfig);
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'PagerDuty target_config contains invalid fields');
    }
    return parsed.data;
  }
  throw new PanoptesError('invalid_input', 'Unsupported alert sink kind');
}

function validateSinkSecret(kind: AlertSinkKind, secret: string): void {
  const trimmed = secret.trim();
  if (kind === 'slack' && !SLACK_WEBHOOK_SHAPE.test(trimmed)) {
    throw new PanoptesError('invalid_input', 'Slack secret must be a valid incoming webhook URL');
  }
  if (kind === 'discord' && !DISCORD_WEBHOOK_SHAPE.test(trimmed)) {
    throw new PanoptesError('invalid_input', 'Discord secret must be a valid webhook URL');
  }
  if (kind === 'pagerduty' && !PAGERDUTY_KEY_SHAPE.test(trimmed)) {
    throw new PanoptesError('invalid_input', 'PagerDuty secret must be a valid routing key');
  }
  if ((kind === 'linear' || kind === 'jira') && (trimmed.length < 8 || trimmed.length > 1024)) {
    throw new PanoptesError('invalid_input', 'API token length is outside supported limits');
  }
  if (kind === 'webhook' && (trimmed.length < 16 || trimmed.length > 512)) {
    throw new PanoptesError(
      'invalid_input',
      'Webhook HMAC signing secret must be 16 to 512 characters'
    );
  }
}

const sinkSummarySchema = alertSinkSchema.extend({
  secret_present: z.boolean(),
  secret_masked: z.string().nullable(),
  secret_updated_at: z.date().nullable(),
});

interface SinkRowWithSecret {
  secret_masked: string | null;
  secret_updated_at: Date | null;
  [key: string]: unknown;
}

function toSinkSummary(row: SinkRowWithSecret): z.output<typeof sinkSummarySchema> {
  const base = alertSinkFromRow(row);
  return {
    ...base,
    secret_present: row.secret_masked !== null,
    secret_masked: row.secret_masked,
    secret_updated_at: row.secret_updated_at,
  };
}

export const alertSinksList = defineCapability({
  name: 'sinks.list',
  title: 'List alert and ticketing sinks',
  description:
    'Returns configured multi-channel alert and ticketing sinks with masked secret previews, ' +
    'topic filters, severity thresholds, and last delivery status. Plaintext secrets are never returned.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    kind: z.enum(ALERT_SINK_KINDS).optional(),
  }),
  output: z.object({
    as_of: z.date(),
    ui_key_available: z.boolean(),
    items: z.array(sinkSummarySchema),
  }),
  async handler(ctx, input) {
    const env = ctx.env ?? process.env;
    const [uiKeyAvailable, rows] = await Promise.all([
      hasModelKeyEncryptionKey(env),
      ctx.db<SinkRowWithSecret[]>`
        select s.*, sec.secret_masked, sec.updated_at as secret_updated_at
        from alert_sinks s
        left join alert_sink_secrets sec on sec.sink_id = s.id
        where coalesce((s.target_config->>'deleted')::boolean, false) = false
          ${input.kind === undefined ? ctx.db`` : ctx.db`and s.kind = ${input.kind}`}
        order by s.kind asc, s.name asc`,
    ]);
    return {
      as_of: ctx.now(),
      ui_key_available: uiKeyAvailable,
      items: rows.map(toSinkSummary),
    };
  },
});

export const alertSinksUpsert = defineCapability({
  name: 'sinks.upsert',
  title: 'Create or update an alert sink',
  description:
    'Creates or updates a multi-channel alert or ticketing sink and encrypts its credential ' +
    'with AES-256-GCM in alert_sink_secrets under the server-side host encryption key file. ' +
    'Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid().optional(),
    kind: z.enum(ALERT_SINK_KINDS),
    name: storedTextSchema(1, 120).refine((s) => s.trim().length > 0, 'name must not be blank'),
    enabled: z.boolean().default(false),
    min_severity: z.enum(SEVERITIES).default('high'),
    topics: z
      .array(z.enum(ALLOWED_TOPICS))
      .min(1)
      .max(ALLOWED_TOPICS.length)
      .refine((items) => new Set(items).size === items.length, 'topics must be distinct')
      .default(['finding', 'alert', 'case_opened', 'overdue', 'unanswered']),
    target_config: jsonObjectSchema.default({}),
    secret: storedTextSchema(1, 3072).optional(),
  }),
  output: z.object({
    sink: sinkSummarySchema,
    secret_fingerprint: z.string().nullable(),
  }),
  async handler(ctx, input) {
    const actorId = await assertActiveAdmin(ctx.db, ctx.actor);
    const env = ctx.env ?? process.env;
    const cleanName = input.name.trim();
    const targetConfig = validateTargetConfig(input.kind, input.target_config);
    // Every reminder would open another ticket.
    const topics =
      input.kind === 'jira' || input.kind === 'linear'
        ? input.topics.filter((topic) => topic !== 'unanswered')
        : input.topics;
    if (topics.length === 0) {
      throw new PanoptesError('invalid_input', 'Jira and Linear sinks cannot receive reminders');
    }
    const now = ctx.now();

    if (input.secret !== undefined) {
      validateSinkSecret(input.kind, input.secret);
    }

    let sinkId: string;
    if (input.id !== undefined) {
      const [updated] = await ctx.db<{ id: string }[]>`
        update alert_sinks
        set kind = ${input.kind},
            name = ${cleanName},
            enabled = ${input.enabled},
            min_severity = ${input.min_severity},
            topics = ${topics},
            target_config = ${ctx.db.json(targetConfig)},
            last_error = null,
            updated_at = ${now}
        where id = ${input.id}
          and coalesce((target_config->>'deleted')::boolean, false) = false
        returning id`;
      if (!updated) {
        throw new PanoptesError('not_found', 'alert sink not found');
      }
      sinkId = updated.id;
    } else {
      const [existingByName] = await ctx.db<{ id: string; deleted: boolean }[]>`
        select id, coalesce((target_config->>'deleted')::boolean, false) as deleted
        from alert_sinks
        where kind = ${input.kind} and name = ${cleanName}
        for update`;
      if (existingByName?.deleted === true) {
        throw new PanoptesError(
          'conflict',
          'a deleted alert sink already holds this name; choose a distinct name'
        );
      }
      const [upserted] = await ctx.db<{ id: string }[]>`
        insert into alert_sinks
          (kind, name, enabled, min_severity, topics, target_config, created_by, created_at, updated_at)
        values
          (${input.kind}, ${cleanName}, ${input.enabled}, ${input.min_severity},
           ${topics}, ${ctx.db.json(targetConfig)}, ${actorId}, ${now}, ${now})
        on conflict (kind, name) do update set
          enabled = excluded.enabled,
          min_severity = excluded.min_severity,
          topics = excluded.topics,
          target_config = excluded.target_config,
          last_error = null,
          updated_at = excluded.updated_at
        where coalesce((alert_sinks.target_config->>'deleted')::boolean, false) = false
        returning id`;
      if (!upserted) {
        throw new PanoptesError(
          'conflict',
          'a deleted alert sink already holds this name; choose a distinct name'
        );
      }
      sinkId = upserted.id;
    }

    let fingerprint: string | null;
    if (input.secret !== undefined) {
      const masterKey = await readModelKeyEncryptionKey(env);
      if (masterKey === null) {
        throw new PanoptesError('conflict', 'server-side secret encryption is not configured');
      }
      let sealed: ReturnType<typeof sealOpaqueSecret>;
      try {
        sealed = sealOpaqueSecret(alertSinkSecretAad(sinkId), input.secret.trim(), masterKey);
      } finally {
        masterKey.fill(0);
      }
      fingerprint = sealed.secretFingerprint;
      await ctx.db`
        insert into alert_sink_secrets
          (sink_id, key_version, iv, ciphertext, auth_tag, secret_masked, secret_fingerprint,
           updated_at, updated_by)
        values
          (${sinkId}, ${sealed.keyVersion}, ${sealed.iv}, ${sealed.ciphertext},
           ${sealed.authTag}, ${sealed.secretMasked}, ${sealed.secretFingerprint}, ${now}, ${actorId})
        on conflict (sink_id) do update set
          key_version = excluded.key_version,
          iv = excluded.iv,
          ciphertext = excluded.ciphertext,
          auth_tag = excluded.auth_tag,
          secret_masked = excluded.secret_masked,
          secret_fingerprint = excluded.secret_fingerprint,
          updated_at = excluded.updated_at,
          updated_by = excluded.updated_by`;
    } else {
      const [existingSecret] = await ctx.db<{ secret_fingerprint: string }[]>`
        select secret_fingerprint from alert_sink_secrets where sink_id = ${sinkId}`;
      fingerprint = existingSecret?.secret_fingerprint ?? null;
    }

    if (input.enabled && fingerprint === null) {
      throw new PanoptesError('invalid_input', 'a sink credential is required before enabling');
    }

    const [saved] = await ctx.db<SinkRowWithSecret[]>`
      select s.*, sec.secret_masked, sec.updated_at as secret_updated_at
      from alert_sinks s
      left join alert_sink_secrets sec on sec.sink_id = s.id
      where s.id = ${sinkId}`;
    if (!saved) throw new PanoptesError('internal', 'internal error');
    return {
      sink: toSinkSummary(saved),
      secret_fingerprint: fingerprint,
    };
  },
});

export const alertSinksDelete = defineCapability({
  name: 'sinks.delete',
  title: 'Delete an alert sink',
  description:
    'Permanently removes the encrypted credential for an alert sink and disables the sink ' +
    'while preserving immutable delivery audit history. Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
  }),
  output: z.object({
    id: z.guid(),
    deleted: z.boolean(),
    secret_cleared: z.boolean(),
  }),
  async handler(ctx, input) {
    await assertActiveAdmin(ctx.db, ctx.actor);
    const now = ctx.now();
    const [existing] = await ctx.db<{ id: string }[]>`
      select id from alert_sinks
      where id = ${input.id}
        and coalesce((target_config->>'deleted')::boolean, false) = false
      for update`;
    if (!existing) {
      throw new PanoptesError('not_found', 'alert sink not found');
    }
    const cleared = await ctx.db<{ sink_id: string }[]>`
      delete from alert_sink_secrets where sink_id = ${input.id} returning sink_id`;
    await ctx.db`
      update alert_sinks
      set enabled = false,
          target_config = ${ctx.db.json({ deleted: true })},
          last_error = null,
          updated_at = ${now}
      where id = ${input.id}`;
    return {
      id: input.id,
      deleted: true,
      secret_cleared: cleared.length > 0,
    };
  },
});

export const alertSinksTest = defineCapability({
  name: 'sinks.test',
  title: 'Queue a test alert sink delivery',
  description:
    'Queues one synthetic test notification for the selected alert sink so the background ' +
    'worker verifies connectivity without exposing credentials. Rate-limited to once per 30 seconds ' +
    'per sink. Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
  }),
  output: z.object({
    delivery_id: z.guid(),
    sink_id: z.guid(),
    dedup_key: z.string(),
    status: z.literal('queued'),
  }),
  async handler(ctx, input) {
    await assertActiveAdmin(ctx.db, ctx.actor);
    const now = ctx.now();
    const [sink] = await ctx.db<{ id: string; has_secret: boolean }[]>`
      select s.id, (sec.sink_id is not null) as has_secret
      from alert_sinks s
      left join alert_sink_secrets sec on sec.sink_id = s.id
      where s.id = ${input.id}
        and coalesce((s.target_config->>'deleted')::boolean, false) = false
      for update of s`;
    if (!sink) {
      throw new PanoptesError('not_found', 'alert sink not found');
    }
    if (!sink.has_secret) {
      throw new PanoptesError('conflict', 'alert sink has no stored credential');
    }
    const recent = await ctx.db<{ id: string }[]>`
      select id from alert_sink_deliveries
      where sink_id = ${input.id}
        and subject_kind = 'test'
        and status = 'queued'
        and delivered_at > ${now}::timestamptz - interval '30 seconds'
      limit 1`;
    if (recent.length > 0) {
      throw new PanoptesError('rate_limited', 'wait 30 seconds before sending another sink test');
    }
    const dedupKey = `test:${input.id}:${randomUUID()}`;
    const [created] = await ctx.db<{ id: string }[]>`
      insert into alert_sink_deliveries
        (sink_id, subject_kind, dedup_key, status, attempts, delivered_at)
      values
        (${input.id}, 'test', ${dedupKey}, 'queued', 1, ${now})
      returning id`;
    if (!created) throw new PanoptesError('internal', 'internal error');
    return {
      delivery_id: created.id,
      sink_id: input.id,
      dedup_key: dedupKey,
      status: 'queued' as const,
    };
  },
});

export const alertSinksDeliveries = defineCapability({
  name: 'sinks.deliveries',
  title: 'List alert sink deliveries',
  description:
    'Pages through immutable alert sink delivery audit records, newest first, filtered optionally ' +
    'by sink id or status. External references and dedup keys are returned as untrusted text.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    sink_id: z.guid().optional(),
    status: z.enum(ALERT_SINK_DELIVERY_STATUSES).optional(),
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([cursorTimePart, cursorUuidPart])).optional(),
  }),
  output: pageSchema(alertSinkDeliverySchema),
  async handler({ db }, input) {
    const rows = await db`
      select *, to_char(delivered_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
      from alert_sink_deliveries
      where true
        ${input.sink_id === undefined ? db`` : db`and sink_id = ${input.sink_id}`}
        ${input.status === undefined ? db`` : db`and status = ${input.status}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (delivered_at, id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by delivered_at desc, id desc
      limit ${input.limit + 1}`;
    return pageFrom(
      rows,
      input.limit,
      (row) => alertSinkDeliveryFromRow(row),
      (row) => [z.string().parse(row.stamp), z.guid().parse(row.id)]
    );
  },
});

export const alertSinksCapabilities = [
  alertSinksList,
  alertSinksUpsert,
  alertSinksDelete,
  alertSinksTest,
  alertSinksDeliveries,
] as const;
