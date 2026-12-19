// Only declared table and column metadata participates. A suggested class is a
// review hint. It says nothing about the contents of any record.
import { DATA_CLASSES, untrusted, untrustedTextSchema } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';

type DataClass = (typeof DATA_CLASSES)[number];
type Rule = readonly [DataClass, RegExp, string, RegExp?];
const strings =
  /^(?:varchar|text|char|bpchar|character(?: varying)?|uuid|citext|binary|bytea|varbinary|string)$/;
const numbers =
  /^(?:int[248]?|integer|bigint|smallint|decimal|number|numeric|double precision|real|float[48]?|money)$/;

const tableRules: Rule[] = [
  [
    'membership',
    /(?:^|[._])(?:members?|memberships?|accounts?|users?|roles?|invites?|invitations?)$/,
    'Table name suggests access or membership records.',
  ],
  [
    'sharing',
    /(?:^|[._])(?:shares?|share_links?|shared_links?|public_links?)$/,
    'Table name suggests links for shared resources.',
  ],
];

const fieldRules: Rule[] = [
  [
    'credential_derived',
    /(?:^|_)(?:password|token|secret|key|code)_(?:hash|digest)$/,
    'Name suggests a derived authentication value.',
    strings,
  ],
  [
    'credential',
    /(?:^|_)(?:password|passphrase|passcode|secret|token|api_key|signing_key|private_key|otp)$/,
    'Name suggests an authentication value.',
    strings,
  ],
  [
    'payment',
    /(?:^|_)(?:payment_method_id|payment_intent_id|billing_email|invoice_id|card_number|card_last4|iban|tax_id|routing_number|bank_account_number)$/,
    'Name suggests payment or billing metadata.',
  ],
  [
    'network',
    /(?:^|_)(?:ip|ip_address|remote_addr|client_address|user_agent)$/,
    'Name suggests network or browser metadata.',
  ],
  [
    'contact',
    /(?:^|_)(?:email|email_address|postal_address|home_address|mailing_address|postal_code|phone|phone_number|mobile_number|first_name|last_name|full_name)$/,
    'Name suggests personal contact information.',
    strings,
  ],
  [
    'business_figures',
    /(?:^|_)(?:amount|cost|budget|total|subtotal|price|fee|revenue|salary|unit_rate)(?:_cents|_micros)?$/,
    'Name suggests financial or commercial figures.',
    numbers,
  ],
  [
    'user_content',
    /(?:^|_)(?:description|notes?|comments?|message_body|content|free_text|transcript)$/,
    'Name suggests a free text field.',
    /^(?:text|varchar|character varying|citext|string|jsonb?)$/,
  ],
  [
    'file_reference',
    /(?:^|_)(?:storage_path|file_path|object_key|file_url|attachment_url|download_url)$/,
    'Name suggests a reference to a stored file.',
    strings,
  ],
];

export function classifyName(table: string, column: string | null, declared: string | null) {
  const name = (column ?? table).replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
  const type = declared
    ?.toLowerCase()
    .trim()
    .replace(/\([\d, ]+\)$/, '');
  if (
    column !== null &&
    (/^(?:is|can|has|requires|enable)_/.test(name) ||
      /_(?:at|enabled|count|bytes|size|version)$/.test(name) ||
      (type && /^(?:bool|date|time|interval)/.test(type)))
  ) {
    return {
      suggested: 'unclassified' as const,
      basis: 'Name or type suggests a flag, date or operational measure.',
    };
  }
  for (const [suggested, pattern, basis, types] of column === null ? tableRules : fieldRules) {
    if (pattern.test(name) && (!types || !type || types.test(type))) return { suggested, basis };
  }
  return {
    suggested: 'unclassified' as const,
    basis: 'No matching rule. An administrator can assign a class.',
  };
}

export const dataMetadata = z.object({
  asset_id: z.guid(),
  asset_key: untrustedTextSchema,
  table: untrustedTextSchema,
  column: untrustedTextSchema.nullable(),
  type: untrustedTextSchema.nullable(),
  observed_at: z.date(),
  column_count: z.int().nullable(),
  suggested: z.enum(DATA_CLASSES),
  basis: z.string(),
});
const entry = z.object({
  id: z.guid(),
  key: z.string().max(300),
  name: z.string().trim().min(1).max(500),
  last_seen_at: z.date(),
  fields: z.array(z.unknown()),
  malformed: z.boolean(),
  cut: z.boolean(),
  partial: z.boolean(),
});
const field = z.object({
  name: z.string().trim().min(1).max(200),
  type: z.string().trim().min(1).max(100).nullable(),
});

export async function dataInventory(db: TransactionSql) {
  const tableLimit = 2_000;
  const fieldLimit = 200;
  const entryLimit = 10_000;
  // Calculate the budget before expanding field arrays. Discard everything except
  // the declared name and type inside Postgres, including comments and examples.
  const objects = await db`
   with selected as (
    select id,key,name,last_seen_at,attrs->'columns' as columns,
      case when jsonb_typeof(attrs->'columns')='array' then jsonb_array_length(attrs->'columns') else 0 end as n
      from assets where kind='database_object' and retired_at is null order by key limit ${tableLimit + 1}
   ), sizes as (
    select *,sum(1+least(n,${fieldLimit})) over ()>${entryLimit} as partial,
     coalesce(sum(1+least(n,${fieldLimit})) over (order by key rows between unbounded preceding and 1 preceding),0) as used
    from selected
   )
   select id,key,name,last_seen_at,partial,n>${fieldLimit} as cut,
     columns is not null and jsonb_typeof(columns)<>'array' as malformed,
     coalesce((
       select jsonb_agg(jsonb_build_object(
         'name',case when jsonb_typeof(v)='string' then v#>>'{}'
                     when jsonb_typeof(v->'name')='string' then v->>'name' end,
         'type',case when jsonb_typeof(v->'type')='string' then v->>'type' end) order by position)
       from jsonb_array_elements(case when n>0 then columns else '[]'::jsonb end)
          with ordinality as col(v,position)
       where position<=least(${fieldLimit},${entryLimit}-used-1)
     ),'[]'::jsonb) as fields
    from sizes where used<${entryLimit} order by key`;
  let invalid = 0;
  let namesOnly = 0;
  let clipped = 0;
  const items: { metadata: z.output<typeof dataMetadata>; shape: string[] | null }[] = [];
  for (const input of objects.slice(0, tableLimit)) {
    const parsed = entry.safeParse(input);
    if (!parsed.success) {
      invalid++;
      continue;
    }
    const row = parsed.data;
    if (row.malformed) invalid++;
    if (row.cut) clipped++;
    const columns = new Map<string, string | null>();
    for (const raw of row.fields) {
      const value = field.safeParse(raw);
      if (!value.success || columns.has(value.data.name)) {
        invalid++;
        continue;
      }
      columns.set(value.data.name, value.data.type);
    }
    if (!columns.size) namesOnly++;
    const base = {
      asset_id: row.id,
      asset_key: untrusted(row.key),
      table: untrusted(row.name),
      observed_at: row.last_seen_at,
    };
    // Reordering fields is harmless. Adding a field or changing a declared type
    // reopens the table decision without disturbing an unrelated column review.
    const shape = Array.from(columns, (pair) => JSON.stringify(pair)).sort();
    items.push({
      metadata: {
        ...base,
        column: null,
        type: null,
        column_count: columns.size,
        ...classifyName(row.name, null, null),
      },
      shape,
    });
    for (const [column, type] of columns) {
      items.push({
        metadata: {
          ...base,
          column: untrusted(column),
          type: type === null ? null : untrusted(type),
          column_count: null,
          ...classifyName(row.name, column, type),
        },
        shape: null,
      });
    }
  }
  return {
    items,
    summary: {
      invalid,
      names_only: namesOnly,
      clipped,
      partial: objects.length > tableLimit || objects[0]?.partial === true,
    },
  };
}
