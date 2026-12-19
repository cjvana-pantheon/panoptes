import { z } from 'zod';
import { dependabotAlertSchema } from './providers.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';

const row = z.object({
  ...dependabotAlertSchema.shape,
  source: z.string().regex(/^provider-dependabot-[a-f0-9]{16}$/),
  created_at: z.date(),
  updated_at: z.date(),
  last_seen_at: z.date(),
  missing: z.boolean(),
  finding_id: z.guid().nullable(),
});

export const dependabotRecord = {
  row,
  schema: row.extend({
    package_name: untrustedTextSchema,
    ecosystem: untrustedTextSchema,
    manifest_path: untrustedTextSchema,
  }),
  untrusted: ['package_name', 'ecosystem', 'manifest_path'],
  fromRow(this: void, input: unknown) {
    const { package_name, ecosystem, manifest_path, ...rest } = row.parse(input);
    return {
      ...rest,
      package_name: untrusted(package_name),
      ecosystem: untrusted(ecosystem),
      manifest_path: untrusted(manifest_path),
    };
  },
} as const;
