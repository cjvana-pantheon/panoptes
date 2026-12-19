// health.get: whether the platform is up, and which migrations its database has applied.

import { z } from 'zod';
import { defineCapability } from './define.js';

export const healthGet = defineCapability({
  name: 'health.get',
  title: 'Check platform health',
  description:
    'Reports that the platform is up, its current time, and the names of the database migrations ' +
    'it has applied.',
  scope: 'read',
  write: false,
  input: z.strictObject({}),
  output: z.object({ ok: z.literal(true), time: z.date(), migrations: z.array(z.string()) }),
  async handler(ctx) {
    const rows = await ctx.db<{ name: string }[]>`select name from schema_migrations order by name`;
    return { ok: true, time: ctx.now(), migrations: rows.map((row) => row.name) };
  },
});
