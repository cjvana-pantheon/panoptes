import { PanoptesError } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { z } from 'zod';
import type { Capability } from './define.js';
import { invokeWith, isAbandonedCall } from './invoke.js';

it('rolls back abandoned writes and distinguishes a handler failure during cancellation', () =>
  withRuntimeTestDb(async (db) => {
    for (const fail of [false, true]) {
      const controller = new AbortController();
      const operation: Capability<unknown, unknown> = {
        name: 'demo.write',
        title: 'Add an example record',
        description: 'Used only by the transaction fixture.',
        scope: 'admin',
        write: true,
        input: z.strictObject({}),
        output: z.boolean(),
        async handler({ db: tx }) {
          await tx`insert into events(ingest_key,at,source,actor_kind,action,outcome,attrs)
            values ('transient',now(),'example','system','read','success','{}')`;
          controller.abort();
          if (fail) throw new Error('handler failed');
          return true;
        },
      };
      const result = await invokeWith(
        [operation],
        {
          db,
          actor: { kind: 'system' },
          now: () => new Date(),
          signal: controller.signal,
        },
        operation.name,
        {}
      ).catch((error: unknown) => error);
      expect(controller.signal.aborted).toBe(true);
      expect(result).toBeInstanceOf(PanoptesError);
      expect(result).toMatchObject({ code: 'internal' });
      expect(isAbandonedCall(result)).toBe(!fail);
      expect(await db`select ingest_key from events where ingest_key='transient'`).toHaveLength(0);
    }
    expect(
      await db`select outcome,error_code from audit_log where capability='demo.write'`
    ).toEqual(Array.from({ length: 2 }, () => ({ outcome: 'error', error_code: 'internal' })));
  }));
