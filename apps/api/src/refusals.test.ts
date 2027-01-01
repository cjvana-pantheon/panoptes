import { randomUUID } from 'node:crypto';
import {
  type Capability,
  INPUT_REFUSAL_MESSAGE,
  mintToken,
  registry,
} from '@panoptes/capabilities';
import { PanoptesError } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { type AppDeps, createApp } from './app.js';
import { inputError } from './input-errors.js';
import type { OidcProvider } from './oidc.js';
import { publicError } from './request.js';

const site = 'https://desk.example.test';
const fixed = new Date('2026-12-19T12:00:00Z');
const marker = 'private-marker';

const errorBody = z.object({ error: z.object({ code: z.string(), message: z.string() }) });
const toolBody = z.object({
  result: z.object({
    isError: z.literal(true),
    content: z.tuple([z.object({ text: z.string() })]),
  }),
});

function desk(db: Sql, extra: Partial<AppDeps> = {}) {
  return createApp({
    db,
    now: () => fixed,
    log: () => {},
    mcp: { publicUrl: new URL(site), allowedOrigins: [], port: () => 58080 },
    ...extra,
  });
}

async function bearer(db: Sql) {
  const id = randomUUID();
  await db`insert into accounts(id,email,role,display_name)
    values(${id},'reviewer@example.test','admin','Reviewer')`;
  const token = mintToken();
  await db`insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at)
    values(${id},'Agent',${token.hash},${token.prefix},array['read','triage','run'],
      ${new Date(fixed.getTime() + 3_600_000)})`;
  return 'Bearer ' + token.token;
}

const rpc = (method: string, params: object = {}) =>
  JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
const mcpRequest = (authorization: string, body: string, headers: Record<string, string> = {}) => ({
  method: 'POST',
  headers: {
    authorization,
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    ...headers,
  },
  body,
});

describe('connection refusals', () => {
  it('returns the documented text for each transport mistake', () =>
    withRuntimeTestDb(async (db) => {
      const app = desk(db);
      const authorization = await bearer(db);
      const list = rpc('tools/list');
      const refused = async (init: RequestInit, origin = site) => {
        const response = await app.request(origin + '/mcp', init);
        const { error } = errorBody.parse(await response.json());
        return [response.status, error.code, error.message];
      };
      expect(
        await refused(mcpRequest(authorization, list, { 'mcp-protocol-version': '1999-01-01' }))
      ).toEqual([400, 'invalid_input', 'Unsupported protocol.']);
      expect(
        await refused(mcpRequest(authorization, list, { cookie: 'panoptes_session=' + marker }))
      ).toEqual([400, 'invalid_input', 'Use one authentication method.']);
      expect(
        await refused(mcpRequest(authorization, list, { 'content-type': 'text/plain' }))
      ).toEqual([400, 'invalid_input', 'A JSON body is required.']);
      expect(await refused(mcpRequest(authorization, `[${list}]`))).toEqual([
        400,
        'invalid_input',
        'Expected a bounded JSON object.',
      ]);
      expect(
        await refused({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: list,
        })
      ).toEqual([401, 'unauthenticated', 'A service identity is required.']);
      expect(
        await refused(mcpRequest(authorization, list), 'https://' + marker + '.example.test')
      ).toEqual([
        403,
        'forbidden',
        'Unknown host. Check PANOPTES_PUBLIC_URL and PANOPTES_ALLOWED_HOSTS.',
      ]);
    }));

  it('separates a wrong listener from a missing scope without the word the CLI reads as an Origin refusal', () =>
    withRuntimeTestDb(async (db) => {
      const authorization = await bearer(db);
      const send = async (extra: Partial<AppDeps>, origin: string, path = '/mcp') => {
        const response = await desk(db, extra).request(
          origin + path,
          mcpRequest(authorization, rpc('tools/list'), { host: new URL(origin).host })
        );
        const { error } = errorBody.parse(await response.json());
        expect([response.status, error.code]).toEqual([403, 'forbidden']);
        // scripts/panoptes-cli.mjs reports any 403 text with this word as a rejected Origin header.
        expect(error.message.toLowerCase()).not.toContain('origin');
        return error.message;
      };
      const cloudflare = { verify: () => Promise.resolve(null) };
      const oidc = {} as OidcProvider;
      const listener = 'Use the private client listener for service grants.';
      for (const path of ['/mcp', '/v1/logs', '/api/v1/capabilities/siem.ingest']) {
        expect(await send({ cloudflare }, site, path)).toBe(listener);
        expect(await send({ oidc, clientPort: 58081 }, site, path)).toBe(listener);
      }
      // A person who opens the internal address of a gateway desk needs the other advice.
      const local = await desk(db, { cloudflare }).request('http://127.0.0.1:58080/cases');
      expect([local.status, errorBody.parse(await local.json()).error.message]).toEqual([
        403,
        'Open the desk at its public address.',
      ]);
      const response = await desk(db, { clientsOnly: { browserOrigin: site } }).request(
        'http://127.0.0.1:58080/mcp',
        mcpRequest(authorization, rpc('tools/list'), { cookie: 'panoptes_session=' + marker })
      );
      expect(errorBody.parse(await response.json()).error.message).toBe(
        'A private service grant is required.'
      );
      // A token without the needed scope keeps the generic sentence.
      const scope = await desk(db).request(site + '/api/v1/capabilities/people.list', {
        ...mcpRequest(authorization, '{}'),
      });
      expect(errorBody.parse(await scope.json()).error).toEqual({
        code: 'forbidden',
        message: 'You do not have permission to do this.',
      });
    }));

  it('keeps JSON on the sign-in routes of a listener that has no sign-in page to return to', () =>
    withRuntimeTestDb(async (db) => {
      const cases: [Partial<AppDeps>, string, number][] = [
        [{ cloudflare: { verify: () => Promise.resolve(null) } }, site, 401],
        [{ clientsOnly: { browserOrigin: site } }, 'http://127.0.0.1:58080', 403],
      ];
      for (const [extra, origin, status] of cases)
        for (const path of ['/auth/oidc/start', '/auth/oidc/callback']) {
          const response = await desk(db, extra).request(origin + path, {
            headers: { accept: 'text/html' },
          });
          expect(response.status).toBe(status);
          expect(response.headers.get('content-type')).toMatch(/^application\/json/);
        }
    }));

  it('points an unknown tool name to tools/list, never repeats it, and still audits the call', () =>
    withRuntimeTestDb(async (db) => {
      const app = desk(db);
      const authorization = await bearer(db);
      const call = async (name: string, args: object = {}) => {
        const response = await app.request(
          site + '/mcp',
          mcpRequest(authorization, rpc('tools/call', { name, arguments: args }))
        );
        return toolBody.parse(await response.json()).result.content[0].text;
      };
      for (const name of ['cases.list', marker])
        expect(await call(name)).toBe('not_found - Unknown tool. Use a name from tools/list.');
      expect(await call('cases_get', { id: randomUUID() })).toBe(
        'not_found - The requested record was not found.'
      );
      const rows = await db<{ args: { name?: string } }[]>`
        select args from audit_log where capability='unknown' order by id`;
      expect(rows.map((row) => row.args.name)).toEqual(['cases.list', marker]);
    }));
});

describe('input refusals', () => {
  it('names the wrong field and what it accepts over REST and MCP', () =>
    withRuntimeTestDb(async (db) => {
      const app = desk(db);
      const authorization = await bearer(db);
      const rest = async (name: string, input: object) => {
        const response = await app.request(
          `${site}/api/v1/capabilities/${name}`,
          mcpRequest(authorization, JSON.stringify(input))
        );
        expect(response.status).toBe(400);
        const { error } = errorBody.parse(await response.json());
        expect(error.code).toBe('invalid_input');
        return error.message;
      };
      const tool = async (name: string, input: object) => {
        const response = await app.request(
          site + '/mcp',
          mcpRequest(authorization, rpc('tools/call', { name, arguments: input }))
        );
        return toolBody.parse(await response.json()).result.content[0].text;
      };
      const severity =
        'Check the supplied fields: severity (expected one of info, low, medium, high, critical, or an array).';
      expect(await rest('findings.search', { severity: 'urgent' })).toBe(severity);
      expect(await tool('findings_search', { severity: 'urgent' })).toBe(
        'invalid_input - ' + severity
      );
      expect(await tool('findings_search', { [marker]: marker })).toBe(
        'invalid_input - Check the supplied fields: an unsupported field.'
      );
      expect(await rest('workflow.claim', {})).toBe(
        'Check the supplied fields: kind (expected one of finding, case); id (expected a string).'
      );
    }));

  const refuse = (input: z.ZodType, value: unknown) => {
    const parsed = input.safeParse(value);
    if (parsed.success) throw new Error('The sample input was accepted.');
    const entry = { input } as Capability<unknown, unknown>;
    return publicError(
      inputError(
        new PanoptesError('invalid_input', INPUT_REFUSAL_MESSAGE, parsed.error.issues),
        entry
      )
    ).message.replace(/^Check the supplied fields: /, '');
  };

  it('describes nested, bounded and combined fields from the schema alone', () => {
    const scopes = z.array(z.enum(['read', 'triage', 'run']));
    expect(refuse(z.strictObject({ scopes }), { scopes: ['read', marker] })).toBe(
      'scopes[1] (expected one of read, triage, run).'
    );
    const either = z.strictObject({ severity: z.union([z.enum(['low', 'high']), scopes]) });
    expect(refuse(either, { severity: [marker] })).toBe(
      'severity[0] (expected one of read, triage, run).'
    );
    const limits = z.strictObject({
      name: z.string().min(1),
      note: z.string().max(3),
      tags: z.array(z.string()).max(1),
    });
    expect(refuse(limits, { name: '', note: marker, tags: ['a', 'b'] })).toBe(
      'name (expected at least 1 character); note (expected at most 3 characters); tags (expected at most 1 item).'
    );
    expect(refuse(z.strictObject({ days: z.number().gt(0) }), { days: 0 })).toBe(
      'days (expected more than 0).'
    );
    expect(refuse(z.strictObject({ id: z.guid() }), { id: marker })).toBe('id (expected a UUID).');
    expect(
      refuse(
        z.strictObject({
          mode: z.discriminatedUnion('kind', [
            z.strictObject({ kind: z.literal('file'), path: z.string() }),
            z.strictObject({ kind: z.literal('host') }),
          ]),
        }),
        { mode: { kind: marker } }
      )
    ).toBe('mode.kind (expected one of file, host).');
    expect(
      refuse(z.strictObject({ filter: z.strictObject({}) }), { filter: { [marker]: 1 } })
    ).toBe('an unsupported field in filter.');
    const four = z.strictObject({ a: z.string(), b: z.string(), c: z.string(), d: z.string() });
    expect(refuse(four, {})).toBe(
      'a (expected a string); b (expected a string); c (expected a string); and 1 more.'
    );
  });

  it('describes a bounded number of issues, whatever the size of the request', () => {
    const entries = Array.from({ length: 5000 }, (_, i) => [`key-${i}`, marker] as const);
    const labels = z.strictObject({ labels: z.record(z.string(), z.enum(['a'])), q: z.string() });
    // The missing `q` is issue 5001, so reading every issue would name it.
    expect(refuse(labels, { labels: Object.fromEntries(entries) })).toBe(
      'labels (an entry is not valid); and more.'
    );
    // One union issue can hold just as many.
    const items = z.array(z.strictObject({ name: z.string() }));
    expect(
      refuse(z.strictObject({ items: z.union([z.string(), items]) }), {
        items: entries.map(() => ({})),
      })
    ).toBe(
      'items[0].name (expected a string); items[1].name (expected a string); items[2].name (expected a string); and more.'
    );
  });

  it('never repeats a submitted value, an unknown field name, a record key or rule text', () => {
    const labels = z.strictObject({ labels: z.record(z.string().max(5), z.enum(['a', 'b'])) });
    const rule = z
      .strictObject({ from: z.string(), to: z.string() })
      .refine(() => false, { message: marker });
    const field = z.strictObject({ q: z.string().refine(() => false, { message: marker }) });
    const custom = z.strictObject({ q: z.string() }).superRefine((_, ctx) => {
      ctx.addIssue({ code: 'custom', path: [marker], message: marker });
    });
    const inherited = z.strictObject({ q: z.string() }).superRefine((_, ctx) => {
      ctx.addIssue({ code: 'custom', path: ['constructor'], message: marker });
    });
    const answers = [
      refuse(labels, { labels: { [marker]: 'a' } }),
      refuse(labels, { labels: { key: marker } }),
      refuse(rule, { from: marker, to: marker }),
      refuse(field, { q: marker }),
      refuse(custom, { q: marker }),
      refuse(inherited, { q: marker }),
    ];
    expect(answers).toEqual([
      'labels (an entry is not valid).',
      'labels (an entry is not valid).',
      'the fields do not fit together.',
      'q (not valid).',
      'a field is not valid.',
      'a field is not valid.',
    ]);
  });

  it('keeps the fixed sentence for a refusal that did not come from the input schema', () => {
    const entry = registry.find((item) => item.name === 'findings.search')!;
    const thrown = new PanoptesError('invalid_input', marker, [{ code: 'custom', path: ['q'] }]);
    expect(publicError(inputError(thrown, entry)).message).toBe('Check the supplied fields.');
    expect(inputError(thrown, entry)).toBe(thrown);
    const refused = new PanoptesError('invalid_input', INPUT_REFUSAL_MESSAGE, []);
    expect(publicError(inputError(refused, undefined)).message).toBe('Check the supplied fields.');
  });

  it('stays short for every registered capability', () => {
    for (const entry of registry) {
      const { properties = {} } = z.toJSONSchema(entry.input, { io: 'input' });
      const value = Object.fromEntries(
        Object.keys(properties).map((key) => [key, { [marker]: 1 }])
      );
      const parsed = entry.input.safeParse(value);
      if (parsed.success) continue;
      const error = new PanoptesError('invalid_input', INPUT_REFUSAL_MESSAGE, parsed.error.issues);
      const { message } = publicError(inputError(error, entry));
      expect(message, entry.name).not.toContain(marker);
      expect(message.length, entry.name).toBeLessThanOrEqual(900);
      expect(message, entry.name).toMatch(/^Check the supplied fields: [\x20-\x7e]+\.$/);
    }
  });
});
