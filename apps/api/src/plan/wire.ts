import { z } from 'zod';
import {
  briefSchema,
  casePrompt,
  CaseTranscript,
  codexAllowance,
  DraftReplyError,
  type Brief,
  type CaseEvidence,
} from '@panoptes/core';
import { modelChoice } from '@panoptes/core/chatgpt';
import { startCodex, type CodexProcess } from './codex-process.js';
import { PlanError } from './errors.js';

type Login =
  { mode: 'browser'; authorize: string } | { mode: 'device'; authorize: string; code: string };
type Inspection = { models: z.infer<typeof modelChoice>[]; remaining: number | null };
type Result = { brief: Brief; input_tokens: number; output_tokens: number };
export type PlanTransport = {
  login(
    home: string,
    mode: Login['mode'],
    signal: AbortSignal
  ): Promise<{ start: Login; completed: Promise<void> }>;
  inspect(home: string, signal: AbortSignal, selected?: string | null): Promise<Inspection>;
  logout(home: string, signal: AbortSignal): Promise<void>;
  draft(home: string, model: string, evidence: CaseEvidence, signal: AbortSignal): Promise<Result>;
};

function parse<T>(schema: z.ZodType<T>, raw: unknown): T {
  const result = schema.safeParse(raw);
  if (!result.success) throw new PlanError('validation');
  return result.data;
}

const frame = z.union([
  z.strictObject({ id: z.int(), result: z.unknown() }),
  z.strictObject({ id: z.int(), error: z.object({ code: z.int() }) }),
  z.strictObject({
    method: z.string(),
    params: z.unknown().optional(),
    emittedAtMs: z.int().nonnegative().optional(),
  }),
]);
const passive = new Set([
  'account/updated',
  'account/rateLimits/updated',
  'app/list/updated',
  'skills/changed',
  'configWarning',
  'deprecationNotice',
  'warning',
  'remoteControl/status/changed',
]);
const complete = z.object({ loginId: z.guid(), success: z.boolean(), error: z.string().nullish() });

// No threads, server requests, externally supplied authentication or tools.
// Sequential RPCs mean every response must match the single outstanding id.
async function connect(home: string, signal: AbortSignal) {
  const io = await startCodex(home, signal);
  let serial = 0;
  let completion: z.infer<typeof complete> | undefined;
  async function receive(acceptLogin: boolean) {
    for (;;) {
      const message = parse(frame, await io.next());
      if ('id' in message) return message;
      if (message.method === 'account/login/completed' && acceptLogin && !completion) {
        completion = parse(complete, message.params);
        return;
      }
      if (!passive.has(message.method)) throw new PlanError('validation');
    }
  }
  async function request(
    method:
      | 'initialize'
      | 'account/login/start'
      | 'account/read'
      | 'account/rateLimits/read'
      | 'model/list'
      | 'account/logout',
    params?: object
  ) {
    const id = serial++;
    io.send({ id, method, params });
    for (;;) {
      const reply = await receive(method === 'account/login/start');
      if (!reply) continue;
      if (reply.id !== id) throw new PlanError('validation');
      if ('error' in reply) throw new PlanError(reply.error.code === -32001 ? 'busy' : 'remote');
      return reply.result;
    }
  }
  try {
    const result = await request('initialize', {
      clientInfo: { name: 'panoptes', title: 'Panoptes', version: '1.0.0' },
      capabilities: null,
    });
    parse(z.object({ userAgent: z.string().min(1), codexHome: z.literal(io.profile) }), result);
    io.send({ method: 'initialized', params: {} });
  } catch (error) {
    await io.close();
    throw error;
  }
  return {
    request,
    close: () => io.close(),
    async finish(loginId: string) {
      try {
        io.waitForLogin();
        if (!completion) await receive(true);
        if (!completion || completion.loginId !== loginId) throw new PlanError('validation');
        if (!completion.success) throw new PlanError('denied');
        if (completion.error != null) throw new PlanError('validation');
      } finally {
        await io.close();
      }
    },
  };
}

const loginResult = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('chatgpt'), loginId: z.guid(), authUrl: z.string().max(4096) }),
  z.strictObject({
    type: z.literal('chatgptDeviceCode'),
    loginId: z.guid(),
    verificationUrl: z.literal('https://auth.openai.com/codex/device'),
    userCode: z.string().regex(/^[A-Z0-9]{3,8}-[A-Z0-9]{3,8}$/),
  }),
]);
const authorizeFields = new Set([
  'response_type',
  'client_id',
  'redirect_uri',
  'scope',
  'code_challenge',
  'code_challenge_method',
  'state',
  'id_token_add_organizations',
  'codex_cli_simplified_flow',
  'originator',
  'allowed_workspace_id',
]);
function browserDestination(raw: string) {
  // Never accept a generic browser destination or a second callback. Codex
  // alone owns the state, verifier and loopback callback server.
  if (
    !/^https:\/\/(?:auth\.openai\.com|chatgpt\.com)\/oauth\/authorize\?[!-~]+$/.test(raw) ||
    raw.includes('#') ||
    raw.includes('\\')
  )
    throw new PlanError('validation');
  const query = new URL(raw).searchParams;
  for (const [name, value] of query) {
    if (
      !authorizeFields.has(name) ||
      query.getAll(name).length !== 1 ||
      !value ||
      /[\p{Cc}\p{Cf}]/u.test(value)
    )
      throw new PlanError('validation');
  }
  const callback = query.get('redirect_uri') ?? '';
  if (
    query.get('response_type') !== 'code' ||
    !query.has('client_id') ||
    query.get('code_challenge_method') !== 'S256' ||
    !/^[A-Za-z0-9_-]{43}$/.test(query.get('code_challenge') ?? '') ||
    !/^[A-Za-z0-9_-]{8,256}$/.test(query.get('state') ?? '') ||
    !/^http:\/\/(?:127\.0\.0\.1|localhost):[1-9]\d{0,4}\/auth\/callback$/.test(callback) ||
    !URL.canParse(callback)
  )
    throw new PlanError('validation');
  return raw;
}

const slug = modelChoice.shape.slug.regex(/^[A-Za-z0-9]/);
const modelPage = z.object({
  data: z
    .array(
      z.object({
        model: slug,
        displayName: modelChoice.shape.name.regex(/^[^\p{Cc}\p{Cf}]+$/u),
        hidden: z.boolean(),
        inputModalities: z.array(z.string()).optional(),
      })
    )
    .max(50),
  nextCursor: z.string().min(1).max(1024).nullable(),
});
async function catalog(client: Awaited<ReturnType<typeof connect>>) {
  const models = new Map<string, z.infer<typeof modelChoice>>();
  const seen = new Set<string>();
  let cursor: string | null = null;
  for (let page = 0; page < 8; page++) {
    const response = await client.request('model/list', {
      cursor,
      limit: 50,
      includeHidden: false,
    });
    const { data, nextCursor } = parse(modelPage, response);
    for (const item of data) {
      if (item.hidden || (item.inputModalities && !item.inputModalities.includes('text'))) continue;
      if (!item.displayName.trim()) throw new PlanError('validation');
      if (!models.has(item.model))
        models.set(item.model, { slug: item.model, name: item.displayName });
    }
    if (models.size > 200) throw new PlanError('validation');
    if (!nextCursor) {
      if (!models.size) throw new PlanError('model');
      return Array.from(models.values());
    }
    if (seen.has(nextCursor)) throw new PlanError('validation');
    seen.add(nextCursor);
    cursor = nextCursor;
  }
  throw new PlanError('validation');
}

async function transcript(io: CodexProcess, signalCount: number): Promise<Result> {
  const reader = new CaseTranscript(signalCount);
  try {
    for (;;) {
      const line = await io.next();
      if (line === undefined) break;
      reader.push(line);
    }
    return reader.finish();
  } catch (error) {
    if (error instanceof PlanError) throw error;
    throw new PlanError(
      error instanceof DraftReplyError && error.reason === 'remote' ? 'remote' : 'validation'
    );
  }
}

export class PlanProvider implements PlanTransport {
  async login(home: string, mode: Login['mode'], signal: AbortSignal) {
    if (mode !== 'browser' && mode !== 'device') throw new PlanError('validation');
    const client = await connect(home, signal);
    try {
      const type = mode === 'browser' ? 'chatgpt' : 'chatgptDeviceCode';
      const login = parse(loginResult, await client.request('account/login/start', { type }));
      if (login.type !== type) throw new PlanError('validation');
      const start: Login =
        login.type === 'chatgpt'
          ? { mode: 'browser', authorize: browserDestination(login.authUrl) }
          : { mode: 'device', authorize: login.verificationUrl, code: login.userCode };
      const completed = client.finish(login.loginId);
      // A completion can be delivered in the same read as the start. Keep the
      // original rejection for the owner even before it attaches a handler.
      void completed.catch(() => undefined);
      return { start, completed };
    } catch (error) {
      await client.close();
      throw error;
    }
  }

  async inspect(home: string, signal: AbortSignal, selected?: string | null) {
    const client = await connect(home, signal);
    try {
      const account = parse(
        z.object({
          account: z.object({ type: z.string() }).nullable(),
          requiresOpenaiAuth: z.boolean(),
        }),
        await client.request('account/read', { refreshToken: false })
      );
      if (!account.account) throw new PlanError('expired_grant');
      if (!account.requiresOpenaiAuth || account.account.type !== 'chatgpt')
        throw new PlanError('permission');
      const models = await catalog(client);
      try {
        const quota = await client.request('account/rateLimits/read');
        return { models, remaining: parse(codexAllowance, quota) };
      } catch (error) {
        // A failed allowance read must not erase a selection we already
        // know is absent from the complete catalog.
        if (selected && !models.some((entry) => entry.slug === selected))
          throw new PlanError('model');
        throw error;
      }
    } finally {
      await client.close();
    }
  }

  async logout(home: string, signal: AbortSignal) {
    const client = await connect(home, signal);
    try {
      parse(z.strictObject({}), await client.request('account/logout'));
    } finally {
      await client.close();
    }
  }

  async draft(home: string, model: string, evidence: CaseEvidence, signal: AbortSignal) {
    if (!slug.safeParse(model).success) throw new PlanError('model');
    let prompt: string;
    try {
      prompt = casePrompt(evidence);
    } catch {
      throw new PlanError('validation');
    }
    const schema = JSON.stringify(z.toJSONSchema(briefSchema, { target: 'draft-7' }));
    const io = await startCodex(home, signal, { model, prompt, schema });
    try {
      return await transcript(io, evidence.signals.length);
    } finally {
      await io.close();
    }
  }
}
