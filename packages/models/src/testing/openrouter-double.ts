// A local stand-in for the two OpenRouter endpoints the client uses. It listens on loopback only,
// follows the documented response shapes and never contacts a network. Tests and a local rehearsal
// use it; nothing in the shipped services imports it.
//
// Shapes follow https://openrouter.ai/docs/api_reference/overview (chat completions and usage),
// https://openrouter.ai/docs/api_reference/errors-and-debugging (errors) and
// https://openrouter.ai/docs/api_reference/limits (the key endpoint).
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo, Socket } from 'node:net';

export interface DoubleCall {
  readonly method: string;
  readonly path: string;
  /** Request headers in lower case. The bearer value is never kept. */
  readonly headers: Readonly<Record<string, string>>;
  readonly authorized: boolean;
  readonly body: unknown;
}

export interface DoubleUsage {
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  prompt_tokens_details?: { cached_tokens: number };
  cost?: number;
}

export type DoubleReply =
  | {
      kind: 'success';
      model?: string;
      content?: string | null;
      /** `none` omits the usage object. */
      usage?: 'none' | Partial<DoubleUsage>;
      finish_reason?: string;
      id?: string;
    }
  | {
      kind: 'status';
      status: number;
      message?: string;
      metadata?: Record<string, unknown>;
      headers?: Record<string, string>;
    }
  /** A JSON body sent as it is, with status 200 unless given. */
  | { kind: 'body'; body: unknown; status?: number }
  /** Status 200 with a body that is not JSON. */
  | { kind: 'malformed' }
  /** Status 200, half of a body, then the connection is cut. */
  | { kind: 'disconnect' }
  /** No answer until the double closes. */
  | { kind: 'hang' };

export interface DoubleKey {
  label: string;
  limit: number | null;
  limit_reset: string | null;
  limit_remaining: number | null;
  usage: number;
  usage_daily: number;
  usage_weekly: number;
  usage_monthly: number;
}

export interface OpenRouterDouble {
  /** `http://127.0.0.1:<port>`, for the client's loopback override. */
  readonly url: string;
  readonly port: number;
  readonly calls: DoubleCall[];
  /** What `GET /api/v1/key` reports. Change it between calls. */
  key: DoubleKey;
  /** Replies for the next chat requests, in order. Without one, a request succeeds. */
  enqueue(...replies: DoubleReply[]): void;
  /** Replies for the next key requests, in order. Without one, the key is reported. */
  enqueueKey(...replies: DoubleReply[]): void;
  close(): Promise<void>;
}

/** Documented refusals, ready to enqueue. */
export const doubleReplies = {
  creditsExhausted: (): DoubleReply => ({
    kind: 'status',
    status: 402,
    message: 'Insufficient credits',
    metadata: { limit_source: 'openrouter_credits', remedy_hint: 'Add credits.' },
  }),
  inFlightBudget: (seconds: number): DoubleReply => ({
    kind: 'status',
    status: 402,
    message: 'In-flight budget exhausted',
    metadata: { limit_source: 'openrouter_in_flight_budget', reason: 'in_flight_budget_exhausted' },
    headers: { 'retry-after': String(seconds) },
  }),
  keyLimit: (status: 402 | 403): DoubleReply => ({
    kind: 'status',
    status,
    message: 'Key limit exceeded',
    metadata: {
      limit_source: 'openrouter_key_limit',
      scope: 'key_limit',
      limit_usd: 100,
      spend_usd: 100.02,
      resets_at: '2027-01-01T00:00:00.000Z',
    },
  }),
  rateLimited: (seconds: number): DoubleReply => ({
    kind: 'status',
    status: 429,
    message: 'Rate limit exceeded',
    metadata: { error_type: 'rate_limit_exceeded' },
    headers: { 'retry-after': String(seconds) },
  }),
  noAllowedModel: (): DoubleReply => ({
    kind: 'status',
    status: 404,
    message: 'No allowed model is available. Widen allowed_models.',
  }),
} as const;

const BEARER = /^Bearer sk-or-v1-[0-9a-f]{64}$/;
const MAX_REQUEST_BYTES = 8 * 1024 * 1024;

async function readJson(request: IncomingMessage): Promise<unknown> {
  const parts: Buffer[] = [];
  let size = 0;
  for await (const part of request as AsyncIterable<Buffer>) {
    size += part.byteLength;
    if (size > MAX_REQUEST_BYTES) return null;
    parts.push(part);
  }
  if (size === 0) return null;
  try {
    return JSON.parse(Buffer.concat(parts).toString('utf8')) as unknown;
  } catch {
    return null;
  }
}

function field(value: unknown, key: string): unknown {
  return typeof value === 'object' && value !== null
    ? (value as Record<string, unknown>)[key]
    : undefined;
}

function chosenModel(body: unknown): string {
  const plugins = field(body, 'plugins');
  const allowed = Array.isArray(plugins) ? field(plugins[0], 'allowed_models') : undefined;
  const first: unknown = Array.isArray(allowed) ? allowed[0] : undefined;
  if (typeof first === 'string') return first;
  const model = field(body, 'model');
  return typeof model === 'string' ? model : 'vendor/unknown';
}

function send(response: ServerResponse, status: number, body: unknown, headers = {}) {
  const text = JSON.stringify(body);
  const size = Buffer.byteLength(text);
  // A large body is streamed in chunks without a declared length, as a real provider may do.
  response.writeHead(status, {
    'content-type': 'application/json',
    ...(size > 1024 * 1024 ? {} : { 'content-length': size }),
    ...headers,
  });
  response.end(text);
}

function answer(response: ServerResponse, reply: DoubleReply, body: unknown, count: number): void {
  switch (reply.kind) {
    case 'hang':
      return;
    case 'malformed':
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end('{"id": "gen-double", "choices": [');
      return;
    case 'disconnect':
      response.writeHead(200, { 'content-type': 'application/json', 'content-length': '4096' });
      response.write('{"id": "gen-double", "choices": [{"message": {"content": "partial');
      setTimeout(() => response.destroy(), 20);
      return;
    case 'body':
      send(response, reply.status ?? 200, reply.body);
      return;
    case 'status':
      send(
        response,
        reply.status,
        {
          error: {
            code: reply.status,
            message: reply.message ?? 'Request refused',
            ...(reply.metadata ? { metadata: reply.metadata } : {}),
          },
        },
        reply.headers
      );
      return;
    case 'success': {
      const prompt = Math.ceil(Buffer.byteLength(JSON.stringify(field(body, 'messages'))) / 4);
      const usage: DoubleUsage = {
        prompt_tokens: prompt,
        completion_tokens: 12,
        total_tokens: prompt + 12,
        prompt_tokens_details: { cached_tokens: 0 },
        cost: 0.000232,
        ...(reply.usage === 'none' ? {} : reply.usage),
      };
      const id = reply.id ?? 'gen-double-' + String(count);
      send(
        response,
        200,
        {
          id,
          object: 'chat.completion',
          model: reply.model ?? chosenModel(body),
          choices: [
            {
              finish_reason: reply.finish_reason ?? 'stop',
              native_finish_reason: reply.finish_reason ?? 'stop',
              message: {
                role: 'assistant',
                content: reply.content === undefined ? 'ok' : reply.content,
              },
            },
          ],
          ...(reply.usage === 'none' ? {} : { usage }),
        },
        { 'x-generation-id': id }
      );
    }
  }
}

/** Starts the stand-in on 127.0.0.1. Without a port, the system picks a free one. */
export async function startOpenRouterDouble(
  options: { port?: number } = {}
): Promise<OpenRouterDouble> {
  const calls: DoubleCall[] = [];
  const chat: DoubleReply[] = [];
  const keys: DoubleReply[] = [];
  const sockets = new Set<Socket>();
  const state: { key: DoubleKey } = {
    key: {
      // The real endpoint returns a shortened label. This one is not a credential.
      label: ['sk', 'or', 'v1', 'fix...ure'].join('-'),
      limit: 100,
      limit_reset: 'monthly',
      limit_remaining: 99.5,
      usage: 0.5,
      usage_daily: 0.1,
      usage_weekly: 0.2,
      usage_monthly: 0.5,
    },
  };
  const server = createServer((request, response) => {
    void (async () => {
      const headers: Record<string, string> = {};
      for (const [name, value] of Object.entries(request.headers))
        if (typeof value === 'string' && name !== 'authorization') headers[name] = value;
      const authorized = BEARER.test(request.headers.authorization ?? '');
      const path = request.url ?? '';
      const body = await readJson(request);
      calls.push({ method: request.method ?? '', path, headers, authorized, body });
      if (!authorized) {
        send(response, 401, { error: { code: 401, message: 'Invalid credentials' } });
        return;
      }
      if (request.method === 'GET' && path === '/api/v1/key') {
        const reply = keys.shift();
        if (reply) answer(response, reply, body, calls.length);
        else send(response, 200, { data: state.key });
        return;
      }
      if (request.method === 'POST' && path === '/api/v1/chat/completions') {
        answer(response, chat.shift() ?? { kind: 'success' }, body, calls.length);
        return;
      }
      send(response, 404, { error: { code: 404, message: 'Not found' } });
    })();
  });
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 0, '127.0.0.1', resolve);
  });
  const { port } = server.address() as AddressInfo;
  return {
    url: 'http://127.0.0.1:' + String(port),
    port,
    calls,
    get key() {
      return state.key;
    },
    set key(value: DoubleKey) {
      state.key = value;
    },
    enqueue: (...replies) => void chat.push(...replies),
    enqueueKey: (...replies) => void keys.push(...replies),
    close: () =>
      new Promise((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}
