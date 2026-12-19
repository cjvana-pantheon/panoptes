import { lookup } from 'node:dns/promises';
import { request } from 'node:https';
import { BlockList, isIPv4 } from 'node:net';
import { inboxNoticeSchema, inboxSummary, type InboxNotice } from '@panoptes/core';

export type Delivery =
  { state: 'sent' | 'unknown' | 'refused' | 'unavailable' } | { state: 'limited'; seconds: number };
export type Relay =
  | { channel: 'off' | 'invalid' }
  | { channel: 'ready'; send: (notice: InboxNotice, signal?: AbortSignal) => Promise<Delivery> };

/** Maximum Discord Retry-After pause accepted from upstream headers/body: 1 hour. */
export const MAX_DISCORD_PAUSE_SECONDS = 3600;

const webhook =
  /^https:\/\/discord\.com\/api\/(?:v10\/)?webhooks\/[1-9][0-9]{15,19}\/[A-Za-z0-9_.-]{16,256}$/;
const target = 'discord.com';
// Conservative IPv4-only transport. Exclude non-public special-purpose
// ranges and any mixed resolution before connecting to a single pinned IP.
// https://www.iana.org/assignments/iana-ipv4-special-registry
const excluded = new BlockList();
for (const [network, size] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 3],
] as const)
  excluded.addSubnet(network, size);

function siteOrigin(value: string | undefined) {
  if (!value || value.length > 260) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && (value === url.origin || value === url.origin + '/')
      ? url.origin
      : null;
  } catch {
    return null;
  }
}

export function discordPayload(record: InboxNotice, base: string | null) {
  const notice = inboxNoticeSchema.parse(record);
  const origin = siteOrigin(base ?? undefined);
  const { message, href } = inboxSummary(notice);
  const group = notice.grouped > 0;
  const text = group ? `${notice.grouped + 1} more security notifications.` : message;
  const meta = group
    ? null
    : [notice.severity, notice.subject_id?.slice(0, 8)].filter(Boolean).join(' / ');
  const link = origin ? `<${origin}${group ? '/inbox' : href}>` : null;
  const content =
    notice.kind === 'test'
      ? message
      : ['Security desk', text, meta, link].filter(Boolean).join(' ');
  return JSON.stringify({ content, allowed_mentions: { parse: [] } });
}

// Injectable only by the local test harness. No environment value can
// configure a proxy, override TLS verification or select another host.
interface LocalTest {
  loopback?: { port: number; ca: string };
  addresses?: () => Promise<string[]>;
  timeoutMs?: number;
}
function pause(value: unknown) {
  const n = typeof value === 'number' || typeof value === 'string' ? Number(value) : 0;
  return n > 0 && Number.isFinite(n) ? Math.min(n, MAX_DISCORD_PAUSE_SECONDS) : 0;
}
function dispatch(
  path: string,
  body: string,
  fixture: LocalTest,
  signal?: AbortSignal
): Promise<Delivery> {
  if (signal?.aborted) return Promise.resolve({ state: 'unavailable' });
  const local = fixture.loopback;
  const hostname = local ? 'localhost' : target;
  const timeout = AbortSignal.timeout(fixture.timeoutMs ?? 5000);
  const requestSignal = signal ? AbortSignal.any([timeout, signal]) : timeout;
  return new Promise<Delivery>((done) => {
    let pending: Delivery = { state: 'unavailable' };
    const call = request(
      {
        hostname: local ? '127.0.0.1' : target,
        servername: hostname,
        port: local?.port ?? 443,
        family: 4,
        agent: false,
        rejectUnauthorized: true,
        ...(local ? { ca: local.ca } : {}),
        method: 'POST',
        path,
        signal: requestSignal,
        headers: {
          host: hostname,
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          'user-agent': 'security-desk-notifier',
        },
        lookup(_host, _options, callback) {
          const resolve =
            fixture.addresses?.() ??
            lookup(target, { all: true, family: 4 }).then((rows) => rows.map((row) => row.address));
          void resolve.then(
            (addresses) => {
              const ip = addresses[0];
              if (!ip || addresses.some((value) => !isIPv4(value) || excluded.check(value))) {
                pending = { state: 'refused' };
                callback(new Error('Unusable relay address'), '', 0);
              } else callback(null, ip, 4);
            },
            () => callback(new Error('Relay address unavailable'), '', 0)
          );
        },
      },
      (res) => {
        const code = res.statusCode ?? 0;
        if (code !== 429) {
          if (code === 200 || code === 204) done({ state: 'sent' });
          else done({ state: code >= 500 ? 'unavailable' : 'refused' });
          res.destroy();
          return;
        }
        const header = pause(res.headers['retry-after']);
        pending = { state: 'limited', seconds: header || 60 };
        let raw = '';
        res.setEncoding('utf8');
        res.on('data', (part: string) => {
          if (raw.length + part.length > 4096) {
            done(pending);
            res.destroy();
          } else raw += part;
        });
        res.on('error', () => done(pending));
        res.on('end', () => {
          try {
            const reply: unknown = JSON.parse(raw);
            if (reply && typeof reply === 'object' && 'retry_after' in reply) {
              const seconds = Math.max(header, pause(reply.retry_after));
              if (seconds > 0) pending = { state: 'limited', seconds };
            }
          } catch {
            // Use the reported header or a conservative fallback.
          }
          done(pending);
        });
      }
    );
    call.on('finish', () => {
      if (pending.state === 'unavailable') pending = { state: 'unknown' };
    });
    call.on('error', () => done(pending));
    call.end(body);
  }).catch((): Delivery => ({ state: 'unavailable' }));
}

export function discordRelay(settings: NodeJS.ProcessEnv, fixture: LocalTest = {}): Relay {
  const raw = settings.PANOPTES_DISCORD_WEBHOOK_URL;
  if (!raw) return { channel: 'off' };
  if (!webhook.test(raw)) return { channel: 'invalid' };
  const route = new URL(raw).pathname + '?wait=true';
  const origin = siteOrigin(settings.PANOPTES_PUBLIC_URL);
  return {
    channel: 'ready',
    send: (notice, signal) => dispatch(route, discordPayload(notice, origin), fixture, signal),
  };
}
