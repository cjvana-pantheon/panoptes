import { createHmac, randomBytes } from 'node:crypto';
import { isIP } from 'node:net';
import {
  type Actor,
  type CredentialKind,
  authenticateToken,
  auditFailedAuthentication,
  auditAuthenticationLimited,
} from '@panoptes/capabilities';
import { PanoptesError } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { getConnInfo } from '@hono/node-server/conninfo';
import type { Context } from 'hono';
import { getCookie, deleteCookie } from 'hono/cookie';
import {
  ACCESS_REFUSALS,
  type AccessIdentity,
  type AccessRefusal,
  type CloudflareAccess,
} from './cloudflare-access.js';
import type { OidcRefusal } from './oidc.js';
import {
  GATEWAY_REFUSALS,
  type AccessGateway,
  type CidrEntry,
  type GatewayRefusal,
  isIpInCidrAllowlist,
  parseCidrAllowlist,
} from './trusted-proxy.js';
import { cookieName, accountFor } from './session.js';
import { requireJson } from './request.js';

export interface AccessOptions {
  db: Sql;
  now: () => Date;
  publicOrigin: string;
  allowedBrowserOrigins?: readonly string[] | undefined;
  cloudflare?: CloudflareAccess | undefined;
  gateway?: AccessGateway | undefined;
  trustedAddressHeader?: string | undefined;
  trustedProxyCidrs?: readonly CidrEntry[] | undefined;
  env?: Readonly<Record<string, string | undefined>> | undefined;
}

const LOOPBACK_PEER_CIDRS = parseCidrAllowlist('127.0.0.0/8,::1', 'loopback');

// The verifier is injected. Accept only a listed code from it, whatever it returns.
const refusals = new Set<unknown>(ACCESS_REFUSALS);
const gatewayRefusals = new Set<unknown>([...ACCESS_REFUSALS, ...GATEWAY_REFUSALS]);
const listed = (reason: unknown): AccessRefusal =>
  refusals.has(reason) ? (reason as AccessRefusal) : 'other';
const listedGateway = (reason: unknown): AccessRefusal | GatewayRefusal =>
  gatewayRefusals.has(reason) ? (reason as AccessRefusal | GatewayRefusal) : 'other';

function extractRawHeaderValues(c: Context, name: string): readonly string[] | undefined {
  const env = c.env as { incoming?: { rawHeaders?: readonly unknown[] } } | undefined;
  const raw = env?.incoming?.rawHeaders;
  if (!Array.isArray(raw)) return undefined;
  const target = name.toLowerCase();
  const values: string[] = [];
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const headerName: unknown = raw[i];
    const headerValue: unknown = raw[i + 1];
    if (
      typeof headerName === 'string' &&
      typeof headerValue === 'string' &&
      headerName.toLowerCase() === target
    ) {
      values.push(headerValue);
    }
  }
  return values;
}

export class Access {
  readonly #limits = new Map<string, { end: number; count: number }>();
  readonly #verified = new WeakMap<Context, AccessIdentity>();
  readonly #refused = new WeakMap<Context, AccessRefusal | GatewayRefusal>();
  readonly #salt = randomBytes(32);
  readonly #allowedBrowserOrigins: ReadonlySet<string>;
  readonly #trustedProxyCidrs: readonly CidrEntry[];
  readonly options: AccessOptions;
  constructor(options: AccessOptions) {
    this.options = options;
    this.#allowedBrowserOrigins = new Set([
      options.publicOrigin,
      ...(options.allowedBrowserOrigins ?? []),
    ]);
    this.#trustedProxyCidrs =
      options.gateway?.trustedProxyCidrs ?? options.trustedProxyCidrs ?? LOOPBACK_PEER_CIDRS;
  }

  hasAccessGateway(): boolean {
    return Boolean(this.options.cloudflare || this.options.gateway);
  }

  isAllowedBrowserOrigin(origin: string): boolean {
    return this.#allowedBrowserOrigins.has(origin);
  }

  // Keep request logs free of addresses. Even the local audit uses only a process-local tag.
  peer(c: Context) {
    let remoteAddress: string | undefined;
    try {
      remoteAddress = getConnInfo(c).remote.address;
    } catch {
      remoteAddress = undefined;
    }
    const header = this.options.trustedAddressHeader;
    let address = '';
    if (
      header &&
      remoteAddress !== undefined &&
      isIpInCidrAllowlist(remoteAddress, this.#trustedProxyCidrs)
    ) {
      const fromProxy = c.req.header(header);
      if (fromProxy) {
        if (header === 'x-forwarded-for') {
          // Walk right-to-left skipping trusted proxy hops so client-injected left entries cannot spoof rate limits.
          const parts = fromProxy.split(',').map((entry) => entry.trim());
          for (let i = parts.length - 1; i >= 0; i -= 1) {
            const candidate = parts[i]!;
            if (!isIP(candidate)) break;
            if (!isIpInCidrAllowlist(candidate, this.#trustedProxyCidrs)) {
              address = candidate;
              break;
            }
          }
        } else {
          const trimmed = fromProxy.trim();
          if (isIP(trimmed)) address = trimmed;
        }
      }
    }
    if (!address) {
      address = remoteAddress ?? 'unknown';
    }
    return createHmac('sha256', this.#salt)
      .update(address.replace(/^::ffff:/i, ''))
      .digest('hex')
      .slice(0, 24);
  }

  assertNotLimited(c: Context) {
    const tag = this.peer(c);
    const now = this.options.now().getTime();
    const bucket = this.#limits.get(tag);
    if (bucket && bucket.end > now && bucket.count > 10) {
      throw new PanoptesError('rate_limited', 'Please wait.');
    }
  }

  // The reason is for the audit row only. It never goes into the error a client receives.
  async denied(
    c: Context,
    kind: CredentialKind,
    code: 'unauthenticated' | 'forbidden' = 'unauthenticated',
    reason?: AccessRefusal | OidcRefusal | GatewayRefusal
  ): Promise<never> {
    const tag = this.peer(c);
    const now = this.options.now().getTime();
    const found = this.#limits.get(tag);
    const bucket = found && found.end > now ? found : { count: 0, end: now + 60_000 };
    bucket.count++;
    this.#limits.delete(tag);
    this.#limits.set(tag, bucket);
    if (this.#limits.size > 10_000) {
      const oldest = this.#limits.keys().next().value;
      if (oldest !== undefined) this.#limits.delete(oldest);
    }
    if (bucket.count > 10) {
      if (bucket.count === 11) await auditAuthenticationLimited(this.options.db, tag);
      throw new PanoptesError('rate_limited', 'Please wait.');
    }
    await auditFailedAuthentication(this.options.db, kind, tag, reason);
    throw new PanoptesError(code, 'Sign in to continue.');
  }

  async checkAssertion(c: Context) {
    this.assertNotLimited(c);
    const { cloudflare, gateway, now } = this.options;
    if (cloudflare) {
      const assertion = c.req.header('cf-access-jwt-assertion');
      let identity: AccessIdentity | null | undefined;
      let reason: AccessRefusal = 'other';
      if (cloudflare.decide) {
        const decision = await cloudflare.decide(assertion, now());
        identity = decision.identity;
        if (!identity) reason = listed(decision.refused);
      } else identity = await cloudflare.verify(assertion, now());
      if (identity && identity.expiresAt <= now()) {
        identity = null;
        reason = 'expired';
      }
      if (!identity) {
        this.#refused.set(c, reason);
        return this.denied(c, 'session', 'unauthenticated', reason);
      }
      this.#verified.set(c, identity);
      return;
    }

    if (!gateway) return;
    // Always read the real TCP socket peer address (never X-Forwarded-For) for gateway checks.
    let remoteAddress: string | undefined;
    try {
      remoteAddress = getConnInfo(c).remote.address;
    } catch {
      remoteAddress = undefined;
    }
    const hasRawHeaders = Array.isArray(
      (c.env as { incoming?: { rawHeaders?: readonly string[] } } | undefined)?.incoming?.rawHeaders
    );
    const decision = await gateway.decide(
      {
        remoteAddress,
        getHeader: (name) => c.req.header(name),
        ...(hasRawHeaders
          ? { getRawHeaderValues: (name: string) => extractRawHeaderValues(c, name) ?? [] }
          : {}),
      },
      now()
    );
    let identity = decision.identity;
    let reason: AccessRefusal | GatewayRefusal = identity
      ? 'other'
      : listedGateway(decision.refused);
    if (identity && identity.expiresAt <= now()) {
      identity = undefined;
      reason = 'expired';
    }
    if (!identity) {
      this.#refused.set(c, reason);
      return this.denied(c, 'session', 'unauthenticated', reason);
    }
    this.#verified.set(c, identity);
  }

  // Why this request's assertion was refused, for the request log. Unset for any other outcome.
  refusal(c: Context) {
    return this.#refused.get(c);
  }

  identity(c: Context) {
    const identity = this.#verified.get(c);
    if (!identity) throw new PanoptesError('unauthenticated', 'A verified identity is required.');
    return identity;
  }

  assertBrowserWrite(c: Context) {
    const origin = c.req.header('origin');
    if (
      !origin ||
      (!this.#allowedBrowserOrigins.has(origin) &&
        (this.hasAccessGateway() || origin !== new URL(c.req.url).origin))
    )
      throw new PanoptesError('forbidden', 'A same-site request is required.');
    requireJson(c);
  }

  cookieOptions(c: Context) {
    const url = new URL(c.req.url);
    const local = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
    const secure =
      !local || url.protocol === 'https:' || this.options.publicOrigin.startsWith('https://');
    return { path: '/', httpOnly: true, sameSite: 'Strict' as const, secure };
  }

  async session(c: Context) {
    this.assertNotLimited(c);
    if (c.req.header('authorization') !== undefined)
      throw new PanoptesError('invalid_input', 'This endpoint requires a browser session.');
    const cookie = getCookie(c, cookieName);
    if (!cookie) throw new PanoptesError('unauthenticated', 'Please sign in.');
    if (!['HEAD', 'GET'].includes(c.req.method)) this.assertBrowserWrite(c);
    const hasGateway = this.hasAccessGateway();
    const current = await accountFor(
      this.options.db,
      this.options.now(),
      cookie,
      hasGateway ? this.identity(c) : undefined
    );
    if (current) return current;
    // A delayed refusal must not clear a newer session opened by a sibling tab.
    // Only the serialized shared exchange and sign-out can change that cookie.
    if (!hasGateway) deleteCookie(c, cookieName, this.cookieOptions(c));
    return this.denied(c, 'session');
  }

  async actor(c: Context, serviceOnly = false): Promise<Actor> {
    this.assertNotLimited(c);
    const auth = c.req.header('authorization');
    if (auth === undefined) {
      if (serviceOnly)
        throw new PanoptesError('unauthenticated', 'A service identity is required.');
      return (await this.session(c)).actor;
    }
    if (getCookie(c, cookieName) !== undefined)
      throw new PanoptesError('invalid_input', 'Use one authentication method.');
    const value = /^Bearer +([^\s]+)$/i.exec(auth)?.[1];
    if (!value) return this.denied(c, 'token');
    try {
      return await authenticateToken(this.options.db, value, this.options.now());
    } catch (error) {
      if (error instanceof PanoptesError && error.code === 'unauthenticated')
        return this.denied(c, 'token');
      throw error;
    }
  }
}
