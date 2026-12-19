// The `hosts.resolve` job: each discovered hostname is resolved once, with DNS alone (A and AAAA
// through the resolver; PANOPTES_SCANNER_DNS_SERVERS names the servers when set), and the answer
// kept: resolves (with its addresses), no address, no such name, or not run with a class when DNS
// did not answer (asked again a day later). No HTTP or TLS request ever goes to a discovered name;
// this module has no client for either, and a test pins that.
//
// A name that resolves, is on no watch list and is not dismissed is a posture finding (low) on
// `domain:<name>`; it is closed by exact fingerprint when the name is added to the watch list or
// dismissed. Off by default unless PANOPTES_SCANNER_HOSTS_ENABLED=true.

import { promises as dnsPromises } from 'node:dns';
import { HOST_NOT_WATCHED_RULE, fileFinding } from '@panoptes/capabilities';
import { fingerprint } from '@panoptes/core';
import { closeFinding, cutText } from '../close.js';
import type { JobHandler } from '../loop.js';

export { HOST_NOT_WATCHED_RULE };

export interface HostResolver {
  resolve4: (name: string) => Promise<string[]>;
  resolve6: (name: string) => Promise<string[]>;
}

/** The most names one run resolves; the rest wait for the next run. */
export const RESOLVE_MAX = 200;
export const RESOLVE_TIMEOUT_MS = 5_000;
/** A name DNS did not answer for is asked again after this long. */
export const RETRY_AFTER_MS = 24 * 3_600_000;

/** The system's resolver, or one asking `servers`, each question tried once within `timeoutMs`. */
export function dnsResolver(
  servers: readonly string[],
  timeoutMs = RESOLVE_TIMEOUT_MS
): HostResolver {
  const resolver = new dnsPromises.Resolver({ timeout: timeoutMs, tries: 1 });
  if (servers.length > 0) resolver.setServers([...servers]);
  return {
    resolve4: (name) => resolver.resolve4(name),
    resolve6: (name) => resolver.resolve6(name),
  };
}

/** The DNS servers PANOPTES_SCANNER_DNS_SERVERS names (comma separated), none meaning the system's. */
export function readDnsServers(env: Readonly<Record<string, string | undefined>>): string[] {
  return (env.PANOPTES_SCANNER_DNS_SERVERS ?? '')
    .split(',')
    .map((one) => one.trim())
    .filter((one) => one !== '');
}

type Answer = { addresses: string[] } | { error: 'nxdomain' | 'no_address' | 'unreachable' };

async function ask(question: (name: string) => Promise<string[]>, name: string): Promise<Answer> {
  try {
    return { addresses: await question(name) };
  } catch (error) {
    const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : null;
    if (code === 'ENOTFOUND') return { error: 'nxdomain' };
    if (code === 'ENODATA') return { error: 'no_address' };
    return { error: 'unreachable' };
  }
}

export interface ResolveConfig {
  on: boolean;
  resolver: HostResolver;
  now?: () => Date;
}

export function hostsResolve(config: ResolveConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (_job, ctx) => {
    const at = now();
    const counts: Record<string, number> = {
      resolved: 0,
      resolves: 0,
      no_address: 0,
      nxdomain: 0,
      not_run: 0,
      findings_open: 0,
      findings_closed: 0,
    };
    if (!config.on) counts.off = 1;
    else {
      // New names, and names DNS did not answer for a day ago or more (an outage hides none).
      const retryBefore = new Date(at.getTime() - RETRY_AFTER_MS);
      const pending = await ctx.db<{ name: string }[]>`
        select name from discovered_hosts
        where resolved_at is null or (resolution = 'not_run' and resolved_at <= ${retryBefore})
        order by resolved_at nulls first, first_seen_at, name limit ${RESOLVE_MAX}`;
      for (const { name } of pending) {
        if (ctx.signal.aborted) throw new Error('the resolution was stopped');
        const [v4, v6] = await Promise.all([
          ask(config.resolver.resolve4, name),
          ask(config.resolver.resolve6, name),
        ]);
        const addresses = [
          ...('addresses' in v4 ? v4.addresses : []),
          ...('addresses' in v6 ? v6.addresses : []),
        ].slice(0, 20);
        const errors = [v4, v6].flatMap((one) => ('error' in one ? [one.error] : []));
        const resolution =
          addresses.length > 0
            ? 'resolves'
            : errors.includes('unreachable')
              ? 'not_run'
              : errors.length === 2 && errors.every((one) => one === 'nxdomain')
                ? 'nxdomain'
                : 'no_address';
        await ctx.db`
          update discovered_hosts
          set resolved_at = ${at}, resolution = ${resolution},
              not_run_class = ${resolution === 'not_run' ? 'unreachable' : null},
              addresses = ${addresses}::text[]
          where name = ${name}`;
        counts.resolved = (counts.resolved ?? 0) + 1;
        counts[resolution] = (counts[resolution] ?? 0) + 1;
        await ctx.heartbeat();
      }
    }

    // The findings, from what is stored.
    const hosts = await ctx.db<
      {
        name: string;
        parent: string;
        resolution: string | null;
        addresses: string[];
        dismissed: boolean;
        watched: boolean;
      }[]
    >`
      select h.name, h.parent, h.resolution, h.addresses, h.dismissed_at is not null as dismissed,
             exists (select 1 from domains d where d.name = h.name) as watched
      from discovered_hosts h order by h.name`;
    await ctx.db.begin(async (tx) => {
      for (const host of hosts) {
        const key = `domain:${host.name}`;
        if (host.resolution === 'resolves' && !host.watched && !host.dismissed) {
          await tx`
            insert into assets as a (kind, key, name, first_seen_at, last_seen_at)
            values ('domain', ${key}, ${host.name}, ${at}, ${at})
            on conflict (key) do update set last_seen_at = excluded.last_seen_at, retired_at = null`;
          await fileFinding(
            tx,
            at,
            {
              source: 'posture',
              rule_id: HOST_NOT_WATCHED_RULE,
              asset_key: key,
              anchor: host.name,
              title: cutText(`${host.name} resolves and is on no watch list`, 500),
              severity: 'low',
              description:
                `A watched repository names ${host.name}, under the watched domain ${host.parent}, ` +
                'and it resolves, but it is not on the watch list, so its website is not checked.',
              remediation:
                'Add it with domains.add to check its website, or dismiss it with hosts.dismiss ' +
                'and the reason it stays off the list.',
              evidence: {
                name: host.name,
                parent: host.parent,
                addresses: host.addresses.join(', '),
              },
            },
            true
          );
          counts.findings_open = (counts.findings_open ?? 0) + 1;
          continue;
        }
        const ownKey = fingerprint({
          source: 'posture',
          ruleId: HOST_NOT_WATCHED_RULE,
          assetKey: key,
          anchor: host.name,
        });
        const open = await tx<{ id: string }[]>`
          select id from findings
          where fingerprint = ${ownKey} and status in ('open', 'awaiting_promotion')`;
        const why = host.watched
          ? 'it is on the watch list'
          : host.dismissed
            ? 'it was dismissed'
            : 'it no longer resolves';
        for (const finding of open) {
          if (await closeFinding(tx, finding.id, at, `Closed by the platform: ${why}.`))
            counts.findings_closed = (counts.findings_closed ?? 0) + 1;
        }
      }
    });
    return counts;
  };
}
