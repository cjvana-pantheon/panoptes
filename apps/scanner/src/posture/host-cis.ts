// Authorized Read-Only Host CIS Posture Scanner (`posture.host_cis`).
// OFF by default (`PANOPTES_SCANNER_HOST_CIS_ENABLED=true`). Evaluates structured read-only host
// posture snapshots (sshd hardening & PQC KEX, Docker daemon CIS hardening, host firewall,
// unattended security updates, exposed listening ports, OS/kernel EOL and sysctls) without ever
// mutating host configuration.

import { isIPv4, isIPv6 } from 'node:net';
import { HOST_CIS_SCAN, fileFinding } from '@panoptes/capabilities';
import type { PostureCheckStatus, Severity } from '@panoptes/core';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import { recordScanEngineRun, safeEngineErrorReason } from '../engine-health.js';
import type { JobHandler } from '../loop.js';
import { hostMatchesAllowlist } from '../parity/net.js';
import { readPayload } from '../payload.js';

export const SENSITIVE_HOST_PORTS = new Set([2375, 3306, 5432, 6379, 9200, 11211, 27017]);

const PQC_SSH_KEX_PATTERNS = [/mlkem768x25519/i, /sntrup761x25519/i];
const WEAK_SSH_KEX_PATTERNS = [
  /diffie-hellman-group1-sha1/i,
  /diffie-hellman-group14-sha1/i,
  /sha1/i,
];

export const hostCisSnapshotSchema = z.object({
  hostname: z.string().min(1).max(255),
  os_name: z.string().max(120).optional(),
  os_eol: z.boolean().optional(),
  kernel_version: z.string().max(120).optional(),
  sshd: z
    .object({
      permit_root_login: z.string().optional(),
      password_authentication: z.boolean().optional(),
      kex_algorithms: z.array(z.string()).optional(),
    })
    .optional(),
  docker: z
    .object({
      installed: z.boolean().optional(),
      rootless: z.boolean().optional(),
      userns_remap: z.boolean().optional(),
      socket_mode: z.string().optional(),
      icc: z.boolean().optional(),
      no_new_privileges: z.boolean().optional(),
      live_restore: z.boolean().optional(),
    })
    .optional(),
  firewall: z
    .object({
      enabled: z.boolean(),
      default_inbound_policy: z.string().optional(),
    })
    .optional(),
  updates: z
    .object({
      unattended_enabled: z.boolean(),
      pending_security_updates: z.number().int().min(0).default(0),
    })
    .optional(),
  listening_ports: z
    .array(
      z.object({
        address: z.string(),
        port: z.number().int().min(1).max(65535),
        process: z.string().optional(),
      })
    )
    .optional(),
  sysctl: z
    .object({
      randomize_va_space: z.number().int().optional(),
      rp_filter: z.number().int().optional(),
      ip_forward: z.number().int().optional(),
      is_router: z.boolean().optional(),
      accept_redirects: z.number().int().optional(),
    })
    .optional(),
  sensitive_paths: z
    .array(
      z.object({
        path: z.string().min(1).max(300),
        kind: z.enum(['private_key', 'backup_dir', 'secret_file']),
        mode: z.string().min(3).max(6),
        encrypted: z.boolean().optional(),
      })
    )
    .optional(),
});
export type HostCisSnapshot = z.output<typeof hostCisSnapshotSchema>;

export interface HostCisCheckOutcome {
  checkId: string;
  ruleId: string;
  title: string;
  severity: Severity;
  status: PostureCheckStatus;
  resourceKind: 'host_os' | 'docker_daemon';
  description: string;
  remediation: string;
  evidence: Record<string, string | number | boolean | null>;
}

const OCTAL_MODE_RE = /^0?[0-7]{3,4}$/;

function parseOctalMode(raw: string): number | null {
  const trimmed = raw.trim();
  if (!OCTAL_MODE_RE.test(trimmed)) return null;
  const parsed = Number.parseInt(trimmed, 8);
  return Number.isFinite(parsed) ? parsed : null;
}

function expandIpv6Groups(addr: string): number[] | null {
  let normalized = addr;
  const lastColon = normalized.lastIndexOf(':');
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes('.')) {
    const v4 = normalized.slice(lastColon + 1);
    if (!isIPv4(v4)) return null;
    const octets = v4.split('.').map((part) => Number.parseInt(part, 10));
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return null;
    }
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = normalized.split('::');
  if (halves.length > 2) return null;
  const parseSide = (side: string): number[] | null => {
    if (side === '') return [];
    const parts = side.split(':');
    const out: number[] = [];
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/i.test(part)) return null;
      out.push(Number.parseInt(part, 16));
    }
    return out;
  };
  const left = parseSide(halves[0]!);
  if (left === null) return null;
  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parseSide(halves[1]!);
  if (right === null) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

/** Returns true strictly for loopback bind addresses; fails closed for wildcards, NIC IPs, and invalid strings. */
export function isLoopbackBindAddress(raw: string): boolean {
  let addr = raw.trim().toLowerCase();
  if (addr === '') return false;
  if (addr.startsWith('[') && addr.endsWith(']')) {
    addr = addr.slice(1, -1);
  }
  if (addr === 'localhost') return true;
  if (isIPv4(addr)) return addr.startsWith('127.');
  if (addr.includes(':')) {
    const zoneIdx = addr.indexOf('%');
    if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);
    if (!isIPv6(addr)) return false;
    const groups = expandIpv6Groups(addr);
    if (groups === null) return false;
    // ::1
    if (
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0 &&
      groups[6] === 0 &&
      groups[7] === 1
    ) {
      return true;
    }
    // ::ffff:127.0.0.0/104 (IPv4-mapped IPv6 loopback)
    if (
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0xffff &&
      ((groups[6]! >> 8) & 0xff) === 127
    ) {
      return true;
    }
    return false;
  }
  return false;
}

/** Deterministically evaluates one read-only host CIS posture snapshot. */
export function evaluateHostCisSnapshot(snapshot: HostCisSnapshot): HostCisCheckOutcome[] {
  const outcomes: HostCisCheckOutcome[] = [];
  const host = snapshot.hostname;

  if (snapshot.sshd !== undefined) {
    if (snapshot.sshd.permit_root_login !== undefined) {
      const val = snapshot.sshd.permit_root_login.trim().toLowerCase();
      const pass = val === 'no';
      outcomes.push({
        checkId: 'host_cis_sshd_root_login',
        ruleId: 'host_cis:sshd_root_login',
        title: `SSH daemon on ${host} disables root login`,
        severity: 'critical',
        status: pass ? 'pass' : 'fail',
        resourceKind: 'host_os',
        description: pass
          ? 'PermitRootLogin is set to no.'
          : `sshd PermitRootLogin is "${snapshot.sshd.permit_root_login}" on ${host}.`,
        remediation: 'Set PermitRootLogin no in /etc/ssh/sshd_config and reload sshd.',
        evidence: { hostname: host, permit_root_login: val },
      });
    }

    if (snapshot.sshd.password_authentication !== undefined) {
      const pass = snapshot.sshd.password_authentication === false;
      outcomes.push({
        checkId: 'host_cis_sshd_password_auth',
        ruleId: 'host_cis:sshd_password_auth',
        title: `SSH daemon on ${host} disables password authentication`,
        severity: 'high',
        status: pass ? 'pass' : 'fail',
        resourceKind: 'host_os',
        description: pass
          ? 'PasswordAuthentication is disabled.'
          : `sshd PasswordAuthentication is enabled on ${host}.`,
        remediation:
          'Set PasswordAuthentication no and require SSH key/certificate authentication.',
        evidence: {
          hostname: host,
          password_authentication: snapshot.sshd.password_authentication,
        },
      });
    }

    if (snapshot.sshd.kex_algorithms !== undefined && snapshot.sshd.kex_algorithms.length > 0) {
      const kex = snapshot.sshd.kex_algorithms;
      const hasPqc = kex.some((alg) => PQC_SSH_KEX_PATTERNS.some((re) => re.test(alg)));
      const hasWeak = kex.some((alg) => WEAK_SSH_KEX_PATTERNS.some((re) => re.test(alg)));
      outcomes.push({
        checkId: 'host_cis_sshd_pqc_kex',
        ruleId: 'host_cis:sshd_pqc_kex',
        title: `SSH daemon on ${host} enables hybrid PQC key exchange and disables SHA-1 KEX`,
        severity: hasWeak ? 'high' : 'medium',
        status: hasPqc && !hasWeak ? 'pass' : 'fail',
        resourceKind: 'host_os',
        description:
          hasPqc && !hasWeak
            ? 'sshd advertises modern post-quantum hybrid KEX without weak SHA-1 algorithms.'
            : `sshd KexAlgorithms on ${host} ${hasWeak ? 'includes weak SHA-1 KEX' : 'lacks hybrid PQC KEX (mlkem768x25519 / sntrup761x25519)'}.`,
        remediation:
          'Configure KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256 in sshd_config.',
        evidence: { hostname: host, has_pqc_kex: hasPqc, has_weak_kex: hasWeak },
      });
    }
  }

  if (snapshot.docker !== undefined && snapshot.docker.installed !== false) {
    const isolated = snapshot.docker.rootless === true || snapshot.docker.userns_remap === true;
    outcomes.push({
      checkId: 'host_cis_docker_rootless_userns',
      ruleId: 'host_cis:docker_rootless_userns',
      title: `Docker daemon on ${host} enables rootless mode or userns-remap`,
      severity: 'high',
      status: isolated ? 'pass' : 'fail',
      resourceKind: 'docker_daemon',
      description: isolated
        ? 'Docker daemon isolates container UIDs via rootless mode or userns-remap.'
        : `Docker daemon on ${host} runs without rootless mode or userns-remap.`,
      remediation:
        'Enable rootless Docker or configure "userns-remap": "default" in /etc/docker/daemon.json.',
      evidence: {
        hostname: host,
        rootless: snapshot.docker.rootless === true,
        userns_remap: snapshot.docker.userns_remap === true,
      },
    });

    if (snapshot.docker.socket_mode !== undefined) {
      const parsedMode = parseOctalMode(snapshot.docker.socket_mode);
      const safe = parsedMode !== null && (parsedMode & 0o007) === 0;
      outcomes.push({
        checkId: 'host_cis_docker_socket_perms',
        ruleId: 'host_cis:docker_socket_perms',
        title: `Docker socket permissions on ${host} deny world access`,
        severity: 'critical',
        status: safe ? 'pass' : 'fail',
        resourceKind: 'docker_daemon',
        description: safe
          ? `/var/run/docker.sock mode (${snapshot.docker.socket_mode}) denies world access.`
          : parsedMode === null
            ? `/var/run/docker.sock on ${host} reported invalid octal mode ${snapshot.docker.socket_mode}.`
            : `/var/run/docker.sock on ${host} has overly permissive mode ${snapshot.docker.socket_mode}.`,
        remediation: 'Set /var/run/docker.sock ownership to root:docker and mode 0660.',
        evidence: { hostname: host, socket_mode: snapshot.docker.socket_mode },
      });
    }

    const daemonHardened =
      snapshot.docker.icc === false &&
      snapshot.docker.no_new_privileges === true &&
      snapshot.docker.live_restore === true;
    outcomes.push({
      checkId: 'host_cis_docker_daemon_hardening',
      ruleId: 'host_cis:docker_daemon_hardening',
      title: `Docker daemon on ${host} enforces icc=false, no-new-privileges, and live-restore`,
      severity: 'medium',
      status: daemonHardened ? 'pass' : 'fail',
      resourceKind: 'docker_daemon',
      description: daemonHardened
        ? 'Docker daemon CIS hardening flags are enabled.'
        : `Docker daemon on ${host} is missing one or more CIS flags (icc=false, no-new-privileges=true, live-restore=true).`,
      remediation:
        'Set "icc": false, "no-new-privileges": true, and "live-restore": true in /etc/docker/daemon.json.',
      evidence: {
        hostname: host,
        icc: snapshot.docker.icc ?? null,
        no_new_privileges: snapshot.docker.no_new_privileges ?? null,
        live_restore: snapshot.docker.live_restore ?? null,
      },
    });
  }

  if (snapshot.firewall !== undefined) {
    const rawPolicy = snapshot.firewall.default_inbound_policy?.trim().toLowerCase();
    const policy = rawPolicy !== undefined && rawPolicy !== '' ? rawPolicy : 'unknown';
    const pass =
      snapshot.firewall.enabled && (policy === 'deny' || policy === 'drop' || policy === 'reject');
    outcomes.push({
      checkId: 'host_cis_firewall_enabled',
      ruleId: 'host_cis:firewall_enabled',
      title: `Host firewall on ${host} active with default-deny inbound`,
      severity: 'high',
      status: pass ? 'pass' : 'fail',
      resourceKind: 'host_os',
      description: pass
        ? 'Host firewall is enabled with default-deny inbound policy.'
        : `Host firewall on ${host} is disabled or lacks an explicit default-deny inbound policy (${policy}).`,
      remediation: 'Enable ufw/nftables/firewalld with a default-deny inbound policy.',
      evidence: {
        hostname: host,
        enabled: snapshot.firewall.enabled,
        default_inbound_policy: policy,
      },
    });
  }

  if (snapshot.updates !== undefined) {
    const pass =
      snapshot.updates.unattended_enabled && snapshot.updates.pending_security_updates === 0;
    outcomes.push({
      checkId: 'host_cis_unattended_updates',
      ruleId: 'host_cis:unattended_updates',
      title: `Unattended security updates enabled and current on ${host}`,
      severity: snapshot.updates.pending_security_updates > 0 ? 'medium' : 'low',
      status: pass ? 'pass' : 'fail',
      resourceKind: 'host_os',
      description: pass
        ? 'Unattended security updates are active with zero pending security patches.'
        : `Host ${host} has unattended_enabled=${String(snapshot.updates.unattended_enabled)} and ${snapshot.updates.pending_security_updates} pending security updates.`,
      remediation: 'Enable unattended-upgrades and apply pending security patches.',
      evidence: {
        hostname: host,
        unattended_enabled: snapshot.updates.unattended_enabled,
        pending_security_updates: snapshot.updates.pending_security_updates,
      },
    });
  }

  if (snapshot.listening_ports !== undefined) {
    const exposed = snapshot.listening_ports
      .filter(
        (entry) => SENSITIVE_HOST_PORTS.has(entry.port) && !isLoopbackBindAddress(entry.address)
      )
      .map((entry) => entry.port);
    const uniqueExposed = [...new Set(exposed)].sort((a, b) => a - b);
    outcomes.push({
      checkId: 'host_cis_exposed_ports',
      ruleId: 'host_cis:exposed_ports',
      title: `Host ${host} binds sensitive services to loopback only`,
      severity: uniqueExposed.includes(2375) ? 'critical' : 'high',
      status: uniqueExposed.length === 0 ? 'pass' : 'fail',
      resourceKind: 'host_os',
      description:
        uniqueExposed.length === 0
          ? 'No sensitive database or Docker TCP ports are bound to non-loopback interfaces.'
          : `Host ${host} exposes sensitive ports (${uniqueExposed.join(', ')}) on non-loopback interfaces.`,
      remediation:
        'Bind databases, caches, and Docker APIs strictly to 127.0.0.1 or a private Unix socket.',
      evidence: { hostname: host, exposed_ports: uniqueExposed.join(',') },
    });
  }

  if (
    snapshot.os_eol !== undefined ||
    snapshot.sysctl?.randomize_va_space !== undefined ||
    snapshot.sysctl?.rp_filter !== undefined
  ) {
    const eol = snapshot.os_eol === true;
    const aslrOk =
      snapshot.sysctl?.randomize_va_space === undefined || snapshot.sysctl.randomize_va_space === 2;
    const rpOk = snapshot.sysctl?.rp_filter === undefined || snapshot.sysctl.rp_filter >= 1;
    const pass = !eol && aslrOk && rpOk;
    outcomes.push({
      checkId: 'host_cis_os_kernel_hardening',
      ruleId: 'host_cis:os_kernel_hardening',
      title: `Host ${host} runs supported OS with kernel ASLR and rp_filter enabled`,
      severity: eol ? 'critical' : 'medium',
      status: pass ? 'pass' : 'fail',
      resourceKind: 'host_os',
      description: pass
        ? 'Host OS is within support lifecycle with hardened kernel sysctls.'
        : `Host ${host} failed OS/kernel hardening (os_eol=${String(eol)}, aslr_ok=${String(aslrOk)}, rp_filter_ok=${String(rpOk)}).`,
      remediation:
        'Upgrade end-of-life operating systems and set kernel.randomize_va_space=2 and net.ipv4.conf.all.rp_filter=1.',
      evidence: {
        hostname: host,
        os_name: snapshot.os_name ?? null,
        os_eol: eol,
        kernel_version: snapshot.kernel_version ?? null,
        randomize_va_space: snapshot.sysctl?.randomize_va_space ?? null,
        rp_filter: snapshot.sysctl?.rp_filter ?? null,
      },
    });
  }

  if (
    snapshot.sysctl?.ip_forward !== undefined ||
    snapshot.sysctl?.accept_redirects !== undefined
  ) {
    const isRouter = snapshot.sysctl.is_router === true;
    const ipForwardOk =
      snapshot.sysctl.ip_forward === undefined || snapshot.sysctl.ip_forward === 0 || isRouter;
    const acceptRedirectsOk =
      snapshot.sysctl.accept_redirects === undefined || snapshot.sysctl.accept_redirects === 0;
    const pass = ipForwardOk && acceptRedirectsOk;
    outcomes.push({
      checkId: 'host_cis_sysctl_network_hardening',
      ruleId: 'host_cis:sysctl_network_hardening',
      title: `Host ${host} disables IPv4 forwarding and ICMP redirects (CIS Linux 3.1/3.2)`,
      severity: 'medium',
      status: pass ? 'pass' : 'fail',
      resourceKind: 'host_os',
      description: pass
        ? 'Linux network sysctls disable unauthorized IP forwarding and ICMP redirect acceptance.'
        : `Host ${host} failed network sysctl hardening (ip_forward=${String(snapshot.sysctl.ip_forward ?? 'unset')}, is_router=${String(isRouter)}, accept_redirects=${String(snapshot.sysctl.accept_redirects ?? 'unset')}).`,
      remediation:
        'Set net.ipv4.ip_forward=0 (unless host is an authorized router) and net.ipv4.conf.all.accept_redirects=0 in /etc/sysctl.d/99-hardening.conf.',
      evidence: {
        hostname: host,
        ip_forward: snapshot.sysctl.ip_forward ?? null,
        is_router: isRouter,
        accept_redirects: snapshot.sysctl.accept_redirects ?? null,
      },
    });
  }

  if (snapshot.sensitive_paths !== undefined && snapshot.sensitive_paths.length > 0) {
    const violations: string[] = [];
    let hasPrivateKeyRisk = false;
    for (const entry of snapshot.sensitive_paths) {
      const mode = parseOctalMode(entry.mode);
      const reasons: string[] = [];
      if (mode === null) {
        reasons.push(`invalid mode ${entry.mode}`);
      } else {
        if ((mode & 0o007) !== 0) {
          reasons.push(`world-accessible mode ${entry.mode}`);
        } else if (
          (entry.kind === 'private_key' || entry.kind === 'secret_file') &&
          (mode & 0o077) !== 0
        ) {
          reasons.push(`group-accessible mode ${entry.mode}`);
        }
      }
      if (entry.encrypted === false) {
        reasons.push('unencrypted');
      }
      if (reasons.length > 0) {
        if (entry.kind === 'private_key') hasPrivateKeyRisk = true;
        violations.push(`${entry.path} (${reasons.join(', ')})`);
      }
    }
    const pass = violations.length === 0;
    outcomes.push({
      checkId: 'host_cis_sensitive_file_perms',
      ruleId: 'host_cis:sensitive_file_perms',
      title: `Host ${host} restricts private key and backup permissions and encryption`,
      severity: hasPrivateKeyRisk ? 'critical' : 'high',
      status: pass ? 'pass' : 'fail',
      resourceKind: 'host_os',
      description: pass
        ? 'All inspected private keys, secret files, and backup directories enforce strict permissions and encryption.'
        : `Host ${host} has overly permissive or unencrypted sensitive paths: ${cutText(violations.join('; '), 400)}.`,
      remediation:
        'Set private keys and secret files to mode 0600 (root:root), restrict backup directories to 0700/0750 with no world bits, and encrypt backup storage at rest.',
      evidence: {
        hostname: host,
        checked_paths: snapshot.sensitive_paths.length,
        violation_count: violations.length,
        violations: cutText(violations.join('; '), 400),
      },
    });
  }

  return outcomes;
}

const payloadSchema = z.object({
  cloud_account_id: z.guid().optional(),
});

export interface HostCisConfig {
  enabled: boolean;
  allowlist: readonly string[];
  collectSnapshot?: (
    account: { id: string; accountKey: string; scopeConfig: Record<string, unknown> },
    signal: AbortSignal
  ) => Promise<HostCisSnapshot | null>;
  now?: () => Date;
}

/** `posture.host_cis` job handler: read-only authorized host CIS posture evaluation. */
export function hostCisScan(config: HostCisConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    const startedAt = now();
    if (!config.enabled) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: HOST_CIS_SCAN,
        repoId: null,
        repoName: null,
        branch: null,
        engine: 'host_posture',
        outcome: 'not_run',
        findingsCount: 0,
        failureReason: 'disabled',
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      });
      return { not_run: 1, checks_passed: 0, checks_failed: 0, findings_created: 0 };
    }
    const payload = readPayload(job.payload.text, payloadSchema);
    const accounts = await ctx.db<
      {
        id: string;
        account_key: string;
        display_name: string;
        scope_config: Record<string, unknown>;
      }[]
    >`
      select id, account_key, display_name, scope_config
      from cloud_accounts
      where enabled = true and provider = 'ssh_host'
        ${payload.cloud_account_id === undefined ? ctx.db`` : ctx.db`and id = ${payload.cloud_account_id}`}
      order by account_key`;

    const at = now();
    let checksPassed = 0;
    let checksFailed = 0;
    let findingsCreated = 0;
    let findingsClosed = 0;
    let skipped = 0;
    const targetLabel = accounts.length === 1 ? (accounts[0]?.account_key ?? null) : null;

    try {
      for (const account of accounts) {
        let snapshot: HostCisSnapshot | null = null;
        if (config.collectSnapshot !== undefined) {
          const targetHost =
            typeof account.scope_config.hostname === 'string'
              ? account.scope_config.hostname
              : account.account_key;
          if (
            config.allowlist.length === 0 ||
            !hostMatchesAllowlist(targetHost, config.allowlist)
          ) {
            skipped += 1;
            continue;
          }
          snapshot = await config.collectSnapshot(
            { id: account.id, accountKey: account.account_key, scopeConfig: account.scope_config },
            ctx.signal
          );
        } else if (account.scope_config.snapshot !== undefined) {
          const parsed = hostCisSnapshotSchema.safeParse(account.scope_config.snapshot);
          if (parsed.success) {
            const scopeHost =
              typeof account.scope_config.hostname === 'string'
                ? account.scope_config.hostname
                : parsed.data.hostname;
            if (
              config.allowlist.length === 0 ||
              !hostMatchesAllowlist(parsed.data.hostname, config.allowlist) ||
              !hostMatchesAllowlist(scopeHost, config.allowlist)
            ) {
              skipped += 1;
              continue;
            }
            snapshot = parsed.data;
          }
        }
        if (snapshot === null) {
          skipped += 1;
          continue;
        }

        const outcomes = evaluateHostCisSnapshot(snapshot);
        const assetKey = `host:${account.account_key}`;

        await ctx.db.begin(async (tx) => {
          await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:posture.host_cis:${account.id}`}::text, 0))`;
          const [hostAsset] = await tx<{ id: string }[]>`
          insert into assets as a (kind, key, name, first_seen_at, last_seen_at)
          values ('host', ${assetKey}, ${cutText(account.display_name, 200)}, ${at}, ${at})
          on conflict (key) do update set last_seen_at = excluded.last_seen_at, retired_at = null
          returning id`;

          const resourceByKind = new Map<'host_os' | 'docker_daemon', string>();
          const reported = new Set<string>();

          for (const outcome of outcomes) {
            let resourceId = resourceByKind.get(outcome.resourceKind);
            if (resourceId === undefined) {
              const uid = `${snapshot.hostname}:${outcome.resourceKind}`;
              const [resRow] = await tx<{ id: string }[]>`
              insert into cloud_resources
                (cloud_account_id, asset_id, provider, resource_kind, resource_uid, name,
                 exposure, posture_attrs, first_seen_at, last_seen_at)
              values
                (${account.id}, ${hostAsset?.id ?? null}, 'ssh_host', ${outcome.resourceKind},
                 ${cutText(uid, 400)}, ${cutText(snapshot.hostname, 300)}, 'private',
                 ${tx.json({ os_name: snapshot.os_name ?? null, kernel_version: snapshot.kernel_version ?? null })},
                 ${at}, ${at})
              on conflict (cloud_account_id, resource_kind, resource_uid) do update set
                posture_attrs = excluded.posture_attrs,
                last_seen_at = excluded.last_seen_at
              returning id`;
              resourceId = resRow?.id;
              if (resourceId !== undefined) resourceByKind.set(outcome.resourceKind, resourceId);
            }

            let findingId: string | null = null;
            if (outcome.status === 'fail') {
              checksFailed += 1;
              const filed = await fileFinding(
                tx,
                at,
                {
                  source: 'cloud_posture',
                  rule_id: outcome.ruleId,
                  asset_key: assetKey,
                  title: cutText(outcome.title, 500),
                  severity: outcome.severity,
                  anchor: cutText(`${account.account_key}#${outcome.checkId}`, 2_000),
                  location: { host: cutText(snapshot.hostname, 255) },
                  evidence: outcome.evidence,
                  description: cutText(outcome.description, 10_000),
                  remediation: cutText(outcome.remediation, 10_000),
                },
                true
              );
              findingId = filed.filed.id;
              reported.add(findingId);
              if (filed.filed.created) findingsCreated += 1;
            } else if (outcome.status === 'pass') {
              checksPassed += 1;
            }

            await tx`
            insert into posture_checks
              (cloud_account_id, cloud_resource_id, engine, check_id, title, severity, status,
               finding_id, evidence, checked_at)
            values
              (${account.id}, ${resourceId ?? null}, 'host_cis', ${outcome.checkId},
               ${cutText(outcome.title, 300)}, ${outcome.severity}, ${outcome.status},
               ${findingId}, ${tx.json(outcome.evidence)}, ${at})`;
          }

          const open = await tx<{ id: string }[]>`
          select f.id from findings f join assets a on a.id = f.asset_id
          where a.key = ${assetKey} and f.source = 'cloud_posture'
            and f.rule_id like 'host_cis:%'
            and f.status in ('open', 'awaiting_promotion')`;
          for (const row of open) {
            if (reported.has(row.id)) continue;
            if (
              await closeFinding(
                tx,
                row.id,
                at,
                'Closed as fixed by the scanner: host CIS posture check now passes.'
              )
            ) {
              findingsClosed += 1;
            }
          }

          await tx`
          update cloud_accounts
          set last_scanned_at = ${at}, last_status = 'ok', updated_at = ${at}
          where id = ${account.id}`;
        });
        await ctx.heartbeat();
      }

      const outcome =
        accounts.length === 0 || skipped === accounts.length
          ? 'not_run'
          : skipped > 0
            ? 'partial'
            : 'ok';
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: HOST_CIS_SCAN,
        repoId: null,
        repoName: targetLabel,
        branch: null,
        engine: 'host_posture',
        outcome,
        findingsCount: checksFailed,
        failureReason:
          outcome === 'not_run'
            ? accounts.length === 0
              ? 'no_targets'
              : 'host_posture_skipped'
            : outcome === 'partial'
              ? 'host_posture_partial_hosts'
              : null,
        partialCoverage: outcome === 'partial',
        startedAt,
        finishedAt: now(),
      });

      return {
        accounts: accounts.length,
        skipped,
        checks_passed: checksPassed,
        checks_failed: checksFailed,
        findings_created: findingsCreated,
        findings_closed: findingsClosed,
        partial_coverage: outcome === 'partial',
        failed_engines: [],
        engine_outcomes: { host_posture: outcome },
      };
    } catch (error) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: HOST_CIS_SCAN,
        repoId: null,
        repoName: targetLabel,
        branch: null,
        engine: 'host_posture',
        outcome: 'failed',
        findingsCount: 0,
        failureReason: safeEngineErrorReason(error, 'host_posture_failed'),
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      }).catch(() => undefined);
      throw error;
    }
  };
}
