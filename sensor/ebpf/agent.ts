// SPDX-License-Identifier: MIT
// Panoptes userspace Linux eBPF / Tetragon / Falco / auditd / /proc EDR collector.
// Zero runtime npm dependencies: uses Node.js 24 built-ins and erasable TypeScript syntax.

import { spawn, type ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import { lookup as dnsLookup } from 'node:dns/promises';
import {
  closeSync,
  constants,
  createReadStream,
  fstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  readSync,
  realpathSync,
  statSync,
  writeFileSync,
  type ReadStream,
} from 'node:fs';
import { request as httpRequest, type IncomingMessage } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { isIP, createConnection, type LookupFunction, type Socket } from 'node:net';
import { arch as osArch, hostname as osHostname, release as osRelease } from 'node:os';
import { join, posix } from 'node:path';
import { createInterface, type Interface as ReadlineInterface } from 'node:readline';
import type { Readable } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { gzip as gzipCallback } from 'node:zlib';

const gzipAsync = promisify(gzipCallback);

// Without O_NONBLOCK, opening a named pipe waits until something writes to it.
const OPEN_READ = constants.O_RDONLY | constants.O_NONBLOCK;

export const SENSOR_VERSION = '1.5.0';

export const EDR_PRODUCERS = ['panoptes_ebpf', 'tetragon', 'falco', 'auditd', 'osquery'] as const;
export type EdrProducer = (typeof EDR_PRODUCERS)[number];

export const EDR_EVENT_KINDS = [
  'process_exec',
  'file_access',
  'network_connect',
  'ptrace',
  'namespace_escape',
  'mount_op',
  'memfd_exec',
  'kernel_module',
  'privilege_change',
  'container_drift',
  'bpf_load',
  'io_uring_setup',
  'userfaultfd',
] as const;
export type EdrEventKind = (typeof EDR_EVENT_KINDS)[number];

export const COLLECTOR_MODES = ['ebpf', 'tetragon', 'falco', 'auditd', 'proc', 'auto'] as const;
export type CollectorMode = (typeof COLLECTOR_MODES)[number];

export const DEFAULT_DEDUP_WINDOW_MS = 2000;
export const DEFAULT_DEDUP_MAX_ENTRIES = 8192;
export const DEFAULT_AUDITD_MAX_PENDING = 1024;
export const DEFAULT_AUDITD_TTL_MS = 2000;
export const DEFAULT_FILE_POLL_INTERVAL_MS = 250;
export const DEFAULT_CGROUP_CACHE_MAX_ENTRIES = 4096;

export const DEFAULT_EBPF_PROGRAMS: readonly string[] = [
  'tracepoint/sched/sched_process_exec',
  'tracepoint/syscalls/sys_enter_openat',
  'tracepoint/syscalls/sys_enter_connect',
  'tracepoint/syscalls/sys_enter_ptrace',
  'tracepoint/syscalls/sys_enter_setns',
  'tracepoint/syscalls/sys_enter_mount',
  'tracepoint/syscalls/sys_enter_memfd_create',
  'tracepoint/syscalls/sys_enter_init_module',
  'tracepoint/syscalls/sys_enter_finit_module',
  'tracepoint/syscalls/sys_enter_bpf',
  'tracepoint/syscalls/sys_enter_io_uring_setup',
  'tracepoint/syscalls/sys_enter_userfaultfd',
];

export interface NormalizedEdrEvent {
  producer: EdrProducer;
  event_kind: EdrEventKind;
  host: string;
  sensor_id: string;
  observed_at: string;
  pid: number;
  ppid: number;
  uid: number;
  gid: number;
  comm: string;
  exe?: string;
  cmdline?: string;
  cwd?: string;
  sha256?: string;
  cgroup_id?: string;
  container_id?: string;
  container_runtime?: string;
  container_name?: string;
  image_digest?: string;
  k8s_namespace?: string;
  k8s_pod?: string;
  target_path?: string;
  dest_ip?: string;
  dest_port?: number;
  protocol?: string;
  syscall?: string;
  flags?: number;
  raw_digest: string;
}

export interface SensorHeartbeatPayload {
  sensor_key: string;
  producer: EdrProducer;
  hostname: string;
  os_kernel: string;
  arch: 'amd64' | 'arm64' | 'x86_64' | 'aarch64' | 'unknown';
  sensor_version: string;
  status: 'online' | 'degraded';
  ebpf_programs: string[];
  events_ingested: number;
  events_dropped: number;
  labels: Record<string, string>;
}

export interface EdrIngestBatchPayload {
  sensor_key: string;
  producer: EdrProducer;
  hostname: string;
  events: NormalizedEdrEvent[];
}

export interface EndpointValidationOptions {
  allowPrivateEndpoint?: boolean;
  allowInsecureHttp?: boolean;
  allowedHosts?: readonly string[];
  resolveHost?: (host: string) => Promise<Array<{ address: string; family: number }>>;
}

export interface ValidatedEndpoint {
  baseUrl: string;
  ingestUrl: string;
  heartbeatUrl: string;
  hostname: string;
  resolvedIps: string[];
}

export interface ContainerIdentity {
  container_id: string;
  container_runtime?: string | undefined;
}

export interface LoaderStatsRecord {
  panoptes_loader_stats: true;
  ringbuf_dropped: number;
  events_emitted?: number | undefined;
  filtered_out?: number | undefined;
}

export interface CollectorConfig {
  endpoint: string;
  token: string;
  mode: CollectorMode;
  sensorKey: string;
  hostname: string;
  osKernel: string;
  arch: 'amd64' | 'arm64' | 'x86_64' | 'aarch64' | 'unknown';
  allowPrivateEndpoint: boolean;
  allowInsecureHttp?: boolean;
  allowedHosts: string[];
  queueCapacity: number;
  batchSize: number;
  maxBatchBytes: number;
  flushIntervalMs: number;
  heartbeatIntervalMs: number;
  procPollIntervalMs: number;
  filePollIntervalMs?: number;
  requestTimeoutMs: number;
  maxRetries: number;
  baseBackoffMs: number;
  maxBackoffMs: number;
  dedupWindowMs?: number;
  dedupMaxEntries?: number;
  auditdMaxPending?: number;
  auditdTtlMs?: number;
  gzip: boolean;
  inputPath?: string;
  loaderBin?: string;
  bpfObjectPath?: string;
  procRoot: string;
  healthcheckFile?: string;
  labels: Record<string, string>;
}

export interface CollectorDependencies {
  fetchFn?: typeof fetch;
  resolveHost?: (host: string) => Promise<Array<{ address: string; family: number }>>;
  sleepFn?: (ms: number) => Promise<void>;
  randomFn?: () => number;
  nowFn?: () => Date;
  logFn?: (level: 'info' | 'warn' | 'error', message: string) => void;
}

export interface CollectorStats {
  enqueued: number;
  droppedQueueFull: number;
  droppedOversized: number;
  kernelRingbufDropped: number;
  deduped: number;
  delivered: number;
  parseErrors: number;
  deliveryFailures: number;
  heartbeatsSent: number;
  consecutiveFailures: number;
  queueSize: number;
  queueCapacity: number;
}

export interface AdapterContext {
  host: string;
  sensorId: string;
  arch?: 'amd64' | 'arm64' | 'x86_64' | 'aarch64' | 'unknown';
  procRoot?: string;
  cgroupCache?: Map<string, ContainerIdentity>;
  now?: () => Date;
}

// ---------------------------------------------------------------------------
// Sanitization, hashing, and secret scrubbing
// ---------------------------------------------------------------------------

function stripControlChars(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += value[i];
    } else if (code === 0x09 || code === 0x0a || code === 0x0d) {
      out += ' ';
    }
  }
  return out.trim();
}

function clampString(value: unknown, maxLen: number): string | undefined {
  if (typeof value !== 'string') return undefined;
  const cleaned = stripControlChars(value);
  if (cleaned.length === 0) return undefined;
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

function toNonNegInt(value: unknown, fallback = 0): number {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
    return Math.floor(value);
  }
  if (typeof value === 'string' && /^[0-9]+$/.test(value.trim())) {
    const parsed = Number.parseInt(value.trim(), 10);
    if (Number.isFinite(parsed) && parsed >= 0) return parsed;
  }
  return fallback;
}

function toPort(value: unknown): number | undefined {
  const n = toNonNegInt(value, -1);
  if (n >= 0 && n <= 65535) return n;
  return undefined;
}

const EPOCH_MS_THRESHOLD = 1e11;
const EPOCH_US_THRESHOLD = 1e14;
const EPOCH_NS_THRESHOLD = 1e17;

const EPOCH_MS_THRESHOLD_BIGINT = 100_000_000_000n;
const EPOCH_US_THRESHOLD_BIGINT = 100_000_000_000_000n;
const EPOCH_NS_THRESHOLD_BIGINT = 100_000_000_000_000_000n;

function numericEpochBigIntToMs(value: bigint): number | undefined {
  if (value <= 0n) return undefined;
  if (value < EPOCH_MS_THRESHOLD_BIGINT) return Number(value * 1_000n);
  if (value < EPOCH_US_THRESHOLD_BIGINT) return Number(value);
  if (value < EPOCH_NS_THRESHOLD_BIGINT) return Number(value / 1_000n);
  return Number(value / 1_000_000n);
}

function numericEpochNumberToMs(value: number): number | undefined {
  if (!Number.isFinite(value) || value <= 0) return undefined;
  if (value < EPOCH_MS_THRESHOLD) return Math.floor(value * 1_000);
  if (value < EPOCH_US_THRESHOLD) return Math.floor(value);
  if (value < EPOCH_NS_THRESHOLD) return Math.floor(value / 1_000);
  return Math.floor(value / 1_000_000);
}

export function normalizeIsoTimestamp(raw: unknown, fallback: () => Date): string {
  if (typeof raw === 'string' && raw.trim().length > 0) {
    const trimmed = raw.trim();
    if (/^[0-9]{9,20}$/.test(trimmed)) {
      const ms = numericEpochBigIntToMs(BigInt(trimmed));
      if (ms !== undefined) {
        const dt = new Date(ms);
        if (!Number.isNaN(dt.getTime())) return dt.toISOString();
      }
    } else if (/^[0-9]{9,13}\.[0-9]+$/.test(trimmed)) {
      const ms = numericEpochNumberToMs(Number.parseFloat(trimmed));
      if (ms !== undefined) {
        const dt = new Date(ms);
        if (!Number.isNaN(dt.getTime())) return dt.toISOString();
      }
    } else {
      const parsed = Date.parse(trimmed);
      if (!Number.isNaN(parsed)) {
        return new Date(parsed).toISOString();
      }
    }
  } else if (typeof raw === 'number') {
    const ms = numericEpochNumberToMs(raw);
    if (ms !== undefined) {
      const dt = new Date(ms);
      if (!Number.isNaN(dt.getTime())) return dt.toISOString();
    }
  }
  return fallback().toISOString();
}

export function normalizeArch(raw: string): 'amd64' | 'arm64' | 'x86_64' | 'aarch64' | 'unknown' {
  const lowered = raw.trim().toLowerCase();
  if (lowered === 'x64' || lowered === 'amd64') return 'amd64';
  if (lowered === 'arm64') return 'arm64';
  if (lowered === 'x86_64') return 'x86_64';
  if (lowered === 'aarch64') return 'aarch64';
  return 'unknown';
}

export function scrubSecret(message: string, secret: string): string {
  const clean = stripControlChars(message);
  if (!secret || secret.length < 4) return clean;
  return clean.split(secret).join('[REDACTED]');
}

function computeRawDigest(parts: Record<string, unknown>): string {
  return createHash('sha256').update(JSON.stringify(parts)).digest('hex');
}

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readNested(obj: unknown, path: readonly string[]): unknown {
  let cur: unknown = obj;
  for (const key of path) {
    if (!isObjectRecord(cur)) return undefined;
    cur = cur[key];
  }
  return cur;
}

function sanitizeSha256(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(trimmed) ? trimmed : undefined;
}

function sanitizeIp(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return isIP(trimmed) !== 0 ? trimmed : undefined;
}

// ---------------------------------------------------------------------------
// Strict 0400 / 0440 token file loader (never logs token contents)
// ---------------------------------------------------------------------------

export function loadTokenFile(filePath: string): string {
  const resolved = filePath.trim();
  if (!resolved) {
    throw new Error('Token file path is required (PANOPTES_EDR_TOKEN_FILE).');
  }

  // The checks and the read use one descriptor, so a file swapped in at this path can't get past
  // them.
  let fd: number;
  try {
    fd = openSync(resolved, OPEN_READ);
  } catch {
    throw new Error(
      `Unable to open EDR token file: ${stripControlChars(resolved)}. It must exist and be readable by the sensor user, with mode 0400 or 0440.`
    );
  }

  let raw: string;
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`EDR token path must be a regular file: ${stripControlChars(resolved)}`);
    }

    const perms = st.mode & 0o777;
    if (perms !== 0o400 && perms !== 0o440) {
      const octal = perms.toString(8).padStart(4, '0');
      throw new Error(
        `EDR token file permissions must be 0400 or 0440 (found ${octal}). Run chmod 0400 on the token file.`
      );
    }
    raw = readFileSync(fd, 'utf8').trim();
  } finally {
    closeSync(fd);
  }

  if (raw.length < 16 || raw.length > 512) {
    throw new Error('EDR token file must contain a bearer token between 16 and 512 characters.');
  }
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code <= 0x20 || code > 0x7e) {
      throw new Error(
        'EDR token file contains invalid whitespace or non-ASCII control characters.'
      );
    }
  }
  return raw;
}

// ---------------------------------------------------------------------------
// SSRF-safe endpoint validation (HTTPS / loopback + unconditional IMDS block)
// ---------------------------------------------------------------------------

function parseIpv4ToUint32(ip: string): number | undefined {
  const parts = ip.split('.');
  if (parts.length !== 4) return undefined;
  let value = 0;
  for (const part of parts) {
    if (!/^[0-9]{1,3}$/.test(part)) return undefined;
    const octet = Number.parseInt(part, 10);
    if (octet < 0 || octet > 255) return undefined;
    value = ((value << 8) | octet) >>> 0;
  }
  return value;
}

function expandIpv6Bytes(ip: string): Uint8Array | undefined {
  const normalized = ip.toLowerCase().split('%')[0] ?? '';
  if (!normalized.includes(':')) return undefined;

  // Handle IPv4-embedded IPv6 tail (e.g., ::ffff:169.254.169.254).
  let working = normalized;
  const lastColon = working.lastIndexOf(':');
  const tail = working.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIpv4ToUint32(tail);
    if (v4 === undefined) return undefined;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = working.split('::');
  if (halves.length > 2) return undefined;

  const left = halves[0] ? halves[0].split(':').filter((s) => s.length > 0) : [];
  const right = halves[1] ? halves[1].split(':').filter((s) => s.length > 0) : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 0)) {
    return undefined;
  }

  const groups = [...left, ...Array<string>(Math.max(0, missing)).fill('0'), ...right];
  if (groups.length !== 8) return undefined;

  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i += 1) {
    const grp = groups[i] ?? '';
    if (!/^[0-9a-f]{1,4}$/.test(grp)) return undefined;
    const n = Number.parseInt(grp, 16);
    out[i * 2] = (n >>> 8) & 0xff;
    out[i * 2 + 1] = n & 0xff;
  }
  return out;
}

export type IpClassification = 'public' | 'loopback' | 'private' | 'forbidden_metadata_or_reserved';

export function classifyIpAddress(ip: string): IpClassification {
  const trimmed = ip.trim().toLowerCase();
  const family = isIP(trimmed);
  if (family === 4) {
    const n = parseIpv4ToUint32(trimmed);
    if (n === undefined) return 'forbidden_metadata_or_reserved';
    const b0 = (n >>> 24) & 0xff;
    const b1 = (n >>> 16) & 0xff;
    const b2 = (n >>> 8) & 0xff;
    const b3 = n & 0xff;

    // Unspecified 0.0.0.0/8, Link-local / Cloud IMDS 169.254.0.0/16,
    // Alibaba Cloud IMDS 100.100.100.200 (explicitly before CGNAT), Multicast/Reserved >= 224.0.0.0
    if (
      b0 === 0 ||
      (b0 === 169 && b1 === 254) ||
      (b0 === 100 && b1 === 100 && b2 === 100 && b3 === 200) ||
      b0 >= 224
    ) {
      return 'forbidden_metadata_or_reserved';
    }
    // Loopback 127.0.0.0/8
    if (b0 === 127) {
      return 'loopback';
    }
    // RFC 1918 + CGNAT 100.64.0.0/10
    if (
      b0 === 10 ||
      (b0 === 172 && b1 >= 16 && b1 <= 31) ||
      (b0 === 192 && b1 === 168) ||
      (b0 === 100 && b1 >= 64 && b1 <= 127)
    ) {
      return 'private';
    }
    // Benchmarking / Documentation / IETF special ranges
    if (
      (b0 === 192 && b1 === 0 && (b2 === 0 || b2 === 2)) ||
      (b0 === 198 && (b1 === 18 || b1 === 19 || (b1 === 51 && b2 === 100))) ||
      (b0 === 203 && b1 === 0 && b2 === 113)
    ) {
      return 'forbidden_metadata_or_reserved';
    }
    return 'public';
  }

  if (family === 6) {
    const bytes = expandIpv6Bytes(trimmed);
    if (!bytes) return 'forbidden_metadata_or_reserved';

    const allZero = bytes.every((b) => b === 0);
    if (allZero) return 'forbidden_metadata_or_reserved';

    // ::1 loopback
    const isLoopback = bytes.slice(0, 15).every((b) => b === 0) && bytes[15] === 1;
    if (isLoopback) return 'loopback';

    // IPv4-mapped IPv6 ::ffff:a.b.c.d -> classify embedded IPv4!
    const isV4Mapped =
      bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
    if (isV4Mapped) {
      const embedded = `${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`;
      return classifyIpAddress(embedded);
    }

    const b0 = bytes[0] ?? 0;
    const b1 = bytes[1] ?? 0;
    const b2 = bytes[2] ?? 0;
    const b3 = bytes[3] ?? 0;

    // Link-local fe80::/10, multicast ff00::/8, NAT64 64:ff9b::/96, discard 100::/64
    if ((b0 === 0xfe && (b1 & 0xc0) === 0x80) || b0 === 0xff) {
      return 'forbidden_metadata_or_reserved';
    }
    if (b0 === 0x00 && b1 === 0x64 && b2 === 0xff && b3 === 0x9b) {
      return 'forbidden_metadata_or_reserved';
    }
    if (b0 === 0x01 && b1 === 0x00 && b2 === 0x00 && b3 === 0x00) {
      return 'forbidden_metadata_or_reserved';
    }
    // AWS IPv6 IMDS fd00:ec2::254 is ALWAYS unconditionally blocked!
    if (
      b0 === 0xfd &&
      b1 === 0x00 &&
      b2 === 0x0e &&
      b3 === 0xc2 &&
      bytes[14] === 0x02 &&
      bytes[15] === 0x54
    ) {
      return 'forbidden_metadata_or_reserved';
    }
    // Unique local fc00::/7
    if ((b0 & 0xfe) === 0xfc) {
      return 'private';
    }
    return 'public';
  }

  return 'forbidden_metadata_or_reserved';
}

function isLoopbackHostname(host: string): boolean {
  const lower = host.toLowerCase();
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '::1';
}

export async function validateEndpointUrl(
  rawUrl: string,
  options: EndpointValidationOptions = {}
): Promise<ValidatedEndpoint> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Invalid Panoptes EDR endpoint URL.');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported endpoint scheme "${parsed.protocol}"; use https:// or loopback.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Embedded credentials in PANOPTES_EDR_ENDPOINT are forbidden.');
  }

  const rawHost = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!rawHost) {
    throw new Error('Endpoint URL is missing a hostname.');
  }

  const allowPrivate = options.allowPrivateEndpoint === true;
  const allowInsecureHttp = options.allowInsecureHttp === true;
  const allowedHosts = (options.allowedHosts ?? [])
    .map((h) => h.trim().toLowerCase())
    .filter((h) => h.length > 0);
  if (allowedHosts.length > 0 && !allowedHosts.includes(rawHost)) {
    throw new Error(`Endpoint host "${rawHost}" is not in PANOPTES_EDR_ALLOWED_HOSTS.`);
  }

  if (isIP(rawHost) !== 0 && classifyIpAddress(rawHost) === 'forbidden_metadata_or_reserved') {
    throw new Error(
      `Endpoint resolved to blocked link-local, metadata, or reserved IP: ${rawHost}`
    );
  }

  const loopbackHost = isLoopbackHostname(rawHost);
  if (parsed.protocol === 'http:' && !loopbackHost) {
    if (!allowInsecureHttp) {
      throw new Error(
        'Plaintext http:// endpoint for non-loopback hosts requires explicit PANOPTES_EDR_ALLOW_INSECURE_HTTP=true (use https:// to protect the collector bearer token in transit).'
      );
    }
    if (!allowPrivate) {
      throw new Error(
        'Plaintext http:// endpoint for non-loopback hosts requires PANOPTES_EDR_ALLOW_PRIVATE_ENDPOINT=true (plaintext HTTP to public hosts is forbidden).'
      );
    }
  }

  let resolvedIps: string[];
  if (isIP(rawHost) !== 0) {
    resolvedIps = [rawHost];
  } else {
    const resolver =
      options.resolveHost ??
      (async (host: string) => dnsLookup(host, { all: true, verbatim: true }));
    const records = await resolver(rawHost);
    if (!records || records.length === 0) {
      throw new Error(`Endpoint hostname "${rawHost}" did not resolve to any IP address.`);
    }
    resolvedIps = records.map((r) => r.address);
  }

  for (const ip of resolvedIps) {
    const cls = classifyIpAddress(ip);
    if (cls === 'forbidden_metadata_or_reserved') {
      throw new Error(`Endpoint resolved to blocked link-local, metadata, or reserved IP: ${ip}`);
    }
    if (cls === 'loopback') {
      if (!loopbackHost && !allowPrivate) {
        throw new Error(`Non-loopback hostname "${rawHost}" resolved to loopback IP: ${ip}`);
      }
      continue;
    }
    if (cls === 'private') {
      if (!allowPrivate) {
        throw new Error(
          `Endpoint resolved to private IP ${ip}; set PANOPTES_EDR_ALLOW_PRIVATE_ENDPOINT=true for cluster-internal traffic.`
        );
      }
      continue;
    }
    if (cls === 'public' && parsed.protocol !== 'https:') {
      throw new Error(`Public IP endpoint ${ip} requires https://.`);
    }
  }

  const trimmedPath = parsed.pathname.replace(/\/+$/, '');
  const baseUrl = `${parsed.origin}${trimmedPath}`;
  return {
    baseUrl,
    ingestUrl: `${baseUrl}/v1/edr/ingest`,
    heartbeatUrl: `${baseUrl}/v1/edr/heartbeat`,
    hostname: rawHost,
    resolvedIps,
  };
}

// ---------------------------------------------------------------------------
// Bounded O(1) Ring Queue with drop-oldest backpressure metrics
// ---------------------------------------------------------------------------

export class BoundedRingQueue<T> {
  private readonly buffer: Array<T | undefined>;
  private readonly cap: number;
  private head = 0;
  private count = 0;
  private enqueuedCount = 0;
  private droppedCount = 0;

  constructor(capacity: number) {
    if (!Number.isInteger(capacity) || capacity < 1 || capacity > 1_000_000) {
      throw new Error('Ring queue capacity must be an integer between 1 and 1,000,000.');
    }
    this.cap = capacity;
    this.buffer = new Array<T | undefined>(capacity);
  }

  get capacity(): number {
    return this.cap;
  }

  get size(): number {
    return this.count;
  }

  get enqueuedTotal(): number {
    return this.enqueuedCount;
  }

  get droppedTotal(): number {
    return this.droppedCount;
  }

  push(item: T): boolean {
    this.enqueuedCount += 1;
    let droppedOldest = false;
    if (this.count === this.cap) {
      this.buffer[this.head] = item;
      this.head = (this.head + 1) % this.cap;
      this.droppedCount += 1;
      droppedOldest = true;
    } else {
      const tail = (this.head + this.count) % this.cap;
      this.buffer[tail] = item;
      this.count += 1;
    }
    return !droppedOldest;
  }

  drain(maxItems: number): T[] {
    const limit = Math.min(this.count, Math.max(0, Math.floor(maxItems)));
    const result: T[] = [];
    for (let i = 0; i < limit; i += 1) {
      const item = this.buffer[this.head];
      this.buffer[this.head] = undefined;
      this.head = (this.head + 1) % this.cap;
      this.count -= 1;
      if (item !== undefined) {
        result.push(item);
      }
    }
    return result;
  }

  requeueFront(items: readonly T[]): void {
    // Re-insert failed batch items at front while preserving queue cap (drop oldest overflow).
    for (let i = items.length - 1; i >= 0; i -= 1) {
      const item = items[i];
      if (item === undefined) continue;
      if (this.count === this.cap) {
        // Queue already full: drop oldest item at tail to keep newest retryable work bounded.
        const tailIdx = (this.head + this.count - 1) % this.cap;
        this.buffer[tailIdx] = undefined;
        this.count -= 1;
        this.droppedCount += 1;
      }
      this.head = (this.head - 1 + this.cap) % this.cap;
      this.buffer[this.head] = item;
      this.count += 1;
    }
  }
}

// ---------------------------------------------------------------------------
// Sliding-Window Burst Deduplicator (O(1) bounded memory)
// ---------------------------------------------------------------------------

export function buildBurstDedupKey(event: NormalizedEdrEvent): string {
  return [
    event.producer,
    event.event_kind,
    event.host,
    String(event.pid),
    String(event.ppid),
    String(event.uid),
    String(event.gid),
    event.comm,
    event.syscall ?? '',
    event.exe ?? '',
    event.cmdline ?? '',
    event.cwd ?? '',
    event.target_path ?? '',
    event.dest_ip ?? '',
    event.dest_port !== undefined ? String(event.dest_port) : '',
    event.protocol ?? '',
    event.flags !== undefined ? String(event.flags) : '',
    event.container_id ?? '',
    event.container_runtime ?? '',
    event.container_name ?? '',
    event.cgroup_id ?? '',
    event.k8s_namespace ?? '',
    event.k8s_pod ?? '',
  ].join('\u0000');
}

export class SlidingWindowBurstDeduplicator {
  private readonly lastSeenMs = new Map<string, number>();
  private readonly windowDurationMs: number;
  private readonly maxCacheEntries: number;
  private dedupedCount = 0;

  constructor(windowMs = DEFAULT_DEDUP_WINDOW_MS, maxEntries = DEFAULT_DEDUP_MAX_ENTRIES) {
    if (!Number.isFinite(windowMs) || windowMs < 0 || windowMs > 600_000) {
      throw new Error('Dedup window must be between 0 and 600,000 ms.');
    }
    if (!Number.isInteger(maxEntries) || maxEntries < 1 || maxEntries > 1_000_000) {
      throw new Error('Dedup max entries must be an integer between 1 and 1,000,000.');
    }
    this.windowDurationMs = Math.floor(windowMs);
    this.maxCacheEntries = maxEntries;
  }

  get windowMs(): number {
    return this.windowDurationMs;
  }

  get dedupedTotal(): number {
    return this.dedupedCount;
  }

  get size(): number {
    return this.lastSeenMs.size;
  }

  shouldSuppress(event: NormalizedEdrEvent, nowMs: number): boolean {
    if (this.windowDurationMs <= 0) return false;
    const key = buildBurstDedupKey(event);
    const prevMs = this.lastSeenMs.get(key);
    if (prevMs !== undefined && Math.abs(nowMs - prevMs) < this.windowDurationMs) {
      this.dedupedCount += 1;
      return true;
    }

    // Refresh recency order in the Map so eviction removes the oldest keys in O(1).
    if (prevMs !== undefined) {
      this.lastSeenMs.delete(key);
    }
    this.lastSeenMs.set(key, nowMs);

    while (this.lastSeenMs.size > this.maxCacheEntries) {
      const oldestKey = this.lastSeenMs.keys().next().value;
      if (oldestKey === undefined) break;
      this.lastSeenMs.delete(oldestKey);
    }
    return false;
  }
}

// ---------------------------------------------------------------------------
// Stream Adapters: 1) panoptes_ebpf, 2) Tetragon, 3) Falco, 4) auditd & /proc
// ---------------------------------------------------------------------------

const NUMERIC_EVENT_KIND_MAP: Record<number, EdrEventKind> = {
  1: 'process_exec',
  2: 'file_access',
  3: 'network_connect',
  4: 'ptrace',
  5: 'namespace_escape',
  6: 'mount_op',
  7: 'memfd_exec',
  8: 'kernel_module',
  9: 'privilege_change',
  10: 'container_drift',
  11: 'bpf_load',
  12: 'io_uring_setup',
  13: 'userfaultfd',
};

function isValidEventKind(value: unknown): value is EdrEventKind {
  return typeof value === 'string' && (EDR_EVENT_KINDS as readonly string[]).includes(value);
}

function mapSyscallToEventKind(syscallOrRule: string): EdrEventKind {
  const s = syscallOrRule.toLowerCase();
  if (s.includes('execve') || s.includes('sched_process_exec') || s === 'exec') {
    return 'process_exec';
  }
  if (
    s === 'bpf' ||
    s.includes('sys_enter_bpf') ||
    s.includes('bpf_prog_load') ||
    s === 'bpf_load'
  ) {
    return 'bpf_load';
  }
  if (s.includes('io_uring_setup') || s.includes('io_uring')) return 'io_uring_setup';
  if (s.includes('userfaultfd')) return 'userfaultfd';
  if (s.includes('memfd_create') || s.includes('memfd')) return 'memfd_exec';
  if (s.includes('ptrace')) return 'ptrace';
  if (s.includes('setns') || s.includes('unshare') || s.includes('namespace')) {
    return 'namespace_escape';
  }
  if (s.includes('mount')) return 'mount_op';
  if (s.includes('init_module') || s.includes('finit_module') || s.includes('module')) {
    return 'kernel_module';
  }
  if (s.includes('connect') || s.includes('socket') || s.includes('network')) {
    return 'network_connect';
  }
  if (s.includes('setuid') || s.includes('setgid') || s.includes('sudo') || s.includes('priv')) {
    return 'privilege_change';
  }
  if (s.includes('open') || s.includes('read') || s.includes('write') || s.includes('file')) {
    return 'file_access';
  }
  return 'process_exec';
}

function buildNormalizedEvent(
  base: {
    producer: EdrProducer;
    event_kind: EdrEventKind;
    host: string;
    sensor_id: string;
    observed_at: string;
    pid: number;
    ppid: number;
    uid: number;
    gid: number;
    comm: string;
  },
  optional: {
    exe?: string | undefined;
    cmdline?: string | undefined;
    cwd?: string | undefined;
    sha256?: string | undefined;
    cgroup_id?: string | undefined;
    container_id?: string | undefined;
    container_runtime?: string | undefined;
    container_name?: string | undefined;
    image_digest?: string | undefined;
    k8s_namespace?: string | undefined;
    k8s_pod?: string | undefined;
    target_path?: string | undefined;
    dest_ip?: string | undefined;
    dest_port?: number | undefined;
    protocol?: string | undefined;
    syscall?: string | undefined;
    flags?: number | undefined;
  }
): NormalizedEdrEvent {
  const event: NormalizedEdrEvent = {
    producer: base.producer,
    event_kind: base.event_kind,
    host: base.host,
    sensor_id: base.sensor_id,
    observed_at: base.observed_at,
    pid: base.pid,
    ppid: base.ppid,
    uid: base.uid,
    gid: base.gid,
    comm: base.comm,
    raw_digest: '',
  };

  if (optional.exe !== undefined) event.exe = optional.exe;
  if (optional.cmdline !== undefined) event.cmdline = optional.cmdline;
  if (optional.cwd !== undefined) event.cwd = optional.cwd;
  if (optional.sha256 !== undefined) event.sha256 = optional.sha256;
  if (optional.cgroup_id !== undefined) event.cgroup_id = optional.cgroup_id;
  if (optional.container_id !== undefined) event.container_id = optional.container_id;
  if (optional.container_runtime !== undefined) {
    event.container_runtime = optional.container_runtime;
  }
  if (optional.container_name !== undefined) event.container_name = optional.container_name;
  if (optional.image_digest !== undefined) event.image_digest = optional.image_digest;
  if (optional.k8s_namespace !== undefined) event.k8s_namespace = optional.k8s_namespace;
  if (optional.k8s_pod !== undefined) event.k8s_pod = optional.k8s_pod;
  if (optional.target_path !== undefined) event.target_path = optional.target_path;
  if (optional.dest_ip !== undefined) event.dest_ip = optional.dest_ip;
  if (optional.dest_port !== undefined) event.dest_port = optional.dest_port;
  if (optional.protocol !== undefined) event.protocol = optional.protocol;
  if (optional.syscall !== undefined) event.syscall = optional.syscall;
  if (optional.flags !== undefined) event.flags = optional.flags;

  const { raw_digest: _omit, ...digestSource } = event;
  void _omit;
  event.raw_digest = computeRawDigest(digestSource);
  return event;
}

export function parseLoaderStatsLine(line: string): LoaderStatsRecord | null {
  const trimmed = line.trim();
  if (!trimmed.startsWith('{') || !trimmed.includes('panoptes_loader_stats')) {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!isObjectRecord(parsed) || parsed.panoptes_loader_stats !== true) {
    return null;
  }
  const dropped = toNonNegInt(parsed.ringbuf_dropped, -1);
  if (dropped < 0) return null;
  const record: LoaderStatsRecord = {
    panoptes_loader_stats: true,
    ringbuf_dropped: dropped,
  };
  const emitted = toNonNegInt(parsed.events_emitted, -1);
  if (emitted >= 0) record.events_emitted = emitted;
  const filtered = toNonNegInt(parsed.filtered_out, -1);
  if (filtered >= 0) record.filtered_out = filtered;
  return record;
}

function inferContainerRuntimeFromId(containerId: string): string | undefined {
  const lowered = containerId.toLowerCase();
  if (lowered.startsWith('containerd://') || lowered.startsWith('cri-containerd://')) {
    return 'containerd';
  }
  if (lowered.startsWith('docker://')) return 'docker';
  if (lowered.startsWith('cri-o://') || lowered.startsWith('crio://')) return 'crio';
  if (lowered.startsWith('podman://') || lowered.startsWith('libpod://')) return 'podman';
  return undefined;
}

function putBoundedCgroupCache(
  cache: Map<string, ContainerIdentity>,
  key: string,
  value: ContainerIdentity
): void {
  if (cache.has(key)) {
    cache.delete(key);
  }
  cache.set(key, value);
  while (cache.size > DEFAULT_CGROUP_CACHE_MAX_ENTRIES) {
    const oldestKey = cache.keys().next().value;
    if (oldestKey === undefined) break;
    cache.delete(oldestKey);
  }
}

function resolveNativeContainerIdentity(
  pid: number,
  cgroupId: string | undefined,
  procRoot: string | undefined,
  cgroupCache: Map<string, ContainerIdentity> | undefined
): ContainerIdentity | undefined {
  if (cgroupId && !/^[0-9]+$/.test(cgroupId)) {
    const fromStr = extractContainerIdentityFromCgroup(cgroupId);
    if (fromStr) return fromStr;
  }

  const cacheKey = cgroupId && cgroupId !== '0' ? cgroupId : undefined;
  if (cacheKey && cgroupCache) {
    const cached = cgroupCache.get(cacheKey);
    if (cached) {
      // Refresh recency order in bounded LRU map.
      cgroupCache.delete(cacheKey);
      cgroupCache.set(cacheKey, cached);
      return cached;
    }
  }

  if (pid > 0 && procRoot) {
    try {
      const cgroupText = readFileSync(join(procRoot, String(pid), 'cgroup'), 'utf8');
      const identity = extractContainerIdentityFromCgroup(cgroupText);
      if (identity) {
        if (cacheKey && cgroupCache) {
          putBoundedCgroupCache(cgroupCache, cacheKey, identity);
        }
        return identity;
      }
    } catch {
      // Best-effort read-only enrichment; process may already have exited.
    }
  }

  return undefined;
}

/**
 * Adapter 1: Native Panoptes CO-RE eBPF NDJSON stream.
 */
export function parseNativeEbpfRecord(
  raw: unknown,
  ctx: AdapterContext
): NormalizedEdrEvent | null {
  if (!isObjectRecord(raw)) return null;
  if (raw.panoptes_loader_stats === true) return null;
  const nowFn = ctx.now ?? (() => new Date());

  let eventKind: EdrEventKind | undefined;
  if (isValidEventKind(raw.event_kind)) {
    eventKind = raw.event_kind;
  } else if (typeof raw.event_kind === 'number') {
    eventKind = NUMERIC_EVENT_KIND_MAP[raw.event_kind];
  } else if (typeof raw.syscall === 'string') {
    eventKind = mapSyscallToEventKind(raw.syscall);
  }
  if (!eventKind) return null;

  const pid = toNonNegInt(raw.pid);
  const comm = clampString(raw.comm, 128) ?? 'unknown';
  const host = clampString(raw.host ?? raw.hostname, 255) ?? ctx.host;
  const sensorId = clampString(raw.sensor_id, 200) ?? ctx.sensorId;
  const observedAt = normalizeIsoTimestamp(raw.observed_at, nowFn);
  const pathVal = clampString(raw.path, 1024);
  const exeVal = clampString(raw.exe, 1024) ?? (eventKind === 'process_exec' ? pathVal : undefined);
  let cwdVal = clampString(raw.cwd, 1024);
  let targetPath =
    clampString(raw.target_path, 1024) ?? (eventKind !== 'process_exec' ? pathVal : undefined);

  // Best-effort userspace resolution of relative openat paths via /proc/<pid>/cwd.
  if (eventKind === 'file_access' && targetPath && !targetPath.startsWith('/')) {
    if (!cwdVal && ctx.procRoot && pid > 0) {
      try {
        cwdVal = clampString(readlinkSync(join(ctx.procRoot, String(pid), 'cwd')), 1024);
      } catch {
        // Keep unresolved relative path intact when cwd is unavailable.
      }
    }
    if (cwdVal && cwdVal.startsWith('/')) {
      targetPath = clampString(posix.resolve(cwdVal, targetPath), 1024) ?? targetPath;
    }
  }

  const cgroupId =
    typeof raw.cgroup_id === 'number'
      ? String(Math.floor(raw.cgroup_id))
      : clampString(raw.cgroup_id, 256);

  let containerId = clampString(raw.container_id ?? readNested(raw, ['container', 'id']), 128);
  let containerRuntime = clampString(
    raw.container_runtime ?? readNested(raw, ['container', 'runtime']),
    64
  );
  const containerName = clampString(
    raw.container_name ?? readNested(raw, ['container', 'name']),
    128
  );
  const imageDigest = clampString(
    raw.image_digest ??
      readNested(raw, ['container', 'image_digest']) ??
      readNested(raw, ['container', 'image']),
    256
  );
  const k8sNamespace = clampString(raw.k8s_namespace ?? readNested(raw, ['k8s', 'namespace']), 128);
  const k8sPod = clampString(raw.k8s_pod ?? readNested(raw, ['k8s', 'pod']), 256);

  if (!containerId) {
    const resolved = resolveNativeContainerIdentity(pid, cgroupId, ctx.procRoot, ctx.cgroupCache);
    if (resolved) {
      containerId = resolved.container_id;
      if (!containerRuntime && resolved.container_runtime) {
        containerRuntime = resolved.container_runtime;
      }
    }
  } else {
    if (!containerRuntime) {
      containerRuntime = inferContainerRuntimeFromId(containerId);
    }
    if (cgroupId && cgroupId !== '0' && ctx.cgroupCache) {
      putBoundedCgroupCache(ctx.cgroupCache, cgroupId, {
        container_id: containerId,
        container_runtime: containerRuntime,
      });
    }
  }

  return buildNormalizedEvent(
    {
      producer: 'panoptes_ebpf',
      event_kind: eventKind,
      host,
      sensor_id: sensorId,
      observed_at: observedAt,
      pid,
      ppid: toNonNegInt(raw.ppid),
      uid: toNonNegInt(raw.uid),
      gid: toNonNegInt(raw.gid),
      comm,
    },
    {
      exe: exeVal,
      cmdline: clampString(raw.cmdline ?? raw.aux, 4096),
      cwd: cwdVal,
      sha256: sanitizeSha256(raw.sha256),
      cgroup_id: cgroupId,
      container_id: containerId,
      container_runtime: containerRuntime,
      container_name: containerName,
      image_digest: imageDigest,
      k8s_namespace: k8sNamespace,
      k8s_pod: k8sPod,
      target_path: targetPath,
      dest_ip: sanitizeIp(raw.dest_ip),
      dest_port: toPort(raw.dest_port),
      protocol: clampString(raw.protocol, 16) ?? (sanitizeIp(raw.dest_ip) ? 'tcp' : undefined),
      syscall: clampString(raw.syscall, 64),
      flags:
        typeof raw.flags === 'number' && Number.isFinite(raw.flags)
          ? raw.flags
          : typeof raw.bpf_cmd === 'number' && Number.isFinite(raw.bpf_cmd)
            ? raw.bpf_cmd
            : typeof raw.entries === 'number' && Number.isFinite(raw.entries)
              ? raw.entries
              : undefined,
    }
  );
}

/**
 * Adapter 2: Cilium Tetragon JSON export stream (process_exec, process_kprobe, process_connect).
 */
export function parseTetragonRecord(raw: unknown, ctx: AdapterContext): NormalizedEdrEvent | null {
  if (!isObjectRecord(raw)) return null;
  const nowFn = ctx.now ?? (() => new Date());

  let inner: Record<string, unknown> | undefined;
  let eventKind: EdrEventKind | undefined;
  let defaultSyscall: string | undefined;

  if (isObjectRecord(raw.process_exec)) {
    inner = raw.process_exec;
    eventKind = 'process_exec';
    defaultSyscall = 'execve';
  } else if (isObjectRecord(raw.process_connect)) {
    inner = raw.process_connect;
    eventKind = 'network_connect';
    defaultSyscall = 'connect';
  } else if (isObjectRecord(raw.process_kprobe)) {
    inner = raw.process_kprobe;
    const fnName = clampString(inner.function_name, 128) ?? 'kprobe';
    eventKind = mapSyscallToEventKind(fnName);
    defaultSyscall = fnName;
  } else if (isObjectRecord(raw.process_tracepoint)) {
    inner = raw.process_tracepoint;
    const tpEvent = clampString(inner.event, 128) ?? 'tracepoint';
    eventKind = mapSyscallToEventKind(tpEvent);
    defaultSyscall = tpEvent;
  } else {
    return null;
  }

  const proc = isObjectRecord(inner.process) ? inner.process : {};
  const parent = isObjectRecord(inner.parent) ? inner.parent : {};
  const binary = clampString(proc.binary, 1024);
  const argsText = clampString(proc.arguments, 3000);
  const cmdline = binary && argsText ? clampString(`${binary} ${argsText}`, 4096) : binary;
  const commFromBin = binary ? binary.split('/').pop() : undefined;
  const comm = clampString(proc.comm ?? commFromBin, 128) ?? 'unknown';

  const pod = isObjectRecord(proc.pod) ? proc.pod : {};
  const container = isObjectRecord(pod.container) ? pod.container : {};
  const image = isObjectRecord(container.image) ? container.image : {};

  let targetPath = clampString(inner.target_path, 1024);
  let destIp = sanitizeIp(inner.destination_ip ?? readNested(inner, ['sock', 'daddr']));
  let destPort = toPort(inner.destination_port ?? readNested(inner, ['sock', 'dport']));
  let protocol = clampString(inner.protocol ?? readNested(inner, ['sock', 'protocol']), 16);

  if (Array.isArray(inner.args)) {
    for (const arg of inner.args) {
      if (!isObjectRecord(arg)) continue;
      if (!targetPath) {
        const filePath =
          clampString(readNested(arg, ['file_arg', 'path']), 1024) ??
          clampString(arg.string_arg, 1024);
        if (filePath && filePath.startsWith('/')) {
          targetPath = filePath;
        }
      }
      if (!destIp && isObjectRecord(arg.sock_arg)) {
        destIp = sanitizeIp(arg.sock_arg.daddr);
        destPort = destPort ?? toPort(arg.sock_arg.dport);
        protocol = protocol ?? clampString(arg.sock_arg.protocol, 16);
      }
      if (!destIp && isObjectRecord(arg.sockaddr_arg)) {
        destIp = sanitizeIp(arg.sockaddr_arg.addr);
        destPort = destPort ?? toPort(arg.sockaddr_arg.port);
      }
    }
  }

  const host = clampString(raw.node_name ?? inner.node_name, 255) ?? ctx.host;
  const observedAt = normalizeIsoTimestamp(raw.time ?? proc.start_time, nowFn);

  return buildNormalizedEvent(
    {
      producer: 'tetragon',
      event_kind: eventKind,
      host,
      sensor_id: ctx.sensorId,
      observed_at: observedAt,
      pid: toNonNegInt(proc.pid),
      ppid: toNonNegInt(parent.pid ?? proc.parent_exec_id),
      uid: toNonNegInt(proc.uid),
      gid: toNonNegInt(proc.gid),
      comm,
    },
    {
      exe: binary,
      cmdline,
      cwd: clampString(proc.cwd, 1024),
      cgroup_id: clampString(proc.docker ?? proc.cgroup_id, 256),
      container_id: clampString(container.id ?? proc.docker, 128),
      container_name: clampString(container.name, 128),
      image_digest: clampString(image.id ?? image.name, 256),
      k8s_namespace: clampString(pod.namespace, 128),
      k8s_pod: clampString(pod.name, 256),
      target_path: targetPath,
      dest_ip: destIp,
      dest_port: destPort,
      protocol: protocol?.toLowerCase(),
      syscall: clampString(defaultSyscall, 64),
    }
  );
}

/**
 * Adapter 3: Falco JSON event stream.
 */
export function parseFalcoRecord(raw: unknown, ctx: AdapterContext): NormalizedEdrEvent | null {
  if (!isObjectRecord(raw)) return null;
  if (typeof raw.rule !== 'string' || !isObjectRecord(raw.output_fields)) return null;

  const nowFn = ctx.now ?? (() => new Date());
  const fields = raw.output_fields;
  const evtType = clampString(fields['evt.type'], 64);
  const rule = clampString(raw.rule, 200) ?? '';
  const eventKind = mapSyscallToEventKind(evtType ?? rule);

  const comm = clampString(fields['proc.name'], 128) ?? 'unknown';
  const host = clampString(raw.hostname ?? fields['k8s.node.name'], 255) ?? ctx.host;
  const observedAt = normalizeIsoTimestamp(raw.time ?? fields['evt.time'], nowFn);

  const fdName = clampString(fields['fd.name'], 1024);
  const targetPath = fdName && fdName.startsWith('/') ? fdName : undefined;
  const containerIdRaw = clampString(fields['container.id'], 128);
  const containerId = containerIdRaw && containerIdRaw !== 'host' ? containerIdRaw : undefined;

  return buildNormalizedEvent(
    {
      producer: 'falco',
      event_kind: eventKind,
      host,
      sensor_id: ctx.sensorId,
      observed_at: observedAt,
      pid: toNonNegInt(fields['proc.pid']),
      ppid: toNonNegInt(fields['proc.ppid']),
      uid: toNonNegInt(fields['user.uid']),
      gid: toNonNegInt(fields['user.gid']),
      comm,
    },
    {
      exe: clampString(fields['proc.exepath'], 1024),
      cmdline: clampString(fields['proc.cmdline'], 4096),
      cwd: clampString(fields['proc.cwd'], 1024),
      container_id: containerId,
      container_name: clampString(fields['container.name'], 128),
      image_digest: clampString(
        fields['container.image.digest'] ?? fields['container.image.repository'],
        256
      ),
      k8s_namespace: clampString(fields['k8s.ns.name'], 128),
      k8s_pod: clampString(fields['k8s.pod.name'], 256),
      target_path: targetPath,
      dest_ip: sanitizeIp(fields['fd.rip'] ?? fields['fd.sip']),
      dest_port: toPort(fields['fd.rport']),
      protocol: clampString(fields['fd.l4proto'], 16)?.toLowerCase(),
      syscall: evtType,
    }
  );
}

/**
 * Adapter 4a: Linux auditd raw key=value line or JSON object parser + multi-record assembler.
 */
function decodeAuditHex(raw: string, forceHex = false): string {
  if (
    /^[0-9a-fA-F]+$/.test(raw) &&
    raw.length >= 2 &&
    raw.length % 2 === 0 &&
    raw.length <= 4096 &&
    (forceHex || /^[0-9A-F]+$/.test(raw))
  ) {
    const buf = Buffer.from(raw, 'hex');
    const decoded = buf.toString('utf8').replace(/\0+/g, ' ');
    return stripControlChars(decoded);
  }
  return stripControlChars(raw);
}

const AUDIT_SYSCALL_NR_X86_64: Record<string, string> = {
  '2': 'open',
  '42': 'connect',
  '59': 'execve',
  '101': 'ptrace',
  '105': 'setuid',
  '106': 'setgid',
  '117': 'setresuid',
  '119': 'setresgid',
  '165': 'mount',
  '175': 'init_module',
  '257': 'openat',
  '272': 'unshare',
  '308': 'setns',
  '313': 'finit_module',
  '319': 'memfd_create',
  '321': 'bpf',
  '322': 'execveat',
  '323': 'userfaultfd',
  '425': 'io_uring_setup',
  '437': 'openat2',
};

const AUDIT_SYSCALL_NR_AARCH64: Record<string, string> = {
  '40': 'mount',
  '56': 'openat',
  '97': 'unshare',
  '105': 'init_module',
  '117': 'ptrace',
  '144': 'setgid',
  '146': 'setuid',
  '147': 'setresuid',
  '149': 'setresgid',
  '203': 'connect',
  '221': 'execve',
  '268': 'setns',
  '273': 'finit_module',
  '279': 'memfd_create',
  '280': 'bpf',
  '281': 'execveat',
  '282': 'userfaultfd',
  '425': 'io_uring_setup',
  '437': 'openat2',
};

const AUDIT_SUPPORTED_RECORD_TYPES = new Set([
  'SYSCALL',
  'EXECVE',
  'PATH',
  'CWD',
  'PROCTITLE',
  'SOCKADDR',
  'EOE',
]);

export function resolveAuditSyscallName(
  rawSyscall: string | number | undefined,
  arch?: string
): string | undefined {
  if (rawSyscall === undefined || rawSyscall === null) return undefined;
  const rawStr = String(rawSyscall).trim();
  if (!rawStr) return undefined;

  if (!/^[0-9]+$/.test(rawStr)) {
    return clampString(rawStr, 64)?.toLowerCase();
  }

  const normalizedArch = (arch ?? '').trim().toLowerCase().replace(/^0x/, '');
  let table: Record<string, string> | undefined;
  if (normalizedArch === 'c00000b7' || normalizedArch === 'aarch64' || normalizedArch === 'arm64') {
    table = AUDIT_SYSCALL_NR_AARCH64;
  } else if (
    normalizedArch === '' ||
    normalizedArch === 'c000003e' ||
    normalizedArch === 'x86_64' ||
    normalizedArch === 'amd64' ||
    normalizedArch === 'x64'
  ) {
    table = AUDIT_SYSCALL_NR_X86_64;
  } else {
    return undefined;
  }

  return table[rawStr];
}

function decodeAuditSockaddr(saddrHex: string): {
  destIp?: string | undefined;
  destPort?: number | undefined;
  protocol?: string | undefined;
  unixPath?: string | undefined;
} {
  const cleaned = saddrHex.trim();
  if (!/^[0-9a-fA-F]+$/.test(cleaned) || cleaned.length < 4 || cleaned.length % 2 !== 0) {
    return {};
  }
  const buf = Buffer.from(cleaned, 'hex');
  if (buf.length < 2) return {};
  const family = buf.readUInt16LE(0);

  if (family === 2 && buf.length >= 8) {
    const destPort = buf.readUInt16BE(2);
    const destIp = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
    return { destIp: sanitizeIp(destIp), destPort, protocol: 'tcp' };
  }

  if (family === 10 && buf.length >= 24) {
    const destPort = buf.readUInt16BE(2);
    const groups: string[] = [];
    for (let i = 8; i < 24; i += 2) {
      groups.push(buf.readUInt16BE(i).toString(16));
    }
    const destIp = sanitizeIp(groups.join(':'));
    return { destIp, destPort, protocol: 'tcp' };
  }

  if (family === 1 && buf.length >= 3) {
    let end = 2;
    while (end < buf.length && buf[end] !== 0) {
      end += 1;
    }
    if (end > 2) {
      const unixPath = clampString(buf.subarray(2, end).toString('utf8'), 1024);
      if (unixPath) return { unixPath };
    }
  }

  return {};
}

interface ParsedAuditToken {
  value: string;
  quoted: boolean;
}

interface ParsedAuditFragment {
  recordType: string;
  node: string;
  serial?: string | undefined;
  observedAt: string;
  arch?: string | undefined;
  syscallRaw?: string | number | undefined;
  pid?: number | undefined;
  ppid?: number | undefined;
  uid?: number | undefined;
  gid?: number | undefined;
  comm?: string | undefined;
  exe?: string | undefined;
  cwd?: string | undefined;
  execveArgs?: string[] | undefined;
  proctitle?: string | undefined;
  cmdline?: string | undefined;
  pathName?: string | undefined;
  pathNametype?: string | undefined;
  pathItem?: number | undefined;
  destIp?: string | undefined;
  destPort?: number | undefined;
  protocol?: string | undefined;
  flags?: number | undefined;
  standaloneComplete?: boolean | undefined;
}

function isAuditdJsonRecord(parsed: Record<string, unknown>): boolean {
  if (parsed.event_kind !== undefined || parsed.panoptes_loader_stats === true) {
    return false;
  }
  const typeStr = typeof parsed.type === 'string' ? parsed.type.trim().toUpperCase() : '';
  if (typeStr && AUDIT_SUPPORTED_RECORD_TYPES.has(typeStr)) return true;
  if (parsed.serial !== undefined || parsed.audit_serial !== undefined) return true;
  if (typeof parsed.msg === 'string' && /audit\([0-9]+(?:\.[0-9]+)?:[0-9]+\)/.test(parsed.msg)) {
    return true;
  }
  return false;
}

function parseAuditMsgHeader(msg: string): { observedAt?: string; serial?: string } {
  const m = /audit\(([0-9]+(?:\.[0-9]+)?):([0-9]+)\)/.exec(msg);
  if (!m) return {};
  const out: { observedAt?: string; serial?: string } = {};
  if (m[1]) {
    const epochSec = Number.parseFloat(m[1]);
    if (Number.isFinite(epochSec) && epochSec > 0) {
      out.observedAt = new Date(Math.floor(epochSec * 1000)).toISOString();
    }
  }
  if (m[2]) {
    out.serial = m[2];
  }
  return out;
}

function parseAuditFragment(line: string, ctx: AdapterContext): ParsedAuditFragment | null {
  const trimmed = line.trim();
  if (!trimmed) return null;
  const nowFn = ctx.now ?? (() => new Date());

  if (trimmed.startsWith('{')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return null;
    }
    if (!isObjectRecord(parsed)) return null;

    const rawType = clampString(parsed.type ?? parsed.record_type, 32)?.toUpperCase();
    const recordType = rawType && AUDIT_SUPPORTED_RECORD_TYPES.has(rawType) ? rawType : 'SYSCALL';
    const msgHeader = typeof parsed.msg === 'string' ? parseAuditMsgHeader(parsed.msg) : {};
    const serialRaw = parsed.serial ?? parsed.audit_serial ?? msgHeader.serial;
    const serial =
      typeof serialRaw === 'number' && Number.isFinite(serialRaw)
        ? String(Math.floor(serialRaw))
        : clampString(serialRaw, 64);

    const node = clampString(parsed.host ?? parsed.node, 255) ?? ctx.host;
    const observedAt =
      msgHeader.observedAt ?? normalizeIsoTimestamp(parsed.timestamp ?? parsed.observed_at, nowFn);
    const arch = clampString(parsed.arch ?? parsed.ARCH, 32) ?? ctx.arch;

    let syscallRaw: string | number | undefined;
    if (typeof parsed.syscall === 'string' || typeof parsed.syscall === 'number') {
      syscallRaw = parsed.syscall;
    } else if (typeof parsed.SYSCALL === 'string' || typeof parsed.SYSCALL === 'number') {
      syscallRaw = parsed.SYSCALL;
    } else if (typeof parsed.syscall_nr === 'string' || typeof parsed.syscall_nr === 'number') {
      syscallRaw = parsed.syscall_nr;
    }

    let execveArgs: string[] | undefined;
    if (Array.isArray(parsed.argv)) {
      const cleaned = parsed.argv
        .map((v) => clampString(v, 512))
        .filter((v): v is string => v !== undefined);
      if (cleaned.length > 0) execveArgs = cleaned;
    } else {
      const indexedArgs: Array<[number, string]> = [];
      for (const [k, v] of Object.entries(parsed)) {
        const m = /^a([0-9]+)$/.exec(k);
        if (m?.[1] && typeof v === 'string') {
          const val = clampString(v, 512);
          if (val !== undefined) indexedArgs.push([Number.parseInt(m[1], 10), val]);
        }
      }
      if (indexedArgs.length > 0) {
        indexedArgs.sort((a, b) => a[0] - b[0]);
        execveArgs = indexedArgs.map((entry) => entry[1]);
      }
    }

    const saddrDecoded = typeof parsed.saddr === 'string' ? decodeAuditSockaddr(parsed.saddr) : {};
    const destIp = sanitizeIp(parsed.dest_ip ?? parsed.laddr) ?? saddrDecoded.destIp;
    const destPort = toPort(parsed.dest_port ?? parsed.lport) ?? saddrDecoded.destPort;
    const protocol = clampString(parsed.protocol, 16) ?? saddrDecoded.protocol;
    const pathName = clampString(parsed.path ?? parsed.name, 1024) ?? saddrDecoded.unixPath;

    const fragment: ParsedAuditFragment = {
      recordType,
      node,
      serial,
      observedAt,
      arch,
      syscallRaw,
      pid: parsed.pid !== undefined ? toNonNegInt(parsed.pid) : undefined,
      ppid: parsed.ppid !== undefined ? toNonNegInt(parsed.ppid) : undefined,
      uid: parsed.uid !== undefined ? toNonNegInt(parsed.uid) : undefined,
      gid: parsed.gid !== undefined ? toNonNegInt(parsed.gid) : undefined,
      comm: clampString(parsed.comm, 128),
      exe: clampString(parsed.exe, 1024),
      cwd: clampString(parsed.cwd, 1024),
      execveArgs,
      proctitle: clampString(parsed.proctitle, 4096),
      cmdline: clampString(parsed.cmdline, 4096),
      pathName,
      pathNametype: clampString(parsed.nametype, 32)?.toUpperCase(),
      pathItem: parsed.item !== undefined ? toNonNegInt(parsed.item) : undefined,
      destIp,
      destPort,
      protocol,
      flags:
        typeof parsed.flags === 'number' && Number.isFinite(parsed.flags)
          ? parsed.flags
          : undefined,
      standaloneComplete: serial === undefined,
    };
    return fragment;
  }

  if (!trimmed.includes('type=')) return null;

  const kv = new Map<string, ParsedAuditToken>();
  const tokenRe = /([a-zA-Z0-9_]+)=("([^"]*)"|([^\s]+))/g;
  for (const match of trimmed.matchAll(tokenRe)) {
    const key = match[1];
    const quoted = match[3];
    const bare = match[4];
    if (key) {
      kv.set(key, {
        value: quoted !== undefined ? quoted : (bare ?? ''),
        quoted: quoted !== undefined,
      });
    }
  }

  const recordType = kv.get('type')?.value.toUpperCase() ?? '';
  if (!AUDIT_SUPPORTED_RECORD_TYPES.has(recordType)) {
    return null;
  }

  const msg = kv.get('msg')?.value ?? '';
  const msgHeader = parseAuditMsgHeader(msg);
  const observedAt = msgHeader.observedAt ?? nowFn().toISOString();
  const node = clampString(kv.get('node')?.value, 255) ?? ctx.host;
  const arch = clampString(kv.get('arch')?.value, 32) ?? ctx.arch;

  const decodeField = (tok: ParsedAuditToken | undefined, maxLen: number, forceHex = false) => {
    if (!tok) return undefined;
    const text = tok.quoted ? stripControlChars(tok.value) : decodeAuditHex(tok.value, forceHex);
    return clampString(text, maxLen);
  };

  let execveArgs: string[] | undefined;
  if (recordType === 'EXECVE') {
    const indexedArgs: Array<[number, string]> = [];
    for (const [k, tok] of kv.entries()) {
      const m = /^a([0-9]+)$/.exec(k);
      if (m?.[1]) {
        const val = decodeField(tok, 512);
        if (val !== undefined) indexedArgs.push([Number.parseInt(m[1], 10), val]);
      }
    }
    if (indexedArgs.length > 0) {
      indexedArgs.sort((a, b) => a[0] - b[0]);
      execveArgs = indexedArgs.map((entry) => entry[1]);
    }
  }

  const saddrTok = kv.get('saddr');
  const saddrDecoded = saddrTok ? decodeAuditSockaddr(saddrTok.value) : {};
  const destIp =
    sanitizeIp(kv.get('laddr')?.value ?? kv.get('dest_ip')?.value) ?? saddrDecoded.destIp;
  const destPort =
    toPort(kv.get('lport')?.value ?? kv.get('dest_port')?.value) ?? saddrDecoded.destPort;
  const protocol = clampString(kv.get('saddr_fam')?.value, 16) ?? saddrDecoded.protocol;

  const nameTok = kv.get('name');
  const pathName =
    (nameTok && nameTok.value !== '(null)' ? decodeField(nameTok, 1024) : undefined) ??
    saddrDecoded.unixPath;

  return {
    recordType,
    node,
    serial: msgHeader.serial,
    observedAt,
    arch,
    syscallRaw: kv.get('syscall')?.value,
    pid: kv.has('pid') ? toNonNegInt(kv.get('pid')?.value) : undefined,
    ppid: kv.has('ppid') ? toNonNegInt(kv.get('ppid')?.value) : undefined,
    uid: kv.has('uid') ? toNonNegInt(kv.get('uid')?.value) : undefined,
    gid: kv.has('gid') ? toNonNegInt(kv.get('gid')?.value) : undefined,
    comm: decodeField(kv.get('comm'), 128),
    exe: decodeField(kv.get('exe'), 1024),
    cwd: decodeField(kv.get('cwd'), 1024),
    execveArgs,
    proctitle: decodeField(kv.get('proctitle'), 4096, true),
    pathName,
    pathNametype: clampString(kv.get('nametype')?.value, 32)?.toUpperCase(),
    pathItem: kv.has('item') ? toNonNegInt(kv.get('item')?.value) : undefined,
    destIp,
    destPort,
    protocol,
    standaloneComplete: msgHeader.serial === undefined,
  };
}

interface PendingAuditEvent {
  readonly key: string;
  readonly sensorId: string;
  updatedAtMs: number;
  host: string;
  observedAt: string;
  hasSyscall: boolean;
  syscallName?: string | undefined;
  unknownNumericSyscall: boolean;
  pid: number;
  ppid: number;
  uid: number;
  gid: number;
  comm?: string | undefined;
  exe?: string | undefined;
  cwd?: string | undefined;
  execveArgs?: string[] | undefined;
  cmdline?: string | undefined;
  proctitle?: string | undefined;
  paths: Array<{ name: string; nametype?: string | undefined; item?: number | undefined }>;
  destIp?: string | undefined;
  destPort?: number | undefined;
  protocol?: string | undefined;
  flags?: number | undefined;
}

function applyAuditFragment(
  entry: PendingAuditEvent,
  frag: ParsedAuditFragment,
  nowMs: number
): void {
  entry.updatedAtMs = nowMs;
  if (frag.node) entry.host = frag.node;
  if (frag.observedAt && !entry.hasSyscall) entry.observedAt = frag.observedAt;

  if (frag.recordType === 'SYSCALL') {
    entry.hasSyscall = true;
    entry.observedAt = frag.observedAt;
    if (frag.pid !== undefined) entry.pid = frag.pid;
    if (frag.ppid !== undefined) entry.ppid = frag.ppid;
    if (frag.uid !== undefined) entry.uid = frag.uid;
    if (frag.gid !== undefined) entry.gid = frag.gid;
    if (frag.comm !== undefined) entry.comm = frag.comm;
    if (frag.exe !== undefined) entry.exe = frag.exe;
    if (frag.flags !== undefined) entry.flags = frag.flags;
    if (frag.syscallRaw !== undefined && String(frag.syscallRaw).trim() !== '') {
      const resolved = resolveAuditSyscallName(frag.syscallRaw, frag.arch);
      if (resolved) {
        entry.syscallName = resolved;
        entry.unknownNumericSyscall = false;
      } else {
        entry.unknownNumericSyscall = true;
      }
    }
  } else {
    if (frag.pid !== undefined && entry.pid === 0) entry.pid = frag.pid;
    if (frag.ppid !== undefined && entry.ppid === 0) entry.ppid = frag.ppid;
    if (frag.uid !== undefined && entry.uid === 0) entry.uid = frag.uid;
    if (frag.gid !== undefined && entry.gid === 0) entry.gid = frag.gid;
    if (frag.comm !== undefined && entry.comm === undefined) entry.comm = frag.comm;
    if (frag.exe !== undefined && entry.exe === undefined) entry.exe = frag.exe;
    if (frag.syscallRaw !== undefined && entry.syscallName === undefined) {
      const resolved = resolveAuditSyscallName(frag.syscallRaw, frag.arch);
      if (resolved) entry.syscallName = resolved;
    }
  }

  if (frag.cwd !== undefined) entry.cwd = frag.cwd;
  if (frag.execveArgs && frag.execveArgs.length > 0) entry.execveArgs = frag.execveArgs;
  if (frag.cmdline !== undefined) entry.cmdline = frag.cmdline;
  if (frag.proctitle !== undefined) entry.proctitle = frag.proctitle;
  if (frag.pathName !== undefined) {
    entry.paths.push({
      name: frag.pathName,
      nametype: frag.pathNametype,
      item: frag.pathItem,
    });
  }
  if (frag.destIp !== undefined) entry.destIp = frag.destIp;
  if (frag.destPort !== undefined) entry.destPort = frag.destPort;
  if (frag.protocol !== undefined) entry.protocol = frag.protocol;
}

function selectBestAuditTargetPath(entry: PendingAuditEvent): string | undefined {
  if (entry.paths.length === 0) return undefined;
  const preferred =
    entry.paths.find((p) => p.nametype && p.nametype !== 'PARENT') ??
    entry.paths.find((p) => p.nametype !== 'PARENT') ??
    entry.paths[0];
  if (!preferred) return undefined;
  const rawPath = preferred.name;
  if (!rawPath.startsWith('/') && entry.cwd && entry.cwd.startsWith('/')) {
    return clampString(posix.resolve(entry.cwd, rawPath), 1024) ?? rawPath;
  }
  return rawPath;
}

function finalizePendingAuditEvent(entry: PendingAuditEvent): NormalizedEdrEvent | null {
  if (entry.unknownNumericSyscall) {
    return null;
  }
  const syscallName =
    entry.syscallName ?? (entry.execveArgs && entry.execveArgs.length > 0 ? 'execve' : undefined);
  if (!syscallName) {
    return null;
  }

  const eventKind = mapSyscallToEventKind(syscallName);
  const cmdline =
    entry.cmdline ??
    (entry.execveArgs && entry.execveArgs.length > 0
      ? clampString(entry.execveArgs.join(' '), 4096)
      : undefined) ??
    entry.proctitle;
  const targetPath = selectBestAuditTargetPath(entry);
  const exe = entry.exe ?? (eventKind === 'process_exec' ? targetPath : undefined);

  return buildNormalizedEvent(
    {
      producer: 'auditd',
      event_kind: eventKind,
      host: entry.host,
      sensor_id: entry.sensorId,
      observed_at: entry.observedAt,
      pid: entry.pid,
      ppid: entry.ppid,
      uid: entry.uid,
      gid: entry.gid,
      comm: entry.comm ?? 'unknown',
    },
    {
      exe,
      cmdline,
      cwd: entry.cwd,
      target_path: targetPath,
      dest_ip: entry.destIp,
      dest_port: entry.destPort,
      protocol: entry.protocol,
      syscall: clampString(syscallName, 64),
      flags: entry.flags,
    }
  );
}

export class AuditdEventAssembler {
  private readonly pending = new Map<string, PendingAuditEvent>();
  private readonly maxPendingEntries: number;
  private readonly ttlMs: number;

  constructor(options: { maxPendingEntries?: number; ttlMs?: number } = {}) {
    const maxEntries = options.maxPendingEntries ?? DEFAULT_AUDITD_MAX_PENDING;
    const ttl = options.ttlMs ?? DEFAULT_AUDITD_TTL_MS;
    if (!Number.isInteger(maxEntries) || maxEntries < 1 || maxEntries > 100_000) {
      throw new Error('Auditd maxPendingEntries must be an integer between 1 and 100,000.');
    }
    if (!Number.isFinite(ttl) || ttl < 0 || ttl > 300_000) {
      throw new Error('Auditd ttlMs must be between 0 and 300,000 ms.');
    }
    this.maxPendingEntries = maxEntries;
    this.ttlMs = Math.floor(ttl);
  }

  get pendingCount(): number {
    return this.pending.size;
  }

  flushExpired(nowMs = Date.now()): NormalizedEdrEvent[] {
    const emitted: NormalizedEdrEvent[] = [];
    for (const [key, entry] of this.pending.entries()) {
      if (nowMs - entry.updatedAtMs >= this.ttlMs) {
        this.pending.delete(key);
        const ev = finalizePendingAuditEvent(entry);
        if (ev) emitted.push(ev);
      }
    }
    return emitted;
  }

  flushAll(): NormalizedEdrEvent[] {
    const emitted: NormalizedEdrEvent[] = [];
    for (const entry of this.pending.values()) {
      const ev = finalizePendingAuditEvent(entry);
      if (ev) emitted.push(ev);
    }
    this.pending.clear();
    return emitted;
  }

  ingest(line: string, ctx: AdapterContext): { handled: boolean; events: NormalizedEdrEvent[] } {
    const nowMs = (ctx.now ?? (() => new Date()))().getTime();
    const events = this.flushExpired(nowMs);
    const frag = parseAuditFragment(line, ctx);
    if (!frag) {
      return { handled: false, events };
    }

    if (frag.standaloneComplete || !frag.serial) {
      if (frag.recordType === 'EOE') {
        return { handled: true, events };
      }
      const single: PendingAuditEvent = {
        key: `${frag.node}\u0000standalone`,
        sensorId: ctx.sensorId,
        updatedAtMs: nowMs,
        host: frag.node,
        observedAt: frag.observedAt,
        hasSyscall: false,
        unknownNumericSyscall: false,
        pid: 0,
        ppid: 0,
        uid: 0,
        gid: 0,
        paths: [],
      };
      applyAuditFragment(single, frag, nowMs);
      const finalized = finalizePendingAuditEvent(single);
      if (finalized) events.push(finalized);
      return { handled: true, events };
    }

    const key = `${frag.node}\u0000${frag.serial}`;
    if (frag.recordType === 'EOE') {
      const existing = this.pending.get(key);
      if (existing) {
        this.pending.delete(key);
        const finalized = finalizePendingAuditEvent(existing);
        if (finalized) events.push(finalized);
      }
      return { handled: true, events };
    }

    let entry = this.pending.get(key);
    if (!entry) {
      entry = {
        key,
        sensorId: ctx.sensorId,
        updatedAtMs: nowMs,
        host: frag.node,
        observedAt: frag.observedAt,
        hasSyscall: false,
        unknownNumericSyscall: false,
        pid: 0,
        ppid: 0,
        uid: 0,
        gid: 0,
        paths: [],
      };
    } else {
      // Refresh insertion order so capacity eviction removes the stalest event first.
      this.pending.delete(key);
    }
    applyAuditFragment(entry, frag, nowMs);
    this.pending.set(key, entry);

    while (this.pending.size > this.maxPendingEntries) {
      const oldestKey = this.pending.keys().next().value;
      if (oldestKey === undefined) break;
      const oldest = this.pending.get(oldestKey);
      this.pending.delete(oldestKey);
      if (oldest) {
        const finalized = finalizePendingAuditEvent(oldest);
        if (finalized) events.push(finalized);
      }
    }

    return { handled: true, events };
  }
}

export function parseAuditdLine(line: string, ctx: AdapterContext): NormalizedEdrEvent | null {
  const frag = parseAuditFragment(line, ctx);
  if (!frag || frag.recordType === 'EOE') return null;
  const nowMs = (ctx.now ?? (() => new Date()))().getTime();
  const single: PendingAuditEvent = {
    key: `${frag.node}\u0000${frag.serial ?? 'single'}`,
    sensorId: ctx.sensorId,
    updatedAtMs: nowMs,
    host: frag.node,
    observedAt: frag.observedAt,
    hasSyscall: false,
    unknownNumericSyscall: false,
    pid: 0,
    ppid: 0,
    uid: 0,
    gid: 0,
    paths: [],
  };
  applyAuditFragment(single, frag, nowMs);
  return finalizePendingAuditEvent(single);
}

/**
 * Adapter 4b: Read-only Linux /proc snapshot fallback collector.
 * Extracts container IDs and runtimes from cgroup v1/v2 lines and emits events for new PIDs.
 */
export function extractContainerIdentityFromCgroup(
  cgroupText: string
): ContainerIdentity | undefined {
  const patterns: Array<{ re: RegExp; runtime: string }> = [
    { re: /(?:cri-containerd|containerd)-([0-9a-f]{12,64})\.scope/i, runtime: 'containerd' },
    { re: /crio-([0-9a-f]{12,64})\.scope/i, runtime: 'crio' },
    { re: /docker-([0-9a-f]{12,64})\.scope/i, runtime: 'docker' },
    { re: /libpod-([0-9a-f]{12,64})\.scope/i, runtime: 'podman' },
    { re: /\/containerd\/([0-9a-f]{12,64})/i, runtime: 'containerd' },
    { re: /\/crio\/([0-9a-f]{12,64})/i, runtime: 'crio' },
    { re: /\/docker\/([0-9a-f]{12,64})/i, runtime: 'docker' },
    { re: /\/kubepods[^\n]*\/([0-9a-f]{64})/i, runtime: 'kubernetes' },
  ];
  for (const { re, runtime } of patterns) {
    const m = re.exec(cgroupText);
    if (m?.[1]) {
      return {
        container_id: m[1].slice(0, 64).toLowerCase(),
        container_runtime: runtime,
      };
    }
  }
  return undefined;
}

export function extractContainerIdFromCgroup(cgroupText: string): string | undefined {
  return extractContainerIdentityFromCgroup(cgroupText)?.container_id;
}

export function collectProcSnapshot(
  procRoot: string,
  seenPids: Map<number, string>,
  ctx: AdapterContext
): NormalizedEdrEvent[] {
  const nowFn = ctx.now ?? (() => new Date());
  const observedAt = nowFn().toISOString();
  const events: NormalizedEdrEvent[] = [];

  let entries: string[];
  try {
    entries = readdirSync(procRoot);
  } catch {
    return events;
  }

  const activePids = new Set<number>();

  for (const entry of entries) {
    if (!/^[0-9]+$/.test(entry)) continue;
    const pid = Number.parseInt(entry, 10);
    if (!Number.isFinite(pid) || pid <= 0) continue;
    activePids.add(pid);

    const pidDir = join(procRoot, entry);
    let comm = 'unknown';
    let ppid = 0;
    let uid = 0;
    let gid = 0;
    let startToken = String(pid);

    try {
      const statLine = readFileSync(join(pidDir, 'stat'), 'utf8');
      const lparen = statLine.indexOf('(');
      const rparen = statLine.lastIndexOf(')');
      if (lparen >= 0 && rparen > lparen) {
        comm = clampString(statLine.slice(lparen + 1, rparen), 128) ?? 'unknown';
        const rest = statLine
          .slice(rparen + 2)
          .trim()
          .split(/\s+/);
        ppid = toNonNegInt(rest[1]);
        if (rest[19]) {
          startToken = `${pid}:${rest[19]}`;
        }
      }
    } catch {
      continue;
    }

    if (seenPids.get(pid) === startToken) {
      continue;
    }
    seenPids.set(pid, startToken);

    try {
      const statusText = readFileSync(join(pidDir, 'status'), 'utf8');
      const uidMatch = /^Uid:\s+([0-9]+)/m.exec(statusText);
      const gidMatch = /^Gid:\s+([0-9]+)/m.exec(statusText);
      if (uidMatch?.[1]) uid = toNonNegInt(uidMatch[1]);
      if (gidMatch?.[1]) gid = toNonNegInt(gidMatch[1]);
    } catch {
      // Best-effort read-only enrichment.
    }

    let cmdline: string | undefined;
    try {
      const rawCmd = readFileSync(join(pidDir, 'cmdline'));
      const joined = rawCmd
        .toString('utf8')
        .split('\0')
        .filter((s) => s.length > 0)
        .join(' ');
      cmdline = clampString(joined, 4096);
    } catch {
      // Ignore kernel threads with empty cmdline.
    }

    let exe: string | undefined;
    try {
      exe = clampString(readlinkSync(join(pidDir, 'exe')), 1024);
    } catch {
      // Permission denied or kernel thread.
    }

    let containerId: string | undefined;
    let containerRuntime: string | undefined;
    let cgroupId: string | undefined;
    try {
      const cg = readFileSync(join(pidDir, 'cgroup'), 'utf8');
      const identity = extractContainerIdentityFromCgroup(cg);
      containerId = identity?.container_id;
      containerRuntime = identity?.container_runtime;
      const firstLine = cg.split('\n')[0];
      if (firstLine) cgroupId = clampString(firstLine, 256);
    } catch {
      // Optional cgroup metadata.
    }

    const isDriftExec =
      exe !== undefined &&
      (exe.startsWith('/tmp/') || exe.startsWith('/dev/shm/') || exe.startsWith('/var/tmp/'));

    events.push(
      buildNormalizedEvent(
        {
          producer: 'auditd',
          event_kind: isDriftExec ? 'container_drift' : 'process_exec',
          host: ctx.host,
          sensor_id: ctx.sensorId,
          observed_at: observedAt,
          pid,
          ppid,
          uid,
          gid,
          comm,
        },
        {
          exe,
          cmdline,
          cgroup_id: cgroupId,
          container_id: containerId,
          container_runtime: containerRuntime,
          syscall: 'proc_snapshot',
        }
      )
    );
  }

  for (const tracked of seenPids.keys()) {
    if (!activePids.has(tracked)) {
      seenPids.delete(tracked);
    }
  }

  return events;
}

export function parseStreamLine(
  line: string,
  mode: CollectorMode,
  ctx: AdapterContext
): NormalizedEdrEvent | null {
  const trimmed = line.trim();
  if (!trimmed) return null;

  if (mode === 'auditd') {
    return parseAuditdLine(trimmed, ctx);
  }

  if (trimmed.startsWith('{')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return null;
    }

    if (mode === 'ebpf') return parseNativeEbpfRecord(parsed, ctx);
    if (mode === 'tetragon') return parseTetragonRecord(parsed, ctx);
    if (mode === 'falco') return parseFalcoRecord(parsed, ctx);

    // mode === 'auto': detect JSON format deterministically.
    if (isObjectRecord(parsed) && isAuditdJsonRecord(parsed)) {
      return parseAuditdLine(trimmed, ctx);
    }
    return (
      parseTetragonRecord(parsed, ctx) ??
      parseFalcoRecord(parsed, ctx) ??
      parseNativeEbpfRecord(parsed, ctx) ??
      parseAuditdLine(trimmed, ctx)
    );
  }

  if (mode === 'auto') {
    return parseAuditdLine(trimmed, ctx);
  }
  return null;
}

// ---------------------------------------------------------------------------
// HTTP delivery with gzip, SSRF pin, redirect block, and exponential jitter
// ---------------------------------------------------------------------------

function parseRetryAfterMs(headerVal: string | null, maxBackoffMs: number): number | undefined {
  if (!headerVal) return undefined;
  const trimmed = headerVal.trim();
  if (/^[0-9]+$/.test(trimmed)) {
    return Math.min(maxBackoffMs, Number.parseInt(trimmed, 10) * 1000);
  }
  const dateMs = Date.parse(trimmed);
  if (!Number.isNaN(dateMs)) {
    const delta = dateMs - Date.now();
    if (delta > 0) return Math.min(maxBackoffMs, delta);
  }
  return undefined;
}

function isRetryableStatus(status: number): boolean {
  return status === 429 || status >= 500;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface PinnedAddress {
  readonly address: string;
  readonly family: 4 | 6;
}

function toPinnedAddresses(ips: readonly string[]): PinnedAddress[] {
  const out: PinnedAddress[] = [];
  for (const ip of ips) {
    const fam = isIP(ip);
    if (fam === 4 || fam === 6) {
      out.push({ address: ip, family: fam });
    }
  }
  return out;
}

function createPinnedLookup(pinned: readonly PinnedAddress[]): LookupFunction {
  return (_hostname, options, callback) => {
    const rawFamily = options.family;
    const requestedFamily =
      rawFamily === 4 || rawFamily === 'IPv4'
        ? 4
        : rawFamily === 6 || rawFamily === 'IPv6'
          ? 6
          : undefined;
    const wantAll = options.all === true;
    const matching =
      requestedFamily !== undefined
        ? pinned.filter((entry) => entry.family === requestedFamily)
        : pinned;
    if (matching.length === 0) {
      const err = new Error(
        'No validated IP address available for requested address family.'
      ) as NodeJS.ErrnoException;
      err.code = 'ENOTFOUND';
      process.nextTick(() => callback(err, wantAll ? [] : '', 0));
      return;
    }
    if (wantAll) {
      const allAddrs: LookupAddress[] = matching.map((entry) => ({
        address: entry.address,
        family: entry.family,
      }));
      process.nextTick(() => callback(null, allAddrs));
      return;
    }
    const chosen = matching[0]!;
    process.nextTick(() => callback(null, chosen.address, chosen.family));
  };
}

async function postWithPinnedIp(
  url: string,
  body: Buffer,
  headers: Record<string, string>,
  timeoutMs: number,
  validation: EndpointValidationOptions
): Promise<{ status: number; retryAfter: string | null }> {
  // Re-validate DNS and pin the connect socket strictly to the validated IP(s)
  // to eliminate DNS-rebinding TOCTOU between startup validation and connect().
  const validated = await validateEndpointUrl(url, validation);
  const pinned = toPinnedAddresses(validated.resolvedIps);
  if (pinned.length === 0) {
    throw new Error(`Endpoint "${validated.hostname}" did not resolve to any valid IP address.`);
  }

  const parsed = new URL(url);
  const isHttps = parsed.protocol === 'https:';
  const rawHost = parsed.hostname.replace(/^\[|\]$/g, '');
  const port = parsed.port ? Number.parseInt(parsed.port, 10) : isHttps ? 443 : 80;
  const path = `${parsed.pathname}${parsed.search}`;
  const lookup = createPinnedLookup(pinned);
  const signal = AbortSignal.timeout(timeoutMs);

  return new Promise((resolve, reject) => {
    let settled = false;
    const finishOk = (status: number, retryAfter: string | null) => {
      if (settled) return;
      settled = true;
      resolve({ status, retryAfter });
    };
    const finishErr = (err: unknown) => {
      if (settled) return;
      settled = true;
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const requestHeaders: Record<string, string | number> = {
      ...headers,
      'content-length': body.byteLength,
    };

    const req = isHttps
      ? httpsRequest({
          hostname: rawHost,
          port,
          path,
          method: 'POST',
          headers: requestHeaders,
          agent: false,
          lookup,
          signal,
          ...(isIP(rawHost) === 0 ? { servername: rawHost } : {}),
        })
      : httpRequest({
          hostname: rawHost,
          port,
          path,
          method: 'POST',
          headers: requestHeaders,
          agent: false,
          lookup,
          signal,
        });

    req.on('response', (res: IncomingMessage) => {
      const status = res.statusCode ?? 0;
      const rawRetryAfter = res.headers['retry-after'];
      const retryAfter: string | null =
        typeof rawRetryAfter === 'string'
          ? rawRetryAfter
          : Array.isArray(rawRetryAfter)
            ? (rawRetryAfter[0] ?? null)
            : null;
      res.resume();
      res.on('end', () => finishOk(status, retryAfter));
      res.on('close', () => finishOk(status, retryAfter));
      res.on('error', () => finishOk(status, retryAfter));
    });

    req.on('error', (err) => finishErr(err));
    req.end(body);
  });
}

function isNonRetryableDeliveryError(message: string): boolean {
  return (
    message.includes('Refused unexpected HTTP') ||
    message.includes('blocked link-local, metadata, or reserved IP') ||
    message.includes('not in PANOPTES_EDR_ALLOWED_HOSTS') ||
    message.includes('Plaintext http://') ||
    message.includes('PANOPTES_EDR_ALLOW_INSECURE_HTTP') ||
    message.includes('requires https://') ||
    message.includes('resolved to private IP') ||
    message.includes('resolved to loopback IP') ||
    message.includes('credentials in PANOPTES_EDR_ENDPOINT') ||
    message.includes('Unsupported endpoint scheme') ||
    message.includes('HTTP 400') ||
    message.includes('HTTP 401') ||
    message.includes('HTTP 403') ||
    message.includes('HTTP 413') ||
    message.includes('HTTP 415')
  );
}

export async function postJsonWithRetry(
  url: string,
  payload: unknown,
  options: {
    token: string;
    gzip: boolean;
    timeoutMs: number;
    maxRetries: number;
    baseBackoffMs: number;
    maxBackoffMs: number;
    fetchFn?: typeof fetch;
    sleepFn?: (ms: number) => Promise<void>;
    randomFn?: () => number;
    allowPrivateEndpoint?: boolean;
    allowInsecureHttp?: boolean;
    allowedHosts?: readonly string[];
    resolveHost?: (host: string) => Promise<Array<{ address: string; family: number }>>;
  }
): Promise<{ ok: true; status: number; attempts: number }> {
  const sleepImpl = options.sleepFn ?? defaultSleep;
  const randomImpl = options.randomFn ?? Math.random;

  const jsonBuffer = Buffer.from(JSON.stringify(payload), 'utf8');
  const shouldCompress = options.gzip && jsonBuffer.length >= 256;
  const body = shouldCompress ? await gzipAsync(jsonBuffer) : jsonBuffer;

  const headers: Record<string, string> = {
    'content-type': 'application/json',
    authorization: `Bearer ${options.token}`,
    'user-agent': `panoptes-edr-sensor/${SENSOR_VERSION}`,
  };
  if (shouldCompress) {
    headers['content-encoding'] = 'gzip';
  }

  let lastError: Error | undefined;
  const totalAttempts = Math.max(1, options.maxRetries + 1);

  for (let attempt = 0; attempt < totalAttempts; attempt += 1) {
    try {
      let status: number;
      let retryAfterHeader: string | null;

      if (options.fetchFn) {
        const response = await options.fetchFn(url, {
          method: 'POST',
          headers,
          body,
          redirect: 'manual',
          signal: AbortSignal.timeout(options.timeoutMs),
        });
        status = response.status;
        retryAfterHeader = response.headers.get('retry-after');
      } else {
        const validationOpts: EndpointValidationOptions = {};
        if (options.allowPrivateEndpoint !== undefined) {
          validationOpts.allowPrivateEndpoint = options.allowPrivateEndpoint;
        }
        if (options.allowInsecureHttp !== undefined) {
          validationOpts.allowInsecureHttp = options.allowInsecureHttp;
        }
        if (options.allowedHosts !== undefined) {
          validationOpts.allowedHosts = options.allowedHosts;
        }
        if (options.resolveHost !== undefined) {
          validationOpts.resolveHost = options.resolveHost;
        }
        const pinnedRes = await postWithPinnedIp(
          url,
          body,
          headers,
          options.timeoutMs,
          validationOpts
        );
        status = pinnedRes.status;
        retryAfterHeader = pinnedRes.retryAfter;
      }

      if (status >= 300 && status < 400) {
        throw new Error(`Refused unexpected HTTP ${status} redirect from endpoint.`);
      }

      if (status >= 200 && status < 300) {
        return { ok: true, status, attempts: attempt + 1 };
      }

      const retryable = isRetryableStatus(status);
      const err = new Error(`Panoptes API rejected request with HTTP ${status}.`);
      if (!retryable || attempt === totalAttempts - 1) {
        throw err;
      }

      const retryAfter = parseRetryAfterMs(retryAfterHeader, options.maxBackoffMs);
      const exp = Math.min(options.maxBackoffMs, options.baseBackoffMs * 2 ** attempt);
      const jitterFactor = 0.5 + 0.5 * Math.min(1, Math.max(0, randomImpl()));
      const delayMs = retryAfter ?? Math.max(1, Math.floor(exp * jitterFactor));
      await sleepImpl(delayMs);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const safeErr = new Error(scrubSecret(message, options.token));
      if (isNonRetryableDeliveryError(safeErr.message)) {
        throw safeErr;
      }
      lastError = safeErr;
      if (attempt < totalAttempts - 1) {
        const exp = Math.min(options.maxBackoffMs, options.baseBackoffMs * 2 ** attempt);
        const jitterFactor = 0.5 + 0.5 * Math.min(1, Math.max(0, randomImpl()));
        await sleepImpl(Math.max(1, Math.floor(exp * jitterFactor)));
      }
    }
  }

  throw lastError ?? new Error('Delivery failed after maximum retries.');
}

// ---------------------------------------------------------------------------
// Collector Daemon Lifecycle
// ---------------------------------------------------------------------------

function modeToProducer(mode: CollectorMode): EdrProducer {
  if (mode === 'tetragon') return 'tetragon';
  if (mode === 'falco') return 'falco';
  if (mode === 'auditd' || mode === 'proc') return 'auditd';
  return 'panoptes_ebpf';
}

export class EdrCollectorAgent {
  private readonly config: CollectorConfig;
  private readonly deps: CollectorDependencies;
  private readonly queue: BoundedRingQueue<NormalizedEdrEvent>;
  private readonly deduplicator: SlidingWindowBurstDeduplicator;
  private readonly auditdAssembler: AuditdEventAssembler;
  private readonly seenPids = new Map<number, string>();
  private readonly cgroupCache = new Map<string, ContainerIdentity>();
  private validatedEndpoint: ValidatedEndpoint | undefined;

  private deliveredTotal = 0;
  private parseErrorsTotal = 0;
  private deliveryFailuresTotal = 0;
  private heartbeatsSentTotal = 0;
  private consecutiveFailures = 0;
  private oversizedDroppedTotal = 0;
  private kernelRingbufDroppedTotal = 0;
  private lastLoaderRingbufDropped = 0;

  private running = false;
  private activeFlushPromise: Promise<number> | undefined;
  private flushTimer: ReturnType<typeof setInterval> | undefined;
  private heartbeatTimer: ReturnType<typeof setInterval> | undefined;
  private procTimer: ReturnType<typeof setInterval> | undefined;
  private fileTailTimer: ReturnType<typeof setInterval> | undefined;
  private loaderProc: ChildProcess | undefined;
  private unixSocket: Socket | undefined;
  private fileReadStream: ReadStream | undefined;
  private readonly readlines = new Set<ReadlineInterface>();

  constructor(config: CollectorConfig, deps: CollectorDependencies = {}) {
    this.config = config;
    this.deps = deps;
    this.queue = new BoundedRingQueue<NormalizedEdrEvent>(config.queueCapacity);
    this.deduplicator = new SlidingWindowBurstDeduplicator(
      config.dedupWindowMs ?? DEFAULT_DEDUP_WINDOW_MS,
      config.dedupMaxEntries ?? DEFAULT_DEDUP_MAX_ENTRIES
    );
    this.auditdAssembler = new AuditdEventAssembler({
      maxPendingEntries: config.auditdMaxPending ?? DEFAULT_AUDITD_MAX_PENDING,
      ttlMs: config.auditdTtlMs ?? DEFAULT_AUDITD_TTL_MS,
    });
  }

  private buildAdapterContext(): AdapterContext {
    const adapterCtx: AdapterContext = {
      host: this.config.hostname,
      sensorId: this.config.sensorKey,
      arch: this.config.arch,
      procRoot: this.config.procRoot,
      cgroupCache: this.cgroupCache,
    };
    if (this.deps.nowFn) {
      adapterCtx.now = this.deps.nowFn;
    }
    return adapterCtx;
  }

  private log(level: 'info' | 'warn' | 'error', message: string): void {
    const safe = scrubSecret(message, this.config.token);
    if (this.deps.logFn) {
      this.deps.logFn(level, safe);
      return;
    }
    const line = JSON.stringify({
      ts: (this.deps.nowFn ?? (() => new Date()))().toISOString(),
      level,
      component: 'panoptes-edr-sensor',
      msg: safe,
    });
    if (level === 'error') {
      process.stderr.write(`${line}\n`);
    } else {
      process.stdout.write(`${line}\n`);
    }
  }

  private touchHealthcheck(): void {
    if (!this.config.healthcheckFile) return;
    try {
      writeFileSync(this.config.healthcheckFile, `${Date.now()}\n`, { mode: 0o600 });
    } catch {
      // Non-fatal if healthcheck path is unavailable.
    }
  }

  getStats(): CollectorStats {
    return {
      enqueued: this.queue.enqueuedTotal,
      droppedQueueFull: this.queue.droppedTotal,
      droppedOversized: this.oversizedDroppedTotal,
      kernelRingbufDropped: this.kernelRingbufDroppedTotal,
      deduped: this.deduplicator.dedupedTotal,
      delivered: this.deliveredTotal,
      parseErrors: this.parseErrorsTotal,
      deliveryFailures: this.deliveryFailuresTotal,
      heartbeatsSent: this.heartbeatsSentTotal,
      consecutiveFailures: this.consecutiveFailures,
      queueSize: this.queue.size,
      queueCapacity: this.queue.capacity,
    };
  }

  buildHeartbeatPayload(): SensorHeartbeatPayload {
    const producer = modeToProducer(this.config.mode);
    const totalDropped =
      this.queue.droppedTotal + this.kernelRingbufDroppedTotal + this.oversizedDroppedTotal;
    const status = this.consecutiveFailures > 0 || totalDropped > 0 ? 'degraded' : 'online';
    return {
      sensor_key: this.config.sensorKey,
      producer,
      hostname: this.config.hostname,
      os_kernel: this.config.osKernel,
      arch: this.config.arch,
      sensor_version: SENSOR_VERSION,
      status,
      ebpf_programs: producer === 'panoptes_ebpf' ? [...DEFAULT_EBPF_PROGRAMS] : [],
      events_ingested: this.deliveredTotal,
      events_dropped: totalDropped,
      labels: {
        ...this.config.labels,
        mode: this.config.mode,
        events_deduped: String(this.deduplicator.dedupedTotal),
        events_dropped: String(totalDropped),
        kernel_ringbuf_dropped: String(this.kernelRingbufDroppedTotal),
        dedup_window_ms: String(this.deduplicator.windowMs),
      },
    };
  }

  async initialize(): Promise<ValidatedEndpoint> {
    const validateOpts: EndpointValidationOptions = {
      allowPrivateEndpoint: this.config.allowPrivateEndpoint,
      allowInsecureHttp: this.config.allowInsecureHttp === true,
      allowedHosts: this.config.allowedHosts,
    };
    if (this.deps.resolveHost) {
      validateOpts.resolveHost = this.deps.resolveHost;
    }
    this.validatedEndpoint = await validateEndpointUrl(this.config.endpoint, validateOpts);
    this.touchHealthcheck();
    return this.validatedEndpoint;
  }

  private enqueueWithDedup(event: NormalizedEdrEvent): boolean {
    const parsedMs = Date.parse(event.observed_at);
    const nowMs = Number.isNaN(parsedMs)
      ? (this.deps.nowFn ?? (() => new Date()))().getTime()
      : parsedMs;
    if (this.deduplicator.shouldSuppress(event, nowMs)) {
      return false;
    }
    this.queue.push(event);
    return true;
  }

  private recordLoaderStats(stats: LoaderStatsRecord): void {
    const reported = stats.ringbuf_dropped;
    if (reported >= this.lastLoaderRingbufDropped) {
      this.kernelRingbufDroppedTotal += reported - this.lastLoaderRingbufDropped;
    } else {
      // Counter reset indicates a fresh loader process instance.
      this.kernelRingbufDroppedTotal += reported;
    }
    this.lastLoaderRingbufDropped = reported;
  }

  ingestLine(line: string): boolean {
    const trimmed = line.trim();
    if (!trimmed) return false;

    const loaderStats = parseLoaderStatsLine(trimmed);
    if (loaderStats) {
      this.recordLoaderStats(loaderStats);
      return false;
    }

    const adapterCtx = this.buildAdapterContext();

    if (this.config.mode === 'auditd') {
      const assembled = this.auditdAssembler.ingest(trimmed, adapterCtx);
      for (const ev of assembled.events) {
        this.enqueueWithDedup(ev);
      }
      if (!assembled.handled) {
        this.parseErrorsTotal += 1;
        return false;
      }
      return assembled.events.length > 0;
    }

    if (this.config.mode === 'auto') {
      let maybeAuditd = !trimmed.startsWith('{') && trimmed.includes('type=');
      if (!maybeAuditd && trimmed.startsWith('{')) {
        try {
          const parsed: unknown = JSON.parse(trimmed);
          if (isObjectRecord(parsed) && isAuditdJsonRecord(parsed)) {
            maybeAuditd = true;
          }
        } catch {
          // Handled below by parseStreamLine.
        }
      }
      if (maybeAuditd) {
        const assembled = this.auditdAssembler.ingest(trimmed, adapterCtx);
        for (const ev of assembled.events) {
          this.enqueueWithDedup(ev);
        }
        if (assembled.handled) {
          return assembled.events.length > 0;
        }
      }
    }

    const event = parseStreamLine(trimmed, this.config.mode, adapterCtx);
    if (!event) {
      this.parseErrorsTotal += 1;
      return false;
    }
    this.enqueueWithDedup(event);
    return true;
  }

  pollProcOnce(): number {
    const adapterCtx = this.buildAdapterContext();
    const events = collectProcSnapshot(this.config.procRoot, this.seenPids, adapterCtx);
    let queued = 0;
    for (const ev of events) {
      if (this.enqueueWithDedup(ev)) queued += 1;
    }
    return queued;
  }

  async flushOnce(): Promise<number> {
    if (this.activeFlushPromise) return 0;

    const nowMs = (this.deps.nowFn ?? (() => new Date()))().getTime();
    for (const ev of this.auditdAssembler.flushExpired(nowMs)) {
      this.enqueueWithDedup(ev);
    }

    if (this.queue.size === 0) return 0;

    const run = this.runFlushOnce();
    this.activeFlushPromise = run;
    try {
      return await run;
    } finally {
      if (this.activeFlushPromise === run) {
        this.activeFlushPromise = undefined;
      }
    }
  }

  private async runFlushOnce(): Promise<number> {
    if (!this.validatedEndpoint) {
      await this.initialize();
    }
    const endpoint = this.validatedEndpoint!;
    const producer = modeToProducer(this.config.mode);
    const envelopeBytes = Buffer.byteLength(
      JSON.stringify({
        sensor_key: this.config.sensorKey,
        producer,
        hostname: this.config.hostname,
        events: [],
      }),
      'utf8'
    );

    let sent = 0;
    while (this.queue.size > 0) {
      const batch = this.queue.drain(this.config.batchSize);
      if (batch.length === 0) break;

      // Measure complete serialized JSON request payload (envelope + items + separators)
      // against maxBatchBytes; drop any single event that alone exceeds maxBatchBytes.
      const chunks: NormalizedEdrEvent[][] = [];
      let current: NormalizedEdrEvent[] = [];
      let currentBytes = envelopeBytes;

      for (const item of batch) {
        const itemBytes = Buffer.byteLength(JSON.stringify(item), 'utf8');
        const singlePayloadBytes = envelopeBytes + itemBytes;
        if (singlePayloadBytes > this.config.maxBatchBytes) {
          this.oversizedDroppedTotal += 1;
          this.log(
            'warn',
            `Dropped oversized EDR event (${singlePayloadBytes} bytes exceeds maxBatchBytes=${this.config.maxBatchBytes}; kind=${item.event_kind}, pid=${item.pid}).`
          );
          continue;
        }

        const separatorBytes = current.length > 0 ? 1 : 0;
        if (
          current.length > 0 &&
          currentBytes + separatorBytes + itemBytes > this.config.maxBatchBytes
        ) {
          chunks.push(current);
          current = [item];
          currentBytes = envelopeBytes + itemBytes;
        } else {
          current.push(item);
          currentBytes += separatorBytes + itemBytes;
        }
      }
      if (current.length > 0) chunks.push(current);

      for (let idx = 0; idx < chunks.length; idx += 1) {
        const chunk = chunks[idx]!;
        const payload: EdrIngestBatchPayload = {
          sensor_key: this.config.sensorKey,
          producer,
          hostname: this.config.hostname,
          events: chunk,
        };
        try {
          const postOpts: Parameters<typeof postJsonWithRetry>[2] = {
            token: this.config.token,
            gzip: this.config.gzip,
            timeoutMs: this.config.requestTimeoutMs,
            maxRetries: this.config.maxRetries,
            baseBackoffMs: this.config.baseBackoffMs,
            maxBackoffMs: this.config.maxBackoffMs,
            allowPrivateEndpoint: this.config.allowPrivateEndpoint,
            allowInsecureHttp: this.config.allowInsecureHttp === true,
            allowedHosts: this.config.allowedHosts,
          };
          if (this.deps.fetchFn) postOpts.fetchFn = this.deps.fetchFn;
          if (this.deps.resolveHost) postOpts.resolveHost = this.deps.resolveHost;
          if (this.deps.sleepFn) postOpts.sleepFn = this.deps.sleepFn;
          if (this.deps.randomFn) postOpts.randomFn = this.deps.randomFn;

          await postJsonWithRetry(endpoint.ingestUrl, payload, postOpts);
          this.deliveredTotal += chunk.length;
          sent += chunk.length;
          this.consecutiveFailures = 0;
          this.touchHealthcheck();
        } catch (err) {
          this.deliveryFailuresTotal += 1;
          this.consecutiveFailures += 1;
          const remaining = chunks.slice(idx).flat();
          this.queue.requeueFront(remaining);
          this.log(
            'warn',
            `Failed to deliver EDR batch (${chunk.length} events): ${err instanceof Error ? err.message : String(err)}`
          );
          return sent;
        }
      }
    }

    return sent;
  }

  async sendHeartbeat(): Promise<boolean> {
    if (!this.validatedEndpoint) {
      await this.initialize();
    }
    const endpoint = this.validatedEndpoint!;
    const payload = this.buildHeartbeatPayload();
    try {
      const postOpts: Parameters<typeof postJsonWithRetry>[2] = {
        token: this.config.token,
        gzip: false,
        timeoutMs: this.config.requestTimeoutMs,
        maxRetries: Math.min(2, this.config.maxRetries),
        baseBackoffMs: this.config.baseBackoffMs,
        maxBackoffMs: this.config.maxBackoffMs,
        allowPrivateEndpoint: this.config.allowPrivateEndpoint,
        allowInsecureHttp: this.config.allowInsecureHttp === true,
        allowedHosts: this.config.allowedHosts,
      };
      if (this.deps.fetchFn) postOpts.fetchFn = this.deps.fetchFn;
      if (this.deps.resolveHost) postOpts.resolveHost = this.deps.resolveHost;
      if (this.deps.sleepFn) postOpts.sleepFn = this.deps.sleepFn;
      if (this.deps.randomFn) postOpts.randomFn = this.deps.randomFn;

      await postJsonWithRetry(endpoint.heartbeatUrl, payload, postOpts);
      this.heartbeatsSentTotal += 1;
      this.touchHealthcheck();
      return true;
    } catch (err) {
      this.consecutiveFailures += 1;
      this.log(
        'warn',
        `Heartbeat delivery failed: ${err instanceof Error ? err.message : String(err)}`
      );
      return false;
    }
  }

  attachLineStream(stream: Readable): void {
    const rl = createInterface({ input: stream, crlfDelay: Infinity });
    this.readlines.add(rl);
    rl.on('close', () => {
      this.readlines.delete(rl);
    });
    rl.on('line', (line) => {
      if (!this.running) return;
      this.ingestLine(line);
      if (this.queue.size >= this.config.batchSize) {
        void this.flushOnce();
      }
    });
  }

  private startFileTailer(filePath: string): void {
    let offset = 0;
    let inodeKey: string | undefined;
    let remainder = '';
    const decoder = new StringDecoder('utf8');
    const readBuf = Buffer.allocUnsafe(64 * 1024);
    const maxRemainderChars = 1024 * 1024;

    const flushRemainderLine = () => {
      const trailing = decoder.end();
      if (trailing) remainder += trailing;
      const line = remainder.replace(/\r$/, '');
      remainder = '';
      if (line.trim().length > 0 && this.running) {
        this.ingestLine(line);
      }
    };

    const pollOnce = () => {
      if (!this.running) return;

      let fd: number | undefined;
      try {
        fd = openSync(filePath, OPEN_READ);
        const st = fstatSync(fd);
        const nextInodeKey = `${st.dev}:${st.ino}`;
        if (inodeKey !== undefined && nextInodeKey !== inodeKey) {
          // File rotated (renamed/replaced with new inode): reset offset and read from start.
          flushRemainderLine();
          offset = 0;
        } else if (st.size < offset) {
          // File truncated in place (e.g. logrotate copytruncate): reset offset to 0.
          flushRemainderLine();
          offset = 0;
        }
        inodeKey = nextInodeKey;

        if (st.size <= offset) return;

        while (this.running) {
          const bytesRead = readSync(fd, readBuf, 0, readBuf.length, offset);
          if (bytesRead <= 0) break;
          offset += bytesRead;
          remainder += decoder.write(readBuf.subarray(0, bytesRead));

          let newlineIdx = remainder.indexOf('\n');
          while (newlineIdx >= 0) {
            const rawLine = remainder.slice(0, newlineIdx).replace(/\r$/, '');
            remainder = remainder.slice(newlineIdx + 1);
            if (this.running) {
              this.ingestLine(rawLine);
              if (this.queue.size >= this.config.batchSize) {
                void this.flushOnce();
              }
            }
            newlineIdx = remainder.indexOf('\n');
          }

          if (remainder.length > maxRemainderChars) {
            remainder = '';
            this.parseErrorsTotal += 1;
          }
        }
      } catch {
        // Missing, or unlinked/rotated mid-read; the next poll will re-sync.
      } finally {
        if (fd !== undefined) {
          try {
            closeSync(fd);
          } catch {
            // Ignore close error.
          }
        }
      }
    };

    pollOnce();
    const pollMs = Math.max(10, this.config.filePollIntervalMs ?? DEFAULT_FILE_POLL_INTERVAL_MS);
    this.fileTailTimer = setInterval(pollOnce, pollMs);
  }

  async start(inputStream?: Readable): Promise<void> {
    if (this.running) return;
    await this.initialize();
    this.running = true;

    await this.sendHeartbeat();

    this.flushTimer = setInterval(() => {
      void this.flushOnce();
    }, this.config.flushIntervalMs);
    this.flushTimer.unref();

    this.heartbeatTimer = setInterval(() => {
      void this.sendHeartbeat();
    }, this.config.heartbeatIntervalMs);
    this.heartbeatTimer.unref();

    if (inputStream) {
      this.attachLineStream(inputStream);
      return;
    }

    if (this.config.mode === 'proc') {
      this.pollProcOnce();
      this.procTimer = setInterval(() => {
        this.pollProcOnce();
      }, this.config.procPollIntervalMs);
      return;
    }

    const inputPath = this.config.inputPath?.trim();
    if (inputPath && inputPath !== '-') {
      if (inputPath.startsWith('unix://')) {
        const sockPath = inputPath.slice('unix://'.length);
        this.unixSocket = createConnection({ path: sockPath });
        this.attachLineStream(this.unixSocket);
        return;
      }
      let isFifo = false;
      try {
        isFifo = statSync(inputPath).isFIFO();
      } catch {
        // File does not exist yet; startFileTailer will wait until it appears.
      }
      if (isFifo) {
        this.fileReadStream = createReadStream(inputPath, { encoding: 'utf8' });
        this.attachLineStream(this.fileReadStream);
        return;
      }
      this.startFileTailer(inputPath);
      return;
    }

    if (this.config.mode === 'ebpf' && this.config.loaderBin && !inputPath) {
      const args = this.config.bpfObjectPath ? [this.config.bpfObjectPath] : [];
      this.loaderProc = spawn(this.config.loaderBin, args, {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      if (this.loaderProc.stdout) {
        this.attachLineStream(this.loaderProc.stdout);
      }
      if (this.loaderProc.stderr) {
        const errRl = createInterface({ input: this.loaderProc.stderr });
        this.readlines.add(errRl);
        errRl.on('close', () => {
          this.readlines.delete(errRl);
        });
        errRl.on('line', (line) => {
          this.log('warn', `loader: ${line}`);
        });
      }
      this.loaderProc.on('exit', (code, signal) => {
        if (this.running) {
          this.log(
            'error',
            `eBPF loader exited unexpectedly (code=${String(code)}, signal=${String(signal)})`
          );
        }
      });
      return;
    }

    this.attachLineStream(process.stdin);
  }

  async stop(): Promise<void> {
    if (!this.running) return;
    this.running = false;

    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = undefined;
    }
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = undefined;
    }
    if (this.procTimer) {
      clearInterval(this.procTimer);
      this.procTimer = undefined;
    }
    if (this.fileTailTimer) {
      clearInterval(this.fileTailTimer);
      this.fileTailTimer = undefined;
    }
    if (this.loaderProc && !this.loaderProc.killed) {
      this.loaderProc.kill('SIGTERM');
      this.loaderProc = undefined;
    }
    if (this.unixSocket) {
      this.unixSocket.destroy();
      this.unixSocket = undefined;
    }
    if (this.fileReadStream) {
      this.fileReadStream.destroy();
      this.fileReadStream = undefined;
    }
    for (const rl of this.readlines) {
      rl.close();
    }
    this.readlines.clear();

    if (this.activeFlushPromise) {
      try {
        await this.activeFlushPromise;
      } catch {
        // Active flush handles and logs its own delivery errors.
      }
    }

    for (const ev of this.auditdAssembler.flushAll()) {
      this.enqueueWithDedup(ev);
    }

    await this.flushOnce();
    await this.sendHeartbeat();
  }
}

// ---------------------------------------------------------------------------
// Configuration parsing & CLI entrypoint
// ---------------------------------------------------------------------------

function parseBooleanEnv(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw.trim() === '') return fallback;
  const lowered = raw.trim().toLowerCase();
  if (lowered === 'true' || lowered === '1' || lowered === 'yes') return true;
  if (lowered === 'false' || lowered === '0' || lowered === 'no') return false;
  return fallback;
}

function parseBoundedIntEnv(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number
): number {
  if (!raw || !/^[0-9]+$/.test(raw.trim())) return fallback;
  const n = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

function parseLabelsEnv(raw: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!raw) return out;
  for (const part of raw.split(',')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const key = clampString(part.slice(0, eq), 64);
    const val = clampString(part.slice(eq + 1), 128);
    if (key && val) out[key] = val;
  }
  return out;
}

export function loadConfigFromEnv(env: NodeJS.ProcessEnv = process.env): CollectorConfig {
  const endpoint = (env.PANOPTES_EDR_ENDPOINT ?? '').trim();
  if (!endpoint) {
    throw new Error('PANOPTES_EDR_ENDPOINT is required.');
  }
  const tokenFile = (env.PANOPTES_EDR_TOKEN_FILE ?? '').trim();
  const token = loadTokenFile(tokenFile);

  const modeRaw = (env.PANOPTES_EDR_MODE ?? 'ebpf').trim().toLowerCase();
  const mode: CollectorMode = (COLLECTOR_MODES as readonly string[]).includes(modeRaw)
    ? (modeRaw as CollectorMode)
    : 'ebpf';

  const host = clampString(env.PANOPTES_EDR_HOSTNAME ?? osHostname(), 255) ?? 'unknown-host';
  const sensorKey =
    clampString(env.PANOPTES_EDR_SENSOR_KEY, 200) ?? `${host}:${modeToProducer(mode)}`;
  const allowedHosts = (env.PANOPTES_EDR_ALLOWED_HOSTS ?? '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter((h) => h.length > 0);

  const rawBatchEvents =
    env.PANOPTES_EDR_MAX_BATCH_EVENTS?.trim() ||
    env.PANOPTES_EDR_MAX_BATCH?.trim() ||
    env.PANOPTES_EDR_BATCH_SIZE?.trim();

  const cfg: CollectorConfig = {
    endpoint,
    token,
    mode,
    sensorKey,
    hostname: host,
    osKernel: clampString(osRelease(), 200) ?? 'unknown',
    arch: normalizeArch(osArch()),
    allowPrivateEndpoint: parseBooleanEnv(env.PANOPTES_EDR_ALLOW_PRIVATE_ENDPOINT, false),
    allowInsecureHttp: parseBooleanEnv(env.PANOPTES_EDR_ALLOW_INSECURE_HTTP, false),
    allowedHosts,
    queueCapacity: parseBoundedIntEnv(env.PANOPTES_EDR_QUEUE_CAPACITY, 4096, 64, 65536),
    batchSize: parseBoundedIntEnv(rawBatchEvents, 200, 1, 500),
    maxBatchBytes: parseBoundedIntEnv(
      env.PANOPTES_EDR_MAX_BATCH_BYTES,
      512 * 1024,
      4096,
      900 * 1024
    ),
    flushIntervalMs: parseBoundedIntEnv(env.PANOPTES_EDR_FLUSH_INTERVAL_MS, 2000, 200, 60000),
    heartbeatIntervalMs: parseBoundedIntEnv(
      env.PANOPTES_EDR_HEARTBEAT_INTERVAL_MS,
      30000,
      5000,
      300000
    ),
    procPollIntervalMs: parseBoundedIntEnv(env.PANOPTES_EDR_PROC_POLL_MS, 5000, 1000, 60000),
    filePollIntervalMs: parseBoundedIntEnv(
      env.PANOPTES_EDR_FILE_POLL_MS,
      DEFAULT_FILE_POLL_INTERVAL_MS,
      10,
      10000
    ),
    requestTimeoutMs: parseBoundedIntEnv(env.PANOPTES_EDR_TIMEOUT_MS, 10000, 1000, 60000),
    maxRetries: parseBoundedIntEnv(env.PANOPTES_EDR_MAX_RETRIES, 4, 0, 10),
    baseBackoffMs: parseBoundedIntEnv(env.PANOPTES_EDR_BACKOFF_BASE_MS, 500, 50, 10000),
    maxBackoffMs: parseBoundedIntEnv(env.PANOPTES_EDR_BACKOFF_MAX_MS, 15000, 500, 120000),
    dedupWindowMs: parseBoundedIntEnv(
      env.PANOPTES_EDR_DEDUP_WINDOW_MS,
      DEFAULT_DEDUP_WINDOW_MS,
      0,
      60000
    ),
    gzip: parseBooleanEnv(env.PANOPTES_EDR_GZIP, true),
    procRoot: clampString(env.PANOPTES_EDR_PROC_ROOT, 256) ?? '/proc',
    labels: parseLabelsEnv(env.PANOPTES_EDR_LABELS),
  };

  const inputPath = clampString(env.PANOPTES_EDR_INPUT, 512);
  if (inputPath) cfg.inputPath = inputPath;
  const loaderBin = clampString(env.PANOPTES_EDR_LOADER_BIN, 512);
  if (loaderBin) cfg.loaderBin = loaderBin;
  const bpfObj = clampString(env.PANOPTES_EDR_BPF_OBJ, 512);
  if (bpfObj) cfg.bpfObjectPath = bpfObj;
  const hcFile = clampString(env.PANOPTES_EDR_HEALTHCHECK_FILE, 512);
  if (hcFile) cfg.healthcheckFile = hcFile;

  return cfg;
}

function printUsage(): void {
  process.stdout.write(
    [
      'Panoptes Linux eBPF / Runtime EDR Collector Daemon',
      '',
      'Required environment variables:',
      '  PANOPTES_EDR_ENDPOINT       HTTPS or loopback Panoptes API base URL',
      '  PANOPTES_EDR_TOKEN_FILE     Path to 0400/0440 bearer token file (never passed via CLI)',
      '',
      'Optional environment variables:',
      '  PANOPTES_EDR_MODE                  ebpf | tetragon | falco | auditd | proc | auto (default: ebpf)',
      '  PANOPTES_EDR_INPUT                 "-" (stdin), FIFO/file path, or unix:///path/to/socket',
      '  PANOPTES_EDR_ALLOW_PRIVATE_ENDPOINT  true | false (default: false; private IP SSRF opt-in)',
      '  PANOPTES_EDR_ALLOW_INSECURE_HTTP   true | false (default: false; plaintext http:// opt-in)',
      '  PANOPTES_EDR_LOADER_BIN            Path to panoptes-ebpf-loader binary',
      '  PANOPTES_EDR_BPF_OBJ               Path to compiled panoptes_edr.bpf.o object',
      '  PANOPTES_EDR_GZIP                  true | false (default: true)',
      '  PANOPTES_EDR_QUEUE_CAPACITY        Ring queue size 64..65536 (default: 4096)',
      '  PANOPTES_EDR_MAX_BATCH_EVENTS      Max events per batch 1..500 (default: 200)',
      '  PANOPTES_EDR_DEDUP_WINDOW_MS       Sliding-window burst dedup ms 0..60000 (default: 2000)',
      '',
    ].join('\n')
  );
}

async function runCli(): Promise<void> {
  if (process.argv.includes('--help') || process.argv.includes('-h')) {
    printUsage();
    return;
  }

  for (const arg of process.argv.slice(2)) {
    if (arg === '--token' || arg.startsWith('--token=')) {
      throw new Error(
        'Passing bearer tokens via CLI flags is forbidden; use PANOPTES_EDR_TOKEN_FILE.'
      );
    }
  }

  const config = loadConfigFromEnv(process.env);
  const agent = new EdrCollectorAgent(config);
  await agent.start();

  let shuttingDown = false;
  const shutdown = (sig: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    void agent
      .stop()
      .then(() => {
        process.exit(0);
      })
      .catch((err) => {
        const msg = scrubSecret(err instanceof Error ? err.message : String(err), config.token);
        process.stderr.write(`Shutdown flush error on ${sig}: ${msg}\n`);
        process.exit(1);
      });
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

const isDirectExecution = (() => {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    return realpathSync(argv1) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isDirectExecution) {
  void runCli().catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`panoptes-edr-sensor: ${msg}\n`);
    process.exit(1);
  });
}
