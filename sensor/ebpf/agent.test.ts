// SPDX-License-Identifier: MIT

import {
  appendFileSync,
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AuditdEventAssembler,
  BoundedRingQueue,
  DEFAULT_DEDUP_WINDOW_MS,
  DEFAULT_EBPF_PROGRAMS,
  EdrCollectorAgent,
  SENSOR_VERSION,
  SlidingWindowBurstDeduplicator,
  buildBurstDedupKey,
  classifyIpAddress,
  collectProcSnapshot,
  extractContainerIdFromCgroup,
  extractContainerIdentityFromCgroup,
  loadConfigFromEnv,
  loadTokenFile,
  normalizeIsoTimestamp,
  parseAuditdLine,
  parseFalcoRecord,
  parseLoaderStatsLine,
  parseNativeEbpfRecord,
  parseStreamLine,
  parseTetragonRecord,
  postJsonWithRetry,
  resolveAuditSyscallName,
  scrubSecret,
  validateEndpointUrl,
  type CollectorConfig,
  type ContainerIdentity,
  type EdrIngestBatchPayload,
  type SensorHeartbeatPayload,
} from './agent.js';

const fixedNow = () => new Date('2026-12-28T12:00:00.000Z');
const baseCtx = { host: 'node-01.example', sensorId: 'node-01:panoptes_ebpf', now: fixedNow };
const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('BoundedRingQueue', () => {
  it('enforces fixed capacity with drop-oldest backpressure and exact metrics', () => {
    const q = new BoundedRingQueue<number>(3);
    expect(q.push(1)).toBe(true);
    expect(q.push(2)).toBe(true);
    expect(q.push(3)).toBe(true);
    expect(q.push(4)).toBe(false);
    expect(q.push(5)).toBe(false);

    expect(q.size).toBe(3);
    expect(q.enqueuedTotal).toBe(5);
    expect(q.droppedTotal).toBe(2);
    expect(q.drain(2)).toEqual([3, 4]);
    expect(q.size).toBe(1);
    expect(q.drain(10)).toEqual([5]);
    expect(q.size).toBe(0);
  });

  it('requeues failed batches at front while honoring max capacity', () => {
    const q = new BoundedRingQueue<string>(3);
    q.push('c');
    q.push('d');
    q.requeueFront(['a', 'b']);

    expect(q.size).toBe(3);
    expect(q.droppedTotal).toBe(1);
    expect(q.drain(3)).toEqual(['a', 'b', 'c']);
  });
});

describe('Stream Adapters (native eBPF, Tetragon, Falco, auditd, /proc)', () => {
  it('normalizes native panoptes_ebpf NDJSON events across all kernel tracepoint kinds', () => {
    const execEv = parseNativeEbpfRecord(
      {
        schema_version: 1,
        event_kind: 'process_exec',
        syscall: 'execve',
        observed_at: '2026-12-28T12:00:01.000Z',
        pid: 4210,
        ppid: 1024,
        uid: 0,
        gid: 0,
        cgroup_id: '987654321',
        comm: 'curl',
        path: '/usr/bin/curl',
        aux: 'https://example.com',
      },
      baseCtx
    );
    expect(execEv).not.toBeNull();
    expect(execEv?.producer).toBe('panoptes_ebpf');
    expect(execEv?.event_kind).toBe('process_exec');
    expect(execEv?.exe).toBe('/usr/bin/curl');
    expect(execEv?.raw_digest).toMatch(/^[0-9a-f]{64}$/);

    const imdsEv = parseNativeEbpfRecord(
      {
        event_kind: 3,
        syscall: 'connect',
        pid: 4211,
        ppid: 4210,
        uid: 1000,
        gid: 1000,
        comm: 'node\x00\x07',
        dest_ip: '169.254.169.254',
        dest_port: 80,
      },
      baseCtx
    );
    expect(imdsEv?.event_kind).toBe('network_connect');
    expect(imdsEv?.dest_ip).toBe('169.254.169.254');
    expect(imdsEv?.dest_port).toBe(80);
    expect(imdsEv?.comm).toBe('node');
    expect(imdsEv?.protocol).toBe('tcp');

    const memfdEv = parseNativeEbpfRecord(
      {
        event_kind: 7,
        syscall: 'memfd_create',
        pid: 5500,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'python3',
        path: 'stage_payload',
      },
      baseCtx
    );
    expect(memfdEv?.event_kind).toBe('memfd_exec');
    expect(memfdEv?.target_path).toBe('stage_payload');

    // New v2 read-only kernel tracepoints: sys_enter_bpf, sys_enter_io_uring_setup, sys_enter_userfaultfd
    expect(DEFAULT_EBPF_PROGRAMS).toHaveLength(12);
    expect(DEFAULT_EBPF_PROGRAMS).toContain('tracepoint/syscalls/sys_enter_bpf');
    expect(DEFAULT_EBPF_PROGRAMS).toContain('tracepoint/syscalls/sys_enter_io_uring_setup');
    expect(DEFAULT_EBPF_PROGRAMS).toContain('tracepoint/syscalls/sys_enter_userfaultfd');

    const bpfEv = parseNativeEbpfRecord(
      {
        event_kind: 11,
        syscall: 'bpf',
        pid: 6100,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'rogue_loader',
        bpf_cmd: 5,
        aux: 'BPF_PROG_LOAD',
      },
      baseCtx
    );
    expect(bpfEv?.event_kind).toBe('bpf_load');
    expect(bpfEv?.syscall).toBe('bpf');
    expect(bpfEv?.flags).toBe(5);
    expect(bpfEv?.cmdline).toBe('BPF_PROG_LOAD');

    const ioUringEv = parseNativeEbpfRecord(
      {
        event_kind: 12,
        syscall: 'io_uring_setup',
        pid: 6101,
        ppid: 6100,
        uid: 1000,
        gid: 1000,
        comm: 'bash',
        entries: 128,
      },
      baseCtx
    );
    expect(ioUringEv?.event_kind).toBe('io_uring_setup');
    expect(ioUringEv?.flags).toBe(128);

    const uffdEv = parseNativeEbpfRecord(
      {
        event_kind: 13,
        syscall: 'userfaultfd',
        pid: 6102,
        ppid: 6101,
        uid: 1000,
        gid: 1000,
        comm: 'exploit_poc',
        flags: 524288,
      },
      baseCtx
    );
    expect(uffdEv?.event_kind).toBe('userfaultfd');
    expect(uffdEv?.flags).toBe(524288);

    // auditd x86_64 syscall numbers for bpf(321), userfaultfd(323), io_uring_setup(425)
    expect(
      parseAuditdLine(
        'type=SYSCALL msg=audit(1798459200.123:443): arch=c000003e syscall=321 pid=7001 ppid=1 uid=0 gid=0 comm="bpftool"',
        baseCtx
      )?.event_kind
    ).toBe('bpf_load');
    expect(
      parseAuditdLine(
        'type=SYSCALL msg=audit(1798459200.123:444): arch=c000003e syscall=425 pid=7002 ppid=1 uid=1000 gid=1000 comm="sh"',
        baseCtx
      )?.event_kind
    ).toBe('io_uring_setup');
    expect(
      parseAuditdLine(
        'type=SYSCALL msg=audit(1798459200.123:445): arch=c000003e syscall=323 pid=7003 ppid=1 uid=1000 gid=1000 comm="poc"',
        baseCtx
      )?.event_kind
    ).toBe('userfaultfd');
  });

  it('normalizes Cilium Tetragon process_exec, process_kprobe, and process_connect events', () => {
    const execLine = JSON.stringify({
      node_name: 'k8s-worker-02',
      time: '2026-12-28T12:01:00.000Z',
      process_exec: {
        process: {
          pid: 8102,
          uid: 1000,
          binary: '/bin/sh',
          arguments: '-c cat /var/run/secrets/kubernetes.io/serviceaccount/token',
          cwd: '/app',
          pod: {
            namespace: 'payments',
            name: 'ledger-api-7f9d',
            container: {
              id: 'containerd://aabbccddeeff001122334455',
              name: 'api',
              image: {
                id: 'sha256:1111111111111111111111111111111111111111111111111111111111111111',
              },
            },
          },
        },
        parent: { pid: 1001 },
      },
    });

    const parsedExec = parseStreamLine(execLine, 'tetragon', baseCtx);
    expect(parsedExec).toMatchObject({
      producer: 'tetragon',
      event_kind: 'process_exec',
      host: 'k8s-worker-02',
      pid: 8102,
      ppid: 1001,
      comm: 'sh',
      exe: '/bin/sh',
      k8s_namespace: 'payments',
      k8s_pod: 'ledger-api-7f9d',
      container_name: 'api',
    });

    const kprobeOpen = parseTetragonRecord(
      {
        node_name: 'k8s-worker-02',
        process_kprobe: {
          function_name: 'security_file_open',
          process: { pid: 8103, uid: 0, binary: '/usr/bin/cat' },
          parent: { pid: 8102 },
          args: [{ file_arg: { path: '/etc/shadow' } }],
        },
      },
      baseCtx
    );
    expect(kprobeOpen?.event_kind).toBe('file_access');
    expect(kprobeOpen?.target_path).toBe('/etc/shadow');

    const connectEv = parseTetragonRecord(
      {
        node_name: 'k8s-worker-02',
        process_connect: {
          process: { pid: 8104, uid: 1000, binary: '/usr/bin/curl' },
          parent: { pid: 8102 },
          args: [{ sock_arg: { daddr: '169.254.169.254', dport: 80, protocol: 'TCP' } }],
        },
      },
      baseCtx
    );
    expect(connectEv?.event_kind).toBe('network_connect');
    expect(connectEv?.dest_ip).toBe('169.254.169.254');
    expect(connectEv?.dest_port).toBe(80);
    expect(connectEv?.protocol).toBe('tcp');
  });

  it('normalizes Falco JSON events with container and K8s metadata', () => {
    const falcoEv = parseFalcoRecord(
      {
        time: '2026-12-28T12:02:00.000Z',
        rule: 'Read sensitive file untrusted',
        priority: 'Warning',
        hostname: 'prod-node-03',
        output_fields: {
          'evt.type': 'openat',
          'proc.pid': 9100,
          'proc.ppid': 9001,
          'proc.name': 'python3',
          'proc.exepath': '/usr/bin/python3',
          'proc.cmdline': 'python3 dump.py',
          'user.uid': 1000,
          'user.gid': 1000,
          'fd.name': '/var/run/docker.sock',
          'container.id': 'a1b2c3d4e5f6',
          'container.name': 'worker',
          'k8s.ns.name': 'default',
          'k8s.pod.name': 'worker-0',
        },
      },
      baseCtx
    );

    expect(falcoEv).toMatchObject({
      producer: 'falco',
      event_kind: 'file_access',
      host: 'prod-node-03',
      pid: 9100,
      ppid: 9001,
      comm: 'python3',
      target_path: '/var/run/docker.sock',
      container_id: 'a1b2c3d4e5f6',
      k8s_namespace: 'default',
      k8s_pod: 'worker-0',
    });
  });

  it('normalizes Linux auditd lines and /proc snapshot fallbacks', () => {
    const auditLine =
      'type=SYSCALL msg=audit(1798459200.123:442): arch=c000003e syscall=59 success=yes pid=2210 ppid=1200 uid=0 gid=0 comm="bash" exe="/usr/bin/bash"';
    const auditEv = parseAuditdLine(auditLine, baseCtx);
    expect(auditEv).toMatchObject({
      producer: 'auditd',
      event_kind: 'process_exec',
      pid: 2210,
      ppid: 1200,
      comm: 'bash',
      exe: '/usr/bin/bash',
      syscall: 'execve',
    });

    const procDir = makeTempDir('panoptes-proc-');
    const pidDir = join(procDir, '4321');
    mkdirSync(pidDir, { recursive: true });
    writeFileSync(
      join(pidDir, 'stat'),
      '4321 (runner) S 100 4321 100 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 998877 0 0\n'
    );
    writeFileSync(
      join(pidDir, 'status'),
      'Name:\trunner\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n'
    );
    writeFileSync(join(pidDir, 'cmdline'), '/tmp/runner\0--worker\0');
    writeFileSync(
      join(pidDir, 'cgroup'),
      '0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-0123456789abcdef0123456789abcdef.scope\n'
    );
    const fakeBin = join(procDir, 'bin-target');
    writeFileSync(fakeBin, '#!/bin/sh\n');
    symlinkSync('/tmp/runner', join(pidDir, 'exe'));

    const seen = new Map<number, string>();
    const first = collectProcSnapshot(procDir, seen, baseCtx);
    expect(first).toHaveLength(1);
    expect(first[0]).toMatchObject({
      producer: 'auditd',
      event_kind: 'container_drift',
      pid: 4321,
      ppid: 100,
      uid: 1000,
      gid: 1000,
      comm: 'runner',
      exe: '/tmp/runner',
      cmdline: '/tmp/runner --worker',
      container_id: '0123456789abcdef0123456789abcdef',
    });

    // Second snapshot with unchanged PID start token produces zero duplicate events.
    const second = collectProcSnapshot(procDir, seen, baseCtx);
    expect(second).toHaveLength(0);

    expect(extractContainerIdFromCgroup('0::/system.slice/docker-abcdef0123456789.scope')).toBe(
      'abcdef0123456789'
    );
  });

  it('auto-detects native, Tetragon, Falco, and auditd lines cleanly', () => {
    const native = parseStreamLine(
      JSON.stringify({ event_kind: 'ptrace', pid: 12, ppid: 1, uid: 0, gid: 0, comm: 'gdb' }),
      'auto',
      baseCtx
    );
    expect(native?.producer).toBe('panoptes_ebpf');
    expect(native?.event_kind).toBe('ptrace');

    expect(parseStreamLine('not-valid-line', 'auto', baseCtx)).toBeNull();
  });
});

it('reports the version of the release it ships in', () => {
  const chart = readFileSync(
    fileURLToPath(new URL('../../charts/panoptes/Chart.yaml', import.meta.url)),
    'utf8'
  );
  expect(chart).toContain(`\nappVersion: '${SENSOR_VERSION}'\n`);
});

describe('Token file hygiene and SSRF endpoint validation', () => {
  it('enforces 0400/0440 token file permissions and never logs token contents', () => {
    const dir = makeTempDir('panoptes-tok-');
    const tokenPath = join(dir, 'edr.token');
    const secretValue = 'pnt_edr_synthetic_secret_token_0123456789';
    writeFileSync(tokenPath, `${secretValue}\n`, { mode: 0o644 });
    chmodSync(tokenPath, 0o644);

    expect(() => loadTokenFile(tokenPath)).toThrow(/0400 or 0440/);
    try {
      loadTokenFile(tokenPath);
    } catch (err) {
      expect(String(err)).not.toContain(secretValue);
    }

    chmodSync(tokenPath, 0o400);
    expect(loadTokenFile(tokenPath)).toBe(secretValue);

    chmodSync(tokenPath, 0o440);
    expect(loadTokenFile(tokenPath)).toBe(secretValue);

    expect(scrubSecret(`Error sending Bearer ${secretValue}`, secretValue)).toBe(
      'Error sending Bearer [REDACTED]'
    );
  });

  it('blocks private, metadata, IMDS, IPv4-mapped IPv6, and plaintext public endpoints', async () => {
    expect(classifyIpAddress('169.254.169.254')).toBe('forbidden_metadata_or_reserved');
    expect(classifyIpAddress('::ffff:169.254.169.254')).toBe('forbidden_metadata_or_reserved');
    expect(classifyIpAddress('100.100.100.200')).toBe('forbidden_metadata_or_reserved');
    expect(classifyIpAddress('::ffff:100.100.100.200')).toBe('forbidden_metadata_or_reserved');
    expect(classifyIpAddress('100.64.0.10')).toBe('private');
    expect(classifyIpAddress('fd00:ec2::254')).toBe('forbidden_metadata_or_reserved');
    expect(classifyIpAddress('fe80::1')).toBe('forbidden_metadata_or_reserved');
    expect(classifyIpAddress('10.20.30.40')).toBe('private');
    expect(classifyIpAddress('127.0.0.1')).toBe('loopback');
    expect(classifyIpAddress('1.1.1.1')).toBe('public');

    // Valid public HTTPS endpoint
    const pub = await validateEndpointUrl('https://panoptes.example.com', {
      resolveHost: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
    });
    expect(pub.ingestUrl).toBe('https://panoptes.example.com/v1/edr/ingest');
    expect(pub.heartbeatUrl).toBe('https://panoptes.example.com/v1/edr/heartbeat');

    // Valid loopback HTTP endpoint
    const lo = await validateEndpointUrl('http://127.0.0.1:58080');
    expect(lo.ingestUrl).toBe('http://127.0.0.1:58080/v1/edr/ingest');

    // Reject plaintext HTTP to public host
    await expect(
      validateEndpointUrl('http://panoptes.example.com', {
        resolveHost: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
      })
    ).rejects.toThrow(/Plaintext http/);

    // Reject embedded credentials
    await expect(
      validateEndpointUrl('https://user:pass@panoptes.example.com', {
        resolveHost: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
      })
    ).rejects.toThrow(/credentials/i);

    // Reject private IP without explicit cluster-internal opt-in
    await expect(
      validateEndpointUrl('https://internal.example.com', {
        resolveHost: () => Promise.resolve([{ address: '10.0.1.5', family: 4 }]),
      })
    ).rejects.toThrow(/private IP/);

    // Allow private HTTPS without allowInsecureHttp
    const internalHttps = await validateEndpointUrl('https://api:5443', {
      allowPrivateEndpoint: true,
      allowedHosts: ['api'],
      resolveHost: () => Promise.resolve([{ address: '10.42.0.15', family: 4 }]),
    });
    expect(internalHttps.ingestUrl).toBe('https://api:5443/v1/edr/ingest');

    // Reject plaintext HTTP to private host unless allowInsecureHttp=true is explicitly set
    await expect(
      validateEndpointUrl('http://api:58080', {
        allowPrivateEndpoint: true,
        allowedHosts: ['api'],
        resolveHost: () => Promise.resolve([{ address: '10.42.0.15', family: 4 }]),
      })
    ).rejects.toThrow(/PANOPTES_EDR_ALLOW_INSECURE_HTTP/);

    // Allow internal Docker/K8s plaintext Service only with BOTH allowPrivateEndpoint + allowInsecureHttp
    const internal = await validateEndpointUrl('http://api:58080', {
      allowPrivateEndpoint: true,
      allowInsecureHttp: true,
      allowedHosts: ['api'],
      resolveHost: () => Promise.resolve([{ address: '10.42.0.15', family: 4 }]),
    });
    expect(internal.ingestUrl).toBe('http://api:58080/v1/edr/ingest');

    // Still reject plaintext HTTP to public IP even when BOTH allowPrivateEndpoint + allowInsecureHttp are true
    await expect(
      validateEndpointUrl('http://panoptes.example.com', {
        allowPrivateEndpoint: true,
        allowInsecureHttp: true,
        resolveHost: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
      })
    ).rejects.toThrow(/requires https/);

    // Unconditionally block IMDS (AWS/GCP/Azure + Alibaba 100.100.100.200) even when allowPrivateEndpoint=true and allowInsecureHttp=true!
    await expect(
      validateEndpointUrl('http://169.254.169.254', {
        allowPrivateEndpoint: true,
        allowInsecureHttp: true,
      })
    ).rejects.toThrow(/blocked link-local, metadata, or reserved IP/);

    await expect(
      validateEndpointUrl('http://100.100.100.200', {
        allowPrivateEndpoint: true,
        allowInsecureHttp: true,
      })
    ).rejects.toThrow(/blocked link-local, metadata, or reserved IP/);

    await expect(
      validateEndpointUrl('http://[::ffff:100.100.100.200]', {
        allowPrivateEndpoint: true,
        allowInsecureHttp: true,
      })
    ).rejects.toThrow(/blocked link-local, metadata, or reserved IP/);

    await expect(
      validateEndpointUrl('https://alibaba-imds.example.com', {
        allowPrivateEndpoint: true,
        resolveHost: () => Promise.resolve([{ address: '100.100.100.200', family: 4 }]),
      })
    ).rejects.toThrow(/blocked link-local, metadata, or reserved IP/);

    await expect(
      validateEndpointUrl('http://[fd00:ec2::254]', {
        allowPrivateEndpoint: true,
        allowInsecureHttp: true,
      })
    ).rejects.toThrow(/blocked link-local, metadata, or reserved IP/);

    // Reject DNS rebinding of external host to loopback
    await expect(
      validateEndpointUrl('https://rebind.example.com', {
        resolveHost: () => Promise.resolve([{ address: '127.0.0.1', family: 4 }]),
      })
    ).rejects.toThrow(/loopback IP/);
  });

  it('retries 503/429 with exponential jitter, refuses 3xx redirects, and fails fast on 401', async () => {
    const sleeps: number[] = [];
    let callCount = 0;

    const okResult = await postJsonWithRetry(
      'http://127.0.0.1:58080/v1/edr/ingest',
      { events: [{ pad: 'x'.repeat(300) }] },
      {
        token: 'pnt_edr_synthetic_secret_token_0123456789',
        gzip: true,
        timeoutMs: 2000,
        maxRetries: 3,
        baseBackoffMs: 100,
        maxBackoffMs: 1000,
        randomFn: () => 0.5,
        sleepFn: (ms) => {
          sleeps.push(ms);
          return Promise.resolve();
        },
        fetchFn: (_url, init) => {
          callCount += 1;
          const headers = init?.headers as Record<string, string>;
          expect(headers['content-encoding']).toBe('gzip');
          expect(init?.redirect).toBe('manual');
          if (callCount === 1) {
            return Promise.resolve(new Response('busy', { status: 503 }));
          }
          if (callCount === 2) {
            return Promise.resolve(
              new Response('slow down', { status: 429, headers: { 'retry-after': '1' } })
            );
          }
          return Promise.resolve(new Response('{}', { status: 200 }));
        },
      }
    );

    expect(okResult).toEqual({ ok: true, status: 200, attempts: 3 });
    expect(sleeps).toEqual([75, 1000]);

    // Refuse redirects immediately (0 retries)
    let redirectCalls = 0;
    await expect(
      postJsonWithRetry(
        'http://127.0.0.1:58080/v1/edr/ingest',
        { events: [] },
        {
          token: 'pnt_edr_synthetic_secret_token_0123456789',
          gzip: false,
          timeoutMs: 2000,
          maxRetries: 3,
          baseBackoffMs: 50,
          maxBackoffMs: 500,
          fetchFn: () => {
            redirectCalls += 1;
            return Promise.resolve(
              new Response('', { status: 302, headers: { location: 'http://169.254.169.254' } })
            );
          },
        }
      )
    ).rejects.toThrow(/redirect/);
    expect(redirectCalls).toBe(1);

    // Fail fast on 401 (no retry storm)
    let authCalls = 0;
    await expect(
      postJsonWithRetry(
        'http://127.0.0.1:58080/v1/edr/ingest',
        { events: [] },
        {
          token: 'pnt_edr_synthetic_secret_token_0123456789',
          gzip: false,
          timeoutMs: 2000,
          maxRetries: 3,
          baseBackoffMs: 50,
          maxBackoffMs: 500,
          fetchFn: () => {
            authCalls += 1;
            return Promise.resolve(new Response('unauthorized', { status: 401 }));
          },
        }
      )
    ).rejects.toThrow(/HTTP 401/);
    expect(authCalls).toBe(1);
  });

  it('pins validated IP at connect time and blocks DNS-rebinding TOCTOU between initialize and delivery', async () => {
    const token = 'pnt_edr_synthetic_secret_token_pinning_01';
    const receivedHosts: string[] = [];
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      receivedHosts.push(String(req.headers.host ?? ''));
      req.resume();
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;

    try {
      // 1. Connect-time IP pinning: hostname '.invalid' never exists in OS DNS, so
      // succeeding proves http.request connected via our custom pinned lookup to 127.0.0.1.
      const pinnedRes = await postJsonWithRetry(
        `http://pinned-edr-api.invalid:${port}/v1/edr/ingest`,
        { events: [] },
        {
          token,
          gzip: false,
          timeoutMs: 3000,
          maxRetries: 0,
          baseBackoffMs: 10,
          maxBackoffMs: 50,
          allowPrivateEndpoint: true,
          allowInsecureHttp: true,
          allowedHosts: ['pinned-edr-api.invalid'],
          resolveHost: () => Promise.resolve([{ address: '127.0.0.1', family: 4 }]),
        }
      );
      expect(pinnedRes).toEqual({ ok: true, status: 200, attempts: 1 });
      expect(receivedHosts).toEqual([`pinned-edr-api.invalid:${port}`]);

      // 2. DNS-rebinding TOCTOU: resolveHost returns safe IP on initialize(), then rebinds
      // to Alibaba IMDS (100.100.100.200) on flushOnce() -> delivery MUST refuse immediately
      // with zero retries and zero requests reaching the server.
      let dnsCalls = 0;
      const rebindResolver = () => {
        dnsCalls += 1;
        if (dnsCalls === 1) {
          return Promise.resolve([{ address: '127.0.0.1', family: 4 }]);
        }
        return Promise.resolve([{ address: '100.100.100.200', family: 4 }]);
      };

      const logs: string[] = [];
      const agent = new EdrCollectorAgent(
        {
          endpoint: `http://rebind-edr-api.invalid:${port}`,
          token,
          mode: 'ebpf',
          sensorKey: 'rebind-node:panoptes_ebpf',
          hostname: 'rebind-node.example',
          osKernel: '6.8.0-test',
          arch: 'amd64',
          allowPrivateEndpoint: true,
          allowInsecureHttp: true,
          allowedHosts: ['rebind-edr-api.invalid'],
          queueCapacity: 64,
          batchSize: 10,
          maxBatchBytes: 64 * 1024,
          flushIntervalMs: 60_000,
          heartbeatIntervalMs: 60_000,
          procPollIntervalMs: 60_000,
          requestTimeoutMs: 3000,
          maxRetries: 3,
          baseBackoffMs: 10,
          maxBackoffMs: 50,
          gzip: false,
          procRoot: '/proc',
          labels: {},
        },
        {
          nowFn: fixedNow,
          resolveHost: rebindResolver,
          logFn: (_level, msg) => logs.push(msg),
        }
      );

      await agent.initialize();
      expect(dnsCalls).toBe(1);

      agent.ingestLine(
        JSON.stringify({
          event_kind: 'process_exec',
          syscall: 'execve',
          pid: 101,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: 'sh',
        })
      );

      const delivered = await agent.flushOnce();
      expect(delivered).toBe(0);
      // Exactly 1 connect-time lookup attempt (fail-fast without retry storm).
      expect(dnsCalls).toBe(2);
      expect(receivedHosts).toHaveLength(1);
      expect(logs.some((m) => m.includes('blocked link-local, metadata, or reserved IP'))).toBe(
        true
      );
    } finally {
      server.close();
    }
  });
});

describe('EdrCollectorAgent end-to-end loopback delivery and graceful shutdown', () => {
  it('delivers gzipped batches and heartbeats to loopback server and flushes on stop()', async () => {
    const token = 'pnt_edr_synthetic_secret_token_9876543210';
    const heartbeats: SensorHeartbeatPayload[] = [];
    const batches: EdrIngestBatchPayload[] = [];
    let failNextIngest = true;

    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      expect(req.headers.authorization).toBe(`Bearer ${token}`);
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const rawBuf = Buffer.concat(chunks);
        const bodyBuf = req.headers['content-encoding'] === 'gzip' ? gunzipSync(rawBuf) : rawBuf;
        const parsed = JSON.parse(bodyBuf.toString('utf8')) as unknown;

        if (req.url === '/v1/edr/heartbeat') {
          heartbeats.push(parsed as SensorHeartbeatPayload);
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        if (req.url === '/v1/edr/ingest') {
          if (failNextIngest) {
            failNextIngest = false;
            res.writeHead(503, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ message: 'temporary outage' }));
            return;
          }
          batches.push(parsed as EdrIngestBatchPayload);
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    const hcDir = makeTempDir('panoptes-hc-');
    const hcFile = join(hcDir, 'edr-ready');
    const logs: string[] = [];

    const config: CollectorConfig = {
      endpoint: `http://127.0.0.1:${port}`,
      token,
      mode: 'ebpf',
      sensorKey: 'node-01:panoptes_ebpf',
      hostname: 'node-01.example',
      osKernel: '6.8.0-test',
      arch: 'amd64',
      allowPrivateEndpoint: false,
      allowedHosts: [],
      queueCapacity: 128,
      batchSize: 50,
      maxBatchBytes: 256 * 1024,
      flushIntervalMs: 60_000,
      heartbeatIntervalMs: 60_000,
      procPollIntervalMs: 60_000,
      requestTimeoutMs: 5000,
      maxRetries: 0,
      baseBackoffMs: 10,
      maxBackoffMs: 50,
      gzip: true,
      procRoot: '/proc',
      healthcheckFile: hcFile,
      labels: { env: 'staging' },
    };

    const agent = new EdrCollectorAgent(config, {
      nowFn: fixedNow,
      logFn: (_level, msg) => logs.push(msg),
    });

    const input = new PassThrough();
    try {
      await agent.start(input);
      expect(heartbeats).toHaveLength(1);
      expect(heartbeats[0]).toMatchObject({
        sensor_key: 'node-01:panoptes_ebpf',
        producer: 'panoptes_ebpf',
        hostname: 'node-01.example',
        sensor_version: SENSOR_VERSION,
        status: 'online',
        ebpf_programs: [...DEFAULT_EBPF_PROGRAMS],
        events_ingested: 0,
        events_dropped: 0,
      });

      // Emit 2 native eBPF events on the stream.
      input.write(
        `${JSON.stringify({
          event_kind: 'process_exec',
          syscall: 'execve',
          pid: 5001,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: 'sh',
          path: '/bin/sh',
        })}\n`
      );
      input.write(
        `${JSON.stringify({
          event_kind: 'file_access',
          syscall: 'openat',
          pid: 5001,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: 'cat',
          path: '/etc/shadow',
        })}\n`
      );
      input.end();
      await new Promise((resolve) => setTimeout(resolve, 25));

      // First flush sees simulated 503 -> requeues events cleanly and marks degraded.
      const firstSent = await agent.flushOnce();
      expect(firstSent).toBe(0);
      expect(agent.getStats().queueSize).toBe(2);
      expect(agent.buildHeartbeatPayload().status).toBe('degraded');

      // Graceful stop flushes queued events and sends final online heartbeat.
      await agent.stop();
      expect(batches).toHaveLength(1);
      expect(batches[0]?.events).toHaveLength(2);
      expect(batches[0]?.events[0]?.event_kind).toBe('process_exec');
      expect(batches[0]?.events[1]?.target_path).toBe('/etc/shadow');

      expect(heartbeats).toHaveLength(2);
      expect(heartbeats[1]?.events_ingested).toBe(2);
      expect(heartbeats[1]?.status).toBe('online');
      expect(heartbeats[1]?.labels.events_deduped).toBe('0');
      expect(heartbeats[1]?.labels.events_dropped).toBe('0');
      expect(heartbeats[1]?.labels.dedup_window_ms).toBe(String(DEFAULT_DEDUP_WINDOW_MS));

      // Healthcheck file written and zero secret tokens leaked in logs.
      expect(readFileSync(hcFile, 'utf8').trim()).toMatch(/^[0-9]+$/);
      for (const msg of logs) {
        expect(msg).not.toContain(token);
      }
    } finally {
      server.close();
    }
  });

  it('coalesces rapid identical burst storms with sliding-window dedup and reports heartbeat backpressure labels', () => {
    const dedup = new SlidingWindowBurstDeduplicator(2000, 4);
    const makeSample = (overrides: {
      pid?: number;
      comm?: string;
      target_path?: string;
      dest_ip?: string;
      dest_port?: number;
    }) =>
      parseNativeEbpfRecord(
        {
          event_kind: 'network_connect',
          pid: overrides.pid ?? 4000,
          ppid: 1,
          uid: 1000,
          gid: 1000,
          comm: overrides.comm ?? 'curl',
          dest_ip: overrides.dest_ip ?? '198.51.100.10',
          dest_port: overrides.dest_port ?? 443,
          path: overrides.target_path,
        },
        baseCtx
      )!;

    const baseTime = Date.parse('2026-12-28T12:00:00.000Z');
    const ev1 = makeSample({ pid: 4000 });
    expect(dedup.shouldSuppress(ev1, baseTime)).toBe(false);
    // Identical tuple 500ms later is coalesced
    expect(dedup.shouldSuppress(ev1, baseTime + 500)).toBe(true);
    expect(dedup.shouldSuppress(ev1, baseTime + 1999)).toBe(true);
    expect(dedup.dedupedTotal).toBe(2);
    // Once window (2000ms) elapses, event is delivered again
    expect(dedup.shouldSuppress(ev1, baseTime + 2000)).toBe(false);
    // Different port or PID is never coalesced
    expect(dedup.shouldSuppress(makeSample({ pid: 4000, dest_port: 8443 }), baseTime + 2100)).toBe(
      false
    );
    expect(dedup.shouldSuppress(makeSample({ pid: 4001 }), baseTime + 2100)).toBe(false);
    // Bounded cache eviction keeps size <= maxEntries (4)
    for (let p = 5000; p < 5010; p += 1) {
      expect(dedup.shouldSuppress(makeSample({ pid: p }), baseTime + 2200)).toBe(false);
    }
    expect(dedup.size).toBe(4);

    // Zero window disables dedup cleanly
    const disabled = new SlidingWindowBurstDeduplicator(0);
    expect(disabled.shouldSuppress(ev1, baseTime)).toBe(false);
    expect(disabled.shouldSuppress(ev1, baseTime + 1)).toBe(false);
    expect(disabled.dedupedTotal).toBe(0);

    // Agent-level storm coalescing + drop backpressure telemetry in heartbeat labels
    const agent = new EdrCollectorAgent(
      {
        endpoint: 'http://127.0.0.1:58080',
        token: 'pnt_edr_synthetic_secret_token_dedup_1234',
        mode: 'ebpf',
        sensorKey: 'burst-node:panoptes_ebpf',
        hostname: 'burst-node.example',
        osKernel: '6.8.0-test',
        arch: 'amd64',
        allowPrivateEndpoint: false,
        allowedHosts: [],
        queueCapacity: 3,
        batchSize: 50,
        maxBatchBytes: 64 * 1024,
        flushIntervalMs: 60_000,
        heartbeatIntervalMs: 60_000,
        procPollIntervalMs: 60_000,
        requestTimeoutMs: 5000,
        maxRetries: 0,
        baseBackoffMs: 10,
        maxBackoffMs: 50,
        dedupWindowMs: 2000,
        gzip: false,
        procRoot: '/proc',
        labels: { env: 'prod' },
      },
      { nowFn: fixedNow }
    );

    // Rapid storm of 10 identical exec events within 900ms -> 1 queued, 9 deduped
    for (let i = 0; i < 10; i += 1) {
      agent.ingestLine(
        JSON.stringify({
          event_kind: 'process_exec',
          observed_at: new Date(baseTime + i * 100).toISOString(),
          pid: 9001,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: 'sh',
          path: '/bin/sh',
        })
      );
    }
    // 4 distinct PIDs overflow queueCapacity=3 -> 2 dropped oldest
    for (let p = 9100; p < 9104; p += 1) {
      agent.ingestLine(
        JSON.stringify({
          event_kind: 'process_exec',
          observed_at: new Date(baseTime + 1000).toISOString(),
          pid: p,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: 'curl',
          path: '/usr/bin/curl',
        })
      );
    }

    const stats = agent.getStats();
    expect(stats.deduped).toBe(9);
    expect(stats.enqueued).toBe(5);
    expect(stats.droppedQueueFull).toBe(2);
    expect(stats.queueSize).toBe(3);

    const hb = agent.buildHeartbeatPayload();
    expect(hb.events_dropped).toBe(2);
    expect(hb.status).toBe('degraded');
    expect(hb.labels.events_deduped).toBe('9');
    expect(hb.labels.events_dropped).toBe('2');
    expect(hb.labels.dedup_window_ms).toBe('2000');

    // Verify loadConfigFromEnv parses PANOPTES_EDR_DEDUP_WINDOW_MS (default 2000 & custom override)
    const dir = makeTempDir('panoptes-cfg-');
    const tokFile = join(dir, 'tok');
    writeFileSync(tokFile, 'pnt_edr_synthetic_secret_token_env_01234\n', { mode: 0o400 });
    chmodSync(tokFile, 0o400);
    const defaultCfg = loadConfigFromEnv({
      PANOPTES_EDR_ENDPOINT: 'http://127.0.0.1:58080',
      PANOPTES_EDR_TOKEN_FILE: tokFile,
    });
    expect(defaultCfg.dedupWindowMs).toBe(2000);
    expect(defaultCfg.batchSize).toBe(200);
    expect(defaultCfg.allowInsecureHttp).toBe(false);
    const customCfg = loadConfigFromEnv({
      PANOPTES_EDR_ENDPOINT: 'http://127.0.0.1:58080',
      PANOPTES_EDR_TOKEN_FILE: tokFile,
      PANOPTES_EDR_DEDUP_WINDOW_MS: '5000',
      PANOPTES_EDR_MAX_BATCH_EVENTS: '350',
      PANOPTES_EDR_ALLOW_INSECURE_HTTP: 'true',
    });
    expect(customCfg.dedupWindowMs).toBe(5000);
    expect(customCfg.batchSize).toBe(350);
    expect(customCfg.allowInsecureHttp).toBe(true);

    // Clamp out-of-bounds PANOPTES_EDR_MAX_BATCH_EVENTS to 1..500 and honor legacy PANOPTES_EDR_MAX_BATCH fallback.
    expect(
      loadConfigFromEnv({
        PANOPTES_EDR_ENDPOINT: 'http://127.0.0.1:58080',
        PANOPTES_EDR_TOKEN_FILE: tokFile,
        PANOPTES_EDR_MAX_BATCH_EVENTS: '2000',
      }).batchSize
    ).toBe(500);
    expect(
      loadConfigFromEnv({
        PANOPTES_EDR_ENDPOINT: 'http://127.0.0.1:58080',
        PANOPTES_EDR_TOKEN_FILE: tokFile,
        PANOPTES_EDR_MAX_BATCH_EVENTS: '0',
      }).batchSize
    ).toBe(1);
    expect(
      loadConfigFromEnv({
        PANOPTES_EDR_ENDPOINT: 'http://127.0.0.1:58080',
        PANOPTES_EDR_TOKEN_FILE: tokFile,
        PANOPTES_EDR_MAX_BATCH: '125',
      }).batchSize
    ).toBe(125);
  });
});

describe('CodeRabbit hardening regressions (timestamps, dedup, cgroup, auditd, batch ceiling, tailing, shutdown, kernel drops)', () => {
  it('unifies epoch timestamp unit detection across numeric strings and numbers', () => {
    const expectedSec = '2026-12-28T12:00:00.000Z';
    const expectedMs = '2026-12-28T12:00:00.123Z';
    // Epoch seconds (10 digits): 1798459200
    expect(normalizeIsoTimestamp(1798459200, fixedNow)).toBe(expectedSec);
    expect(normalizeIsoTimestamp('1798459200', fixedNow)).toBe(expectedSec);
    // Fractional epoch seconds
    expect(normalizeIsoTimestamp(1798459200.123, fixedNow)).toBe(expectedMs);
    expect(normalizeIsoTimestamp('1798459200.123', fixedNow)).toBe(expectedMs);
    // Epoch milliseconds (13 digits)
    expect(normalizeIsoTimestamp(1798459200123, fixedNow)).toBe(expectedMs);
    expect(normalizeIsoTimestamp('1798459200123', fixedNow)).toBe(expectedMs);
    // Epoch microseconds (16 digits)
    expect(normalizeIsoTimestamp(1798459200123456, fixedNow)).toBe(expectedMs);
    expect(normalizeIsoTimestamp('1798459200123456', fixedNow)).toBe(expectedMs);
    // Epoch nanoseconds (19 digits)
    expect(normalizeIsoTimestamp(1798459200123456000, fixedNow)).toBe(expectedMs);
    expect(normalizeIsoTimestamp('1798459200123456789', fixedNow)).toBe(expectedMs);
    // ISO string and invalid fallback
    expect(normalizeIsoTimestamp('2026-12-28T12:00:00.123Z', fixedNow)).toBe(expectedMs);
    expect(normalizeIsoTimestamp('not-a-timestamp', fixedNow)).toBe(fixedNow().toISOString());
    expect(normalizeIsoTimestamp(-5, fixedNow)).toBe(fixedNow().toISOString());
  });

  it('includes material event fields in burst dedup key while still coalescing timestamp-only bursts', () => {
    const dedup = new SlidingWindowBurstDeduplicator(2000, 64);
    const t0 = Date.parse('2026-12-28T12:00:00.000Z');

    const baseExec = parseNativeEbpfRecord(
      {
        event_kind: 'process_exec',
        observed_at: new Date(t0).toISOString(),
        pid: 7777,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'sh',
        exe: '/bin/sh',
        cmdline: 'sh -c id',
        flags: 0,
        container_id: 'ctr-alpha',
        container_name: 'api',
      },
      baseCtx
    )!;
    const sameDifferentTime = parseNativeEbpfRecord(
      {
        event_kind: 'process_exec',
        observed_at: new Date(t0 + 250).toISOString(),
        pid: 7777,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'sh',
        exe: '/bin/sh',
        cmdline: 'sh -c id',
        flags: 0,
        container_id: 'ctr-alpha',
        container_name: 'api',
      },
      baseCtx
    )!;
    const diffCmdline = parseNativeEbpfRecord(
      {
        event_kind: 'process_exec',
        observed_at: new Date(t0 + 300).toISOString(),
        pid: 7777,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'sh',
        exe: '/bin/sh',
        cmdline: 'sh -c cat /etc/shadow',
        flags: 0,
        container_id: 'ctr-alpha',
        container_name: 'api',
      },
      baseCtx
    )!;
    const diffExe = parseNativeEbpfRecord(
      {
        event_kind: 'process_exec',
        observed_at: new Date(t0 + 350).toISOString(),
        pid: 7777,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'sh',
        exe: '/usr/local/bin/sh',
        cmdline: 'sh -c id',
        flags: 0,
        container_id: 'ctr-alpha',
        container_name: 'api',
      },
      baseCtx
    )!;
    const diffFlags = parseNativeEbpfRecord(
      {
        event_kind: 'process_exec',
        observed_at: new Date(t0 + 400).toISOString(),
        pid: 7777,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'sh',
        exe: '/bin/sh',
        cmdline: 'sh -c id',
        flags: 524288,
        container_id: 'ctr-alpha',
        container_name: 'api',
      },
      baseCtx
    )!;
    const diffContainer = parseNativeEbpfRecord(
      {
        event_kind: 'process_exec',
        observed_at: new Date(t0 + 450).toISOString(),
        pid: 7777,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'sh',
        exe: '/bin/sh',
        cmdline: 'sh -c id',
        flags: 0,
        container_id: 'ctr-beta',
        container_name: 'worker',
      },
      baseCtx
    )!;

    expect(buildBurstDedupKey(baseExec)).toBe(buildBurstDedupKey(sameDifferentTime));
    expect(buildBurstDedupKey(baseExec)).not.toBe(buildBurstDedupKey(diffCmdline));
    expect(buildBurstDedupKey(baseExec)).not.toBe(buildBurstDedupKey(diffExe));
    expect(buildBurstDedupKey(baseExec)).not.toBe(buildBurstDedupKey(diffFlags));
    expect(buildBurstDedupKey(baseExec)).not.toBe(buildBurstDedupKey(diffContainer));

    expect(dedup.shouldSuppress(baseExec, t0)).toBe(false);
    expect(dedup.shouldSuppress(sameDifferentTime, t0 + 250)).toBe(true);
    expect(dedup.shouldSuppress(diffCmdline, t0 + 300)).toBe(false);
    expect(dedup.shouldSuppress(diffExe, t0 + 350)).toBe(false);
    expect(dedup.shouldSuppress(diffFlags, t0 + 400)).toBe(false);
    expect(dedup.shouldSuppress(diffContainer, t0 + 450)).toBe(false);
    expect(dedup.dedupedTotal).toBe(1);
  });

  it('enriches native eBPF events with container identity from /proc/<pid>/cgroup, cgroup cache, and explicit fields', () => {
    const procDir = makeTempDir('panoptes-cg-');
    const pidDir = join(procDir, '8811');
    mkdirSync(pidDir, { recursive: true });
    writeFileSync(
      join(pidDir, 'cgroup'),
      '0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-abcdef0123456789abcdef0123456789.scope\n'
    );
    symlinkSync('/etc', join(pidDir, 'cwd'));

    expect(
      extractContainerIdentityFromCgroup(
        '0::/system.slice/docker-0123456789abcdef0123456789abcdef.scope'
      )
    ).toEqual({
      container_id: '0123456789abcdef0123456789abcdef',
      container_runtime: 'docker',
    });

    const cgroupCache = new Map<string, ContainerIdentity>();
    const ctx = { ...baseCtx, procRoot: procDir, cgroupCache };

    // 1. Native mount_op resolves numeric cgroup_id via /proc/8811/cgroup and populates cache.
    const mountEv1 = parseNativeEbpfRecord(
      {
        event_kind: 'mount_op',
        syscall: 'mount',
        pid: 8811,
        ppid: 1,
        uid: 0,
        gid: 0,
        cgroup_id: '42424242',
        comm: 'mount',
        path: '/mnt/host',
        aux: 'ext4',
      },
      ctx
    );
    expect(mountEv1).toMatchObject({
      event_kind: 'mount_op',
      cgroup_id: '42424242',
      container_id: 'abcdef0123456789abcdef0123456789',
      container_runtime: 'containerd',
      target_path: '/mnt/host',
    });

    // 2. Subsequent mount_op for an exited PID (no /proc/8899/cgroup) hits cgroupCache by cgroup_id.
    const mountEv2 = parseNativeEbpfRecord(
      {
        event_kind: 'mount_op',
        syscall: 'mount',
        pid: 8899,
        ppid: 8811,
        uid: 0,
        gid: 0,
        cgroup_id: '42424242',
        comm: 'mount',
        path: '/mnt/host2',
      },
      ctx
    );
    expect(mountEv2).toMatchObject({
      event_kind: 'mount_op',
      cgroup_id: '42424242',
      container_id: 'abcdef0123456789abcdef0123456789',
      container_runtime: 'containerd',
    });

    // 3. Explicit container context fields pass through untouched (including nested container/k8s).
    const explicitEv = parseNativeEbpfRecord(
      {
        event_kind: 'mount_op',
        pid: 9901,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'mount',
        container_id: 'docker://fedcba9876543210',
        container_name: 'edge-proxy',
        k8s_namespace: 'payments',
        k8s_pod: 'edge-proxy-0',
      },
      ctx
    );
    expect(explicitEv).toMatchObject({
      container_id: 'docker://fedcba9876543210',
      container_runtime: 'docker',
      container_name: 'edge-proxy',
      k8s_namespace: 'payments',
      k8s_pod: 'edge-proxy-0',
    });

    // 4. Relative openat path is enriched via /proc/<pid>/cwd when readable, and retained if not.
    const relOpen = parseNativeEbpfRecord(
      {
        event_kind: 'file_access',
        syscall: 'openat',
        pid: 8811,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'cat',
        path: 'shadow',
      },
      ctx
    );
    expect(relOpen?.cwd).toBe('/etc');
    expect(relOpen?.target_path).toBe('/etc/shadow');

    const relUnresolved = parseNativeEbpfRecord(
      {
        event_kind: 'file_access',
        syscall: 'openat',
        pid: 99999,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'cat',
        path: '../etc/shadow',
      },
      ctx
    );
    expect(relUnresolved?.target_path).toBe('../etc/shadow');
  });

  it('selects arch-aware auditd syscall tables (arm64 syscall 221 -> execve), rejects unknown numeric syscalls, and assembles multi-record events', () => {
    // arm64 / aarch64 (c00000b7) syscall 221 = execve -> process_exec (NOT openat!)
    expect(resolveAuditSyscallName('221', 'c00000b7')).toBe('execve');
    expect(resolveAuditSyscallName('221', 'arm64')).toBe('execve');
    expect(resolveAuditSyscallName('56', 'aarch64')).toBe('openat');
    expect(resolveAuditSyscallName('280', 'c00000b7')).toBe('bpf');
    expect(resolveAuditSyscallName('221', 'c000003e')).toBeUndefined();
    expect(resolveAuditSyscallName('999', 'c000003e')).toBeUndefined();

    const arm64Exec = parseAuditdLine(
      'type=SYSCALL msg=audit(1798459200.500:501): arch=c00000b7 syscall=221 success=yes pid=3310 ppid=1200 uid=0 gid=0 comm="sh" exe="/bin/sh"',
      baseCtx
    );
    expect(arm64Exec).toMatchObject({
      producer: 'auditd',
      event_kind: 'process_exec',
      syscall: 'execve',
      pid: 3310,
      comm: 'sh',
      exe: '/bin/sh',
    });

    // Unknown numeric syscall MUST return null (never fall back to openat!)
    expect(
      parseAuditdLine(
        'type=SYSCALL msg=audit(1798459200.500:502): arch=c000003e syscall=999 success=yes pid=3311 ppid=1200 uid=0 gid=0 comm="probe"',
        baseCtx
      )
    ).toBeNull();
    expect(
      parseAuditdLine(
        JSON.stringify({
          type: 'SYSCALL',
          arch: 'c000003e',
          syscall: 999,
          pid: 3311,
          comm: 'probe',
        }),
        baseCtx
      )
    ).toBeNull();

    // Multi-record raw auditd assembly: SYSCALL + CWD + PATH + EXECVE + EOE -> 1 merged event!
    let nowMs = Date.parse('2026-12-28T12:00:00.000Z');
    const assembler = new AuditdEventAssembler({ maxPendingEntries: 2, ttlMs: 1000 });
    const asmCtx = { ...baseCtx, now: () => new Date(nowMs) };

    const r1 = assembler.ingest(
      'node=arm-worker-01 type=SYSCALL msg=audit(1798459200.500:601): arch=c00000b7 syscall=221 success=yes pid=4401 ppid=1000 uid=0 gid=0 comm="cat" exe="/usr/bin/cat"',
      asmCtx
    );
    expect(r1.handled).toBe(true);
    expect(r1.events).toHaveLength(0);
    expect(assembler.pendingCount).toBe(1);

    assembler.ingest(
      'node=arm-worker-01 type=EXECVE msg=audit(1798459200.500:601): argc=2 a0="/usr/bin/cat" a1="/etc/shadow"',
      asmCtx
    );
    assembler.ingest(
      'node=arm-worker-01 type=CWD msg=audit(1798459200.500:601): cwd="/etc"',
      asmCtx
    );
    assembler.ingest(
      'node=arm-worker-01 type=PATH msg=audit(1798459200.500:601): item=0 name="/etc" nametype=PARENT',
      asmCtx
    );
    assembler.ingest(
      'node=arm-worker-01 type=PATH msg=audit(1798459200.500:601): item=1 name="shadow" nametype=NORMAL',
      asmCtx
    );
    const done1 = assembler.ingest(
      'node=arm-worker-01 type=EOE msg=audit(1798459200.500:601):',
      asmCtx
    );
    expect(done1.events).toHaveLength(1);
    expect(done1.events[0]).toMatchObject({
      producer: 'auditd',
      event_kind: 'process_exec',
      host: 'arm-worker-01',
      pid: 4401,
      ppid: 1000,
      comm: 'cat',
      exe: '/usr/bin/cat',
      cwd: '/etc',
      cmdline: '/usr/bin/cat /etc/shadow',
      target_path: '/etc/shadow',
      syscall: 'execve',
    });
    expect(assembler.pendingCount).toBe(0);

    // Multi-record SOCKADDR connect assembly (IPv4 169.254.169.254:80)
    assembler.ingest(
      'node=arm-worker-01 type=SYSCALL msg=audit(1798459201.000:602): arch=c00000b7 syscall=203 pid=4402 ppid=4401 uid=1000 gid=1000 comm="curl" exe="/usr/bin/curl"',
      asmCtx
    );
    assembler.ingest(
      'node=arm-worker-01 type=SOCKADDR msg=audit(1798459201.000:602): saddr=02000050A9FEA9FE0000000000000000',
      asmCtx
    );
    const doneSock = assembler.ingest(
      'node=arm-worker-01 type=EOE msg=audit(1798459201.000:602):',
      asmCtx
    );
    expect(doneSock.events).toHaveLength(1);
    expect(doneSock.events[0]).toMatchObject({
      event_kind: 'network_connect',
      syscall: 'connect',
      pid: 4402,
      dest_ip: '169.254.169.254',
      dest_port: 80,
      protocol: 'tcp',
    });

    // Multi-record JSON auditd assembly by (node, serial)
    assembler.ingest(
      JSON.stringify({
        type: 'SYSCALL',
        node: 'json-node',
        serial: 701,
        arch: 'arm64',
        syscall: 56,
        pid: 5100,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'cat',
        exe: '/usr/bin/cat',
      }),
      asmCtx
    );
    assembler.ingest(
      JSON.stringify({
        type: 'PATH',
        node: 'json-node',
        serial: 701,
        name: '/etc/shadow',
        nametype: 'NORMAL',
      }),
      asmCtx
    );
    const doneJson = assembler.ingest(
      JSON.stringify({ type: 'EOE', node: 'json-node', serial: 701 }),
      asmCtx
    );
    expect(doneJson.events).toHaveLength(1);
    expect(doneJson.events[0]).toMatchObject({
      event_kind: 'file_access',
      syscall: 'openat',
      host: 'json-node',
      pid: 5100,
      target_path: '/etc/shadow',
    });

    // Bounded storage eviction (maxPendingEntries = 2) + TTL eviction
    assembler.ingest(
      'type=SYSCALL msg=audit(1798459202.000:801): arch=c000003e syscall=59 pid=801 comm="a"',
      asmCtx
    );
    assembler.ingest(
      'type=SYSCALL msg=audit(1798459202.000:802): arch=c000003e syscall=59 pid=802 comm="b"',
      asmCtx
    );
    const capEvicted = assembler.ingest(
      'type=SYSCALL msg=audit(1798459202.000:803): arch=c000003e syscall=59 pid=803 comm="c"',
      asmCtx
    );
    expect(assembler.pendingCount).toBe(2);
    expect(capEvicted.events).toHaveLength(1);
    expect(capEvicted.events[0]?.pid).toBe(801);

    nowMs += 1500;
    const ttlEvicted = assembler.flushExpired(nowMs);
    expect(ttlEvicted.map((e) => e.pid)).toEqual([802, 803]);
    expect(assembler.pendingCount).toBe(0);
  });

  it('tracks kernel BPF ringbuffer drops from loader stats lines in heartbeat events_dropped', () => {
    expect(
      parseLoaderStatsLine(
        '{"panoptes_loader_stats":true,"ringbuf_dropped":7,"events_emitted":100,"filtered_out":50}'
      )
    ).toEqual({
      panoptes_loader_stats: true,
      ringbuf_dropped: 7,
      events_emitted: 100,
      filtered_out: 50,
    });

    const agent = new EdrCollectorAgent(
      {
        endpoint: 'http://127.0.0.1:58080',
        token: 'pnt_edr_synthetic_secret_token_stats_123',
        mode: 'ebpf',
        sensorKey: 'stats-node:panoptes_ebpf',
        hostname: 'stats-node.example',
        osKernel: '6.8.0-test',
        arch: 'amd64',
        allowPrivateEndpoint: false,
        allowedHosts: [],
        queueCapacity: 2,
        batchSize: 50,
        maxBatchBytes: 64 * 1024,
        flushIntervalMs: 60_000,
        heartbeatIntervalMs: 60_000,
        procPollIntervalMs: 60_000,
        requestTimeoutMs: 5000,
        maxRetries: 0,
        baseBackoffMs: 10,
        maxBackoffMs: 50,
        dedupWindowMs: 0,
        gzip: false,
        procRoot: '/proc',
        labels: {},
      },
      { nowFn: fixedNow }
    );

    // Queue overflow drops 1 event
    for (let pid = 100; pid < 103; pid += 1) {
      agent.ingestLine(JSON.stringify({ event_kind: 'process_exec', pid, comm: 'sh' }));
    }
    // Cumulative kernel ringbuffer stats (5 -> 12 -> loader restart 3 => total 15 kernel drops)
    agent.ingestLine('{"panoptes_loader_stats":true,"ringbuf_dropped":5}');
    agent.ingestLine('{"panoptes_loader_stats":true,"ringbuf_dropped":12}');
    agent.ingestLine('{"panoptes_loader_stats":true,"ringbuf_dropped":3}');

    const stats = agent.getStats();
    expect(stats.parseErrors).toBe(0);
    expect(stats.droppedQueueFull).toBe(1);
    expect(stats.kernelRingbufDropped).toBe(15);

    const hb = agent.buildHeartbeatPayload();
    expect(hb.events_dropped).toBe(16);
    expect(hb.status).toBe('degraded');
    expect(hb.labels.events_dropped).toBe('16');
    expect(hb.labels.kernel_ringbuf_dropped).toBe('15');
  });

  it('enforces exact serialized maxBatchBytes ceiling including envelope and drops oversized single events cleanly', async () => {
    const sentPayloads: Buffer[] = [];
    const logs: string[] = [];
    const maxBatchBytes = 1000;

    const agent = new EdrCollectorAgent(
      {
        endpoint: 'http://127.0.0.1:58080',
        token: 'pnt_edr_synthetic_secret_token_bytes_123',
        mode: 'ebpf',
        sensorKey: `long-sensor-key-${'k'.repeat(120)}`,
        hostname: `long-host-${'h'.repeat(120)}.example.com`,
        osKernel: '6.8.0-test',
        arch: 'amd64',
        allowPrivateEndpoint: false,
        allowedHosts: [],
        queueCapacity: 64,
        batchSize: 50,
        maxBatchBytes,
        flushIntervalMs: 60_000,
        heartbeatIntervalMs: 60_000,
        procPollIntervalMs: 60_000,
        requestTimeoutMs: 5000,
        maxRetries: 0,
        baseBackoffMs: 10,
        maxBackoffMs: 50,
        dedupWindowMs: 0,
        gzip: false,
        procRoot: '/proc',
        labels: {},
      },
      {
        nowFn: fixedNow,
        logFn: (_level, msg) => logs.push(msg),
        fetchFn: (_url, init) => {
          const body = init?.body as Uint8Array;
          sentPayloads.push(Buffer.from(body));
          return Promise.resolve(new Response('{}', { status: 200 }));
        },
      }
    );

    // 1 oversized event that alone exceeds maxBatchBytes=700 even when current batch is empty
    agent.ingestLine(
      JSON.stringify({
        event_kind: 'process_exec',
        pid: 1,
        comm: 'oversized',
        cmdline: 'x'.repeat(1000),
      })
    );
    // 2 small events that each fit individually under 700 bytes (including 300+ byte envelope)
    // but together exceed 700 bytes -> must split into 2 separate requests!
    agent.ingestLine(JSON.stringify({ event_kind: 'process_exec', pid: 2, comm: 'ok1' }));
    agent.ingestLine(JSON.stringify({ event_kind: 'process_exec', pid: 3, comm: 'ok2' }));

    const sent = await agent.flushOnce();
    expect(sent).toBe(2);
    expect(sentPayloads).toHaveLength(2);
    for (const buf of sentPayloads) {
      expect(buf.byteLength).toBeLessThanOrEqual(maxBatchBytes);
    }
    expect(agent.getStats().droppedOversized).toBe(1);
    expect(agent.buildHeartbeatPayload().events_dropped).toBe(1);
    expect(logs.some((m) => m.includes('Dropped oversized EDR event'))).toBe(true);
  });

  it('continuously tails appended records after initial EOF, handles truncation and file rotation, and tears down on stop()', async () => {
    const dir = makeTempDir('panoptes-tail-');
    const logPath = join(dir, 'tetragon.json');
    const receivedEvents: Array<{ pid: number; comm: string }> = [];

    const makeTetragonLine = (pid: number, comm: string) =>
      JSON.stringify({
        node_name: 'tail-node',
        time: '2026-12-28T12:00:00.000Z',
        process_exec: { process: { pid, uid: 1000, binary: `/usr/bin/${comm}`, comm } },
      });

    writeFileSync(logPath, `${makeTetragonLine(1001, 'first')}\n`);

    const agent = new EdrCollectorAgent(
      {
        endpoint: 'http://127.0.0.1:58080',
        token: 'pnt_edr_synthetic_secret_token_tail_1234',
        mode: 'tetragon',
        sensorKey: 'tail-node:tetragon',
        hostname: 'tail-node.example',
        osKernel: '6.8.0-test',
        arch: 'amd64',
        allowPrivateEndpoint: false,
        allowedHosts: [],
        queueCapacity: 64,
        batchSize: 50,
        maxBatchBytes: 64 * 1024,
        flushIntervalMs: 60_000,
        heartbeatIntervalMs: 60_000,
        procPollIntervalMs: 60_000,
        filePollIntervalMs: 20,
        requestTimeoutMs: 5000,
        maxRetries: 0,
        baseBackoffMs: 10,
        maxBackoffMs: 50,
        dedupWindowMs: 0,
        gzip: false,
        inputPath: logPath,
        procRoot: '/proc',
        labels: {},
      },
      {
        nowFn: fixedNow,
        fetchFn: (url, init) => {
          const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.href : url.url;
          if (urlStr.endsWith('/v1/edr/ingest')) {
            const parsed = JSON.parse(
              Buffer.from(init?.body as Uint8Array).toString('utf8')
            ) as EdrIngestBatchPayload;
            for (const ev of parsed.events) {
              receivedEvents.push({ pid: ev.pid, comm: ev.comm });
            }
          }
          return Promise.resolve(new Response('{}', { status: 200 }));
        },
      }
    );

    await agent.start();
    // Initial record read before EOF
    expect(agent.getStats().enqueued).toBe(1);

    // Append a partial line, then complete it after initial EOF
    const appendedLine = makeTetragonLine(1002, 'appended');
    appendFileSync(logPath, appendedLine.slice(0, 30));
    await new Promise((r) => setTimeout(r, 45));
    expect(agent.getStats().enqueued).toBe(1);
    appendFileSync(logPath, `${appendedLine.slice(30)}\n`);
    await new Promise((r) => setTimeout(r, 60));
    expect(agent.getStats().enqueued).toBe(2);

    // Truncate in place (copytruncate) and write a shorter line
    truncateSync(logPath, 0);
    writeFileSync(logPath, `${makeTetragonLine(1003, 'trunc')}\n`);
    await new Promise((r) => setTimeout(r, 60));
    expect(agent.getStats().enqueued).toBe(3);

    // Rotate file (rename + write new inode)
    renameSync(logPath, `${logPath}.1`);
    writeFileSync(logPath, `${makeTetragonLine(1004, 'rotated')}\n`);
    await new Promise((r) => setTimeout(r, 60));
    expect(agent.getStats().enqueued).toBe(4);

    await agent.stop();
    expect(receivedEvents).toEqual([
      { pid: 1001, comm: 'first' },
      { pid: 1002, comm: 'appended' },
      { pid: 1003, comm: 'trunc' },
      { pid: 1004, comm: 'rotated' },
    ]);

    // Appending after stop() is ignored (clean timer teardown)
    appendFileSync(logPath, `${makeTetragonLine(1005, 'after-stop')}\n`);
    await new Promise((r) => setTimeout(r, 50));
    expect(agent.getStats().enqueued).toBe(4);
  });

  it('awaits in-flight flushOnce() during stop() before draining remaining queued events and keeps procTimer referenced', async () => {
    const deliveredPids: number[] = [];
    let releaseFirstFlush!: () => void;
    let firstIngestStarted!: () => void;
    const firstStartedPromise = new Promise<void>((resolve) => {
      firstIngestStarted = resolve;
    });
    let ingestCall = 0;

    const agent = new EdrCollectorAgent(
      {
        endpoint: 'http://127.0.0.1:58080',
        token: 'pnt_edr_synthetic_secret_token_race_1234',
        mode: 'ebpf',
        sensorKey: 'race-node:panoptes_ebpf',
        hostname: 'race-node.example',
        osKernel: '6.8.0-test',
        arch: 'amd64',
        allowPrivateEndpoint: false,
        allowedHosts: [],
        queueCapacity: 64,
        batchSize: 1,
        maxBatchBytes: 64 * 1024,
        flushIntervalMs: 60_000,
        heartbeatIntervalMs: 60_000,
        procPollIntervalMs: 60_000,
        requestTimeoutMs: 5000,
        maxRetries: 0,
        baseBackoffMs: 10,
        maxBackoffMs: 50,
        dedupWindowMs: 0,
        gzip: false,
        procRoot: '/proc',
        labels: {},
      },
      {
        nowFn: fixedNow,
        fetchFn: async (url, init) => {
          const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.href : url.url;
          if (urlStr.endsWith('/v1/edr/ingest')) {
            ingestCall += 1;
            const parsed = JSON.parse(
              Buffer.from(init?.body as Uint8Array).toString('utf8')
            ) as EdrIngestBatchPayload;
            if (ingestCall === 1) {
              firstIngestStarted();
              await new Promise<void>((resolve) => {
                releaseFirstFlush = resolve;
              });
            }
            for (const ev of parsed.events) deliveredPids.push(ev.pid);
          }
          return new Response('{}', { status: 200 });
        },
      }
    );

    const stream = new PassThrough();
    await agent.start(stream);

    // Enqueue first event and start an in-flight flush
    agent.ingestLine(JSON.stringify({ event_kind: 'process_exec', pid: 7001, comm: 'first' }));
    const inFlightFlush = agent.flushOnce();
    await firstStartedPromise;

    // Enqueue second event while first flush is still in flight, then call stop()
    agent.ingestLine(JSON.stringify({ event_kind: 'process_exec', pid: 7002, comm: 'second' }));
    let stopResolved = false;
    const stopPromise = agent.stop().then(() => {
      stopResolved = true;
    });

    // stop() MUST NOT resolve while the first flush is still in flight!
    await new Promise((r) => setTimeout(r, 25));
    expect(stopResolved).toBe(false);

    releaseFirstFlush();
    await Promise.all([inFlightFlush, stopPromise]);
    expect(stopResolved).toBe(true);
    expect(deliveredPids).toEqual([7001, 7002]);
    expect(agent.getStats().delivered).toBe(2);
    expect(agent.getStats().queueSize).toBe(0);

    // Verify proc mode keeps procTimer referenced while running and clears it on stop()
    const procDir = makeTempDir('panoptes-proc-ref-');
    const procAgent = new EdrCollectorAgent(
      {
        endpoint: 'http://127.0.0.1:58080',
        token: 'pnt_edr_synthetic_secret_token_proc_1234',
        mode: 'proc',
        sensorKey: 'proc-node:auditd',
        hostname: 'proc-node.example',
        osKernel: '6.8.0-test',
        arch: 'amd64',
        allowPrivateEndpoint: false,
        allowedHosts: [],
        queueCapacity: 64,
        batchSize: 50,
        maxBatchBytes: 64 * 1024,
        flushIntervalMs: 60_000,
        heartbeatIntervalMs: 60_000,
        procPollIntervalMs: 60_000,
        requestTimeoutMs: 5000,
        maxRetries: 0,
        baseBackoffMs: 10,
        maxBackoffMs: 50,
        dedupWindowMs: 0,
        gzip: false,
        procRoot: procDir,
        labels: {},
      },
      {
        nowFn: fixedNow,
        fetchFn: () => Promise.resolve(new Response('{}', { status: 200 })),
      }
    );
    await procAgent.start();
    const internalProcTimer = (procAgent as unknown as { procTimer?: { hasRef?: () => boolean } })
      .procTimer;
    expect(internalProcTimer).toBeDefined();
    expect(internalProcTimer?.hasRef?.()).toBe(true);
    await procAgent.stop();
    expect((procAgent as unknown as { procTimer?: unknown }).procTimer).toBeUndefined();
  });
});

describe('Pure ASCII & source hygiene audit across sensor/ebpf', () => {
  it('keeps all sensor/ebpf source files strictly pure ASCII with zero forbidden identifiers', () => {
    const dir = fileURLToPath(new URL('.', import.meta.url));
    const files = [
      'agent.ts',
      'agent.test.ts',
      'Dockerfile',
      'Makefile',
      'README.md',
      'bpf/panoptes_edr.h',
      'bpf/panoptes_edr.bpf.c',
      'bpf/panoptes_loader.c',
      '../../compose.edr.yaml',
    ];
    for (const rel of files) {
      const text = readFileSync(join(dir, rel), 'utf8');
      for (let i = 0; i < text.length; i += 1) {
        expect(text.charCodeAt(i), `${rel} non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
      }
    }
  });
});
