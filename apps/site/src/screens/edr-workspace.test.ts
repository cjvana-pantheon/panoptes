import { readFileSync } from 'node:fs';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { AppContext, PlaceContext } from '../ui.js';
import { CloudPostureScreen } from './cloud-posture.js';
import {
  EDR_EVENT_KINDS,
  EDR_EXPECTED_EBPF_TRACEPOINTS,
  EdrWorkspace,
  EdrWorkspaceView,
  ProcessLineageTree,
  buildEdrSummaryMarkdown,
  canTriageEdrRole,
  detectNodePrivilegeTransition,
  edrDetectionStatusTone,
  edrDetectionsListSchema,
  edrEventKindLabel,
  edrEventKindTone,
  edrEventsSearchSchema,
  edrFleetSummaryState,
  edrProducerLabel,
  edrSensorStatusTone,
  edrSensorsListSchema,
  extractDetectionK8sBoundary,
  formatBigCount,
  formatProcessLineageText,
  parseSensorDedupHealth,
  summarizeFleetDedupHealth,
  type EdrDetectionsList,
  type EdrEventsSearch,
  type EdrSensorsList,
} from './edr-workspace.js';

function renderInApp(node: ReactNode, role: Account['role'] = 'admin'): string {
  const analytics: SiteAnalytics = {
    track: vi.fn(),
    flush: vi.fn(),
  } as unknown as SiteAnalytics;
  const neverPromise = (): Promise<never> => new Promise<never>(() => {});
  const api: ApiClient = {
    call: vi.fn(() => neverPromise()),
    chatgpt: vi.fn(() => neverPromise()),
    session: vi.fn(() => neverPromise()),
    openAccess: vi.fn(() => neverPromise()),
    exchange: vi.fn(() => neverPromise()),
    signOut: vi.fn(() => Promise.resolve()),
    capabilityNames: vi.fn(() => Promise.resolve([])),
    mcpOnboarding: vi.fn(() => neverPromise()),
  };
  const account: Account = {
    id: '11111111-1111-4111-8111-111111111111',
    email: 'security@example.com',
    display_name: 'Security Lead',
    role,
  };
  return renderToStaticMarkup(
    createElement(
      AppContext.Provider,
      { value: { api, analytics, account, cloudflareAccess: false } },
      createElement(PlaceContext.Provider, { value: 'Inventory' }, node)
    )
  );
}

const SAMPLE_SENSORS: EdrSensorsList = {
  items: [
    {
      id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      sensor_key: 'prod-api-01-ebpf',
      producer: 'panoptes_ebpf',
      hostname: { untrusted: true, text: 'prod-api-01.example.test' },
      os_kernel: { untrusted: true, text: '6.8.0-45-generic' },
      arch: 'amd64',
      sensor_version: '1.2.0',
      status: 'online',
      ebpf_programs: [
        'sched_process_exec',
        'sys_enter_openat',
        'sys_enter_connect',
        'sys_enter_ptrace',
        'sys_enter_setns',
        'sys_enter_mount',
        'sys_enter_memfd_create',
        'sys_enter_init_module',
        'sys_enter_setuid',
        'sys_enter_bpf',
        'sys_enter_io_uring_setup',
        'sys_enter_userfaultfd',
      ],
      events_ingested: '142850',
      events_dropped: '0',
      labels: {
        untrusted: true,
        text: '{"mode":"ebpf","events_deduped":"18420","dedup_window_ms":"2000"}',
      },
      last_heartbeat_at: '2026-12-28T12:45:00.000Z',
    },
    {
      id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      sensor_key: 'prod-k8s-02-tetragon',
      producer: 'tetragon',
      hostname: { untrusted: true, text: 'prod-k8s-02.example.test' },
      os_kernel: { untrusted: true, text: '6.6.14-linuxkit' },
      arch: 'arm64',
      sensor_version: '1.1.2',
      status: 'degraded',
      ebpf_programs: ['kprobe_execve'],
      events_ingested: '89210',
      events_dropped: '14',
      last_heartbeat_at: '2026-12-28T12:40:00.000Z',
    },
  ],
  online_count: 1,
  degraded_count: 1,
  offline_count: 0,
  total_events_ingested: '232060',
};

const SAMPLE_DETECTIONS: EdrDetectionsList = {
  items: [
    {
      id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      fingerprint: 'a'.repeat(64),
      rule_id: 'edr:webshell_spawn',
      sensor_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      hostname: { untrusted: true, text: 'prod-api-01.example.test' },
      container_id: { untrusted: true, text: 'ctr-northwind-api-01' },
      image_digest: { untrusted: true, text: 'sha256:' + 'b'.repeat(64) },
      severity: 'critical',
      status: 'open',
      title: {
        untrusted: true,
        text: 'Web server spawned interactive shell <script>test</script>',
      },
      summary: {
        untrusted: true,
        text: 'Process sh (pid 4120) spawned from node (pid 1044) attempted credential read.',
      },
      mitre_techniques: ['T1059.004', 'T1505.003'],
      process_chain: [
        {
          pid: 1044,
          ppid: 1,
          uid: 1000,
          comm: { untrusted: true, text: 'node' },
          exe: { untrusted: true, text: '/usr/local/bin/node' },
          cmdline: { untrusted: true, text: 'node dist/server.js' },
        },
        {
          pid: 4120,
          ppid: 1044,
          uid: 0,
          comm: { untrusted: true, text: 'sh' },
          exe: { untrusted: true, text: '/bin/sh' },
          cmdline: { untrusted: true, text: '/bin/sh -c cat /etc/shadow' },
        },
      ],
      runtime_evidence: {
        untrusted: true,
        text: '{"event_kind":"process_exec","uid":0,"k8s_namespace":"payments-prod","k8s_pod":"northwind-api-7f8b9"}',
      },
      event_count: 3,
      linked_finding_id: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
      case_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
      first_seen_at: '2026-12-28T12:30:00.000Z',
      last_seen_at: '2026-12-28T12:44:00.000Z',
    },
  ],
  open_count: 1,
  critical_high_count: 1,
  runtime_linked_count: 1,
};

const SAMPLE_EVENTS: EdrEventsSearch = {
  items: [
    {
      id: '9001',
      observed_at: '2026-12-28T12:44:00.000Z',
      sensor_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      producer: 'panoptes_ebpf',
      event_kind: 'file_access',
      severity: 'high',
      hostname: { untrusted: true, text: 'prod-api-01.example.test' },
      pid: 4120,
      ppid: 1044,
      uid: 0,
      gid: 0,
      comm: { untrusted: true, text: 'cat' },
      exe: { untrusted: true, text: '/usr/bin/cat' },
      cmdline: { untrusted: true, text: 'cat /etc/shadow' },
      sha256: null,
      cgroup_id: null,
      container_id: { untrusted: true, text: 'ctr-northwind-api-01' },
      image_digest: null,
      k8s_namespace: null,
      k8s_pod: null,
      target_path: { untrusted: true, text: '/etc/shadow' },
      dest_ip: '198.51.100.12',
      dest_port: 443,
      syscall: 'openat',
      mitre_techniques: ['T1003.008'],
    },
    {
      id: '9002',
      observed_at: '2026-12-28T12:45:00.000Z',
      sensor_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      producer: 'panoptes_ebpf',
      event_kind: 'bpf_load',
      severity: 'critical',
      hostname: { untrusted: true, text: 'prod-api-01.example.test' },
      pid: 4199,
      ppid: 4120,
      uid: 0,
      gid: 0,
      comm: { untrusted: true, text: 'bpftool' },
      exe: { untrusted: true, text: '/usr/sbin/bpftool' },
      cmdline: { untrusted: true, text: 'bpftool prog load /tmp/trace.o /sys/fs/bpf/hook' },
      sha256: null,
      cgroup_id: null,
      container_id: { untrusted: true, text: 'ctr-northwind-api-01' },
      image_digest: null,
      k8s_namespace: null,
      k8s_pod: null,
      target_path: null,
      dest_ip: null,
      dest_port: null,
      syscall: 'bpf',
      mitre_techniques: ['T1014'],
    },
    {
      id: '9003',
      observed_at: '2026-12-28T12:46:00.000Z',
      sensor_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      producer: 'panoptes_ebpf',
      event_kind: 'io_uring_setup',
      severity: 'high',
      hostname: { untrusted: true, text: 'prod-api-01.example.test' },
      pid: 4210,
      ppid: 4120,
      uid: 0,
      gid: 0,
      comm: { untrusted: true, text: 'ring-worker' },
      exe: { untrusted: true, text: '/tmp/ring-worker' },
      cmdline: { untrusted: true, text: '/tmp/ring-worker --entries 64' },
      sha256: null,
      cgroup_id: null,
      container_id: null,
      image_digest: null,
      k8s_namespace: null,
      k8s_pod: null,
      target_path: null,
      dest_ip: null,
      dest_port: null,
      syscall: 'io_uring_setup',
      mitre_techniques: ['T1562.001'],
    },
    {
      id: '9004',
      observed_at: '2026-12-28T12:47:00.000Z',
      sensor_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      producer: 'panoptes_ebpf',
      event_kind: 'userfaultfd',
      severity: 'high',
      hostname: { untrusted: true, text: 'prod-api-01.example.test' },
      pid: 4222,
      ppid: 4120,
      uid: 1000,
      gid: 1000,
      comm: { untrusted: true, text: 'uffd-probe' },
      exe: { untrusted: true, text: '/tmp/uffd-probe' },
      cmdline: { untrusted: true, text: '/tmp/uffd-probe' },
      sha256: null,
      cgroup_id: null,
      container_id: null,
      image_digest: null,
      k8s_namespace: null,
      k8s_pod: null,
      target_path: null,
      dest_ip: null,
      dest_port: null,
      syscall: 'userfaultfd',
      mitre_techniques: ['T1068'],
    },
  ],
};

function makeViewProps(overrides: Partial<Parameters<typeof EdrWorkspaceView>[0]> = {}) {
  return {
    subTab: 'detections' as const,
    onSubTabChange: vi.fn(),
    canTriage: true,
    notWired: false,
    sensors: SAMPLE_SENSORS,
    sensorsLoading: false,
    sensorsError: null,
    onReloadSensors: vi.fn(),
    detections: SAMPLE_DETECTIONS,
    detectionsLoading: false,
    detectionsError: null,
    onReloadDetections: vi.fn(),
    events: SAMPLE_EVENTS,
    eventsLoading: false,
    eventsError: null,
    onReloadEvents: vi.fn(),
    detStatus: '',
    onDetStatusChange: vi.fn(),
    detSeverity: '',
    onDetSeverityChange: vi.fn(),
    detHost: '',
    onDetHostChange: vi.fn(),
    onClearDetFilters: vi.fn(),
    selectedDetId: null,
    onSelectDet: vi.fn(),
    sensorProducer: '',
    onSensorProducerChange: vi.fn(),
    sensorStatus: '',
    onSensorStatusChange: vi.fn(),
    onClearSensorFilters: vi.fn(),
    evHost: '',
    onEvHostChange: vi.fn(),
    evKind: '',
    onEvKindChange: vi.fn(),
    evSeverity: '',
    onEvSeverityChange: vi.fn(),
    evWindow: '24h',
    onEvWindowChange: vi.fn(),
    onClearEvFilters: vi.fn(),
    onRefreshAll: vi.fn(),
    onCopySummary: vi.fn(),
    onCopyLineage: vi.fn(),
    onUpdateDetection: vi.fn(),
    actionBusy: false,
    actionFeedback: null,
    ...overrides,
  };
}

describe('eBPF Kernel EDR Workspace schemas, helpers, and views', () => {
  it('validates untrusted wire schemas and rejects unwrapped untrusted fields', () => {
    expect(edrSensorsListSchema.safeParse(SAMPLE_SENSORS).success).toBe(true);
    expect(edrDetectionsListSchema.safeParse(SAMPLE_DETECTIONS).success).toBe(true);
    expect(edrEventsSearchSchema.safeParse(SAMPLE_EVENTS).success).toBe(true);

    // Unwrapped sensor hostname must be rejected
    expect(
      edrSensorsListSchema.safeParse({
        ...SAMPLE_SENSORS,
        items: [{ ...SAMPLE_SENSORS.items[0], hostname: 'raw-host.example.test' }],
      }).success
    ).toBe(false);

    // Unwrapped detection title or process comm must be rejected
    expect(
      edrDetectionsListSchema.safeParse({
        ...SAMPLE_DETECTIONS,
        items: [{ ...SAMPLE_DETECTIONS.items[0], title: 'Raw title' }],
      }).success
    ).toBe(false);
    expect(
      edrDetectionsListSchema.safeParse({
        ...SAMPLE_DETECTIONS,
        items: [
          {
            ...SAMPLE_DETECTIONS.items[0],
            process_chain: [{ ...SAMPLE_DETECTIONS.items[0]!.process_chain[0], comm: 'sh' }],
          },
        ],
      }).success
    ).toBe(false);

    // Unwrapped event target_path must be rejected
    expect(
      edrEventsSearchSchema.safeParse({
        items: [{ ...SAMPLE_EVENTS.items[0], target_path: '/etc/shadow' }],
      }).success
    ).toBe(false);
  });

  it('keeps empty/not-run sensor fleet neutral (never go) and formats helpers cleanly', () => {
    expect(edrFleetSummaryState(null)).toEqual({
      label: 'No sensors reporting',
      tone: 'neutral',
    });
    expect(
      edrFleetSummaryState({
        items: [],
        online_count: 0,
        degraded_count: 0,
        offline_count: 0,
        total_events_ingested: '0',
      })
    ).toEqual({
      label: 'No sensors reporting',
      tone: 'neutral',
    });
    expect(edrFleetSummaryState(SAMPLE_SENSORS)).toEqual({
      label: 'Fleet degraded',
      tone: 'warn',
    });
    expect(
      edrFleetSummaryState({
        ...SAMPLE_SENSORS,
        degraded_count: 0,
        offline_count: 0,
      })
    ).toEqual({
      label: 'Sensors reporting',
      tone: 'go',
    });
    expect(
      edrFleetSummaryState({
        ...SAMPLE_SENSORS,
        online_count: 0,
        offline_count: 2,
      })
    ).toEqual({
      label: 'Sensors offline',
      tone: 'stop',
    });

    // Global fleet health uses server-wide counts even when the filtered sensor table is empty.
    expect(
      edrFleetSummaryState({
        items: [],
        online_count: 2,
        degraded_count: 0,
        offline_count: 0,
        total_events_ingested: '1200',
      })
    ).toEqual({
      label: 'Sensors reporting',
      tone: 'go',
    });
    expect(
      edrFleetSummaryState({
        items: [],
        online_count: 1,
        degraded_count: 1,
        offline_count: 0,
        total_events_ingested: '1200',
      })
    ).toEqual({
      label: 'Fleet degraded',
      tone: 'warn',
    });
    expect(
      edrFleetSummaryState({
        items: [],
        online_count: 0,
        degraded_count: 0,
        offline_count: 2,
        total_events_ingested: '1200',
      })
    ).toEqual({
      label: 'Sensors offline',
      tone: 'stop',
    });

    expect(canTriageEdrRole('admin')).toBe(true);
    expect(canTriageEdrRole('member')).toBe(true);
    expect(canTriageEdrRole('viewer')).toBe(false);
    expect(edrProducerLabel('panoptes_ebpf')).toBe('Panoptes eBPF');
    expect(edrProducerLabel('auditd')).toBe('Linux auditd');
    expect(edrSensorStatusTone('online')).toBe('go');
    expect(edrSensorStatusTone('retired')).toBe('neutral');
    expect(edrDetectionStatusTone('open')).toBe('stop');
    expect(edrDetectionStatusTone('resolved')).toBe('go');
    expect(formatBigCount('232060')).toBe('232,060');

    const treeText = formatProcessLineageText(SAMPLE_DETECTIONS.items[0]!.process_chain);
    expect(treeText).toContain('[ppid=1 -> pid=1044 uid=1000] node');
    expect(treeText).toContain('[ppid=1044 -> pid=4120 uid=0] sh');

    const emptyMd = buildEdrSummaryMarkdown(null, null, '2026-12-28T13:00:00Z');
    expect(emptyMd).toContain('Fleet status: No sensors reporting');
    const filledMd = buildEdrSummaryMarkdown(
      SAMPLE_SENSORS,
      SAMPLE_DETECTIONS,
      '2026-12-28T13:00:00Z'
    );
    expect(filledMd).toContain('edr:webshell_spawn');
    expect(filledMd).toContain('T1059.004');
  });

  it('supports all 13 EDR_EVENT_KINDS, 12-tracepoint health, burst dedup, and privilege-escalation helpers', () => {
    expect(EDR_EVENT_KINDS).toHaveLength(13);
    expect(EDR_EVENT_KINDS).toContain('bpf_load');
    expect(EDR_EVENT_KINDS).toContain('io_uring_setup');
    expect(EDR_EVENT_KINDS).toContain('userfaultfd');
    expect(EDR_EXPECTED_EBPF_TRACEPOINTS).toBe(12);

    expect(edrEventKindLabel('bpf_load')).toBe('BPF program load');
    expect(edrEventKindLabel('io_uring_setup')).toBe('io_uring setup');
    expect(edrEventKindLabel('userfaultfd')).toBe('userfaultfd syscall');
    expect(edrEventKindTone('bpf_load')).toBe('signal');
    expect(edrEventKindTone('io_uring_setup')).toBe('signal');
    expect(edrEventKindTone('userfaultfd')).toBe('signal');
    expect(edrEventKindTone('process_exec')).toBe('neutral');

    const ebpfHealth = parseSensorDedupHealth(SAMPLE_SENSORS.items[0]!);
    expect(ebpfHealth).toEqual({
      programCount: 12,
      expectedTracepoints: 12,
      tracepointTone: 'go',
      tracepointSummary: '12/12 tracepoints',
      eventsDeduped: '18420',
      dedupWindowMs: 2000,
    });

    const partialEbpf = parseSensorDedupHealth({
      producer: 'panoptes_ebpf',
      ebpf_programs: ['sched_process_exec', 'sys_enter_bpf'],
      labels: { untrusted: true, text: '{"events_deduped":42,"dedup_window_ms":1500}' },
    });
    expect(partialEbpf.tracepointTone).toBe('warn');
    expect(partialEbpf.tracepointSummary).toBe('2/12 tracepoints');
    expect(partialEbpf.eventsDeduped).toBe('42');
    expect(partialEbpf.dedupWindowMs).toBe(1500);

    const tetragonHealth = parseSensorDedupHealth(SAMPLE_SENSORS.items[1]!);
    expect(tetragonHealth.tracepointTone).toBe('go');
    expect(tetragonHealth.tracepointSummary).toBe('1 program');
    expect(tetragonHealth.eventsDeduped).toBeNull();

    const fleetDedup = summarizeFleetDedupHealth(SAMPLE_SENSORS);
    expect(fleetDedup).toEqual({
      ebpfSensors: 1,
      fullTracepointSensors: 1,
      dedupReportingSensors: 1,
      totalDeduped: '18420',
    });

    const k8s = extractDetectionK8sBoundary(SAMPLE_DETECTIONS.items[0]!.runtime_evidence);
    expect(k8s.k8sNamespace).toEqual({ untrusted: true, text: 'payments-prod' });
    expect(k8s.k8sPod).toEqual({ untrusted: true, text: 'northwind-api-7f8b9' });

    const chain = SAMPLE_DETECTIONS.items[0]!.process_chain;
    expect(detectNodePrivilegeTransition(chain, 0)).toEqual({
      isRoot: false,
      escalatedFromUid: null,
    });
    expect(detectNodePrivilegeTransition(chain, 1)).toEqual({
      isRoot: true,
      escalatedFromUid: 1000,
    });
  });

  it('renders detections with interactive process lineage tree, root escalation, pod boundary, and role gating', () => {
    const html = renderInApp(createElement(EdrWorkspaceView, makeViewProps()));
    expect(html).toContain('ph-no-capture');
    expect(html).toContain('Online sensors');
    expect(html).toContain('Open kernel detections');
    expect(html).toContain('Runtime-to-finding links');
    expect(html).toContain('Process lineage tree (2)');
    expect(html).toContain('ppid 1044 -&gt; pid 4120');
    expect(html).toContain('UID 0 (root)');
    expect(html).toContain('Privilege escalation (UID 1000 -&gt; 0)');
    expect(html).toContain('Pod boundary');
    expect(html).toContain('payments-prod');
    expect(html).toContain('northwind-api-7f8b9');
    expect(html).toContain('ctr-northwind-api-01');
    expect(html).toContain('Selected process node details');
    expect(html).toContain('Copy command');
    expect(html).toContain('Correlated finding');
    expect(html).toContain('Correlated case');
    expect(html).toContain('tabindex="0"');
    expect(html).toContain('/usr/local/bin/node');
    expect(html).toContain('/bin/sh -c cat /etc/shadow');
    expect(html).toContain('T1059.004');
    expect(html).toContain('/findings/dddddddd-dddd-4ddd-8ddd-dddddddddddd');
    expect(html).toContain('/cases/eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee');
    // Untrusted script markup must be escaped as text
    expect(html).not.toContain('<script>test</script>');
    expect(html).toContain('&lt;script&gt;test&lt;/script&gt;');
    // Triage buttons visible when canTriage=true
    expect(html).toContain('Resolve');
    expect(html).toContain('False positive');

    // Selecting ancestor index inspects the non-root node cleanly
    const ancestorTreeHtml = renderInApp(
      createElement(ProcessLineageTree, {
        chain: SAMPLE_DETECTIONS.items[0]!.process_chain,
        initialSelectedIndex: 0,
        containerId: SAMPLE_DETECTIONS.items[0]!.container_id,
        linkedFindingId: SAMPLE_DETECTIONS.items[0]!.linked_finding_id,
        caseId: SAMPLE_DETECTIONS.items[0]!.case_id,
        onCopyCommand: vi.fn(),
      })
    );
    expect(ancestorTreeHtml).toContain('Selected node (Step 1 of 2)');
    expect(ancestorTreeHtml).toContain('UID 1000');
    expect(ancestorTreeHtml).toContain('Container boundary');

    // Promote to case appears when case_id is null and canTriage=true
    const unpromoted = {
      ...SAMPLE_DETECTIONS,
      items: [{ ...SAMPLE_DETECTIONS.items[0]!, case_id: null }],
    };
    const promoteHtml = renderInApp(
      createElement(EdrWorkspaceView, makeViewProps({ detections: unpromoted, canTriage: true }))
    );
    expect(promoteHtml).toContain('Promote to case');

    // Read-only role hides ALL write buttons (Promote to case, Resolve, etc.)
    const readOnlyHtml = renderInApp(
      createElement(EdrWorkspaceView, makeViewProps({ detections: unpromoted, canTriage: false }))
    );
    expect(readOnlyHtml).not.toContain('Promote to case');
    expect(readOnlyHtml).not.toContain('>Resolve<');
    expect(readOnlyHtml).not.toContain('Mark mitigated');
    expect(readOnlyHtml).toContain('Read-only access.');
  });

  it('renders sensors fleet with 12-tracepoint & dedup health, all 13 event kinds, and CloudPostureScreen EDR tab', () => {
    const sensorsHtml = renderInApp(
      createElement(EdrWorkspaceView, makeViewProps({ subTab: 'sensors' }))
    );
    expect(sensorsHtml).toContain('prod-api-01.example.test');
    expect(sensorsHtml).toContain('6.8.0-45-generic');
    expect(sensorsHtml).toContain('sched_process_exec');
    expect(sensorsHtml).toContain('sys_enter_bpf');
    expect(sensorsHtml).toContain('12/12 tracepoints');
    expect(sensorsHtml).toContain('1/1 at 12-tracepoint health');
    expect(sensorsHtml).toContain('18,420 burst events deduped');
    expect(sensorsHtml).toContain('18,420 deduped (2000 ms window)');
    expect(sensorsHtml).toContain('142,850 in');
    expect(sensorsHtml).toContain('14 dropped');

    const emptySensorsHtml = renderInApp(
      createElement(
        EdrWorkspaceView,
        makeViewProps({
          subTab: 'sensors',
          sensors: {
            items: [],
            online_count: 0,
            degraded_count: 0,
            offline_count: 0,
            total_events_ingested: '0',
          },
        })
      )
    );
    expect(emptySensorsHtml).toContain('No sensors reporting');
    expect(emptySensorsHtml).toContain('data-tone="neutral"');
    expect(emptySensorsHtml).not.toContain('Sensors reporting');

    // Filtered empty table still shows fleet-wide health from global counts while keeping table empty state.
    const filteredEmptySensorsHtml = renderInApp(
      createElement(
        EdrWorkspaceView,
        makeViewProps({
          subTab: 'sensors',
          sensorProducer: 'auditd',
          sensors: {
            items: [],
            online_count: 2,
            degraded_count: 0,
            offline_count: 0,
            total_events_ingested: '232060',
          },
        })
      )
    );
    expect(filteredEmptySensorsHtml).toContain('Sensors reporting');
    expect(filteredEmptySensorsHtml).toContain('data-tone="go"');
    expect(filteredEmptySensorsHtml).toContain('No sensors match these filters.');
    expect(filteredEmptySensorsHtml).not.toContain('No sensors reporting');

    const eventsHtml = renderInApp(
      createElement(EdrWorkspaceView, makeViewProps({ subTab: 'events' }))
    );
    expect(eventsHtml).toContain('Kernel telemetry stream');
    expect(eventsHtml).toContain('/etc/shadow');
    expect(eventsHtml).toContain('198.51.100.12:443');
    expect(eventsHtml).toContain('syscall: openat');
    expect(eventsHtml).toContain('BPF program load');
    expect(eventsHtml).toContain('io_uring setup');
    expect(eventsHtml).toContain('userfaultfd syscall');

    const emptyTreeHtml = renderInApp(createElement(ProcessLineageTree, { chain: [] }));
    expect(emptyTreeHtml).toContain('No process lineage chain captured');

    const containerHtml = renderInApp(createElement(EdrWorkspace));
    expect(containerHtml).toContain('Runtime EDR (eBPF)');
    expect(containerHtml).toContain('No sensors reporting');

    // CloudPostureScreen includes the 4th Runtime EDR (eBPF) tab in .parity-segments
    const cloudHtml = renderInApp(createElement(CloudPostureScreen));
    expect(cloudHtml).toContain('Posture checks');
    expect(cloudHtml).toContain('Resource inventory');
    expect(cloudHtml).toContain('Configured targets');
    expect(cloudHtml).toContain('Runtime EDR (eBPF)');
  });

  it('enforces Brand Guide pure ASCII, zero raw hex/rgb colors, and mobile-safe layout', () => {
    for (const file of ['./edr-workspace.tsx', './cloud-posture.tsx']) {
      const content = readFileSync(new URL(file, import.meta.url), 'utf8');
      for (let i = 0; i < content.length; i += 1) {
        expect(content.charCodeAt(i), `${file} non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
      }
      expect(content, `${file} contains raw hex color`).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
      expect(content, `${file} contains raw rgb() color`).not.toMatch(/\brgba?\s*\(/i);
    }
    const edrSrc = readFileSync(new URL('./edr-workspace.tsx', import.meta.url), 'utf8');
    expect(edrSrc).not.toMatch(/flex-wrap[^"]*shrink-0/);
  });
});
