import { describe, expect, it } from 'vitest';
import {
  BUILTIN_SIEM_RULES,
  compileSiemRule,
  evaluateSiemRules,
  parseSiemBatch,
  parseSiemLine,
} from './siem.js';

const TIME = '2026-12-28T12:00:00.000Z';
const RULES = BUILTIN_SIEM_RULES.map(compileSiemRule);
const API_SERVICE = 'system:serviceaccount:demo:api-service';

interface Read {
  verb?: string;
  resource?: string;
  namespace?: string;
  name?: string;
  user?: string | undefined;
  as?: string;
  agent?: string;
  code?: number;
}
const native = (read: Read = {}) => ({
  apiVersion: 'audit.k8s.io/v1',
  kind: 'Event',
  auditID: '6a0b7a52-7f0e-4c3b-9f5a-0d9b4b6b1c11',
  requestReceivedTimestamp: TIME,
  verb: read.verb ?? 'list',
  user: { username: 'user' in read ? read.user : API_SERVICE },
  ...(read.as ? { impersonatedUser: { username: read.as } } : {}),
  sourceIPs: ['192.0.2.50'],
  userAgent: read.agent ?? 'kubectl/v1.36.0',
  objectRef: {
    resource: read.resource ?? 'secrets',
    namespace: read.namespace,
    name: read.name,
    apiVersion: 'v1',
  },
  responseStatus: { metadata: {}, code: read.code ?? 200 },
});
const gke = (method: string, path: string, payload: Record<string, unknown> = {}) => ({
  insertId: 'synthetic-entry',
  logName: 'projects/northwind-ledger/logs/cloudaudit.googleapis.com%2Fdata_access',
  timestamp: TIME,
  operation: { id: '6a0b7a52-7f0e-4c3b-9f5a-0d9b4b6b1c11', producer: 'k8s.io' },
  resource: { type: 'k8s_cluster', labels: { cluster_name: 'ledger-demo' } },
  protoPayload: {
    '@type': 'type.googleapis.com/google.cloud.audit.AuditLog',
    serviceName: 'k8s.io',
    methodName: method,
    resourceName: path,
    authenticationInfo: { principalEmail: 'ops@northwind.example' },
    requestMetadata: { callerIp: '192.0.2.50', callerSuppliedUserAgent: 'kubectl/v1.36.0' },
    status: {},
    ...payload,
  },
});
const event = (record: unknown) => {
  const parsed = parseSiemLine(JSON.stringify(record));
  if (!parsed.ok) throw new Error(parsed.reason);
  return parsed.event;
};
const hits = (record: unknown, rules = RULES) =>
  evaluateSiemRules([event(record)], rules).map((match) => match.rule_key);

const SECRET_LIST = 'siem:k8s_secret_list_read';
const controller = 'system:kube-controller-manager';
const agent = 'kube-controller-manager/v1.36.0 (linux/amd64) kubernetes/0000000';

describe('one request that reads many Kubernetes secrets', () => {
  it.each<[string, unknown]>([
    ['every namespace', native()],
    ['one namespace', native({ namespace: 'demo' })],
    ['a watch, which returns the same data', native({ verb: 'watch' })],
    ['no account in the log', native({ user: undefined })],
    ['a system account outside the exclusions', native({ user: 'system:anonymous' })],
    ['a longer name than an excluded one', native({ user: `${controller}-2`, agent })],
    ['an excluded account in another program', native({ user: controller })],
    [
      'an account that differs from an excluded one by letter case',
      native({ user: 'system:Kube-controller-manager', agent }),
    ],
    ['an excluded program under another account', native({ agent })],
    ['an impersonated controller', native({ user: API_SERVICE, as: controller, agent })],
    [
      'an impersonated controller, caller unknown',
      native({ user: undefined, as: controller, agent }),
    ],
    ['one name in every namespace', native({ name: 'db' })],
    ['a watch on one name in every namespace', native({ verb: 'watch', name: 'db' })],
    ['GKE, every namespace', gke('io.k8s.core.v1.secrets.list', 'core/v1/secrets')],
    ['GKE, one namespace', gke('io.k8s.core.v1.secrets.list', 'core/v1/namespaces/demo/secrets')],
    ['GKE, a watch', gke('io.k8s.core.v1.secrets.watch', 'core/v1/secrets')],
    ['GKE, one name in every namespace', gke('io.k8s.core.v1.secrets.list', 'core/v1/secrets/db')],
    [
      'GKE, a federated caller that impersonates a controller',
      gke('io.k8s.core.v1.secrets.list', 'core/v1/secrets', {
        authenticationInfo: {
          principalSubject: 'principal://iam.googleapis.com/pools/demo/subject/ci',
          authoritySelector: controller,
        },
        requestMetadata: { callerIp: '192.0.2.50', callerSuppliedUserAgent: agent },
      }),
    ],
    [
      'GKE, an impersonated controller',
      gke('io.k8s.core.v1.secrets.list', 'core/v1/secrets', {
        authenticationInfo: {
          principalEmail: 'ops@northwind.example',
          authoritySelector: controller,
        },
        requestMetadata: { callerIp: '192.0.2.50', callerSuppliedUserAgent: agent },
      }),
    ],
  ])('alerts on %s', (_name, record) => {
    expect(hits(record)).toEqual([SECRET_LIST]);
  });

  it.each<[string, unknown]>([
    ['one secret by name', native({ verb: 'get', namespace: 'demo', name: 'db' })],
    ['a list limited to one name', native({ namespace: 'demo', name: 'db' })],
    ['a watch limited to one name', native({ verb: 'watch', namespace: 'demo', name: 'db' })],
    [
      'a secret that is called secrets',
      native({ verb: 'get', namespace: 'demo', name: 'secrets' }),
    ],
    ['a refused list', native({ code: 403 })],
    ['another resource', native({ resource: 'configmaps' })],
    ['pods in a namespace called secrets', native({ resource: 'pods', namespace: 'secrets' })],
    ['a write', native({ verb: 'create', namespace: 'demo' })],
    ['a delete', native({ verb: 'deletecollection', namespace: 'demo' })],
    ['the controller manager', native({ user: controller, agent })],
    [
      'the garbage collector',
      native({ user: 'system:serviceaccount:kube-system:generic-garbage-collector', agent }),
    ],
    [
      'GKE, one secret by name',
      gke('io.k8s.core.v1.secrets.get', 'core/v1/namespaces/demo/secrets/db'),
    ],
    [
      'GKE, a list limited to one name',
      gke('io.k8s.core.v1.secrets.list', 'core/v1/namespaces/demo/secrets/db'),
    ],
    [
      'GKE, a refused list',
      gke('io.k8s.core.v1.secrets.list', 'core/v1/secrets', { status: { code: 7 } }),
    ],
    [
      'GKE, the controller manager',
      gke('io.k8s.core.v1.secrets.list', 'core/v1/secrets', {
        authenticationInfo: { principalEmail: controller },
        requestMetadata: { callerIp: '192.0.2.50', callerSuppliedUserAgent: agent },
      }),
    ],
    [
      'the names in Secret Manager',
      gke(
        'google.cloud.secretmanager.v1.SecretManagerService.ListSecrets',
        'projects/northwind-ledger',
        { serviceName: 'secretmanager.googleapis.com' }
      ),
    ],
  ])('stays quiet about %s', (_name, record) => {
    expect(hits(record)).not.toContain(SECRET_LIST);
  });

  it('names who was impersonated and who did it', () => {
    const impersonated = event(native({ user: API_SERVICE, as: controller }));
    expect(impersonated).toMatchObject({
      actor: controller,
      attrs: { k8s_impersonator: API_SERVICE },
    });
    expect(impersonated.message).toContain(`by ${controller} impersonated by ${API_SERVICE}`);
    expect(event(native()).attrs).not.toHaveProperty('k8s_impersonator');
    expect(event(native({ user: undefined, as: controller })).attrs).toMatchObject({
      k8s_impersonator: 'unknown',
    });
  });
});

describe('one account that reads several Kubernetes secrets', () => {
  const BULK = 'siem:k8s_bulk_secret_enumeration';
  const bulkHits = (read: Read) =>
    evaluateSiemRules(
      Array.from({ length: 5 }, (_, i) =>
        event(native({ verb: 'get', namespace: 'demo', name: `db-${i}`, ...read }))
      ),
      RULES
    ).filter((match) => match.rule_key === BULK).length;
  const node = 'system:node:pool-1-a1b2';

  it('alerts on reads and on watches, which return the same data', () => {
    expect(bulkHits({})).toBe(1);
    expect(bulkHits({ verb: 'watch' })).toBe(1);
  });

  it('leaves out kubelets, which read the secrets of their own pods, but not a stolen node identity', () => {
    const kubelet = 'kubelet/v1.36.0 (linux/amd64) kubernetes/0000000';
    expect(bulkHits({ user: node, agent: kubelet })).toBe(0);
    expect(bulkHits({ user: node, agent: kubelet, verb: 'watch' })).toBe(0);
    expect(bulkHits({ user: node })).toBe(1);
    expect(bulkHits({ as: node, agent: kubelet })).toBe(1);
    expect(bulkHits({ user: 'system:Node:pool-1-a1b2', agent: kubelet })).toBe(1);
  });
});

describe('refused attempts to list Kubernetes secrets', () => {
  const refused = (count: number, secondsApart: number, read: Read = {}) =>
    evaluateSiemRules(
      Array.from({ length: count }, (_, i) => ({
        ...event(native({ code: 403, user: undefined, ...read })),
        observed_at: new Date(Date.parse(TIME) + i * secondsApart * 1_000).toISOString(),
      })),
      RULES
    ).map((match) => match.rule_key);

  it('alerts on a burst from one address, even when the log leaves out who asked', () => {
    expect(refused(10, 2)).toContain('siem:k8s_secret_list_denied_burst');
    expect(refused(10, 2, { verb: 'watch' })).toContain('siem:k8s_secret_list_denied_burst');
  });

  it('stays quiet about a program that retries now and then, or is refused one secret', () => {
    expect(refused(9, 2)).toEqual([]);
    expect(refused(40, 300)).toEqual([]);
    expect(refused(20, 2, { verb: 'get', namespace: 'demo', name: 'db' })).not.toContain(
      'siem:k8s_secret_list_denied_burst'
    );
  });
});

describe('GKE audit entries', () => {
  it('read like the same event from an API server', () => {
    const same = event(gke('io.k8s.core.v1.secrets.get', 'core/v1/namespaces/demo/secrets/db'));
    const direct = event(
      native({ verb: 'get', namespace: 'demo', name: 'db', user: 'ops@northwind.example' })
    );
    for (const field of [
      'source_type',
      'action',
      'actor',
      'target',
      'src_ip',
      'outcome',
    ] as const) {
      expect(same[field]).toBe(direct[field]);
    }
    expect(same).toMatchObject({ host: 'ledger-demo', source_name: 'gke_audit' });
    expect(same.attrs).toEqual(direct.attrs);
  });

  it.each(['cloud_audit', 'k8s_audit'] as const)('are read when sent as %s', (formatHint) => {
    const line = JSON.stringify(gke('io.k8s.core.v1.secrets.list', 'core/v1/secrets'));
    expect(parseSiemLine(line, { formatHint })).toMatchObject({
      ok: true,
      event: { source_type: 'k8s_audit', action: 'list:secrets' },
    });
  });

  it('reach the existing Kubernetes rules', () => {
    expect(
      hits(gke('io.k8s.core.v1.pods.exec.create', 'core/v1/namespaces/kube-system/pods/web/exec'))
    ).toEqual(['siem:k8s_exec_into_prod_pod']);
    expect(
      hits(
        gke(
          'io.k8s.authorization.rbac.v1.clusterrolebindings.create',
          'rbac.authorization.k8s.io/v1/clusterrolebindings/ops',
          { request: { roleRef: { kind: 'ClusterRole', name: 'cluster-admin' } } }
        )
      )
    ).toEqual(['siem:k8s_cluster_admin_binding']);
  });

  it('keep a namespace, a subresource and a refusal apart', () => {
    expect(event(gke('io.k8s.core.v1.namespaces.delete', 'core/v1/namespaces/demo'))).toMatchObject(
      { action: 'delete:namespaces', target: 'namespaces/demo' }
    );
    expect(
      event(
        gke(
          'io.k8s.apps.v1beta1.deployments.scale.patch',
          'apps/v1beta1/namespaces/a/deployments/b/scale',
          {
            status: { code: 7, message: 'Forbidden' },
          }
        )
      )
    ).toMatchObject({
      action: 'patch:deployments/scale',
      target: 'a/deployments/scale/b',
      outcome: 'denied',
      http_status: 403,
    });
    expect(
      event(gke('io.k8s.core.v1.pods.create', 'core/v1/namespaces/a/pods', { status: { code: 8 } }))
    ).toMatchObject({ outcome: 'failure', http_status: 429 });
  });

  it('keep the caller when Google records a subject instead of an email', () => {
    const principalSubject = 'principal://iam.googleapis.com/pools/demo/subject/ci';
    expect(
      event(
        gke('io.k8s.core.v1.secrets.list', 'core/v1/secrets', {
          authenticationInfo: { principalSubject },
        })
      ).actor
    ).toBe(principalSubject);
  });

  it('do not replace a native event that carries a protoPayload field', () => {
    expect(hits({ ...native(), protoPayload: {} })).toEqual([SECRET_LIST]);
    expect(
      parseSiemLine(JSON.stringify({ ...native(), protoPayload: {} }), { formatHint: 'k8s_audit' })
    ).toMatchObject({ ok: true, event: { source_type: 'k8s_audit', action: 'list:secrets' } });
  });

  it.each<[string, unknown]>([
    ['a path for another resource', gke('io.k8s.core.v1.secrets.list', 'core/v1/configmaps')],
    ['no path', gke('io.k8s.core.v1.secrets.list', '')],
    ['no version', gke('io.k8s.core.secrets.list', 'core/v1/secrets')],
    ['no verb', gke('io.k8s.core.v1.secrets', 'core/v1/secrets')],
    ['an empty resource', gke('io.k8s.core.v1..list', 'core/v1/')],
    [
      'a longer path than the method allows',
      gke('io.k8s.core.v1.namespaces.list', 'core/v1/namespaces/demo/pods'),
    ],
    [
      'another Google service',
      gke('google.container.v1.ClusterManager.ListClusters', 'projects/northwind-ledger', {
        serviceName: 'container.googleapis.com',
      }),
    ],
  ])('stay ordinary cloud events with %s', (_name, record) => {
    expect(event(record)).toMatchObject({ source_type: 'cloud_audit', source_name: 'gcp_audit' });
  });

  it('are rejected, not fatal, when the request is nested too deeply', () => {
    const entry = JSON.stringify(
      gke('io.k8s.core.v1.pods.create', 'core/v1/namespaces/demo/pods', { request: 'NEST' })
    ).replace('"NEST"', () => `${'{"n":'.repeat(600)}1${'}'.repeat(600)}`);
    const batch = parseSiemBatch([entry, JSON.stringify(native())]);
    expect(batch.rejected).toHaveLength(1);
    expect(batch.events).toHaveLength(1);
  });
});

describe('a canary secret', () => {
  const canary = [
    compileSiemRule({
      rule_key: 'custom:canary_secret',
      title: 'Canary secret touched',
      description: 'Nothing uses this secret.',
      severity: 'critical',
      definition: {
        mode: 'single',
        where: [
          { field: 'target', equals: 'demo/secrets/canary-db-admin', case_insensitive: true },
        ],
      },
    }),
  ];

  it('alerts on a single read, and on nothing beside it', () => {
    const named = { verb: 'get', namespace: 'demo', name: 'canary-db-admin' };
    const path = 'core/v1/namespaces/demo/secrets/canary-db-admin';
    for (const record of [
      native(named),
      native({ ...named, verb: 'watch' }),
      native({ ...named, code: 403 }),
      native({ ...named, user: controller }),
      gke('io.k8s.core.v1.secrets.get', path),
    ]) {
      expect(hits(record, canary)).toEqual(['custom:canary_secret']);
    }
    for (const record of [
      native({ ...named, name: 'canary-db-admin-2' }),
      native({ ...named, namespace: 'demo-2' }),
      native({ ...named, resource: 'configmaps' }),
      gke('io.k8s.core.v1.secrets.get', `${path}-2`),
    ]) {
      expect(hits(record, canary)).toEqual([]);
    }
  });
});
