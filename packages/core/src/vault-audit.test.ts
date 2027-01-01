import { describe, expect, it } from 'vitest';
import {
  BUILTIN_SIEM_RULES,
  SIEM_MAX_LINE_BYTES,
  compileSiemRule,
  detectSiemFormat,
  evaluateSiemRules,
  parseSiemBatch,
  parseSiemLine,
} from './siem.js';

const TIME = '2026-12-28T12:00:00.000Z';
const RULES = BUILTIN_SIEM_RULES.map(compileSiemRule);

const CERT_TWO_ADDRS = 'siem:vault_certificate_two_addresses';
const MANY_CERTS_ONE_ADDR = 'siem:vault_many_certificates_one_address';
const MACHINE_CAP_CHECK = 'siem:vault_machine_capability_check';
const ROOT_TOKEN = 'siem:vault_root_token_used';
const AUDIT_DISABLED = 'siem:vault_audit_device_disabled';
const BULK_SECRET_READ = 'siem:vault_bulk_secret_read';

const atOffset = (seconds: number) => new Date(Date.parse(TIME) + seconds * 1_000).toISOString();

interface VaultOpts {
  time?: string | undefined;
  type?: 'request' | 'response';
  path?: string;
  operation?: string;
  mountType?: string | undefined;
  mountPoint?: string | undefined;
  mountClass?: string | undefined;
  ip?: string | undefined;
  namespace?: { id?: string; path?: string };
  auth?: Record<string, unknown> | undefined;
  respAuth?: Record<string, unknown> | undefined;
  error?: string | undefined;
  data?: Record<string, unknown> | undefined;
  forwardedFrom?: string | undefined;
}

const vault = (opts: VaultOpts = {}) => {
  const type = opts.type ?? 'response';
  const entry: Record<string, unknown> = {
    type,
    request: {
      id: 'req-synthetic-001',
      operation: opts.operation ?? 'read',
      path: opts.path ?? 'secret/data/app/db',
      ...('mountType' in opts
        ? opts.mountType !== undefined
          ? { mount_type: opts.mountType }
          : {}
        : { mount_type: 'kv' }),
      ...('mountPoint' in opts
        ? opts.mountPoint !== undefined
          ? { mount_point: opts.mountPoint }
          : {}
        : { mount_point: 'secret/' }),
      ...(opts.mountClass ? { mount_class: opts.mountClass } : {}),
      ...('ip' in opts
        ? opts.ip !== undefined
          ? { remote_address: opts.ip }
          : {}
        : { remote_address: '192.0.2.10' }),
      namespace: opts.namespace ?? { id: 'root' },
    },
  };
  if ('time' in opts) {
    if (opts.time !== undefined) entry.time = opts.time;
  } else {
    entry.time = TIME;
  }
  if (opts.auth !== undefined) entry.auth = opts.auth;
  if (opts.error !== undefined) entry.error = opts.error;
  if (opts.forwardedFrom !== undefined) entry.forwarded_from = opts.forwardedFrom;
  if (type === 'response') {
    entry.response = {
      ...(opts.respAuth ? { auth: opts.respAuth } : {}),
      ...(opts.data ? { data: opts.data } : {}),
    };
  }
  return entry;
};

const gcpLog = (payload: Record<string, unknown>, timestamp = TIME) => ({
  insertId: 'gcp-vault-entry-1',
  logName: 'projects/northwind-ledger/logs/vault-audit',
  timestamp,
  resource: {
    type: 'k8s_container',
    labels: { cluster_name: 'vault-prod', container_name: 'vault' },
  },
  jsonPayload: payload,
});

const certAuth = (cn?: string, certName = 'web-role', displayName = 'cert-web-role') => ({
  display_name: displayName,
  policies: ['default', 'app-read'],
  token_policies: ['default', 'app-read'],
  token_type: 'service',
  metadata: {
    ...(cn !== undefined ? { common_name: cn } : {}),
    ...(certName ? { cert_name: certName } : {}),
  },
});

const certLogin = (
  cn: string | undefined,
  ip: string,
  seconds = 0,
  extra: Partial<VaultOpts> & { certName?: string; displayName?: string } = {}
) => {
  const { certName = 'web-role', displayName = 'cert-web-role', ...rest } = extra;
  return vault({
    time: atOffset(seconds),
    type: rest.type ?? 'response',
    operation: rest.operation ?? 'update',
    path: rest.path ?? 'auth/cert/login',
    mountType: 'mountType' in rest ? rest.mountType : 'cert',
    mountPoint: 'mountPoint' in rest ? rest.mountPoint : 'auth/cert/',
    mountClass: rest.mountClass ?? 'auth',
    ip,
    respAuth: 'respAuth' in rest ? rest.respAuth : certAuth(cn, certName, displayName),
    ...rest,
  });
};

const approleAuth = (roleName = 'deploy-bot') => ({
  display_name: 'approle',
  policies: ['default', 'deploy'],
  token_policies: ['default', 'deploy'],
  token_type: 'service',
  metadata: { role_name: roleName },
});

const k8sAuth = (ns = 'ledger', sa = 'api-service') => ({
  display_name: `kubernetes-${ns}-${sa}`,
  policies: ['default', 'ledger-read'],
  token_policies: ['default', 'ledger-read'],
  token_type: 'service',
  metadata: {
    role: 'ledger-api',
    service_account_namespace: ns,
    service_account_name: sa,
    service_account_uid: '00000000-0000-4000-8000-000000000001',
  },
});

const event = (record: unknown, options?: Parameters<typeof parseSiemLine>[1]) => {
  const parsed = parseSiemLine(JSON.stringify(record), options);
  if (!parsed.ok) throw new Error(parsed.reason);
  return parsed.event;
};

const hitsMany = (records: readonly unknown[], rules = RULES) =>
  evaluateSiemRules(
    records.map((r) => event(r)),
    rules
  ).map((match) => match.rule_key);

const hits = (record: unknown, rules = RULES) => hitsMany([record], rules);

describe('Vault audit format detection, normalization, and secret safety', () => {
  it('detects direct Vault audit entries and Cloud Logging jsonPayload wrappers', () => {
    const direct = JSON.stringify(certLogin('web-01.northwind.example', '192.0.2.10'));
    expect(detectSiemFormat(direct)).toBe('vault_audit');

    const wrapped = JSON.stringify(
      gcpLog(certLogin('web-01.northwind.example', '192.0.2.10', 0, { time: undefined }), TIME)
    );
    expect(detectSiemFormat(wrapped)).toBe('vault_audit');

    const parsed = parseSiemLine(wrapped);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.event).toMatchObject({
      observed_at: TIME,
      source_type: 'vault_audit',
      source_name: 'vault',
      category: 'vault_audit',
      actor: 'web-01.northwind.example',
      host: 'vault-prod',
      src_ip: '192.0.2.10',
      outcome: 'success',
    });
  });

  it('does not steal lines from existing SIEM formats', () => {
    const samples: readonly [string, string][] = [
      [
        'ocsf',
        JSON.stringify({
          time: 1798459200000,
          class_uid: 3002,
          category_uid: 3,
          activity_id: 1,
          metadata: { version: '1.3.0' },
        }),
      ],
      ['cef', 'CEF:0|Acme|Edge|1.0|100|Login|5|src=192.0.2.1 act=allow'],
      [
        'syslog',
        '<38>Dec 28 12:00:00 host-01 sshd[123]: Accepted publickey for alice from 192.0.2.5 port 22 ssh2',
      ],
      [
        'cloud_audit',
        JSON.stringify({
          eventTime: TIME,
          eventSource: 'sts.amazonaws.com',
          eventName: 'AssumeRole',
          sourceIPAddress: '192.0.2.5',
        }),
      ],
      [
        'cloud_audit',
        JSON.stringify({
          timestamp: TIME,
          logName: 'projects/northwind/logs/cloudaudit.googleapis.com%2Factivity',
          protoPayload: {
            serviceName: 'storage.googleapis.com',
            methodName: 'storage.objects.get',
          },
        }),
      ],
      [
        'k8s_audit',
        JSON.stringify({
          apiVersion: 'audit.k8s.io/v1',
          kind: 'Event',
          auditID: 'audit-1',
          verb: 'get',
          requestReceivedTimestamp: TIME,
        }),
      ],
      [
        'waf_http',
        JSON.stringify({
          RayID: 'abc123',
          ClientIP: '192.0.2.11',
          ClientRequestURI: '/login',
          EdgeResponseStatus: 200,
        }),
      ],
      [
        'dns_query',
        JSON.stringify({
          timestamp: TIME,
          query_name: 'api.northwind.example',
          qtype: 'A',
          rcode: 'NOERROR',
          src_ip: '192.0.2.12',
        }),
      ],
      [
        'scm_audit',
        JSON.stringify({
          created_at: 1798459200000,
          action: 'repo.access',
          org: 'northwind',
          actor: 'alice',
        }),
      ],
    ];
    for (const [expected, line] of samples) {
      expect(detectSiemFormat(line)).toBe(expected);
    }
  });

  it('normalizes actor identically on login and later calls, strips login user/role from action, and prefixes non-root namespaces on target', () => {
    const certLoginEv = event(certLogin('web-01.northwind.example', '192.0.2.10'));
    const certLaterEv = event(
      vault({
        operation: 'read',
        path: 'secret/data/app/db',
        auth: certAuth('web-01.northwind.example'),
        namespace: { id: 'ns-a1', path: 'acme-cloud/' },
      }),
      { defaultSourceName: 'vault-east' }
    );
    expect(certLoginEv.actor).toBe('web-01.northwind.example');
    expect(certLaterEv.actor).toBe('web-01.northwind.example');
    expect(certLaterEv.source_name).toBe('vault-east');
    expect(certLaterEv.target).toBe('acme-cloud/secret/data/app/db');
    expect(certLaterEv.attrs).toMatchObject({
      vault_auth_method: 'cert',
      vault_mount_type: 'kv',
      vault_operation: 'read',
      vault_namespace: 'acme-cloud',
      vault_machine_identity: true,
    });

    const certFallbackName = event(
      certLogin(undefined, '192.0.2.10', 0, { certName: 'billing-cert' })
    );
    expect(certFallbackName.actor).toBe('billing-cert');

    const certFallbackDisplay = event(
      certLogin(undefined, '192.0.2.10', 0, { certName: '', displayName: 'cert-fallback' })
    );
    expect(certFallbackDisplay.actor).toBe('cert-fallback');

    const approleLoginEv = event(
      vault({
        operation: 'update',
        path: 'auth/approle/login',
        mountType: 'approle',
        mountPoint: 'auth/approle/',
        respAuth: approleAuth('ci-runner'),
      })
    );
    const approleLaterEv = event(vault({ auth: approleAuth('ci-runner') }));
    expect(approleLoginEv.actor).toBe('ci-runner');
    expect(approleLaterEv.actor).toBe('ci-runner');
    expect(approleLaterEv.attrs.vault_machine_identity).toBe(true);

    const k8sLoginEv = event(
      vault({
        operation: 'update',
        path: 'auth/kubernetes/login',
        mountType: 'kubernetes',
        mountPoint: 'auth/kubernetes/',
        respAuth: k8sAuth('ledger', 'worker'),
      })
    );
    const k8sLaterEv = event(vault({ auth: k8sAuth('ledger', 'worker') }));
    expect(k8sLoginEv.actor).toBe('system:serviceaccount:ledger:worker');
    expect(k8sLaterEv.actor).toBe('system:serviceaccount:ledger:worker');
    expect(k8sLaterEv.attrs.vault_machine_identity).toBe(true);

    const userpassLoginEv = event(
      vault({
        operation: 'update',
        path: 'auth/userpass/login/alice',
        mountType: 'userpass',
        mountPoint: 'auth/userpass/',
        respAuth: {
          display_name: 'userpass-alice',
          policies: ['default'],
          metadata: { username: 'alice' },
        },
      })
    );
    expect(userpassLoginEv.action).toBe('update:auth/userpass/login');
    expect(userpassLoginEv.target).toBe('auth/userpass/login/alice');
    expect(userpassLoginEv.actor).toBe('userpass-alice');
    expect(userpassLoginEv.attrs.vault_machine_identity).toBe(false);

    const topLevelAuthLogin = event(
      vault({
        operation: 'update',
        path: 'auth/cert/login',
        mountType: 'cert',
        mountPoint: 'auth/cert/',
        auth: certAuth('top-level.northwind.example'),
        respAuth: undefined,
      })
    );
    expect(topLevelAuthLogin.actor).toBe('top-level.northwind.example');
    expect(topLevelAuthLogin.tags).toContain('vault_cert_login');
  });

  it('counts a lone error in the response data as a failure, as Vault does', () => {
    const answered = (path: string, mountType: string, data: unknown) => {
      const entry = vault({ path, operation: 'update', mountType, mountPoint: undefined });
      entry.response = { data };
      const parsed = parseSiemLine(JSON.stringify(entry));
      return parsed.ok ? parsed.event.outcome : parsed.reason;
    };
    const login = 'auth/cert/login';
    expect(answered(login, 'cert', { error: 'hmac-sha256:synthetic' })).toBe('failure');
    expect(answered('pki/issue/web', 'pki', { error: 'x', data: {} })).toBe('failure');
    expect(answered('secret/data/app', 'kv', { error: 'x', password: 'y' })).toBe('success');
    expect(answered('secret/data/app', 'kv', { value: 'error' })).toBe('success');
    for (const data of [undefined, null, [], 'error', {}, { errors: 'x' }])
      expect(answered(login, 'cert', data)).toBe('success');
  });

  it('names the Google service account behind a login', () => {
    const entry = vault({
      path: 'auth/gcp/login',
      operation: 'update',
      mountType: 'gcp',
      mountPoint: 'auth/gcp/',
      respAuth: {
        display_name: 'gcp-112233',
        metadata: { role: 'sync', service_account_email: 'sync@ledger.iam.example.com' },
        policies: ['default'],
      },
    });
    const parsed = parseSiemLine(JSON.stringify(entry));
    expect(parsed.ok && parsed.event.actor).toBe('sync@ledger.iam.example.com');
  });

  it('gives request entries outcome logged and no rule tags', () => {
    const reqEv = event(
      vault({
        type: 'request',
        operation: 'update',
        path: 'sys/capabilities-self',
        mountType: 'system',
        mountPoint: 'sys/',
        auth: { display_name: 'root', policies: ['root'] },
      })
    );
    expect(reqEv.outcome).toBe('logged');
    expect(reqEv.tags).toEqual(['vault_audit']);
    expect(reqEv.mitre_techniques).toEqual([]);
  });

  it('never stores tokens, accessors, wrap_info, request/response data, or headers even with log_raw', () => {
    const secrets = [
      'hvs.SYNTHETIC_AUTH_TOKEN_0001',
      'SYNTHETIC_AUTH_ACCESSOR_0002',
      'hvs.SYNTHETIC_REQ_TOKEN_0003',
      'SYNTHETIC_REQ_ACCESSOR_0004',
      'hvs.SYNTHETIC_RESP_TOKEN_0005',
      'SYNTHETIC_RESP_ACCESSOR_0006',
      'hvs.SYNTHETIC_WRAP_TOKEN_0007',
      'SYNTHETIC_WRAP_ACCESSOR_0008',
      'SYNTHETIC_WRAPPED_ACCESSOR_0009',
      'SYNTHETIC_REQ_DATA_SECRET_0010',
      'SYNTHETIC_RESP_DATA_SECRET_0011',
      'SYNTHETIC_REQ_HEADER_VALUE_0012',
      'SYNTHETIC_RESP_HEADER_VALUE_0013',
      'SYNTHETIC_LEASE_ID_0014',
      'hmac-sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'hmac-sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    ];
    const rawEntry = {
      time: TIME,
      type: 'response',
      auth: {
        client_token: secrets[0],
        accessor: secrets[1],
        display_name: 'cert-web-01',
        policies: ['default'],
        metadata: { common_name: 'web-01.northwind.example', cert_name: 'web-01' },
      },
      request: {
        id: 'req-001',
        operation: 'read',
        path: 'secret/data/app/db',
        mount_type: 'kv',
        mount_point: 'secret/',
        remote_address: '192.0.2.10',
        client_token: secrets[2],
        client_token_accessor: secrets[3],
        data: {
          password: secrets[9],
          nested: { hashed: secrets[14] },
        },
        headers: {
          'x-vault-token': [secrets[11]],
          authorization: [`Bearer ${secrets[0]}`],
        },
        namespace: { id: 'root' },
      },
      response: {
        auth: {
          client_token: secrets[4],
          accessor: secrets[5],
          display_name: 'cert-web-01',
          policies: ['default'],
        },
        wrap_info: {
          token: secrets[6],
          accessor: secrets[7],
          wrapped_accessor: secrets[8],
          ttl: 60,
          creation_path: 'secret/data/app/db',
        },
        data: {
          data: { db_password: secrets[10], hashed: secrets[15] },
        },
        headers: {
          'x-custom-secret': [secrets[12]],
        },
        secret: {
          lease_id: secrets[13],
        },
      },
    };

    const parsed = parseSiemLine(JSON.stringify(rawEntry));
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const serialized = JSON.stringify(parsed.event);
    for (const secret of secrets) {
      expect(serialized).not.toContain(secret);
    }
  });
});

describe('certificates without a common name', () => {
  const sanOnly = (i: number, ip: string, field: string) =>
    certLogin(undefined, ip, i, {
      respAuth: {
        ...certAuth(''),
        metadata: { common_name: '', cert_name: 'demo-ca', [field]: `3f:a1:${i}` },
      },
    });
  it.each([['subject_key_id'], ['serial_number']])('tells them apart by %s', (field) => {
    expect(event(sanOnly(7, '192.0.2.10', field)).actor).toBe('demo-ca/3f:a1:7');
    expect(hitsMany([1, 2, 3].map((i) => sanOnly(i, `192.0.2.${i}`, field)))).toEqual([]);
    expect(
      hitsMany(Array.from({ length: 10 }, (_, i) => sanOnly(i, '198.51.100.9', field)))
    ).toEqual([MANY_CERTS_ONE_ADDR]);
    expect(hitsMany([sanOnly(5, '192.0.2.1', field), sanOnly(5, '192.0.2.2', field)])).toEqual([
      CERT_TWO_ADDRS,
    ]);
  });

  it('does not take a change to a role named login for a sign-in', () => {
    const change = certLogin('ledger-a', '192.0.2.10', 0, {
      path: 'auth/cert/certs/login',
      respAuth: undefined,
      auth: { display_name: 'oidc-admin@northwind.example', policies: ['default'] },
    });
    expect(event(change).tags).not.toContain('vault_login');
    expect(event(change).actor).toBe('oidc-admin@northwind.example');
  });

  it('does not take a change to a role for a sign-in through a browser', () => {
    const change = (mountPoint: string) =>
      event(
        vault({
          operation: 'update',
          path: 'auth/oidc/role/oidc/callback',
          mountType: 'oidc',
          mountPoint,
          auth: { display_name: 'oidc-admin@northwind.example', policies: ['default'] },
        })
      ).tags;
    expect(change('auth/oidc/')).not.toContain('vault_login');
  });

  it('uses the key when the login names no role', () => {
    const login = certLogin(undefined, '192.0.2.10', 0, {
      respAuth: { metadata: { common_name: '', subject_key_id: 'aa:bb:cc' } },
    });
    expect(event(login).actor).toBe('aa:bb:cc');
  });

  it('removes a token from the path', () => {
    const token = `hvs.${'CAESIJsynthetic0000000000'}`;
    const lookup = vault({
      operation: 'update',
      path: `auth/token/lookup/${token}`,
      mountType: 'token',
      mountPoint: 'auth/token/',
      auth: certAuth('ledger-a'),
    });
    expect(JSON.stringify(event(lookup))).not.toContain('synthetic');
    expect(event(lookup).target).toContain('auth/token/lookup/');
  });

  // Servers before Vault 1.10 issued these, and some are still valid after an upgrade.
  it.each([
    ['service', `s.${'synthetic00000Ab12Cd34Ef'}`],
    ['service, in a namespace', `s.${'synthetic00000Ab12Cd34Ef'}.nsId1`],
    ['batch', `b.${'AAAAAQsynthetic'.padEnd(120, 'x_-9')}`],
    ['recovery', `r.${'synthetic00000Ab12Cd34Ef'}`],
  ])('removes an old %s token from any path', (_, token) => {
    for (const path of [
      `auth/token/lookup/${token}`,
      `/auth/token/revoke-orphan/${token}/`,
      `team-a/auth/token/renew/${token}`,
      `cubbyhole/${token}/${token}`,
    ]) {
      for (const error of [undefined, `1 error occurred: bad token ${token}`]) {
        const stored = event(vault({ operation: 'update', path, error }));
        expect(JSON.stringify(stored)).not.toContain('synthetic');
        expect(stored.target).toContain('[redacted]');
      }
    }
  });

  it('removes a token or accessor of any shape after a token endpoint', () => {
    for (const endpoint of ['lookup', 'renew', 'revoke', 'revoke-orphan', 'lookup-accessor']) {
      const stored = event(
        vault({
          operation: 'update',
          path: `auth/token/${endpoint}/00000000-synthetic-4000-8000-000000000001`,
        })
      );
      expect(JSON.stringify(stored)).not.toContain('synthetic');
      expect(stored.target).toBe(`auth/token/${endpoint}/[redacted]`);
    }
  });

  it('keeps ordinary paths that only look a little like a token', () => {
    for (const path of [
      'secret/data/s.ledger',
      'kv/data/apps/b.example.com',
      'auth/token/create/ledger-role',
      'auth/token/lookup-self',
      'auth/token/roles/lookup/settings',
      'secret/data/services.ledger.production.settings',
    ])
      expect(event(vault({ operation: 'read', path })).target).toBe(path);
  });
});

describe('siem:vault_certificate_two_addresses', () => {
  it.each<[string, unknown[]]>([
    [
      'same certificate from two IPv4 addresses within two hours',
      [
        certLogin('web-01.northwind.example', '192.0.2.10', 0),
        certLogin('web-01.northwind.example', '198.51.100.20', 300),
      ],
    ],
    [
      'mixed-case CN from two addresses',
      [
        certLogin('Web-01.Northwind.Example', '192.0.2.10', 0),
        certLogin('web-01.northwind.example', '203.0.113.25', 600),
      ],
    ],
    [
      'two distinct IPv6 addresses',
      [
        certLogin('worker-01.northwind.example', '2001:db8::10', 0),
        certLogin('worker-01.northwind.example', '2001:db8::20', 900),
      ],
    ],
    [
      'one IPv4 and one IPv6 address at the exact 7200s window edge',
      [
        certLogin('edge-01.northwind.example', '192.0.2.15', 0),
        certLogin('edge-01.northwind.example', '2001:db8::15', 7200),
      ],
    ],
    [
      'custom cert mount falling back to cert_name and wrapped in Cloud Logging',
      [
        gcpLog(
          certLogin(undefined, '10.10.1.5', 0, {
            path: 'auth/mtls/login',
            mountPoint: 'auth/mtls/',
            certName: 'billing-agent',
            displayName: 'mtls-billing-agent',
          }),
          atOffset(0)
        ),
        gcpLog(
          certLogin(undefined, '10.10.2.9', 1200, {
            path: 'auth/mtls/login',
            mountPoint: 'auth/mtls/',
            certName: 'billing-agent',
            displayName: 'mtls-billing-agent',
          }),
          atOffset(1200)
        ),
      ],
    ],
  ])('alerts on %s', (_name, records) => {
    expect(hitsMany(records)).toContain(CERT_TWO_ADDRS);
  });

  it.each<[string, unknown[]]>([
    [
      'same certificate twice from one IPv4 address',
      [
        certLogin('web-01.northwind.example', '192.0.2.10', 0),
        certLogin('web-01.northwind.example', '192.0.2.10', 120),
      ],
    ],
    [
      'IPv4 and its IPv4-mapped IPv6 address',
      [
        certLogin('web-01.northwind.example', '192.0.2.10', 0),
        certLogin('web-01.northwind.example', '::ffff:192.0.2.10', 120),
      ],
    ],
    [
      'expanded and compressed forms of the same IPv6 address',
      [
        certLogin('web-01.northwind.example', '2001:0db8:0000:0000:0000:0000:0000:0001', 0),
        certLogin('web-01.northwind.example', '2001:db8::1', 120),
      ],
    ],
    [
      'request entries without responses from two addresses',
      [
        certLogin('web-01.northwind.example', '192.0.2.10', 0, { type: 'request' }),
        certLogin('web-01.northwind.example', '198.51.100.20', 60, { type: 'request' }),
      ],
    ],
    [
      'one successful login and one denied login from a second address',
      [
        certLogin('web-01.northwind.example', '192.0.2.10', 0),
        certLogin('web-01.northwind.example', '198.51.100.20', 60, {
          error: '1 error occurred:\n\t* permission denied\n\n',
        }),
      ],
    ],
    [
      'one successful login and one failed login from a second address',
      [
        certLogin('web-01.northwind.example', '192.0.2.10', 0),
        certLogin('web-01.northwind.example', '198.51.100.20', 60, {
          error: 'invalid certificate',
        }),
      ],
    ],
    [
      'two successful logins more than two hours apart',
      [
        certLogin('web-01.northwind.example', '192.0.2.10', 0),
        certLogin('web-01.northwind.example', '198.51.100.20', 7201),
      ],
    ],
    [
      'two different certificates from two addresses',
      [
        certLogin('web-01.northwind.example', '192.0.2.10', 0),
        certLogin('web-02.northwind.example', '198.51.100.20', 60),
      ],
    ],
    [
      'token renewal from a second address after login',
      [
        certLogin('web-01.northwind.example', '192.0.2.10', 0),
        vault({
          time: atOffset(60),
          operation: 'update',
          path: 'auth/token/renew-self',
          mountType: 'token',
          mountPoint: 'auth/token/',
          ip: '198.51.100.20',
          auth: certAuth('web-01.northwind.example'),
        }),
      ],
    ],
    [
      'an approle logging in from many addresses',
      [
        vault({
          time: atOffset(0),
          operation: 'update',
          path: 'auth/approle/login',
          mountType: 'approle',
          mountPoint: 'auth/approle/',
          ip: '192.0.2.10',
          respAuth: approleAuth('deploy-bot'),
        }),
        vault({
          time: atOffset(60),
          operation: 'update',
          path: 'auth/approle/login',
          mountType: 'approle',
          mountPoint: 'auth/approle/',
          ip: '198.51.100.20',
          respAuth: approleAuth('deploy-bot'),
        }),
      ],
    ],
    [
      'userpass logins from two addresses',
      [
        vault({
          time: atOffset(0),
          operation: 'update',
          path: 'auth/userpass/login/alice',
          mountType: 'userpass',
          mountPoint: 'auth/userpass/',
          ip: '192.0.2.10',
          respAuth: { display_name: 'userpass-alice', metadata: { username: 'alice' } },
        }),
        vault({
          time: atOffset(60),
          operation: 'update',
          path: 'auth/userpass/login/alice',
          mountType: 'userpass',
          mountPoint: 'auth/userpass/',
          ip: '198.51.100.20',
          respAuth: { display_name: 'userpass-alice', metadata: { username: 'alice' } },
        }),
      ],
    ],
  ])('stays quiet about %s', (_name, records) => {
    expect(hitsMany(records)).not.toContain(CERT_TWO_ADDRS);
  });
});

describe('siem:vault_many_certificates_one_address', () => {
  const certBurst = (count: number, ip: string, secondsStep = 10) =>
    Array.from({ length: count }, (_, i) =>
      certLogin(`host-${i}.northwind.example`, ip, i * secondsStep)
    );

  it.each<[string, unknown[]]>([
    ['10 distinct certificates from one IPv4 address within one hour', certBurst(10, '192.0.2.40')],
    [
      '10 distinct certificates from one IPv6 address in mixed compressed/expanded forms',
      Array.from({ length: 10 }, (_, i) =>
        certLogin(
          `v6-${i}.northwind.example`,
          i % 2 === 0 ? '2001:db8::40' : '2001:0db8:0000:0000:0000:0000:0000:0040',
          i * 30
        )
      ),
    ],
    [
      '10 distinct certificates mixing common_name, cert_name, and display_name fallbacks',
      [
        ...certBurst(8, '198.51.100.50'),
        certLogin(undefined, '198.51.100.50', 100, { certName: 'cert-only-role' }),
        certLogin(undefined, '198.51.100.50', 110, {
          certName: '',
          displayName: 'cert-display-only',
        }),
      ],
    ],
    [
      '10 distinct certificates on a custom cert mount',
      Array.from({ length: 10 }, (_, i) =>
        certLogin(`edge-${i}.acme.example`, '203.0.113.55', i * 15, {
          path: 'auth/mtls/login',
          mountPoint: 'auth/mtls/',
          displayName: `mtls-edge-${i}`,
        })
      ),
    ],
    [
      '10 distinct certificates wrapped in Cloud Logging jsonPayload at 3600s edge',
      Array.from({ length: 10 }, (_, i) =>
        gcpLog(
          certLogin(`gcp-${i}.northwind.example`, '10.20.0.4', i * 400, { time: undefined }),
          atOffset(i * 400)
        )
      ),
    ],
  ])('alerts on %s', (_name, records) => {
    expect(hitsMany(records)).toContain(MANY_CERTS_ONE_ADDR);
  });

  it.each<[string, unknown[]]>([
    ['only 9 distinct certificates from one address', certBurst(9, '192.0.2.40')],
    [
      '9 distinct certificates plus a mixed-case repeat of the first CN',
      [...certBurst(9, '192.0.2.40'), certLogin('HOST-0.NORTHWIND.EXAMPLE', '192.0.2.40', 200)],
    ],
    [
      'the same certificate logging in 12 times from one address',
      Array.from({ length: 12 }, (_, i) =>
        certLogin('web-01.northwind.example', '192.0.2.40', i * 5)
      ),
    ],
    [
      '10 distinct certificates split across two addresses (5 each)',
      [...certBurst(5, '192.0.2.40'), ...certBurst(5, '198.51.100.40')],
    ],
    [
      '10 distinct certificates spread past the 1-hour window',
      [...certBurst(9, '192.0.2.40', 10), certLogin('late.northwind.example', '192.0.2.40', 3601)],
    ],
    [
      '10 request-only entries without responses',
      Array.from({ length: 10 }, (_, i) =>
        certLogin(`req-${i}.northwind.example`, '192.0.2.40', i * 5, { type: 'request' })
      ),
    ],
    [
      '9 successful and 3 denied certificate logins',
      [
        ...certBurst(9, '192.0.2.40'),
        certLogin('denied-1.northwind.example', '192.0.2.40', 100, { error: 'permission denied' }),
        certLogin('denied-2.northwind.example', '192.0.2.40', 110, { error: 'permission denied' }),
        certLogin('denied-3.northwind.example', '192.0.2.40', 120, { error: 'permission denied' }),
      ],
    ],
    [
      '9 successful and 2 failed certificate logins',
      [
        ...certBurst(9, '192.0.2.40'),
        certLogin('bad-1.northwind.example', '192.0.2.40', 100, { error: 'certificate revoked' }),
        certLogin('bad-2.northwind.example', '192.0.2.40', 110, { error: 'certificate expired' }),
      ],
    ],
    [
      '10 distinct certificate tokens calling token renewal from one address',
      Array.from({ length: 10 }, (_, i) =>
        vault({
          time: atOffset(i * 10),
          operation: 'update',
          path: 'auth/token/renew-self',
          mountType: 'token',
          mountPoint: 'auth/token/',
          ip: '192.0.2.40',
          auth: certAuth(`renew-${i}.northwind.example`),
        })
      ),
    ],
    [
      '10 distinct approles logging in from one address',
      Array.from({ length: 10 }, (_, i) =>
        vault({
          time: atOffset(i * 10),
          operation: 'update',
          path: 'auth/approle/login',
          mountType: 'approle',
          mountPoint: 'auth/approle/',
          ip: '192.0.2.40',
          respAuth: approleAuth(`role-${i}`),
        })
      ),
    ],
    [
      '10 distinct Kubernetes service accounts logging in from one address',
      Array.from({ length: 10 }, (_, i) =>
        vault({
          time: atOffset(i * 10),
          operation: 'update',
          path: 'auth/kubernetes/login',
          mountType: 'kubernetes',
          mountPoint: 'auth/kubernetes/',
          ip: '192.0.2.40',
          respAuth: k8sAuth('ledger', `svc-${i}`),
        })
      ),
    ],
  ])('stays quiet about %s', (_name, records) => {
    expect(hitsMany(records)).not.toContain(MANY_CERTS_ONE_ADDR);
  });
});

describe('siem:vault_machine_capability_check', () => {
  const capCall = (
    auth: Record<string, unknown>,
    path = 'sys/capabilities-self',
    extra: Partial<VaultOpts> = {}
  ) =>
    vault({
      operation: 'update',
      path,
      mountType: 'system',
      mountPoint: 'sys/',
      auth,
      ...extra,
    });

  it('matches in a namespace, where Vault names the mount differently', () => {
    const check = vault({
      operation: 'update',
      path: 'team-a/sys/capabilities-self',
      mountType: 'ns_system',
      mountPoint: 'team-a/sys/',
      namespace: { id: 'ns-1', path: 'team-a/' },
      auth: certAuth('ledger-a'),
    });
    expect(hits(check)).toEqual([MACHINE_CAP_CHECK]);
  });

  it.each<[string, unknown]>([
    ['cert identity calling sys/capabilities-self', capCall(certAuth('web-01.northwind.example'))],
    [
      'approle identity calling sys/capabilities',
      capCall(approleAuth('ci-runner'), 'sys/capabilities'),
    ],
    [
      'kubernetes service account calling sys/capabilities-accessor',
      capCall(k8sAuth('prod', 'billing'), 'sys/capabilities-accessor'),
    ],
    [
      'AWS auth machine identity calling sys/capabilities-self',
      capCall({
        display_name: 'aws-i-0123456789abcdef0',
        policies: ['default'],
        metadata: { role: 'ec2-app', auth_type: 'ec2', account_id: '111122223333' },
      }),
    ],
    [
      'GCP auth machine identity calling sys/capabilities-self',
      capCall({
        display_name: 'gcp-runner@northwind-ledger.iam.gserviceaccount.com',
        policies: ['default'],
        metadata: {
          role: 'gcp-runner',
          service_account_email: 'runner@northwind-ledger.iam.gserviceaccount.com',
        },
      }),
    ],
    [
      'Azure auth machine identity calling sys/capabilities-self',
      capCall({
        display_name: 'azure-00000000-0000-4000-8000-000000000099',
        policies: ['default'],
        metadata: {
          role: 'azure-vm',
          subscription_id: '00000000-0000-0000-0000-000000000001',
          resource_group_name: 'prod-rg',
        },
      }),
    ],
    [
      'CI JWT identity with role calling sys/capabilities-self',
      capCall({
        display_name: 'jwt-repo:northwind/ledger:ref:refs/heads/main',
        policies: ['default'],
        metadata: { role: 'ci-deploy' },
      }),
    ],
  ])('alerts on %s', (_name, record) => {
    expect(hits(record)).toContain(MACHINE_CAP_CHECK);
  });

  it.each<[string, unknown]>([
    [
      'a person in the web UI via OIDC calling sys/capabilities-self',
      capCall({
        display_name: 'oidc-alice@northwind.example',
        policies: ['default', 'engineer'],
        metadata: { role: 'engineer' },
      }),
    ],
    [
      'OIDC user with extra project_id metadata calling sys/capabilities-self',
      capCall({
        display_name: 'oidc-alice@northwind.example',
        policies: ['default'],
        metadata: { role: 'engineer', project_id: 'northwind-ledger' },
      }),
    ],
    [
      'a person via LDAP calling sys/capabilities-self',
      capCall({
        display_name: 'ldap-bob',
        policies: ['default'],
        metadata: { username: 'bob' },
      }),
    ],
    [
      'a person via Okta calling sys/capabilities-self',
      capCall({
        display_name: 'okta-carol@northwind.example',
        policies: ['default'],
        metadata: { username: 'carol@northwind.example' },
      }),
    ],
    [
      'a person via GitHub calling sys/capabilities-self',
      capCall({
        display_name: 'github-dana',
        policies: ['default'],
        metadata: { username: 'dana', org: 'northwind' },
      }),
    ],
    [
      'a person via userpass calling sys/capabilities-self',
      capCall({
        display_name: 'userpass-erin',
        policies: ['default'],
        metadata: { username: 'erin' },
      }),
    ],
    [
      'a request-only entry for a cert machine calling sys/capabilities-self',
      capCall(certAuth('web-01.northwind.example'), 'sys/capabilities-self', { type: 'request' }),
    ],
    [
      'a machine reading a KV secret named capabilities',
      vault({
        operation: 'read',
        path: 'secret/data/capabilities',
        mountType: 'kv',
        mountPoint: 'secret/',
        auth: certAuth('web-01.northwind.example'),
      }),
    ],
    [
      'a machine reading a KV secret named sys/capabilities-self',
      vault({
        operation: 'read',
        path: 'secret/data/sys/capabilities-self',
        mountType: 'kv',
        mountPoint: 'secret/',
        auth: certAuth('web-01.northwind.example'),
      }),
    ],
    [
      'a machine reading sys/health',
      capCall(certAuth('web-01.northwind.example'), 'sys/health', { operation: 'read' }),
    ],
    [
      'a root token calling sys/capabilities-self',
      capCall({ display_name: 'root', policies: ['root'] }),
    ],
    [
      'an ambiguous custom SSO mount with a role calling sys/capabilities-self',
      capCall({
        display_name: 'sso-alice@northwind.example',
        policies: ['default'],
        metadata: { role: 'engineer' },
      }),
    ],
    [
      'a jwt token without a role metadata entry calling sys/capabilities-self',
      capCall({
        display_name: 'jwt-alice@northwind.example',
        policies: ['default'],
        metadata: {},
      }),
    ],
  ])('stays quiet about %s', (_name, record) => {
    expect(hits(record)).not.toContain(MACHINE_CAP_CHECK);
  });
});

describe('siem:vault_root_token_used', () => {
  it.each<[string, unknown]>([
    [
      'root token reading a secret',
      vault({
        auth: { display_name: 'root', policies: ['root'], token_policies: ['root'] },
      }),
    ],
    [
      'root policy in token_policies only',
      vault({
        operation: 'read',
        path: 'sys/mounts',
        mountType: 'system',
        mountPoint: 'sys/',
        auth: { display_name: 'token', token_policies: ['root'] },
      }),
    ],
    [
      'root token creating a non-root child token',
      vault({
        operation: 'create',
        path: 'auth/token/create',
        mountType: 'token',
        mountPoint: 'auth/token/',
        auth: { display_name: 'root', policies: ['root'] },
        respAuth: { display_name: 'token', policies: ['default'] },
      }),
    ],
    [
      'root token receiving an error response',
      vault({
        operation: 'read',
        path: 'sys/raw/missing',
        mountType: 'system',
        mountPoint: 'sys/',
        auth: { display_name: 'root', policies: ['root'] },
        error: 'unsupported path',
      }),
    ],
    [
      'root token call in a child namespace wrapped in Cloud Logging',
      gcpLog(
        vault({
          time: undefined,
          namespace: { id: 'ns-1', path: 'acme-cloud/' },
          auth: { display_name: 'root', policies: ['root'] },
        }),
        TIME
      ),
    ],
  ])('alerts on %s', (_name, record) => {
    expect(hits(record)).toContain(ROOT_TOKEN);
    expect(event(record).actor).toBe('root');
  });

  it.each<[string, unknown]>([
    [
      'request-only entry with root policy',
      vault({
        type: 'request',
        auth: { display_name: 'root', policies: ['root'] },
      }),
    ],
    ['default policy token', vault({ auth: { display_name: 'token', policies: ['default'] } })],
    [
      'policy named root-readonly',
      vault({ auth: { display_name: 'token', policies: ['default', 'root-readonly'] } }),
    ],
    ['policy named non-root', vault({ auth: { display_name: 'token', policies: ['non-root'] } })],
    ['policy named approot', vault({ auth: { display_name: 'token', policies: ['approot'] } })],
    ['cert login with non-root policies', certLogin('web-01.northwind.example', '192.0.2.10')],
    [
      'userpass user named root without root policy',
      vault({
        auth: {
          display_name: 'userpass-root',
          policies: ['default'],
          metadata: { username: 'root' },
        },
      }),
    ],
    [
      'non-root token reading a secret named root',
      vault({
        path: 'secret/data/root',
        auth: { display_name: 'userpass-alice', policies: ['default'] },
      }),
    ],
    [
      'unauthenticated sys/health response',
      vault({
        operation: 'read',
        path: 'sys/health',
        mountType: 'system',
        mountPoint: 'sys/',
        auth: undefined,
      }),
    ],
    [
      'non-root token in root namespace',
      vault({
        namespace: { id: 'root', path: '' },
        auth: approleAuth('deploy-bot'),
      }),
    ],
  ])('stays quiet about %s', (_name, record) => {
    expect(hits(record)).not.toContain(ROOT_TOKEN);
  });
});

describe('siem:vault_audit_device_disabled', () => {
  const sysAudit = (path: string, operation = 'delete', extra: Partial<VaultOpts> = {}) =>
    vault({
      operation,
      path,
      mountType: 'system',
      mountPoint: 'sys/',
      auth: { display_name: 'oidc-admin@northwind.example', policies: ['default', 'audit-admin'] },
      ...extra,
    });

  it('counts the request and the response of another device once', () => {
    const both = [
      sysAudit('sys/audit/file', 'delete', { type: 'request' }),
      sysAudit('sys/audit/file', 'delete'),
    ];
    expect(hitsMany(both)).toEqual([AUDIT_DISABLED]);
    expect(hitsMany([...both, sysAudit('sys/audit/socket')])).toEqual([
      AUDIT_DISABLED,
      AUDIT_DISABLED,
    ]);
  });

  it.each<[string, unknown]>([
    ['successful delete of sys/audit/file', sysAudit('sys/audit/file')],
    ['successful delete of sys/audit/socket-siem', sysAudit('sys/audit/socket-siem')],
    ['successful delete of nested audit device path', sysAudit('sys/audit/team/primary')],
    ['successful delete with trailing slash', sysAudit('sys/audit/syslog/')],
    [
      'successful delete wrapped in Cloud Logging jsonPayload',
      gcpLog(sysAudit('sys/audit/file', 'delete', { time: undefined }), TIME),
    ],
    [
      'the request entry, the last that the only audit device writes',
      sysAudit('sys/audit/file', 'delete', { type: 'request' }),
    ],
  ])('alerts on %s', (_name, record) => {
    const ev = event(record);
    expect(ev.severity).toBe('critical');
    expect(ev.tags).toContain('vault_audit_disabled');
    expect(ev.tags).toContain('audit_tamper');
    expect(hits(record)).toContain(AUDIT_DISABLED);
  });

  it.each<[string, unknown]>([
    [
      'a namespace, which has no audit devices',
      sysAudit('sys/audit/file', 'delete', {
        type: 'request',
        mountType: 'ns_system',
        namespace: { id: 'ns-1', path: 'team-a/' },
      }),
    ],
    [
      'a request entry that Vault refused',
      sysAudit('sys/audit/file', 'delete', {
        type: 'request',
        error: '1 error occurred:\n\t* permission denied\n\n',
      }),
    ],
    [
      'denied delete of sys/audit/file',
      sysAudit('sys/audit/file', 'delete', {
        error: '1 error occurred:\n\t* permission denied\n\n',
      }),
    ],
    [
      'failed delete of missing audit device',
      sysAudit('sys/audit/missing', 'delete', { error: 'no audit device at path' }),
    ],
    ['read of sys/audit', sysAudit('sys/audit', 'read')],
    ['enabling an audit device via update', sysAudit('sys/audit/file', 'update')],
    ['enabling an audit device via create', sysAudit('sys/audit/file', 'create')],
    ['delete of bare sys/audit with no device name', sysAudit('sys/audit', 'delete')],
    ['delete of sys/audit/ with no device name', sysAudit('sys/audit/', 'delete')],
    ['delete of sys/audit-hash/file', sysAudit('sys/audit-hash/file', 'delete')],
    [
      'delete of a KV v2 secret path containing sys/audit',
      vault({
        operation: 'delete',
        path: 'secret/data/sys/audit/file',
        mountType: 'kv',
        mountPoint: 'secret/',
        auth: { display_name: 'oidc-admin@northwind.example', policies: ['default'] },
      }),
    ],
    [
      'delete of a KV v1 secret path containing sys/audit',
      vault({
        operation: 'delete',
        path: 'kv/sys/audit/file',
        mountType: 'kv',
        mountPoint: 'kv/',
        auth: { display_name: 'oidc-admin@northwind.example', policies: ['default'] },
      }),
    ],
  ])('stays quiet about %s', (_name, record) => {
    expect(hits(record)).not.toContain(AUDIT_DISABLED);
  });
});

describe('a secret whose path looks like an endpoint of a versioned mount', () => {
  const hashed = 'hmac-sha256:0000';
  const secret = { username: hashed, password: hashed };
  const isSecretRead = (mountType: string, path: string, data?: Record<string, unknown>) =>
    event(vault({ mountType, mountPoint: 'legacy/', path: `legacy/${path}`, data })).tags.includes(
      'vault_secret_read'
    );
  const paths = ['config', 'metadata/db', 'subkeys/db', 'delete/db', 'destroy/db', 'data'];

  it.each(paths)('counts %s on a generic mount', (path) => {
    expect(isSecretRead('generic', path, secret)).toBe(true);
    expect(isSecretRead('generic', path)).toBe(true);
  });

  it.each(paths)('counts %s on an unversioned KV mount that answers with a secret', (path) => {
    expect(isSecretRead('kv', path, secret)).toBe(true);
  });

  it.each<[string, Record<string, unknown>]>([
    ['metadata/db', { cas_required: false, current_version: 4, max_versions: 5, versions: {} }],
    ['config', { cas_required: false, delete_version_after: '0s', max_versions: 0 }],
    ['subkeys/db', { metadata: { version: 11 }, subkeys: { password: null } }],
  ])('leaves out what a versioned mount answers under %s', (path, data) => {
    expect(isSecretRead('kv', path, data)).toBe(false);
    // `vault kv enable-versioning` keeps the mount type.
    expect(isSecretRead('generic', path, data)).toBe(false);
  });

  it.each(paths)('leaves out %s on a KV mount when the log has no answer', (path) => {
    expect(isSecretRead('kv', path)).toBe(false);
    expect(isSecretRead('kv', path, {})).toBe(false);
  });
});

describe('siem:vault_bulk_secret_read', () => {
  const kvReads = (
    count: number,
    opts: {
      prefix?: string;
      mountType?: string;
      mountPoint?: string;
      operation?: string;
      auth?: Record<string, unknown>;
      type?: 'request' | 'response';
      error?: string;
      secondsStep?: number;
      samePath?: boolean;
      perNamespace?: boolean;
    } = {}
  ) =>
    Array.from({ length: count }, (_, i) =>
      vault({
        time: atOffset(i * (opts.secondsStep ?? 2)),
        type: opts.type ?? 'response',
        operation: opts.operation ?? 'read',
        path: `${opts.prefix ?? 'secret/data/app'}/${opts.samePath ? 'shared' : `s-${i}`}`,
        mountType: opts.mountType ?? 'kv',
        mountPoint: opts.mountPoint ?? 'secret/',
        auth: opts.auth ?? certAuth('scraper-01.northwind.example'),
        ...(opts.error ? { error: opts.error } : {}),
        ...(opts.perNamespace ? { namespace: { id: `ns-${i}`, path: `team-${i}/` } } : {}),
      })
    );

  it.each<[string, unknown[]]>([
    ['50 distinct KV v2 data/ reads within 10 minutes', kvReads(50)],
    [
      '50 distinct KV v1 reads by an approle',
      kvReads(50, {
        prefix: 'kv1/app',
        mountType: 'kv',
        mountPoint: 'kv1/',
        auth: approleAuth('backup-job'),
      }),
    ],
    [
      '50 distinct generic secret mount reads by a Kubernetes service account',
      kvReads(50, {
        prefix: 'legacy/services',
        mountType: 'generic',
        mountPoint: 'legacy/',
        auth: k8sAuth('prod', 'sync-agent'),
      }),
    ],
    [
      '50 distinct generic secrets under a path named metadata',
      kvReads(50, { prefix: 'legacy/metadata', mountType: 'generic', mountPoint: 'legacy/' }),
    ],
    [
      '50 distinct namespace-prefixed reads of the same relative secret path',
      kvReads(50, { samePath: true, perNamespace: true }),
    ],
    [
      '50 distinct reads on a nested custom mount wrapped in Cloud Logging with mixed-case CN',
      Array.from({ length: 50 }, (_, i) =>
        gcpLog(
          vault({
            time: undefined,
            operation: 'read',
            path: `apps/kv/data/billing/key-${i}`,
            mountType: 'kv',
            mountPoint: 'apps/kv/',
            auth: certAuth(i % 2 === 0 ? 'Sync-01.Northwind.Example' : 'sync-01.northwind.example'),
          }),
          atOffset(i * 5)
        )
      ),
    ],
  ])('alerts on %s', (_name, records) => {
    expect(hitsMany(records)).toContain(BULK_SECRET_READ);
  });

  it.each<[string, unknown[]]>([
    ['only 49 distinct KV v2 reads', kvReads(49)],
    ['the same secret read 60 times', kvReads(60, { samePath: true })],
    [
      '50 distinct reads spread past the 10-minute window',
      [
        ...kvReads(49, { secondsStep: 1 }),
        vault({
          time: atOffset(601),
          path: 'secret/data/app/late',
          auth: certAuth('scraper-01.northwind.example'),
        }),
      ],
    ],
    [
      '50 KV v2 metadata listings',
      kvReads(50, { prefix: 'secret/metadata/app', operation: 'list' }),
    ],
    ['50 KV v2 metadata reads', kvReads(50, { prefix: 'secret/metadata/app', operation: 'read' })],
    ['50 KV v2 subkeys reads', kvReads(50, { prefix: 'secret/subkeys/app', operation: 'read' })],
    [
      '50 KV config reads',
      Array.from({ length: 50 }, (_, i) =>
        vault({
          time: atOffset(i * 2),
          operation: 'read',
          path: `kv-${i}/config`,
          mountType: 'kv',
          mountPoint: `kv-${i}/`,
          auth: certAuth('scraper-01.northwind.example'),
        })
      ),
    ],
    ['50 denied KV reads', kvReads(50, { error: 'permission denied' })],
    ['50 request-only KV entries', kvReads(50, { type: 'request' })],
    ['50 KV writes', kvReads(50, { operation: 'update' })],
    [
      '50 reads split across two actors (25 each)',
      [
        ...kvReads(25, { auth: certAuth('a.northwind.example') }),
        ...kvReads(25, { auth: certAuth('b.northwind.example') }),
      ],
    ],
    [
      '50 reads on non-KV secret engines (pki, transit, database)',
      Array.from({ length: 50 }, (_, i) =>
        vault({
          time: atOffset(i * 2),
          operation: 'read',
          path: `pki/cert/serial-${i}`,
          mountType: 'pki',
          mountPoint: 'pki/',
          auth: certAuth('scraper-01.northwind.example'),
        })
      ),
    ],
  ])('stays quiet about %s', (_name, records) => {
    expect(hitsMany(records)).not.toContain(BULK_SECRET_READ);
  });
});

describe('hostile Vault audit inputs', () => {
  it('never throws on objects, arrays, or numbers in string fields', () => {
    const hostilePayloads: unknown[] = [
      {
        time: 12345,
        type: 'response',
        error: { detail: ['bad'] },
        forwarded_from: [1, 2],
        auth: {
          display_name: { nested: true },
          policies: 'root',
          token_policies: [123, { bad: true }, null],
          metadata: {
            common_name: ['a', 'b'],
            cert_name: 42,
            role_name: { x: 1 },
            service_account_namespace: 99,
            service_account_name: [],
            role: true,
          },
        },
        request: {
          operation: 'read',
          path: 'secret/data/app/db',
          mount_type: 42,
          mount_point: ['secret/'],
          mount_class: { c: 1 },
          remote_address: { ip: '192.0.2.1' },
          namespace: { id: 123, path: ['team'] },
        },
        response: { auth: [1, 2, 3] },
      },
      {
        time: TIME,
        type: 'response',
        request: { operation: 123, path: ['secret/data/a'] },
      },
      {
        time: TIME,
        type: 'response',
        request: { operation: '   ', path: '\u0000\u0001' },
      },
      {
        time: TIME,
        type: 'response',
        request: { operation: 'read', path: '///' },
      },
      {
        timestamp: { bad: true },
        jsonPayload: {
          time: ['bad'],
          type: 'response',
          request: { operation: 'read', path: 'secret/data/a' },
        },
      },
      {
        time: TIME,
        type: 'other',
        request: { operation: 'read', path: 'secret/data/a' },
      },
    ];

    for (const payload of hostilePayloads) {
      const line = JSON.stringify(payload);
      expect(() => detectSiemFormat(line)).not.toThrow();
      const auto = parseSiemLine(line);
      const hinted = parseSiemLine(line, { formatHint: 'vault_audit' });
      expect(typeof auto.ok).toBe('boolean');
      expect(typeof hinted.ok).toBe('boolean');
    }

    const first = parseSiemLine(JSON.stringify(hostilePayloads[0]), {
      defaultTimestamp: TIME,
    });
    expect(first.ok).toBe(true);
    if (first.ok) {
      expect(first.event.outcome).toBe('failure');
      expect(first.event.src_ip).toBeUndefined();
      expect(first.event.attrs.vault_namespace).toBe('root');
    }
  });

  it('handles exact 64 KiB lines and rejects oversized lines cleanly', () => {
    const base = vault({ path: 'secret/data/app/db' });
    const baseStr = JSON.stringify(base);
    const padKey = ',"ignored_pad":"';
    const suffix = '"';
    const padLen =
      SIEM_MAX_LINE_BYTES - Buffer.byteLength(baseStr, 'utf8') - padKey.length - suffix.length;
    const exact64k = `${baseStr.slice(0, -1)}${padKey}${'a'.repeat(padLen)}${suffix}}`;
    expect(Buffer.byteLength(exact64k, 'utf8')).toBe(SIEM_MAX_LINE_BYTES);

    const exactRes = parseSiemLine(exact64k);
    expect(exactRes.ok).toBe(true);

    const over64k = `${baseStr.slice(0, -1)}${padKey}${'a'.repeat(padLen + 1)}${suffix}}`;
    expect(Buffer.byteLength(over64k, 'utf8')).toBe(SIEM_MAX_LINE_BYTES + 1);
    expect(parseSiemLine(over64k).ok).toBe(false);
  });

  it('ignores __proto__, constructor, and prototype keys without polluting Object.prototype', () => {
    const raw =
      '{"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}},' +
      `"time":"${TIME}","type":"response",` +
      '"auth":{"__proto__":{"polluted":true},"display_name":"cert-web","metadata":{"__proto__":{"polluted":true},"common_name":"web-01.northwind.example"}},' +
      '"request":{"__proto__":{"polluted":true},"operation":"read","path":"secret/data/app/db","mount_type":"kv","remote_address":"192.0.2.10"}}';
    const res = parseSiemLine(raw);
    expect(res.ok).toBe(true);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    if (res.ok) {
      expect(Object.keys(res.event.attrs)).not.toContain('__proto__');
      expect(Object.keys(res.event.attrs)).not.toContain('constructor');
      expect(Object.keys(res.event.attrs)).not.toContain('prototype');
    }
  });

  it('handles missing and extreme timestamps without throwing', () => {
    const missing = parseSiemLine(JSON.stringify(vault({ time: undefined })));
    expect(missing.ok).toBe(false);

    for (const badTime of ['', 'not-a-date', '99999999-99-99T99:99:99Z', 1e30, -1]) {
      const line = JSON.stringify({ ...vault(), time: badTime });
      const res = parseSiemLine(line);
      expect(res.ok).toBe(false);
    }

    for (const extremeIso of ['9999-12-31T23:59:59.000Z', '0001-01-01T00:00:00.000Z']) {
      const res = parseSiemLine(JSON.stringify(vault({ time: extremeIso })));
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.event.observed_at).toBe(extremeIso);
      }
    }

    const batch = parseSiemBatch([
      JSON.stringify(vault({ time: undefined })),
      JSON.stringify(vault({ time: TIME })),
    ]);
    expect(batch.rejected).toHaveLength(1);
    expect(batch.events).toHaveLength(1);
  });
});
