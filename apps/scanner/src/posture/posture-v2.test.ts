// Unit and DB-backed tests for Read-Only Cloud CSPM (`posture.cloud`), Kubernetes KSPM
// (`posture.k8s`), and Authorized Host CIS (`posture.host_cis`) posture evaluators.

import { tmpdir } from 'node:os';
import { CLOUD_POSTURE_SCAN, HOST_CIS_SCAN, K8S_POSTURE_SCAN } from '@panoptes/capabilities';
import { untrusted } from '@panoptes/core';
import { withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { cloudCspmScan, evaluateCloudResource } from './cloud-cspm.js';
import { evaluateHostCisSnapshot, hostCisScan } from './host-cis.js';
import { evaluateK8sManifests, k8sKspmScan } from './k8s-kspm.js';

function makeJob(kind: string, payload: Record<string, unknown>) {
  return {
    id: '00000000-0000-0000-0000-000000000010',
    kind,
    state: 'claimed' as const,
    payload: untrusted(JSON.stringify(payload)),
    priority: 0,
    run_after: new Date(),
    attempts: 1,
    max_attempts: 3,
    lease_seconds: 300,
    claimed_by: 'system/test',
    claimed_at: new Date(),
    heartbeat_at: new Date(),
    finished_at: null,
    result: null,
    error: null,
    dedupe_key: null,
    created_at: new Date(),
  };
}

describe('cloud CSPM evaluator (cloud-cspm.ts)', () => {
  it('evaluates AWS, GCP, Azure, and Cloudflare posture checks accurately', () => {
    const awsEc2 = evaluateCloudResource('aws', {
      resource_kind: 'vm_instance',
      resource_uid: 'i-0123456789abcdef0',
      name: 'prod-web-1',
      region: 'us-east-1',
      exposure: 'public',
      posture_attrs: { imdsv2_required: false, encrypted: false },
    });
    expect(awsEc2.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_aws_ec2_imdsv2:fail',
      'cspm_aws_ebs_encrypted:fail',
    ]);

    const awsSg = evaluateCloudResource('aws', {
      resource_kind: 'security_group',
      resource_uid: 'sg-111',
      name: 'open-db',
      exposure: 'public',
      posture_attrs: {
        ingress_rules: [
          { cidr: '0.0.0.0/0', port: 22 },
          { cidr: '0.0.0.0/0', port: 5432 },
        ],
      },
    });
    expect(awsSg[0]).toMatchObject({
      checkId: 'cspm_aws_sg_open_sensitive',
      status: 'fail',
      severity: 'critical',
    });

    const gcpBucket = evaluateCloudResource('gcp', {
      resource_kind: 'storage_bucket',
      resource_uid: 'gs://acme-public',
      name: 'acme-public',
      exposure: 'public',
      posture_attrs: { all_users: true },
    });
    expect(gcpBucket[0]).toMatchObject({ checkId: 'cspm_gcp_gcs_public', status: 'fail' });

    const azureNsg = evaluateCloudResource('azure', {
      resource_kind: 'security_group',
      resource_uid: '/subs/1/nsg/main',
      name: 'main-nsg',
      exposure: 'public',
      posture_attrs: {
        ingress_rules: [{ cidr: '*', port: 3389 }],
        cloudflare_waf_enabled: false,
        cloudflare_ssl_mode: 'flexible',
      },
    });
    expect(azureNsg.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_azure_nsg_open:fail',
      'cspm_cloudflare_waf_disabled:fail',
      'cspm_cloudflare_tls_posture:fail',
    ]);
  });

  it('persists cloud_resources, posture_checks, and findings and closes findings when remediated', async () => {
    await withScannerTestDb(async (scanner, owner) => {
      const [acct] = await owner<{ id: string }[]>`
        insert into cloud_accounts (provider, account_key, display_name, environment, scope_config)
        values ('aws', 'aws-prod-1', 'Acme AWS Production', 'production', '{}'::jsonb)
        returning id`;

      let publicBucket = true;
      const handler = cloudCspmScan({
        enabled: true,
        now: () => new Date('2026-12-19T12:00:00.000Z'),
        collectResources: () =>
          Promise.resolve([
            {
              resource_kind: 'storage_bucket' as const,
              resource_uid: 'arn:aws:s3:::acme-ledger-archive',
              name: 'acme-ledger-archive',
              region: 'us-east-1',
              exposure: publicBucket ? ('public' as const) : ('private' as const),
              crown_jewel: true,
              tags: { env: 'prod' },
              posture_attrs: { public_access_blocked: !publicBucket, encrypted: true },
            },
          ]),
      });

      const ctx = {
        db: scanner,
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
      };
      const first = await handler(makeJob(CLOUD_POSTURE_SCAN, { cloud_account_id: acct!.id }), ctx);
      expect(first).toMatchObject({
        accounts: 1,
        resources: 1,
        checks_passed: 1,
        checks_failed: 1,
        findings_created: 1,
        findings_closed: 0,
      });

      publicBucket = false;
      const second = await handler(
        makeJob(CLOUD_POSTURE_SCAN, { cloud_account_id: acct!.id }),
        ctx
      );
      expect(second).toMatchObject({
        checks_passed: 2,
        checks_failed: 0,
        findings_created: 0,
        findings_closed: 1,
      });

      const [updatedAcct] = await scanner<{ last_status: string }[]>`
        select last_status from cloud_accounts where id = ${acct!.id}`;
      expect(updatedAcct?.last_status).toBe('ok');
    });
  });
});

describe('kubernetes KSPM evaluator (k8s-kspm.ts)', () => {
  it('flags privileged pods, hostNetwork, hostPath, root UID, writable rootfs, wildcard RBAC, and missing NetworkPolicy', () => {
    const manifest = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: legacy-api
  namespace: payments
spec:
  template:
    spec:
      hostNetwork: true
      volumes:
        - name: host-root
          hostPath:
            path: /var/log
      containers:
        - name: app
          image: ghcr.io/acme/api:1.0.0
          securityContext:
            privileged: true
            runAsUser: 0
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: overly-broad
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
`;
    const checks = evaluateK8sManifests([{ path: 'deploy/k8s.yaml', content: manifest }]);
    const failedIds = checks
      .filter((c) => c.status === 'fail')
      .map((c) => c.checkId)
      .sort();
    expect(failedIds).toEqual([
      'kspm_automount_sa_token',
      'kspm_host_namespace',
      'kspm_host_path_mount',
      'kspm_missing_network_policy',
      'kspm_privilege_escalation',
      'kspm_privileged_container',
      'kspm_run_as_root',
      'kspm_wildcard_cluster_role',
      'kspm_writable_rootfs',
    ]);
  });

  it('evaluates cluster snapshots in posture.k8s and persists posture_checks and findings', async () => {
    await withScannerTestDb(async (scanner, owner) => {
      const [acct] = await owner<{ id: string }[]>`
        insert into cloud_accounts (provider, account_key, display_name, scope_config)
        values ('kubernetes', 'k8s-prod-1', 'Acme Prod Cluster', ${owner.json({
          objects: [
            {
              apiVersion: 'v1',
              kind: 'Pod',
              metadata: { name: 'hardened-worker', namespace: 'core' },
              spec: {
                automountServiceAccountToken: false,
                securityContext: { runAsNonRoot: true, runAsUser: 1000 },
                containers: [
                  {
                    name: 'worker',
                    securityContext: {
                      privileged: false,
                      runAsNonRoot: true,
                      runAsUser: 1000,
                      readOnlyRootFilesystem: true,
                      allowPrivilegeEscalation: false,
                    },
                  },
                ],
              },
            },
            {
              apiVersion: 'networking.k8s.io/v1',
              kind: 'NetworkPolicy',
              metadata: { name: 'default-deny', namespace: 'core' },
            },
          ],
        })})
        returning id`;

      const handler = k8sKspmScan({
        enabled: true,
        scratchDir: tmpdir(),
        now: () => new Date('2026-12-19T12:00:00.000Z'),
      });
      const res = (await handler(makeJob(K8S_POSTURE_SCAN, { cloud_account_id: acct!.id }), {
        db: scanner,
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
      })) as Record<string, unknown>;
      expect(res).toMatchObject({
        accounts: 1,
        checks_failed: 0,
        findings_created: 0,
      });
      expect(Number(res.checks_passed)).toBeGreaterThanOrEqual(7);
    });
  });
});

describe('authorized host CIS evaluator (host-cis.ts)', () => {
  it('evaluates sshd hardening, PQC KEX, Docker CIS, firewall, updates, exposed ports, and OS EOL', () => {
    const insecure = evaluateHostCisSnapshot({
      hostname: 'node-1.example.test',
      os_name: 'Ubuntu 20.04',
      os_eol: true,
      sshd: {
        permit_root_login: 'yes',
        password_authentication: true,
        kex_algorithms: ['diffie-hellman-group14-sha1'],
      },
      docker: {
        installed: true,
        rootless: false,
        userns_remap: false,
        socket_mode: '0666',
        icc: true,
        no_new_privileges: false,
        live_restore: false,
      },
      firewall: { enabled: false, default_inbound_policy: 'allow' },
      updates: { unattended_enabled: false, pending_security_updates: 12 },
      listening_ports: [{ address: '0.0.0.0', port: 5432, process: 'postgres' }],
      sysctl: { randomize_va_space: 0, rp_filter: 0 },
    });
    expect(insecure.every((c) => c.status === 'fail')).toBe(true);
    expect(insecure).toHaveLength(10);

    const hardened = evaluateHostCisSnapshot({
      hostname: 'node-2.example.test',
      os_name: 'Debian 12',
      os_eol: false,
      sshd: {
        permit_root_login: 'no',
        password_authentication: false,
        kex_algorithms: ['mlkem768x25519-sha256', 'sntrup761x25519-sha512@openssh.com'],
      },
      docker: {
        installed: true,
        rootless: true,
        socket_mode: '0660',
        icc: false,
        no_new_privileges: true,
        live_restore: true,
      },
      firewall: { enabled: true, default_inbound_policy: 'deny' },
      updates: { unattended_enabled: true, pending_security_updates: 0 },
      listening_ports: [{ address: '127.0.0.1', port: 5432, process: 'postgres' }],
      sysctl: { randomize_va_space: 2, rp_filter: 1 },
    });
    expect(hardened.every((c) => c.status === 'pass')).toBe(true);
  });

  it('persists host CIS posture_checks and findings in Postgres', async () => {
    await withScannerTestDb(async (scanner, owner) => {
      const [acct] = await owner<{ id: string }[]>`
        insert into cloud_accounts (provider, account_key, display_name, scope_config)
        values ('ssh_host', 'vps-prod-1', 'Northwind Ledger Host', ${owner.json({
          snapshot: {
            hostname: 'vps-prod-1.example.test',
            sshd: {
              permit_root_login: 'no',
              password_authentication: false,
              kex_algorithms: ['mlkem768x25519-sha256'],
            },
            firewall: { enabled: false },
          },
        })})
        returning id`;

      const handler = hostCisScan({
        enabled: true,
        allowlist: ['vps-prod-1.example.test'],
        now: () => new Date('2026-12-19T12:00:00.000Z'),
      });
      const res = await handler(makeJob(HOST_CIS_SCAN, { cloud_account_id: acct!.id }), {
        db: scanner,
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
      });
      expect(res).toMatchObject({
        accounts: 1,
        checks_passed: 3,
        checks_failed: 1,
        findings_created: 1,
        findings_closed: 0,
      });

      const checks = await scanner<{ check_id: string; status: string }[]>`
        select check_id, status from posture_checks where cloud_account_id = ${acct!.id} order by check_id`;
      expect(checks).toEqual([
        { check_id: 'host_cis_firewall_enabled', status: 'fail' },
        { check_id: 'host_cis_sshd_password_auth', status: 'pass' },
        { check_id: 'host_cis_sshd_pqc_kex', status: 'pass' },
        { check_id: 'host_cis_sshd_root_login', status: 'pass' },
      ]);
    });
  });
});
