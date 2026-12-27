// Unit and DB-backed tests for Read-Only Cloud CSPM (`posture.cloud`), Kubernetes KSPM
// (`posture.k8s`), and Authorized Host CIS (`posture.host_cis`) posture evaluators.

import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { CLOUD_POSTURE_SCAN, HOST_CIS_SCAN, K8S_POSTURE_SCAN } from '@panoptes/capabilities';
import { untrusted } from '@panoptes/core';
import { withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { cloudCspmScan, cloudResourceSnapshotSchema, evaluateCloudResource } from './cloud-cspm.js';
import { evaluateHostCisSnapshot, hostCisScan, isLoopbackBindAddress } from './host-cis.js';
import { evaluateK8sManifests, k8sKspmScan } from './k8s-kspm.js';

const runExecFile = promisify(execFile);
const GIT_ENV = {
  PATH: process.env.PATH,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_TERMINAL_PROMPT: '0',
  GIT_AUTHOR_NAME: 'fixture',
  GIT_AUTHOR_EMAIL: 'fixture@example.com',
  GIT_COMMITTER_NAME: 'fixture',
  GIT_COMMITTER_EMAIL: 'fixture@example.com',
};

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

  it('evaluates deepened AWS KMS/CloudTrail/RDS, GCP GCS/Cloud SQL, and Azure Key Vault/HTTPS checks', () => {
    const awsRdsInsecure = evaluateCloudResource('aws', {
      resource_kind: 'database_instance',
      resource_uid: 'arn:aws:rds:us-east-1:111122223333:db:ledger-main',
      name: 'ledger-main',
      region: 'us-east-1',
      exposure: 'private',
      posture_attrs: { storageEncrypted: false, publiclyAccessible: true },
    });
    expect(awsRdsInsecure.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_aws_rds_encrypted:fail',
      'cspm_aws_rds_public:fail',
    ]);

    const awsRdsHardened = evaluateCloudResource('aws', {
      resource_kind: 'database_instance',
      resource_uid: 'arn:aws:rds:us-east-1:111122223333:db:ledger-safe',
      name: 'ledger-safe',
      region: 'us-east-1',
      exposure: 'private',
      posture_attrs: { storageEncrypted: true, publiclyAccessible: false },
    });
    expect(awsRdsHardened.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_aws_rds_encrypted:pass',
      'cspm_aws_rds_public:pass',
    ]);

    const awsKmsTrailFail = evaluateCloudResource('aws', {
      resource_kind: 'iam_policy',
      resource_uid: 'arn:aws:kms:us-east-1:111122223333:key/acme-cmk',
      name: 'acme-cmk',
      region: 'us-east-1',
      exposure: 'private',
      posture_attrs: {
        wildcard_admin: false,
        kms_key_rotation_enabled: false,
        isMultiRegionTrail: false,
        logFileValidationEnabled: false,
      },
    });
    expect(awsKmsTrailFail.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_aws_iam_wildcard:pass',
      'cspm_aws_kms_rotation:fail',
      'cspm_aws_cloudtrail_multi_region:fail',
      'cspm_aws_cloudtrail_log_validation:fail',
    ]);

    const awsKmsTrailPass = evaluateCloudResource('aws', {
      resource_kind: 'iam_policy',
      resource_uid: 'arn:aws:kms:us-east-1:111122223333:key/acme-cmk-ok',
      name: 'acme-cmk-ok',
      region: 'us-east-1',
      exposure: 'private',
      posture_attrs: {
        wildcard_admin: false,
        kmsKeyRotationEnabled: true,
        cloudtrail_multi_region: true,
        cloudtrail_log_file_validation: true,
      },
    });
    expect(awsKmsTrailPass.every((c) => c.status === 'pass')).toBe(true);

    const gcpBucketMissingUbla = evaluateCloudResource('gcp', {
      resource_kind: 'storage_bucket',
      resource_uid: 'gs://acme-legacy-acl',
      name: 'acme-legacy-acl',
      exposure: 'private',
      posture_attrs: { all_users: false },
    });
    expect(gcpBucketMissingUbla.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_gcp_gcs_public:pass',
      'cspm_gcp_gcs_uniform_access:fail',
    ]);

    const gcpBucketUniformOk = evaluateCloudResource('gcp', {
      resource_kind: 'storage_bucket',
      resource_uid: 'gs://acme-uniform',
      name: 'acme-uniform',
      exposure: 'private',
      posture_attrs: { all_users: false, uniformBucketLevelAccess: { enabled: true } },
    });
    expect(gcpBucketUniformOk.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_gcp_gcs_public:pass',
      'cspm_gcp_gcs_uniform_access:pass',
    ]);

    const gcpSqlOpen = evaluateCloudResource('gcp', {
      resource_kind: 'database_instance',
      resource_uid: 'projects/acme/instances/ledger-sql',
      name: 'ledger-sql',
      exposure: 'private',
      posture_attrs: {
        ipConfiguration: {
          authorizedNetworks: [{ name: 'any', value: '0.0.0.0/0' }],
        },
      },
    });
    expect(gcpSqlOpen).toMatchObject([
      { checkId: 'cspm_gcp_sql_public_network', status: 'fail', severity: 'critical' },
    ]);

    const gcpSqlPrivate = evaluateCloudResource('gcp', {
      resource_kind: 'database_instance',
      resource_uid: 'projects/acme/instances/ledger-sql-priv',
      name: 'ledger-sql-priv',
      exposure: 'private',
      posture_attrs: { authorizedNetworks: ['10.20.0.0/16'] },
    });
    expect(gcpSqlPrivate).toMatchObject([
      { checkId: 'cspm_gcp_sql_public_network', status: 'pass' },
    ]);

    const azureVaultWeak = evaluateCloudResource('azure', {
      resource_kind: 'iam_policy',
      resource_uid: '/subs/1/resourceGroups/core/providers/Microsoft.KeyVault/vaults/acme-kv',
      name: 'acme-kv',
      exposure: 'private',
      posture_attrs: {
        owner_count: 1,
        resource_type: 'key_vault',
        softDelete: true,
        purgeProtection: false,
      },
    });
    expect(azureVaultWeak.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_azure_rbac_owner_sprawl:pass',
      'cspm_azure_key_vault_protection:fail',
    ]);

    const azureVaultHardened = evaluateCloudResource('azure', {
      resource_kind: 'iam_policy',
      resource_uid: '/subs/1/resourceGroups/core/providers/Microsoft.KeyVault/vaults/acme-kv-ok',
      name: 'acme-kv-ok',
      exposure: 'private',
      posture_attrs: {
        owner_count: 1,
        resource_type: 'key_vault',
        enableSoftDelete: true,
        enablePurgeProtection: true,
      },
    });
    expect(azureVaultHardened.every((c) => c.status === 'pass')).toBe(true);

    const azureStorageHttp = evaluateCloudResource('azure', {
      resource_kind: 'storage_bucket',
      resource_uid: '/subs/1/storageAccounts/acmeplain',
      name: 'acmeplain',
      exposure: 'private',
      posture_attrs: { allow_blob_public_access: false, supportsHttpsTrafficOnly: false },
    });
    expect(azureStorageHttp.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_azure_blob_public:pass',
      'cspm_azure_storage_https_only:fail',
    ]);

    const azureStorageHttps = evaluateCloudResource('azure', {
      resource_kind: 'storage_bucket',
      resource_uid: '/subs/1/storageAccounts/acmetls',
      name: 'acmetls',
      exposure: 'private',
      posture_attrs: { allow_blob_public_access: false, supportsHttpsTrafficOnly: true },
    });
    expect(azureStorageHttps.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_azure_blob_public:pass',
      'cspm_azure_storage_https_only:pass',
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

  it('skips a check whose input nobody collected, for every provider', () => {
    const cases = [
      ['aws', 'storage_bucket', 'cspm_aws_s3_public'],
      ['aws', 'security_group', 'cspm_aws_sg_open_sensitive'],
      ['aws', 'iam_policy', 'cspm_aws_iam_wildcard'],
      ['gcp', 'storage_bucket', 'cspm_gcp_gcs_public'],
      ['gcp', 'database_instance', 'cspm_gcp_sql_public_network'],
      ['gcp', 'vm_instance', 'cspm_gcp_default_sa'],
      ['gcp', 'security_group', 'cspm_gcp_firewall_open'],
      ['azure', 'storage_bucket', 'cspm_azure_blob_public'],
      ['azure', 'security_group', 'cspm_azure_nsg_open'],
      ['azure', 'iam_role', 'cspm_azure_rbac_owner_sprawl'],
    ] as const;
    for (const [provider, resource_kind, checkId] of cases) {
      const evaluate = (posture_attrs: Record<string, unknown>) =>
        evaluateCloudResource(provider, {
          resource_kind,
          resource_uid: 'x',
          name: 'x',
          exposure: 'unknown',
          posture_attrs,
        }).find((check) => check.checkId === checkId);
      expect(evaluate({}), checkId).toMatchObject({
        status: 'skipped',
        description: expect.stringContaining('Not evaluated') as string,
      });
      if (resource_kind === 'security_group') {
        expect(evaluate({ sensitive_port_exposed: false })!.status, checkId).toBe('skipped');
        expect(evaluate({ sensitive_port_exposed: true })!.status, checkId).toBe('fail');
        expect(evaluate({ open_admin_port: true })!.status, checkId).toBe('fail');
        expect(evaluate({ ingress_rules: [] })!.status, checkId).toBe('pass');
      }
    }
  });

  it('keeps a finding open while its check can not be evaluated', () =>
    withScannerTestDb(async (scanner, owner) => {
      const [account] = await owner<{ id: string }[]>`
        insert into cloud_accounts (provider, account_key, display_name)
        values ('gcp', 'acme-prod', 'Acme Prod') returning id`;
      const store = (attrs: Record<string, unknown>) => owner`
        insert into cloud_resources
          (cloud_account_id, provider, resource_kind, resource_uid, name, posture_attrs)
        values (${account!.id}, 'gcp', 'security_group', 'firewalls/ssh', 'ssh',
                ${owner.json(attrs)})
        on conflict (cloud_account_id, resource_kind, resource_uid) do update set
          posture_attrs = excluded.posture_attrs`;
      const scan = () =>
        cloudCspmScan({ enabled: true })(makeJob(CLOUD_POSTURE_SCAN, {}), {
          db: scanner,
          signal: new AbortController().signal,
          heartbeat: () => Promise.resolve(),
        });
      const open = { cidr: '0.0.0.0/0', port: 22 };
      await store({ ingress_rules: [open] });
      expect(await scan()).toMatchObject({ checks_failed: 1, findings_created: 1 });
      await store({});
      expect(await scan()).toMatchObject({
        checks_passed: 0,
        checks_failed: 0,
        findings_closed: 0,
      });
      await store({ ingress_rules: [{ ...open, cidr: '10.0.0.0/8' }] });
      expect(await scan()).toMatchObject({ checks_passed: 1, findings_closed: 1 });
    }));

  it('leaves the listing status and the resources of an account the worker lists alone', () =>
    withScannerTestDb(async (scanner, owner) => {
      const listed = { instances: { status: 'partial', error: 'http_error', items: 1 } };
      const accounts = await owner<{ id: string; account_key: string }[]>`
        insert into cloud_accounts
          (provider, account_key, display_name, last_status, collection_sections, scope_config)
        select 'gcp', key, key, 'partial', sections, '{"resources": []}'::jsonb
        from (values ('listed', ${owner.json(listed)}::jsonb), ('configured', '{}'::jsonb))
          as t(key, sections)
        returning id, account_key`;
      for (const { id, account_key } of accounts) {
        await owner`
          insert into cloud_resources
            (cloud_account_id, provider, resource_kind, resource_uid, name)
          values (${id}, 'gcp', 'vm_instance', 'app-01', ${account_key})`;
      }
      const handler = cloudCspmScan({ enabled: true });
      await handler(makeJob(CLOUD_POSTURE_SCAN, {}), {
        db: scanner,
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
      });
      expect(
        await owner`
          select ca.account_key, ca.last_status, ca.last_scanned_at is not null as scanned,
                 cr.posture_attrs ? 'panoptes_retired' as retired
          from cloud_accounts ca join cloud_resources cr on cr.cloud_account_id = ca.id order by 1`
      ).toEqual([
        { account_key: 'configured', last_status: 'ok', scanned: true, retired: true },
        { account_key: 'listed', last_status: 'partial', scanned: false, retired: false },
      ]);
    }));

  it('supports KMS/CloudTrail/KeyVault/Cloudflare resource kinds, array CIDRs, uppercase ALL, and string ports', () => {
    for (const kind of ['kms_key', 'cloudtrail', 'key_vault', 'cloudflare_zone'] as const) {
      const parsed = cloudResourceSnapshotSchema.safeParse({
        resource_kind: kind,
        resource_uid: `uid-${kind}`,
        name: `res-${kind}`,
        posture_attrs: {},
      });
      expect(parsed.success, kind).toBe(true);
    }

    const kmsFail = evaluateCloudResource('aws', {
      resource_kind: 'kms_key',
      resource_uid: 'arn:aws:kms:us-east-1:111122223333:key/k1',
      name: 'k1',
      exposure: 'private',
      posture_attrs: { kms_key_rotation_enabled: false },
    });
    expect(kmsFail.map((c) => `${c.checkId}:${c.status}`)).toEqual(['cspm_aws_kms_rotation:fail']);

    const trailFail = evaluateCloudResource('aws', {
      resource_kind: 'cloudtrail',
      resource_uid: 'arn:aws:cloudtrail:us-east-1:111122223333:trail/main',
      name: 'main',
      exposure: 'private',
      posture_attrs: { is_multi_region_trail: false, log_file_validation_enabled: false },
    });
    expect(trailFail.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_aws_cloudtrail_multi_region:fail',
      'cspm_aws_cloudtrail_log_validation:fail',
    ]);

    const kvFail = evaluateCloudResource('azure', {
      resource_kind: 'key_vault',
      resource_uid: '/subs/1/vaults/acme-kv',
      name: 'acme-kv',
      exposure: 'private',
      posture_attrs: { softDelete: true, purgeProtection: false },
    });
    expect(kvFail.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_azure_key_vault_protection:fail',
    ]);

    const cfFail = evaluateCloudResource('cloudflare', {
      resource_kind: 'cloudflare_zone',
      resource_uid: 'zone-acme-1',
      name: 'example.com',
      exposure: 'public',
      posture_attrs: { waf_enabled: false, cloudflare_ssl_mode: 'flexible' },
    });
    expect(cfFail.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'cspm_cloudflare_waf_disabled:fail',
      'cspm_cloudflare_tls_posture:fail',
    ]);

    const sgArrayCidrsAndStringPorts = evaluateCloudResource('aws', {
      resource_kind: 'security_group',
      resource_uid: 'sg-array-1',
      name: 'sg-array-1',
      exposure: 'public',
      posture_attrs: {
        ingress_rules: [
          { cidr_blocks: ['10.0.0.0/8', '0.0.0.0/0'], port: '5432' },
          { sourceRanges: ['::/0'], destinationPortRanges: ['6370-6385'] },
          { cidr_blocks: ['0.0.0.0/0'], protocol: 'ALL' },
          { direction: 'egress', cidr_blocks: ['0.0.0.0/0'], port: '3306' },
          { action: 'deny', cidr_blocks: ['0.0.0.0/0'], port: '27017' },
        ],
      },
    });
    expect(sgArrayCidrsAndStringPorts[0]).toMatchObject({
      checkId: 'cspm_aws_sg_open_sensitive',
      status: 'fail',
      severity: 'critical',
      evidence: { exposed_ports: '22,3389,5432,6379' },
    });
  });

  it('retires decommissioned cloud_resources and closes their stale findings cleanly', async () => {
    await withScannerTestDb(async (scanner, owner) => {
      const [acct] = await owner<{ id: string }[]>`
        insert into cloud_accounts (provider, account_key, display_name, environment, scope_config)
        values ('aws', 'aws-retire-1', 'Acme AWS Retire', 'production', '{}'::jsonb)
        returning id`;

      let resources: ReturnType<typeof cloudResourceSnapshotSchema.parse>[] = [
        cloudResourceSnapshotSchema.parse({
          resource_kind: 'kms_key',
          resource_uid: 'arn:aws:kms:us-east-1:111122223333:key/decommissioned',
          name: 'decommissioned-key',
          exposure: 'private',
          posture_attrs: { kms_key_rotation_enabled: false },
        }),
      ];

      const handler = cloudCspmScan({
        enabled: true,
        now: () => new Date('2026-12-19T12:00:00.000Z'),
        collectResources: () => Promise.resolve(resources),
      });
      const ctx = {
        db: scanner,
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
      };

      const first = await handler(makeJob(CLOUD_POSTURE_SCAN, { cloud_account_id: acct!.id }), ctx);
      expect(first).toMatchObject({
        resources: 1,
        checks_failed: 1,
        findings_created: 1,
        findings_closed: 0,
      });

      // Resource is decommissioned in the next snapshot.
      resources = [];
      const second = await handler(
        makeJob(CLOUD_POSTURE_SCAN, { cloud_account_id: acct!.id }),
        ctx
      );
      expect(second).toMatchObject({
        resources: 0,
        checks_failed: 0,
        findings_created: 0,
        findings_closed: 1,
      });

      const [retiredRow] = await scanner<{ retired: boolean }[]>`
        select coalesce((posture_attrs ->> 'panoptes_retired')::boolean, false) as retired
        from cloud_resources where cloud_account_id = ${acct!.id}`;
      expect(retiredRow?.retired).toBe(true);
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
      'kspm_missing_resource_limits',
      'kspm_privilege_escalation',
      'kspm_privileged_container',
      'kspm_run_as_root',
      'kspm_unpinned_image_tag',
      'kspm_wildcard_cluster_role',
      'kspm_writable_rootfs',
    ]);
  });

  it('flags plaintext env secrets without leaking values, unpinned :latest images, and missing CPU/memory limits', () => {
    const syntheticSecret = ['demo', 'plaintext', 'value', '9912'].join('-');
    const insecureManifest = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: billing-api
  namespace: prod
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
      containers:
        - name: api
          image: ghcr.io/acme/billing:latest
          env:
            - name: DB_PASSWORD
              value: "${syntheticSecret}"
            - name: LOG_LEVEL
              value: "info"
          securityContext:
            privileged: false
            runAsNonRoot: true
            runAsUser: 1000
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: prod
`;
    const insecureChecks = evaluateK8sManifests([
      { path: 'deploy/billing.yaml', content: insecureManifest },
    ]);
    const secretCheck = insecureChecks.find((c) => c.checkId === 'kspm_plaintext_secret_env');
    expect(secretCheck).toMatchObject({ status: 'fail', severity: 'high' });
    expect(secretCheck?.evidence.exposed_env_vars).toBe('DB_PASSWORD');
    expect(JSON.stringify(secretCheck)).not.toContain(syntheticSecret);

    const imageCheck = insecureChecks.find((c) => c.checkId === 'kspm_unpinned_image_tag');
    expect(imageCheck).toMatchObject({ status: 'fail', severity: 'high' });
    expect(imageCheck?.evidence.uses_latest).toBe(true);

    const limitsCheck = insecureChecks.find((c) => c.checkId === 'kspm_missing_resource_limits');
    expect(limitsCheck).toMatchObject({ status: 'fail', severity: 'medium' });

    const pinnedDigest = 'a'.repeat(64);
    const hardenedManifest = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: billing-api
  namespace: prod
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
      containers:
        - name: api
          image: ghcr.io/acme/billing:2.1.0@sha256:${pinnedDigest}
          env:
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: billing-db
                  key: password
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
          securityContext:
            privileged: false
            runAsNonRoot: true
            runAsUser: 1000
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: prod
`;
    const hardenedChecks = evaluateK8sManifests([
      { path: 'deploy/billing-hardened.yaml', content: hardenedManifest },
    ]);
    expect(hardenedChecks.every((c) => c.status === 'pass')).toBe(true);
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
                    image: `ghcr.io/acme/worker@sha256:${'b'.repeat(64)}`,
                    resources: {
                      limits: { cpu: '250m', memory: '256Mi' },
                    },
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

  it('rejects 0/0m resource limits, catches apiGroups wildcard and cluster-admin bindings', () => {
    const manifest = `
apiVersion: v1
kind: Pod
metadata:
  name: zero-limits
  namespace: prod
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
  containers:
    - name: app
      image: ghcr.io/acme/app@sha256:${'c'.repeat(64)}
      resources:
        limits:
          cpu: "0m"
          memory: "0"
      securityContext:
        privileged: false
        runAsNonRoot: true
        runAsUser: 1000
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: wildcard-apigroup
rules:
  - apiGroups: ["*"]
    resources: ["pods"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: overly-privileged-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: ci-bot
    namespace: prod
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: scoped-reader-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
subjects:
  - kind: ServiceAccount
    name: viewer
    namespace: prod
`;
    const checks = evaluateK8sManifests([{ path: 'k8s/rbac.yaml', content: manifest }]);
    expect(checks.find((c) => c.checkId === 'kspm_missing_resource_limits')?.status).toBe('fail');
    expect(checks.find((c) => c.checkId === 'kspm_wildcard_cluster_role')?.status).toBe('fail');
    expect(
      checks.find(
        (c) =>
          c.checkId === 'kspm_cluster_admin_binding' &&
          c.resourceName === 'overly-privileged-binding'
      )
    ).toMatchObject({ status: 'fail', severity: 'critical' });
    expect(
      checks.find(
        (c) =>
          c.checkId === 'kspm_cluster_admin_binding' && c.resourceName === 'scoped-reader-binding'
      )
    ).toMatchObject({ status: 'pass' });
  });

  it('scopes repo-mode kspm:* finding closure by branch so scanning staging never closes main findings', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-kspm-branch-'));
    const repoDir = path.join(base, 'repo');
    const scratchDir = path.join(base, 'scratch');
    try {
      await mkdir(scratchDir);
      await runExecFile('git', ['init', '--quiet', '--initial-branch=main', repoDir], {
        env: GIT_ENV,
      });
      await mkdir(path.join(repoDir, 'k8s'), { recursive: true });
      await writeFile(
        path.join(repoDir, 'k8s/role.yaml'),
        `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: legacy-admin
rules:
  - apiGroups: ["*"]
    resources: ["secrets"]
    verbs: ["get"]
`
      );
      await runExecFile('git', ['-C', repoDir, 'add', '--all'], { env: GIT_ENV });
      await runExecFile(
        'git',
        ['-C', repoDir, 'commit', '--quiet', '--no-gpg-sign', '-m', 'main'],
        {
          env: GIT_ENV,
        }
      );
      await runExecFile('git', ['-C', repoDir, 'checkout', '--quiet', '-b', 'staging'], {
        env: GIT_ENV,
      });
      // Fix the ClusterRole on staging only.
      await writeFile(
        path.join(repoDir, 'k8s/role.yaml'),
        `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: legacy-admin
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
`
      );
      await runExecFile('git', ['-C', repoDir, 'add', '--all'], { env: GIT_ENV });
      await runExecFile(
        'git',
        ['-C', repoDir, 'commit', '--quiet', '--no-gpg-sign', '-m', 'fix on staging'],
        { env: GIT_ENV }
      );

      await withScannerTestDb(async (scanner, owner) => {
        await owner`
          insert into repos (name, url, branches, enabled)
          values ('acme/k8s-demo', ${repoDir}, array['main', 'staging'], true)`;
        const handler = k8sKspmScan({
          enabled: true,
          scratchDir,
          now: () => new Date('2026-12-19T12:00:00.000Z'),
        });
        const ctx = {
          db: scanner,
          signal: new AbortController().signal,
          heartbeat: () => Promise.resolve(),
        };

        const mainRes = await handler(
          makeJob(K8S_POSTURE_SCAN, { repo: 'acme/k8s-demo', branch: 'main' }),
          ctx
        );
        expect(mainRes).toMatchObject({ findings_created: 1, findings_closed: 0 });

        // Scanning clean staging MUST NOT close the open finding still present on main.
        const stagingRes = await handler(
          makeJob(K8S_POSTURE_SCAN, { repo: 'acme/k8s-demo', branch: 'staging' }),
          ctx
        );
        expect(stagingRes).toMatchObject({ findings_created: 0, findings_closed: 0 });

        const rows = await scanner<{ status: string; seen_on: Record<string, string> }[]>`
          select status, seen_on from findings where rule_id = 'kspm:wildcard_cluster_role'`;
        expect(rows).toHaveLength(1);
        expect(rows[0]?.status).toBe('open');
        expect(Object.keys(rows[0]?.seen_on ?? {})).toEqual(['main']);
      });
    } finally {
      await rm(base, { recursive: true, force: true });
    }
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

  it('evaluates Linux network sysctl hardening and private-key/backup path permissions', () => {
    const weakHost = evaluateHostCisSnapshot({
      hostname: 'node-3.example.test',
      sysctl: {
        randomize_va_space: 0,
        ip_forward: 1,
        is_router: false,
        accept_redirects: 1,
      },
      sensitive_paths: [
        { path: '/etc/ssl/private/service.key', kind: 'private_key', mode: '0644' },
        { path: '/var/backups/ledger', kind: 'backup_dir', mode: '0755', encrypted: false },
      ],
    });
    expect(weakHost.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'host_cis_os_kernel_hardening:fail',
      'host_cis_sysctl_network_hardening:fail',
      'host_cis_sensitive_file_perms:fail',
    ]);
    expect(weakHost.find((c) => c.checkId === 'host_cis_sensitive_file_perms')?.severity).toBe(
      'critical'
    );

    const hardenedHost = evaluateHostCisSnapshot({
      hostname: 'node-4.example.test',
      sysctl: {
        randomize_va_space: 2,
        ip_forward: 0,
        accept_redirects: 0,
      },
      sensitive_paths: [
        {
          path: '/etc/ssl/private/service.key',
          kind: 'private_key',
          mode: '0600',
          encrypted: true,
        },
        { path: '/var/backups/ledger', kind: 'backup_dir', mode: '0700', encrypted: true },
      ],
    });
    expect(hardenedHost.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'host_cis_os_kernel_hardening:pass',
      'host_cis_sysctl_network_hardening:pass',
      'host_cis_sensitive_file_perms:pass',
    ]);

    const routerHost = evaluateHostCisSnapshot({
      hostname: 'edge-router.example.test',
      sysctl: {
        ip_forward: 1,
        is_router: true,
        accept_redirects: 0,
      },
    });
    expect(routerHost.map((c) => `${c.checkId}:${c.status}`)).toEqual([
      'host_cis_sysctl_network_hardening:pass',
    ]);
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

  it('validates strict octal modes, fails closed on omitted firewall policy, flags non-loopback ports, and enforces static snapshot allowlist', async () => {
    const badOctal = evaluateHostCisSnapshot({
      hostname: 'octal.example.test',
      docker: { installed: true, rootless: true, socket_mode: '608' },
      sensitive_paths: [
        { path: '/var/backups/setgid', kind: 'backup_dir', mode: '2750', encrypted: true },
      ],
      firewall: { enabled: true },
      listening_ports: [
        { address: '[::]', port: 5432 },
        { address: '::ffff:0.0.0.0', port: 6379 },
        { address: '203.0.113.10', port: 3306 },
        { address: '127.0.0.1', port: 27017 },
        { address: '[::1]', port: 9200 },
        { address: '::ffff:127.0.0.1', port: 11211 },
      ],
    });
    expect(badOctal.find((c) => c.checkId === 'host_cis_docker_socket_perms')?.status).toBe('fail');
    expect(badOctal.find((c) => c.checkId === 'host_cis_sensitive_file_perms')?.status).toBe(
      'pass'
    );
    expect(badOctal.find((c) => c.checkId === 'host_cis_firewall_enabled')).toMatchObject({
      status: 'fail',
      evidence: { default_inbound_policy: 'unknown' },
    });
    expect(badOctal.find((c) => c.checkId === 'host_cis_exposed_ports')).toMatchObject({
      status: 'fail',
      evidence: { exposed_ports: '3306,5432,6379' },
    });

    expect(isLoopbackBindAddress('127.0.0.1')).toBe(true);
    expect(isLoopbackBindAddress('[::1]')).toBe(true);
    expect(isLoopbackBindAddress('::ffff:127.0.0.1')).toBe(true);
    expect(isLoopbackBindAddress('[::]')).toBe(false);
    expect(isLoopbackBindAddress('::ffff:0.0.0.0')).toBe(false);
    expect(isLoopbackBindAddress('203.0.113.10')).toBe(false);

    // Static snapshot MUST be skipped when config.allowlist does not permit snapshot.hostname.
    await withScannerTestDb(async (scanner, owner) => {
      const [acct] = await owner<{ id: string }[]>`
        insert into cloud_accounts (provider, account_key, display_name, scope_config)
        values ('ssh_host', 'unapproved-host', 'Unapproved Host', ${owner.json({
          snapshot: {
            hostname: 'unapproved.example.test',
            firewall: { enabled: false },
          },
        })})
        returning id`;

      const handler = hostCisScan({
        enabled: true,
        allowlist: ['approved.example.test'],
        now: () => new Date('2026-12-19T12:00:00.000Z'),
      });
      const res = await handler(makeJob(HOST_CIS_SCAN, { cloud_account_id: acct!.id }), {
        db: scanner,
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
      });
      expect(res).toMatchObject({
        accounts: 1,
        skipped: 1,
        checks_passed: 0,
        checks_failed: 0,
        findings_created: 0,
      });
    });
  });
});
