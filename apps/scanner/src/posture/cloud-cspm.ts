// Agentless Read-Only Cloud CSPM Posture Scanner (`posture.cloud`).
// Evaluates AWS, GCP, Azure, and Cloudflare posture attributes from `cloud_accounts`,
// `cloud_resources`, and optional read-only collector snapshots without ever mutating cloud state.
// Persists `cloud_resources`, appends `posture_checks` (`engine: 'cspm'`), files/closes
// `cloud_posture` findings (`cspm:<provider>:<check>`), and updates `cloud_accounts.last_status`.

import { CLOUD_POSTURE_SCAN, fileFinding } from '@panoptes/capabilities';
import type {
  CloudExposure,
  CloudResourceKind,
  PostureCheckStatus,
  Severity,
} from '@panoptes/core';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import { recordScanEngineRun, safeEngineErrorReason } from '../engine-health.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';

export const SENSITIVE_INGRESS_PORTS = new Set([22, 3389, 5432, 3306, 6379, 27017, 9200, 1433]);
const PUBLIC_CIDRS = new Set(['0.0.0.0/0', '::/0', '*', 'internet', 'any']);

export const EXTENDED_CLOUD_RESOURCE_KINDS = [
  'kms_key',
  'cloudtrail',
  'key_vault',
  'cloudflare_zone',
] as const;
export type ExtendedCloudResourceKind = (typeof EXTENDED_CLOUD_RESOURCE_KINDS)[number];
export type CspmResourceKind = CloudResourceKind | ExtendedCloudResourceKind;

const EXTENDED_KIND_SET: ReadonlySet<string> = new Set(EXTENDED_CLOUD_RESOURCE_KINDS);

function toDbResourceKind(kind: CspmResourceKind): CloudResourceKind {
  switch (kind) {
    case 'kms_key':
    case 'cloudtrail':
    case 'key_vault':
      return 'iam_policy';
    case 'cloudflare_zone':
      return 'security_group';
    default:
      return kind;
  }
}

function resolveLogicalResourceKind(
  dbKind: CloudResourceKind,
  attrs: Record<string, unknown>
): CspmResourceKind {
  const hint = attrs.panoptes_logical_kind;
  if (typeof hint === 'string' && EXTENDED_KIND_SET.has(hint)) {
    return hint as ExtendedCloudResourceKind;
  }
  return dbKind;
}

export const cloudResourceSnapshotSchema = z.object({
  resource_kind: z.enum([
    'vm_instance',
    'storage_bucket',
    'iam_role',
    'iam_user',
    'iam_policy',
    'security_group',
    'database_instance',
    'kms_key',
    'cloudtrail',
    'key_vault',
    'cloudflare_zone',
  ]),
  resource_uid: z.string().min(1).max(400),
  name: z.string().min(1).max(300),
  region: z.string().min(1).max(80).nullable().optional(),
  exposure: z.enum(['public', 'authenticated', 'private', 'unknown']).default('unknown'),
  crown_jewel: z.boolean().default(false),
  tags: z.record(z.string(), z.unknown()).default({}),
  posture_attrs: z.record(z.string(), z.unknown()).default({}),
});
export type CloudResourceSnapshot = z.output<typeof cloudResourceSnapshotSchema>;

export interface CspmCheckOutcome {
  checkId: string;
  ruleId: string;
  title: string;
  severity: Severity;
  status: PostureCheckStatus;
  description: string;
  remediation: string;
  evidence: Record<string, string | number | boolean | null>;
}

interface IngressRule {
  cidrs: string[];
  portRanges: [number, number][];
  protocol?: string;
}

function parseSinglePort(raw: unknown): number | undefined {
  if (typeof raw === 'number' && Number.isInteger(raw) && raw >= 0 && raw <= 65535) return raw;
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (/^\d{1,5}$/.test(trimmed)) {
      const n = Number.parseInt(trimmed, 10);
      if (n >= 0 && n <= 65535) return n;
    }
  }
  return undefined;
}

function parsePortSpec(raw: unknown, out: [number, number][]): void {
  if (Array.isArray(raw)) {
    for (const entry of raw) parsePortSpec(entry, out);
    return;
  }
  const single = parseSinglePort(raw);
  if (single !== undefined) {
    out.push([single, single]);
    return;
  }
  if (typeof raw !== 'string') return;
  const trimmed = raw.trim().toLowerCase();
  if (trimmed === '*' || trimmed === 'all' || trimmed === 'any' || trimmed === '-1') {
    out.push([1, 65535]);
    return;
  }
  const range = /^(\d{1,5})\s*-\s*(\d{1,5})$/.exec(trimmed);
  if (range !== null) {
    const lo = Number.parseInt(range[1]!, 10);
    const hi = Number.parseInt(range[2]!, 10);
    if (lo >= 0 && hi <= 65535 && lo <= hi) out.push([lo, hi]);
  }
}

function collectCidrs(raw: unknown, out: string[]): void {
  if (typeof raw === 'string') {
    const trimmed = raw.trim().toLowerCase();
    if (trimmed !== '') out.push(trimmed);
    return;
  }
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (typeof item === 'string') {
        const trimmed = item.trim().toLowerCase();
        if (trimmed !== '') out.push(trimmed);
      } else if (typeof item === 'object' && item !== null) {
        const rec = item as Record<string, unknown>;
        collectCidrs(rec.cidr ?? rec.cidrIp ?? rec.CidrIp ?? rec.CidrIpv6 ?? rec.value, out);
      }
    }
  }
}

function readIngressRules(raw: unknown): IngressRule[] {
  if (!Array.isArray(raw)) return [];
  const rules: IngressRule[] = [];
  for (const item of raw) {
    if (typeof item !== 'object' || item === null) continue;
    const obj = item as Record<string, unknown>;
    const direction = typeof obj.direction === 'string' ? obj.direction.trim().toLowerCase() : '';
    if (direction === 'egress' || direction === 'outbound') continue;
    const access =
      typeof obj.access === 'string'
        ? obj.access.trim().toLowerCase()
        : typeof obj.action === 'string'
          ? obj.action.trim().toLowerCase()
          : '';
    if (access === 'deny' || access === 'drop' || access === 'block') continue;

    const cidrs: string[] = [];
    for (const key of [
      'cidr',
      'cidrs',
      'cidr_block',
      'cidr_blocks',
      'ipv6_cidr_blocks',
      'cidrIp',
      'CidrIp',
      'CidrIpv6',
      'source',
      'sources',
      'source_range',
      'source_ranges',
      'sourceRanges',
      'sourceAddressPrefix',
      'sourceAddressPrefixes',
      'source_address_prefix',
      'source_address_prefixes',
    ]) {
      if (obj[key] !== undefined) collectCidrs(obj[key], cidrs);
    }

    const portRanges: [number, number][] = [];
    for (const key of [
      'port',
      'ports',
      'destinationPortRange',
      'destinationPortRanges',
      'destination_port_range',
      'destination_port_ranges',
    ]) {
      if (obj[key] !== undefined) parsePortSpec(obj[key], portRanges);
    }
    const fromPort = parseSinglePort(obj.from_port ?? obj.fromPort);
    const toPort = parseSinglePort(obj.to_port ?? obj.toPort);
    if (fromPort !== undefined && toPort !== undefined && fromPort <= toPort) {
      portRanges.push([fromPort, toPort]);
    }
    const protocol =
      typeof obj.protocol === 'string'
        ? obj.protocol.trim().toLowerCase()
        : typeof obj.protocol === 'number'
          ? String(obj.protocol)
          : undefined;
    rules.push({
      cidrs,
      portRanges,
      ...(protocol === undefined ? {} : { protocol }),
    });
  }
  return rules;
}

/** A check whose input was never collected did not run, so it neither passes nor fails. */
const verdict = (bad: boolean, known: boolean): PostureCheckStatus =>
  bad ? 'fail' : known ? 'pass' : 'skipped';
const NOT_READ = 'Not evaluated: what this check needs was not collected for the resource.';

interface OpenPorts {
  readonly exposed: number[];
  readonly status: PostureCheckStatus;
}

function openSensitivePorts(attrs: Record<string, unknown>): OpenPorts {
  const raw = attrs.ingress_rules ?? attrs.rules ?? attrs.firewall_rules;
  const exposed = sensitivePortsIn(readIngressRules(raw));
  // Some collectors store only their own conclusion. Theirs can prove a port open, not all closed.
  const reported = attrs.sensitive_port_exposed === true || attrs.open_admin_port === true;
  return { exposed, status: verdict(exposed.length > 0 || reported, Array.isArray(raw)) };
}

function sensitivePortsIn(rules: readonly IngressRule[]): number[] {
  const exposed = new Set<number>();
  for (const rule of rules) {
    if (!rule.cidrs.some((cidr) => PUBLIC_CIDRS.has(cidr))) continue;
    for (const [lo, hi] of rule.portRanges) {
      for (const sensitive of SENSITIVE_INGRESS_PORTS) {
        if (sensitive >= lo && sensitive <= hi) exposed.add(sensitive);
      }
    }
    if (
      rule.protocol === '-1' ||
      rule.protocol === '*' ||
      rule.protocol === 'all' ||
      rule.protocol === 'any'
    ) {
      exposed.add(22);
      exposed.add(3389);
    }
  }
  return [...exposed].sort((a, b) => a - b);
}

function readBoolAttr(attrs: Record<string, unknown>, ...keys: string[]): boolean | undefined {
  for (const key of keys) {
    if (typeof attrs[key] === 'boolean') return attrs[key];
  }
  return undefined;
}

function readUniformBucketAccess(attrs: Record<string, unknown>): boolean | undefined {
  const direct = readBoolAttr(attrs, 'uniform_bucket_level_access', 'uniformBucketLevelAccess');
  if (direct !== undefined) return direct;
  const ubla = attrs.uniformBucketLevelAccess ?? attrs.uniform_bucket_level_access;
  if (typeof ubla === 'object' && ubla !== null && !Array.isArray(ubla)) {
    const enabled = (ubla as Record<string, unknown>).enabled;
    if (typeof enabled === 'boolean') return enabled;
  }
  const iamConfig = attrs.iamConfiguration ?? attrs.iam_configuration;
  if (typeof iamConfig === 'object' && iamConfig !== null && !Array.isArray(iamConfig)) {
    const nested = (iamConfig as Record<string, unknown>).uniformBucketLevelAccess;
    if (typeof nested === 'boolean') return nested;
    if (typeof nested === 'object' && nested !== null && !Array.isArray(nested)) {
      const enabled = (nested as Record<string, unknown>).enabled;
      if (typeof enabled === 'boolean') return enabled;
    }
  }
  return undefined;
}

function readAuthorizedNetworkCidrs(attrs: Record<string, unknown>): string[] {
  const ipConfig =
    typeof attrs.ipConfiguration === 'object' && attrs.ipConfiguration !== null
      ? (attrs.ipConfiguration as Record<string, unknown>)
      : typeof attrs.ip_configuration === 'object' && attrs.ip_configuration !== null
        ? (attrs.ip_configuration as Record<string, unknown>)
        : undefined;
  const raw =
    attrs.authorized_networks ??
    attrs.authorizedNetworks ??
    ipConfig?.authorized_networks ??
    ipConfig?.authorizedNetworks;
  if (!Array.isArray(raw)) return [];
  const cidrs: string[] = [];
  for (const entry of raw) {
    if (typeof entry === 'string') {
      cidrs.push(entry.trim().toLowerCase());
    } else if (typeof entry === 'object' && entry !== null) {
      const obj = entry as Record<string, unknown>;
      const val =
        typeof obj.value === 'string'
          ? obj.value
          : typeof obj.cidr === 'string'
            ? obj.cidr
            : typeof obj.network === 'string'
              ? obj.network
              : undefined;
      if (val !== undefined) cidrs.push(val.trim().toLowerCase());
    }
  }
  return cidrs;
}

/** Deterministically evaluates one cloud resource's posture attributes into pass/fail checks. */
export function evaluateCloudResource(
  provider: 'aws' | 'gcp' | 'azure' | 'cloudflare',
  resource: {
    resource_kind: CspmResourceKind;
    resource_uid: string;
    name: string;
    region?: string | null;
    exposure: CloudExposure;
    tags?: Record<string, unknown>;
    posture_attrs: Record<string, unknown>;
  }
): CspmCheckOutcome[] {
  const attrs = resource.posture_attrs;
  const outcomes: CspmCheckOutcome[] = [];
  const baseEvidence = {
    provider,
    resource_kind: resource.resource_kind,
    resource_uid: cutText(resource.resource_uid, 200),
    region: resource.region ?? null,
  };

  // ---- AWS Checks ----
  if (provider === 'aws') {
    if (resource.resource_kind === 'vm_instance') {
      const imdsv2 = attrs.imdsv2_required === true || attrs.http_tokens === 'required';
      outcomes.push({
        checkId: 'cspm_aws_ec2_imdsv2',
        ruleId: 'cspm:aws:ec2_imdsv2',
        title: `EC2 instance ${resource.name} requires IMDSv2`,
        severity: 'high',
        status: imdsv2 ? 'pass' : 'fail',
        description: imdsv2
          ? 'EC2 instance metadata enforces IMDSv2 session tokens.'
          : `EC2 instance ${resource.name} allows IMDSv1 (http_tokens != required), increasing SSRF credential-theft impact.`,
        remediation:
          'Set MetadataOptions.HttpTokens = required and HttpPutResponseHopLimit = 1 on the EC2 instance.',
        evidence: { ...baseEvidence, imdsv2_required: imdsv2 },
      });

      if (typeof attrs.encrypted === 'boolean') {
        outcomes.push({
          checkId: 'cspm_aws_ebs_encrypted',
          ruleId: 'cspm:aws:ebs_encrypted',
          title: `EC2 volumes on ${resource.name} encrypted at rest`,
          severity: 'high',
          status: attrs.encrypted ? 'pass' : 'fail',
          description: attrs.encrypted
            ? 'Attached EBS volumes are encrypted at rest.'
            : `EC2 instance ${resource.name} has unencrypted EBS storage volumes.`,
          remediation: 'Enable EBS default encryption per region and migrate unencrypted volumes.',
          evidence: { ...baseEvidence, encrypted: attrs.encrypted },
        });
      }
    }

    if (resource.resource_kind === 'storage_bucket') {
      const isPublic =
        resource.exposure === 'public' ||
        attrs.public_access_blocked === false ||
        attrs.public_acl === true;
      const status = verdict(
        isPublic,
        resource.exposure === 'private' || attrs.public_access_blocked === true
      );
      outcomes.push({
        checkId: 'cspm_aws_s3_public',
        ruleId: 'cspm:aws:s3_public',
        title: `S3 bucket ${resource.name} blocks public access`,
        severity: 'critical',
        status,
        description: isPublic
          ? `S3 bucket ${resource.name} is publicly accessible or lacks Block Public Access.`
          : status === 'pass'
            ? 'S3 bucket blocks public ACLs and policies.'
            : NOT_READ,
        remediation:
          'Enable all four S3 Block Public Access settings and remove public bucket policies/ACLs.',
        evidence: { ...baseEvidence, exposure: resource.exposure, public: isPublic },
      });

      if (typeof attrs.encrypted === 'boolean') {
        outcomes.push({
          checkId: 'cspm_aws_s3_encrypted',
          ruleId: 'cspm:aws:s3_encrypted',
          title: `S3 bucket ${resource.name} default encryption enabled`,
          severity: 'medium',
          status: attrs.encrypted ? 'pass' : 'fail',
          description: attrs.encrypted
            ? 'S3 bucket enforces server-side encryption.'
            : `S3 bucket ${resource.name} does not enforce default encryption.`,
          remediation: 'Configure SSE-KMS or SSE-S3 default bucket encryption.',
          evidence: { ...baseEvidence, encrypted: attrs.encrypted },
        });
      }
    }

    if (resource.resource_kind === 'security_group') {
      const { exposed, status } = openSensitivePorts(attrs);
      const ports = exposed.length > 0 ? exposed.join(', ') : 'not listed';
      outcomes.push({
        checkId: 'cspm_aws_sg_open_sensitive',
        ruleId: 'cspm:aws:sg_open_sensitive',
        title: `Security Group ${resource.name} restricts sensitive admin/DB ports`,
        severity: exposed.includes(22) || exposed.includes(3389) ? 'critical' : 'high',
        status,
        description:
          status === 'pass'
            ? 'Security Group does not expose SSH, RDP, or database ports to 0.0.0.0/0 or ::/0.'
            : status === 'skipped'
              ? NOT_READ
              : `Security Group ${resource.name} exposes sensitive ports (${ports}) to the public internet.`,
        remediation:
          'Restrict ingress CIDRs to private VPN/bastion ranges and use SSM Session Manager instead of public SSH/RDP.',
        evidence: { ...baseEvidence, exposed_ports: exposed.join(',') },
      });
    }

    if (resource.resource_kind === 'database_instance') {
      const rdsEncrypted = readBoolAttr(
        attrs,
        'encrypted',
        'storage_encrypted',
        'storageEncrypted'
      );
      if (rdsEncrypted !== undefined) {
        outcomes.push({
          checkId: 'cspm_aws_rds_encrypted',
          ruleId: 'cspm:aws:rds_encrypted',
          title: `RDS database ${resource.name} encrypted at rest (CIS AWS 2.3.1)`,
          severity: 'high',
          status: rdsEncrypted ? 'pass' : 'fail',
          description: rdsEncrypted
            ? 'RDS instance storage is encrypted at rest.'
            : `RDS database ${resource.name} is not encrypted at rest (CIS AWS 2.3.1).`,
          remediation:
            'Snapshot, copy with KMS encryption enabled, and cut over to the encrypted RDS instance.',
          evidence: { ...baseEvidence, encrypted: rdsEncrypted },
        });
      }

      const publiclyAccessibleAttr = readBoolAttr(
        attrs,
        'publicly_accessible',
        'publiclyAccessible'
      );
      if (publiclyAccessibleAttr !== undefined || resource.exposure === 'public') {
        const isPublic = resource.exposure === 'public' || publiclyAccessibleAttr === true;
        outcomes.push({
          checkId: 'cspm_aws_rds_public',
          ruleId: 'cspm:aws:rds_public',
          title: `RDS database ${resource.name} disables public accessibility (CIS AWS 2.3.2)`,
          severity: 'critical',
          status: isPublic ? 'fail' : 'pass',
          description: isPublic
            ? `RDS database ${resource.name} is publicly accessible (publiclyAccessible=true, CIS AWS 2.3.2).`
            : 'RDS database disables public internet accessibility.',
          remediation:
            'Set PubliclyAccessible = false, place the DB subnet group in private subnets, and restrict security-group ingress.',
          evidence: { ...baseEvidence, publicly_accessible: isPublic },
        });
      }
    }

    if (resource.resource_kind === 'iam_policy' || resource.resource_kind === 'iam_role') {
      const wildcard = attrs.wildcard_admin === true || attrs.allows_star_action === true;
      const status = verdict(
        wildcard,
        readBoolAttr(attrs, 'wildcard_admin', 'allows_star_action') !== undefined
      );
      outcomes.push({
        checkId: 'cspm_aws_iam_wildcard',
        ruleId: 'cspm:aws:iam_wildcard',
        title: `IAM principal/policy ${resource.name} avoids Action:* Resource:*`,
        severity: 'critical',
        status,
        description: wildcard
          ? `IAM entity ${resource.name} grants wildcard administrative privileges (*:*).`
          : status === 'pass'
            ? 'IAM entity avoids unrestricted wildcard privileges.'
            : NOT_READ,
        remediation: 'Scope IAM policies to explicit least-privilege actions and resource ARNs.',
        evidence: { ...baseEvidence, wildcard_admin: wildcard },
      });
    }

    if (resource.resource_kind === 'iam_user') {
      const isRoot = attrs.is_root === true || resource.name.toLowerCase() === 'root';
      const mfaEnabled = attrs.mfa_enabled === true;
      outcomes.push({
        checkId: isRoot ? 'cspm_aws_root_mfa' : 'cspm_aws_iam_mfa',
        ruleId: isRoot ? 'cspm:aws:root_mfa' : 'cspm:aws:iam_mfa',
        title: `IAM ${isRoot ? 'root ' : ''}account ${resource.name} has MFA enabled`,
        severity: isRoot ? 'critical' : 'high',
        status: mfaEnabled ? 'pass' : 'fail',
        description: mfaEnabled
          ? 'MFA is enabled for this IAM user.'
          : `IAM user ${resource.name} lacks multi-factor authentication.`,
        remediation:
          'Require hardware FIDO2/WebAuthn or TOTP MFA on every console and root account.',
        evidence: { ...baseEvidence, is_root: isRoot, mfa_enabled: mfaEnabled },
      });

      const keyAge =
        typeof attrs.access_key_age_days === 'number' ? attrs.access_key_age_days : null;
      if (keyAge !== null) {
        const stale = keyAge > 90;
        outcomes.push({
          checkId: 'cspm_aws_iam_stale_key',
          ruleId: 'cspm:aws:iam_stale_key',
          title: `IAM access keys for ${resource.name} rotated within 90 days`,
          severity: 'medium',
          status: stale ? 'fail' : 'pass',
          description: stale
            ? `IAM user ${resource.name} has an active access key aged ${keyAge} days (> 90 days).`
            : 'IAM access keys are within the 90-day rotation policy.',
          remediation:
            'Rotate or deactivate stale long-lived IAM access keys and prefer short-lived OIDC/STS roles.',
          evidence: { ...baseEvidence, access_key_age_days: keyAge },
        });
      }
    }

    const kmsRotation = readBoolAttr(
      attrs,
      'kms_key_rotation_enabled',
      'key_rotation_enabled',
      'kmsKeyRotationEnabled'
    );
    if (kmsRotation !== undefined || resource.resource_kind === 'kms_key') {
      const rotationEnabled = kmsRotation === true;
      outcomes.push({
        checkId: 'cspm_aws_kms_rotation',
        ruleId: 'cspm:aws:kms_rotation',
        title: `AWS KMS key ${resource.name} enables automatic annual rotation (CIS AWS 3.6)`,
        severity: 'medium',
        status: rotationEnabled ? 'pass' : 'fail',
        description: rotationEnabled
          ? 'Customer-managed AWS KMS key enables automatic annual key rotation.'
          : `AWS KMS key ${resource.name} has automatic key rotation disabled (CIS AWS 3.6).`,
        remediation:
          'Enable automatic key rotation (EnableKeyRotation) on customer-managed symmetric KMS keys.',
        evidence: { ...baseEvidence, kms_key_rotation_enabled: rotationEnabled },
      });
    }

    const trailMultiRegion = readBoolAttr(
      attrs,
      'cloudtrail_multi_region',
      'is_multi_region_trail',
      'isMultiRegionTrail'
    );
    const trailEnabled = readBoolAttr(attrs, 'cloudtrail_enabled', 'is_logging', 'isLogging');
    if (
      trailMultiRegion !== undefined ||
      trailEnabled === false ||
      resource.resource_kind === 'cloudtrail'
    ) {
      const pass = trailMultiRegion === true && trailEnabled !== false;
      outcomes.push({
        checkId: 'cspm_aws_cloudtrail_multi_region',
        ruleId: 'cspm:aws:cloudtrail_multi_region',
        title: `AWS CloudTrail ${resource.name} enables multi-region logging (CIS AWS 3.1)`,
        severity: 'high',
        status: pass ? 'pass' : 'fail',
        description: pass
          ? 'CloudTrail is active and configured as a multi-region trail.'
          : `CloudTrail ${resource.name} is not logging across all AWS regions (CIS AWS 3.1).`,
        remediation:
          'Enable IsMultiRegionTrail = true and StartLogging on an organization or account CloudTrail.',
        evidence: {
          ...baseEvidence,
          cloudtrail_multi_region: trailMultiRegion ?? false,
          cloudtrail_enabled: trailEnabled ?? true,
        },
      });
    }

    const trailLogValidation = readBoolAttr(
      attrs,
      'cloudtrail_log_file_validation',
      'log_file_validation_enabled',
      'logFileValidationEnabled'
    );
    if (trailLogValidation !== undefined || resource.resource_kind === 'cloudtrail') {
      const validationEnabled = trailLogValidation === true;
      outcomes.push({
        checkId: 'cspm_aws_cloudtrail_log_validation',
        ruleId: 'cspm:aws:cloudtrail_log_validation',
        title: `AWS CloudTrail ${resource.name} enables log file validation (CIS AWS 3.2)`,
        severity: 'high',
        status: validationEnabled ? 'pass' : 'fail',
        description: validationEnabled
          ? 'CloudTrail digest log file integrity validation is enabled.'
          : `CloudTrail ${resource.name} disables log file validation, weakening tamper detection (CIS AWS 3.2).`,
        remediation: 'Set EnableLogFileValidation = true on the CloudTrail trail.',
        evidence: { ...baseEvidence, log_file_validation_enabled: validationEnabled },
      });
    }
  }

  // ---- GCP Checks ----
  if (provider === 'gcp') {
    if (resource.resource_kind === 'storage_bucket') {
      const isPublic =
        resource.exposure === 'public' ||
        attrs.all_users === true ||
        attrs.all_authenticated_users === true;
      const status = verdict(
        isPublic,
        resource.exposure === 'private' || attrs.all_users === false
      );
      outcomes.push({
        checkId: 'cspm_gcp_gcs_public',
        ruleId: 'cspm:gcp:gcs_public',
        title: `GCS bucket ${resource.name} denies allUsers/allAuthenticatedUsers`,
        severity: 'critical',
        status,
        description: isPublic
          ? `GCS bucket ${resource.name} permits anonymous or allAuthenticatedUsers access.`
          : status === 'pass'
            ? 'GCS bucket enforces private uniform access.'
            : NOT_READ,
        remediation: 'Enable Public Access Prevention (enforced) and Uniform Bucket-Level Access.',
        evidence: { ...baseEvidence, public: isPublic },
      });

      const uniformAccess = readUniformBucketAccess(attrs);
      const uniformEnabled = uniformAccess === true;
      outcomes.push({
        checkId: 'cspm_gcp_gcs_uniform_access',
        ruleId: 'cspm:gcp:gcs_uniform_access',
        title: `GCS bucket ${resource.name} enforces Uniform Bucket-Level Access (CIS GCP 5.2)`,
        severity: 'medium',
        status: uniformEnabled ? 'pass' : 'fail',
        description: uniformEnabled
          ? 'GCS bucket enforces Uniform Bucket-Level Access and disables legacy object ACLs.'
          : `GCS bucket ${resource.name} is missing Uniform Bucket-Level Access enforcement (CIS GCP 5.2).`,
        remediation:
          'Set iamConfiguration.uniformBucketLevelAccess.enabled = true on the GCS bucket.',
        evidence: { ...baseEvidence, uniform_bucket_level_access: uniformEnabled },
      });
    }
    if (resource.resource_kind === 'database_instance') {
      const authorizedCidrs = readAuthorizedNetworkCidrs(attrs);
      const openCidrs = authorizedCidrs.filter((cidr) => PUBLIC_CIDRS.has(cidr));
      const publicSql =
        resource.exposure === 'public' || attrs.public_ip_open === true || openCidrs.length > 0;
      const status = verdict(
        publicSql,
        resource.exposure !== 'unknown' ||
          attrs.public_ip_open === false ||
          authorizedCidrs.length > 0
      );
      outcomes.push({
        checkId: 'cspm_gcp_sql_public_network',
        ruleId: 'cspm:gcp:sql_public_network',
        title: `Cloud SQL instance ${resource.name} blocks 0.0.0.0/0 authorized networks (CIS GCP 6.5)`,
        severity: 'critical',
        status,
        description: publicSql
          ? `Cloud SQL instance ${resource.name} permits public internet access (${openCidrs.join(', ') || 'public exposure'}, CIS GCP 6.5).`
          : status === 'pass'
            ? 'Cloud SQL instance does not authorize 0.0.0.0/0 or ::/0 networks.'
            : NOT_READ,
        remediation:
          'Remove 0.0.0.0/0 and ::/0 from Cloud SQL authorizedNetworks and connect over Private Service Connect or Cloud SQL Auth Proxy.',
        evidence: {
          ...baseEvidence,
          public_authorized_networks: openCidrs.join(','),
          public_sql: publicSql,
        },
      });
    }
    if (resource.resource_kind === 'vm_instance') {
      const defaultSa =
        attrs.uses_default_service_account === true && attrs.full_cloud_platform_scope !== false;
      const status = verdict(
        defaultSa,
        typeof attrs.uses_default_service_account === 'boolean' ||
          attrs.full_cloud_platform_scope === false
      );
      outcomes.push({
        checkId: 'cspm_gcp_default_sa',
        ruleId: 'cspm:gcp:default_sa',
        title: `Compute VM ${resource.name} avoids default service account with broad scopes`,
        severity: 'high',
        status,
        description: defaultSa
          ? `GCE VM ${resource.name} uses the default Compute Engine service account with broad API scopes.`
          : status === 'pass'
            ? 'GCE VM uses a dedicated least-privilege service account.'
            : NOT_READ,
        remediation: 'Attach a dedicated IAM service account with minimal required roles.',
        evidence: { ...baseEvidence, uses_default_service_account: defaultSa },
      });
    }
    if (resource.resource_kind === 'security_group') {
      const { exposed, status } = openSensitivePorts(attrs);
      const ports = exposed.length > 0 ? exposed.join(', ') : 'not listed';
      outcomes.push({
        checkId: 'cspm_gcp_firewall_open',
        ruleId: 'cspm:gcp:firewall_open',
        title: `VPC firewall ${resource.name} blocks 0.0.0.0/0 on sensitive ports`,
        severity: 'critical',
        status,
        description:
          status === 'pass'
            ? 'GCP VPC firewall rule does not expose admin/database ports globally.'
            : status === 'skipped'
              ? NOT_READ
              : `GCP VPC firewall ${resource.name} exposes ports (${ports}) to 0.0.0.0/0.`,
        remediation: 'Use Identity-Aware Proxy (IAP) TCP forwarding and restrict source ranges.',
        evidence: { ...baseEvidence, exposed_ports: exposed.join(',') },
      });
    }
  }

  // ---- Azure Checks ----
  if (provider === 'azure') {
    if (resource.resource_kind === 'storage_bucket') {
      const isPublic = resource.exposure === 'public' || attrs.allow_blob_public_access === true;
      const status = verdict(
        isPublic,
        resource.exposure === 'private' || attrs.allow_blob_public_access === false
      );
      outcomes.push({
        checkId: 'cspm_azure_blob_public',
        ruleId: 'cspm:azure:blob_public',
        title: `Azure storage container ${resource.name} disables public blob access`,
        severity: 'critical',
        status,
        description: isPublic
          ? `Azure storage account/container ${resource.name} allows anonymous public blob access.`
          : status === 'pass'
            ? 'Azure storage disables anonymous blob access.'
            : NOT_READ,
        remediation: 'Set allowBlobPublicAccess = false on the Azure Storage account.',
        evidence: { ...baseEvidence, public: isPublic },
      });

      const httpsOnly = readBoolAttr(
        attrs,
        'supports_https_traffic_only',
        'supportsHttpsTrafficOnly',
        'https_only'
      );
      if (httpsOnly !== undefined) {
        outcomes.push({
          checkId: 'cspm_azure_storage_https_only',
          ruleId: 'cspm:azure:storage_https_only',
          title: `Azure storage account ${resource.name} requires HTTPS traffic only (CIS Azure 3.1)`,
          severity: 'high',
          status: httpsOnly ? 'pass' : 'fail',
          description: httpsOnly
            ? 'Azure Storage account enforces encrypted HTTPS-only transport.'
            : `Azure Storage account ${resource.name} permits unencrypted HTTP requests (supportsHttpsTrafficOnly=false).`,
          remediation:
            'Set supportsHttpsTrafficOnly = true (Secure transfer required) on the Azure Storage account.',
          evidence: { ...baseEvidence, supports_https_traffic_only: httpsOnly },
        });
      }
    }
    if (resource.resource_kind === 'security_group') {
      const { exposed, status } = openSensitivePorts(attrs);
      const ports = exposed.length > 0 ? exposed.join(', ') : 'not listed';
      outcomes.push({
        checkId: 'cspm_azure_nsg_open',
        ruleId: 'cspm:azure:nsg_open',
        title: `Azure NSG ${resource.name} blocks public SSH/RDP/DB ingress`,
        severity: 'critical',
        status,
        description:
          status === 'pass'
            ? 'Azure NSG restricts sensitive ingress ports.'
            : status === 'skipped'
              ? NOT_READ
              : `Azure NSG ${resource.name} exposes ports (${ports}) to the internet.`,
        remediation:
          'Restrict NSG source address prefixes and adopt Azure Bastion / JIT VM access.',
        evidence: { ...baseEvidence, exposed_ports: exposed.join(',') },
      });
    }
    if (resource.resource_kind === 'iam_role' || resource.resource_kind === 'iam_policy') {
      const ownerCount = typeof attrs.owner_count === 'number' ? attrs.owner_count : null;
      const sprawl = attrs.rbac_owner_sprawl === true || (ownerCount ?? 0) > 3;
      const status = verdict(sprawl, ownerCount !== null || attrs.rbac_owner_sprawl === false);
      outcomes.push({
        checkId: 'cspm_azure_rbac_owner_sprawl',
        ruleId: 'cspm:azure:rbac_owner_sprawl',
        title: `Azure subscription RBAC limits Owner assignments (${resource.name})`,
        severity: 'high',
        status,
        description: sprawl
          ? `Azure RBAC scope ${resource.name} has excessive permanent Owner assignments (${ownerCount ?? 'not counted'}).`
          : status === 'pass'
            ? 'Azure RBAC Owner assignments are bounded.'
            : NOT_READ,
        remediation:
          'Keep permanent subscription Owners <= 3 and enforce PIM just-in-time elevation.',
        evidence: { ...baseEvidence, owner_count: ownerCount },
      });
    }

    const purgeProtection = readBoolAttr(
      attrs,
      'purge_protection_enabled',
      'purgeProtection',
      'enablePurgeProtection',
      'enable_purge_protection'
    );
    const softDelete = readBoolAttr(
      attrs,
      'soft_delete_enabled',
      'softDelete',
      'enableSoftDelete',
      'enable_soft_delete'
    );
    const isKeyVault =
      resource.resource_kind === 'key_vault' ||
      attrs.resource_type === 'key_vault' ||
      attrs.azure_service === 'key_vault' ||
      attrs.key_vault === true ||
      purgeProtection !== undefined ||
      softDelete !== undefined;
    if (isKeyVault) {
      const purgeOk = purgeProtection === true;
      const softDeleteOk = softDelete === true;
      const pass = purgeOk && softDeleteOk;
      outcomes.push({
        checkId: 'cspm_azure_key_vault_protection',
        ruleId: 'cspm:azure:key_vault_protection',
        title: `Azure Key Vault ${resource.name} enables soft-delete and purge protection (CIS Azure 8.4)`,
        severity: 'high',
        status: pass ? 'pass' : 'fail',
        description: pass
          ? 'Azure Key Vault enables both soft-delete and purge protection.'
          : `Azure Key Vault ${resource.name} is missing softDelete=${String(softDeleteOk)} or purgeProtection=${String(purgeOk)} (CIS Azure 8.4).`,
        remediation:
          'Enable enableSoftDelete = true and enablePurgeProtection = true on the Azure Key Vault.',
        evidence: {
          ...baseEvidence,
          soft_delete_enabled: softDeleteOk,
          purge_protection_enabled: purgeOk,
        },
      });
    }
  }

  // ---- Cloudflare WAF / SSL / TLS Posture (when present on resource attrs or cloudflare_zone) ----
  const isCloudflareZone = resource.resource_kind === 'cloudflare_zone';
  const wafEnabled = readBoolAttr(attrs, 'cloudflare_waf_enabled', 'waf_enabled');
  if (wafEnabled === false || (isCloudflareZone && wafEnabled !== true)) {
    outcomes.push({
      checkId: 'cspm_cloudflare_waf_disabled',
      ruleId: 'cspm:cloudflare:waf_disabled',
      title: `Cloudflare WAF managed rules enabled for ${resource.name}`,
      severity: 'high',
      status: 'fail',
      description: `Cloudflare zone ${resource.name} has managed WAF protection disabled.`,
      remediation: 'Enable Cloudflare Managed Ruleset and OWASP Core Ruleset on the zone.',
      evidence: { ...baseEvidence, waf_enabled: false },
    });
  } else if (wafEnabled === true) {
    outcomes.push({
      checkId: 'cspm_cloudflare_waf_disabled',
      ruleId: 'cspm:cloudflare:waf_disabled',
      title: `Cloudflare WAF managed rules enabled for ${resource.name}`,
      severity: 'high',
      status: 'pass',
      description: 'Cloudflare managed WAF protection is enabled.',
      remediation: 'Keep Cloudflare WAF managed rulesets enabled.',
      evidence: { ...baseEvidence, waf_enabled: true },
    });
  }

  if (
    isCloudflareZone ||
    typeof attrs.cloudflare_ssl_mode === 'string' ||
    typeof attrs.cloudflare_min_tls === 'string'
  ) {
    const sslMode = (
      typeof attrs.cloudflare_ssl_mode === 'string'
        ? attrs.cloudflare_ssl_mode
        : isCloudflareZone
          ? 'unknown'
          : 'full_strict'
    ).toLowerCase();
    const minTls =
      typeof attrs.cloudflare_min_tls === 'string'
        ? attrs.cloudflare_min_tls
        : isCloudflareZone
          ? 'unknown'
          : '1.2';
    const weak =
      (sslMode !== 'strict' && sslMode !== 'full_strict') || (minTls !== '1.2' && minTls !== '1.3');
    outcomes.push({
      checkId: 'cspm_cloudflare_tls_posture',
      ruleId: 'cspm:cloudflare:tls_posture',
      title: `Cloudflare SSL/TLS Full (Strict) and TLS >= 1.2 enforced on ${resource.name}`,
      severity: 'high',
      status: weak ? 'fail' : 'pass',
      description: weak
        ? `Cloudflare zone ${resource.name} uses ssl_mode=${sslMode} and min_tls=${minTls}.`
        : 'Cloudflare zone enforces Full (Strict) TLS and modern minimum TLS version.',
      remediation:
        'Set Cloudflare SSL/TLS encryption mode to Full (Strict) and Minimum TLS Version to 1.2 or 1.3.',
      evidence: { ...baseEvidence, ssl_mode: sslMode, min_tls: minTls },
    });
  }

  return outcomes;
}

const payloadSchema = z.object({
  cloud_account_id: z.guid().optional(),
  provider: z.enum(['aws', 'gcp', 'azure', 'cloudflare']).optional(),
});

const accountRowSchema = z.object({
  id: z.guid(),
  provider: z.enum(['aws', 'gcp', 'azure', 'cloudflare']),
  account_key: z.string(),
  display_name: z.string(),
  scope_config: z.record(z.string(), z.unknown()),
  enabled: z.boolean(),
  listed_by_worker: z.boolean(),
});

export interface CloudCspmConfig {
  enabled: boolean;
  /** Optional read-only collector hook supplying fresh cloud resources for an account. */
  collectResources?: (
    account: {
      id: string;
      provider: 'aws' | 'gcp' | 'azure' | 'cloudflare';
      accountKey: string;
      scopeConfig: Record<string, unknown>;
    },
    signal: AbortSignal
  ) => Promise<CloudResourceSnapshot[]>;
  now?: () => Date;
}

/** `posture.cloud` job handler: evaluates read-only AWS/GCP/Azure/Cloudflare posture checks. */
export function cloudCspmScan(config: CloudCspmConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    const startedAt = now();
    if (!config.enabled) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: CLOUD_POSTURE_SCAN,
        repoId: null,
        repoName: null,
        branch: null,
        engine: 'cloud_posture',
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
    const rawAccounts = await ctx.db`
      select id, provider, account_key, display_name, scope_config, enabled,
             collection_sections <> '{}'::jsonb as listed_by_worker
      from cloud_accounts
      where enabled = true
        and provider in ('aws', 'gcp', 'azure', 'cloudflare')
        ${payload.cloud_account_id === undefined ? ctx.db`` : ctx.db`and id = ${payload.cloud_account_id}`}
        ${payload.provider === undefined ? ctx.db`` : ctx.db`and provider = ${payload.provider}`}
      order by provider, account_key`;

    const accounts = rawAccounts.map((r) => accountRowSchema.parse(r));
    if (accounts.length === 0) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: CLOUD_POSTURE_SCAN,
        repoId: null,
        repoName: null,
        branch: null,
        engine: 'cloud_posture',
        outcome: 'not_run',
        findingsCount: 0,
        failureReason: 'no_targets',
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      });
      return {
        accounts: 0,
        checks_passed: 0,
        checks_failed: 0,
        findings_created: 0,
        findings_closed: 0,
      };
    }

    const at = now();
    let checksPassed = 0;
    let checksFailed = 0;
    let findingsCreated = 0;
    let findingsClosed = 0;
    let resourcesEvaluated = 0;
    const targetLabel = accounts.length === 1 ? (accounts[0]?.account_key ?? null) : null;

    try {
      for (const account of accounts) {
        const snapshotList: CloudResourceSnapshot[] = [];
        let hasAuthoritativeSnapshot = false;
        if (config.collectResources !== undefined) {
          hasAuthoritativeSnapshot = true;
          snapshotList.push(
            ...(await config.collectResources(
              {
                id: account.id,
                provider: account.provider,
                accountKey: account.account_key,
                scopeConfig: account.scope_config,
              },
              ctx.signal
            ))
          );
        } else if (Array.isArray(account.scope_config.resources)) {
          hasAuthoritativeSnapshot = true;
          for (const rawRes of account.scope_config.resources) {
            const parsedRes = cloudResourceSnapshotSchema.safeParse(rawRes);
            if (parsedRes.success) snapshotList.push(parsedRes.data);
          }
        }

        await ctx.db.begin(async (tx) => {
          await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:posture.cloud:${account.id}`}::text, 0))`;
          const assetKey = `cloud_account:${account.provider}:${account.account_key}`;
          const [accountAsset] = await tx<{ id: string }[]>`
          insert into assets as a (kind, key, name, first_seen_at, last_seen_at)
          values ('cloud_account', ${assetKey}, ${cutText(account.display_name, 200)}, ${at}, ${at})
          on conflict (key) do update set last_seen_at = excluded.last_seen_at, retired_at = null
          returning id`;

          const seenResourceKeys = new Set<string>();
          for (const item of snapshotList) {
            const dbKind = toDbResourceKind(item.resource_kind);
            const uid = cutText(item.resource_uid, 400);
            seenResourceKeys.add(`${dbKind}\0${uid}`);
            const storedAttrs: Record<string, unknown> = { ...item.posture_attrs };
            delete storedAttrs.panoptes_retired;
            delete storedAttrs.panoptes_retired_at;
            if (item.resource_kind !== dbKind) {
              storedAttrs.panoptes_logical_kind = item.resource_kind;
            }
            await tx`
            insert into cloud_resources
              (cloud_account_id, asset_id, provider, resource_kind, resource_uid, name, region,
               exposure, crown_jewel, tags, posture_attrs, first_seen_at, last_seen_at)
            values
              (${account.id}, ${accountAsset?.id ?? null}, ${account.provider},
               ${dbKind}, ${uid},
               ${cutText(item.name, 300)}, ${item.region ?? null},
               ${item.exposure}, ${item.crown_jewel},
               ${tx.json(item.tags)}, ${tx.json(storedAttrs)},
               ${at}, ${at})
            on conflict (cloud_account_id, resource_kind, resource_uid) do update set
              name = excluded.name,
              region = excluded.region,
              exposure = excluded.exposure,
              crown_jewel = excluded.crown_jewel,
              tags = excluded.tags,
              posture_attrs = excluded.posture_attrs,
              last_seen_at = excluded.last_seen_at`;
          }

          // An account the worker lists has more resources than a configured snapshot names, and the
          // worker alone knows whether its last listing was complete.
          if (hasAuthoritativeSnapshot && !account.listed_by_worker) {
            const existingRows = await tx<
              { id: string; resource_kind: CloudResourceKind; resource_uid: string }[]
            >`
            select id, resource_kind, resource_uid
            from cloud_resources
            where cloud_account_id = ${account.id}
              and coalesce((posture_attrs ->> 'panoptes_retired')::boolean, false) = false`;
            const retiredIds = existingRows
              .filter((row) => !seenResourceKeys.has(`${row.resource_kind}\0${row.resource_uid}`))
              .map((row) => row.id);
            if (retiredIds.length > 0) {
              await tx`
              update cloud_resources
              set posture_attrs = posture_attrs || ${tx.json({
                panoptes_retired: true,
                panoptes_retired_at: at.toISOString(),
              })}
              where id = any(${retiredIds}::uuid[])`;
            }
          }

          const storedResources = await tx<
            {
              id: string;
              resource_kind: CloudResourceKind;
              resource_uid: string;
              name: string;
              region: string | null;
              exposure: CloudExposure;
              tags: Record<string, unknown>;
              posture_attrs: Record<string, unknown>;
            }[]
          >`
          select id, resource_kind, resource_uid, name, region, exposure, tags, posture_attrs
          from cloud_resources
          where cloud_account_id = ${account.id}
            and coalesce((posture_attrs ->> 'panoptes_retired')::boolean, false) = false
          order by resource_kind, resource_uid`;

          const reportedFindings = new Set<string>();
          const notEvaluated = new Set<string>();

          for (const res of storedResources) {
            resourcesEvaluated += 1;
            const logicalKind = resolveLogicalResourceKind(res.resource_kind, res.posture_attrs);
            const outcomes = evaluateCloudResource(account.provider, {
              ...res,
              resource_kind: logicalKind,
            });
            for (const outcome of outcomes) {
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
                    anchor: cutText(
                      `${account.account_key}#${res.resource_uid}#${outcome.checkId}`,
                      2_000
                    ),
                    location: {
                      provider: account.provider,
                      account: account.account_key,
                      resource: cutText(res.resource_uid, 300),
                    },
                    evidence: outcome.evidence,
                    description: cutText(outcome.description, 10_000),
                    remediation: cutText(outcome.remediation, 10_000),
                  },
                  true
                );
                findingId = filed.filed.id;
                reportedFindings.add(findingId);
                if (filed.filed.created) findingsCreated += 1;
              } else if (outcome.status === 'pass') {
                checksPassed += 1;
              } else {
                notEvaluated.add(`${outcome.ruleId}\0${cutText(res.resource_uid, 300)}`);
              }

              await tx`
              insert into posture_checks
                (cloud_account_id, cloud_resource_id, engine, check_id, title, severity, status,
                 finding_id, evidence, checked_at)
              values
                (${account.id}, ${res.id}, 'cspm', ${outcome.checkId},
                 ${cutText(outcome.title, 300)}, ${outcome.severity}, ${outcome.status},
                 ${findingId}, ${tx.json(outcome.evidence)}, ${at})`;
            }
          }

          const openFindings = await tx<{ id: string; rule_id: string; resource: string | null }[]>`
          select f.id, f.rule_id, f.location ->> 'resource' as resource
          from findings f join assets a on a.id = f.asset_id
          where a.key = ${assetKey} and f.source = 'cloud_posture'
            and f.rule_id like 'cspm:%'
            and f.status in ('open', 'awaiting_promotion')`;
          for (const row of openFindings) {
            if (reportedFindings.has(row.id)) continue;
            if (notEvaluated.has(`${row.rule_id}\0${row.resource}`)) continue;
            if (
              await closeFinding(
                tx,
                row.id,
                at,
                'Closed as fixed by the scanner: cloud CSPM posture check now passes.'
              )
            ) {
              findingsClosed += 1;
            }
          }

          await tx`
          update cloud_accounts
          set last_scanned_at = ${at}, last_status = 'ok', updated_at = ${at}
          where id = ${account.id} and collection_sections = '{}'::jsonb`;
        });
        await ctx.heartbeat();
      }

      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: CLOUD_POSTURE_SCAN,
        repoId: null,
        repoName: targetLabel,
        branch: null,
        engine: 'cloud_posture',
        outcome: 'ok',
        findingsCount: checksFailed,
        failureReason: null,
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      });

      return {
        accounts: accounts.length,
        resources: resourcesEvaluated,
        checks_passed: checksPassed,
        checks_failed: checksFailed,
        findings_created: findingsCreated,
        findings_closed: findingsClosed,
        partial_coverage: false,
        failed_engines: [],
        engine_outcomes: { cloud_posture: 'ok' },
      };
    } catch (error) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: CLOUD_POSTURE_SCAN,
        repoId: null,
        repoName: targetLabel,
        branch: null,
        engine: 'cloud_posture',
        outcome: 'failed',
        findingsCount: 0,
        failureReason: safeEngineErrorReason(error, 'cloud_posture_failed'),
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      }).catch(() => undefined);
      throw error;
    }
  };
}
