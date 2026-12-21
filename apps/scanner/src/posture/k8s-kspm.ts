// Read-Only Kubernetes KSPM Posture Scanner (`posture.k8s`).
// Supports two safe, read-only modes:
// 1. Static evaluation of Kubernetes YAML manifests in a watched repository (always offline).
// 2. Read-only evaluation of Kubernetes cluster snapshots attached to `cloud_accounts`
//    (`provider = 'kubernetes'`), checking Pod Security Restricted controls, RBAC wildcards,
//    hostPath/hostNetwork/hostPID, root UID, readOnlyRootFilesystem, NetworkPolicy coverage, and
//    default service-account token automounting.

import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import path from 'node:path';
import {
  K8S_POSTURE_SCAN,
  branchSchema,
  fileFinding,
  isWatchableUrl,
  repoNameSchema,
  repositoryAsset,
} from '@panoptes/capabilities';
import type { PostureCheckStatus, Severity } from '@panoptes/core';
import { parseAllDocuments } from 'yaml';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import {
  isStaticAnalysisRuleContent,
  isStaticAnalysisRulePath,
  isTestOrFixturePath,
} from '../code/classification.js';
import { writeTree } from '../code/tree.js';
import { recordScanEngineRun, safeEngineErrorReason } from '../engine-health.js';
import { fetchBranch } from '../inventory/git.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';

export interface KspmCheckResult {
  checkId: string;
  ruleId: string;
  title: string;
  severity: Severity;
  status: PostureCheckStatus;
  resourceName: string;
  resourceKind: 'k8s_workload' | 'k8s_rbac' | 'k8s_namespace';
  namespace: string;
  sourcePath: string | null;
  description: string;
  remediation: string;
  evidence: Record<string, string | number | boolean | null>;
}

const WORKLOAD_KINDS = new Set([
  'Pod',
  'Deployment',
  'DaemonSet',
  'StatefulSet',
  'Job',
  'CronJob',
  'ReplicaSet',
]);
const RBAC_KINDS = new Set(['ClusterRole', 'Role']);

const SECRET_ENV_NAME_RE =
  /(?:^|_)(?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|CLIENT_SECRET|SIGNING_KEY|ENCRYPTION_KEY|DATABASE_URL|DB_PASSWORD|CREDENTIAL|BEARER)(?:$|_)/i;
const K8S_VAR_REF_RE = /^\$\([A-Za-z0-9_.-]+\)$/;
const DIGEST_PINNED_IMAGE_RE = /@sha256:[0-9a-f]{64}$/i;
const SECRET_VALUE_PREFIXES = [
  'ghp_',
  'github_pat_',
  'sk_live_',
  'sk_test_',
  'sk-',
  'AKIA',
  'ASIA',
  'AIza',
  '-----BEGIN ',
  'Bearer ',
] as const;

function hasPlaintextSecretValue(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed === '' || K8S_VAR_REF_RE.test(trimmed)) return false;
  for (const prefix of SECRET_VALUE_PREFIXES) {
    if (trimmed.startsWith(prefix)) return true;
  }
  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith('postgres://') ||
    lower.startsWith('postgresql://') ||
    lower.startsWith('mysql://') ||
    lower.startsWith('mongodb://') ||
    lower.startsWith('redis://')
  ) {
    const schemeEnd = trimmed.indexOf('://');
    const atPos = trimmed.indexOf('@', schemeEnd + 3);
    const slashPos = trimmed.indexOf('/', schemeEnd + 3);
    if (atPos > schemeEnd + 3 && (slashPos === -1 || atPos < slashPos)) {
      const authority = trimmed.slice(schemeEnd + 3, atPos);
      if (authority.includes(':')) return true;
    }
  }
  return false;
}

function isPlaintextSecretEnv(entry: Record<string, unknown>): string | null {
  if (typeof entry.value !== 'string') return null;
  const val = entry.value.trim();
  if (val === '' || K8S_VAR_REF_RE.test(val)) return null;
  const envName =
    typeof entry.name === 'string' && entry.name.trim() !== '' ? entry.name.trim() : 'unnamed';
  if (SECRET_ENV_NAME_RE.test(envName) || hasPlaintextSecretValue(val)) {
    return envName;
  }
  return null;
}

function classifyContainerImage(image: string): 'pinned' | 'latest' | 'unpinned_tag' {
  const trimmed = image.trim();
  if (DIGEST_PINNED_IMAGE_RE.test(trimmed)) return 'pinned';
  const lastSegment = trimmed.slice(trimmed.lastIndexOf('/') + 1);
  if (!lastSegment.includes(':') || lastSegment.toLowerCase().endsWith(':latest')) {
    return 'latest';
  }
  return 'unpinned_tag';
}

const K8S_QUANTITY_RE =
  /^([+-]?(?:\d+(?:\.\d*)?|\.\d+))(?:[eE]([+-]?\d+)|(?:[numkMGTPE]|[KMGTPE]i))?$/;

function hasResourceLimit(value: unknown): boolean {
  if (typeof value === 'number') return Number.isFinite(value) && value > 0;
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  const match = K8S_QUANTITY_RE.exec(trimmed);
  if (match === null) return false;
  const mantissa = Number(match[1]);
  if (!Number.isFinite(mantissa) || mantissa <= 0) return false;
  if (match[2] !== undefined) {
    const scaled = Number(`${match[1]}e${match[2]}`);
    return Number.isFinite(scaled) && scaled > 0;
  }
  return true;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function extractPodSpec(doc: Record<string, unknown>): Record<string, unknown> | undefined {
  const kind = typeof doc.kind === 'string' ? doc.kind : '';
  const spec = isRecord(doc.spec) ? doc.spec : undefined;
  if (spec === undefined) return undefined;
  if (kind === 'Pod') return spec;
  if (kind === 'CronJob') {
    const jobTemplate = isRecord(spec.jobTemplate) ? spec.jobTemplate : undefined;
    const jobSpec = isRecord(jobTemplate?.spec) ? jobTemplate.spec : undefined;
    const template = isRecord(jobSpec?.template) ? jobSpec.template : undefined;
    return isRecord(template?.spec) ? template.spec : undefined;
  }
  const template = isRecord(spec.template) ? spec.template : undefined;
  return isRecord(template?.spec) ? template.spec : undefined;
}

/** Evaluates raw Kubernetes resource objects (parsed from manifests or cluster read-only snapshots). */
export function evaluateK8sObjects(
  objects: readonly { doc: Record<string, unknown>; sourcePath: string | null }[]
): KspmCheckResult[] {
  const results: KspmCheckResult[] = [];
  const workloadNamespaces = new Set<string>();
  const networkPolicyNamespaces = new Set<string>();

  for (const { doc, sourcePath } of objects) {
    if (typeof doc.apiVersion !== 'string' || typeof doc.kind !== 'string') continue;
    const kind = doc.kind;
    const meta = isRecord(doc.metadata) ? doc.metadata : {};
    const name =
      typeof meta.name === 'string' && meta.name.trim() !== '' ? meta.name.trim() : 'unnamed';
    const namespace =
      typeof meta.namespace === 'string' && meta.namespace.trim() !== ''
        ? meta.namespace.trim()
        : 'default';

    if (kind === 'NetworkPolicy') {
      networkPolicyNamespaces.add(namespace);
      continue;
    }

    if (kind === 'ServiceAccount' && name === 'default') {
      const automountDisabled = doc.automountServiceAccountToken === false;
      results.push({
        checkId: 'kspm_automount_sa_token',
        ruleId: 'kspm:automount_sa_token',
        title: `Default ServiceAccount in namespace ${namespace} disables token automount`,
        severity: 'medium',
        status: automountDisabled ? 'pass' : 'fail',
        resourceName: `${namespace}/default`,
        resourceKind: 'k8s_rbac',
        namespace,
        sourcePath,
        description: automountDisabled
          ? 'Default ServiceAccount disables automatic token mounting.'
          : `Default ServiceAccount in ${namespace} mounts API credentials automatically unless automountServiceAccountToken is false.`,
        remediation:
          'Set automountServiceAccountToken: false on default ServiceAccounts and workloads that do not call the Kubernetes API.',
        evidence: {
          kind,
          namespace,
          name,
          automount_disabled: automountDisabled,
          source_path: sourcePath,
        },
      });
      continue;
    }

    if (RBAC_KINDS.has(kind)) {
      const rules = asArray(doc.rules);
      let hasWildcard = false;
      for (const rule of rules) {
        if (!isRecord(rule)) continue;
        const apiGroups = asArray(rule.apiGroups);
        const verbs = asArray(rule.verbs);
        const resources = asArray(rule.resources);
        if (apiGroups.includes('*') || verbs.includes('*') || resources.includes('*')) {
          hasWildcard = true;
          break;
        }
      }
      results.push({
        checkId: 'kspm_wildcard_cluster_role',
        ruleId: 'kspm:wildcard_cluster_role',
        title: `${kind} ${name} avoids wildcard apiGroups/verbs/resources`,
        severity: kind === 'ClusterRole' ? 'critical' : 'high',
        status: hasWildcard ? 'fail' : 'pass',
        resourceName: kind === 'ClusterRole' ? name : `${namespace}/${name}`,
        resourceKind: 'k8s_rbac',
        namespace,
        sourcePath,
        description: hasWildcard
          ? `${kind} ${name} grants wildcard (*) apiGroups, verbs, or resources.`
          : `${kind} ${name} scopes apiGroups, verbs, and resources explicitly.`,
        remediation:
          'Replace wildcard "*" RBAC rules with minimal explicit API groups, resources, and verbs.',
        evidence: { kind, namespace, name, wildcard: hasWildcard, source_path: sourcePath },
      });
      continue;
    }

    if (kind === 'ClusterRoleBinding' || kind === 'RoleBinding') {
      const roleRef = isRecord(doc.roleRef) ? doc.roleRef : {};
      const roleRefName = typeof roleRef.name === 'string' ? roleRef.name.trim() : '';
      const roleRefKind = typeof roleRef.kind === 'string' ? roleRef.kind.trim() : '';
      const bindsClusterAdmin =
        roleRefName === 'cluster-admin' && (roleRefKind === '' || roleRefKind === 'ClusterRole');
      results.push({
        checkId: 'kspm_cluster_admin_binding',
        ruleId: 'kspm:cluster_admin_binding',
        title: `${kind} ${name} avoids binding subjects to cluster-admin`,
        severity: 'critical',
        status: bindsClusterAdmin ? 'fail' : 'pass',
        resourceName: kind === 'ClusterRoleBinding' ? name : `${namespace}/${name}`,
        resourceKind: 'k8s_rbac',
        namespace,
        sourcePath,
        description: bindsClusterAdmin
          ? `${kind} ${name} grants the built-in cluster-admin ClusterRole.`
          : `${kind} ${name} does not bind subjects to cluster-admin.`,
        remediation:
          'Replace cluster-admin bindings with least-privilege Roles or scoped ClusterRoles.',
        evidence: {
          kind,
          namespace,
          name,
          role_ref_kind: roleRefKind || null,
          role_ref_name: roleRefName || null,
          binds_cluster_admin: bindsClusterAdmin,
          source_path: sourcePath,
        },
      });
      continue;
    }

    if (!WORKLOAD_KINDS.has(kind)) continue;
    workloadNamespaces.add(namespace);
    const podSpec = extractPodSpec(doc);
    if (podSpec === undefined) continue;

    const workloadRef = `${namespace}/${kind}/${name}`;
    const hostNamespace =
      podSpec.hostNetwork === true || podSpec.hostPID === true || podSpec.hostIPC === true;
    results.push({
      checkId: 'kspm_host_namespace',
      ruleId: 'kspm:host_namespace',
      title: `Workload ${workloadRef} does not share hostNetwork/hostPID/hostIPC`,
      severity: 'high',
      status: hostNamespace ? 'fail' : 'pass',
      resourceName: workloadRef,
      resourceKind: 'k8s_workload',
      namespace,
      sourcePath,
      description: hostNamespace
        ? `Workload ${workloadRef} enables hostNetwork, hostPID, or hostIPC.`
        : 'Workload is isolated from host namespaces.',
      remediation: 'Remove hostNetwork, hostPID, and hostIPC from the pod specification.',
      evidence: {
        workload: workloadRef,
        host_network: podSpec.hostNetwork === true,
        host_pid: podSpec.hostPID === true,
        host_ipc: podSpec.hostIPC === true,
        source_path: sourcePath,
      },
    });

    const volumes = asArray(podSpec.volumes);
    const hasHostPath = volumes.some((v) => isRecord(v) && isRecord(v.hostPath));
    results.push({
      checkId: 'kspm_host_path_mount',
      ruleId: 'kspm:host_path_mount',
      title: `Workload ${workloadRef} avoids hostPath volume mounts`,
      severity: 'high',
      status: hasHostPath ? 'fail' : 'pass',
      resourceName: workloadRef,
      resourceKind: 'k8s_workload',
      namespace,
      sourcePath,
      description: hasHostPath
        ? `Workload ${workloadRef} mounts a host filesystem path via hostPath.`
        : 'Workload uses no hostPath volume mounts.',
      remediation:
        'Replace hostPath volumes with emptyDir, ConfigMap, Secret, or CSI PersistentVolumeClaims.',
      evidence: { workload: workloadRef, host_path: hasHostPath, source_path: sourcePath },
    });

    const automountDisabled = podSpec.automountServiceAccountToken === false;
    results.push({
      checkId: 'kspm_automount_sa_token',
      ruleId: 'kspm:automount_sa_token',
      title: `Workload ${workloadRef} disables unnecessary ServiceAccount token automount`,
      severity: 'medium',
      status: automountDisabled ? 'pass' : 'fail',
      resourceName: workloadRef,
      resourceKind: 'k8s_workload',
      namespace,
      sourcePath,
      description: automountDisabled
        ? 'Workload disables automatic ServiceAccount token mount.'
        : `Workload ${workloadRef} leaves automountServiceAccountToken enabled.`,
      remediation:
        'Set automountServiceAccountToken: false unless the workload explicitly calls the Kubernetes API.',
      evidence: {
        workload: workloadRef,
        automount_disabled: automountDisabled,
        source_path: sourcePath,
      },
    });

    const podSec = isRecord(podSpec.securityContext) ? podSpec.securityContext : {};
    const containers = [...asArray(podSpec.containers), ...asArray(podSpec.initContainers)].filter(
      isRecord
    );

    let anyPrivileged = false;
    let anyRoot = false;
    let anyWritableRootfs = false;
    let anyPrivEsc = false;
    const exposedSecretEnvNames = new Set<string>();
    let inspectedImages = 0;
    let anyLatestImage = false;
    const unpinnedImages: string[] = [];
    const missingLimitsContainers: string[] = [];

    for (const container of containers) {
      const containerName =
        typeof container.name === 'string' && container.name.trim() !== ''
          ? container.name.trim()
          : 'unnamed';
      const sec = isRecord(container.securityContext) ? container.securityContext : {};
      if (sec.privileged === true) anyPrivileged = true;
      const runAsUser =
        typeof sec.runAsUser === 'number'
          ? sec.runAsUser
          : typeof podSec.runAsUser === 'number'
            ? podSec.runAsUser
            : undefined;
      const runAsNonRoot =
        typeof sec.runAsNonRoot === 'boolean'
          ? sec.runAsNonRoot
          : typeof podSec.runAsNonRoot === 'boolean'
            ? podSec.runAsNonRoot
            : false;
      if (runAsUser === 0 || !runAsNonRoot) anyRoot = true;
      if (sec.readOnlyRootFilesystem !== true) anyWritableRootfs = true;
      if (sec.allowPrivilegeEscalation !== false) anyPrivEsc = true;

      for (const envEntry of asArray(container.env)) {
        if (!isRecord(envEntry)) continue;
        const secretName = isPlaintextSecretEnv(envEntry);
        if (secretName !== null) exposedSecretEnvNames.add(secretName);
      }

      if (typeof container.image === 'string' && container.image.trim() !== '') {
        inspectedImages += 1;
        const status = classifyContainerImage(container.image);
        if (status !== 'pinned') {
          if (status === 'latest') anyLatestImage = true;
          unpinnedImages.push(cutText(container.image.trim(), 120));
        }
      }

      const resources = isRecord(container.resources) ? container.resources : {};
      const limits = isRecord(resources.limits) ? resources.limits : {};
      if (!hasResourceLimit(limits.cpu) || !hasResourceLimit(limits.memory)) {
        missingLimitsContainers.push(containerName);
      }
    }

    results.push({
      checkId: 'kspm_privileged_container',
      ruleId: 'kspm:privileged_container',
      title: `Workload ${workloadRef} runs zero privileged containers`,
      severity: 'critical',
      status: anyPrivileged ? 'fail' : 'pass',
      resourceName: workloadRef,
      resourceKind: 'k8s_workload',
      namespace,
      sourcePath,
      description: anyPrivileged
        ? `Workload ${workloadRef} defines a container with securityContext.privileged: true.`
        : 'All containers run unprivileged.',
      remediation: 'Remove securityContext.privileged: true and drop all Linux capabilities.',
      evidence: { workload: workloadRef, privileged: anyPrivileged, source_path: sourcePath },
    });

    results.push({
      checkId: 'kspm_run_as_root',
      ruleId: 'kspm:run_as_root',
      title: `Workload ${workloadRef} enforces runAsNonRoot (non-zero UID)`,
      severity: 'high',
      status: anyRoot ? 'fail' : 'pass',
      resourceName: workloadRef,
      resourceKind: 'k8s_workload',
      namespace,
      sourcePath,
      description: anyRoot
        ? `Workload ${workloadRef} runs as UID 0 or omits runAsNonRoot: true.`
        : 'Workload enforces non-root execution.',
      remediation: 'Set securityContext.runAsNonRoot: true and a non-zero runAsUser.',
      evidence: { workload: workloadRef, runs_as_root: anyRoot, source_path: sourcePath },
    });

    results.push({
      checkId: 'kspm_writable_rootfs',
      ruleId: 'kspm:writable_rootfs',
      title: `Workload ${workloadRef} enforces readOnlyRootFilesystem`,
      severity: 'medium',
      status: anyWritableRootfs ? 'fail' : 'pass',
      resourceName: workloadRef,
      resourceKind: 'k8s_workload',
      namespace,
      sourcePath,
      description: anyWritableRootfs
        ? `Workload ${workloadRef} allows writes to the container root filesystem.`
        : 'Workload mounts its container root filesystem read-only.',
      remediation:
        'Set securityContext.readOnlyRootFilesystem: true and mount emptyDir for temp paths.',
      evidence: {
        workload: workloadRef,
        writable_rootfs: anyWritableRootfs,
        source_path: sourcePath,
      },
    });

    results.push({
      checkId: 'kspm_privilege_escalation',
      ruleId: 'kspm:privilege_escalation',
      title: `Workload ${workloadRef} sets allowPrivilegeEscalation: false`,
      severity: 'high',
      status: anyPrivEsc ? 'fail' : 'pass',
      resourceName: workloadRef,
      resourceKind: 'k8s_workload',
      namespace,
      sourcePath,
      description: anyPrivEsc
        ? `Workload ${workloadRef} does not explicitly set allowPrivilegeEscalation: false.`
        : 'Workload disables privilege escalation.',
      remediation:
        'Set securityContext.allowPrivilegeEscalation: false and capabilities.drop: ["ALL"].',
      evidence: { workload: workloadRef, allows_escalation: anyPrivEsc, source_path: sourcePath },
    });

    const exposedEnvList = [...exposedSecretEnvNames].sort();
    results.push({
      checkId: 'kspm_plaintext_secret_env',
      ruleId: 'kspm:plaintext_secret_env',
      title: `Workload ${workloadRef} avoids plaintext secrets in env values (CIS K8s 5.4.1)`,
      severity: 'high',
      status: exposedEnvList.length > 0 ? 'fail' : 'pass',
      resourceName: workloadRef,
      resourceKind: 'k8s_workload',
      namespace,
      sourcePath,
      description:
        exposedEnvList.length > 0
          ? `Workload ${workloadRef} defines plaintext secret-like env values (${exposedEnvList.join(', ')}) instead of secretKeyRef or CSI mounts.`
          : 'Workload does not embed plaintext secrets in container env values.',
      remediation:
        'Replace literal secret env.value entries with valueFrom.secretKeyRef or a Secrets Store CSI Driver volume mount.',
      evidence: {
        workload: workloadRef,
        exposed_env_vars: cutText(exposedEnvList.join(','), 300),
        exposed_count: exposedEnvList.length,
        source_path: sourcePath,
      },
    });

    if (inspectedImages > 0) {
      const anyUnpinned = unpinnedImages.length > 0;
      results.push({
        checkId: 'kspm_unpinned_image_tag',
        ruleId: 'kspm:unpinned_image_tag',
        title: `Workload ${workloadRef} pins container images by immutable sha256 digest`,
        severity: anyLatestImage ? 'high' : 'medium',
        status: anyUnpinned ? 'fail' : 'pass',
        resourceName: workloadRef,
        resourceKind: 'k8s_workload',
        namespace,
        sourcePath,
        description: anyUnpinned
          ? `Workload ${workloadRef} references ${anyLatestImage ? 'mutable :latest or tagless' : 'digest-less'} container images (${unpinnedImages.join(', ')}).`
          : 'All container images are pinned by immutable @sha256 digest.',
        remediation:
          'Pin production container images to immutable digests (registry/image:tag@sha256:<64-hex>) and avoid :latest tags.',
        evidence: {
          workload: workloadRef,
          uses_latest: anyLatestImage,
          unpinned_images: cutText(unpinnedImages.join(','), 300),
          source_path: sourcePath,
        },
      });
    }

    const anyMissingLimits = missingLimitsContainers.length > 0;
    results.push({
      checkId: 'kspm_missing_resource_limits',
      ruleId: 'kspm:missing_resource_limits',
      title: `Workload ${workloadRef} defines CPU and memory resource limits (NSA-CISA)`,
      severity: 'medium',
      status: anyMissingLimits ? 'fail' : 'pass',
      resourceName: workloadRef,
      resourceKind: 'k8s_workload',
      namespace,
      sourcePath,
      description: anyMissingLimits
        ? `Workload ${workloadRef} omits resources.limits.cpu or resources.limits.memory on containers (${missingLimitsContainers.join(', ')}).`
        : 'All containers define explicit CPU and memory resource limits.',
      remediation:
        'Set resources.limits.cpu and resources.limits.memory (with matching requests) on every container to prevent noisy-neighbor DoS.',
      evidence: {
        workload: workloadRef,
        missing_limits: anyMissingLimits,
        containers_missing_limits: cutText(missingLimitsContainers.join(','), 300),
        source_path: sourcePath,
      },
    });
  }

  for (const ns of [...workloadNamespaces].sort()) {
    const covered = networkPolicyNamespaces.has(ns);
    results.push({
      checkId: 'kspm_missing_network_policy',
      ruleId: 'kspm:missing_network_policy',
      title: `Namespace ${ns} defines at least one NetworkPolicy`,
      severity: 'medium',
      status: covered ? 'pass' : 'fail',
      resourceName: ns,
      resourceKind: 'k8s_namespace',
      namespace: ns,
      sourcePath: null,
      description: covered
        ? `Namespace ${ns} defines NetworkPolicy segmentation.`
        : `Namespace ${ns} hosts workloads with no NetworkPolicy restricting pod-to-pod traffic.`,
      remediation:
        'Add a default-deny ingress/egress NetworkPolicy and allow only required service flows.',
      evidence: { namespace: ns, has_network_policy: covered },
    });
  }

  return results;
}

/** Parses and evaluates multi-document Kubernetes YAML manifests from in-memory files. */
export function evaluateK8sManifests(
  files: readonly { path: string; content: string }[]
): KspmCheckResult[] {
  const objects: { doc: Record<string, unknown>; sourcePath: string | null }[] = [];
  for (const file of files) {
    if (!/\.ya?ml$/i.test(file.path)) continue;
    if (
      isTestOrFixturePath(file.path) ||
      isStaticAnalysisRulePath(file.path) ||
      isStaticAnalysisRuleContent(file.path, file.content)
    ) {
      continue;
    }
    try {
      const docs = parseAllDocuments(file.content);
      for (const parsed of docs) {
        if (parsed.errors.length > 0) continue;
        const js: unknown = parsed.toJS();
        if (isRecord(js) && typeof js.apiVersion === 'string' && typeof js.kind === 'string') {
          objects.push({ doc: js, sourcePath: file.path });
        }
      }
    } catch {
      // Ignore non-Kubernetes or malformed YAML files cleanly.
    }
  }
  return evaluateK8sObjects(objects);
}

const payloadSchema = z.object({
  repo: repoNameSchema.optional(),
  branch: branchSchema.optional(),
  cloud_account_id: z.guid().optional(),
});

export interface K8sKspmConfig {
  enabled: boolean;
  scratchDir: string;
  kubeconfigFile?: string;
  token?: () => Promise<string | undefined>;
  checkoutMaxBytes?: number;
  collectClusterObjects?: (
    account: { id: string; accountKey: string; scopeConfig: Record<string, unknown> },
    signal: AbortSignal
  ) => Promise<Record<string, unknown>[]>;
  now?: () => Date;
}

/** `posture.k8s` job handler: evaluates repo YAML manifests and/or Kubernetes cluster snapshots. */
export function k8sKspmScan(config: K8sKspmConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    const startedAt = now();
    if (!config.enabled) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: K8S_POSTURE_SCAN,
        repoId: null,
        repoName: null,
        branch: null,
        engine: 'k8s_posture',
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
    const at = now();
    let checksPassed = 0;
    let checksFailed = 0;
    let findingsCreated = 0;
    let findingsClosed = 0;

    // Mode 1: Repository K8s YAML manifest scan.
    if (payload.repo !== undefined) {
      const found = await ctx.db<
        { id: string; name: string; url: string; branches: string[]; enabled: boolean }[]
      >`select id, name, url, branches, enabled from repos where name = ${payload.repo}`;
      const repo = found[0];
      if (repo === undefined || !repo.enabled) return { skipped: 1 };
      const branch =
        payload.branch ?? (repo.branches.includes('staging') ? 'staging' : repo.branches[0]);
      if (branch === undefined || !repo.branches.includes(branch)) return { skipped: 1 };
      if (!isWatchableUrl(repo.url)) {
        throw new Error('the repository location is not one the scanner fetches');
      }

      const token = repo.url.startsWith('https://github.com/') ? await config.token?.() : undefined;
      const work = await mkdtemp(path.join(config.scratchDir, 'kspm-'));
      try {
        const tree = path.join(work, 'tree');
        await mkdir(tree, { mode: 0o700 });
        const fetched = await fetchBranch({
          scratchDir: work,
          prefix: 'git-',
          url: repo.url,
          branch,
          signal: ctx.signal,
          ...(token === undefined ? {} : { token }),
          ...(config.checkoutMaxBytes === undefined ? {} : { maxBytes: config.checkoutMaxBytes }),
        });
        const written = await writeTree(fetched, tree, ctx.signal).finally(() => fetched.cleanup());
        await ctx.heartbeat();

        const yamlFiles: { path: string; content: string }[] = [];
        for (const rel of written.paths) {
          if (!/\.ya?ml$/i.test(rel)) continue;
          if (isTestOrFixturePath(rel) || isStaticAnalysisRulePath(rel)) continue;
          try {
            const content = await readFile(path.join(tree, rel), 'utf8');
            if (isStaticAnalysisRuleContent(rel, content)) continue;
            if (content.includes('apiVersion:') && content.includes('kind:')) {
              yamlFiles.push({ path: rel, content });
            }
          } catch {
            // Skip unreadable file.
          }
        }

        const results = evaluateK8sManifests(yamlFiles);
        const assetKey = `repo:${repo.name}`;

        await ctx.db.begin(async (tx) => {
          await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:posture.k8s:repo:${repo.id}`}::text, 0))`;
          await repositoryAsset(tx, repo.name, at);
          const reported = new Set<string>();

          for (const check of results) {
            let findingId: string | null = null;
            if (check.status === 'fail') {
              checksFailed += 1;
              const filed = await fileFinding(
                tx,
                at,
                {
                  source: 'cloud_posture',
                  rule_id: check.ruleId,
                  asset_key: assetKey,
                  title: cutText(check.title, 500),
                  severity: check.severity,
                  anchor: cutText(`${check.resourceName}#${check.checkId}`, 2_000),
                  location: {
                    ...(check.sourcePath === null
                      ? {}
                      : { path: cutText(check.sourcePath, 1_000) }),
                    namespace: check.namespace,
                    resource: cutText(check.resourceName, 300),
                    branch,
                  },
                  evidence: check.evidence,
                  description: cutText(check.description, 10_000),
                  remediation: cutText(check.remediation, 10_000),
                  ref: branch,
                },
                true
              );
              findingId = filed.filed.id;
              reported.add(findingId);
              if (filed.filed.created) findingsCreated += 1;
            } else if (check.status === 'pass') {
              checksPassed += 1;
            }
            await tx`
              insert into posture_checks
                (repo_id, engine, check_id, title, severity, status, finding_id, evidence, checked_at)
              values
                (${repo.id}, 'kspm', ${check.checkId}, ${cutText(check.title, 300)},
                 ${check.severity}, ${check.status}, ${findingId},
                 ${tx.json(check.evidence)}, ${at})`;
          }

          if (!written.truncated) {
            const open = await tx<
              { id: string; seen_on: Record<string, string>; location_branch: string | null }[]
            >`
              select f.id, f.seen_on, f.location ->> 'branch' as location_branch
              from findings f join assets a on a.id = f.asset_id
              where a.key = ${assetKey} and f.source = 'cloud_posture'
                and f.rule_id like 'kspm:%'
                and f.status in ('open', 'awaiting_promotion')
              for no key update of f`;
            for (const row of open) {
              if (reported.has(row.id)) continue;
              const seenKeys = Object.keys(row.seen_on ?? {});
              const appliesToBranch =
                seenKeys.includes(branch) ||
                (seenKeys.length === 0 && row.location_branch === branch);
              if (!appliesToBranch) continue;
              const keep = seenKeys.filter((key) => repo.branches.includes(key) && key !== branch);
              if (keep.length !== seenKeys.length) {
                await tx`
                  update findings set seen_on = coalesce(
                    (select jsonb_object_agg(key, value) from jsonb_each(seen_on)
                     where key = any(${keep}::text[])), '{}'::jsonb)
                  where id = ${row.id}`;
              }
              if (keep.length === 0) {
                if (
                  await closeFinding(
                    tx,
                    row.id,
                    at,
                    'Closed as fixed by the scanner: Kubernetes KSPM check now passes.'
                  )
                ) {
                  findingsClosed += 1;
                }
              }
            }
          }

          await recordScanEngineRun(tx, {
            jobId: job.id,
            jobKind: K8S_POSTURE_SCAN,
            repoId: repo.id,
            repoName: repo.name,
            branch,
            engine: 'k8s_posture',
            outcome: written.truncated ? 'partial' : 'ok',
            findingsCount: checksFailed,
            failureReason: written.truncated ? 'k8s_posture_truncated_tree' : null,
            partialCoverage: written.truncated,
            startedAt,
            finishedAt: now(),
          });
        });
        return {
          checks_passed: checksPassed,
          checks_failed: checksFailed,
          findings_created: findingsCreated,
          findings_closed: findingsClosed,
          partial_coverage: written.truncated,
          failed_engines: [],
          engine_outcomes: { k8s_posture: written.truncated ? 'partial' : 'ok' },
        };
      } catch (error) {
        await recordScanEngineRun(ctx.db, {
          jobId: job.id,
          jobKind: K8S_POSTURE_SCAN,
          repoId: repo.id,
          repoName: repo.name,
          branch,
          engine: 'k8s_posture',
          outcome: 'failed',
          findingsCount: 0,
          failureReason: safeEngineErrorReason(error, 'k8s_posture_failed'),
          partialCoverage: false,
          startedAt,
          finishedAt: now(),
        }).catch(() => undefined);
        throw error;
      } finally {
        await rm(work, { recursive: true, force: true });
      }
    }

    // Mode 2: Kubernetes cluster snapshot evaluation (`cloud_accounts` with provider = 'kubernetes').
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
      where enabled = true and provider = 'kubernetes'
        ${payload.cloud_account_id === undefined ? ctx.db`` : ctx.db`and id = ${payload.cloud_account_id}`}
      order by account_key`;

    const targetLabel = accounts.length === 1 ? (accounts[0]?.account_key ?? null) : null;
    if (accounts.length === 0) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: K8S_POSTURE_SCAN,
        repoId: null,
        repoName: null,
        branch: null,
        engine: 'k8s_posture',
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

    try {
      for (const account of accounts) {
        const rawObjects: Record<string, unknown>[] =
          config.collectClusterObjects !== undefined
            ? await config.collectClusterObjects(
                {
                  id: account.id,
                  accountKey: account.account_key,
                  scopeConfig: account.scope_config,
                },
                ctx.signal
              )
            : asArray(account.scope_config.objects).filter(isRecord);

        const results = evaluateK8sObjects(rawObjects.map((doc) => ({ doc, sourcePath: null })));
        const assetKey = `k8s_cluster:${account.account_key}`;

        await ctx.db.begin(async (tx) => {
          await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:posture.k8s:cluster:${account.id}`}::text, 0))`;
          const [clusterAsset] = await tx<{ id: string }[]>`
          insert into assets as a (kind, key, name, first_seen_at, last_seen_at)
          values ('k8s_cluster', ${assetKey}, ${cutText(account.display_name, 200)}, ${at}, ${at})
          on conflict (key) do update set last_seen_at = excluded.last_seen_at, retired_at = null
          returning id`;

          const resourceIds = new Map<string, string>();
          const reported = new Set<string>();

          for (const check of results) {
            const resKey = `${check.resourceKind}:${check.resourceName}`;
            let resourceId = resourceIds.get(resKey);
            if (resourceId === undefined) {
              const [resRow] = await tx<{ id: string }[]>`
              insert into cloud_resources
                (cloud_account_id, asset_id, provider, resource_kind, resource_uid, name,
                 exposure, posture_attrs, first_seen_at, last_seen_at)
              values
                (${account.id}, ${clusterAsset?.id ?? null}, 'kubernetes', ${check.resourceKind},
                 ${cutText(check.resourceName, 400)}, ${cutText(check.resourceName, 300)},
                 'private', ${tx.json({ namespace: check.namespace })}, ${at}, ${at})
              on conflict (cloud_account_id, resource_kind, resource_uid) do update set
                last_seen_at = excluded.last_seen_at
              returning id`;
              resourceId = resRow?.id;
              if (resourceId !== undefined) resourceIds.set(resKey, resourceId);
            }

            let findingId: string | null = null;
            if (check.status === 'fail') {
              checksFailed += 1;
              const filed = await fileFinding(
                tx,
                at,
                {
                  source: 'cloud_posture',
                  rule_id: check.ruleId,
                  asset_key: assetKey,
                  title: cutText(check.title, 500),
                  severity: check.severity,
                  anchor: cutText(
                    `${account.account_key}#${check.resourceName}#${check.checkId}`,
                    2_000
                  ),
                  location: {
                    cluster: account.account_key,
                    namespace: check.namespace,
                    resource: check.resourceName,
                  },
                  evidence: check.evidence,
                  description: cutText(check.description, 10_000),
                  remediation: cutText(check.remediation, 10_000),
                },
                true
              );
              findingId = filed.filed.id;
              reported.add(findingId);
              if (filed.filed.created) findingsCreated += 1;
            } else if (check.status === 'pass') {
              checksPassed += 1;
            }

            await tx`
            insert into posture_checks
              (cloud_account_id, cloud_resource_id, engine, check_id, title, severity, status,
               finding_id, evidence, checked_at)
            values
              (${account.id}, ${resourceId ?? null}, 'kspm', ${check.checkId},
               ${cutText(check.title, 300)}, ${check.severity}, ${check.status},
               ${findingId}, ${tx.json(check.evidence)}, ${at})`;
          }

          const open = await tx<{ id: string }[]>`
          select f.id from findings f join assets a on a.id = f.asset_id
          where a.key = ${assetKey} and f.source = 'cloud_posture'
            and f.rule_id like 'kspm:%'
            and f.status in ('open', 'awaiting_promotion')`;
          for (const row of open) {
            if (reported.has(row.id)) continue;
            if (
              await closeFinding(
                tx,
                row.id,
                at,
                'Closed as fixed by the scanner: Kubernetes cluster KSPM check now passes.'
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

      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: K8S_POSTURE_SCAN,
        repoId: null,
        repoName: targetLabel,
        branch: null,
        engine: 'k8s_posture',
        outcome: 'ok',
        findingsCount: checksFailed,
        failureReason: null,
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      });

      return {
        accounts: accounts.length,
        checks_passed: checksPassed,
        checks_failed: checksFailed,
        findings_created: findingsCreated,
        findings_closed: findingsClosed,
        partial_coverage: false,
        failed_engines: [],
        engine_outcomes: { k8s_posture: 'ok' },
      };
    } catch (error) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: K8S_POSTURE_SCAN,
        repoId: null,
        repoName: targetLabel,
        branch: null,
        engine: 'k8s_posture',
        outcome: 'failed',
        findingsCount: 0,
        failureReason: safeEngineErrorReason(error, 'k8s_posture_failed'),
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      }).catch(() => undefined);
      throw error;
    }
  };
}
