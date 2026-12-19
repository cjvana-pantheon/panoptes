/**
 * Deterministic, zero-dependency, zero-ReDoS Diff-to-Graph-Patch extractor for Panoptes.
 * Parses explicit GraphPatch objects, unified git diffs, or structured file diffs across:
 *   1. Terraform (.tf, .tf.json)
 *   2. Kubernetes manifests (Ingress, Service, ClusterRoleBinding, Workloads)
 *   3. Docker Compose / Container configs (ports, privileged, host network, secret mounts)
 *   4. GitHub Actions workflows (pull_request_target, write-all, OIDC cloud role, prod secrets)
 *   5. IAM JSON policies (Effect: Allow, wildcard Action/Resource/Principal)
 *   6. Nginx / Caddy / Netlify / CORS & ingress rules (CORS * + Credentials: true, auth bypass)
 *   7. Supabase RLS SQL migrations & supabase/config.toml (verify_jwt = false, USING (true))
 *   8. Application route auth middleware diffs
 */

import type {
  AttackEdgeKind,
  AttackEdgeRemoval,
  AttackGraphEdge,
  AttackGraphNode,
  AttackNodeAttributes,
  AttackNodeUpdate,
  DiffOrPatchInput,
  DiffPatchEvidence,
  ExtractedGraphPatch,
  FileDiffInput,
  GraphPatch,
  SensitivityLevel,
  SourceLocation,
} from './attack-delta-types.js';

interface NumberedLine {
  line: number;
  text: string;
}

interface ParsedFileChange {
  path: string;
  status: 'added' | 'modified' | 'deleted' | 'renamed';
  added: NumberedLine[];
  removed: NumberedLine[];
  fullContent?: string;
}

const SENSITIVE_CRITICAL_TERMS = [
  'prod',
  'production',
  'billing',
  'ledger',
  'payment',
  'payroll',
  'secret',
  'vault',
  'signing',
  'private_key',
  'master_key',
  'root',
  'credential',
  'api_key',
  'apikey',
  'service_role',
  'database_url',
  'db_password',
  'stripe',
  'deploy',
  'release_token',
  'aws_secret',
  'aws_access',
] as const;

const SENSITIVE_HIGH_TERMS = [
  'customer',
  'pii',
  'user',
  'account',
  'session',
  'token',
  'auth',
  'admin',
  'invoice',
  'backup',
  'audit',
  'share',
  'member',
  'role',
  'invite',
  'key',
  'finance',
] as const;

const MAX_DIFF_BYTES = 4 * 1024 * 1024;
const MAX_LINES_PER_FILE = 25_000;

function sanitizePath(raw: string): string {
  const normalized = raw.trim().replaceAll('\\', '/').replace(/^\.\//, '');
  const parts = normalized
    .split('/')
    .map((segment) => segment.trim())
    .filter((segment) => segment !== '' && segment !== '.' && segment !== '..');
  return parts.length > 0 ? parts.join('/').slice(0, 500) : 'repository';
}

function slug(raw: string): string {
  const clean = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._:/-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 96);
  return clean || 'unnamed';
}

function inferSensitivity(name: string, fallback: SensitivityLevel = 'medium'): SensitivityLevel {
  const lower = name.toLowerCase();
  for (const term of SENSITIVE_CRITICAL_TERMS) {
    if (lower.includes(term)) return 'critical';
  }
  for (const term of SENSITIVE_HIGH_TERMS) {
    if (lower.includes(term)) return 'high';
  }
  return fallback;
}

function basenameOf(filePath: string): string {
  const idx = filePath.lastIndexOf('/');
  return idx >= 0 ? filePath.slice(idx + 1) : filePath;
}

function stemOf(filePath: string): string {
  const base = basenameOf(filePath);
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(0, dot) : base;
}

class PatchBuilder {
  private readonly addedNodes = new Map<string, AttackGraphNode>();
  private readonly removedNodes = new Set<string>();
  private readonly updatedNodes = new Map<string, AttackNodeUpdate>();
  private readonly addedEdges = new Map<string, AttackGraphEdge>();
  private readonly removedEdges: AttackEdgeRemoval[] = [];
  private readonly removedEdgeKeys = new Set<string>();
  readonly sources: DiffPatchEvidence[] = [];
  readonly parsers = new Set<string>();

  addNode(node: AttackGraphNode): void {
    const existing = this.addedNodes.get(node.id);
    if (!existing) {
      this.addedNodes.set(node.id, {
        ...node,
        attrs: { ...node.attrs },
      });
      return;
    }
    this.addedNodes.set(node.id, {
      ...existing,
      label: node.label || existing.label,
      attrs: { ...existing.attrs, ...node.attrs },
      ...(node.source
        ? { source: node.source }
        : existing.source
          ? { source: existing.source }
          : {}),
    });
  }

  removeNode(id: string): void {
    this.removedNodes.add(id);
  }

  updateNode(update: AttackNodeUpdate): void {
    const existing = this.updatedNodes.get(update.id);
    if (!existing) {
      this.updatedNodes.set(update.id, {
        ...update,
        ...(update.attrs ? { attrs: { ...update.attrs } } : {}),
      });
      return;
    }
    const mergedAttrs: Partial<AttackNodeAttributes> | undefined =
      existing.attrs || update.attrs ? { ...existing.attrs, ...update.attrs } : undefined;
    this.updatedNodes.set(update.id, {
      id: update.id,
      ...(update.label !== undefined
        ? { label: update.label }
        : existing.label !== undefined
          ? { label: existing.label }
          : {}),
      ...(update.kind !== undefined
        ? { kind: update.kind }
        : existing.kind !== undefined
          ? { kind: existing.kind }
          : {}),
      ...(mergedAttrs ? { attrs: mergedAttrs } : {}),
      ...(update.source
        ? { source: update.source }
        : existing.source
          ? { source: existing.source }
          : {}),
    });
  }

  addEdge(edge: AttackGraphEdge): void {
    const id = edge.id ?? `${edge.from}->${edge.kind}->${edge.to}`;
    const key = `${id}|${edge.from}|${edge.kind}|${edge.to}`;
    this.addedEdges.set(key, {
      ...edge,
      id,
      ...(edge.attrs ? { attrs: { ...edge.attrs } } : {}),
    });
  }

  removeEdge(rem: AttackEdgeRemoval): void {
    const key = `${rem.id ?? ''}|${rem.from ?? ''}|${rem.kind ?? ''}|${rem.to ?? ''}`;
    if (this.removedEdgeKeys.has(key)) return;
    this.removedEdgeKeys.add(key);
    this.removedEdges.push(rem);
  }

  record(parser: DiffPatchEvidence['parser'], path: string, line: number, summary: string): void {
    this.parsers.add(parser);
    this.sources.push({ parser, path, line: Math.max(1, line), summary });
  }

  ensureInternet(source?: SourceLocation): string {
    const id = 'entrypoint:internet';
    this.addNode({
      id,
      kind: 'entrypoint',
      label: 'Internet',
      attrs: {
        internetExposed: true,
        authRequired: false,
      },
      ...(source ? { source } : {}),
    });
    return id;
  }

  mergeExplicitPatch(patch: GraphPatch): void {
    if (patch.addNodes) {
      for (const node of patch.addNodes) this.addNode(node);
    }
    if (patch.removeNodes) {
      for (const id of patch.removeNodes) this.removeNode(id);
    }
    if (patch.updateNodes) {
      for (const upd of patch.updateNodes) this.updateNode(upd);
    }
    if (patch.addEdges) {
      for (const edge of patch.addEdges) this.addEdge(edge);
    }
    if (patch.removeEdges) {
      for (const rem of patch.removeEdges) this.removeEdge(rem);
    }
    if (
      (patch.addNodes && patch.addNodes.length > 0) ||
      (patch.removeNodes && patch.removeNodes.length > 0) ||
      (patch.updateNodes && patch.updateNodes.length > 0) ||
      (patch.addEdges && patch.addEdges.length > 0) ||
      (patch.removeEdges && patch.removeEdges.length > 0)
    ) {
      this.record('explicit', 'graph-patch', 1, 'Applied explicit GraphPatch directives.');
    }
  }

  build(): ExtractedGraphPatch {
    const addNodes = [...this.addedNodes.values()].sort((a, b) => a.id.localeCompare(b.id));
    const removeNodes = [...this.removedNodes].sort((a, b) => a.localeCompare(b));
    const updateNodes = [...this.updatedNodes.values()].sort((a, b) => a.id.localeCompare(b.id));
    const addEdges = [...this.addedEdges.values()].sort((a, b) => {
      const aKey = `${a.from}|${a.kind}|${a.to}|${a.id ?? ''}`;
      const bKey = `${b.from}|${b.kind}|${b.to}|${b.id ?? ''}`;
      return aKey.localeCompare(bKey);
    });
    const removeEdges = [...this.removedEdges];

    return {
      patch: {
        ...(addNodes.length > 0 ? { addNodes } : {}),
        ...(removeNodes.length > 0 ? { removeNodes } : {}),
        ...(updateNodes.length > 0 ? { updateNodes } : {}),
        ...(addEdges.length > 0 ? { addEdges } : {}),
        ...(removeEdges.length > 0 ? { removeEdges } : {}),
      },
      sources: this.sources,
      parsersTriggered: [...this.parsers].sort(),
    };
  }
}

/**
 * Parse a standard unified git diff string (`diff --git a/... b/...`) into file changes
 * with accurate 1-based line numbers for added and removed lines. Linear time, zero ReDoS.
 */
export function parseUnifiedDiff(unifiedDiff: string): FileDiffInput[] {
  const bounded =
    unifiedDiff.length > MAX_DIFF_BYTES ? unifiedDiff.slice(0, MAX_DIFF_BYTES) : unifiedDiff;
  const lines = bounded.replace(/\r\n?/g, '\n').split('\n');
  const results: FileDiffInput[] = [];

  let currentPath = '';
  let currentStatus: 'added' | 'modified' | 'deleted' | 'renamed' = 'modified';
  let currentDiffLines: string[] = [];

  const flush = (): void => {
    if (!currentPath) return;
    results.push({
      path: sanitizePath(currentPath),
      status: currentStatus,
      diff: currentDiffLines.join('\n'),
    });
    currentPath = '';
    currentStatus = 'modified';
    currentDiffLines = [];
  };

  for (const line of lines) {
    if (line.startsWith('diff --git ')) {
      flush();
      const markerIdx = line.indexOf(' b/');
      if (markerIdx > 0) {
        currentPath = line.slice(markerIdx + 3).trim();
      } else {
        const parts = line.split(' ');
        const last = parts[parts.length - 1] ?? '';
        currentPath = last.startsWith('b/') ? last.slice(2) : last;
      }
      currentDiffLines.push(line);
      continue;
    }
    if (!currentPath && line.startsWith('+++ b/')) {
      currentPath = line.slice('+++ b/'.length).trim();
      currentDiffLines.push(line);
      continue;
    }
    if (line.startsWith('new file mode')) {
      currentStatus = 'added';
    } else if (line.startsWith('deleted file mode')) {
      currentStatus = 'deleted';
    } else if (line.startsWith('rename to ')) {
      currentStatus = 'renamed';
      currentPath = line.slice('rename to '.length).trim();
    }
    if (currentPath) {
      currentDiffLines.push(line);
    }
  }
  flush();
  return results;
}

function extractNumberedLines(file: FileDiffInput): ParsedFileChange {
  const path = sanitizePath(file.path);
  const status = file.status ?? 'modified';
  const added: NumberedLine[] = [];
  const removed: NumberedLine[] = [];
  const postImageLines: NumberedLine[] = [];

  if (typeof file.diff === 'string' && file.diff.length > 0) {
    const rawLines = file.diff.replace(/\r\n?/g, '\n').split('\n');
    let oldLine = 1;
    let newLine = 1;
    let inHunk = false;
    for (let i = 0; i < rawLines.length && i < MAX_LINES_PER_FILE; i += 1) {
      const line = rawLines[i] ?? '';
      if (line.startsWith('@@ ')) {
        // Parse @@ -oldStart,oldCount +newStart,newCount @@ without nested quantifiers
        const match = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
        if (match) {
          oldLine = Number.parseInt(match[1] ?? '1', 10) || 1;
          newLine = Number.parseInt(match[2] ?? '1', 10) || 1;
        }
        inHunk = true;
        continue;
      }
      if (!inHunk) continue;
      if (line.startsWith('+++') || line.startsWith('---')) continue;
      if (line.startsWith('+')) {
        const text = line.slice(1);
        added.push({ line: newLine, text });
        postImageLines.push({ line: newLine, text });
        newLine += 1;
      } else if (line.startsWith('-')) {
        removed.push({ line: oldLine, text: line.slice(1) });
        oldLine += 1;
      } else if (line.startsWith('\\')) {
        continue;
      } else {
        const text = line.startsWith(' ') ? line.slice(1) : line;
        postImageLines.push({ line: newLine, text });
        oldLine += 1;
        newLine += 1;
      }
    }
  } else {
    if (file.addedLines) {
      for (let i = 0; i < file.addedLines.length && i < MAX_LINES_PER_FILE; i += 1) {
        added.push({ line: i + 1, text: file.addedLines[i] ?? '' });
      }
    } else if (typeof file.content === 'string') {
      const contentLines = file.content.replace(/\r\n?/g, '\n').split('\n');
      for (let i = 0; i < contentLines.length && i < MAX_LINES_PER_FILE; i += 1) {
        added.push({ line: i + 1, text: contentLines[i] ?? '' });
      }
    }
    if (file.removedLines) {
      for (let i = 0; i < file.removedLines.length && i < MAX_LINES_PER_FILE; i += 1) {
        removed.push({ line: i + 1, text: file.removedLines[i] ?? '' });
      }
    } else if (typeof file.previousContent === 'string' && !file.content) {
      const prevLines = file.previousContent.replace(/\r\n?/g, '\n').split('\n');
      for (let i = 0; i < prevLines.length && i < MAX_LINES_PER_FILE; i += 1) {
        removed.push({ line: i + 1, text: prevLines[i] ?? '' });
      }
    }
  }

  const derivedFullContent =
    typeof file.content === 'string'
      ? file.content
      : postImageLines.length > 0
        ? postImageLines.map((l) => l.text).join('\n')
        : undefined;

  return {
    path,
    status,
    added,
    removed,
    ...(derivedFullContent !== undefined ? { fullContent: derivedFullContent } : {}),
  };
}

function lineText(lines: readonly NumberedLine[]): string {
  return lines.map((l) => l.text).join('\n');
}

function findFirstLine(lines: readonly NumberedLine[], needle: string): number {
  const lowerNeedle = needle.toLowerCase();
  for (const entry of lines) {
    if (entry.text.toLowerCase().includes(lowerNeedle)) return entry.line;
  }
  return lines[0]?.line ?? 1;
}

function findFirstMatchLine(lines: readonly NumberedLine[], pattern: RegExp): number | null {
  for (const entry of lines) {
    if (pattern.test(entry.text)) return entry.line;
  }
  return null;
}

/* -------------------------------------------------------------------------- */
/* 1. Terraform (.tf, .tf.json) Parser                                        */
/* -------------------------------------------------------------------------- */
function parseTerraformChange(change: ParsedFileChange, builder: PatchBuilder): void {
  const addedText = lineText(change.added);
  const full = change.fullContent ?? addedText;
  const targetStem = slug(stemOf(change.path));

  // Track resource blocks from full/added content
  const resourceRegex = /resource\s+"([a-z0-9_]+)"\s+"([a-zA-Z0-9_-]+)"/g;
  const resources: Array<{ type: string; name: string; line: number }> = [];
  for (const entry of change.added) {
    resourceRegex.lastIndex = 0;
    const m = resourceRegex.exec(entry.text);
    if (m && m[1] && m[2]) {
      resources.push({ type: m[1], name: m[2], line: entry.line });
    }
  }
  const primaryResourceName = resources[0]?.name ?? targetStem;

  // (a) Public CIDR 0.0.0.0/0 or ::/0 ingress rule
  const publicCidrLine = findFirstMatchLine(change.added, /["'](?:0\.0\.0\.0\/0|::\/0)["']/);
  const isSecurityGroup =
    /aws_security_group|google_compute_firewall|azurerm_network_security_rule|ingress/i.test(full);
  if (publicCidrLine !== null && isSecurityGroup) {
    const src: SourceLocation = { path: change.path, line: publicCidrLine };
    const internetId = builder.ensureInternet(src);
    const sgName =
      resources.find((r) => r.type.includes('security_group') || r.type.includes('firewall'))
        ?.name ?? primaryResourceName;
    const svcId = `service:tf:${slug(sgName)}`;
    builder.addNode({
      id: svcId,
      kind: 'service',
      label: `Terraform ${sgName}`,
      attrs: { internetExposed: true, authRequired: false },
      source: src,
    });
    builder.addEdge({
      id: `edge:tf-ingress:${slug(sgName)}`,
      from: internetId,
      to: svcId,
      kind: 'network_allows',
      barrier: 'unauthenticated',
      attrs: { note: 'Public CIDR ingress (0.0.0.0/0 or ::/0)' },
      source: src,
    });
    builder.record(
      'terraform',
      change.path,
      publicCidrLine,
      `Public ingress CIDR added for ${sgName}`
    );
  } else if (
    findFirstMatchLine(change.removed, /["'](?:0\.0\.0\.0\/0|::\/0)["']/) !== null &&
    publicCidrLine === null
  ) {
    const removedLine = findFirstMatchLine(change.removed, /["'](?:0\.0\.0\.0\/0|::\/0)["']/) ?? 1;
    builder.removeEdge({
      id: `edge:tf-ingress:${slug(primaryResourceName)}`,
      from: 'entrypoint:internet',
      to: `service:tf:${slug(primaryResourceName)}`,
      kind: 'network_allows',
    });
    builder.updateNode({
      id: `service:tf:${slug(primaryResourceName)}`,
      attrs: { internetExposed: false },
      source: { path: change.path, line: removedLine },
    });
    builder.record(
      'terraform',
      change.path,
      removedLine,
      `Removed public ingress CIDR on ${primaryResourceName}`
    );
  }

  // (b) Public S3 / GCS storage bucket
  const publicBucketLine = findFirstMatchLine(
    change.added,
    /acl\s*=\s*"public-read(?:-write)?"|block_public_acls\s*=\s*false|block_public_policy\s*=\s*false|restrict_public_buckets\s*=\s*false|allUsers|allAuthenticatedUsers/i
  );
  if (publicBucketLine !== null) {
    const src: SourceLocation = { path: change.path, line: publicBucketLine };
    const internetId = builder.ensureInternet(src);
    const bucketRes = resources.find((r) => r.type.includes('bucket'))?.name ?? primaryResourceName;
    const bucketMatch = /bucket\s*=\s*"([a-zA-Z0-9._-]+)"/.exec(full);
    const bucketName = bucketMatch?.[1] ?? bucketRes;
    const sensitivity = inferSensitivity(bucketName, 'high');
    const bucketId = `bucket:${slug(bucketName)}`;
    builder.addNode({
      id: bucketId,
      kind: 'bucket',
      label: `Bucket ${bucketName}`,
      attrs: {
        publicAccess: true,
        internetExposed: true,
        authRequired: false,
        sensitivity,
      },
      source: src,
    });
    builder.addEdge({
      id: `edge:tf-public-bucket:${slug(bucketName)}`,
      from: internetId,
      to: bucketId,
      kind: 'reads_data',
      barrier: 'unauthenticated',
      attrs: { note: 'Public bucket ACL or disabled public access block' },
      source: src,
    });
    builder.record(
      'terraform',
      change.path,
      publicBucketLine,
      `Public storage access enabled on bucket ${bucketName}`
    );
  } else if (
    findFirstMatchLine(
      change.added,
      /block_public_acls\s*=\s*true|block_public_policy\s*=\s*true|restrict_public_buckets\s*=\s*true/i
    ) !== null &&
    findFirstMatchLine(
      change.removed,
      /block_public_acls\s*=\s*false|block_public_policy\s*=\s*false|acl\s*=\s*"public-read/i
    ) !== null
  ) {
    const line = findFirstLine(change.added, 'block_public');
    const bucketMatch = /bucket\s*=\s*"([a-zA-Z0-9._-]+)"/.exec(full);
    const bucketName = bucketMatch?.[1] ?? primaryResourceName;
    const bucketId = `bucket:${slug(bucketName)}`;
    builder.updateNode({
      id: bucketId,
      attrs: { publicAccess: false, internetExposed: false },
      source: { path: change.path, line },
    });
    builder.removeEdge({
      id: `edge:tf-public-bucket:${slug(bucketName)}`,
      from: 'entrypoint:internet',
      to: bucketId,
      kind: 'reads_data',
    });
    builder.record('terraform', change.path, line, `Hardened public access block on ${bucketName}`);
  }

  // (c) Public RDS / database instance
  const publicDbLine = findFirstMatchLine(change.added, /publicly_accessible\s*=\s*true/i);
  if (publicDbLine !== null) {
    const src: SourceLocation = { path: change.path, line: publicDbLine };
    const internetId = builder.ensureInternet(src);
    const dbRes =
      resources.find((r) => r.type.includes('db_') || r.type.includes('rds'))?.name ??
      primaryResourceName;
    const unencrypted = /storage_encrypted\s*=\s*false/i.test(full);
    const dbId = `datastore:${slug(dbRes)}`;
    builder.addNode({
      id: dbId,
      kind: 'datastore',
      label: `Datastore ${dbRes}`,
      attrs: {
        internetExposed: true,
        publicAccess: true,
        sensitivity: inferSensitivity(dbRes, 'critical'),
        ...(unencrypted ? { encryptionAtRest: false } : {}),
      },
      source: src,
    });
    builder.addEdge({
      id: `edge:tf-public-db:${slug(dbRes)}`,
      from: internetId,
      to: dbId,
      kind: 'network_allows',
      barrier: 'unauthenticated',
      attrs: { note: 'publicly_accessible = true on database resource' },
      source: src,
    });
    builder.record(
      'terraform',
      change.path,
      publicDbLine,
      `Public database accessibility enabled on ${dbRes}`
    );
  }

  // (d) Terraform IAM wildcard policy / AdministratorAccess / cross-account Principal "*"
  const iamWildcardLine = findFirstMatchLine(
    change.added,
    /AdministratorAccess|"Action"\s*:\s*"\*"|actions\s*=\s*\[\s*"\*"\s*\]|identifiers\s*=\s*\[\s*"\*"\s*\]|"Principal"\s*:\s*"\*"/i
  );
  if (iamWildcardLine !== null) {
    const src: SourceLocation = { path: change.path, line: iamWildcardLine };
    const roleRes = resources.find((r) => r.type.includes('iam'))?.name ?? primaryResourceName;
    const roleId = `role:tf:${slug(roleRes)}`;
    const hasWildcardPrincipal =
      /identifiers\s*=\s*\[\s*"\*"\s*\]|"Principal"\s*:\s*"\*"|"AWS"\s*:\s*"\*"/i.test(addedText);
    const hasWildcardAction =
      /AdministratorAccess|"Action"\s*:\s*"\*"|actions\s*=\s*\[\s*"\*"\s*\]/i.test(addedText);

    builder.addNode({
      id: roleId,
      kind: 'role',
      label: `IAM ${roleRes}`,
      attrs: {
        privilegeLevel: hasWildcardAction ? 'admin' : 'elevated',
        wildcardActions: hasWildcardAction,
        wildcardPrincipal: hasWildcardPrincipal,
        mfaRequired: /MultiFactorAuthPresent/i.test(full),
      },
      source: src,
    });

    if (hasWildcardPrincipal) {
      const internetId = builder.ensureInternet(src);
      builder.addEdge({
        id: `edge:tf-wildcard-trust:${slug(roleRes)}`,
        from: internetId,
        to: roleId,
        kind: 'cross_account_trust',
        barrier: 'unauthenticated',
        attrs: { wildcardPrincipal: true, principal: '*' },
        source: src,
      });
    }

    if (hasWildcardAction) {
      const secretId = `secret:tf:${slug(roleRes)}-account-secrets`;
      builder.addNode({
        id: secretId,
        kind: 'secret',
        label: `${roleRes} account secrets`,
        attrs: { sensitivity: 'critical' },
        source: src,
      });
      builder.addEdge({
        id: `edge:tf-admin-secrets:${slug(roleRes)}`,
        from: roleId,
        to: secretId,
        kind: 'reads_secret',
        barrier: 'unauthenticated',
        attrs: { actions: ['*'] },
        source: src,
      });
    }

    builder.record(
      'terraform',
      change.path,
      iamWildcardLine,
      `Privileged or wildcard IAM grant added for ${roleRes}`
    );
  }
}

/* -------------------------------------------------------------------------- */
/* 2. Kubernetes Manifest Parser                                              */
/* -------------------------------------------------------------------------- */
function parseKubernetesChange(change: ParsedFileChange, builder: PatchBuilder): void {
  const full = change.fullContent ?? lineText(change.added);
  const addedText = lineText(change.added);
  const removedText = lineText(change.removed);

  // Extract metadata name if present
  const nameMatch = /^\s*name:\s*["']?([a-zA-Z0-9._-]+)["']?/m.exec(full);
  const resourceName = nameMatch?.[1] ?? stemOf(change.path);
  const resourceSlug = slug(resourceName);

  // (a) ClusterRoleBinding / RoleBinding to cluster-admin or wildcard role
  const isRoleBinding = /kind:\s*(?:ClusterRoleBinding|RoleBinding)\b/.test(full);
  const adminRefLine = findFirstMatchLine(
    change.added,
    /name:\s*["']?cluster-admin["']?|verbs:\s*\[\s*["']\*["']\s*\]|resources:\s*\[\s*["']\*["']\s*\]/
  );
  if (isRoleBinding || adminRefLine !== null) {
    const line = adminRefLine ?? findFirstLine(change.added, 'RoleBinding');
    const src: SourceLocation = { path: change.path, line };
    const isUnauthSubject = /system:unauthenticated|system:anonymous/.test(full);
    const subjectMatch = /kind:\s*ServiceAccount[\s\S]{0,120}?name:\s*([a-zA-Z0-9._-]+)/.exec(full);
    const subjectName =
      subjectMatch?.[1] ?? (isUnauthSubject ? 'system-unauthenticated' : resourceName);
    const identityId = isUnauthSubject
      ? builder.ensureInternet(src)
      : `identity:k8s:${slug(subjectName)}`;
    if (!isUnauthSubject) {
      builder.addNode({
        id: identityId,
        kind: 'identity',
        label: `K8s SA ${subjectName}`,
        attrs: { privilegeLevel: 'elevated' },
        source: src,
      });
    }
    const roleId = `role:k8s:${resourceSlug}-cluster-admin`;
    const secretId = 'secret:k8s:cluster-secrets';
    builder.addNode({
      id: roleId,
      kind: 'role',
      label: `K8s cluster-admin (${resourceName})`,
      attrs: {
        privilegeLevel: 'cluster_admin',
        clusterAdmin: true,
        wildcardActions: true,
      },
      source: src,
    });
    builder.addNode({
      id: secretId,
      kind: 'secret',
      label: 'Cluster Secrets',
      attrs: { sensitivity: 'critical' },
      source: src,
    });
    builder.addEdge({
      id: `edge:k8s-crb:${resourceSlug}`,
      from: identityId,
      to: roleId,
      kind: 'assumes_role',
      barrier: isUnauthSubject ? 'unauthenticated' : 'authenticated',
      source: src,
    });
    builder.addEdge({
      id: `edge:k8s-admin-secrets:${resourceSlug}`,
      from: roleId,
      to: secretId,
      kind: 'reads_secret',
      barrier: 'unauthenticated',
      source: src,
    });
    builder.record(
      'kubernetes',
      change.path,
      line,
      `Privileged Kubernetes RBAC binding added for ${resourceName}`
    );
  }

  // (b) Ingress or LoadBalancer/NodePort Service
  const isIngress = /\bkind:\s*Ingress\b/.test(full);
  const lbLine = findFirstMatchLine(change.added, /type:\s*["']?(?:LoadBalancer|NodePort)["']?/);
  if (isIngress || lbLine !== null) {
    const line = lbLine ?? findFirstLine(change.added, 'Ingress');
    const src: SourceLocation = { path: change.path, line };
    const internetId = builder.ensureInternet(src);
    const hasAuthAnnotation = /auth-url|auth-signin|auth-tls-secret|oauth2/i.test(full);
    const routePathMatch = /^\s*path:\s*["']?(\/[^\s"']*)["']?/m.exec(full);
    const routePath = routePathMatch?.[1] ?? `/${resourceName}`;
    const routeId = `route:k8s:${resourceSlug}`;
    const svcMatch = /service:\s*\n\s*name:\s*([a-zA-Z0-9._-]+)/.exec(full);
    const targetSvcName = svcMatch?.[1] ?? resourceName;
    const svcId = `service:k8s:${slug(targetSvcName)}`;

    builder.addNode({
      id: routeId,
      kind: 'route',
      label: `Ingress ${routePath}`,
      attrs: {
        internetExposed: true,
        authRequired: hasAuthAnnotation,
      },
      source: src,
    });
    builder.addNode({
      id: svcId,
      kind: 'service',
      label: `Service ${targetSvcName}`,
      attrs: { internetExposed: true, authRequired: hasAuthAnnotation },
      source: src,
    });
    builder.addEdge({
      id: `edge:k8s-expose:${resourceSlug}`,
      from: internetId,
      to: routeId,
      kind: 'exposes',
      barrier: hasAuthAnnotation ? 'authenticated' : 'unauthenticated',
      source: src,
    });
    builder.addEdge({
      id: `edge:k8s-route:${resourceSlug}`,
      from: routeId,
      to: svcId,
      kind: 'routes_to',
      barrier: hasAuthAnnotation ? 'authenticated' : 'unauthenticated',
      source: src,
    });
    builder.record(
      'kubernetes',
      change.path,
      line,
      `Public Kubernetes ${isIngress ? 'Ingress' : 'LoadBalancer/NodePort'} exposed for ${targetSvcName}`
    );
  }

  // (c) Container escape posture: privileged: true, hostNetwork: true, hostPID: true, docker.sock mount
  const escapeLine = findFirstMatchLine(
    change.added,
    /\b(?:privileged|hostNetwork|hostPID|hostIPC):\s*true\b|\/var\/run\/docker\.sock/
  );
  if (escapeLine !== null) {
    const src: SourceLocation = { path: change.path, line: escapeLine };
    const isPriv = /\bprivileged:\s*true\b/.test(addedText);
    const isHostNet = /\bhostNetwork:\s*true\b/.test(addedText);
    const isHostPid = /\bhostPID:\s*true\b/.test(addedText);
    const hasDockerSock = addedText.includes('/var/run/docker.sock');

    const workloadId = `service:k8s:${resourceSlug}`;
    const hostId = `host:k8s-node:${resourceSlug}`;
    const hostSecretId = `secret:k8s-host:${resourceSlug}-node-creds`;

    builder.addNode({
      id: workloadId,
      kind: 'service',
      label: `K8s workload ${resourceName}`,
      attrs: {
        privileged: isPriv,
        hostNetwork: isHostNet,
        hostPid: isHostPid,
        dockerSocketMounted: hasDockerSock,
      },
      source: src,
    });
    builder.addNode({
      id: hostId,
      kind: 'host',
      label: `Kubernetes Node (${resourceName})`,
      attrs: { privilegeLevel: 'root' },
      source: src,
    });
    builder.addNode({
      id: hostSecretId,
      kind: 'secret',
      label: 'Kubelet & Host Credentials',
      attrs: { sensitivity: 'critical' },
      source: src,
    });
    builder.addEdge({
      id: `edge:k8s-escape:${resourceSlug}`,
      from: workloadId,
      to: hostId,
      kind: 'can_exec',
      barrier: 'unauthenticated',
      attrs: { note: 'Privileged/hostNetwork container escape vector' },
      source: src,
    });
    builder.addEdge({
      id: `edge:k8s-host-secret:${resourceSlug}`,
      from: hostId,
      to: hostSecretId,
      kind: 'reads_secret',
      barrier: 'unauthenticated',
      source: src,
    });
    builder.record(
      'kubernetes',
      change.path,
      escapeLine,
      `Privileged/host-level container escape posture added on ${resourceName}`
    );
  } else if (
    /\b(?:privileged|hostNetwork|hostPID):\s*true\b/.test(removedText) &&
    /\b(?:privileged|hostNetwork|hostPID):\s*false\b/.test(addedText)
  ) {
    const line = findFirstLine(change.added, 'false');
    const workloadId = `service:k8s:${resourceSlug}`;
    builder.updateNode({
      id: workloadId,
      attrs: { privileged: false, hostNetwork: false, hostPid: false },
      source: { path: change.path, line },
    });
    builder.removeEdge({
      id: `edge:k8s-escape:${resourceSlug}`,
      from: workloadId,
      to: `host:k8s-node:${resourceSlug}`,
      kind: 'can_exec',
    });
    builder.record(
      'kubernetes',
      change.path,
      line,
      `Hardened container privilege settings on ${resourceName}`
    );
  }
}

/* -------------------------------------------------------------------------- */
/* 3. Docker Compose Parser                                                   */
/* -------------------------------------------------------------------------- */
function parseDockerComposeChange(change: ParsedFileChange, builder: PatchBuilder): void {
  const addedText = lineText(change.added);
  const serviceSlug = slug(stemOf(change.path));
  const svcId = `service:compose:${serviceSlug}`;

  // Detect 0.0.0.0:port:port or bare "8080:8080" public port bindings (excluding 127.0.0.1:)
  let exposedPortLine: number | null = null;
  for (const entry of change.added) {
    const trimmed = entry.text.trim();
    if (trimmed.startsWith('#')) continue;
    if (
      /0\.0\.0\.0:\d+:\d+/.test(trimmed) ||
      (/^-\s*["']?\d{2,5}:\d{2,5}["']?/.test(trimmed) && !trimmed.includes('127.0.0.1'))
    ) {
      exposedPortLine = entry.line;
      break;
    }
  }

  if (exposedPortLine !== null) {
    const src: SourceLocation = { path: change.path, line: exposedPortLine };
    const internetId = builder.ensureInternet(src);
    builder.addNode({
      id: svcId,
      kind: 'service',
      label: `Compose service (${serviceSlug})`,
      attrs: { internetExposed: true, authRequired: false },
      source: src,
    });
    builder.addEdge({
      id: `edge:compose-port:${serviceSlug}`,
      from: internetId,
      to: svcId,
      kind: 'exposes',
      barrier: 'unauthenticated',
      attrs: { note: 'Public host port binding in Docker Compose' },
      source: src,
    });
    builder.record(
      'docker-compose',
      change.path,
      exposedPortLine,
      `Public port binding exposed on ${serviceSlug}`
    );
  }

  // Detect privileged: true, network_mode: host, docker.sock mount
  const privLine = findFirstMatchLine(
    change.added,
    /\bprivileged:\s*true\b|\bnetwork_mode:\s*["']?host["']?\b|\/var\/run\/docker\.sock/
  );
  if (privLine !== null) {
    const src: SourceLocation = { path: change.path, line: privLine };
    const hostId = `host:docker:${serviceSlug}`;
    const secretId = `secret:docker-host:${serviceSlug}-creds`;
    builder.addNode({
      id: svcId,
      kind: 'service',
      label: `Compose service (${serviceSlug})`,
      attrs: {
        privileged: /\bprivileged:\s*true\b/.test(addedText),
        hostNetwork: /\bnetwork_mode:\s*["']?host["']?\b/.test(addedText),
        dockerSocketMounted: addedText.includes('/var/run/docker.sock'),
      },
      source: src,
    });
    builder.addNode({
      id: hostId,
      kind: 'host',
      label: `Docker Host (${serviceSlug})`,
      attrs: { privilegeLevel: 'root' },
      source: src,
    });
    builder.addNode({
      id: secretId,
      kind: 'secret',
      label: 'Host Docker Daemon & Secrets',
      attrs: { sensitivity: 'critical' },
      source: src,
    });
    builder.addEdge({
      id: `edge:compose-escape:${serviceSlug}`,
      from: svcId,
      to: hostId,
      kind: 'can_exec',
      barrier: 'unauthenticated',
      source: src,
    });
    builder.addEdge({
      id: `edge:compose-host-secret:${serviceSlug}`,
      from: hostId,
      to: secretId,
      kind: 'reads_secret',
      barrier: 'unauthenticated',
      source: src,
    });
    builder.record(
      'docker-compose',
      change.path,
      privLine,
      `Privileged or host-socket Docker Compose configuration on ${serviceSlug}`
    );
  }

  // Detect mounted secrets in compose
  const secretMountLine = findFirstMatchLine(
    change.added,
    /\/run\/secrets\/|\.aws|\.ssh|secrets:|_SECRET|_TOKEN|_KEY/
  );
  if (secretMountLine !== null) {
    const src: SourceLocation = { path: change.path, line: secretMountLine };
    const secretId = `secret:compose:${serviceSlug}-mounted`;
    builder.addNode({
      id: svcId,
      kind: 'service',
      label: `Compose service (${serviceSlug})`,
      attrs: {},
      source: src,
    });
    builder.addNode({
      id: secretId,
      kind: 'secret',
      label: `Mounted Secret (${serviceSlug})`,
      attrs: { sensitivity: 'critical' },
      source: src,
    });
    builder.addEdge({
      id: `edge:compose-secret:${serviceSlug}`,
      from: svcId,
      to: secretId,
      kind: 'reads_secret',
      barrier: 'unauthenticated',
      source: src,
    });
    builder.record(
      'docker-compose',
      change.path,
      secretMountLine,
      `Secret mount detected on ${serviceSlug}`
    );
  }
}

/* -------------------------------------------------------------------------- */
/* 4. GitHub Actions Workflow Parser                                          */
/* -------------------------------------------------------------------------- */
function parseGitHubActionsChange(change: ParsedFileChange, builder: PatchBuilder): void {
  const full = change.fullContent ?? lineText(change.added);
  const addedText = lineText(change.added);
  const wfSlug = slug(stemOf(change.path));
  const wfId = `service:gha:${wfSlug}`;

  const untrustedTriggerLine = findFirstMatchLine(
    change.added,
    /\b(?:pull_request_target|workflow_run|issue_comment)\s*:/
  );
  const hasUntrustedTrigger =
    untrustedTriggerLine !== null ||
    /\b(?:pull_request_target|workflow_run|issue_comment)\s*:/.test(full);

  const writeAllLine = findFirstMatchLine(change.added, /\bpermissions:\s*write-all\b/);
  const oidcLine = findFirstMatchLine(
    change.added,
    /\bid-token:\s*write\b|configure-aws-credentials|google-github-actions\/auth|azure\/login/
  );

  // Extract referenced secrets (${{ secrets.NAME }}) without backtracking
  const secretRefs: Array<{ name: string; line: number }> = [];
  const secretRegex = /secrets\.([A-Z0-9_]{2,80})/g;
  for (const entry of change.added) {
    secretRegex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = secretRegex.exec(entry.text)) !== null) {
      if (m[1]) secretRefs.push({ name: m[1], line: entry.line });
    }
  }

  if (
    untrustedTriggerLine !== null ||
    writeAllLine !== null ||
    oidcLine !== null ||
    secretRefs.length > 0
  ) {
    const firstLine = untrustedTriggerLine ?? writeAllLine ?? oidcLine ?? secretRefs[0]?.line ?? 1;
    const src: SourceLocation = { path: change.path, line: firstLine };

    const triggerMatch = /\b(pull_request_target|workflow_run|issue_comment)\s*:/.exec(full);
    const triggerName = triggerMatch?.[1];

    builder.addNode({
      id: wfId,
      kind: 'service',
      label: `Workflow ${basenameOf(change.path)}`,
      attrs: {
        internetExposed: hasUntrustedTrigger,
        authRequired: !hasUntrustedTrigger,
        ciUntrustedTrigger: hasUntrustedTrigger,
        ...(triggerName ? { trigger: triggerName } : {}),
        ...(writeAllLine !== null ? { privilegeLevel: 'admin' } : {}),
      },
      source: src,
    });

    if (hasUntrustedTrigger) {
      const prEntryId = `entrypoint:pr:${wfSlug}`;
      builder.addNode({
        id: prEntryId,
        kind: 'entrypoint',
        label: `Untrusted PR (${triggerName ?? 'pull_request_target'})`,
        attrs: {
          internetExposed: true,
          authRequired: false,
          ciUntrustedTrigger: true,
          ...(triggerName ? { trigger: triggerName } : {}),
        },
        source: src,
      });
      builder.addEdge({
        id: `edge:gha-trigger:${wfSlug}`,
        from: prEntryId,
        to: wfId,
        kind: 'exposes',
        barrier: 'unauthenticated',
        source: src,
      });
      builder.record(
        'github-actions',
        change.path,
        untrustedTriggerLine ?? firstLine,
        `Untrusted CI trigger (${triggerName ?? 'pull_request_target'}) on ${basenameOf(change.path)}`
      );
    }

    if (writeAllLine !== null || oidcLine !== null) {
      const roleLine = oidcLine ?? writeAllLine ?? firstLine;
      const roleSrc: SourceLocation = { path: change.path, line: roleLine };
      const roleId = `role:gha:${wfSlug}-deploy`;
      builder.addNode({
        id: roleId,
        kind: 'role',
        label: oidcLine !== null ? `Cloud OIDC Role (${wfSlug})` : `GitHub write-all (${wfSlug})`,
        attrs: {
          privilegeLevel: 'admin',
          environment: 'production',
          wildcardActions: writeAllLine !== null,
        },
        source: roleSrc,
      });
      builder.addEdge({
        id: `edge:gha-role:${wfSlug}`,
        from: wfId,
        to: roleId,
        kind: 'assumes_role',
        barrier: hasUntrustedTrigger ? 'unauthenticated' : 'authenticated',
        source: roleSrc,
      });
      builder.record(
        'github-actions',
        change.path,
        roleLine,
        `Privileged CI role/permissions (${oidcLine !== null ? 'OIDC cloud role' : 'write-all'}) in ${basenameOf(change.path)}`
      );
    }

    for (const ref of secretRefs) {
      const secSrc: SourceLocation = { path: change.path, line: ref.line };
      const secId = `secret:gha:${slug(ref.name)}`;
      const sensitivity = inferSensitivity(ref.name, 'high');
      builder.addNode({
        id: secId,
        kind: 'secret',
        label: `Secret ${ref.name}`,
        attrs: { sensitivity },
        source: secSrc,
      });
      builder.addEdge({
        id: `edge:gha-secret:${wfSlug}:${slug(ref.name)}`,
        from: wfId,
        to: secId,
        kind: 'reads_secret',
        barrier: 'unauthenticated',
        source: secSrc,
      });
      builder.record(
        'github-actions',
        change.path,
        ref.line,
        `Workflow ${basenameOf(change.path)} reads secret ${ref.name}`
      );
    }
  } else if (
    /\bpull_request_target\s*:/.test(lineText(change.removed)) &&
    /\bpull_request\s*:/.test(addedText)
  ) {
    const line = findFirstLine(change.added, 'pull_request');
    builder.removeEdge({
      id: `edge:gha-trigger:${wfSlug}`,
      from: `entrypoint:pr:${wfSlug}`,
      to: wfId,
      kind: 'exposes',
    });
    builder.updateNode({
      id: wfId,
      attrs: { ciUntrustedTrigger: false, internetExposed: false, trigger: 'pull_request' },
      source: { path: change.path, line },
    });
    builder.record(
      'github-actions',
      change.path,
      line,
      `Replaced pull_request_target with pull_request in ${basenameOf(change.path)}`
    );
  }
}

/* -------------------------------------------------------------------------- */
/* 5. IAM JSON Policy Parser                                                  */
/* -------------------------------------------------------------------------- */
function parseIamJsonChange(change: ParsedFileChange, builder: PatchBuilder): void {
  const full = change.fullContent ?? lineText(change.added);
  const addedText = lineText(change.added);
  const policySlug = slug(stemOf(change.path));

  const allowLine = findFirstMatchLine(change.added, /"Effect"\s*:\s*"Allow"/);
  const hasAllow = allowLine !== null || /"Effect"\s*:\s*"Allow"/.test(full);
  if (!hasAllow) return;

  const wildcardActionLine = findFirstMatchLine(
    change.added,
    /"Action"\s*:\s*(?:"\*"|\[\s*"\*"|"[^"]*:\*")/
  );
  const wildcardResourceLine = findFirstMatchLine(
    change.added,
    /"Resource"\s*:\s*(?:"\*"|\[\s*"\*")/
  );
  const wildcardPrincipalLine = findFirstMatchLine(
    change.added,
    /"Principal"\s*:\s*(?:"\*"|\{\s*"AWS"\s*:\s*"\*")|"AWS"\s*:\s*"\*"/
  );

  if (
    wildcardActionLine === null &&
    wildcardPrincipalLine === null &&
    wildcardResourceLine === null
  ) {
    return;
  }

  const line =
    wildcardPrincipalLine ?? wildcardActionLine ?? wildcardResourceLine ?? allowLine ?? 1;
  const src: SourceLocation = { path: change.path, line };
  const roleId = `role:iam:${policySlug}`;
  const isWildcardAction =
    wildcardActionLine !== null || /"Action"\s*:\s*(?:"\*"|\[\s*"\*")/.test(full);
  const isWildcardPrincipal =
    wildcardPrincipalLine !== null ||
    /"Principal"\s*:\s*(?:"\*"|\{\s*"AWS"\s*:\s*"\*")|"AWS"\s*:\s*"\*"/.test(full);
  const hasMfaCondition = /MultiFactorAuthPresent["']?\s*:\s*["']?true/i.test(full);

  builder.addNode({
    id: roleId,
    kind: 'role',
    label: `IAM Policy ${policySlug}`,
    attrs: {
      privilegeLevel: isWildcardAction ? 'admin' : 'elevated',
      wildcardActions: isWildcardAction,
      wildcardPrincipal: isWildcardPrincipal,
      mfaRequired: hasMfaCondition,
    },
    source: src,
  });

  if (isWildcardPrincipal) {
    const internetId = builder.ensureInternet(src);
    builder.addEdge({
      id: `edge:iam-wildcard-principal:${policySlug}`,
      from: internetId,
      to: roleId,
      kind: 'cross_account_trust',
      barrier: 'unauthenticated',
      attrs: { wildcardPrincipal: true, principal: '*' },
      source: src,
    });
  }

  if (isWildcardAction || /secretsmanager|kms|s3|rds|dynamodb|sts:AssumeRole/i.test(addedText)) {
    const jewelId = `crown_jewel:iam:${policySlug}-wildcard-target`;
    builder.addNode({
      id: jewelId,
      kind: 'crown_jewel',
      label: `Wildcard Resource Target (${policySlug})`,
      attrs: { sensitivity: 'critical' },
      source: src,
    });
    const edgeKind: AttackEdgeKind = /secretsmanager|kms/i.test(addedText)
      ? 'reads_secret'
      : 'writes_data';
    builder.addEdge({
      id: `edge:iam-allow:${policySlug}`,
      from: roleId,
      to: jewelId,
      kind: edgeKind,
      barrier: hasMfaCondition ? 'authenticated' : 'unauthenticated',
      attrs: { actions: isWildcardAction ? ['*'] : ['elevated'] },
      source: src,
    });
  }

  builder.record(
    'iam-json',
    change.path,
    line,
    `Permissive IAM JSON statement added in ${basenameOf(change.path)}`
  );
}

/* -------------------------------------------------------------------------- */
/* 6. Nginx / Caddy / Netlify CORS & Ingress Parser                           */
/* -------------------------------------------------------------------------- */
function parseCorsIngressChange(change: ParsedFileChange, builder: PatchBuilder): void {
  const full = change.fullContent ?? lineText(change.added);
  const routeSlug = slug(stemOf(change.path));
  const routeId = `route:ingress:${routeSlug}`;

  const corsOriginLine = findFirstMatchLine(
    change.added,
    /Access-Control-Allow-Origin\s*[:= ]+\s*["']?\*["']?/i
  );
  const corsCredsLine = findFirstMatchLine(
    change.added,
    /Access-Control-Allow-Credentials\s*[:= ]+\s*["']?true["']?/i
  );

  const hasWildcardCors =
    corsOriginLine !== null || /Access-Control-Allow-Origin\s*[:= ]+\s*["']?\*["']?/i.test(full);
  const hasCredsCors =
    corsCredsLine !== null ||
    /Access-Control-Allow-Credentials\s*[:= ]+\s*["']?true["']?/i.test(full);

  if (hasWildcardCors && (corsOriginLine !== null || corsCredsLine !== null)) {
    const line = corsOriginLine ?? corsCredsLine ?? 1;
    const src: SourceLocation = { path: change.path, line };
    const internetId = builder.ensureInternet(src);
    const hasAuthHints =
      /Authorization|Cookie|auth_request|jwt|session|\/api\/|\/admin\//i.test(full) || hasCredsCors;

    builder.addNode({
      id: routeId,
      kind: 'route',
      label: `Ingress CORS (${basenameOf(change.path)})`,
      attrs: {
        internetExposed: true,
        authRequired: hasAuthHints,
        corsWildcard: true,
        corsAllowCredentials: hasCredsCors,
        usesCredentials: hasCredsCors,
      },
      source: src,
    });
    builder.addEdge({
      id: `edge:cors-expose:${routeSlug}`,
      from: internetId,
      to: routeId,
      kind: 'exposes',
      barrier: hasAuthHints ? 'authenticated' : 'unauthenticated',
      source: src,
    });
    builder.record(
      'cors-ingress',
      change.path,
      line,
      `Wildcard CORS${hasCredsCors ? ' with credentials' : ''} configured in ${basenameOf(change.path)}`
    );
  }

  // Detect auth_request off (disabling ingress authentication)
  const authOffLine = findFirstMatchLine(change.added, /\bauth_request\s+off\b/i);
  if (authOffLine !== null) {
    const src: SourceLocation = { path: change.path, line: authOffLine };
    const internetId = builder.ensureInternet(src);
    builder.addNode({
      id: routeId,
      kind: 'route',
      label: `Ingress (${basenameOf(change.path)})`,
      attrs: { internetExposed: true, authRequired: false },
      source: src,
    });
    builder.addEdge({
      id: `edge:ingress-noauth:${routeSlug}`,
      from: internetId,
      to: routeId,
      kind: 'exposes',
      barrier: 'unauthenticated',
      attrs: { note: 'auth_request off disables ingress auth' },
      source: src,
    });
    builder.record(
      'cors-ingress',
      change.path,
      authOffLine,
      `Ingress auth disabled in ${basenameOf(change.path)}`
    );
  }
}

/* -------------------------------------------------------------------------- */
/* 7. Supabase RLS SQL & config.toml Parser                                   */
/* -------------------------------------------------------------------------- */
function parseSupabaseChange(change: ParsedFileChange, builder: PatchBuilder): void {
  const lowerPath = change.path.toLowerCase();

  // (a) supabase/config.toml: verify_jwt = false / true
  if (lowerPath.endsWith('config.toml')) {
    const full = change.fullContent ?? lineText(change.added);
    let activeFn = 'edge-function';
    const lines = full.replace(/\r\n?/g, '\n').split('\n');
    const fnByLine = new Map<number, string>();
    for (let i = 0; i < lines.length; i += 1) {
      const m = /^\s*\[functions\.([a-zA-Z0-9_-]+)\]/.exec(lines[i] ?? '');
      if (m && m[1]) activeFn = m[1];
      fnByLine.set(i + 1, activeFn);
    }

    for (const entry of change.added) {
      if (/\bverify_jwt\s*=\s*false\b/i.test(entry.text)) {
        const fnName = fnByLine.get(entry.line) ?? activeFn;
        const src: SourceLocation = { path: change.path, line: entry.line };
        const internetId = builder.ensureInternet(src);
        const fnId = `route:supabase-fn:${slug(fnName)}`;
        builder.addNode({
          id: fnId,
          kind: 'route',
          label: `Edge Function ${fnName}`,
          attrs: { internetExposed: true, authRequired: false },
          source: src,
        });
        builder.addEdge({
          id: `edge:supabase-fn-expose:${slug(fnName)}`,
          from: internetId,
          to: fnId,
          kind: 'exposes',
          barrier: 'unauthenticated',
          attrs: { note: 'verify_jwt = false' },
          source: src,
        });
        builder.record(
          'supabase',
          change.path,
          entry.line,
          `Supabase edge function ${fnName} disables JWT verification (verify_jwt = false)`
        );
      } else if (/\bverify_jwt\s*=\s*true\b/i.test(entry.text)) {
        const fnName = fnByLine.get(entry.line) ?? activeFn;
        const fnId = `route:supabase-fn:${slug(fnName)}`;
        builder.updateNode({
          id: fnId,
          attrs: { authRequired: true },
          source: { path: change.path, line: entry.line },
        });
        builder.addEdge({
          id: `edge:supabase-fn-expose:${slug(fnName)}`,
          from: 'entrypoint:internet',
          to: fnId,
          kind: 'exposes',
          barrier: 'authenticated',
          attrs: { note: 'verify_jwt = true' },
          source: { path: change.path, line: entry.line },
        });
        builder.record(
          'supabase',
          change.path,
          entry.line,
          `Supabase edge function ${fnName} enables JWT verification (verify_jwt = true)`
        );
      }
    }
    return;
  }

  // (b) SQL migrations: USING (true), DISABLE ROW LEVEL SECURITY, GRANT ... TO anon/public
  const addedText = lineText(change.added);
  const fullSql = change.fullContent ?? addedText;

  // Find table names mentioned near permissive RLS statements
  const findTableInText = (text: string): string => {
    const m =
      /\b(?:ON|TABLE)\s+(?:public\.)?([a-zA-Z0-9_]+)/i.exec(text) ??
      /\bFROM\s+(?:public\.)?([a-zA-Z0-9_]+)/i.exec(text);
    return m?.[1] ?? stemOf(change.path);
  };

  const usingTrueLine = findFirstMatchLine(
    change.added,
    /\bUSING\s*\(\s*true\s*\)|\bWITH\s+CHECK\s*\(\s*true\s*\)/i
  );
  const disableRlsLine = findFirstMatchLine(change.added, /\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i);
  const grantAnonLine = findFirstMatchLine(
    change.added,
    /\bGRANT\s+(?:ALL|SELECT|INSERT|UPDATE|DELETE|EXECUTE)\b[^;]*\bTO\s+(?:anon|public)\b/i
  );

  if (usingTrueLine !== null || disableRlsLine !== null || grantAnonLine !== null) {
    const line = usingTrueLine ?? disableRlsLine ?? grantAnonLine ?? 1;
    const src: SourceLocation = { path: change.path, line };
    const internetId = builder.ensureInternet(src);
    const tableName = findTableInText(addedText || fullSql);
    const tableSlug = slug(tableName);
    const tableId = `datastore:sql:${tableSlug}`;
    const sensitivity = inferSensitivity(tableName, 'high');

    builder.addNode({
      id: tableId,
      kind: 'datastore',
      label: `Table public.${tableName}`,
      attrs: {
        internetExposed: true,
        publicAccess: true,
        authRequired: false,
        sensitivity,
      },
      source: src,
    });
    const isWrite = /\b(?:INSERT|UPDATE|DELETE|ALL|WITH\s+CHECK)\b/i.test(addedText);
    builder.addEdge({
      id: `edge:supabase-rls:${tableSlug}`,
      from: internetId,
      to: tableId,
      kind: isWrite ? 'writes_data' : 'reads_data',
      barrier: 'unauthenticated',
      attrs: {
        note:
          disableRlsLine !== null
            ? 'ROW LEVEL SECURITY disabled'
            : usingTrueLine !== null
              ? 'Permissive RLS policy USING (true)'
              : 'Privileges granted to anon/public',
      },
      source: src,
    });
    builder.record(
      'supabase',
      change.path,
      line,
      `Unauthenticated SQL/RLS exposure on table ${tableName}`
    );
  } else if (
    findFirstMatchLine(change.added, /\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i) !== null ||
    (findFirstMatchLine(change.removed, /\bUSING\s*\(\s*true\s*\)/i) !== null &&
      findFirstMatchLine(change.added, /\bauth\.uid\(\)/i) !== null)
  ) {
    const line =
      findFirstMatchLine(change.added, /\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b|\bauth\.uid\(\)/i) ?? 1;
    const tableName = findTableInText(fullSql);
    const tableSlug = slug(tableName);
    const tableId = `datastore:sql:${tableSlug}`;
    builder.updateNode({
      id: tableId,
      attrs: { publicAccess: false, internetExposed: false, authRequired: true },
      source: { path: change.path, line },
    });
    builder.removeEdge({
      id: `edge:supabase-rls:${tableSlug}`,
      from: 'entrypoint:internet',
      to: tableId,
    });
    builder.record('supabase', change.path, line, `Hardened SQL RLS policy on table ${tableName}`);
  }
}

/* -------------------------------------------------------------------------- */
/* 8. Application Route Auth Middleware Diff Parser                           */
/* -------------------------------------------------------------------------- */
function parseRouteAuthChange(change: ParsedFileChange, builder: PatchBuilder): void {
  const removedAuthLine = findFirstMatchLine(
    change.removed,
    /\b(?:requireAuth|authenticate|verifyJwt|ensureAuthenticated|requireMfa|authMiddleware)\b/
  );
  const addedAuthLine = findFirstMatchLine(
    change.added,
    /\b(?:requireAuth|authenticate|verifyJwt|ensureAuthenticated|requireMfa|authMiddleware)\b/
  );
  const routeSlug = slug(stemOf(change.path));
  const routeId = `route:app:${routeSlug}`;

  if (removedAuthLine !== null && addedAuthLine === null) {
    const src: SourceLocation = { path: change.path, line: removedAuthLine };
    const internetId = builder.ensureInternet(src);
    builder.addNode({
      id: routeId,
      kind: 'route',
      label: `Route ${basenameOf(change.path)}`,
      attrs: { internetExposed: true, authRequired: false },
      source: src,
    });
    builder.addEdge({
      id: `edge:route-expose:${routeSlug}`,
      from: internetId,
      to: routeId,
      kind: 'exposes',
      barrier: 'unauthenticated',
      attrs: { note: 'Auth middleware removed from route handler' },
      source: src,
    });
    builder.record(
      'route-auth',
      change.path,
      removedAuthLine,
      `Authentication middleware removed in ${change.path}`
    );
  }
}

function classifyAndParseFile(change: ParsedFileChange, builder: PatchBuilder): void {
  const lower = change.path.toLowerCase();
  const base = basenameOf(lower);
  const combined = `${change.fullContent ?? ''}\n${lineText(change.added)}\n${lineText(change.removed)}`;

  if (lower.endsWith('.tf') || lower.endsWith('.tf.json')) {
    parseTerraformChange(change, builder);
    return;
  }

  if (
    lower.startsWith('.github/workflows/') &&
    (lower.endsWith('.yml') || lower.endsWith('.yaml'))
  ) {
    parseGitHubActionsChange(change, builder);
    return;
  }

  if (
    base.startsWith('docker-compose') ||
    base.startsWith('compose.') ||
    base === 'compose.yaml' ||
    base === 'compose.yml'
  ) {
    parseDockerComposeChange(change, builder);
    return;
  }

  if (lower.endsWith('.yml') || lower.endsWith('.yaml')) {
    if (
      /\bapiVersion:\s|\bkind:\s*(?:Ingress|Service|ClusterRoleBinding|RoleBinding|ClusterRole|Deployment|Pod|DaemonSet|StatefulSet|Job|CronJob)\b/.test(
        combined
      )
    ) {
      parseKubernetesChange(change, builder);
      return;
    }
  }

  if (lower.endsWith('.json')) {
    if (/"Statement"\s*:/.test(combined) || /"Effect"\s*:\s*"Allow"/.test(combined)) {
      parseIamJsonChange(change, builder);
      return;
    }
  }

  if (
    lower.endsWith('.sql') ||
    lower.endsWith('supabase/config.toml') ||
    (base === 'config.toml' && /\bverify_jwt\b/i.test(combined))
  ) {
    parseSupabaseChange(change, builder);
    return;
  }

  if (
    base === 'nginx.conf' ||
    lower.endsWith('.conf') ||
    base === 'caddyfile' ||
    base === 'netlify.toml' ||
    base === '_headers' ||
    base === 'vercel.json'
  ) {
    parseCorsIngressChange(change, builder);
    return;
  }

  if (/\.(?:[cm]?[jt]sx?|py|go|rb|java)$/.test(lower)) {
    parseRouteAuthChange(change, builder);
    if (/Access-Control-Allow-Origin/i.test(combined)) {
      parseCorsIngressChange(change, builder);
    }
    return;
  }

  if (/Access-Control-Allow-Origin/i.test(combined)) {
    parseCorsIngressChange(change, builder);
  }
}

function isGraphPatchObject(value: unknown): value is GraphPatch {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  return (
    'addNodes' in obj ||
    'removeNodes' in obj ||
    'updateNodes' in obj ||
    'addEdges' in obj ||
    'removeEdges' in obj
  );
}

function isFileDiffArray(value: DiffOrPatchInput): value is readonly FileDiffInput[] {
  return Array.isArray(value);
}

/**
 * Derive a deterministic `GraphPatch` from an explicit `GraphPatch`, a unified git diff string,
 * an array of `FileDiffInput` entries, or a combined wrapper object.
 */
export function extractGraphPatchFromDiff(input: DiffOrPatchInput): ExtractedGraphPatch {
  const builder = new PatchBuilder();

  if (typeof input === 'string') {
    const files = parseUnifiedDiff(input);
    for (const file of files) {
      classifyAndParseFile(extractNumberedLines(file), builder);
    }
    return builder.build();
  }

  if (isFileDiffArray(input)) {
    for (const file of input) {
      classifyAndParseFile(extractNumberedLines(file), builder);
    }
    return builder.build();
  }

  if (isGraphPatchObject(input)) {
    builder.mergeExplicitPatch(input);
    return builder.build();
  }

  const wrapper = input;
  if (wrapper.unifiedDiff) {
    for (const file of parseUnifiedDiff(wrapper.unifiedDiff)) {
      classifyAndParseFile(extractNumberedLines(file), builder);
    }
  }
  if (wrapper.files) {
    for (const file of wrapper.files) {
      classifyAndParseFile(extractNumberedLines(file), builder);
    }
  }
  if (wrapper.patch) {
    builder.mergeExplicitPatch(wrapper.patch);
  }

  return builder.build();
}
