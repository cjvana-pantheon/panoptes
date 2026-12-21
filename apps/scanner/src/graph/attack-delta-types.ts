/**
 * Deterministic type model, constants, barrier weights, and toxic-combination catalog
 * for the Panoptes Pre-Merge Attack-Path Delta Scanner (`attack-delta`).
 * Zero third-party runtime dependencies. Pure ASCII.
 */

export const ATTACK_NODE_KINDS = [
  'entrypoint',
  'service',
  'route',
  'identity',
  'role',
  'secret',
  'datastore',
  'bucket',
  'cluster',
  'package',
  'host',
  'crown_jewel',
] as const;
export type AttackNodeKind = (typeof ATTACK_NODE_KINDS)[number];

export const ATTACK_EDGE_KINDS = [
  'exposes',
  'routes_to',
  'authenticates_as',
  'assumes_role',
  'reads_secret',
  'writes_data',
  'reads_data',
  'depends_on',
  'runs_on',
  'can_exec',
  'cross_account_trust',
  'network_allows',
] as const;
export type AttackEdgeKind = (typeof ATTACK_EDGE_KINDS)[number];

export const PRIVILEGE_LEVELS = [
  'none',
  'read',
  'write',
  'elevated',
  'admin',
  'cluster_admin',
  'root',
] as const;
export type PrivilegeLevel = (typeof PRIVILEGE_LEVELS)[number];

export const SENSITIVITY_LEVELS = ['low', 'medium', 'high', 'critical'] as const;
export type SensitivityLevel = (typeof SENSITIVITY_LEVELS)[number];

export const BARRIER_TIERS = [
  'unauthenticated',
  'missing_mfa',
  'authenticated',
  'least_privilege_mfa',
] as const;
export type BarrierTier = (typeof BARRIER_TIERS)[number];

export const BARRIER_WEIGHTS: Readonly<Record<BarrierTier, number>> = Object.freeze({
  unauthenticated: 0,
  missing_mfa: 1,
  authenticated: 2,
  least_privilege_mfa: 3,
});

export type AttackDeltaSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEVERITY_RANK: Readonly<Record<AttackDeltaSeverity, number>> = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
});

export type AttackDeltaVerdict = 'block' | 'warn' | 'pass' | 'improved';

export const TOXIC_COMBINATION_IDS = [
  'public-unauth-to-crown-jewel',
  'exposed-kev-with-privileged-identity',
  'public-storage-sensitive-data',
  'ci-untrusted-trigger-to-prod-secret',
  'cross-tenant-wildcard-trust',
  'lateral-container-escape-to-host-secrets',
  'cors-wildcard-with-credentials-on-auth-route',
] as const;
export type ToxicCombinationId = (typeof TOXIC_COMBINATION_IDS)[number];

export interface ToxicCombinationDefinition {
  id: ToxicCombinationId;
  title: string;
  defaultSeverity: AttackDeltaSeverity;
  summary: string;
  remediation: string;
  cwe: string;
}

export const TOXIC_COMBINATION_CATALOG: Readonly<
  Record<ToxicCombinationId, ToxicCombinationDefinition>
> = Object.freeze({
  'public-unauth-to-crown-jewel': {
    id: 'public-unauth-to-crown-jewel',
    title: 'Internet-exposed unauthenticated path to crown jewel',
    defaultSeverity: 'critical',
    summary:
      'An internet-exposed entrypoint reaches a high or critical sensitivity secret, datastore, or crown jewel with zero authentication barriers.',
    remediation:
      'Enforce authentication and least-privilege authorization at the ingress or route boundary, and remove direct unauthenticated reachability to sensitive assets.',
    cwe: 'CWE-306',
  },
  'exposed-kev-with-privileged-identity': {
    id: 'exposed-kev-with-privileged-identity',
    title: 'Internet-exposed high-EPSS/KEV workload with privileged identity',
    defaultSeverity: 'critical',
    summary:
      'An internet-reachable workload ships a package with a reachable high-EPSS or CISA KEV vulnerability while holding an admin, write, or cluster-admin identity.',
    remediation:
      'Patch or upgrade the vulnerable dependency immediately and scope the attached IAM or Kubernetes role down to least-privilege read-only permissions.',
    cwe: 'CWE-269',
  },
  'public-storage-sensitive-data': {
    id: 'public-storage-sensitive-data',
    title: 'Publicly accessible storage holding sensitive data',
    defaultSeverity: 'critical',
    summary:
      'A storage bucket or datastore classified as high or critical sensitivity allows public or internet-exposed access.',
    remediation:
      'Enable public access blocks, revoke allUsers/public ACLs and policies, enforce encryption at rest, and require authenticated private network access.',
    cwe: 'CWE-284',
  },
  'ci-untrusted-trigger-to-prod-secret': {
    id: 'ci-untrusted-trigger-to-prod-secret',
    title: 'Untrusted CI trigger reaches production deploy role or secret',
    defaultSeverity: 'critical',
    summary:
      'A CI workflow triggered by untrusted pull request events (pull_request_target, workflow_run, or issue_comment) can assume a production role or read production secrets.',
    remediation:
      'Replace untrusted triggers with standard pull_request workflows, restrict permissions to empty or read-only, and isolate production secrets behind protected deployment environments.',
    cwe: 'CWE-829',
  },
  'cross-tenant-wildcard-trust': {
    id: 'cross-tenant-wildcard-trust',
    title: 'Wildcard cross-tenant principal or origin trust with credentials',
    defaultSeverity: 'critical',
    summary:
      'A trust policy or cross-account boundary grants wildcard principal or origin trust coupled with credential access or role assumption.',
    remediation:
      'Restrict trust principals and origins to an explicit allowlist of verified accounts, organizations, and OIDC subject claims.',
    cwe: 'CWE-285',
  },
  'lateral-container-escape-to-host-secrets': {
    id: 'lateral-container-escape-to-host-secrets',
    title: 'Privileged or host-network container can reach host or cluster secrets',
    defaultSeverity: 'critical',
    summary:
      'A container running with privileged mode, hostNetwork, hostPID, or host socket mounts has a lateral path to host credentials or cluster secrets.',
    remediation:
      'Disable privileged mode, hostNetwork, hostPID, and hostPath socket mounts; drop all Linux capabilities and enforce Pod Security Standards (Restricted).',
    cwe: 'CWE-250',
  },
  'cors-wildcard-with-credentials-on-auth-route': {
    id: 'cors-wildcard-with-credentials-on-auth-route',
    title: 'Wildcard CORS origin with credentials enabled on authenticated route',
    defaultSeverity: 'high',
    summary:
      'An authenticated route configures Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true, enabling cross-origin authenticated data exposure.',
    remediation:
      'Replace the wildcard CORS origin with an explicit allowlist of trusted origins, or disable credentialed cross-origin requests.',
    cwe: 'CWE-942',
  },
});

export interface SourceLocation {
  path: string;
  line: number;
  snippet?: string;
}

export interface AttackNodeAttributes {
  internetExposed?: boolean;
  authRequired?: boolean;
  mfaRequired?: boolean;
  privilegeLevel?: PrivilegeLevel;
  sensitivity?: SensitivityLevel;
  reachableCveEpss?: number;
  pqcReady?: boolean;
  publicAccess?: boolean;
  egressRestricted?: boolean;
  encryptionAtRest?: boolean;
  /** Additional deterministic posture flags used by toxic-combination rules. */
  kev?: boolean;
  cveIds?: readonly string[];
  privileged?: boolean;
  hostNetwork?: boolean;
  hostPid?: boolean;
  dockerSocketMounted?: boolean;
  ciUntrustedTrigger?: boolean;
  trigger?: string;
  wildcardPrincipal?: boolean;
  wildcardActions?: boolean;
  wildcardResource?: boolean;
  clusterAdmin?: boolean;
  networkPolicyRemoved?: boolean;
  ciHeadCheckout?: boolean;
  unpinnedAction?: boolean;
  securityDefinerUnpinnedSearchPath?: boolean;
  permissiveWritePolicy?: boolean;
  exposedSensitivePort?: number;
  corsWildcard?: boolean;
  corsAllowCredentials?: boolean;
  usesCredentials?: boolean;
  crownJewel?: boolean;
  environment?: string;
  tags?: readonly string[];
}

export interface AttackGraphNode {
  id: string;
  kind: AttackNodeKind;
  label: string;
  attrs: AttackNodeAttributes;
  source?: SourceLocation;
}

export interface AttackEdgeAttributes {
  wildcardPrincipal?: boolean;
  principal?: string;
  actions?: readonly string[];
  protocol?: string;
  port?: number;
  note?: string;
}

export interface AttackGraphEdge {
  id?: string;
  from: string;
  to: string;
  kind: AttackEdgeKind;
  /** Explicit defensive barrier tier; overrides inferred barrier weight when set. */
  barrier?: BarrierTier;
  /** Optional explicit numeric barrier weight (0..3). Overrides barrier tier if finite. */
  barrierWeight?: number;
  attrs?: AttackEdgeAttributes;
  source?: SourceLocation;
}

export interface AttackSecurityGraph {
  nodes: readonly AttackGraphNode[];
  edges: readonly AttackGraphEdge[];
}

export interface AttackNodeUpdate {
  id: string;
  label?: string;
  kind?: AttackNodeKind;
  attrs?: Partial<AttackNodeAttributes>;
  source?: SourceLocation;
}

export interface AttackEdgeRemoval {
  id?: string;
  from?: string;
  to?: string;
  kind?: AttackEdgeKind;
}

export interface GraphPatch {
  addNodes?: readonly AttackGraphNode[];
  removeNodes?: readonly string[];
  updateNodes?: readonly AttackNodeUpdate[];
  addEdges?: readonly AttackGraphEdge[];
  removeEdges?: readonly AttackEdgeRemoval[];
}

export interface DiffPatchEvidence {
  parser:
    | 'terraform'
    | 'kubernetes'
    | 'docker-compose'
    | 'github-actions'
    | 'iam-json'
    | 'cors-ingress'
    | 'supabase'
    | 'route-auth'
    | 'explicit';
  path: string;
  line: number;
  summary: string;
}

export interface ExtractedGraphPatch {
  patch: GraphPatch;
  sources: DiffPatchEvidence[];
  parsersTriggered: string[];
}

export interface FileDiffInput {
  path: string;
  status?: 'added' | 'modified' | 'deleted' | 'renamed';
  /** Full candidate file content when available. */
  content?: string;
  /** Full baseline file content when available. */
  previousContent?: string;
  /** Added lines (without leading '+'). */
  addedLines?: readonly string[];
  /** Removed lines (without leading '-'). */
  removedLines?: readonly string[];
  /** Unified diff hunk text for this file. */
  diff?: string;
}

export type DiffOrPatchInput =
  | string
  | readonly FileDiffInput[]
  | GraphPatch
  | {
      patch?: GraphPatch;
      unifiedDiff?: string;
      files?: readonly FileDiffInput[];
    };

export interface AttackPathStep {
  from: string;
  to: string;
  edgeId: string;
  edgeKind: AttackEdgeKind;
  barrier: BarrierTier;
  barrierWeight: number;
  source?: SourceLocation;
}

export interface AttackPath {
  pathId: string;
  entrypointId: string;
  crownJewelId: string;
  nodeIds: string[];
  edgeIds: string[];
  steps: AttackPathStep[];
  hopCount: number;
  totalBarrier: number;
  pathRiskScore: number;
  severity: AttackDeltaSeverity;
  asciiChain: string;
  primarySource?: SourceLocation;
}

export interface ShortenedAttackPath {
  pathId: string;
  baselinePathId: string;
  entrypointId: string;
  crownJewelId: string;
  baselineHops: number;
  candidateHops: number;
  baselineBarrier: number;
  candidateBarrier: number;
  baselineRiskScore: number;
  candidateRiskScore: number;
  riskDelta: number;
  reason: string;
  candidatePath: AttackPath;
}

export interface ElevatedAttackPath {
  pathId: string;
  entrypointId: string;
  crownJewelId: string;
  baselineRiskScore: number;
  candidateRiskScore: number;
  riskDelta: number;
  reason: string;
  candidatePath: AttackPath;
}

export interface HardenedAttackPath {
  pathId: string;
  entrypointId: string;
  crownJewelId: string;
  baselineBarrier: number;
  candidateBarrier: number;
  baselineRiskScore: number;
  candidateRiskScore: number;
  riskDelta: number;
  reason: string;
  candidatePath: AttackPath;
}

export interface ToxicCombinationFinding {
  findingId: string;
  ruleId: ToxicCombinationId;
  severity: AttackDeltaSeverity;
  title: string;
  summary: string;
  remediation: string;
  cwe: string;
  nodeIds: string[];
  asciiChain: string;
  source?: SourceLocation;
}

export interface BlastRadiusDelta {
  baselineReachableCrownJewels: number;
  candidateReachableCrownJewels: number;
  newlyReachableCrownJewels: string[];
  newlyProtectedCrownJewels: string[];
  newlyReachableCrownJewelCount: number;
  netCrownJewelDelta: number;
  baselineMaxPathRisk: number;
  candidateMaxPathRisk: number;
  baselineTotalRiskScore: number;
  candidateTotalRiskScore: number;
  netRiskDelta: number;
  newPathCount: number;
  shortenedPathCount: number;
  elevatedPathCount: number;
  removedPathCount: number;
  hardenedPathCount: number;
  newToxicCombinationCount: number;
  resolvedToxicCombinationCount: number;
}

export interface EnumerationBounds {
  maxDepth?: number;
  maxPaths?: number;
  maxPathsPerPair?: number;
  maxVisitedStates?: number;
}

export interface AttackDeltaOptions extends EnumerationBounds {
  /** Minimum risk score increase to qualify an existing path as elevated (default: 5). */
  minElevationDelta?: number;
  /** Minimum risk score decrease to qualify an existing path as hardened (default: 5). */
  minHardeningDelta?: number;
  /** Optional metadata for Markdown / SARIF summaries. */
  repository?: string;
  pullRequest?: string;
  baseRef?: string;
  headRef?: string;
}

export interface AttackPathEnumerationResult {
  paths: AttackPath[];
  truncated: boolean;
  statesExpanded: number;
  entrypointIds: string[];
  crownJewelIds: string[];
}

export interface AttackPathDeltaReport {
  schemaVersion: '1.0.0';
  verdict: AttackDeltaVerdict;
  blastRadiusDelta: BlastRadiusDelta;
  newPaths: AttackPath[];
  shortenedPaths: ShortenedAttackPath[];
  elevatedPaths: ElevatedAttackPath[];
  removedPaths: AttackPath[];
  hardenedPaths: HardenedAttackPath[];
  newToxicCombinations: ToxicCombinationFinding[];
  resolvedToxicCombinations: ToxicCombinationFinding[];
  existingToxicCombinationsCount: number;
  baselineStats: {
    nodeCount: number;
    edgeCount: number;
    pathCount: number;
    truncated: boolean;
    statesExpanded: number;
  };
  candidateStats: {
    nodeCount: number;
    edgeCount: number;
    pathCount: number;
    truncated: boolean;
    statesExpanded: number;
  };
  markdownSummary: string;
}

export interface SarifAttackDeltaOptions {
  toolName?: string;
  toolVersion?: string;
  rootDir?: string;
}

export interface AttackDeltaSarifDocument {
  $schema: 'https://json.schemastore.org/sarif-2.1.0.json';
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          help: { text: string };
          defaultConfiguration: { level: 'error' | 'warning' | 'note' };
          properties: {
            'security-severity': string;
            tags: string[];
          };
        }>;
      };
    };
    invocations: Array<{
      executionSuccessful: boolean;
      properties: {
        verdict: AttackDeltaVerdict;
        newPathCount: number;
        shortenedPathCount: number;
        elevatedPathCount: number;
        removedPathCount: number;
        hardenedPathCount: number;
        newToxicCombinationCount: number;
        newlyReachableCrownJewelCount: number;
        netRiskDelta: number;
      };
    }>;
    results: Array<{
      ruleId: string;
      ruleIndex: number;
      level: 'error' | 'warning' | 'note';
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region: { startLine: number };
        };
      }>;
      partialFingerprints: {
        primaryLocationLineHash: string;
      };
      codeFlows?: Array<{
        threadFlows: Array<{
          locations: Array<{
            location: {
              message: { text: string };
              physicalLocation: {
                artifactLocation: { uri: string };
                region: { startLine: number };
              };
            };
          }>;
        }>;
      }>;
      properties: {
        engine: 'attack-delta';
        category: 'new-path' | 'shortened-path' | 'elevated-path' | 'toxic-combination';
        severity: AttackDeltaSeverity;
        'security-severity': string;
        asciiChain: string;
        pathId?: string;
        toxicRuleId?: ToxicCombinationId;
        riskScore?: number;
        riskDelta?: number;
        hopCount?: number;
        totalBarrier?: number;
      };
    }>;
  }>;
}
