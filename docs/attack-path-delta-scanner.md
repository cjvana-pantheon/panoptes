# Pre-Merge Attack-Path Delta Scanner and Graph-Diff PR Gate

Traditional CI scanners evaluate findings in isolation and overwhelm developers with standalone medium-severity warnings. Real breaches happen when a benign-looking pull request connects two previously isolated nodes in a security graph -- exposing an internal service with an admin role to the internet, stripping an authentication barrier from an existing chain, or forming a multi-layer toxic combination.

The **Panoptes Pre-Merge Attack-Path Delta Scanner** (`apps/scanner/src/graph/attack-delta.ts`) computes the exact blast-radius difference between a baseline security graph and a pull request candidate graph before merge. It is **100% deterministic**, uses **zero third-party runtime dependencies**, emits **SARIF 2.1.0** natively, and plugs directly into the reusable **Panoptes Security Gate** GitHub Action (`action.yml` and `scripts/panoptes-sarif-gate.mjs`).

## Deterministic security graph model

The engine models infrastructure, identity, runtime, dependency, and data boundaries as a typed directed graph (`AttackSecurityGraph`):

- **12 node kinds:** `entrypoint`, `service`, `route`, `identity`, `role`, `secret`, `datastore`, `bucket`, `cluster`, `package`, `host`, `crown_jewel`.
- **Posture attributes:** `internetExposed`, `authRequired`, `mfaRequired`, `privilegeLevel`, `sensitivity`, `reachableCveEpss`, `pqcReady`, `publicAccess`, `egressRestricted`, `encryptionAtRest`, plus deterministic toxic-combination and v2 diff-risk markers (`kev`, `privileged`, `hostNetwork`, `ciUntrustedTrigger`, `ciHeadCheckout`, `unpinnedAction`, `networkPolicyRemoved`, `wildcardPrincipal`, `wildcardActions`, `wildcardResource`, `securityDefinerUnpinnedSearchPath`, `permissiveWritePolicy`, `exposedSensitivePort`, `corsWildcard`, `corsAllowCredentials`).
- **12 directed edge kinds:** `exposes`, `routes_to`, `authenticates_as`, `assumes_role`, `reads_secret`, `writes_data`, `reads_data`, `depends_on`, `runs_on`, `can_exec`, `cross_account_trust`, `network_allows`.
- **4 defensive barrier tiers:**

| Barrier tier          | Numeric weight | Meaning                                                        |
| --------------------- | -------------- | -------------------------------------------------------------- |
| `unauthenticated`     | `0`            | No authentication or authorization check guards the traversal. |
| `missing_mfa`         | `1`            | Authenticated boundary lacking MFA on a privileged hop.        |
| `authenticated`       | `2`            | Authenticated route, service, or role boundary.                |
| `least_privilege_mfa` | `3`            | Authenticated, MFA-enforced, least-privilege boundary.         |

Existing branch graphs built by `apps/scanner/src/graph/extract.ts` can be converted directly into an `AttackSecurityGraph` with `fromPanoptesGraph(nodes, edges)`.

## Bounded simple-path enumeration and scoring

`enumerateAttackPaths(graph, bounds?)` runs a deterministic priority-ordered best-first K-shortest simple-path search from untrusted entrypoints (`kind: 'entrypoint'` or `internetExposed: true`) to crown jewels (`kind: 'crown_jewel'`, or `secret`/`datastore`/`bucket` with `sensitivity: 'high' | 'critical'`):

- **Guaranteed termination and cycle freedom:** Tracks visited node IDs per path (strict simple paths with zero cycles), enforces configurable depth (`maxDepth`, default `8`, hard cap `16`), per-pair K-shortest cap (`maxPathsPerPair`, default `5`, hard cap `20`), total paths (`maxPaths`, default `250`, hard cap `1000`), and expanded-state ceiling (`maxVisitedStates`, default `25000`, hard cap `100000`). If any cap is reached, `truncated: true` is reported honestly.
- **Canonical path identity:** Every path receives a deterministic `pathId` equal to the lowercase SHA-256 hex digest of its ordered `nodeIds` and `edgeIds`.
- **Risk scoring (`pathRiskScore`, 0-100):** Combines entrypoint exposure (`0-22`), defensive barrier deficit (`0-25`), crown-jewel sensitivity and storage posture (`0-26`), hop proximity (`0-10`), privilege escalation edges and privileged identities (`0-12`), reachable EPSS/KEV CVEs (`0-15`), and egress/PQC modifiers (`0-4`), mapped to `critical` (`>= 80`), `high` (`>= 60`), `medium` (`>= 40`), `low` (`>= 20`), or `info` (`< 20`).

## Diff-to-graph-patch extraction

`extractGraphPatchFromDiff(input)` accepts an explicit `GraphPatch` (`addNodes`, `removeNodes`, `updateNodes`, `addEdges`, `removeEdges`), a standard unified `git diff` string, or structured `FileDiffInput[]` records, and derives a non-destructive patch across seven infrastructure and application config ecosystems:

| Ecosystem               | Signals extracted into graph patches                                                                                                                                                                                                                                               |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Terraform**           | Port-aware `0.0.0.0/0` / `::/0` ingress rules (elevating non-80/443 management, database, and all-port exposures to concrete backend targets), public S3/GCS/Azure buckets and disabled public access blocks, public RDS, and wildcard IAM `Action: "*"` + `Resource: "*"` grants. |
| **Kubernetes**          | `ClusterRoleBinding`/`RoleBinding` to `cluster-admin`, wildcard RBAC verbs/resources `*`, `Ingress`, `Service` `LoadBalancer`/`NodePort`, `privileged`, `hostNetwork`, `hostPID`, and deleted or weakened (`allow-all`) `NetworkPolicy` manifests.                                 |
| **Docker Compose**      | Non-loopback host port bindings (`0.0.0.0:PORT:PORT`), `privileged: true`, `network_mode: host`, Docker socket and secret mounts.                                                                                                                                                  |
| **GitHub Actions**      | `pull_request_target` / `workflow_run` / `issue_comment` (including untrusted PR head checkout RCE), `permissions: write-all`, `id-token: write` OIDC cloud roles on untrusted triggers, unpinned third-party actions, and production secret reads.                                |
| **IAM JSON policies**   | `Effect: Allow` with wildcard `Action: "*"`, `Resource: "*"`, or `Principal: "*"` trust policies.                                                                                                                                                                                  |
| **CORS and ingress**    | Nginx, Caddy, Netlify, and app middleware `Access-Control-Allow-Origin: *` paired with `Access-Control-Allow-Credentials: true`, plus `auth_request off`.                                                                                                                          |
| **Supabase RLS/config** | `supabase/config.toml` `verify_jwt = false` (and hardening to `true`), SQL `USING (true)` / `WITH CHECK (true)` on write policies, `DISABLE ROW LEVEL SECURITY`, `SECURITY DEFINER` functions missing `SET search_path`, and `GRANT ... TO anon/public`.                           |

`applyGraphPatch(baseline, patch)` never mutates the baseline graph. `computeAttackPathDeltaFromDiff(baseline, diffOrPatch, options)` runs extraction, patching, and blast-radius diffing in one call.

## Blast-radius diffing and verdicts

`computeAttackPathDelta(baselineGraph, candidateGraph, options)` classifies every structural and risk change into five deterministic buckets:

- **`newPaths`:** Attack paths reaching a crown jewel that did not exist in the baseline graph.
- **`shortenedPaths`:** Existing attack paths whose hop count or defensive barrier weight decreased (for example, removing auth middleware or adding a shortcut trust edge).
- **`elevatedPaths`:** Existing attack paths whose `pathRiskScore` increased by at least `minElevationDelta` (default `5`), such as introducing a reachable high-EPSS CVE or elevating a role to admin.
- **`removedPaths` and `hardenedPaths`:** Positive security credit when a PR eliminates an attack path or strengthens authentication/MFA barriers.

The delta verdict is computed deterministically:

- **`block`:** Any newly reachable crown jewel, any `critical`/`high` new path, any `critical`/`high` new toxic combination, or a `critical`/`high` shortened path whose defensive barrier drops to `0`.
- **`warn`:** Lower-risk new paths, shortened paths with remaining barriers, or elevated-risk paths without blocking triggers.
- **`improved`:** Zero regressions and at least one removed path, hardened path, or resolved toxic combination.
- **`pass`:** Zero regressions and zero improvements (for example, a benign refactor).

## Seven multi-layer toxic combinations

`detectToxicCombinations(graph)` deterministically identifies seven multi-layer toxic combinations across both baseline and candidate graphs, reporting newly introduced (`newToxicCombinations`) and eliminated (`resolvedToxicCombinations`) combinations:

| #   | Rule ID                                        | Severity | CWE     | Layers combined                                                                                                         |
| --- | ---------------------------------------------- | -------- | ------- | ----------------------------------------------------------------------------------------------------------------------- |
| 1   | `public-unauth-to-crown-jewel`                 | critical | CWE-306 | Internet-exposed entrypoint with zero auth barriers reaching a secret or critical datastore.                            |
| 2   | `exposed-kev-with-privileged-identity`         | critical | CWE-269 | Internet-reachable workload with a reachable KEV or high-EPSS (`>= 0.7`) CVE holding an admin/write/cluster-admin role. |
| 3   | `public-storage-sensitive-data`                | critical | CWE-284 | Publicly accessible bucket or datastore holding high or critical sensitivity data.                                      |
| 4   | `ci-untrusted-trigger-to-prod-secret`          | critical | CWE-829 | Untrusted CI trigger (`pull_request_target`, `workflow_run`, `issue_comment`) reaching a prod deploy role or secret.    |
| 5   | `cross-tenant-wildcard-trust`                  | critical | CWE-285 | Wildcard principal (`*`) or cross-account trust edge coupled with role assumption or credentials.                       |
| 6   | `lateral-container-escape-to-host-secrets`     | critical | CWE-250 | Privileged, `hostNetwork`, `hostPID`, or Docker-socket container reaching host credentials or cluster secrets.          |
| 7   | `cors-wildcard-with-credentials-on-auth-route` | high     | CWE-942 | `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true` on an authenticated route.      |

## SARIF 2.1.0 and GitHub Action PR Gate integration

`attackDeltaToSarif(report, options)` emits a SARIF 2.1.0 document (including `rules`, `results`, `codeFlows`, `security-severity`, and SHA-256 `partialFingerprints`) accepted directly by both GitHub Code Scanning and Panoptes report intake.

Enable pre-merge attack-path gating in the reusable **Panoptes Security Gate** (`action.yml`) without affecting existing callers (`fail-on-new-attack-paths` and `fail-on-toxic-combinations` default to `'false'`):

```yaml
- name: Run Panoptes Security Gate with Attack-Path Delta
  uses: eventools-io/panoptes@v1
  with:
    engines: opengrep,gitleaks,trivy,zizmor,actionlint,pqc
    fail-on: high
    attack-delta-path: out/attack-delta.json
    fail-on-new-attack-paths: 'true'
    fail-on-toxic-combinations: 'true'
```

You can also run the zero-dependency gate CLI directly with Node.js 24:

```sh
node scripts/panoptes-sarif-gate.mjs \
  --input-dir ./raw-reports \
  --attack-delta ./out/attack-delta.json \
  --fail-on high \
  --fail-on-new-attack-paths \
  --fail-on-toxic-combinations \
  --output panoptes-results.sarif \
  --pr-comment-out ./out/pr-comment.md \
  --github-step-summary
```

When `--attack-delta` is omitted, the gate records `attackDelta.status = "not_run"` and `attackDelta.verdict = "not_run"` rather than falsely reporting a pass.

## Example PR comment and step summary output

Using synthetic `Northwind Ledger` fixtures (`northwind/billing-platform`), a pull request that exposes an unauthenticated `/api/export` ingress route connected to `svc-billing` produces the following Markdown summary in `$GITHUB_STEP_SUMMARY` and `--pr-comment-out`:

```markdown
## Panoptes Pre-Merge Attack-Path Delta

- **Verdict:** `BLOCK`
- **Repository:** `northwind/billing-platform`
- **Pull Request:** #412
- **Diff:** `staging...feat/export-endpoint`

| Metric                       | Baseline | Candidate | Delta |
| ---------------------------- | -------- | --------- | ----- |
| Reachable crown jewels       | 0        | 2         | +2    |
| Max attack-path risk (0-100) | 0        | 89        | +89   |
| Total attack-path risk       | 0        | 178       | +178  |
| New attack paths             | -        | 2         | +2    |
| Shortened / weakened paths   | -        | 0         | 0     |
| Elevated-risk paths          | -        | 0         | 0     |
| New toxic combinations       | -        | 2         | +2    |
| Removed / hardened paths     | -        | 0         | 0     |

### Newly Introduced Attack Paths

- **[CRITICAL | risk 89/100 | hops 4 | barrier 0]** (infra/k8s/billing-ingress.yaml:22)
  `Internet -> [Ingress /api/export (no auth)] -> [svc-billing] -> [IAM: billing-admin] -> [Crown Jewel: prod-ledger-db]`
- **[CRITICAL | risk 89/100 | hops 4 | barrier 0]** (infra/k8s/billing-ingress.yaml:22)
  `Internet -> [Ingress /api/export (no auth)] -> [svc-billing] -> [IAM: billing-admin] -> [Crown Jewel: prod-signing-key]`
```

## Related guides

- [GitHub Action and SARIF 2.1.0 PR gate](github-action.md)
- [Repository scanning and engines](scanning.md)
- [Scanner engineering guide](agents/scanners.md)
- [Testing, CI, and release lifecycle](agents/testing-ci-and-release.md)
- [Operator handbook](README.md)
