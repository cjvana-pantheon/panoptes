# Scanner engines, rulepacks, and security monitor

[Agent handbook](README.md) / [Architecture](architecture.md) / [Operator scanning guide](../scanning.md)

The Panoptes scanner (`apps/scanner`) is an optional, strictly **defensive, authorized, read-only, non-destructive**, off-by-default security analysis service. Panoptes NEVER executes offensive exploit payloads, automated exploitation chains, or brute-force/credential-stuffing attacks. Every engine is gated behind an explicit `PANOPTES_SCANNER_*_ENABLED=true` toggle, runs inside a hardened read-only root container as a non-root user, never executes untrusted repository build tools or git hooks, and cleans up bounded scratch working copies immediately after each job.

## The ten-engine scanner pipeline

Panoptes bundles nine permissively licensed open-source binaries fetched at image build time by `scripts/install-scanner-tools.mjs` (defaulting to each tool's latest official GitHub Release, overridable via `*_VERSION` build ARGs, verified against the release asset's live GitHub SHA-256 digest before extraction, and recorded in `/opt/desk/scanner-versions.json`) plus its tenth engine: the native Post-Quantum Cryptography (PQC) crypto-agility scanner. Every scanner build is live-tested inside the container by `scripts/scanner-live-compat.mjs` (in `verify.yml`, `release-ghcr.yml`, and daily `nightly.yml`) to prove upstream CLI flags and JSON output schemas still parse cleanly with Panoptes's runtime parsers.

| #   | Engine                                 | Resolution strategy                                              | License                      | Role in Panoptes                                                                                                                                                                                                      |
| --- | -------------------------------------- | ---------------------------------------------------------------- | ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | **OpenGrep** (`opengrep/opengrep`)     | Upstream latest (`OPENGREP_VERSION=latest`, SHA-256 verified)    | LGPL-2.1 (unmodified binary) | Multi-language SAST, IaC, and custom YAML rulepack analysis (`rules/opengrep/*.yaml`).                                                                                                                                |
| 2   | **Gitleaks** (`gitleaks/gitleaks`)     | Upstream latest (`GITLEAKS_VERSION=latest`, SHA-256 verified)    | MIT                          | Working-tree and full git-history secret detection with zero raw-secret storage.                                                                                                                                      |
| 3   | **Kingfisher** (`mongodb/kingfisher`)  | Upstream latest (`KINGFISHER_VERSION=latest`, SHA-256 verified)  | Apache-2.0                   | High-throughput secret scanning and optional allowlisted live credential validation.                                                                                                                                  |
| 4   | **Trivy** (`aquasecurity/trivy`)       | Upstream latest (`TRIVY_VERSION=latest`, SHA-256 verified)       | Apache-2.0                   | Container image, filesystem, IaC misconfiguration, and OS/package vulnerability scanning.                                                                                                                             |
| 5   | **Syft** (`anchore/syft`)              | Upstream latest (`SYFT_VERSION=latest`, SHA-256 verified)        | Apache-2.0                   | CycloneDX 1.7 and SPDX SBOM generation for repositories and container images.                                                                                                                                         |
| 6   | **OSV-Scanner** (`google/osv-scanner`) | Upstream latest (`OSV_SCANNER_VERSION=latest`, SHA-256 verified) | Apache-2.0                   | Open Source Vulnerability (OSV) dependency and SBOM advisory matching.                                                                                                                                                |
| 7   | **Zizmor** (`zizmorcore/zizmor`)       | Upstream latest (`ZIZMOR_VERSION=latest`, SHA-256 verified)      | MIT                          | GitHub Actions security analysis (template injection, pwn requests, credential persistence, unpinned actions).                                                                                                        |
| 8   | **Actionlint** (`rhysd/actionlint`)    | Upstream latest (`ACTIONLINT_VERSION=latest`, SHA-256 verified)  | MIT                          | GitHub Actions workflow static linter and expression type checker.                                                                                                                                                    |
| 9   | **Nuclei** (`projectdiscovery/nuclei`) | Upstream latest (`NUCLEI_VERSION=latest`, SHA-256 verified)      | MIT                          | Strictly opt-in passive/safe-tag-only HTTP, TLS, and surface posture probe engine (`-disable-redirects`, `-restrict-local-network-access`, `-no-interactsh`, never offensive/intrusive templates).                    |
| 10  | **Native PQC Crypto-Agility**          | Built-in (`rules/opengrep/pqc.yaml` + live TLS/CNSA 2.0 probe)   | MIT                          | Inventories quantum-vulnerable asymmetric cryptography (RSA, ECDSA, Ed25519, JWT `RS*/PS*/ES*/EdDSA`, weak TLS 1.0/1.1) and checks allowlisted TLS 1.3 `X25519MLKEM768` / NIST FIPS 203/204/205 / CNSA 2.0 readiness. |

### OpenGrep OSS rulepacks (`rules/opengrep/`)

Panoptes ships 86 curated, low-false-positive YAML rules across twelve rulepacks under `rules/opengrep/` (21 core rules across `typescript.yaml`, `python.yaml`, `rust.yaml`, `sql.yaml`, and `github-actions.yaml`, plus 65 multi-language, IaC, and PQC rules across seven additional rulepacks):

- `owasp-web.yaml` (14 rules) -- JS/TS/Python web security (SSRF, path traversal, prototype pollution, `Math.random()` in security contexts, insecure cookies, open redirects, `rejectUnauthorized: false`, JWT `none`/unverified decode).
- `go.yaml` (8 rules) -- Go SQL injection, command injection, `InsecureSkipVerify`, MD5/SHA-1, `math/rand`, missing HTTP server timeouts, path traversal, Go SSRF.
- `java.yaml` (7 rules) -- Java XXE, unsafe `ObjectInputStream` deserialization, JDBC SQL injection, `Runtime.exec`/shell `ProcessBuilder`, trust-all TLS/hostname bypass, weak `MessageDigest`.
- `terraform.yaml` (6 rules) -- Public S3 ACLs, wildcard IAM `*`/`*`, `0.0.0.0/0` / `::/0` sensitive ingress, unencrypted RDS/EBS, IMDSv1 `http_tokens = "optional"`, disabled S3 public access block.
- `kubernetes.yaml` (7 rules) -- Privileged containers, `hostNetwork`/`hostPID`/`hostIPC`, root UID, privilege escalation, wildcard RBAC `verbs`/`resources`, default SA token automount (scoped to K8s `apiVersion` + `kind`).
- `docker.yaml` (5 rules) -- Pipe-to-shell installs, final-stage `USER root`, unverified remote `ADD`, hardcoded secrets in `ENV`/`ARG`, `chmod 777`.
- `pqc.yaml` (18 rules) -- PQC crypto-agility rules emitting `WARNING` for weak TLS 1.0/1.1/SSLv3 and RSA `< 3072`, plus `INFO` inventory findings (zero noisy `ERROR` alerts) for classical asymmetric signing, ECC, DH/ECDH, and JWT algorithms.

All rule IDs MUST match `^panoptes-[a-z0-9-]{1,80}$` so `parseOpengrepReport` accepts hits with zero malformed entries, use pure ASCII YAML, single-string `cwe: 'CWE-NNN'`, `owasp`, `category`, `confidence`, and `remediation` metadata.

## Custom platform checks and secondary lanes

Alongside the ten core engines, `apps/scanner/src/` runs modular deterministic analysis lanes:

- **Platform static checks (`apps/scanner/src/code/checks/platform.ts`):** Native `panoptes:<rule>` checks inspecting CI workflows, SQL RLS migrations, dynamic code sinks, Vite/browser config safety, MCP/tool boundaries, and AI surface posture (`repos.ai_state`).
- **Attack-path graph (`apps/scanner/src/graph/`):** Extracts entry routes, functions, roles, policies, secrets, and crown-jewel targets into `graph_nodes` and `graph_edges`, then computes ranked multi-hop `chains` with blast-radius and crown-jewel scoring per watched branch.
- **Cloud, instance, host, and Kubernetes posture (CSPM/CWPP/KSPM):** Performs agentless read-only AWS/GCP/Azure/Cloudflare posture checks (`apps/scanner/src/posture/cloud-cspm.ts`, 26 checks covering EC2 IMDSv2/EBS, S3/GCS/Blob public access, GCS Uniform Bucket-Level Access CIS GCP 5.2, AWS RDS public access and encryption CIS AWS 2.3.1/2.3.2, AWS KMS key rotation CIS AWS 3.6, AWS CloudTrail multi-region and log-file validation CIS AWS 3.1/3.2, GCP Cloud SQL `0.0.0.0/0` CIS GCP 6.5, Azure Key Vault soft-delete/purge protection CIS Azure 8.4, Azure Storage HTTPS-only CIS Azure 3.1, IAM/RBAC/NSG/SG, and Cloudflare WAF/TLS), Kubernetes KSPM checks (`apps/scanner/src/posture/k8s-kspm.ts`, 12 checks covering Pod Security Restricted controls, RBAC wildcards, NetworkPolicy coverage, plaintext secret `env` values, digest-pinned container images, and CPU/memory resource limits), and authorized read-only Host CIS checks (`apps/scanner/src/posture/host-cis.ts`, 12 checks covering SSH/PQC KEX, Docker CIS, firewall, unattended updates, exposed ports, OS EOL, Linux ASLR/rp_filter/`ip_forward`/`accept_redirects` sysctls, and private-key/backup directory permissions and encryption on explicitly allowlisted hosts only).
- **Curated MITRE ATT&CK detections and playbooks (`rules/detections/`, `rules/playbooks/`, `rules/frameworks/mitre-attack-map.json`):** Ships 23 curated YAML detection rules (with matching alert-triggered response playbooks plus manual `case_review`), mapped across 32 MITRE ATT&CK Enterprise v16 techniques (26 techniques with detection rule coverage and 6 explicit blind spots), including cloud IAM privilege escalation (`T1098`/`T1078.004`), public storage exposure (`T1530`), CI workflow tampering (`T1195.002`), secret-to-deploy chains (`T1552.001`), TLS/PQC downgrade drift (`T1557`/`T1600`), and Kubernetes privileged workload/RBAC drift (`kubernetes_privileged_workload_drift`, `T1611`/`T1610`).
- **OWASP LLM and MCP guardrail auditing:** Inspects detected AI SDKs, model providers, prompt templates, tool schemas, and MCP server permissions into `repos.ai_state` (`posture.ai`), flagging unguarded prompt sinks, missing tool approval gates, or unsafe MCP exposure.
- **Advisory, supply-chain, OCI images, and address intel:** Matches SBOMs against OSV, GHSA, CISA KEV, FIRST EPSS, and endoflife.date; checks npm/crates.io/PyPI supply-chain anomalies; streams public OCI image layers in memory (never unpacked to disk); and refreshes ASN/Tor/Feodo/Spamhaus IP feeds.
- **Pull request diff scans (`apps/scanner/src/pulls/`):** GET-only SCM reads scoping findings to changed lines on `pull:<repo>#<number>` child assets and auto-closing when resolved or closed.
- **CIEM and DSPM (`apps/scanner/src/posture/`):** Analyzes SQL migrations and cloud/database config into access-graph snapshots (`ciem_snapshots`) and sensitive data classifications (`data_classifications`, preserving manual analyst overrides).
- **Allowlisted passive surface and retest lanes:** Website TLS/PQC/header/DNS checks (`surface.check`), DNS-only host discovery (`hosts.resolve`), bounded same-origin site crawl (`PANOPTES_SCANNER_CRAWL_HOSTS`), runtime edge probes (`PANOPTES_SCANNER_PROBE_HOSTS`), hosted drift checks (`PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS`), passive Nuclei posture checks (strictly passive/safe tags only -- never intrusive or exploit templates), and explicit-launch secret liveness checks (`PANOPTES_SCANNER_LIVENESS_HOSTS`). Every host-contacting lane refuses all traffic when its allowlist is blank and can also be re-run safely for proof-of-fix pentest retests.

## Generic PostgreSQL `security_monitor` collector

Panoptes includes a generalized, read-only PostgreSQL/Supabase telemetry collector (`packages/core/src/monitor.ts`, `apps/scanner/src/monitor/`) that queries a least-privilege `security_monitor` schema over TLS using the `panoptes_monitor_reader` role pattern:

- **Read-only enforcement:** Forces `default_transaction_read_only = on` and a `15 s` statement timeout, verifies both with `SHOW`, and refuses any role with superuser/role attributes, write privileges, or base-table access outside `security_monitor`.
- **Core generic views:** Covers standard SaaS auth, session, organization, membership, invite, admin action, webhook receipt, rate-limit, append-only `share_lookup_events`, cron job, RLS catalog (`catalog_rls_status`), and definer-function catalog (`catalog_definer_functions`) views.
- **Config-driven custom views:** Operators attach organization-specific `log`, `state`, `counter`, or `context` views via `PANOPTES_MONITOR_CONFIG_PATH` or `PANOPTES_MONITOR_EXTRA_VIEWS` without modifying Panoptes source code. Verified MIT reference templates live at `examples/postgres-security-monitor.sql` (creating `panoptes_monitor_reader`, locked-down `security_monitor` + `security_monitor_internal` schemas) and `examples/panoptes-monitor-custom.json`.
- **Privacy and bounds:** Full-read catalog views stop above `500,000` rows (`too_many_rows`), log reads page at `500` rows per page (`40` pages / `240 s` max per run), catalog snapshots store structural hashes rather than source rows, and daily truncation minimizes IP addresses older than `30` days to `/24` or `/48`.

## Reserved rule prefixes and finding ownership

`findings.file` reserves scanner rule prefixes so automated closing never touches human-filed or external CI findings:

- Posture rules: `dependabot:`, `github:`, `inventory:`, `surface:`, `discovery:`, `drift:`, `ciem:`, `dspm:`, `probe:`, `hosted_drift:`, `crawl:`
- Scanner rules: `eol:`, `supply:`, `opengrep:`, `gitleaks:`, `kingfisher:`, `trivy:`, `syft:`, `osv:`, `zizmor:`, `actionlint:`, `nuclei:`, `pqc:`, `panoptes:`, `history:`
- Advisory source: `intel`

Rules to preserve:

1. Never auto-close findings marked triaged, accepted, or false positive by a human.
2. Never auto-close `history:` or `deep_audit:` findings.
3. Mark findings cleared on `staging` while still on `main` as `awaiting_promotion`.
4. Never store raw secrets in findings, logs, or liveness responses -- store only SHA-256 fingerprints and at most a 4-character redacted prefix plus length.
5. Reserve the intake channel `scanner` strictly for `actor_kind = 'system'`.

## Protocol for adding or upgrading a scanner safely

Follow every step below before opening a PR that adds a new engine or bumps a binary version:

1. **License verification (hard gate):** Confirm the upstream project is licensed under **MIT**, **Apache-2.0**, **BSD**, **ISC**, or unmodified **LGPL-2.1** (invoked strictly as a standalone subprocess binary). **AGPL and GPL engines are strictly prohibited.**
2. **Verbatim notices:** Fetch the exact upstream `LICENSE` (and `NOTICE` if present) into `third-party/scanner/<engine>-LICENSE` (`-NOTICE`), verify its SHA-256 in `scripts/notices.mjs`, and regenerate `NOTICE.txt`.
3. **Dual-arch integrity verification and live parser proof:** Add the engine's `amd64`/`arm64` GitHub Release asset patterns to `scripts/install-scanner-tools.mjs` (mandatory live SHA-256 verification against the GitHub Releases API digest or release checksums file, recording exact tag + SHA-256 into `/opt/desk/scanner-versions.json`) and add a live synthetic execution + parser contract check in `scripts/scanner-live-compat.mjs` so daily `nightly.yml` and PR `verify.yml` catch any breaking upstream CLI or JSON schema change immediately. Never use unverified `curl | sh` downloads.
4. **Opt-in toggle and bounds:** Gate the engine behind an off-by-default `PANOPTES_SCANNER_<ENGINE>_ENABLED` flag, enforce explicit subprocess timeout, max stdout/stderr bytes, max file size, and memory/CPU limits, and never pass raw shell strings (`execFile` with explicit `argv` array only).
5. **SSRF and network guard:** Any engine that can make network calls MUST route through `apps/scanner/src/net.ts` (or disable network flags completely for offline static engines like OpenGrep/Zizmor/Actionlint/Gitleaks/Syft), refuse IP literals and private/loopback/link-local/metadata IPv4/IPv6 ranges on every DNS lookup and redirect hop, and require an explicit host allowlist for active probes.
6. **Secret redaction and untrusted framing:** Scrub all captured stderr/stdout and finding snippets before persistence; mark scanner output as untrusted data.
7. **Fixtures and tests:** Add deterministic synthetic fixtures (pure ASCII, zero real secrets or domains) and unit tests covering: normal matches, empty repo, malformed input, timeout/oversize handling, finding close on fix, and `not_run` reporting when disabled or blocked.
8. **Same-PR documentation sync:** Update this guide (`docs/agents/scanners.md`), [docs/scanning.md](../scanning.md), [docs/configuration.md](../configuration.md), and [AGENTS.md](../../AGENTS.md), then run `pnpm check`, `pnpm build`, and `pnpm run docs:check`.
