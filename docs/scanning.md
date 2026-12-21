# Repository scanning

The optional scanner reads the repositories you choose to watch. It is a third service beside the API and the worker, and it is off unless you add it. With it, the desk can read what a branch depends on, check how a GitHub repository is set up, scan source code and git history for issues and secrets, build the structural attack-path graph and AI surface posture, and inspect open GitHub pull requests without a CI job uploading anything.

Nothing here runs by default. A standard installation starts no scanner, fetches no repository and contacts no source host. Each part below reaches outside the desk and is switched on by its own setting.

## What it does

| Engine                       | Setting                                 | What leaves the desk                                                                                                                                                                                                                                    | What it stores                                                                                                                                                                                                             |
| ---------------------------- | --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Inventory                    | `PANOPTES_SCANNER_INVENTORY_ENABLED`    | A shallow `git fetch` of each watched branch, once an hour, to the repository's address.                                                                                                                                                                | Packages, action pins, container images and runtime pins per branch, and one receipt per workspace.                                                                                                                        |
| Repository settings          | `PANOPTES_SCANNER_POSTURE_ENABLED`      | Read requests to the GitHub REST API for each watched GitHub repository, once a day.                                                                                                                                                                    | One finding for each Dependabot or repository settings check that fails. A check that passes closes it.                                                                                                                    |
| Advisory intel               | `PANOPTES_SCANNER_INTEL_ENABLED`        | Queries to OSV, the GitHub Advisory Database, CISA KEV (and its GitHub mirror), FIRST EPSS, endoflife.date and optional public exploit lists.                                                                                                           | Advisories, per-repo matches, KEV/EPSS/exploit signals, runtime EOL cycles, and `intel` or `scanner` (`eol:*`) findings.                                                                                                   |
| Supply chain                 | `PANOPTES_SCANNER_SUPPLY_ENABLED`       | Anonymous reads to npm, crates.io and PyPI (plus GitHub release notes for outdated direct dependencies), once a day per repository.                                                                                                                     | Cached registry metadata, release notes and seen versions, `scanner` (`supply:*`) findings, and cached licences for CycloneDX SBOMs.                                                                                       |
| Container images             | `PANOPTES_SCANNER_IMAGES_ENABLED`       | Anonymous OCI registry reads (`docker.io`, `ghcr.io`, `quay.io`, `cgr.dev`) and OSV queries, once a day per repository. Never sends the GitHub token.                                                                                                   | Resolved tag digests, OS package inventories per digest, and fixable `intel` findings on `container_image` child assets of the repo.                                                                                       |
| Address intelligence         | `PANOPTES_SCANNER_ADDRESSES_ENABLED`    | Daily downloads of iptoasn.com ranges, the Tor exit list, abuse.ch Feodo Tracker and Spamhaus DROP v4/v6.                                                                                                                                               | Address ranges, blocklist entries, source refresh status, and enrichment on stored events whose IP address is still whole.                                                                                                 |
| Code & git history           | `PANOPTES_SCANNER_CODE_ENABLED`         | A shallow `git fetch` per watched branch (`code.scan`) and a full-history bare fetch (`history.scan`) once a day.                                                                                                                                       | `opengrep:`, `gitleaks:`, `panoptes:` (including [auth-parity route-outlier checks](auth-parity-scanner.md)) and `history:` findings, attack-path graph nodes/edges/chains per branch, and AI posture in `repos.ai_state`. |
| Pull requests                | `PANOPTES_SCANNER_PULLS_ENABLED`        | GET-only requests to the GitHub REST API for open pull requests plus a shallow `git fetch` of changed commits, once an hour.                                                                                                                            | Open pull request summaries (`pull_requests`), diff-scoped findings on child assets (`pull:<repo>#<number>`), and optional reviewer comment counts.                                                                        |
| Website surface              | `PANOPTES_SCANNER_SURFACE_ENABLED`      | Plain HTTP, HTTPS (headers and TLS certificate only; body never read) and DNS (DMARC, SPF, CAA) once a day.                                                                                                                                             | Latest check state on each watched domain and `surface:*` posture findings on `domain:<name>`; passing checks close their own findings.                                                                                    |
| Host discovery               | `PANOPTES_SCANNER_HOSTS_ENABLED`        | DNS A and AAAA lookups only (no HTTP or TLS requests), up to 200 hostnames per run, retried daily on errors.                                                                                                                                            | Resolution status on `discovered_hosts` and `discovery:host-not-watched` findings for resolving unwatched hosts.                                                                                                           |
| Repository discovery         | `PANOPTES_SCANNER_DISCOVERY_ENABLED`    | Read-only GitHub REST API listing of repositories visible to the scanner token, once a day.                                                                                                                                                             | Snapshot in `discovered_repos` / `discovery_runs` and `discovery:repo-not-watched` findings for active unwatched repositories.                                                                                             |
| PostgreSQL monitor collector | `PANOPTES_SCANNER_MONITOR_ENABLED`      | Direct read-only TLS PostgreSQL queries against `security_monitor.*` views (every 5 min) and catalog (hourly).                                                                                                                                          | Normalised activity events, identities, live catalog snapshots (`sources.catalog`), `drift:*` findings and daily address truncation.                                                                                       |
| Deep audit                   | `PANOPTES_SCANNER_DEEP_AUDIT_ENABLED`   | A shallow `git fetch` and budgeted, source-redacted calls to the active server model provider (OpenRouter, Anthropic, OpenAI, Google Gemini, or local Ollama) when launched by an admin.                                                                | Audit runs, ranked units, every candidate verdict (including refuted) and verified `deep_analysis` findings.                                                                                                               |
| CIEM access analyzer         | `PANOPTES_SCANNER_CIEM_ENABLED`         | Shallow fetch of SQL migrations and `supabase/config.toml` (plus optional read-only `security_monitor` views when present), once a day.                                                                                                                 | Access graph snapshots (`ciem_snapshots`, `ciem_access_entries`) and `ciem:*` posture findings.                                                                                                                            |
| DSPM data classifier         | `PANOPTES_SCANNER_DSPM_ENABLED`         | Shallow fetch of SQL migrations and `supabase/config.toml`, once a day.                                                                                                                                                                                 | Data sensitivity classifications (`data_classifications`, preserving manual overrides) and `dspm:*` posture findings.                                                                                                      |
| Function runtime probe       | `PANOPTES_SCANNER_PROBE_ENABLED`        | Read-only `OPTIONS`/`GET` and invalid-bearer `GET` probes to allowlisted `PANOPTES_SCANNER_PROBE_HOSTS` only (HTTPS, no IP literals or private IPs).                                                                                                    | `probe:*` posture findings for auth bypass, 5xx errors, stack trace leaks or secret-pattern matches (raw secrets are never stored).                                                                                        |
| Hosted config drift          | `PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED` | Read-only `GET` requests for enabled `hosted_baselines` on allowlisted `PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS` (Netlify headers and CSP, Supabase Auth, Cloudflare Access, Stripe webhooks, GitHub branch protection), once a day.                        | Append-only `hosted_drift_checks` history and `hosted_drift:*` posture findings.                                                                                                                                           |
| Bounded site crawl           | `PANOPTES_SCANNER_CRAWL_ENABLED`        | Same-origin read-only `GET` crawl on allowlisted `PANOPTES_SCANNER_CRAWL_HOSTS` with hard page, depth and byte bounds.                                                                                                                                  | `crawl:*` posture findings for missing CSP, missing baseline headers, 5xx responses or exposed sensitive markers.                                                                                                          |
| Secret liveness check        | `PANOPTES_SCANNER_LIVENESS_ENABLED`     | Read-only provider `GET` verification on allowlisted `PANOPTES_SCANNER_LIVENESS_HOSTS` only when explicitly launched.                                                                                                                                   | Redacted status summaries (`active`, `revoked`, `unknown`, `refused`) with SHA-256 fingerprints only; raw secrets are never logged or stored.                                                                              |
| PQC CBOM, TLS & HNDL urgency | `PANOPTES_SCANNER_PQC_ENABLED`          | Shallow fetch for CBOM scanning (`pqc.scan`) and SSRF-guarded TLS 1.3 `X25519MLKEM768` probes on allowlisted hosts (`pqc.tls_probe`); local Mosca `X + Y > Z` HNDL urgency ranking via `.panoptes-hndl.json` ([HNDL PQC scanner](hndl-pqc-scanner.md)). | `pqc_crypto_assets`, CycloneDX 1.7 CBOM snapshots with HNDL wave summaries, `pqc_tls_probes`, `pqc:*` / `pqc_tls:*` findings, and SARIF 2.1.0 (`pqc_hndl:*`) roadmaps.                                                     |

All engines are strictly read-only and **off by default**. None changes a repository, a setting, a pull request, a review comment, a registry, an alert, a website or the monitored database. See [Deep audit](deep-audit.md) before enabling `PANOPTES_SCANNER_DEEP_AUDIT_ENABLED` (which also requires `model_settings.enabled = true`).

The scanner never executes code from a repository. Inventory reads lockfiles, manifests, workflow files and container files directly from git's object store. Code, git-history and pull request scans extract bounded working copies under the scratch volume, run static analysis (`opengrep`, `gitleaks` and built-in `panoptes:` checks) without invoking repository build tools or hooks, and delete the scratch folder as soon as the job finishes.

## Before you start

- Decide which repositories to watch and who may see their dependency lists. Anyone who can read the desk can read the inventory.
- For private GitHub repositories, create a fine-grained token limited to those repositories. Give it read access to Contents and Metadata for the inventory. Add read access to Administration, Dependabot alerts and Pull requests for the repository settings checks. Give it no write permission.
- Public repositories need no token for the inventory. The repository settings checks need a token: without one they report every check as not run.

## Turn it on

1. Put the token in a file that only you can read. The default place is `scanner-github-token.private` next to `compose.yaml`. Git ignores it. To use another place, set `PANOPTES_SCANNER_GITHUB_TOKEN_PATH` to its absolute path. For public repositories only, create the file and leave it empty.

   ```sh
   umask 077
   printf '%s\n' 'paste-the-token-here' > scanner-github-token.private
   ```

2. Add the scanner to the Compose files in `.env`. Keep any files you already list.

   ```sh
   COMPOSE_FILE=compose.yaml:compose.scanner.yaml
   ```

   A shared installation lists three files: `compose.yaml:compose.access.yaml:compose.scanner.yaml`.

3. Set only the engines you want to `true` in `.env`. Any other value, or none, keeps an engine off.

   ```sh
   PANOPTES_SCANNER_INVENTORY_ENABLED=true
   PANOPTES_SCANNER_POSTURE_ENABLED=true
   PANOPTES_SCANNER_INTEL_ENABLED=true
   PANOPTES_SCANNER_SUPPLY_ENABLED=true
   PANOPTES_SCANNER_IMAGES_ENABLED=true
   PANOPTES_SCANNER_ADDRESSES_ENABLED=true
   PANOPTES_SCANNER_CODE_ENABLED=true
   PANOPTES_SCANNER_PULLS_ENABLED=true
   PANOPTES_SCANNER_SURFACE_ENABLED=true
   PANOPTES_SCANNER_HOSTS_ENABLED=true
   PANOPTES_SCANNER_DISCOVERY_ENABLED=true
   PANOPTES_SCANNER_MONITOR_ENABLED=true
   ```

4. Start it.

   ```sh
   docker compose up -d --build --wait scanner
   docker compose logs --tail 20 scanner
   ```

   The first log line says which engines are on and whether a token file is set. It never shows the token.

The token is mounted read-only as a Compose secret. The scanner reads the file each time a job needs it, so replacing the file takes effect on the next job with no restart. The token is not in the image, the database, a setting or the environment of the scanner. It reaches git only as a request header for `https://github.com/`, and the GitHub API only as a request header for the API address. It is taken out of every error and result before they are stored.

## Watch a repository

An administrator signed in as a person adds, pauses and removes repositories and requests a scan directly in **Repositories & scans** (`/repositories`) or through the REST operations below. These changes are audited. An integration token cannot make them.

| Operation        | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `repos.add`      | Watches a repository under a name such as `team/shop`, at an HTTPS address or a mounted local path, with up to 20 branches. Adding a name that is already watched updates its address and branches.                                                                                                                                                                                                                                                                                               |
| `repos.pause`    | Pauses or resumes a repository. A paused repository is not fetched or checked.                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `repos.remove`   | Stops watching, deletes stored inventory, marks stored graph nodes and edges gone and breaks open attack-path chains. Findings, receipts and the repository asset stay.                                                                                                                                                                                                                                                                                                                           |
| `domains.add`    | Watches a public domain name for website surface checks and queues an immediate `surface.check` (plus `hosts.resolve` to close any matching unwatched-host finding).                                                                                                                                                                                                                                                                                                                              |
| `domains.remove` | Removes a watched domain name from the watch list. Historical findings remain.                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `hosts.dismiss`  | Records a reason why a discovered hostname is not watched and closes its open `discovery:host-not-watched` finding.                                                                                                                                                                                                                                                                                                                                                                               |
| `scans.launch`   | Queues a scan now (`inventory`, `intel`, `dependabot`, `supply`, `images`, `addresses`, `code`, `history`, `pulls`, `surface`, `hosts`, `discovery`, `activity`, `catalog`, `ciem`, `dspm`, `probe`, `hosted_drift`, `crawl`, `liveness`, or `all`, plus optional `refresh_feeds`). A scan that is already waiting is not queued twice. A paused repository is refused with `conflict`. A repository that is not on GitHub gets no settings or pull request job, so the answer lists none for it. |

Readers and agents with the `read` scope can use `repos.list`, `repos.status`, `repos.discovered`, `domains.list`, `hosts.discovered`, `sources.catalog`, `scans.list`, `scans.get`, `inventory.search`, `sbom.export`, `posture.checks`, `posture.ai`, `intel.search`, `intel.get`, `supply.list`, `images.list`, `graph.search`, `graph.neighbors`, `chains.list`, `chains.get`, `pulls.list`, `pulls.get`, `ciem.list`, `ciem.summary`, `dspm.list`, `hosted.baselines_list` and `controls.framework_coverage`. A signed-in account with `triage` can call `chains.triage`, and signed-in administrators can also manage targets, manual overrides and declarative baselines with `graph.mark_target`, `dspm.classify`, `hosted.baseline_set` and `controls.mapping_set`. See the [operation index](operations.md) for inputs and outputs.

Scans have their own queue. The **Jobs** screen lists the worker's activity checks and saved queries, never scans, so it can say that no jobs are scheduled while scans run. Read `scans.list` and `scans.get`. A scan that failed and later finished shows no error. A scan that ended failed keeps its last error.

Use the repository name your CI reports use. The scanner then files under the same repository as your pipeline, and a finding or component from either source lands in one place.

## Read the inventory

After a successful read of a branch, three things are true.

- `inventory.search` lists what the branch holds: by repository and branch, by exact package name to see where a package is used, or by a search string.
- `sbom.export` returns the branch as one CycloneDX 1.7 document. When the supply-chain engine has cached package registry metadata, `sbom.export` includes those licences on each matching component.
- The scanner has filed one CycloneDX receipt per workspace folder through [report intake](report-intake.md), as the system, with the channel `scanner` and the commit it read. A workspace is the folder that holds the lockfile, manifest or container file. Workflow files count toward the root.

These receipts are ordinary inventory receipts. [Workspaces](workspaces.md) lists each workspace and its components, and the component index counts the scanner as one more stream beside any pipeline that uploads the same workspace. A smaller scanner bill never hides what a pipeline reported, because each channel is read on its own. A [release check](releases.md) reads the scanner's receipts only when its policy names the channel `scanner` as one of its streams.

Check a receipt before you rely on it. Use `intake.history` with the channel `scanner`, and match the repository, workspace, branch and commit to what you expect. Report intake keeps the channel name `scanner` for the scanner. An upload by a person or a pipeline under that name, in any letter case, is refused as invalid input. A file whose own tool is named `scanner` is refused too, unless the upload names another channel. `pnpm report` says which name is kept in both cases. The upload form says it under the channel field when the name was typed there. For a file that only names its tool `scanner`, the form shows its general hint about the file: add a channel name and preview again. REST and MCP answer `invalid_input` with their fixed text.

The site shows the channel on every receipt and does not show who filed it, so the channel is how you tell the scanner's receipt from a pipeline's there. `intake.history` also returns `actor_kind`: a scanner receipt carries both channel `scanner` and `actor_kind` `system` (`system` alone also covers other built-in host importers that use their own channel). A desk that took uploads before it kept the name can hold older receipts under `scanner` with another `actor_kind`. The scanner never treats those as its own. Check for them once with `intake.history` before you rely on the channel alone.

**CI reports** lists the scanner's receipts in the same history as uploads, with `scanner` as the channel. The workspace list and a service's workspace row name only the format of the latest receipt. Open the receipt to see its channel.

### Limits of the receipts

Report intake accepts a bill of up to 4,000 components and 448 KiB, and refuses a whole bill for one component it cannot take. The scanner therefore leaves things out, and says so in the scan result:

- `sbom_components_skipped` counts components whose name or version intake does not accept, such as an image pinned by digest, a registry address with a port or a version that is a URL.
- `sbom_workspaces_skipped` counts folders a report cannot name, such as one with a space.
- `sbom_too_large` counts workspaces over either limit. Such a workspace gets no receipt at all.
- `receipts_refused` counts bills intake refused, for example because a person retired one of the component assets.
- `receipts_held` counts workspaces given no receipt because a file of theirs could not be read; their last receipt stands until every file of the workspace parses again.

The full inventory is still in `inventory.search` and `sbom.export` in each of these cases. A release check that depends on a workspace with no scanner receipt needs a CI upload for it.

When a workspace disappears from a branch and every file the inventory saw could be read, the scanner files an empty receipt for it so that the last one stops naming packages.

A file the inventory sees and cannot read becomes one medium finding per repository and branch, `inventory:not_parsed`. It lists the paths. The scanner closes it after a read that sees none. It carries the source `posture`, like the findings below.

## Read the repository settings checks

`posture.checks` lists the checks and what each last said: failed, passed, not run or unknown. A failed check is a finding on the repository with the source `posture`. It gets a ticket and a deadline from the severity policy like any finding, and a [routing rule](workflow.md) can match it by source, rule or repository. It has no workspace or service, because it is about the repository as a whole.

In the site, **Findings** lists a scanner finding under its repository with the source **Posture**. The source **Scanner** there means a finding from an uploaded report, not from this service. A scanner finding has no owner until a person assigns it or a routing rule matches it. It then shows in **My work** for that owner. A workspace filter in **Findings** hides it. A service's finding counts and a ticket's receipt never include it, because both read report receipts. The desk does not place a finding in a workspace by its path.

- A repeated failure updates **Last seen** on the same finding. It never adds a second one.
- A check that passes closes only the finding this engine filed for that check, by its own fingerprint. Scanner-owned findings use reserved rule prefixes across posture (`dependabot:`, `github:`, `inventory:`, `surface:`, `discovery:`, `drift:`, `ciem:`, `dspm:`, `probe:`, `hosted_drift:`, `crawl:`), external and native scanner engines (`eol:`, `supply:`, `opengrep:`, `gitleaks:`, `kingfisher:`, `trivy:`, `syft:`, `osv:`, `zizmor:`, `actionlint:`, `nuclei:`, `pqc:`, `pqc_tls:`, `pqc_hndl:`, `panoptes:`, `history:`, `agent-guard:`, `intent-drift:`, `auth-parity:`, `attack-delta:`, `hndl-pqc:`), and `intel` advisories, so automated closing never touches a finding filed by a person, a CI report or another source.
- A finding that a person triaged, marked a false positive or accepted is left as it is, whether the check fails or passes later.
- A check that could not run files nothing and closes nothing. The scan result gives the reason. A refused token, a missing permission and a rate limit all end this way.
- Two checks compare Dependabot alerts with `intel_matches` once advisory matching has run for the synced commit. When advisory matching has not run for that commit, those two checks report not run and leave findings unchanged.

## Advisory, supply-chain, image and address engines

Each additional engine is off until its setting is `true` and runs strictly on read-only HTTP calls with response byte caps and timeouts:

- **Advisory intel** (`PANOPTES_SCANNER_INTEL_ENABLED=true`): runs `intel.refresh` every six hours (CISA KEV with GitHub mirror fallback, FIRST EPSS, endoflife.date runtime cycles, and optional public exploit lists from Exploit Database, Metasploit and nuclei-templates) and queues `intel.match` after each `inventory.sync` or feed refresh. Findings are refined for non-shipping or dev-only dependencies (never lowering KEV below high or malicious packages at all), marked `awaiting_promotion` when cleared on staging but still present on main, and closed when cleared across all watched branches. Read stored advisories and matches through `intel.search` and `intel.get`.
- **Supply chain** (`PANOPTES_SCANNER_SUPPLY_ENABLED=true`): runs `supply.check` daily per enabled repository against npm, crates.io (rate-limited to one request per second) and PyPI, plus GitHub release notes for outdated direct dependencies. Flags deprecations, yanks, removed versions, npm security placeholders, newly published versions, added install scripts, publisher changes, copyleft or unknown licences on shipped packages, and release notes mentioning security fixes without an advisory. Read cached registry results through `supply.list`.
- **Container images** (`PANOPTES_SCANNER_IMAGES_ENABLED=true`): runs `images.scan` daily per enabled repository against the allow-listed public registries (`docker.io`, `ghcr.io`, `quay.io`, `cgr.dev`) anonymously, never sending the GitHub token and refusing private, loopback or link-local addresses inside DNS resolution. Layers are streamed in memory (never unpacked to disk) to read only `os-release`, dpkg status and apk installed databases, then matched against OSV. Fixable advisories are filed on `container_image` child assets linked to the repository asset (`parent_id`). Read image statuses through `images.list`.
- **Address intelligence** (`PANOPTES_SCANNER_ADDRESSES_ENABLED=true`): runs `addresses.refresh` daily to refresh iptoasn.com ranges, Tor exit nodes, abuse.ch Feodo Tracker and Spamhaus DROP v4/v6, keeping prior data when a source fails, and enriches stored events whose IP address has not yet been truncated.

## Code, git history, attack paths and pull requests

When `PANOPTES_SCANNER_CODE_ENABLED=true`, the scanner queues `code.scan` for every watched branch and `history.scan` once per repository every day:

- **Static analysis and secrets**: `code.scan` runs upstream-latest SHA-256-verified `opengrep` (with `rules/opengrep`) and `gitleaks` (exact versions built into the image are recorded in `/opt/desk/scanner-versions.json` by `scripts/install-scanner-tools.mjs`), optional external binaries (`kingfisher`, `trivy`, `syft`, `osv-scanner`, `zizmor`, `actionlint`, passive `nuclei`), built-in `panoptes:` checks (workflows, SQL migrations, dynamic code sinks, caller patterns, [Auth-Parity](auth-parity-scanner.md), and AI surface posture), and [Agent Guard](agent-supply-chain-scanner.md) (`apps/scanner/src/agent-guard/`, detecting Unicode steganography, hidden prompt smuggling, MCP cross-tool poisoning and rug-pull schema drift, and IDE/Devcontainer/agent auto-exec hooks). Secret values are hashed in memory to match known public keys and dropped immediately; findings store only a redacted prefix (at most four characters) and length, never the raw secret.
- **Finding ownership and workspace attribution**: scanner code and secret findings carry source `scanner` and rule prefixes `opengrep:`, `gitleaks:`, `panoptes:` and `history:`. `findings.file` reserves these prefixes for the desk scanner so a scan never closes or alters a finding filed by a person or a CI receipt. When a finding's path sits inside a configured `service_workspaces` entry for the same repository, the longest matching workspace prefix is attached to `location.workspace` while preserving the finding's repository asset key and fingerprint.
- **Branch promotion and inline marks**: a finding fixed on `staging` while still present on `main` moves to `awaiting_promotion` instead of staying open or closing early. Inline `panoptes:ignore` and `panoptes:public` source marks suppress matching scanner findings without overwriting human false-positive decisions.
- **Test-fixture and rule-example isolation**: shared path and content classifiers (`apps/scanner/src/code/classification.ts`) keep test, mock, spec, e2e, storybook, and fixture files out of deployed client, live endpoint, MCP server/tool, CIEM/DSPM, Kubernetes workload, and production CBOM inventories, and exclude OpenGrep/Semgrep rule definitions (`rules/opengrep/`, `rules/semgrep/`, `opengrep-rules/`, `semgrep-rules/`, YAML rulepacks) and `ruleid:`/`ok:` rule-test fixtures from being scanned as vulnerable application code. Real `.github/workflows/*.yml`, SQL migrations, Dockerfiles, Compose files, IaC manifests, and shipped application code remain scanned, and human-reviewed findings are never altered.
- **Attack-path graph and chains**: on each watched branch, `code.scan` extracts routes, functions, tables, secrets, policies and external boundaries into `graph_nodes` and `graph_edges`, then computes multi-hop attack-path `chains`. Use `graph.search`, `graph.neighbors`, `chains.list` and `chains.get` to inspect them. Signed-in administrators can mark high-value targets with `graph.mark_target`, and signed-in `triage` accounts can record chain triage decisions with `chains.triage`. For pre-merge pull-request blast-radius diffing and CI gating, see [Pre-Merge Attack-Path Delta Scanner](attack-path-delta-scanner.md).
- **AI posture**: `code.scan` records each watched branch's detected AI SDKs, model providers, prompt templates and agent tool boundaries in `repos.ai_state`, readable through `posture.ai`.
- **Per-engine execution health and partial coverage**: Every engine executed (or skipped cleanly when disabled) records an append-only row in `scan_engine_runs` with its exact `outcome` (`ok`, `partial`, `failed`, or `not_run`), findings count, timestamps, target repository and branch, and a strictly sanitized `failure_reason` (never raw stderr containing URLs, tokens, or local paths). When an enabled engine fails or produces partial output during `code.scan`, the parent job records `partial_coverage: true` and `failed_engines` rather than reporting clean completion. `scans.engines_status`, `scans.list`, `scans.get`, `repos.status`, and **Repositories & scans** surface `ok`, `partial`, `failing`, and `not_run` states plus recent affected repository/branch triage details without inferring engine health from generic parent `code.scan` job rows.
- **Git-history secrets**: `history.scan` inspects commit history with `gitleaks` for leaked credentials that may no longer appear in the working tree, filing under `history:<rule>` without storing raw secret values. History findings are never auto-closed by a scan.

When `PANOPTES_SCANNER_PULLS_ENABLED=true`, `pulls.scan` reads open GitHub pull requests every hour using strictly `GET` requests:

- Each open pull request is recorded in `pull_requests` and represented as a child asset `pull:<repo>#<number>` whose `parent_id` points to the repository asset `repo:<repo>`.
- Findings are scoped to changed lines in the pull request diff and closed automatically when the pull request closes or the offending change is removed. When a pull request modifies supported lockfiles (`pnpm-lock.yaml`, `package-lock.json`, `Cargo.lock`, `uv.lock`, `poetry.lock`) or `.github/workflows/*.yml`, `pulls.scan` also runs the offline [Intent-Drift supply-chain scanner](intent-drift-scanner.md) to flag pre-CVE hash mutations, newly added install scripts, non-canonical tarball hosts, floating/retargeted GitHub Actions, and typosquats under `supply:intent-drift-*`.
- When `PANOPTES_SCANNER_PR_REVIEWER_LOGIN` is set, `pulls.scan` also counts and summarizes review comments from that GitHub login without posting anything back to GitHub.

## Website surface, discovery and the PostgreSQL monitor collector

- **Website surface (`surface.check`)**: resolves each watched domain before connecting and refuses any private, loopback, link-local or reserved IPv4/IPv6 address on the initial lookup and on every redirect hop. Follows at most 3 same-site HTTPS redirects on the expected port, never reads the response body, inspects TLS validity/expiry and security headers (HSTS, CSP, `X-Content-Type-Options`, HTTP-to-HTTPS redirect) plus DNS DMARC, SPF and CAA records.
- **Host discovery (`hosts.resolve`)**: resolves discovered hostnames under watched domains with DNS `A`/`AAAA` lookups alone (optional `PANOPTES_SCANNER_DNS_SERVERS`), at most 200 hostnames per run, retrying transient errors after 24 hours. Never sends HTTP or TLS requests to discovered hostnames.
- **Repository discovery (`repos.discover`)**: performs GET-only GitHub REST listings (never following redirects) of repositories visible to the scanner token and files `discovery:repo-not-watched` for active repositories not on the watch list.
- **PostgreSQL monitor collector (`monitor.collect`, `monitor.catalog`, `events.truncate_addresses`)**: connects directly to `PANOPTES_MONITOR_DATABASE_URL` with `default_transaction_read_only = on` and a 15 s statement timeout, verifies both with `SHOW`, and refuses any role with superuser/role attributes, base-table access or write privileges on `security_monitor`. Remote hosts require TLS and verify certificates against `/opt/desk/certs/supabase-ca.crt` by default (`PANOPTES_MONITOR_CA_FILE` overrides it; `system` uses the OS trust store; `sslmode=require` falls back without verification and is recorded). Full-read views stop past 500,000 rows (`too_many_rows`). Hourly catalog snapshots store structure only (names, flags and expression/body hashes, never rows or source text) and compare against the tied branch's graph when populated, filing `drift:*` findings. Daily address truncation shortens stored event IP addresses older than 30 days to `/24` or `/48`.

## Bounds

| Bound                 | Value                                                                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| One git command       | 10 minutes.                                                                                                                                 |
| One job               | 30 minutes (10 minutes for `monitor.collect`, `monitor.catalog` and `events.truncate_addresses`).                                           |
| One fetched branch    | 2,048 MB on the scratch volume. Change it with `PANOPTES_SCANNER_CHECKOUT_MAX_MB`, from 16 to 65536.                                        |
| One file read         | 20 MiB, 60 seconds and 768 MB heap in an isolated parser thread. A file past any of these is counted as skipped and the read is incomplete. |
| One branch inventory  | 200,000 files (32 MiB tree listing), 5,000 read files, 256 MiB of file text and 100,000 items. Past any of these the job fails.             |
| One Dependabot config | 256 KiB, 2,000 directory patterns (under 1,000 characters each) and 5,000,000 coverage steps. Past any of these the check does not run.     |
| One surface check     | 15 seconds per request, 32 KiB headers, at most 3 same-site HTTPS redirects, body never read, private/reserved IPs refused on every hop.    |
| One host resolution   | 200 hostnames per run, 5 seconds per DNS lookup, 24-hour retry interval for transient DNS failures.                                         |
| One monitor read      | 15 s statement timeout, 500 rows per log page (40 pages / 240 s budget per run), 500,000-row ceiling on full-read state views.              |
| Transports            | HTTPS, and local paths for a mounted repository. No SSH, no git protocol, no submodules, no tags.                                           |
| The container         | Read-only root, no added privileges, 2 CPUs, 2 GB of memory, a non-root user.                                                               |

The scanner image holds git from one dated Debian snapshot plus the nine optional scanner binaries (`opengrep`, `gitleaks`, `kingfisher`, `trivy`, `syft`, `osv-scanner`, `zizmor`, `actionlint`, `nuclei`) fetched from official GitHub Releases with live SHA-256 verification (`scripts/install-scanner-tools.mjs`), their exact build manifest (`/opt/desk/scanner-versions.json`), and `rules/opengrep`. Their verbatim notices are included in `NOTICE.txt`. The default image for the API and the worker does not change and holds none of them.

## Turn it off

Set an engine to `false` and recreate the scanner to stop that engine. To remove the scanner, take `compose.scanner.yaml` out of `COMPOSE_FILE` and remove the container:

```sh
docker compose up -d --remove-orphans
```

Stored inventory, receipts and findings stay. The scratch volume can be removed while the scanner is stopped. Delete the token file and revoke the token at GitHub when you no longer need it.

## Defensive security dogfooding

For structured self-assessments of your own repositories alongside automated scanner engines, use the zero-dependency surface-first dogfooding framework (`pnpm dogfood` / `scripts/panoptes-dogfood.mjs`) described in [defensive security dogfooding](security-dogfooding.md). It maps HTTP, SQL RLS, CLI, CI workflow, container port, desktop updater, and AI/MCP surfaces statically, tracks dual-principal authorization verification in an anti-handwaving coverage ledger, and exports honest Markdown, SARIF 2.1.0, and PTaaS (`/pentests`) intake bundles.

## What this does not do

- It does not write back to GitHub: it never posts pull request reviews, commits fixes, changes repository settings or dismisses alerts.
- It does not verify that a commit was built or deployed. A scanner receipt says what a branch held when it was read.
- It never closes or edits a finding filed by a person or a CI receipt. It closes only scanner-owned findings under reserved rule prefixes (`posture` `dependabot:*`/`github:*`/`inventory:*`/`surface:*`/`discovery:*`/`drift:*`/`ciem:*`/`dspm:*`/`probe:*`/`hosted_drift:*`/`crawl:*`, `scanner` `eol:*`/`supply:*`/`opengrep:*`/`gitleaks:*`/`kingfisher:*`/`trivy:*`/`syft:*`/`osv:*`/`zizmor:*`/`actionlint:*`/`nuclei:*`/`pqc:*`/`pqc_tls:*`/`pqc_hndl:*`/`panoptes:*`/`history:*`/`agent-guard:*`/`intent-drift:*`/`auth-parity:*`/`attack-delta:*`/`hndl-pqc:*`, and `intel`); `deep_audit:` and `history:` findings are never closed automatically.
- Backups include the watched repositories, domains, discovered hosts and repositories, PostgreSQL monitor collector sources/views/catalog state, inventory, advisory/registry/image/address caches, scan history, pull requests, attack-path graph, chains, deep audit records, CIEM/DSPM snapshots, hosted drift baselines/checks and compliance framework mappings. They never include the token file or model key file. See [recovery](recovery.md).
