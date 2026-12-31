# Zero-Day Supply-Chain Intent-Drift Scanner

[Operator handbook](README.md) / [Repository scanning](scanning.md) / [Agent scanner guide](agents/scanners.md)

The Panoptes Intent-Drift scanner (`apps/scanner/src/supply/intent-drift.ts`) detects zero-day supply-chain compromises **before any CVE, GHSA, or OSV advisory exists**. Rather than relying only on known-vulnerability databases, Intent-Drift compares the declared intent and behavioral capabilities of a dependency or GitHub Action before and after an update using deterministic, zero-dependency static analysis.

## Threat model

Known-advisory scanners catch compromises only after a malicious release is discovered, reported, and published to OSV or GHSA -- leaving an exposure window measured in hours or days. High-impact supply-chain incidents (such as `event-stream`, `ua-parser-js`, `lottie-player`, `nx`, and `tj-actions/changed-files`) share deterministic pre-CVE signals that appear immediately inside a lockfile diff, workflow diff, or package release:

1. **Same-version artifact mutation:** An already-published version keeps its exact semver string or GitHub Action version tag while its SHA-512/SHA-256 integrity digest, tarball host, or pinned commit SHA changes.
2. **Lifecycle install-hook injection:** A patch or minor update introduces a `preinstall`, `install`, `postinstall`, `prepare`, `build.rs`, `setup.py` `cmdclass`, or composite shell step where the previous release had none.
3. **Credential-stealer trojan trifecta:** An update newly combines environment or credential harvesting (`process.env`, `os.environ`, `~/.ssh`, `~/.aws`, `~/.npmrc`, CI tokens) with outbound network egress or child process execution.
4. **Stealth capability escalation:** A pure-computation library suddenly acquires process execution, network egress, dynamic code evaluation, native binary artifacts, or high-entropy obfuscated payloads in a patch bump.
5. **Registry, provenance, or publisher regression:** A tarball switches away from its canonical registry (`registry.npmjs.org`, `crates.io`, `pypi.org`) to an untrusted host or git URL, drops verified SLSA/Sigstore provenance attestations, or abruptly changes publisher.
6. **GitHub Actions retargeting or mutability:** A workflow action switches repository owner, downgrades from an immutable 40-character commit SHA to a floating tag/branch (`@v1`, `@main`), or changes commit SHA unexpectedly.
7. **Typosquatting and combosquatting:** A newly introduced dependency mimics a popular ecosystem package or an existing repository dependency via transposition, delimiter confusion, scope confusion, or deceptive affixes (`-official`, `-auth`, `-sdk`, `-cli`, `-utils`, `-js`, `-node`).

All analysis runs offline with zero external runtime dependencies, zero execution of untrusted repository code, symlink-safe traversal, bounded file and byte budgets, and pure linear/bounded parsing with zero ReDoS exposure.

## Architecture and modules

| Module                                            | File                                       | Responsibility                                                                                                                                                                                                                                                                          |
| ------------------------------------------------- | ------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Lockfile & action delta extractor                 | `apps/scanner/src/supply/lockfile-diff.ts` | Zero-dependency linear parsers for `pnpm-lock.yaml` (v6/v9), `package-lock.json` (v2/v3), `Cargo.lock`, `uv.lock`, `poetry.lock`, and `.github/workflows/*.yml`; computes `DependencyDelta[]`, semver jump kinds, unified-diff `before` reconstruction, and commit-to-commit git diffs. |
| Behavioral capability fingerprinter & rule engine | `apps/scanner/src/supply/capabilities.ts`  | Bounded, symlink-safe extraction of 7 behavioral capability classes, exact Shannon entropy (`H = -sum(p_i * log2(p_i))`) and obfuscation detectors, plus the differential `analyzeIntentDrift` rule engine.                                                                             |
| Multi-ecosystem typosquat detector                | `apps/scanner/src/supply/typosquat.ts`     | Exact Damerau-Levenshtein distance (including adjacent transpositions), delimiter normalization, npm scope-confusion checks, and combosquat affix matching against curated corpora (`npm`, `pypi`, `cargo`, `github-actions`) plus existing repository dependencies.                    |
| Orchestrator, Policy Drift & SARIF 2.1.0          | `apps/scanner/src/supply/intent-drift.ts`  | Exports `scanIntentDrift`, `scanIntentDriftDirectories`, `intentDriftToSarif`, `scanPullIntentDrift`, plus v2 declared-policy/OpenAPI/comment drift analyzers (`scanPolicyIntentDrift`, `policyIntentDriftToSarif`).                                                                    |

## Lockfile and workflow support matrix

| Ecosystem        | Format                                    | Extracted integrity & metadata                                                                                                                | Key deltas detected                                                                                                     |
| ---------------- | ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `npm`            | `pnpm-lock.yaml` (v6 & v9)                | `importers`, `packages`, `snapshots`, `resolution.integrity`, `tarball`/`registry`, `dev`/`optional`/direct flags, peer/transitive signatures | `added`, `removed`, `upgraded`, `downgraded`, `source_changed`, `integrity_changed_same_version`, peer/transitive drift |
| `npm`            | `package-lock.json` (v2 & v3, shrinkwrap) | `packages`, `resolved`, `integrity`, `hasInstallScript`, `dev`/`optional`/direct flags, dependency edges                                      | Same-version hash mutation, `hasInstallScript` flipped `false -> true`, tarball host switch, semver jumps               |
| `cargo`          | `Cargo.lock`                              | `[[package]]` name, version, registry/git `source`, SHA-256 `checksum` (including legacy `[metadata]`), dependency list                       | Same-version checksum mutation, crates.io to git/untrusted registry hijack, crate upgrades and additions                |
| `pypi`           | `uv.lock` & `poetry.lock`                 | Package name (PEP 503 normalized), version, registry/git/url source, all wheel and sdist `sha256:` hashes                                     | Same-version wheel/sdist hash mutation, non-canonical wheel or index URL, package upgrades and additions                |
| `github-actions` | `.github/workflows/*.yml`, `*.yaml`       | `uses:` owner, repo, subpath, commit SHA or tag/branch ref, trailing `# vX.Y.Z` version comment, line number                                  | Same-tag SHA repointing, owner transfer/fork hijack, SHA-to-floating-tag downgrade, unpinned mutable refs               |

An npm, pnpm or yarn lockfile can hold several copies of one package version, for example behind an npm alias. Each copy is compared. A copy with a digest that no earlier copy had, or with a new address and no digest, is reported as `integrity_changed_same_version`, even when a clean copy stands beside it. A copy whose digest uses another algorithm cannot be compared and is reported as `added`.

## Behavioral capability classes

`extractCapabilitiesFromFiles` and `extractCapabilitiesFromDirectory` classify unpacked package manifests and source files into seven deterministic capability classes:

- **`lifecycle_install_script`**: npm `preinstall`/`install`/`postinstall`/`prepare`/`prepublishOnly`, Cargo `build.rs` and `[package] build =`, Python `setup.py` `cmdclass` install hooks, and GitHub Actions `runs.using: composite` shell steps.
- **`process_exec`**: `child_process` (`exec`/`execSync`/`spawn`/`fork`), `Deno.Command`, `Bun.spawn`, Python `subprocess`/`os.system`, Rust `std::process::Command`, `curl | sh`, `bash -c`, and `powershell -enc`.
- **`env_harvest`**: bulk `process.env` (`Object.keys`, `JSON.stringify`, spread), sensitive credential env vars (`GITHUB_TOKEN`, `NPM_TOKEN`, `AWS_SECRET_ACCESS_KEY`), `os.environ` dumps, `std::env::vars()`, and reads of `~/.ssh`, `~/.aws`, `~/.npmrc`, `~/.gitconfig`, or `.cargo/credentials`. Benign checks such as `process.env.NODE_ENV` or `process.env.DEBUG` are excluded to avoid noise.
- **`network_egress`**: `fetch`, `http.request`/`https.request`, `net.connect`, `tls.connect`, `dgram`, `dns.lookup`/`dns.resolve`, `WebSocket`, `XMLHttpRequest`, Python `requests`/`urllib.request`/`httpx`/`aiohttp`, Rust `TcpStream`/`reqwest`, and `curl`/`wget`/`nc`.
- **`dynamic_code_eval`**: `eval(`, `new Function(`, `vm.runInNewContext`, `WebAssembly.instantiate`, `Module._compile`, and `Buffer.from(..., 'base64')` paired with `eval`/`require`/`exec`.
- **`native_binary`**: `.node`, `.so`, `.dylib`, `.dll`, `.exe`, `.wasm` files plus ELF, Mach-O, PE/MZ, and WASM binary header magic bytes.
- **`obfuscation_high_entropy`**: exact Shannon entropy (`H = -sum(p_i * log2(p_i))`) paired with dense hex/unicode escape runs (`\xHH`, `\uHHHH`), high-entropy base64 payload blobs (`>= 120` chars, `H >= 5.0`), `String.fromCharCode` / Python byte-array decoders, `_0x` obfuscator identifier signatures, and opaque packed single-line payloads (`>= 500` chars, `H >= 5.4`, whitespace ratio `< 0.04`). Source maps (`*.map`), minified bundles (`*.min.js`), lockfiles, and binary image assets are skipped automatically.

## Rule catalog and CWE mappings

| Rule ID                                          | Severity            | CWEs                  | Trigger                                                                                                                                                                                                                                                                                |
| ------------------------------------------------ | ------------------- | --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `intent-drift-same-version-hash-mutation`        | `critical`          | `CWE-829`, `CWE-494`  | Same dependency version or exact semver Action version comment (`# v7.2.1`) with mutated integrity hash, tarball URL, or commit SHA; also fires on unverified, fork-origin, owner-changed, or capability-escalating SHA swaps on coarse moving Action tags (`# v7`, `# v8`, `# v7.2`). |
| `intent-drift-patch-install-script`              | `critical`          | `CWE-506`, `CWE-829`  | Patch, minor, prerelease, or same-version update newly adds an install lifecycle hook (or lockfile `hasInstallScript: true`).                                                                                                                                                          |
| `intent-drift-trojan-trifecta`                   | `critical`          | `CWE-506`, `CWE-1357` | Newly combines `env_harvest` with `network_egress` or `process_exec`.                                                                                                                                                                                                                  |
| `intent-drift-stealth-capability-escalation`     | `high`              | `CWE-506`, `CWE-1357` | Patch, prerelease, or same-version bump newly adds `process_exec`, `network_egress`, `dynamic_code_eval`, `native_binary`, or `obfuscation_high_entropy`.                                                                                                                              |
| `intent-drift-registry-or-provenance-regression` | `high`              | `CWE-829`, `CWE-1357` | Tarball switches away from canonical registry (outside optional `allowedRegistryHosts`), drops SLSA provenance attestation, or abruptly changes publisher.                                                                                                                             |
| `intent-drift-action-floating-or-retargeted`     | `high` / `critical` | `CWE-829`, `CWE-1357` | GitHub Action owner transfer (`critical`), SHA-to-mutable downgrade (`critical`), mutable branch/tag ref (`high`/`critical`), or unannotated SHA retargeting (`high`).                                                                                                                 |
| `intent-drift-typosquat-dependency`              | `high` / `critical` | `CWE-1357`, `CWE-506` | Newly added dependency matches a canonical top package or existing repo dependency via Damerau-Levenshtein distance, delimiter confusion, scope confusion, or combosquat affixes.                                                                                                      |

## Declared security policy, OpenAPI, and comment intent drift (v2)

Beyond package and workflow diffs, `scanPolicyIntentDrift(files)` and `policyIntentDriftToSarif(report)` detect mismatches between **declared security contracts** and **actual implemented route/handler capabilities** across all 14 frameworks supported by `auth-parity`:

| Rule ID                                    | Severity            | CWEs                 | Trigger                                                                                                                                                                     |
| ------------------------------------------ | ------------------- | -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `intent-drift-doc-claim-contradiction`     | `high` / `critical` | `CWE-862`, `CWE-693` | Explicit guarantees in `SECURITY.md` or security policy docs (all API routes authenticated, read-only service, no shell execution, RLS on all tables) contradicted by code. |
| `intent-drift-openapi-auth-mismatch`       | `high` / `critical` | `CWE-862`, `CWE-863` | OpenAPI 3.x / Swagger 2.0 `security` or admin-role declarations missing in the implemented handler, `security: []` on privileged mutations, or undocumented unauth writes.  |
| `intent-drift-comment-capability-mismatch` | `high` / `critical` | `CWE-862`, `CWE-639` | Comments/docstrings claiming `read-only`, `admin-only`, `authenticated-only`, or `tenant-scoped` behavior while the handler mutates data or omits the claimed guard/scope.  |

Test/fixture paths (`tests/`, `__fixtures__/`, `*.test.*`), OpenGrep/Semgrep rule packs, and aspirational/negated comments (`TODO`, `FIXME`, `planned`, `not yet`) are automatically excluded to preserve precision.

## GitHub Actions moving-tag patch-pin provenance

Dependabot and GitHub Actions commonly pin immutable 40-character commit SHAs alongside a coarse moving major or major.minor version comment (for example `uses: actions/checkout@<sha1> # v7` updated to `uses: actions/checkout@<sha2> # v7` when `v7.0.1` advances to `v7.0.2`). To eliminate false positives without weakening tag-repointing detection, `lockfile-diff.ts` and `capabilities.ts` separate exact semver comments from coarse moving tags:

- **Exact semver tags (`# v7.2.1`, `# 7.2.1`, `# v7.2.1-rc.1`):** Treated as immutable patch versions. Changing the pinned SHA while keeping the same exact patch tag ALWAYS fires critical `intent-drift-same-version-hash-mutation`, even on Dependabot PRs.
- **Coarse moving major/minor tags (`# v7`, `# v8`, `# v7.2`):** Suppressed from `intent-drift-same-version-hash-mutation` ONLY when ALL of the following hold:
  1. Both before and after refs remain pinned to 40-character commit SHAs under the exact same `owner/repo` (no owner transfer or downgrade to a mutable ref).
  2. Verified automation or release provenance is present (non-fork `dependabot[bot]` PR context in `pulls.scan`, GPG-verified GitHub-committed Dependabot workflow commits in local CLI diffs, or explicit verified release-tag metadata).
  3. No behavioral capability or lifecycle script escalation accompanies the update.
- **Fail-closed defaults:** Unexplained or manual SHA swaps without verified provenance, fork pull requests, owner transfers, capability escalations, and all package-manager lockfile (`pnpm-lock.yaml`, `package-lock.json`, `Cargo.lock`, `uv.lock`, `poetry.lock`) same-version hash mutations always continue firing critical `intent-drift-same-version-hash-mutation`.

## Typosquatting false-positive guards

To keep pull request findings actionable and low-noise, `typosquat.ts` enforces strict guards:

- Exact canonical matches and curated legitimate sibling packages (such as `lodash-es`, `react-dom`, `python-dotenv`, `serde_json`, `tokio-util`, `express`) return no finding.
- PEP 503 equivalent PyPI names (`scikit_learn` vs `scikit-learn`) normalize to the same identifier and are never flagged; fully stripped delimiters (`scikitlearn`) are still caught.
- Official npm org scopes (such as `@types/*`, `@aws-sdk/*`, `@babel/*`, `@tanstack/*`) are exempt from unscoped spoofing noise while misspelled scopes (`@tyeps/node`) and unscoped imitations (`types-node`) are caught.
- Very short names (`<= 3` characters, such as `qs`, `ws`, `pg`) skip edit-distance matching to prevent noisy distance-1 collisions.

## SARIF 2.1.0 and pull request integration

- **SARIF 2.1.0 output (`intentDriftToSarif`):** Emits schema-valid SARIF 2.1.0 (`https://json.schemastore.org/sarif-2.1.0.json`) with full rule descriptors, `security-severity` scores, CWE tags (`CWE-506`, `CWE-829`, `CWE-1357`, `CWE-494`), deterministic `primaryLocationLineHash` fingerprints, and workspace-relative artifact URIs accepted directly by GitHub Code Scanning and Panoptes's [report intake](report-intake.md).
- **Pull request scanning (`pulls.scan`):** Whenever a pull request modifies supported lockfiles or `.github/workflows/*.yml`, `apps/scanner/src/pulls/scan.ts` executes `scanPullIntentDrift` offline with zero extra network calls. It reconstructs `before` snapshots from unified diffs (falling back cleanly to base-branch `inventory_items` when GitHub omits large lockfile patches), files findings on `pull:<repo>#<number>` under the reserved `supply:intent-drift-*` prefix, records `intent_drift_findings` in the scan summary, and auto-closes resolved findings on subsequent commits or pull request closure.
- **Enterprise customization:** Pass `intentDrift: { allowedRegistryHosts: ['npm.internal.example'], trustedActionOwners: ['acme-cloud'] }` to `pullsScan` (or `intentDrift: false` to opt out in specialized test rigs).
