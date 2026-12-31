# Harvest-Now, Decrypt-Later (HNDL) Cryptographic Lifespan Scanner

[Operator handbook](README.md) / [Repository scanning](scanning.md) / [Agent scanner guide](agents/scanners.md)

Every conventional Post-Quantum Cryptography (PQC) or Cryptography Bill of Materials (CBOM) scanner dumps hundreds of raw RSA, ECDSA, Ed25519, and X25519 findings at equal severity, leaving engineering teams paralyzed by noise. Panoptes pairs its native CBOM scanner (`apps/scanner/src/pqc/cbom.ts`) and SSRF-guarded live TLS 1.3 probe (`apps/scanner/src/pqc/tls-probe.ts`) with the deterministic **HNDL Cryptographic Lifespan & Data-Sensitivity Urgency Scanner** (`apps/scanner/src/pqc/hndl.ts`).

The HNDL engine ranks every discovered cryptographic asset using **Mosca's Theorem**, data retention shelf life, confidentiality versus authentication threat dynamics, and **NSA CNSA 2.0 / NIST IR 8547** transition deadlines, while explicitly de-prioritizing low-sensitivity ephemeral classical usage so teams focus on active harvest-now-decrypt-later risks first.

## Mosca's Theorem (`X + Y > Z`)

Mosca's Theorem states that cryptographic migration is already overdue whenever the sum of data confidentiality shelf life (`X`) and system migration lead time (`Y`) exceeds the time until a Cryptographically Relevant Quantum Computer (CRQC) arrives (`Z`):

```text
Mosca Margin = (X + Y) - Z
```

- **`X` (Data shelf-life in years):** How long captured ciphertext or an offline trust anchor must remain secure.
- **`Y` (Migration lead-time in years):** Time required to inventory, ship hybrid PQC support to servers/clients/verifiers, rotate keys, and drain legacy deployments.
- **`Z` (Quantum threat horizon in years):** Organization planning horizon aligned with NIST IR 8547 and NSA CNSA 2.0 milestones:
  - `standard` posture (default): **`Z = 7` years** (aligned with 2030-2033 NIST IR 8547 / CNSA 2.0 classical deprecation milestones).
  - `cnsa_2_0_strict` posture: **`Z = 5` years** (early-mover / NSS acquisition posture).

When `moscaMarginYears >= 0` (`X + Y >= Z`), migration must begin immediately; when `moscaMarginYears >= 2` on a confidentiality surface, adversaries recording traffic or encrypted archives today already threaten that data's required shelf life.

## Confidentiality vs. Signature vs. Symmetric Threat Dynamics

Not all quantum-vulnerable cryptography carries the same HNDL urgency:

| Primitive category                                                                                                                                                                              | Threat mechanism                                                                                                                                                              | HNDL urgency behavior                                                                                                                                                                                                                                | Drop-in migration target                                                                                                             |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| **Confidentiality / Key Establishment** (`X25519`, `ECDH`, `TLS-1.2`, classical TLS 1.3 without ML-KEM, `RSA-OAEP`, `ECIES`, `NaCl-Box`, archive key wrapping)                                  | **True HNDL (Shor's algorithm):** Adversaries can capture ciphertext or encrypted backups today and decrypt retroactively later.                                              | Highest multiplier: `moscaMarginYears >= 2` produces **`immediate_hndl` (`critical`, Wave 0)**; `0 <= margin < 2` produces **`urgent_migration` (`high`, Wave 1)**.                                                                                  | `X25519MLKEM768` (IANA `0x11ec`, FIPS 203) for TLS; hybrid `X25519 + ML-KEM-768/1024` + `AES-256-GCM` for archives and DEK wrapping. |
| **Digital Signatures** (`Ed25519`, `ECDSA`, `RSA` signing, JWT `RS*/PS*/ES*/EdDSA`, X.509 certs)                                                                                                | **CRQC Forgery (Shor's algorithm):** Signatures are not decrypted retroactively, but offline verifiers and trust roots must recognize PQC years before classical deprecation. | Long-lived trust roots, offline release verifiers, desktop auto-updaters, and firmware keys (`X = 8`, `Y = 3`) produce **`urgent_migration` (`high`, Wave 1)**; short-lived ephemeral tokens (`X = 0.5`) are suppressed as **`ephemeral_low_risk`**. | Dual-sign release manifests and roots with `Ed25519 + ML-DSA-65` (FIPS 204) or `ML-DSA-87` / `SLH-DSA` (FIPS 205).                   |
| **TLS Compatibility Floor** (`minVersion: 'TLSv1.2'` / `ssl_protocols TLSv1.2 TLSv1.3` where TLS 1.3 is also enabled)                                                                           | **Compatibility Floor:** Negotiates TLS 1.3 with modern clients while still permitting TLS 1.2 fallback for legacy clients.                                                   | Scored separately under `tls_compatibility_floor` (weight `0.75`) and classified as **`plan_transition` (`low`, Wave 2, `pqc_hndl:plan_tls_min_floor`)** rather than active TLS-1.2-only traffic encryption (`0.35`).                                | Raise minimum TLS floor to `TLSv1.3` with `X25519MLKEM768` once legacy TLS 1.2 clients are retired.                                  |
| **Grover-Reduced Symmetric & Hash** (`AES-128`, `SHA-256`)                                                                                                                                      | **Grover's algorithm:** Quadratic speedup halves effective symmetric key length (`AES-128` -> 64-bit effective).                                                              | Classified as **`plan_transition`** (`CWE-326`) to align with CNSA 2.0 256-bit symmetric / 384-bit hash targets.                                                                                                                                     | Upgrade to `AES-256-GCM` or `ChaCha20-Poly1305` and `SHA-384` / `SHA-512`.                                                           |
| **Classically Broken Today** (`SSLv3`, `TLS-1.0`, `TLS-1.1`, `RC4`, `3DES`, `DES`, `AES-128-ECB`, `MD5`, `SHA-1`, `RSA < 2048`, `JWT-none`)                                                     | **Immediate classical + quantum risk:** Exploitable without any quantum computer.                                                                                             | Always **`immediate_hndl` (Wave 0)**, even on ephemeral or public paths (never suppressed).                                                                                                                                                          | Disable immediately and replace with TLS 1.3 + `X25519MLKEM768`, `AES-256-GCM`, `SHA-384`/`SHA-512`, and FIPS 203/204 primitives.    |
| **Quantum-Safe / Hybrid Ready** (`X25519MLKEM768`, `SecP256r1MLKEM768`, `ML-KEM-768/1024`, `ML-DSA-44/65/87`, `SLH-DSA`, dual-signed `Ed25519 + ML-DSA-65`, `AES-256-GCM`, `SHA-384`/`SHA-512`) | **Mitigated:** Resists HNDL and tracks CNSA 2.0 compliance.                                                                                                                   | Classified as **`quantum_safe`** with positive readiness credit and excluded from actionable SARIF findings.                                                                                                                                         | Maintain parameter sets and track CNSA 2.0 `ML-KEM-1024` / `ML-DSA-87` milestones.                                                   |

## Data-Sensitivity, Evidence Basis, & Shelf-Life (`X`) Classification

The classifier inspects explicit `.panoptes-hndl.json` policy declarations, verified SQL/ORM schema definitions (comment-stripped), file paths, TLS hostnames, bounded surrounding code context (linear scanning with zero ReDoS), and backup configurations to assign one of six deterministic classes alongside an explicit `evidenceBasis`:

- **`declared_policy`**: Classification and shelf-life come directly from an explicit `.panoptes-hndl.json` override.
- **`verified_schema_evidence`**: Regulated sensitivity (`regulated_health_finance_pii`) is backed by concrete DDL (`CREATE TABLE` / `ALTER TABLE ADD COLUMN`) or ORM schema definitions storing regulated PHI, PCI PAN/cardholder, or government-ID/tax columns in non-test production schema files.
- **`unverified_default`**: Default conservative posture used when no explicit policy or verified regulated schema evidence exists. Bare filenames, hostnames, generic SaaS billing/subscription tables, code variables (such as `patient` or `card`), and comments NEVER escalate an asset into `regulated_health_finance_pii` (HIPAA/PCI-DSS/GDPR 10-year shelf-life) on their own.

| Data classification                  | Default `X` (years) | Required evidence / typical signals                                                                                                                                         |
| ------------------------------------ | ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `regulated_health_finance_pii`       | `10`                | ONLY via explicit `.panoptes-hndl.json` override (`declared_policy`) OR verified SQL DDL / ORM schema columns for PHI, PCI PAN, or SSN/gov-ID (`verified_schema_evidence`). |
| `long_lived_trust_roots_and_signing` | `8`                 | Offline root CAs, desktop auto-updater release signers, code-signing certs, firmware/bootloader keys, offline license kits, long-lived SSH/PGP keys.                        |
| `auth_secrets_and_backups`           | `7`                 | Database dumps/backups (`pg_dump`, `mysqldump`, `wal-g`, `restic`), KMS/Vault DEK envelope wrapping, refresh tokens, OIDC/SAML session stores, VPN/tunnel key exchange.     |
| `customer_application_traffic`       | `5`                 | Authenticated API/TLS endpoints and ingress configs (`api.northwind.example`, Nginx/Envoy/Caddy) carrying customer application payloads.                                    |
| `operational_internal`               | `2`                 | Internal metrics, Prometheus/OpenTelemetry pipelines, non-sensitive telemetry, short-lived internal service tokens.                                                         |
| `ephemeral_public`                   | `0.5`               | Public static/marketing/docs sites (`static.acme.example`), 5-minute non-sensitive CSRF/ephemeral tokens (`expiresIn: '5m'`), transient cache checksums.                    |

Verified repository SQL migrations or ORM schemas containing regulated PHI, PCI PAN, or government-ID columns (`verified_schema_evidence`) elevate generic TLS ingress and database backup scripts to `regulated_health_finance_pii` without tainting explicitly `ephemeral_public` or `operational_internal` assets. Unverified keywords in filenames, hostnames, comments, or application variables never fabricate regulated-data compliance claims.

## Urgency Tiers and Migration Waves

Every assessed asset maps deterministically to an urgency tier (`0-100` score) and an executive migration wave:

| Tier                 | Migration wave                            | Trigger condition                                                                                                               | Included in SARIF 2.1.0?                                             |
| -------------------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `immediate_hndl`     | **Wave 0: Immediate HNDL**                | Confidentiality/HNDL surface with `moscaMarginYears >= 2`, or classically broken cryptography (`deprecated_now`).               | Yes (`error`, `critical`/`high`)                                     |
| `urgent_migration`   | **Wave 1: Urgent Trust Roots**            | Long-lived trust roots/offline verifiers, or confidentiality/signature assets with `moscaMarginYears >= 0`.                     | Yes (`error`, `high`)                                                |
| `plan_transition`    | **Wave 2: Planned CNSA 2.0 Transition**   | Non-ephemeral classical asymmetric assets with `moscaMarginYears < 0`, or Grover-reduced symmetric/hash (`AES-128`, `SHA-256`). | Yes (`warning`/`note`, optional via `includePlanTransition`)         |
| `ephemeral_low_risk` | **Noise Suppressed: Ephemeral Classical** | Ephemeral/public low-sensitivity classical usage (`X = 0.5`, negative margin, not classically broken).                          | No (suppressed from SARIF, listed transparently in Markdown roadmap) |
| `quantum_safe`       | **Quantum-Safe / Hybrid Verified**        | Hybrid or pure NIST FIPS 203/204/205 PQC, co-located hybrid dual-signing, `AES-256-GCM`, `SHA-384`/`SHA-512`.                   | No (credited in readiness score)                                     |

Errored or timed-out TLS probes are recorded in `skippedProbes` (`not_run`) and are never counted as `quantum_safe`.

## CBOM Detection Precision Guards and Category Breakdown

To keep CBOM snapshots, CNSA 2.0 readiness scores, and Wave 0 alerts free from triage noise without hiding real cryptographic defects, `apps/scanner/src/pqc/cbom.ts` and `pqc.summary_get` apply five deterministic precision rules:

- **Exact TLS version boundaries:** `pqc:legacy_tls_protocol` enforces trailing version boundaries so `TLSv1.2`, `TLSv1.3`, `TLS_1_2`, `VersionTLS12`, and `PROTOCOL_TLSv1_2` never double-trigger as `TLS-1.0` (`deprecated_now`), while `SSLv3`, `TLSv1`, `TLSv1.0`, `TLSv1.1`, `TLS_1_0`, and `VersionTLS10` continue to trigger.
- **TLS minimum compatibility floor vs. TLS-1.2-only traffic encryption:** Configurations that set a minimum floor while still allowing TLS 1.3 (such as `minVersion: 'TLSv1.2'`, `tls_min_version = "1.2"`, or `ssl_protocols TLSv1.2 TLSv1.3`) classify as `pqc:tls_1_2_min_floor` (`scoringCategory: 'tls_compatibility_floor'`, readiness weight `0.75`, HNDL `plan_transition`/`low`) rather than active TLS-1.2-only pinning (`pqc:tls_1_2_classical`, `scoringCategory: 'traffic_encryption'`, weight `0.35`).
- **Context-qualified RSA key sizes:** Explicit RSA constructs (`RSA-512`, `modulusLength`, `rsa.GenerateKey`, `generateKeyPair('rsa', ...)`, `openssl genrsa`, `ssh-keygen -t rsa -b`) always register, while generic `bits` / `keySize` / `key_size` matches require nearby RSA or asymmetric key-generation context so non-crypto constants (such as DMX 512 channels, audio sample rates, FFT sizes, or HMAC-SHA512 key lengths) are not misclassified as `RSA-512`.
- **RFC 4122 / RFC 9562 UUIDv5 SHA-1 exclusion:** Deterministic UUIDv5 namespace+name identifier derivation using SHA-1 (as mandated by RFC 4122) is recognized within a function-bounded context window (and `uuidv5`/`uuid-v5` filename markers) and excluded from `pqc:deprecated_hash` (`deprecated_now`) and PQC readiness scoring, while MD5 and any SHA-1 used for passwords, tokens, HMACs, signatures, or general cryptography remain flagged.
- **Shipped-code scope & transparent scoring breakdown:** Non-shipped test, fixture, mock, stub, fake, test-helper (`mock*`, `stub*`, `fake*`, `*.mock.*`, `mocks/`, `stubs/`, `fakes/`, `test-helpers/`, `test-utils/`), spec, e2e, and storybook paths plus OpenGrep/Semgrep rulepacks are excluded from CBOM asset counts and HNDL repository context. `computeCnsa2Readiness` and `pqc.summary_get` report `by_category` (`traffic_encryption`, `tls_compatibility_floor`, `non_traffic_primitives`) alongside `traffic_readiness_score`.

## Policy Configuration (`.panoptes-hndl.json`)

Repositories may include an optional `.panoptes-hndl.json` file at the repository root (maximum 64 KiB, regular file only, symlinks and unknown keys rejected) or pass an equivalent `HndlPolicy` object directly to `assessHndlExposure`:

```json
{
  "version": 1,
  "posture": "standard",
  "threatHorizonYears": 7,
  "classificationDefaults": {
    "regulated_health_finance_pii": 12,
    "long_lived_trust_roots_and_signing": 10
  },
  "migrationLeadDefaults": {
    "tls": 2.0,
    "trust_root": 3.0,
    "backup_archive": 2.0,
    "application_code": 1.5,
    "symmetric": 1.0,
    "ephemeral": 0.5
  },
  "overrides": [
    {
      "pattern": "services/ledger/**",
      "dataClassification": "regulated_health_finance_pii",
      "shelfLifeYears": 15,
      "migrationLeadYears": 2.5,
      "reason": "15-year statutory financial ledger retention"
    },
    {
      "hostPattern": "payments.*.northwind.example",
      "dataClassification": "regulated_health_finance_pii",
      "shelfLifeYears": 12,
      "reason": "PCI DSS regional payment edge"
    }
  ]
}
```

### Policy Validation Rules

- `version`: Optional literal `1`.
- `posture`: `'standard'` (default `Z = 7`) or `'cnsa_2_0_strict'` (default `Z = 5`).
- `threatHorizonYears`: Finite number in `[0.5, 30]`.
- `classificationDefaults`: Keys must be valid data classifications; values in `[0, 100]`.
- `migrationLeadDefaults`: Keys must be valid lead surfaces (`tls`, `trust_root`, `backup_archive`, `application_code`, `symmetric`, `ephemeral`); values in `[0, 25]`.
- `overrides`: Up to 200 entries; each requires `pattern` (path glob) or `hostPattern` (hostname glob) with no `..` path traversal. Glob matching uses linear-time segment dynamic programming with zero regular-expression compilation from untrusted input.

## Read the PQC readiness screen

`/pqc` reads up to 2,000 crypto assets and 2,000 TLS probes, newest first. The totals, milestones, HNDL tiers and CBOM download use the whole list. TLS counts use the newest probe of each hostname and port. The probe table keeps the history. HNDL tiles cover every listed asset, not only the last scanned repository.

HNDL tiers on this page are estimates from the path, type and algorithm of each asset. They do not apply `.panoptes-hndl.json`, so they can differ from the scanner's result. The scanner's score for one repository and branch, with its policy applied, is in the `vuln_summary` of the CBOM snapshot (`sbom.snapshots_list`).

A longer inventory shows a **Partial list** notice such as `Showing 2,000 of 2,450 crypto assets`. The status totals then come from `pqc.summary_get`, **HNDL immediate** reads "At least", and HNDL readiness is withheld. The CBOM file name, its `partial` field and the download message all say that rows are left out. Use `pqc.inventory_list` with `next_cursor` to read every asset.

The same notice appears when a scan changes a long inventory while the page reads it. Choose **Refresh** to read it again.

## Programmatic Integration, CBOM/TLS Bridge, and SARIF 2.1.0

`assessHndlExposure` bridges directly from `scanPqcFiles` / `buildCbomDocument` (`apps/scanner/src/pqc/cbom.ts`) and `probeTlsEndpoint` / `evaluateTlsHandshake` (`apps/scanner/src/pqc/tls-probe.ts`):

```ts
import { scanPqcFiles } from './cbom.js';
import { assessHndlExposure, formatHndlRoadmapMarkdown, hndlToSarif } from './hndl.js';
import { evaluateTlsHandshake } from './tls-probe.js';

const cbom = scanPqcFiles(repoFiles);
const tlsProbes = readings.map((reading) => ({
  ...reading,
  evaluation: evaluateTlsHandshake(reading),
}));

const report = assessHndlExposure({ cbom, tlsProbes, files: repoFiles });
const roadmapMarkdown = formatHndlRoadmapMarkdown(report);
const sarifDocument = hndlToSarif(report);
```

- **CBOM integration:** `scanPqcFilesWithHndl(files, options)` runs CBOM extraction and HNDL urgency scoring together. `buildCbomDocument` attaches `panoptes:hndl:*` CycloneDX 1.7 metadata properties when given an `HndlSummary`, and `pqc.scan` persists HNDL wave counts alongside the CBOM snapshot.
- **TLS probe integration:** `evaluateTlsHandshakeWithHndl(reading, options)` returns both the canonical `TlsPqcEvaluation` and the `HndlAssetAssessment` (`null` on handshake errors). `pqc.tls_probe` enriches filed `pqc_tls:*` finding evidence with `hndl_tier`, `hndl_urgency_score`, `hndl_mosca_margin_years`, and `hndl_data_classification`.
- **SARIF 2.1.0 output:** `hndlToSarif(report)` emits OASIS SARIF 2.1.0 JSON compatible with GitHub Code Scanning and Panoptes SARIF intake (`@panoptes/core/intake`), tagging each actionable result with `CWE-327` or `CWE-326`, `CNSA-2.0`, `NIST-IR-8547`, exact Mosca `X`/`Y`/`Z`/margin values, and a concrete drop-in remediation.

## Verification

Run the scanner test suite, type checks, linter, and documentation checks:

```sh
pnpm --filter @panoptes/scanner test
pnpm lint
pnpm typecheck
pnpm run docs:check
```
