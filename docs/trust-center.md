# Static Customer Security and Trust Center

[Operator handbook](README.md) / [Operations reports](reports.md) / [Control evidence](controls.md)

Use `scripts/trust-center.mjs` to generate a self-hosted, zero-tracking public Security and Trust Center (`trust-center.html` and `trust-summary.json`) from a Panoptes compliance or posture JSON export. Both files are static, pure ASCII, deterministic, and styled with the [Panoptes Brand Guide](BRAND_GUIDE.md) Dark Ink and Warm Paper palettes (`prefers-color-scheme` and `@media print`) with zero external CDNs, zero third-party scripts, and zero analytics.

## Security and redaction boundary

Keep behavioral profiles, campaign members, insight evidence and review notes inside the desk. A behavioral severity rating provides no public control attestation.

Publishing security posture to customers requires a strict boundary between internal operational records and public posture summaries. `scripts/trust-center.mjs` enforces two layers of protection before writing any file:

1. **Strict allowlist projection:** The generator reads only aggregate control counts (`pass`, `warn`, `fail`, `not_run`), aggregate post-quantum cryptography readiness metrics, verified public TLS 1.3 hostnames, high-level supply-chain assurance statuses, and explicitly configured public contact metadata. It drops raw `findings`, vulnerable file paths, internal `controls[]` details, evidence blobs, database UUIDs, repository names, remediation notes, personal operator emails, and private/internal TLS probe origins.
2. **Fail-closed public leak verification (`assertPublicSafePayload`):** Before returning or writing output, the generator recursively scans both `trust-summary.json` and the rendered `trust-center.html`. It aborts with `PUBLIC_LEAK_DETECTED` and writes zero files if any allowlisted field contains:
   - API keys, cloud credentials, JWTs, bearer/basic headers, PEM key blocks, or credentialed URLs;
   - Private, CGNAT, loopback, or link-local IP addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`, `::ffff:` mapped);
   - Non-HTTPS or internal hostnames and URLs (`.internal`, `.local`, `.lan`, `.svc`, `.cluster.local`, `.ts.net`, `localhost`, `http://`, `file://`, `postgres://`);
   - Internal filesystem or source code paths (`/etc/...`, `/home/...`, `apps/...`, `src/...`), database UUIDs, or email addresses other than the explicitly configured public `--contact` address.

Every generated portal includes a prominent non-audit-attestation notice stating that the page summarizes automated Panoptes security checks and is not an independent SOC 2 or ISO external audit attestation. Controls or pillars with no recorded evidence remain `not_run` and are never displayed as `pass`.

Approving [advisory wording](exploitability.md) records a decision inside Panoptes. It does not publish an advisory to the Trust Center. Keep fleet records, Jira tickets and draft text out of public contact and summary fields.

## Red-team evidence stays internal

Keep red-team targets, scope rules, principal metadata, request templates, model drafts, findings, and artifact cleanup records inside the private desk. The Trust Center's aggregate allowlist does not publish those workflow ledgers. Review any public summary independently; absent findings, blocked execution, or an unrun check never supplies a public pass or audit attestation.

Describe the enabled deployment accurately. [Offensive actions](redteam.md#offensive-actions) are a separate acknowledged mode, and repository builds require Linux namespace isolation plus delegated resource limits; default hardened deployments block builds without that runner. Do not turn those implementation controls into a claim that every installation has executed the tests or that every scanner action is read-only. Publishing an internal red-team report remains a separate human disclosure decision.

## Generate the static Trust Center

Start with a Panoptes `panoptes-compliance-evidence-v2` JSON export (from `compliance.evidence_export` with `format: "json"` -- see [Control evidence](controls.md)) or a structured posture JSON file, then run:

```sh
node scripts/trust-center.mjs \
  --input ./panoptes-compliance-all-2026-12-20.json \
  --out ./dist/trust-center \
  --org "Northwind Ledger" \
  --contact security@northwind.example \
  --website https://northwind.example \
  --security-policy-url https://northwind.example/security
```

The command creates two files inside `--out`:

| Artifact             | Purpose                                                                                                                               |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `trust-center.html`  | Standalone WCAG 2.2 AA accessible static HTML page with inline Brand Guide CSS, Dark Ink / Warm Paper themes, and `@media print` PDF. |
| `trust-summary.json` | Machine-readable allowlisted JSON summary (`format: "panoptes-trust-center-v1"`) whose SHA-256 digest is embedded in the HTML footer. |

### CLI flags

| Flag                          | Required | Description                                                                                  |
| ----------------------------- | -------- | -------------------------------------------------------------------------------------------- |
| `--input <file>`              | Yes      | Path to a Panoptes compliance or posture JSON export (regular file, maximum 10 MiB).         |
| `--out <dir>`                 | Yes      | Destination directory for `trust-center.html` and `trust-summary.json`.                      |
| `--org <name>`                | If unset | Public organization display name (overrides `organization.name` in input JSON).              |
| `--contact <email>`           | If unset | Public security contact email (for example `security@example.com`).                          |
| `--website <https-url>`       | No       | Public organization website (`https://` public hostname only).                               |
| `--security-policy-url <url>` | No       | Public `SECURITY.md` or responsible disclosure policy URL (`https://` public hostname only). |
| `--published-at <iso-utc>`    | No       | Deterministic UTC timestamp override (`YYYY-MM-DDTHH:MM:SSZ`).                               |
| `--json`                      | No       | Emit machine-readable build report (output paths and SHA-256 digests) to stdout.             |
| `-h`, `--help`                | No       | Display CLI usage and exit `0`.                                                              |

### Optional PQC, supply-chain, and architecture metadata

Alongside `frameworks` (SOC 2, ISO 27001, NIST CSF, PCI DSS, HIPAA, CIS, CNSA 2.0, OWASP ASVS, OWASP LLM), you can pass optional structured posture blocks in the input JSON:

```json
{
  "format": "panoptes-compliance-evidence-v2",
  "as_of": "2026-12-20T18:00:00Z",
  "frameworks": [
    {
      "framework": "soc2",
      "total_controls": 26,
      "pass_controls": 24,
      "warn_controls": 0,
      "fail_controls": 0,
      "not_run_controls": 2
    },
    {
      "framework": "cnsa2_pqc",
      "total_controls": 8,
      "pass_controls": 6,
      "warn_controls": 2,
      "fail_controls": 0,
      "not_run_controls": 0
    }
  ],
  "pqc": {
    "readiness_pct": 75,
    "summary": {
      "assessed_assets": 40,
      "quantum_safe": 30,
      "transition_planned": 8,
      "action_required": 2,
      "not_run": 0
    },
    "public_endpoints": [
      {
        "hostname": "api.northwind.example",
        "tls_version": "TLS 1.3",
        "hybrid_pqc": true,
        "key_exchange": "X25519MLKEM768",
        "status": "pass"
      }
    ]
  },
  "supply_chain": {
    "slsa_provenance": { "status": "pass", "detail": "SLSA Build Level 3 attestations published." },
    "sbom": { "status": "pass", "detail": "CycloneDX 1.6 SBOMs generated per release." },
    "vex": { "status": "pass", "detail": "CycloneDX 1.6 VEX advisories published." },
    "signed_releases": {
      "status": "pass",
      "detail": "Container images signed via Sigstore Cosign."
    }
  },
  "architecture": {
    "encryption_in_transit": "TLS 1.3 with X25519MLKEM768 hybrid key exchange on public edges.",
    "encryption_at_rest": "AES-256-GCM envelope encryption for secrets and backups.",
    "access_control": "OIDC SSO with PKCE, WebAuthn passkeys, and least-privilege RBAC.",
    "vulnerability_management": "Continuous SAST, secret, SBOM/OSV, IaC, and PQC scanning."
  },
  "disclosure": {
    "contact": "security@northwind.example",
    "security_policy_url": "https://northwind.example/security",
    "security_txt_url": "https://northwind.example/.well-known/security.txt",
    "response_sla_hours": 24
  }
}
```

See [HNDL PQC lifespan scanner](hndl-pqc-scanner.md) for how Panoptes measures CNSA 2.0 and TLS 1.3 `X25519MLKEM768` readiness.

## Publish safely on static hosting

Always review the generated `trust-summary.json` and `trust-center.html` before publishing, and configure your static host to send strict response headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and `Content-Security-Policy` including `frame-ancestors 'none'`).

- **GitHub Pages:** Copy `trust-center.html` to `index.html` alongside `trust-summary.json` in your Pages artifact directory and deploy via `actions/upload-pages-artifact` + `actions/deploy-pages`. Never commit raw Panoptes internal exports to a public repository.
- **Cloudflare Pages / Netlify:** Publish `--out` (`dist/trust-center`) as the build output directory, copy `trust-center.html` to `index.html`, and add a `_headers` file setting `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; script-src 'none'; frame-ancestors 'none'` and `X-Content-Type-Options: nosniff`.
- **Amazon S3 / Cloudflare R2:** Upload `trust-center.html` (or `index.html`) with `Content-Type: text/html; charset=utf-8` and `trust-summary.json` with `Content-Type: application/json; charset=utf-8` to a dedicated public static bucket behind a CDN response-header policy. Keep private evidence packets in a separate non-public bucket.
- **Nginx:** Serve the static directory read-only with `index trust-center.html;`, `autoindex off;`, and explicit security headers:

```nginx
server {
    listen 443 ssl http2;
    server_name trust.northwind.example;

    root /srv/trust-center;
    index trust-center.html;
    autoindex off;

    add_header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; script-src 'none'; frame-ancestors 'none'" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;

    location = /trust-summary.json {
        default_type application/json;
    }
}
```

## Verify locally

Run the Trust Center test suite alongside lint, typecheck, documentation, and build checks:

```sh
npx vitest run scripts/trust-center.test.ts
pnpm lint
pnpm typecheck
pnpm run docs:check
pnpm build
```
