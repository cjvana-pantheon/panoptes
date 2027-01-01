# Third-party notices

This repository includes third-party software under their respective licenses. Runtime distribution notices for installed npm dependencies and vendored assets are verified and assembled by [scripts/notices.mjs](scripts/notices.mjs).

## cloudflare/security-audit-skill

- Repository: `https://github.com/cloudflare/security-audit-skill`
- Pinned commit: `ff8913ca900023b4b50b7d0db54fb9c321d7d29f` (`ff8913c`)
- Vendored location: `vendor/cloudflare-security-audit-skill/`
- Manifest and file SHA-256 digests: [vendor/cloudflare-security-audit-skill/manifest.json](vendor/cloudflare-security-audit-skill/manifest.json)
- License: MIT ([vendor/cloudflare-security-audit-skill/LICENSE](vendor/cloudflare-security-audit-skill/LICENSE))
- Copyright: Copyright (c) 2025-2026 Cloudflare, Inc.

```text
MIT License

Copyright (c) 2025-2026 Cloudflare, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## @openai/codex

- License: Apache-2.0 ([third-party/codex/LICENSE](third-party/codex/LICENSE))
- Notice: [third-party/codex/NOTICE](third-party/codex/NOTICE)

## Optional scanner container binaries

All nine scanner binaries bundled in the optional `scanner` container target default to upstream `latest` GitHub Releases in `Dockerfile` (overridable via `*_VERSION` build ARGs; the newest earlier release while the latest one has no files yet), are verified at build time against each official release asset's SHA-256 digest by [scripts/install-scanner-tools.mjs](scripts/install-scanner-tools.mjs), and have their exact resolved release tags and SHA-256 checksums recorded inside the image at `/opt/desk/scanner-versions.json`. Verbatim upstream license and notice texts below are verified by [scripts/notices.mjs](scripts/notices.mjs) against the reviewed baseline versions:

| Engine      | Reviewed baseline | Repository                                   | License                                 | Verbatim Notice Files                                                                                                    |
| ----------- | ----------------- | -------------------------------------------- | --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| OpenGrep    | `2.2.0`           | `https://github.com/opengrep/opengrep`       | LGPL-2.1 (unmodified standalone binary) | [opengrep-LICENSE](third-party/scanner/opengrep-LICENSE)                                                                 |
| Gitleaks    | `8.30.1`          | `https://github.com/gitleaks/gitleaks`       | MIT                                     | [gitleaks-LICENSE](third-party/scanner/gitleaks-LICENSE)                                                                 |
| Kingfisher  | `2.23.0`          | `https://github.com/mongodb/kingfisher`      | Apache-2.0                              | [kingfisher-LICENSE](third-party/scanner/kingfisher-LICENSE), [kingfisher-NOTICE](third-party/scanner/kingfisher-NOTICE) |
| Trivy       | `0.77.0`          | `https://github.com/aquasecurity/trivy`      | Apache-2.0                              | [trivy-LICENSE](third-party/scanner/trivy-LICENSE), [trivy-NOTICE](third-party/scanner/trivy-NOTICE)                     |
| Syft        | `1.58.0`          | `https://github.com/anchore/syft`            | Apache-2.0                              | [syft-LICENSE](third-party/scanner/syft-LICENSE)                                                                         |
| OSV-Scanner | `2.8.0`           | `https://github.com/google/osv-scanner`      | Apache-2.0                              | [osv-scanner-LICENSE](third-party/scanner/osv-scanner-LICENSE)                                                           |
| Zizmor      | `1.33.1`          | `https://github.com/zizmorcore/zizmor`       | MIT                                     | [zizmor-LICENSE](third-party/scanner/zizmor-LICENSE)                                                                     |
| Actionlint  | `1.7.12`          | `https://github.com/rhysd/actionlint`        | MIT                                     | [actionlint-LICENSE](third-party/scanner/actionlint-LICENSE)                                                             |
| Nuclei      | `3.11.1`          | `https://github.com/projectdiscovery/nuclei` | MIT                                     | [nuclei-LICENSE](third-party/scanner/nuclei-LICENSE)                                                                     |
