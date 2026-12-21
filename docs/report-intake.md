# Import CI reports

Bring an existing report into **CI reports** at `/intake`, or use `pnpm report` from the project root. The importer reads one UTF-8 JSON file up to 448 KiB. It does not run a scanner, contact a source host or open files named inside a report. The optional [repository scanner](scanning.md) is separate. When it is on, it files its inventory through this same importer as the system, under the channel `scanner`.

## Try a local preview

Save this sample as `report.json`.

```json
{
  "format": "issues-v1",
  "tool": "Form audit",
  "issues": [
    {
      "rule": "input-label",
      "severity": "medium",
      "path": "src/Checkout.tsx",
      "line": 23,
      "fingerprint": "checkout-label"
    }
  ]
}
```

Run the following with Node.js 24 and the project dependencies installed.

```sh
pnpm report --file report.json --repo demo/shop --workspace apps/site \
  --branch main --commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --dry-run
```

Expect one issue, zero duplicates and zero skipped results. The CLI validates locally by default. No server or credentials are needed for the preview.

For an actual submission, use the repository, workspace folder, branch and full hash that produced the file. Keep credentials, sensitive messages and personal data out of the report, paths and source fields. The source is supplied by the caller. The importer does not verify it against a Git host.

## Generate inventories with pnpm

For a pnpm workspace, [pnpm sbom](https://pnpm.io/cli/sbom) can produce the CycloneDX files directly. From the project whose dependencies you want to inventory, use a new output directory for each run.

```sh
target="$(mktemp -d)"
pnpm sbom --sbom-format cyclonedx --prod --lockfile-only --split --out "$target/%s.cdx.json"
```

Review the package name in each file's metadata and import it for the folder that owns that package. The production lockfile inventory omits development tools and may differ from the packages actually bundled or deployed. A lockfile cannot confirm a release.

In this repository, `pnpm run inventory` also checks each file with the importer, matches it to its workspace manifest and prints the path and component count. Each run writes a new local folder under `inventory/`. The root may have zero production components. CI runs the same local validation without uploading reports or using API credentials.

## Save a reviewed report

Follow **Source**, **Preview** and **Receipt** above the form. These labels show the current step. After preview, changing the source or file returns you to **Source**. Only a successful import reaches **Receipt**. Choose **View saved receipt** to check what the server recorded.

In the browser, enter the source. Choose a file with the keyboard or drop one JSON or SARIF file on the file area. Replace it by choosing another file, or use **Remove selected file**. Then select **Preview report**. This sends the report to your server and shows counts and up to eight entries. Change a source field or choose another file to discard the preview. Select **Import report** to commit the reviewed entries. **View saved receipt** opens their snapshot.

For a trusted local job, ask a signed-in administrator to open **API tokens**, select **Create token** and set **Purpose** to **Import reports**. Set the exact repository, workspace and branch used by this job and choose a short expiry. This token can preview and save reports only for that source. Create separate tokens for other branches, workspaces and [release checks](releases.md).

Provide the import token only through this job's protected `CI_REPORT_TOKEN` environment variable. Keep it away from public builds, forked code, command arguments, shell tracing, logs and version control. Confirm the local API is running on its expected port. The CLI checks the server's preview against its local projection before sending the confirmation.

```sh
pnpm report --file report.json --repo demo/shop --workspace apps/site \
  --branch main --commit "$SOURCE_COMMIT" --apply --json
```

| Option            | Meaning                                                                   |
| ----------------- | ------------------------------------------------------------------------- |
| `--file`          | Required path to a regular UTF-8 JSON file                                |
| `--repo`          | Required repository identifier, for example `demo/shop`                   |
| `--branch`        | Required source branch                                                    |
| `--commit`        | Required full 40- or 64-character Git commit hash                         |
| `--workspace`     | Repository-relative folder, defaults to `.` for the root                  |
| `--channel`       | Optional series name to distinguish jobs from the same tool               |
| `--dry-run`       | Validate and summarize locally. This is the default                       |
| `--apply`         | Confirm with the API on `127.0.0.1` and persist the report                |
| `--port`          | Override the local API port of 58080 on apply                             |
| `--allow-empty`   | Explicitly allow saving an empty receipt on apply                         |
| `--allow-skipped` | Allow skipped SARIF or ignored OpenGrep results on apply                  |
| `--json`          | Print the outcome, format, counts, digest and saved receipt ID if present |
| `--help`          | Show usage                                                                |

Successful calls exit with status 0. The JSON `state` is `dry-run`, `imported` or `reused`. Errors exit with status 1 and a diagnostic on stderr. If a confirmation is interrupted, check history or rerun the same import. A retry reuses the original receipt and preserves later triage decisions.

## Use history in a monorepo

From **Workspaces**, choose **View CI reports** to prefill the source and view only the matching repository and folder. **All workspaces** clears that scope. Use **Search reports** for a literal match on repository, folder, channel, branch or hash. Select a format and choose **Filter history** to narrow the results.

Open a receipt and choose **Compare with previous** to review added, changed, unchanged and omitted entries. The previous receipt is the preceding arrival for that repository, workspace, branch, channel and format. Use different channels for jobs with different scopes or report shards. The default channel is `OpenGrep` for native OpenGrep JSON, the tool name for Issues v1 and single-tool SARIF, a stable label for multi-tool SARIF and `Components` for CycloneDX. The channel `scanner` is kept for the optional [scanner](scanning.md). An upload under that name, in any letter case, is refused, so give a pipeline's channel another name. This includes a file whose own tool is named `scanner` when no channel is given.

A receipt covers one submitted file. Counts include distinct entries, duplicate rows and skipped results. An empty, partial or fully skipped report cannot demonstrate full coverage. Missing entries never close findings or retire assets. A new report of a previously fixed issue can reopen it. Manual false-positive decisions remain in place.

The digest includes source, format, channel, normalized entries and coverage counts. Entry order, JSON whitespace and ignored annotations do not change it. The server stores receipts, submitter identity, timestamps, record links and normalized metadata. The raw file is excluded from the receipt and the audit log. A failed import rolls back all record changes.

## Accepted fields

Paths are relative to the workspace. Use forward slashes without parent directories, absolute paths, URLs or query strings. The repository and branch each allow 100 characters, the workspace 300 and each file path 700. Use letters, digits, periods, hyphens and underscores within source path segments. Start a branch with a letter or digit.

**Issues v1** uses the strict shape in the first example. Provide up to 500 issues with a rule, path, positive line and severity of `info`, `low`, `medium`, `high` or `critical`. The optional fingerprint is a stable, non-sensitive identifier of at most 256 characters.

**[OpenGrep JSON](https://www.opengrep.dev/docs/flags/json.html)** is supported directly. Choose an existing export in **CI reports** or pass it to the same CLI as any other report. Try the [synthetic report](../examples/checkout.opengrep.json) in **Try an example** first. For an existing OpenGrep SARIF file, use the SARIF format and the driver name shown in the preview. Stick to one format per stream. The two formats may supply different identities.

The native importer accepts up to 500 results with a version, rule ID, workspace-relative path, positive start line and severity. It requires an empty `errors` array and rejects skipped rules. Each ignored result counts as skipped, which makes its release evidence incomplete. The importer maps ERROR to high, WARNING to medium and INFO to informational. Explicit LOW, MEDIUM, HIGH and CRITICAL levels retain their meaning. It uses a reported hex fingerprint with optional occurrence suffix when present. Without one, position distinguishes repeated results.

Browser and CLI remove messages, matched lines, metadata, variable bindings and the list of inspected paths from OpenGrep JSON before transmission. The server independently projects every input. A direct API caller controls the bytes it sends. The stored receipt contains the reported path, line, severity and tool/rule label plus source and import metadata. The fingerprint participates in the digest but is never stored in raw form. This is an import of existing records. It never opens source files or starts tools.

**[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json)** accepts 1 to 20 runs with a driver name and results array, up to 500 results combined. Listed invocations must have succeeded. Provide a rule ID or matching driver rule index and a first physical file URI. The line and column are optional. Results marked as passing, informational, inapplicable, absent or suppressed with accepted or unspecified status count as skipped.

```json
{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "Layout checks"
        }
      },
      "results": [
        {
          "ruleId": "label-alignment",
          "level": "warning",
          "message": {
            "text": "Review field alignment."
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": {
                  "uri": "src/Checkout.tsx"
                },
                "region": {
                  "startLine": 23
                }
              }
            }
          ]
        }
      ]
    }
  ]
}
```

The reported `security-severity` score on a result or rule maps to critical at 9, high at 7, medium at 4, low above zero and info at zero. Without a score, levels `error`, `warning`, `note` and `none` map to high, medium, low and info. The default level is warning.

Issues share a finding across branches when repository, workspace, tool, rule, file and stable identity match. Stable identity comes from the Issues v1 fingerprint, OpenGrep hex fingerprint or SARIF `partialFingerprints.primaryLocationLineHash`, falling back to the reported position. Duplicate identities with conflicting line or severity are rejected. A new receipt can change the severity on the finding. The desk preserves the severity of the [last false-positive decision](workflow.md) separately for [release checks](releases.md).

**[CycloneDX JSON](https://cyclonedx.org/docs/1.7/json/)** accepts versions 1.4 through 1.7 and up to 4,000 components across eight levels. Use the top-level components array. Each component needs a type and a package-style name. Group, version and package URL are optional.

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "components": [
    {
      "type": "library",
      "name": "ui-buttons",
      "version": "3.1.2",
      "purl": "pkg:npm/ui-buttons@3.1.2"
    }
  ]
}
```

Container components become container image assets. Other components become package assets. Identity includes the repository, workspace, type, ecosystem, group, name and version. Only the ecosystem prefix of the package URL is used. The importer does not retain dependency edges, licenses, service metadata, vulnerability records, free-form messages, snippets or raw fingerprints.

**Additional supported scanner, pentest, and audit formats (`INTAKE_FORMATS`):** Alongside Issues v1, OpenGrep JSON, SARIF 2.1.0, and CycloneDX JSON, the importer and PTaaS engagement workflow (`/pentests`, `ptaas.report_import`) accept six additional formats up to 448 KiB:

- **Burp Suite (`burp`):** JSON issue exports normalized into severity, path/endpoint, rule ID, and fingerprint.
- **OWASP ZAP (`zap`):** Traditional JSON site/alert exports mapped to Panoptes severities and normalized locations.
- **Nuclei (`nuclei`):** JSON or JSONL template match output normalized by template ID, matched host/path, and severity.
- **Trivy (`trivy`):** Trivy JSON vulnerability, secret, and misconfiguration reports (`Results[]`).
- **CSV (`csv`):** Header-row CSV audit exports (`rule`/`title`, `severity`, `path`/`target`, optional `line`/`fingerprint`) with formula-injection neutralization.
- **Markdown (`markdown`):** Structured Markdown pentest/audit finding tables normalized into issues.
- **Defensive dogfooding PTaaS bundle (`panoptes-ptaas-dogfood-v1`):** Produced by `panoptes dogfood export --ptaas <file>` (`dogfood-ptaas.json`; see [defensive security dogfooding](security-dogfooding.md)), containing pre-shaped `engagement_create` metadata and a `report_import_template` embedding the redacted SARIF 2.1.0 report for `ptaas.engagement_create` and `ptaas.report_import`.
- **Inbound OpenVEX v0.2.0 and CycloneDX 1.4-1.6 VEX statements (`vex.import`):** Import vendor exploitability statements directly on **CI reports** (`/intake`) or offline-first via `panoptes vex import <file.json>` ([Operator CLI](cli.md), max 2 MiB and 500 statements, mandatory justification or impact statement for `not_affected`). Imported statements correlate with matching findings via `vex.list` and `vex.for_finding` as advisory provenance only and never auto-close findings; only a signed-in administrator can revoke a statement (`vex.revoke`).

## Preview in a disposable job

The [verification workflow](../.github/workflows/verify.yml) already checks the workspace inventories without access to a desk. To preview a prepared issue report, run this step after **Install dependencies** in a trusted copy of the same workflow. It uses the checked-out importer and a fictional report in the repository. It needs no server, secrets or additional runner labels.

```yaml
- name: Preview the example report
  run: |
    pnpm --silent report --file examples/checkout.issues.json \
      --repo demo/shop --workspace apps/checkout --branch main \
      --commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --dry-run --json
```

Check for `state` equal to `dry-run` and two findings. For another report, confirm the repository, folder and original commit from the producing workflow. Keep real reports and their contents out of job logs. A [single-use runner](runners.md) has its own loopback interface. Its local PostgreSQL instance disappears with the job. Apply reviewed reports separately on the trusted API host, using the command above.

## Local REST clients

Send a JSON object with the application's bearer authorization to `POST /api/v1/capabilities/<method>`. On success read the `result` object. Handle failures before repeating a request.

| Method           | Scope  | Input                                                                                                              |
| ---------------- | ------ | ------------------------------------------------------------------------------------------------------------------ |
| `intake.preview` | `run`  | `repository`, `workspace`, `branch`, `commit_sha`, optional `channel` and the JSON file as a string named `report` |
| `intake.apply`   | `run`  | The same fields plus the preview's `digest`                                                                        |
| `intake.history` | `read` | Optional exact `repository`, `workspace`, `format` and literal `query`                                             |
| `intake.get`     | `read` | Receipt `id`                                                                                                       |
| `intake.compare` | `read` | Receipt `id`. A null `previous` means the series starts here                                                       |

All read methods support optional `limit` and `cursor`. Use `next_cursor` from the preceding page with the same method and filters until it returns null.
