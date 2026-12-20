# Control evidence

Open **Control evidence** from the navigation or choose **Open control register** under **Reports**. Signed-in team members can review the register, view history and download a packet. Only signed-in administrators can change owners or evidence. An owner can be any active team member. Assignment alone grants no new permissions.

Choose a framework, then open a control. Search matches the control ID, title, owner or reference. **Clear search** shows all rows. The selected framework and open control survive a reload. Search text stays on this page and clears if a saved change would hide the updated control.

Panoptes includes declarative control catalogs across **7 compliance frameworks** under `rules/frameworks/` alongside the [NIST CSF 2.0 / SP 800-53 control evidence register](../rules/frameworks/nist.json):

| Framework        | Catalog file                                                            | Focus                                                                                  |
| ---------------- | ----------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| **SOC 2**        | [rules/frameworks/soc2.json](../rules/frameworks/soc2.json)             | Trust Services Criteria linked to findings, posture checks, and approved evidence.     |
| **ISO 27001**    | [rules/frameworks/iso27001.json](../rules/frameworks/iso27001.json)     | ISO/IEC 27001:2022 Annex A operational and technical security controls.                |
| **NIST CSF 2.0** | [rules/frameworks/nist-csf-2.json](../rules/frameworks/nist-csf-2.json) | Govern, Identify, Protect, Detect, Respond, and Recover outcomes (plus `nist.json`).   |
| **CIS**          | [rules/frameworks/cis.json](../rules/frameworks/cis.json)               | CIS Critical Security Controls v8.1 mapping findings, SBOMs, and cloud/host posture.   |
| **OWASP ASVS**   | [rules/frameworks/owasp-asvs.json](../rules/frameworks/owasp-asvs.json) | Application security verification controls across code, auth-parity, and API findings. |
| **OWASP LLM**    | [rules/frameworks/owasp-llm.json](../rules/frameworks/owasp-llm.json)   | OWASP LLM Top 10 and MCP guardrail posture checks (`posture.ai`, `agent-guard`).       |
| **CNSA 2.0 PQC** | [rules/frameworks/cnsa2-pqc.json](../rules/frameworks/cnsa2-pqc.json)   | NSA CNSA 2.0 / NIST PQC readiness across CBOM assets and TLS 1.3 `X25519MLKEM768`.     |

Every control evaluates recorded findings, posture checks, PQC assets, TLS probes, SBOM snapshots, detection rules, and approved manual references with an honest status (`pass`, `fail`, `warn`, or `not_run`). A check that did not run is never reported as a pass, and local reviews or automated scorecards do not constitute an external audit attestation. See [Reports](reports.md) for period rollups.

## Remediation SLAs and automated scorecards

Signed-in users with `read` access can inspect framework summaries (`compliance.frameworks_list`), detailed per-control scorecards (`compliance.scorecard_get`), rule-to-control rollups (`controls.framework_coverage`), and severity remediation SLAs (`compliance.sla_list`). Signed-in administrators configure per-framework, per-severity remediation SLA days via `compliance.sla_set` and customize rule-to-control mappings via `controls.mapping_set`.

## Assign and review

1. Choose **Assign owner** or **Change owner**. Search by display name to narrow a list of more than 25 active accounts. Choose an owner and **Save owner**. Choose **Unassigned** to clear it. A disabled owner remains visible as inactive until reassigned.
2. Choose **Add evidence**. Enter a short internal reference such as `Recovery drill 12`, describe what the record shows and select the last valid UTC date. Use up to 96 characters for the reference and 300 for each note. Start the reference with an ASCII letter or digit. Spaces, periods, underscores, forward slashes, number signs and hyphens are also allowed after the first character. The register never retrieves a document or accepts a file upload.
3. Choose **Save evidence**, then **Review**. Check the record in its approved location, choose **Approve** or **Request changes**, enter a review note and confirm. The same administrator may submit and review. The history records who made each change.
4. Use **Correct** to replace a reference, update its description or renew its date. Each correction goes back to **Awaiting review**. An approved reference can also be returned with **Request changes**. Use **Expire** and a reason to end validity immediately.
5. Open **History** to see revisions, including owner changes and previous evidence. **Next page** and **Previous page** move through five changes at a time. If someone saved a change first, choose **Reload control** to inspect it before trying again.

Each control has up to five references. Expired references still occupy a place and can be replaced through **Correct**. Duplicate references ignore capitalization. The calendar permits today through the next 364 days. Evidence expires at midnight UTC immediately after its last valid day. Other timestamps on screen use local time. **Refresh** updates owner availability and expiry.

The summary counts controls with at least one current approved reference. If a row has several references, the row highlights requested changes first, then pending reviews, then expirations. Open it for individual decisions. Review states and owners are separate for each framework.

## Download a packet or audit evidence export

**Download packet** (`controls.packet`) reads fresh data and saves a JSON snapshot of every declared control in the chosen register framework, including rows hidden by search and rows without evidence. The packet includes UTC timestamps, owner and reviewer display names, current references, decisions, expiry and notes. Prior revisions remain available in **History**. No account IDs, email fields, file contents or raw events are added.

For cross-framework audit evidence packages with deterministic SHA-256 checksums, use **Export evidence** on `/controls` (or `compliance.evidence_export` / `compliance.evidence_list`). Exports cover any individual framework or all 7 frameworks together in four formats: **`json`**, **`csv`**, **`markdown`**, and **`oscal`** (OSCAL Assessment Results JSON). Every export records its UTC generation time, scope, explicit `not_run` gaps, and SHA-256 digest.

Keep registers, packets, and evidence exports private. Team members can read these notes, and earlier revisions remain in the history and audit log. Keep secrets, personal details and sensitive links out of references and notes. Review every export before sharing.
