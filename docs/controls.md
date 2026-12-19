# Control evidence

Open **Control evidence** from the navigation or choose **Open control register** under **Reports**. Signed-in team members can review the register, view history and download a packet. Only signed-in administrators can change owners or evidence. An owner can be any active team member. Assignment alone grants no new permissions.

Choose a framework, then open a control. Search matches the control ID, title, owner or reference. **Clear search** shows all rows. The selected framework and open control survive a reload. Search text stays on this page and clears if a saved change would hide the updated control.

The [shared control map](../rules/frameworks/nist.json) lists selected outcomes from the [NIST Cybersecurity Framework 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf) and controls from [NIST SP 800-53 Rev. 5](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf). These descriptions are local interpretations. The [Reports page](reports.md) shows related application records where a mapping exists. A control without a mapped check can still have references. A review records a local judgment about a reference. It does not establish compliance or certify that a control is effective.

## Assign and review

1. Choose **Assign owner** or **Change owner**. Search by display name to narrow a list of more than 25 active accounts. Choose an owner and **Save owner**. Choose **Unassigned** to clear it. A disabled owner remains visible as inactive until reassigned.
2. Choose **Add evidence**. Enter a short internal reference such as `Recovery drill 12`, describe what the record shows and select the last valid UTC date. Use up to 96 characters for the reference and 300 for each note. Start the reference with an ASCII letter or digit. Spaces, periods, underscores, forward slashes, number signs and hyphens are also allowed after the first character. The register never retrieves a document or accepts a file upload.
3. Choose **Save evidence**, then **Review**. Check the record in its approved location, choose **Approve** or **Request changes**, enter a review note and confirm. The same administrator may submit and review. The history records who made each change.
4. Use **Correct** to replace a reference, update its description or renew its date. Each correction goes back to **Awaiting review**. An approved reference can also be returned with **Request changes**. Use **Expire** and a reason to end validity immediately.
5. Open **History** to see revisions, including owner changes and previous evidence. **Next page** and **Previous page** move through five changes at a time. If someone saved a change first, choose **Reload control** to inspect it before trying again.

Each control has up to five references. Expired references still occupy a place and can be replaced through **Correct**. Duplicate references ignore capitalization. The calendar permits today through the next 364 days. Evidence expires at midnight UTC immediately after its last valid day. Other timestamps on screen use local time. **Refresh** updates owner availability and expiry.

The summary counts controls with at least one current approved reference. If a row has several references, the row highlights requested changes first, then pending reviews, then expirations. Open it for individual decisions. Review states and owners are separate for each framework.

## Download a packet

**Download packet** reads fresh data and saves a JSON snapshot of every declared control in the chosen framework, including rows hidden by search and rows without evidence. The packet includes UTC timestamps, owner and reviewer display names, current references, decisions, expiry and notes. Prior revisions remain available in **History**. No account IDs, email fields, file contents or raw events are added.

Keep the register and packet private. Team members can read these notes, and earlier revisions remain in the history and audit log. Keep secrets, personal details and sensitive links out of references and notes. Review the packet before sharing.
