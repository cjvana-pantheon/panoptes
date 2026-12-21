# Review access and classify data

Open **Governance** at `/governance` to review declared application permissions and database metadata. Each decision records the reviewer, time, reason and a fingerprint of the metadata that person saw. Decisions stay local to the desk. A request to remove access still needs someone to change the upstream permissions.

## Set the review scope

Access reviews start empty. Only a signed-in administrator can change the scope or record decisions. Anyone with read access can view eligible records, decision history and exports. Use a business reason that is safe for that audience. Keep personal details, key material and application data out of the inputs and notes.

1. Import a user or API key record with `identities.upsert` using the `run` scope. Use an opaque identifier for an API key. Never submit a key value.
2. In **Identities**, open the record and copy **Identity ID**. You can also call `identities.search` with a query such as `{"q":"review-user"}`. Confirm the intended result and copy its local `id` UUID from `result.items`.
3. Choose **Access reviews** and **Edit scope**. Paste up to 250 unique internal record IDs, separated by commas or new lines. Saving an empty list clears the scope.
4. Set the review interval to 1 through 365 days. The default is 90. Choose **Save scope**.

For example, send this synthetic body to `POST /api/v1/capabilities/identities.upsert`.

```json
{
  "identities": [
    {
      "kind": "user",
      "external_id": "review-user",
      "role": "maintainer",
      "attrs": { "last_active_at": "2026-04-10T18:30:00Z" }
    },
    {
      "kind": "api_key",
      "external_id": "build-job",
      "attrs": { "audience": "build", "scopes": ["read", "submit"] }
    }
  ]
}
```

If an upstream application removes a role, send the same `kind` and `external_id` with `"role": null`. Omitting `role` preserves its previous value. An empty string is invalid. Refresh **Access reviews** and choose **Changed** under **Review state** to find a previously reviewed identity after the role changes. This updates the desk's record only. It leaves team access and the upstream account unchanged.

The queue omits identities marked inactive with `attrs.active: false`, those with `disabled_at`, `revoked_at` or `deleted_at` in `attrs`, and those past `attrs.expires_at`. Use ISO timestamps with a zone for activity and expiration. Check the omitted and invalid counts after refreshing. Whenever the configured scope evaluates to 0 active in-scope subjects (0 identities selected, or every selected record is inactive, expired, or invalid), `governance.scope_get`, `governance.scope_set`, and `governance.grants` return `empty_scope_warning: true` with explicit `scope_warnings`, `/governance` displays a scope warning callout, and SOC 2 access-review controls (`CC6.1`, `CC6.2`, `CC6.3`) on `/controls` surface the warning and downgrade passing states to `warn` until active subjects are configured.

## Record a decision

Select **All due** under **Review state** to see first reviews, changed grants and expired approvals. Open **Review** to inspect the whole-identity role, group and project counts, dates, and any declared API permissions. A role may differ by project. Check the original permission records before making a decision.

- **Keep access** records approval until the earliest of the original deadline, the deadline under the current interval and the declared access end.
- **Request removal** leaves rights in place and marks the item for follow-up. Use **Removal requested** to track outstanding work. Update the imported identity after the change.

Add a reason of up to 1,000 characters and choose **Record decision**. Changes to permissions, role, team administrator status, memberships, creation date or expiration reopen the review. A routine activity timestamp update leaves the approval in place. If another reviewer or import changed the item, close the editor, refresh and inspect the new version.

## Classify declared database objects

Send a body like this to `POST /api/v1/capabilities/assets.upsert` with the `run` scope. Supply the complete desired `attrs` when replacing asset metadata.

```json
{
  "kind": "database_object",
  "key": "forms",
  "name": "forms",
  "attrs": {
    "columns": ["id", { "name": "notes", "type": "text" }]
  }
}
```

**Data classes** lists active database object assets and their declared fields. Suggestions use table names, field names and optional types. For example, `notes` with type `text` suggests **User content**. The rules never read application rows. A suggestion can be wrong, and an unclassified field may still contain sensitive information.

Choose **Classify** on a table or column, check the suggested class and its basis, select a class, give a reason and choose **Save class**. Choosing **Automatic** restores the suggestion. A table decision covers the table itself. Field labels remain independent. A changed declaration can reopen a manual assignment and show the current suggestion. Filter **Class source** to **Changed** to find those assignments.

Review limits apply in asset key order. The desk considers up to 2,000 tables, the first 200 columns per table and 10,000 total entries. Coverage indicators count tables without usable columns, invalid metadata (including duplicates) and truncated declarations. Follow up on those indicators before treating an export as complete.

## Evidence and API access

When you change a filter or move to another page, **Loading inventory...** replaces the rows. The range and records appear together. Wait for them before selecting an entry or exporting the current results.

**Export JSON** saves all matching pages for the current filters, including each item's latest decision and overall coverage totals. The file may contain role names, permissions, schema names and reasons. Store it with the same care as the source inventory. If the inventory changes during download, refresh and export again. Use **Cancel export** to discard a download in progress.

Open **Review**, **Classify** or **Details** for the decision history of a current item. Removing an identity from scope or retiring a database object hides it from this review. The append-only decision records remain in the desk.

Use `governance.scope_get`, `governance.grants`, `governance.data` and `governance.history` with read access. Only an administrator signed in with an account may call `governance.scope_set`, `governance.attest` and `governance.classify`. These three operations are unavailable through MCP. Supply the current policy `version` for scope updates and the current item `id` and `revision` for decisions.
