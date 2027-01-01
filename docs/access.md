# Who can do what?

[Operator guides](./README.md) / Access and permissions

Use **Team access** for a person and **API tokens** for a job. A desk account belongs to one installation of Panoptes. An identity imported from an application has no sign-in rights here. Connecting an AI draft provider or optional ChatGPT Codex is separate from signing in.

## Choose a role

Start with **Member** for someone who reviews reports and handles tickets. Members can change shared work. Reserve **Administrator** for people who manage access, policies and approvals.

| Task                                                                                                               | Member                | Administrator                                                                    |
| ------------------------------------------------------------------------------------------------------------------ | --------------------- | -------------------------------------------------------------------------------- |
| Browse shared evidence, import a CI report and check a commit under an active policy                               | Yes                   | Yes                                                                              |
| Claim work, triage findings, update cases and run playbooks                                                        | Yes                   | Yes                                                                              |
| Prepare an issue or change tracked tickets in [Developer handoff](sharing.md)                                      | Current assignee only | Any finding                                                                      |
| Request a timed exception for an eligible finding                                                                  | Yes                   | Yes                                                                              |
| Review team exception requests and approve or decline them                                                         | No                    | Yes, subject to the [review policy](workflow.md#request-and-review-an-exception) |
| Manage services, release policies, workflow rules, deadlines, detection rules and reference lists                  | No                    | Yes                                                                              |
| Record governance decisions, change control evidence or approve a manual response                                  | No                    | Yes                                                                              |
| Manage people and API tokens or search the audit log                                                               | No                    | Yes                                                                              |
| Configure personal draft usage and review case drafts                                                              | Yes                   | Yes                                                                              |
| Create or change an authorized red-team workflow, acknowledge scope, save principals, start probes or queue agents | No                    | Yes, active signed-in administrator only                                         |

A member session has `read`, `triage` and `run`. An administrator session has `admin`, which includes the other scopes. Individual operations can also require a specific owner, a current revision or a separate reviewer. A service or control assignment leaves the account role unchanged. In **Pentests -> Red team**, members can read workflow evidence and perform the human review actions allowed by `triage`; only an active administrator can create or change execution rules, acknowledge scope, save principal authorization, start testing, or queue a model agent. Bearer tokens and MCP clients cannot perform those account-only actions. See [Authorized internal red-team workflows](redteam.md#api-and-mcp-boundaries).

Before choosing **Enable drafts**, review your [personal draft limits](investigations.md#set-usage-limits). Your connected runner can cover any eligible case in the team queue, including requests from teammates.

## Page access

Page access lets you open a screen. For example, a member can see **Release checks** and run a check. Only an administrator can activate a policy.

The sidebar lists seven areas. Each area opens on its first page and shows its other pages as tabs. On a phone, **Open menu** lists the areas. Every earlier address still opens the same page, and Back and reload keep the tab. **Trends** is the earlier overview at a new address.

| Area      | Page                   | Path              | Who can open it    |
| --------- | ---------------------- | ----------------- | ------------------ |
| Rundown   | Rundown                | `/`               | Everyone signed in |
| Rundown   | My work                | `/work`           | Everyone signed in |
| Rundown   | Inbox                  | `/inbox`          | Everyone signed in |
| Rundown   | Search                 | `/search`         | Everyone signed in |
| Rundown   | Trends                 | `/overview`       | Everyone signed in |
| Inventory | Services               | `/services`       | Everyone signed in |
| Inventory | Workspaces             | `/workspaces`     | Everyone signed in |
| Inventory | Assets                 | `/assets`         | Everyone signed in |
| Inventory | Repositories & scans   | `/repositories`   | Everyone signed in |
| Inventory | Domains & hosts        | `/domains`        | Everyone signed in |
| Inventory | Images                 | `/images`         | Everyone signed in |
| Inventory | Cloud & K8s posture    | `/cloud-posture`  | Everyone signed in |
| Inventory | Fleet inventory        | `/fleet`          | Everyone signed in |
| Inventory | Attack paths           | `/attack-paths`   | Everyone signed in |
| Inventory | Identities             | `/identities`     | Everyone signed in |
| Code      | Findings               | `/findings`       | Everyone signed in |
| Code      | CI reports             | `/intake`         | Everyone signed in |
| Code      | Release checks         | `/releases`       | Everyone signed in |
| Code      | Pull requests          | `/pulls`          | Everyone signed in |
| Code      | Advisories & supply    | `/advisories`     | Everyone signed in |
| Code      | Exploitability         | `/exploitability` | Everyone signed in |
| Code      | Jira ticketing         | `/ticketing`      | Everyone signed in |
| Code      | Licenses               | `/licenses`       | Everyone signed in |
| Code      | Deep audit             | `/deep-audit`     | Everyone signed in |
| Code      | Pentests & retests     | `/pentests`       | Everyone signed in |
| Detection | Alerts                 | `/alerts`         | Everyone signed in |
| Detection | Cases                  | `/cases`          | Everyone signed in |
| Detection | Investigations         | `/investigations` | Everyone signed in |
| Detection | Events                 | `/events`         | Everyone signed in |
| Detection | Hunts                  | `/hunts`          | Everyone signed in |
| Detection | Detections             | `/detections`     | Everyone signed in |
| Detection | Reference lists        | `/lists`          | Everyone signed in |
| Detection | Playbooks              | `/playbooks`      | Everyone signed in |
| Detection | Response               | `/response`       | Everyone signed in |
| Detection | MITRE & threat model   | `/threat-model`   | Everyone signed in |
| Posture   | Control evidence       | `/controls`       | Everyone signed in |
| Posture   | Governance             | `/governance`     | Everyone signed in |
| Posture   | AI posture             | `/ai-posture`     | Everyone signed in |
| Posture   | Access & data          | `/access-data`    | Everyone signed in |
| Posture   | Hosted drift & sources | `/hosted-drift`   | Everyone signed in |
| Posture   | PQC readiness          | `/pqc`            | Everyone signed in |
| Reports   | Reports                | `/reports`        | Everyone signed in |
| Settings  | Integrations           | `/providers`      | Everyone signed in |
| Settings  | Models & budget        | `/models`         | Everyone signed in |
| Settings  | Team access            | `/people`         | Administrators     |
| Settings  | API tokens             | `/tokens`         | Administrators     |
| Settings  | Audit log              | `/audit`          | Administrators     |
| Settings  | Jobs                   | `/jobs`           | Everyone signed in |

A member who follows a link to an administrator page sees **Administrator access required**. Search and navigation hide those pages. Check which desk account is signed in before asking an administrator to change the role.

## Return to your work

Press **Cmd K** on a Mac or **Ctrl K** on Windows and Linux, or choose **Find a page**, to find a page by name. In a row of tabs, the Left and Right arrow keys, Home and End move between tabs and Enter opens one. **Escape** returns you to the field or button you were using. When you open a dialog with a click or tap, closing it returns focus to the button that opened it. Choosing another page moves focus to that page.

If Tab skips buttons in Safari on your Mac, use **Option-Tab** to reach them.

## Give someone access

On an installation configured with [OIDC single sign-on](oidc-sso.md), approved users sign in with **Sign in with `<label>`** on `/signin`, subject to the configured domain/email allowlists and optional admin group mapping. Suspended accounts remain blocked even with a valid IdP assertion.

On a [shared desk](shared-access.md) behind any supported [external access gateway](access-gateways.md) (Tailscale Serve, Authelia, Authentik, oauth2-proxy, Pomerium, Google Cloud IAP, AWS ALB, custom proxy/JWKS, or Cloudflare Access), confirm that the person controls the approved email address. Add an account in **Team access**. Have the operator update the exact address or domain allowlist at the origin and on the gateway policy. Both checks and an active desk account are required. The application exchange uses the verified identity. Creating an account sends no email.

### On a local desk

A teammate can copy a one-sentence request on the sign-in screen. It contains no link or account details. Confirm who sent it through your usual private channel before issuing access. Only an administrator can issue the link.

1. In **Team access**, search **Name or email** first. Addresses are unique regardless of capitalization. Use **Clear** to remove a previous search.
2. Choose **Add person**. Enter **Full name** and **Email address**, check **Role** and choose **Create account**. The desk sends no email.
3. Find the new account. Select **Create sign-in link**, verify the recipient, then choose **Confirm** and **Copy link**. Share it privately with that person and clear the clipboard. Closing the dialog removes this copy.
4. The link works once for 15 minutes. Creating a new link invalidates earlier unused links for that account. A browser session lasts 12 hours unless ended sooner. **Sign out** ends the current session. When a session ends, the desk returns to the top of **Sign in**. After a password or passkey sign-in in the same tab, it reopens the page you were on or the link you followed, if your account can open it. Only the page's path is kept, in that tab's history, not in the address or browser storage. **Sign out**, a changed role, a one-time link and an OIDC sign-in start at **Rundown**. Press Tab to reach the first interactive sign-in control (`Email` when local authentication is enabled, or **Copy access request** when local authentication is disabled).
5. Once signed in on a standalone or OIDC installation (when `PANOPTES_LOCAL_AUTH_ENABLED` is not `false` and no external access gateway is active), every user (administrator or member) can open **Account menu -> Account security** to set, rotate, or remove a local password (12 to 128 characters, scrypt-hashed) and register or delete up to 10 discoverable WebAuthn passkeys (ES256, EdDSA, or RS256) backed by `/api/v1/account/security`, `/api/v1/account/password`, and `/api/v1/account/passkeys/*`. On **Team access** (`/people`), an administrator can select **Reset credentials** on any active teammate to clear their local password and/or passkeys and revoke their sessions (`accounts.reset_credentials`). Local password and passkey UI controls and endpoints are hidden and disabled (`403`) whenever any external access gateway is configured.

If copying fails, allow clipboard access on a secure origin or localhost. For a lost or expired link, issue a new one. Check that the recipient can reach the installation at the link's address. A loopback address points to the recipient's own computer. For the first administrator, follow [Sign in and add people](setup.md#sign-in-and-add-people).

### Change or remove access

On a shared desk behind an external access gateway, each change below invalidates earlier desk sessions and assertions. Gateways can still issue another assertion from an active upstream session, so revoke the person's upstream gateway or IdP sessions separately when removing access. The link instructions in the table apply only to local installations. When removing access, suspend the account, remove both allowlist entries and revoke upstream gateway sessions. Check [the handoff](shared-access.md#change-access) before closing the request.

Another administrator manages your row. Before changing another person's access, check **Sessions** and **Tokens** and identify jobs that rely on those tokens. These counts include current sessions and unexpired, unrevoked tokens.

| Action                                    | What changes                                                                                        |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------- |
| **Make administrator** or **Make member** | Changes the role. Issue a fresh link for the new role.                                              |
| **Reset credentials**                     | Clears selected local password and/or registered passkeys and revokes active sessions (local/OIDC). |
| **Revoke sessions and tokens**            | Keeps the role and account active. Issue a new link when the person should return.                  |
| **Suspend access**                        | Blocks sign-in and preserves the role for possible restoration.                                     |
| **Restore access**                        | Reactivates the previous role. Issue a new sign-in link.                                            |

Each action in this table ends the person's sessions, invalidates unused sign-in links and revokes their API tokens. It also pauses drafts and clears the desk's runner pairing. Restoring access cannot revive those credentials. Replace affected job tokens and have the person review [their draft connection](investigations.md) separately. Desk access changes do not sign a person out of their external accounts. Removing someone from a single sign-on administrator group does not always end their tokens and links. Check [when it does](oidc-sso.md#demote-an-administrator).

Suspending access keeps the person's assignments on record. Their active cases and findings appear in [My work](workflow.md) under **Unassigned**. Other team members can claim them. Restoring access reactivates any assignments the person still holds. Work that changed hands stays with its new owner.

If another administrator changed the row, close the confirmation, select **Refresh** and review the current status and role before trying again. If an action is missing, check whether you selected your own row or a suspended account.

## Choose a token purpose

In **API tokens**, choose **Create token**. Give the job a recognizable **Name** and choose one **Purpose**.

| Purpose                                | Allows                                                                | Limit                                                                                        |
| -------------------------------------- | --------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| **Import reports**                     | Preview and save [CI reports](report-intake.md)                       | Exact repository, workspace and branch. Cannot evaluate a release.                           |
| **Check releases**                     | Evaluate an existing [release policy](releases.md)                    | Exact repository, workspace and release branch. Cannot import reports or edit policy.        |
| **OpenTelemetry logs**                 | Submit logs to `POST /v1/logs`                                        | Exactly one [service name](telemetry.md) matching `service.name`. No general API operations. |
| **Custom permissions** with **Read**   | Read permitted data such as the overview, findings and report history | No writes. Account-only reads still require a person.                                        |
| **Custom permissions** with **Triage** | Change findings, add case notes and claim work                        | Does not include Read or Run.                                                                |
| **Custom permissions** with **Run**    | Submit events, import reports and evaluate releases                   | Broader than a single source. Does not include Read or Triage.                               |

For CI, use a separate purpose-limited token for each job. Repository, workspace and branch matching is case-sensitive. Use `.` for the repository root.

You can combine custom scopes. They apply across workspaces. A job that claims work assigns it to the issuing account. Custom tokens cannot grant administrator access, pair a personal runner or perform actions reserved for a signed-in account. Of the four purposes, only **Custom permissions** supports [MCP](api.md#connect-an-mcp-client).

### Issue, rotate and troubleshoot

1. Set **Expires after (days)** from 1 to 365. Choose **Create token**, then **Copy token**. Store it in the job's secret store before choosing **Done**. Keep the value out of source files, commands, screenshots and logs.
2. If you lose the value, create a replacement. The list shows the owner under each token name and a **Prefix** for identification. You cannot recover the full value there.
3. For routine rotation, switch the job to the replacement and verify the intended operation. Match the old token's name, owner and prefix, especially when several people have connections with the same name. Choose **Revoke**, check those details in the confirmation and choose **Revoke token**. Revocation is permanent. If exposure is suspected, revoke the affected token immediately.

If a job stops working, **Refresh** and check **State**, **Expires** and the issuing administrator's access. **Last used** records authentication at most once per minute. It cannot confirm the operation succeeded. For a permission error, compare **Access** with the requested operation and exact source. Use the [API guide](api.md) to inspect which operations the job can use.

## Trace a change

Open **Audit log**. Start with **Actor** set to **Anyone** and **Outcome** set to **Any outcome**. Choose a **Capability** to filter the results. The newest entries appear first.

| Question                                          | Capability                                                                                                |
| ------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Who created the account or issued a link?         | `accounts.create` or `accounts.create_signin_link`                                                        |
| Who reset local credentials for an account?       | `accounts.reset_credentials`                                                                              |
| Who changed their local password or passkeys?     | `account.password_set`, `account.password_clear`, `account.passkey_register`, or `account.passkey_delete` |
| Who changed live OIDC SSO settings?               | `oidc.config_save` or `oidc.config_clear`                                                                 |
| Who changed the role or revoked access?           | `people.update`                                                                                           |
| Who issued or revoked a job token?                | `tokens.create` or `tokens.revoke`                                                                        |
| When did a session start or end through sign-out? | `auth.signin` or `auth.signout`                                                                           |
| Was authentication refused or rate limited?       | `auth.failed` or `auth.rate_limited`                                                                      |

Check **Time**, **Actor**, **Outcome**, **Target** and **Arguments** together. **Ok** means the recorded operation succeeded. **Denied** indicates an access refusal. **Error** includes invalid input and conflicts. Arguments can be redacted or shortened. Treat the remaining details as private. On a shared desk, an `auth.failed` entry for a refused gateway assertion has a `reason` with one fixed code ([shared desk refusal codes](shared-access.md#find-why-access-was-refused) and [gateway refusal codes](access-gateways.md#troubleshooting-gateway-refusals)).

If an entry seems missing, reset **Capability** to **Any capability** and use **Anyone**. **Only me** filters to your account ID. Token calls use a separate actor and authentication failures can appear under **The platform**. Choose **Refresh** if the operation list failed to load. Use **Next page** for older entries. The log includes audited writes, refused and failed operations and authentication events. Routine successful reads stay out of the log.
