# Automatic Netlify and Dependabot imports on macOS

[Handbook](README.md) / [Activity feeds](providers.md) / [Recovery](recovery.md)

Open **Integrations** and check the site or repository label and last successful read. The Mac reader normally starts at login and every five minutes while the user is logged in and the Mac is awake. The worker then picks up the results on its own polling cycle. Allow about ten minutes under normal load. **Refresh** reads the stored results. It never triggers a provider request.

In this fictional example, **App** and **Desk** are separate repositories. Both sites have a published commit. **Desk** returned no alerts on a successful read.

![Feed coverage with two current repository reads and the commits serving production and staging](provider-coverage.png)

For a shared installation, follow [Forward Mac reads](shared-access.md#forward-mac-reads) after preparing the local reader. Mount the recipient inbox on the VPS. The Mac keeps the signed-in provider CLIs.

## Check a publication

Each selected Netlify site has its own Netlify row. **Published** shows the commit serving that site and the provider's publication time. **View events** shows observations, including rollbacks and an observed change to unpublished. No published deploy, an unavailable commit and a failed read have different meanings. Treat an older result as the last known publication until the next success.

The site identity, team, GitHub project and branch must agree with the selection. The label for the target environment comes from that selection. Two different sites can both use Netlify's production context. A rollback can restore an older publication time. Short-lived changes between reads can be missed. No deployment request or build status substitutes for a publication.

## Read the alert queue

1. Choose **View alerts** on a Dependabot row. **Open** is selected first. The counts describe saved alerts from GitHub for that repository. A successful empty read means GitHub returned no records. Check the last read before drawing conclusions.
2. Change the state to **Fixed**, **Dismissed**, **Auto-dismissed** or **All states** to see history. Read the package, manifest path and GitHub update time. Page through results in descending update order. A missing marker means the latest complete list omitted the record. Its last known state still counts toward that state total.
3. Choose **Open finding** to work with an alert observed open. Use **Back to alerts** to return to your selection. A record first seen closed stays in history until GitHub reports it open. Use **Refresh alerts** to read saved changes. If a read fails, retry after restoring access. **Hide alerts** closes the list.

In the example, **App** has 26 saved alerts. **Open** shows the two that still need review in GitHub. **All states** also includes the other 24.

![Two open GitHub alerts with package names, manifest paths and links to their findings](provider-alerts.png)

A finding keeps its identity across repeated imports and a confirmed recurrence. A check that finds no change updates **Last seen** without moving your place in Findings. The upstream state and the desk decision can differ. GitHub reporting a fix closes an untouched, unassigned open item. A local handoff, label or deadline override preserves the work for review. In a group of alerts, the severity refers to the highest level in the group. Open the individual finding before acting. A person may have added a note, claimed it or made a decision since the last import. Check that work separately. A dismissal or a missing record never counts as a fix or an accepted exception. A repeated open observation does not undo a local decision. An actual recurrence can reopen a previously fixed finding. Existing severity and exception rules still apply.

This reader imports existing [Dependabot alerts](https://docs.github.com/en/rest/dependabot/alerts#list-dependabot-alerts-for-a-repository). It runs no analysis and makes no changes to GitHub, Netlify, dependencies or code. It does not create a report for a commit. Use [CI reports](report-intake.md) for evidence from a specific build. Checking how a repository's Dependabot and settings are configured is a different, optional job of the [repository scanner](scanning.md). Maintainers review any dependency proposals separately.

## Select the sources

Use a private Mac account with Docker Desktop, Homebrew Node.js 24 or newer, the [GitHub CLI](https://cli.github.com/manual/gh_api) and the [Netlify CLI](https://cli.netlify.com/commands/api/). Use the existing signed-in CLIs for the sources you choose. Verify account access privately. The reader uses only read commands even if an account has broader rights. A signed-in session must work without a prompt. The worker does not get the CLI logins or access to their configuration. Review the active routing rules and [Inbox delivery](inbox.md) before starting. A new high or critical finding can create a notification and use an already authorized delivery channel.

In the installed desk folder, build the standalone reader with the locked dependencies. Create a private JSON file called `targets.private` with mode `0600`. Use the following fictional values as a shape example. Keep the real file outside version control. Replace the account and repository numbers with the GitHub numeric IDs from the intended account and repository. Match the site ID, name and SHA-256 digest of the Netlify team ID to the independently approved project. Use lowercase repository names. Do not paste credentials into this file.

```json
{
  "version": 1,
  "github_account_id": 15,
  "dependabot": [{ "alias": "Store", "repository": "demo/shop", "repository_id": 18 }],
  "netlify": [
    {
      "alias": "Beta",
      "repository": "demo/shop",
      "site_id": "d315215c-c6c5-428a-b5b5-c5a0ad570f1b",
      "site_name": "demo-site",
      "team_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "environment": "staging",
      "branch": "staging"
    }
  ]
}
```

For one provider only, use an empty array for the other. Omit `github_account_id` if there are no Dependabot targets. Use distinct aliases that start with a letter and contain up to 48 letters, numbers, hyphens, periods or underscores. Each list supports up to ten targets. Count direct feeds too when checking the worker limit of twenty. Local Netlify sites and direct Netlify credentials cannot be combined. Keep any restricted GitHub deployment reader separate.

Check the selected IDs without printing responses or login details. These read commands show the numbers for the local file and a team digest. Substitute the verified repository and site, and check the result privately.

```sh
gh api --hostname github.com --method GET /user --jq .id
gh api --hostname github.com --method GET /repos/demo/shop --jq '{id,full_name,private}'
netlify api getSite --data '{"site_id":"d315215c-c6c5-428a-b5b5-c5a0ad570f1b"}' |
  node --input-type=module -e '
    import { createHash } from "node:crypto"
    import { readFileSync } from "node:fs"
    const site = JSON.parse(readFileSync(0, "utf8"))
    console.log(site.name, createHash("sha256").update(site.account_id).digest("hex"))
  '
```

## Prepare and enable the reader

Run these commands from a reviewed release of the desk. Keep the original installation and its [backup](recovery.md). `check` makes real read requests. It prints the target aliases, times, counts or fixed error categories and stores no results. Prepare only after every intended target succeeds.

```sh
pnpm run providers:build
node dist/provider-sync.mjs check targets.private
node dist/provider-sync.mjs prepare targets.private
```

Preparation writes a standalone program, target list, empty inbox, service definition and Compose override to a new private directory. It leaves the desk and login services unchanged. Before activation, check that the installation has no existing Compose overrides or custom `COMPOSE_FILE` setting. If one exists, preserve it and merge only the worker settings and read-only mount into the existing configuration. Never replace an unrelated override or service.

```sh
set -eu
base="$HOME/Library/Application Support/Panoptes/Provider sync"
label=io.panoptes.provider-sync
service="$HOME/Library/LaunchAgents/$label.plist"
domain="gui/$(id -u)"
mkdir -p "$HOME/Library/LaunchAgents"
test ! -e "$service"
test ! -e compose.override.yaml
plutil -lint "$base/$label.plist"
install -m 600 "$base/$label.plist" "$service"
launchctl bootstrap "$domain" "$service"
```

Wait for the first cycle to finish. Check the reader before attaching the worker. A nonzero exit means a selected source needs attention. For a shared desk, run the status command only, then follow [Forward Mac reads](shared-access.md#forward-mac-reads). Leave the local worker stopped. The override and startup commands below apply only to a local desk.

```sh
node dist/provider-sync.mjs status
install -m 600 "$base/compose.override.yaml" ./compose.override.yaml
docker compose config --quiet
docker compose up -d --build --wait
```

Use **Integrations** to compare both the first successful read and the next scheduled read with the expected projects. Check a known publication, the open and historical totals for each repository, and the numbers added on the second observation. An unchanged snapshot should add nothing. After an app restart, verify that newer reads resume and the same finding IDs are retained.

## Storage and recovery

- The host runs a single locked process with a fixed CLI environment. GitHub queries are scoped to the selected private repository after checking the signed-in account and immutable repository ID. Each page has up to 100 records. The collector reconstructs each approved cursor against the same endpoint. It stops on incomplete, inconsistent or repeated results, after 100 pages, or at the size or time limit.
- A signed-in [Netlify site read](https://open-api.netlify.com/#tag/site/operation/getSite) keeps the selected site and publication IDs, environment, commit when available, ready state and publication time. Local Netlify observations do not supply a person’s identity. A saved GitHub entry contains only its number, state, package, ecosystem, path, severity and two timestamps. The source, repository for GitHub and observation time bind each result to its target.
- The outer directory is accessible only to the Mac user. Only the inbox is mounted read-only on the worker. Treat these files and database backups as private records. The latest file replaces the previous one atomically. An error file contains a fixed category. No raw provider error, CLI login, customer record or report description is written. The database retains the last successful state, local decisions and history.
- When an account reports a request limit, the reader pauses that provider across targets and subsequent launches. Only attempt counts and retry deadlines stay in an owner-only file outside the worker inbox. It respects reported retry and quota reset times within a one-day limit. Repeated errors extend the wait from 15 minutes up to a day. Other providers continue.
- A file over four MiB, older than 15 minutes, beyond one minute in the future or older than the checkpoint cannot advance a feed. Replaying the same observation cannot keep a feed current. The worker remembers the newest validated observation, including a failed read, so an older success cannot clear it. A failed repository cannot advance a partial page. Other targets continue independently.
- After sleep, a missed login or a provider outage, check Docker and the signed-in CLIs. Run `node dist/provider-sync.mjs check targets.private` for a fresh read without writing. Check the service with `launchctl print "$domain/$label"` privately. After restoring access, use `launchctl kickstart "$domain/$label"` or let the next interval retry. Check `status` and then the desk. A GitHub read returns the latest known state of each available alert. Intervening transitions can be missed.
- To pause, use `launchctl bootout "$domain/$label"`. To resume in the same login, use `launchctl bootstrap "$domain" "$service"`. To keep it stopped after login, also move the matching service file out of LaunchAgents. Removing a scope preserves its history and retires it from current coverage.
- To disconnect or update, stop the reader. On a shared desk, follow [the relay recovery steps](shared-access.md#forward-mac-reads) and change the inbox mount only on the VPS. The following override instructions apply to a local desk. Move the service definition and generated override into a protected archive after checking them against the staged files. Preserve any unrelated custom settings. Recreate the worker with `docker compose up -d --no-deps --force-recreate worker`. Confirm the inbox is no longer mounted, then move the private reader directory to the archive. Prepare and enable the new version or leave the reader off. Restore a previous reader only alongside a compatible release and its matching configuration. Never point a prior application build at a newer database schema.
