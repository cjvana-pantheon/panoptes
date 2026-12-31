# Self-hosted Actions runners (optional)

The public `eventools-io/panoptes` repository runs all 8 `.github/workflows/*.yml` workflows on GitHub-hosted `ubuntu-latest` runners. This guide documents the optional single-use Linux KVM runner architecture under `infra/actions/` for operators maintaining private forks or dedicated self-hosted CI pools. Every registration accepts at most one job. A service remains ready between jobs by replacing the entire guest. A registration and a virtual machine are separate resources.

## Where a job runs

| Slot              | GitHub labels in addition to `self-hosted`, `Linux` and `X64` | Budget per guest          | Work                                                  |
| ----------------- | ------------------------------------------------------------- | ------------------------- | ----------------------------------------------------- |
| `ci-a` and `ci-b` | `panoptes` and `pan-verify`                                   | 6 virtual CPUs and 14 GiB | Source and package checks or browser and guide checks |
| `dependencies`    | `dependabot` and `panoptes-updates`                           | 3 virtual CPUs and 8 GiB  | Dependabot updates                                    |

The two verification jobs can start together. The dependency slot stays available for updates. Workflow jobs triggered by a Dependabot pull request use the usual verification slots. Labels select jobs within this repository. They do not isolate workflows from each other. Limit repository write access and review changes to workflows, automation and dependencies.

The [controller](../infra/actions/pool.py) checks the configured target repository's name, numeric ID, visibility and archive status before issuing each registration and during normal status checks. It requests [a single-use configuration from GitHub](https://docs.github.com/en/rest/actions/self-hosted-runners) as an authorized host operator. It sends the result over a private serial channel to GitHub's runner listener in the ready guest. The configuration stays out of command lines, logs and lease files. The operator's CLI login stays on the host.

Each [guest](../infra/actions/machine.py) has a disposable disk over the same read-only Ubuntu image. Its local Docker daemon, browser, caches, processes, repository copy and job changes disappear with that machine. No host directories, Docker socket, SSH server, inbound ports or shared writable caches are provided. The systemd unit restricts devices, memory, processes and network destinations. It denies private and reserved networks, host IPv4 addresses and IPv6. Public internet egress remains available for GitHub and package downloads. Do not add production credentials or sensitive fixtures to a workflow.

When a verification job starts, the controller can start **one spare** while the busy guest runs. The spare has no registration or job data. It waits for retirement of the previous lease. The controller skips preheating if less than 18 GiB of memory or 112 GiB of temporary storage is available, during shutdown and on the dependency slot. A cold start requires at least 64 GiB free on the filesystem used for `/var/tmp`. The host needs additional room for the base, candidate and rollback images. Budget for concurrent disk growth and other host workloads. CPU budgets are shared. Check actual load before adding capacity.

The browser job uses six Playwright workers to distribute individual tests across the three layouts. Tests in the same file may run at the same time. Keep fixtures independent.

It runs a separate `panoptes-browser` Compose project with this [database override](../infra/actions/compose.journeys.yaml). It puts PostgreSQL data on a 3 GiB temporary filesystem in that job's guest and checks readiness twice a second during startup. Normal PostgreSQL write checks stay on. Each journey uses a separate database. The job tears down the temporary stack on success, failure or cancellation. Guest disposal handles any interrupted teardown. Restarting this database loses all its records. Never use the override with a working installation or a backup. The source, packaging and recovery job uses the [normal durable volume](../compose.yaml).

The [database fixture test](../packages/db/src/template.test.ts) checks that the template refuses connections and the new database has a live client. PostgreSQL can briefly list an autovacuum worker as the template closes. The test excludes only that worker type. If a client remains on the template, inspect [fixture cleanup](../packages/db/src/testing.ts) before repeating the job.

## Change and test the runner

Every command that uses `sudo` in this guide runs on the designated host from reviewed, trusted sources. Never run candidate pull request code as host root or execute the image builder from a workflow. Keep the staged source in an operator-only directory. Do not copy an installation, local environment, sign-in files or raw incident records to it.

1. Use x86-64 Linux with KVM, cgroup v2, systemd with IP filtering, fast local scratch storage and outbound HTTPS. Verify `/dev/kvm`, `/sys/fs/cgroup/cgroup.controllers`, public DNS and space on the image and scratch filesystems. On Ubuntu, use `qemu-system-x86`, `qemu-utils`, `genisoimage`, `gpgv`, `ubuntu-cloudimage-keyring`, `curl`, `iproute2`, Python 3.11 or newer, `python3-yaml` and the GitHub CLI at `/usr/bin/gh`. Install ShellCheck and actionlint for checkout checks.
2. A non-root operator must already have an authorized GitHub CLI login with repository administration access to manage self-hosted runners. Prefer credentials restricted to your target fork or repository. Verify the target repository without printing any credential. The controller uses the operator's home directory and an empty environment. Shell-only token exports will not work.
3. Review [tool versions and digests](../infra/actions/versions.json), [image inputs](../infra/actions/build.py) and the [guest installer](../infra/actions/build-guest.sh). Check the approved Ubuntu signing key and signed checksums before changing a digest. Keep Node, the package manager, PostgreSQL and the application base in sync with the repository. Refresh the image for toolchain, lockfile, browser, guest startup or dependency changes.
4. Run the offline tests at the repository root.

```sh
repo=eventools-io/panoptes
gh api "repos/$repo" --jq '{full_name, id, private, visibility, archived}'
python3 -B -m unittest discover -s infra/actions -p 'test_*.py'
shellcheck infra/actions/*.sh
actionlint
```

Build an image in a separate VM. The host checks Ubuntu's signed image listing and the pinned digest. A previously verified local base is reusable. For an approved mirror cache, supply `--cache DIRECTORY` containing `base.img`, `SHA256SUMS` and `SHA256SUMS.gpg`. An upstream change to the signed listing requires operator review. Never bypass a mismatch.

```sh
sudo python3 -B infra/actions/build.py
```

The build seeds manifests, the lockfile, the Docker dependency stage and tools. The installer downloads standalone Linux pnpm release archives over HTTPS, verifies their exact SHA-256 digests from `infra/actions/versions.json` before extraction, and links the bundled executable with lifecycle scripts disabled. Each job checks the installed tool outside the checkout. A changed exact pin downloads its SHA-256-verified standalone archive into a temporary directory with scripts disabled. Neither path updates the base image. It downloads public packages, runs browser warm-up and prepares Docker images. The [Dockerfile](../Dockerfile) uses [BuildKit cache mounts](https://docs.docker.com/build/cache/optimize/#use-cache-mounts) for SHA-256-verified pnpm archive downloads and pnpm package stores, separated by architecture. A manifest change can reuse those downloads while still performing a frozen install. The build uses the same private permissions as a job checkout. Job changes belong to its disposable disk. They never update the sealed image or another job's cache. It installs no application environment or repository credentials. The builder prints a candidate path after guest shutdown and disk checks. Copy the exact printed path into `image` below. These trials make no GitHub registration. They verify an outbound TLS connection to GitHub without using its API quota.

```sh
read -r image
set -o pipefail
sudo python3 -B infra/actions/pool.py check --image "$image" --repeat 5 | tee timings.jsonl
python3 -B infra/actions/timings.py timings.jsonl
sudo python3 -B infra/actions/pool.py rotation-check --image "$image"
```

The [job start hook](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/run-scripts) runs before checkout. Keep its absolute path `/usr/local/bin/desk-started.sh` identical in the installer and the guest. The runner uses the extension to select Bash. The hook creates the busy marker that informs the controller when a job starts. A failure at **Set up runner** can prevent checkout even when standalone workflow commands pass.

`check` boots a new four-CPU guest per attempt. It executes the installed hook as the runner user and requires a fresh busy marker. It checks a historical Node and package manager reference fixture, the installed runner and tools, the actual project manager, a frozen offline install, Chromium, Docker, a PostgreSQL query and network access. A marker from any earlier check fails the next one. `rotation-check` starts the spare during the first check, waits for it to become ready, stops the first machine and repeats the checks in its replacement. It measures turnover for a job long enough to overlap the full boot. It excludes GitHub scheduling and listener registration.

### Rehearse both workflow jobs

Use a reviewed commit and a private temporary directory. The [trial driver](../infra/actions/trial.py) checks the source archive digest and member types, reads the source workflow, verifies the steps against its plan and passes them to a guest on read-only media. The privileged host scripts always come from the trusted controller checkout. The source is extracted as the unprivileged runner **inside** the VM. Ordinary rehearsals return fixed stage names and durations. An optional browser diagnostic adds bounded references to failed tests. No GitHub checkout, runner credentials or Actions expression evaluation occurs. A trial cannot establish hosted workflow success.

```sh
umask 077
trial_dir=$(mktemp -d)
git archive --format=tar.gz HEAD > "$trial_dir/source.tgz"
digest=$(sha256sum "$trial_dir/source.tgz" | cut -d' ' -f1)
sudo python3 -B infra/actions/trial.py "$trial_dir/source.tgz" "$digest" verify --image "$image"
sudo python3 -B infra/actions/trial.py "$trial_dir/source.tgz" "$digest" journeys --image "$image"
```

When staging from another workstation, verify the digest from the original trusted checkout. Remove the private temporary archive when finished. If a stage fails, reproduce its commands in a disposable developer installation. Keep raw job output and local configuration off the controller.

To narrow a failed phase, repeat the trial with `--diagnose setup` or substitute `install`, `prepare`, `checks`, `suites` or `teardown`. The verification job also accepts `--diagnose controller` for all Python test groups, including the hosted job timing parser, `--diagnose static` for source and inventory checks, `--diagnose tests` for workspace test groups, `--diagnose scripts` for the CLI and manual tests and `--diagnose package` for the build, recovery, Compose startup and health checks without the earlier source checks. A new VM runs the prerequisites and reports the selected phase one step at a time. Labels come from the controller. Later phases are skipped and the VM is destroyed. A diagnostic result cannot establish that a whole job passed.

For a CLI failure, `--diagnose scripts` runs the full scripts suite once at normal concurrency. It checks the paired process, investigation clients and command entry points before checking all results and the original exit code. Only stage names, timings and whether a stage passed leave the guest. A missing report or expected test group fails the trial.

For browser failures, append `--diagnose browser --spec accessibility --spec shell` to the `journeys` command. Pass up to five distinct spec names from [e2e](../e2e), without the directory or `.operations.spec.ts`. Add a line number such as `--spec shell:20` to select one test or `--project phone` to select a layout. With only `--project`, the diagnostic runs the entire selected layout. The driver repeats setup through the guide checks, runs each selection separately in the same disposable guest and stops on the first failure. Its output includes the selections you supplied and elapsed time. Page contents and worker logs stay in the guest.

To observe failures under concurrent browser load, use `--diagnose matrix`, optionally with `--project desktop`, `tablet` or `phone`. This runs the browser job with a [restricted reporter](../infra/actions/trial-report.mjs). It can return up to 16 references. A reference includes the layout, a one-based file number, test line, step line (zero when unavailable) and a fixed category. Look up the number in the **same archive** from the original checkout.

```sh
git ls-tree -r --name-only HEAD | grep -E '^e2e/[a-z][a-z0-9-]{0,60}\.operations\.spec\.ts$' | LC_ALL=C sort | cat -n
```

Reproduce the selected test locally. A failed setup or browser process can still have no case reference. The normal job protocol rejects diagnostic references. Always run the original workflow steps again without diagnostics before accepting a candidate.

## Start or rotate a pool

Select the tested image and install the reviewed controller as root. Run the command from the unprivileged operator's shell. The installer preserves the previous image pointer for rollback and does not restart active jobs.

```sh
sudo bash infra/actions/install.sh "$(id -un)" "$(basename "$image")"
sudo readlink /var/lib/panoptes-actions/current
```

On first setup, verify repository ownership and confirm there are no queued jobs before testing one slot. This check creates a real registration that can receive work. It drains the registration as soon as it sees the idle listener. Never do this with a slot already in service.

```sh
sudo python3 -B infra/actions/pool.py online --slot ci-a
sudo systemctl enable --now panoptes-actions@{ci-a,ci-b,dependencies}.service
```

During an update, verify an existing slot is idle, restart **one** unit and wait until its new runner appears online before moving to the next. The instance name is stable and its GitHub name changes each time. Busy jobs get time to finish. The workflow caps each job at 40 or 45 minutes. The controller refreshes idle registrations after 12 hours. Once a job starts, the controller waits for completion even if GitHub briefly reports an idle listener. A start signal from the guest or a busy status from GitHub is enough to suppress an idle drain. A temporary offline reading also leaves a started job alone. Repository checks, confirmed removal, listener exit and the VM time limit still apply. A VM has a separate hard lifetime of 23 hours.

```sh
gh api "repos/$repo/actions/runners" --jq '.runners[] | {name,status,busy,labels:[.labels[].name]}'
sudo systemctl restart panoptes-actions@ci-a.service
sudo journalctl -u panoptes-actions@ci-a.service --since '10 minutes ago' --no-pager -o cat
gh api "repos/$repo/actions/runners" --jq '.runners[] | {name,status,busy}'
```

Repeat for `ci-b` and `dependencies`. Check for `available`, `registered` and `listening`. After a job expect `job-finished` or a registration disappearing after completion, followed by a replacement. A warm successor reports `preheated`. Short jobs can still include the rest of a cold boot. Verify a real Actions run and subsequent registration changes separately.

## Dependabot and cost

Keep [Dependabot configuration](../.github/dependabot.yml) on the default branch. The four ecosystems cover the shared npm lockfile and workspaces, Actions, Docker and Compose. Enable alerts and security update proposals. Review and merge dependency pull requests manually. There is no general code repair, automatic merge, new paid runner or paid fallback in this workflow.

The [version check schedule](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference#schedule) runs weekly on **Monday at 06:00 UTC** across all four ecosystems (`npm`, `github-actions`, `docker`, and `docker-compose`), targeting `nightly`. A single check can open multiple grouped proposals. Security updates remain independent.

When operating Dependabot on optional self-hosted runners for a fork, configure the repository's [Dependabot runner settings](https://docs.github.com/en/rest/dependabot/runner-settings) with `runner_type` equal to `labeled` and your dedicated dependency-slot label (for example, `panoptes-updates`). Verify [the self-hosted setup](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/manage-your-dependency-security/configure-on-self-hosted-runners) and check an actual update job after a configuration change.

```sh
gh api -H 'X-GitHub-Api-Version: 2026-03-10' "repos/$repo/dependabot/runner-settings"
gh api "repos/$repo/automated-security-fixes"
```

[GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions) distinguishes self-hosted compute and service storage. The existing host still consumes resources. Keep unnecessary artifacts and remote caches out of the workflow. Check billing and capacity before adding services or changing runner routes.

### Check a dependency proposal

After a frozen install, both verification jobs run `pnpm exec vitest run scripts/maintenance.test.ts` before starting PostgreSQL. A failure stops that job. A skipped browser or recovery step gives no evidence about the proposal. Read the first failing check and run it on the same commit. Keep the full verification after it passes.

- **Package notices.** Run `node scripts/notices.mjs --check` to verify the installed production packages and bundled tools without creating or rewriting a site build. The normal build generates `apps/site/dist/NOTICE.txt`. Check that the packaged endpoint serves the same text.
- **Codex CLI.** A missing native package or version mismatch requires a frozen install with optional dependencies enabled. The current CLI and native packages omit the upstream files. Compare both files in [third-party/codex](../third-party/codex) with the corresponding tag in [openai/codex](https://github.com/openai/codex/releases). [The generator](../scripts/notices.mjs) checks both installed manifests and accepts the listed releases with matching notice text. A change to the included files or license requires a new review. Preserve the required notices for every supported version, update the reference digests and [test both outcomes](../scripts/notices.test.ts). The [0.180.0 release](https://github.com/openai/codex/tree/rust-v0.180.0) uses the same [license](https://github.com/openai/codex/blob/rust-v0.180.0/LICENSE) and [notice](https://github.com/openai/codex/blob/rust-v0.180.0/NOTICE) as the earlier reviewed packages. Match the exact version, including the patch number. Verify CLI compatibility and review the dependency change separately.
- **Database image.** Compose uses PostgreSQL 19 with the volume mounted at `/var/lib/postgresql` and the image's default data path. The [official image](https://github.com/docker-library/docs/blob/master/postgres/README.md#pgdata) refuses to start beside older files only at that path, so never set `PGDATA`. [The upgrade tool](../scripts/db-upgrade.mjs) moves PostgreSQL 17 volumes and keeps its own PostgreSQL 17 pin. For the next major version, extend that tool, update both the durable and temporary database configurations and the workflow services, and test the [upgrade](operations-runbook.md#move-compose-data-to-postgresql-19), [recovery procedure](recovery.md) and rollback on disposable copies. Keep the installed volume on its original major version throughout the rehearsal.

## Maintenance and recovery

| Symptom                  | What to check                                                                                                                                                                                                                                         |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Queued job               | Match all requested labels, visibility, runner group and online status. Check capacity and current jobs before increasing slots. A verification job cannot fall back to the dependency slot.                                                          |
| Registration delayed     | Check operator authorization, GitHub availability, rate limits and time. The controller retries transient status failures. Keep the operator login outside the guest.                                                                                 |
| Slot restarts repeatedly | Check `systemctl show -p NRestarts,ActiveState` and the unit journal. Inspect free disk, KVM, memory and the current image. The service backs off on errors. Check the exact registration before removing anything.                                   |
| Lease remains            | Under `/var/lib/panoptes-actions/leases` a slot file records only the ID and name. The controller retires a matching inactive registration on restart. Check each remaining guest as described below. Never delete a busy or mismatched registration. |
| Update regresses         | Read `/var/lib/panoptes-actions/previous`, verify its target and pair it with a compatible reviewed controller. Reinstall that pair, then roll each idle slot. Keep all image files and their backing bases until every old VM is gone.               |
| Retire a slot            | Check jobs, then use `sudo systemctl disable --now panoptes-actions@ci-b.service` for that specific slot. Verify the guest and its registration are gone. Reconcile workflow capacity before retiring the last eligible runner.                       |

The controller and the stop hook check both guest markers under the same per-slot lock. Each stop gets up to three attempts. A marker remains until systemd reports the guest inactive, with no main process and no pending job. A failed stop on one guest still allows cleanup of the other. The next controller reconciles old markers before starting a replacement. If a marker persists, check the exact slot and unit name, then inspect its state with `systemctl show --property=ActiveState,MainPID,Job UNIT`. Resolve the host or service-manager error and allow the controller to retry. Do not clear a marker manually to start another guest.

Run one `rotation-check` at a time. The diagnostic uses the separate `handoff` lock and a 10-minute lifetime per guest. After an interruption, repeat the check. It retires both previous diagnostic guests before starting a new pair. It cannot claim a workflow job.

Review the runner release and operating system packages weekly. Rebuild promptly for security updates. Keep within [GitHub's runner version window](https://docs.github.com/en/actions/reference/runners/self-hosted-runners) even if a guest temporarily updates itself. All guest writes are disposable. Preserve controller events and GitHub job records for troubleshooting. VM console and detailed runner logs are deliberately discarded. Never persist a job configuration, raw environment or workspace as a diagnostic shortcut.

### Compare performance

Use consecutive trials from a single image. Keep failures and measure median and 95th percentile with the [timing tool](../infra/actions/timings.py). Separate cold start, ready-to-job registration, package manager selection, dependency install, build, browser work, database work and cleanup. Compare equivalent steps on matching hardware budgets with the same versions and cache state. Record the commit, image, sample size and resolution.

For a real workflow compare GitHub's job creation, start, checkout, matching setup step and completion timestamps from the same attempt. Check both lanes in parallel as well as serially. Report queued time, job duration and time until both required jobs finish. A quick local handoff alone says nothing about the length of GitHub's queue.

### Time an actual Actions attempt

From a trusted checkout matching the workflow, use Python 3.11 or newer with PyYAML. Set `run` and `attempt` to the numbers shown in GitHub. Read job metadata with Actions read access. The [timing command](../infra/actions/job_times.py) reads the [jobs for one attempt](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt) from standard input. It makes no API request of its own.

```sh
gh api -H 'X-GitHub-Api-Version: 2026-03-10' \
  "repos/eventools-io/panoptes/actions/runs/${run:?}/attempts/${attempt:?}/jobs?per_page=100" |
  python3 -B infra/actions/job_times.py
```

Confirm the returned commit. The command expects both successful jobs, the target repository's assigned verification labels and two distinct runner registrations. A partial rerun, cancellation, missing step or inconsistent timestamps produces no timing report. Keep unsuccessful runs in the reliability count. Never combine jobs across attempts.

- `created_to_start_s` includes waiting for a runner and dispatch. GitHub reports whole seconds. A zero-second step can still take a fraction of a second.
- `created_through_tools_s` includes checkout and ends at the tool check. `step_s` lists the individual steps so you can separate installation, browser tests and packaging.
- `run_s` covers one job from start to finish. `overlap_s` counts time the jobs ran together. `first_job_created_to_both_complete_s` measures from creation of the first job until both finish. It excludes any earlier delay before GitHub created the jobs.
