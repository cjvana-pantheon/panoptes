# Install Panoptes

[Documentation](./README.md) / [Configuration](./configuration.md) / [Operations runbook](./operations-runbook.md)

Use one installation for the internal team that shares these reports and incidents. The supplied Compose setup binds the application and database to loopback. Keep it on a trusted machine with restricted local accounts. It has no public ingress or tenant isolation. A person with access to Docker, the host database credentials or the application data volumes is a trusted operator.

For an installation shared over HTTPS, follow [Shared desk](shared-access.md) before putting a hostname into service. The commands below start a local desk. Keep its ports on loopback.

## First start

Install Node.js 24, the [pnpm version in the manifest](../package.json) and Docker with a current Compose plugin that supports `--wait` and [symbolic copy permissions](https://docs.docker.com/reference/dockerfile/#copy---chmod) in Dockerfile 1.14 or newer. The image grants the runtime group read access to packaged bundles, rules and migrations even when the checkout is private. Plan profiles remain private to the account running the service. Use a private checkout and a local filesystem with hard links. Check `node --version`, `pnpm --version` and `docker compose version` before starting. Run the commands below from the repository root. Include `run` in `pnpm run setup` because bare `pnpm setup` configures the package manager itself.

```sh
pnpm install --frozen-lockfile
pnpm run setup
pnpm start
docker compose ps -a
```

The [setup script](../scripts/setup.mjs) writes a new `.env` with independent random database credentials and a separate usage secret. Existing files remain unchanged. Protect this file and any backups. Copying [.env.example](../.env.example) leaves required values blank. Compose runs PostgreSQL 17, applies [migrations](../packages/db/migrations), then starts the API with the compiled web app and a separate worker. The API and worker connect as the limited application role.

[Usage sharing](./usage.md) starts off. The generated secret alone cannot enable it. Keep reporting off in tests and check for shell overrides before launching Compose. An authorized operator can later [configure reporting](./configuration.md#optional-usage-sharing) for the API and worker.

For a second installation, use another checkout, fresh ports and a **unique project name** so that the volumes stay separate. Choose these settings on the first setup run, in place of the default setup command.

```sh
COMPOSE_PROJECT_NAME=security-sandbox PANOPTES_PORT=58180 PANOPTES_DB_PORT=55532 pnpm run setup
```

Shell variables take precedence over Compose settings. Check for prior overrides. For multiple installations on the same host, use separate browser profiles because cookies can be shared across ports.

## Sign in and add people

If someone already manages the installation, choose **Copy access request** on the sign-in screen. Paste the message in a private channel to your workspace administrator. If copying fails, select the message on screen. No request leaves the browser until you send it.

For a new installation, expand **Setting up this installation?** and choose **Copy command**, or use the example below. Run it in the project folder on the host with your own name, email and a new private output file.

```sh
pnpm admin:create --email owner@example.test --name "Desk owner" --out "$HOME/first.signin"
```

Open the URL in the file locally, then discard the file. The command creates an administrator or issues another link for the same active administrator. It refuses to promote a member or reactivate a suspended account. The link works once for 15 minutes. A session lasts 12 hours. No email is sent. To replace an expired link, run the command with a new output filename.

Use [Team access](./access.md) to add members, issue private links, change roles and suspend access. An administrator manages accounts, API tokens, workflow settings and approvals. A member can read shared evidence, triage work and use supported run operations. Changing a role or suspending access revokes that account's sign-in links, sessions and keys. Review [integration permissions](api.md) before issuing replacements. Connecting [ChatGPT](investigations.md) is a separate, optional step.

## Check the installation

- Open `http://127.0.0.1:58080/healthz` on the default port. Look for `ok` and the applied migration list. Check **Jobs** for worker activity and **Integrations** for provider state.
- Preview the [sample issue report](../examples/checkout.issues.json) and a [component inventory](../examples/checkout.cyclonedx.json) in **CI reports**. Choose a disposable installation if you plan to save examples.
- Expect `db`, `api` and `worker` to be healthy. The one-time `migrate` task should exit with code 0. If those results differ, [inspect the first failure privately](./operations-runbook.md#inspect-a-failure-privately).
- Open **Usage sharing** while signed in. With default settings the browser reports that sharing is off. A browser privacy signal can also disable sharing in that browser. **My Codex usage** controls case drafts separately.
- A first visit with no imports has no findings. [Add a report](report-intake.md) or [connect a feed](providers.md) to populate the desk. New installations have no external providers, Discord or AI connection configured.

## Stop or upgrade

`pnpm stop` removes the project containers and retains its data volumes. `pnpm start` builds and starts the selected version. Stop separately started local investigator terminals as well.

Before switching releases, follow the [upgrade procedure](./operations-runbook.md#upgrade-an-installation). It covers the write pause, [backup and recovery](./recovery.md), migration checks and rollback.
