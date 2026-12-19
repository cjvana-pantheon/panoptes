#!/bin/bash
# One fixed command per fresh guest. No login shell or host network listener.
set -Eeuo pipefail
umask 077
cd /opt/actions
port=/dev/virtio-ports/io.panoptes.actions
for _ in {1..60}; do [[ -c "$port" ]] && break; sleep 0.1; done
exec 3<>"$port"
trap 'printf "failure\n" >&3' ERR
docker info >/dev/null
printf 'ready\n' >&3
read -r -t 57600 mode <&3
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/home/runner USER=runner LOGNAME=runner PLAYWRIGHT_BROWSERS_PATH=/opt/tools/browsers
export CI=true RUNNER_TOOL_CACHE=/opt/actions/_work/_tool
# Do not expose the host communication stream to a workflow process.
as_runner() {
    setpriv --reuid=runner --regid=runner --init-groups "$@" 3>&-
}
# An opt-in trial has a reporter on trusted, read-only media. Forward only
# bounded location codes. No job ever inherits the host descriptor.
trial_locations() {
    local note count=0
    while IFS= read -r -n 96 note; do
        if (( count < 16 )) && [[ "$note" =~ ^case-[dtp]-[1-9][0-9]{0,2}-[1-9][0-9]{0,4}-[0-9]{1,5}-(time|expect|action|setup|test)$ ]]; then
            printf '%s\n' "$note" >&3
            count=$((count+1))
        fi
    done
}
prepare_start_hook() {
    # GitHub selects a hook interpreter by file extension before checkout.
    export ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/bin/desk-started.sh
    test -x "$ACTIONS_RUNNER_HOOK_JOB_STARTED"
    install -d -o runner -g runner -m 0700 /run/desk-run
    test ! -e /run/desk-run/busy
}
case "$mode" in
    job)
        IFS= read -r -t 10 config <&3
        [[ "$config" =~ ^[A-Za-z0-9+/=]+$ && ${#config} -lt 131072 ]] || exit 1
        printf 'starting\n' >&3
        # Runner.Listener consumes the private single-job input and removes it.
        # The workflow hook signals a single transition. Nothing from the job is sent.
        prepare_start_hook
        (
            trap - ERR
            until [[ -f /run/desk-run/busy ]]; do sleep 1; done
            printf 'busy\n' >&3
        ) &
        watcher=$!
        export ACTIONS_RUNNER_INPUT_JITCONFIG="$config"
        unset config
        as_runner ./bin/Runner.Listener run
        unset ACTIONS_RUNNER_INPUT_JITCONFIG
        kill "$watcher" 2>/dev/null || true
        printf 'finished\n' >&3
        ;;
    local-build)
        # An operator can run the reviewed workflow steps from a read-only test disc.
        # Registration and this test route are mutually exclusive.
        read -r -t 10 lane <&3
        [[ "$lane" == "journeys" || "$lane" == "verify" ]] || exit 1
        mkdir /run/checkout
        mount -o ro,nodev,noexec,nosuid /dev/sr0 /run/checkout
        as_runner mkdir /home/runner/checkout
        cd /home/runner/checkout
        as_runner tar xzf /run/checkout/source.tgz --no-same-owner --no-same-permissions
        as_runner git init --quiet -b main
        export RUNNER_TEMP=/home/runner/tmp GITHUB_PATH=/home/runner/path
        as_runner mkdir "$RUNNER_TEMP"
        # Never export logs or files from a workflow.
        for step in setup install prepare checks suites teardown; do
            printf 'trial-%s\n' "$step" >&3
            if [[ "$lane" == journeys && "$step" == suites && -f /run/checkout/trial-report.mjs ]]; then
                as_runner bash "/run/checkout/$lane-$step.sh" | trial_locations
            else
                as_runner bash "/run/checkout/$lane-$step.sh"
            fi
            if [[ -s "$GITHUB_PATH" ]]; then PATH="$(tail -n 1 "$GITHUB_PATH"):$PATH"; fi
        done
        printf 'trial-ok\n' >&3
        ;;
    check)
        # Exercise the installed job hook as the real job user, without registration.
        prepare_start_hook
        as_runner "$ACTIONS_RUNNER_HOOK_JOB_STARTED"
        test -f /run/desk-run/busy
        # Time only preprovisioned tool selection. The separate trial below measures installs.
        cd /opt/reference
        as_runner env PATH="/opt/reference/bin:$PATH" bash /usr/local/bin/desk-tools
        printf 'toolchain\n' >&3
        cd /opt/actions
        # This path runs before registration and uses only bundled fixtures.
        test ! -e /home/runner/previous-job
        as_runner touch /home/runner/previous-job
        as_runner ./bin/Runner.Listener --version
        as_runner actionlint -version
        as_runner docker compose version
        as_runner docker buildx version
        as_runner node -e 'if (+process.versions.node.split(".")[0] !== 24) process.exit(1)'
        as_runner test -f "$RUNNER_TOOL_CACHE/node/$(node -p 'process.versions.node')/x64.complete"
        printf 'tools\n' >&3
        cd /opt/warm
        as_runner mkdir /home/runner/project
        as_runner tar --exclude=node_modules -cf - . | as_runner tar -xf - -C /home/runner/project
        cd /home/runner/project
        as_runner bash /usr/local/bin/desk-tools
        printf 'project-tools\n' >&3
        as_runner pnpm install --offline --frozen-lockfile --ignore-scripts
        printf 'dependencies\n' >&3
        as_runner node --input-type=module -e 'import {chromium} from "@playwright/test";let b=await chromium.launch();const p=await b.newPage(); await p.setContent("<h1>OK</h1>");if(await p.locator("h1").innerText()!=="OK")process.exit(1);await b.close()'
        printf 'browser\n' >&3
        as_runner docker run --rm --pull=never node:24-bookworm-slim node -e 'process.exit(0)'
        as_runner docker run -d --name postgres-check --network none --pull=never -e POSTGRES_HOST_AUTH_METHOD=trust postgres:17
        for _ in {1..100}; do
            if docker exec postgres-check pg_isready -h 127.0.0.1 -U postgres >/dev/null;then break; fi
            sleep 0.1
        done
        docker exec postgres-check psql -h 127.0.0.1 -U postgres -Atc 'select 1' |grep -qx 1
        printf 'database\n' >&3
        # Verify TLS without consuming one GitHub REST API request per guest.
        as_runner node -e '
          const client = require("node:tls").connect({
            host: "github.com", servername: "github.com", port: 443, timeout: 15000,
            minVersion: "TLSv1.2"
          }, () => client.end());
          client.on("timeout", () => process.exit(1));
          client.on("error", () => process.exit(1));'
        printf 'network\n' >&3
        ;;
    *) exit 1 ;;
esac
