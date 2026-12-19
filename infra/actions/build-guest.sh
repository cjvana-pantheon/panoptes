#!/bin/bash
# Runs only inside a one-time Ubuntu image builder. No host mounts or GitHub access.
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
export HOME=/root
umask 022
trap 'printf "IMAGE FAILED at %s\n" "${BASH_LINENO[0]:-$LINENO}" >/dev/ttyS0' ERR
test "$(systemd-detect-virt)" = kvm || test "$(systemd-detect-virt)" = qemu
test -f /run/evs-media/runner.sh
cd /run/evs-media
export PATH=/usr/local/bin:/usr/sbin:/usr/bin:/bin
stage() { printf 'IMAGE %s\n' "$1" >/dev/ttyS0; }
fetch() {
    curl --fail --silent --show-error --retry 3 --proto '=https' --proto-redir '=https' \
         --connect-timeout 15 --max-time 240 -L "$1" -o "$2"
    printf '%s  %s\n' "$3" "$2" | sha256sum --check
}
stage packages
# Ubuntu archive signatures are required even on the public mirror.
apt-get -o Acquire::Retries=3 update
apt-get -y -o Acquire::Retries=3 --no-install-recommends dist-upgrade
apt-get -y -o Acquire::Retries=3 --no-install-recommends install \
    ca-certificates curl jq git rsync zip unzip zstd xz-utils file build-essential \
    python3 python3-venv make libicu74 libssl3 libkrb5-3 liblttng-ust1 \
    python3-yaml docker.io docker-compose-v2 docker-buildx git-lfs shellcheck
systemctl enable --now docker
systemctl disable --now ssh.socket ssh.service || true
systemctl mask ssh.socket ssh.service
# The VM is immutable. Apply updates in a rebuilt image instead of a new job's startup.
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer motd-news.timer || true
systemctl mask apt-daily.service apt-daily-upgrade.service unattended-upgrades.service
# No login, installer or persistent services are needed on the single-job boot.
systemctl mask snapd.service snapd.socket snapd.seeded.service motd-news.service
systemctl mask update-notifier-download.timer man-db.timer fstrim.timer
systemctl disable --now snapd.socket || true
# A separate user owns all actions, the tool cache and project dependency files.
useradd --create-home --shell /bin/bash --groups docker runner
install -d -o runner -g runner /opt/actions /opt/actions/_work /opt/tools /opt/warm
as_runner() {
    runuser -u runner -- env -i HOME=/home/runner USER=runner LOGNAME=runner \
        PATH="$PATH" CI=true PLAYWRIGHT_BROWSERS_PATH=/opt/tools/browsers "$@"
}
stage runner
fetch "https://github.com/actions/runner/releases/download/v$ACTIONS_VERSION/actions-runner-linux-x64-$ACTIONS_VERSION.tar.gz" \
    /tmp/runner.tar.gz "$ACTIONS_DIGEST"
as_runner tar xzf /tmp/runner.tar.gz -C /opt/actions
fetch "https://github.com/rhysd/actionlint/releases/download/v$LINT_VERSION/actionlint_${LINT_VERSION}_linux_amd64.tar.gz" \
    /tmp/lint.tar.gz "$LINT_DIGEST"
tar xzf /tmp/lint.tar.gz -C /usr/local/bin actionlint
# Match setup-node's native cache format. Move with the workspace's Node major.
stage node
fetch "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-linux-x64.tar.xz" \
    /tmp/node.tar.xz "$NODE_DIGEST"
tools=/opt/actions/_work/_tool
node="$tools/node/$NODE_VERSION/x64"
as_runner mkdir -p "$node"
as_runner tar xJf /tmp/node.tar.xz --strip-components=1 -C "$node"
as_runner touch "$node.complete"
for name in node npm npx;do ln -s "$node/bin/$name" "/usr/local/bin/$name";done
# Keep npm lifecycle scripts off. Link the same native executable shipped
# by the pinned pnpm distribution, beside its bundled node-gyp payload.
prepare_manager() {
    local prefix="$1" pin="$2" package native
    package="$prefix/lib/node_modules/pnpm"
    npm install --global --prefix "$prefix" --no-audit --no-fund --ignore-scripts "$pin"
    native="$package/node_modules/@pnpm/exe.linux-x64"
    if [[ ! -f "$native/pnpm" ]]; then
        native="$prefix/lib/node_modules/@pnpm/exe.linux-x64"
    fi
    if [[ -f "$native/pnpm" ]]; then
        jq -e --arg version "${pin#pnpm@}" \
            '.name == "@pnpm/exe.linux-x64" and .version == $version' "$native/package.json" >/dev/null
        test -x "$native/pnpm"
        ln -f "$native/pnpm" "$package/pnpm"
    fi
    [[ "$(as_runner env COREPACK_ENABLE_NETWORK=0 "$prefix/bin/pnpm" --version)" == "${pin#pnpm@}" ]]
}
prepare_manager /usr/local "$PACKAGE_MANAGER"
# Historical comparison only. Workflows always use the workspace manager.
prepare_manager /opt/reference pnpm@12.26.0
printf '%s\n' '{"packageManager":"pnpm@12.26.0","private":true}' >/opt/reference/package.json
install -m 0755 /run/evs-media/toolchain.sh /usr/local/bin/desk-tools
printf '%s\n' '#!/bin/bash' 'touch /run/desk-run/busy' >/usr/local/bin/desk-started.sh
chmod 0755 /usr/local/bin/desk-started.sh
stage packages-and-browsers
cp -R /run/evs-media/project/. /opt/warm/
# Match the private checkout. Docker considers the input modes in cache keys.
chmod -R u+rwX,go-rwx /opt/warm
chown -R runner:runner /opt/warm
cd /opt/warm
# Prime a private content-addressed store. No checkout contents or lifecycle scripts.
as_runner pnpm install --frozen-lockfile --ignore-scripts
./node_modules/.bin/playwright install-deps chromium
as_runner pnpm exec playwright install chromium
as_runner node --input-type=module -e 'import {chromium} from "@playwright/test";let b=await chromium.launch();await b.close()'
stage images
docker pull "$NODE_IMAGE"
docker pull "$POSTGRES_IMAGE"
docker tag "$POSTGRES_IMAGE" postgres:17
docker tag "$NODE_IMAGE" node:24-bookworm-slim
as_runner docker compose version
as_runner docker buildx version
# The warm Docker target contains only manifests and dependencies.
if grep -q ' AS dependencies$' Dockerfile;then
    stage docker-dependencies
    as_runner docker build --pull=false --target dependencies --tag desk-dependencies:local .
fi
stage sealing
# Do not carry the builder's provisioned instance identity or network lease into the guest.
# Keep netplan's static network configuration so a job does not depend on cloud metadata.
rm -f /var/lib/cloud/instance/obj.pkl
cd /opt/actions
as_runner ./bin/Runner.Listener --version
install -m 0755 /run/evs-media/runner.sh /usr/local/bin/desk-job
install -m 0644 /run/evs-media/guest.service /etc/systemd/system/desk-job.service
systemctl enable desk-job.service
# Keep the static user-mode network. No instance metadata service on job boots.
touch /etc/cloud/cloud-init.disabled
printf '%s\n' GRUB_TIMEOUT_STYLE=hidden GRUB_TIMEOUT=0 'GRUB_RECORDFAIL_TIMEOUT=0' > /etc/default/grub.d/99-runner.cfg
update-grub
apt-get clean
systemctl stop docker.service docker.socket containerd.service
# Unique identifiers and random seeds are created separately on every boot.
rm -f /etc/ssh/ssh_host_* /var/lib/systemd/random-seed /var/lib/dbus/machine-id
truncate -s 0 /etc/machine-id
ln -s /etc/machine-id /var/lib/dbus/machine-id
sync
stage ready
