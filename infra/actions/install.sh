#!/bin/bash
# Install reviewed host scripts only. This never runs in the job guest.
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 && $# == 2 ]] || { echo 'Use sudo bash install.sh OPERATOR TESTED_IMAGE_BASENAME'; exit 2; }
operator=$1
image=$2
[[ "$operator" =~ ^[a-z][a-z0-9_-]{0,30}$ && "$(id -u "$operator")" != 0 ]]
[[ "$image" =~ ^job-[0-9]{8}-[0-9]{6}\.qcow2$ ]]
root=/var/lib/panoptes-actions
path="$root/images/$image"
[[ -f "$path" && ! -L "$path" && "$(stat -c %U:%a "$path")" == "root:440" ]]
[[ -c /dev/kvm && -e /sys/fs/cgroup/cgroup.controllers ]]
[[ -x /usr/bin/gh && -x /usr/bin/qemu-system-x86_64 ]]
dest=/usr/local/lib/panoptes-actions
install -o root -g root -d -m 0755 "$dest" /etc/panoptes-actions
install -o root -g root -d -m 0700 "$root/leases"
for file in machine.py cleanup.py pool.py; do
    install -o root -g root -m 0644 "$file" "$dest/.$file.new"
    mv -T "$dest/.$file.new" "$dest/$file"
done
printf '%s\n' "$operator" | install -o root -g root -m 0600 /dev/stdin /etc/panoptes-actions/operator
install -o root -g root -m 0644 panoptes-actions@.service /etc/systemd/system/panoptes-actions@.service
python3 -ESB "$dest/pool.py" --help >/dev/null
systemd-analyze verify /etc/systemd/system/panoptes-actions@.service
if [[ -L "$root/current" && "$(readlink -f "$root/current")" != "$path" ]];then
    ln -sfn "$(readlink -f "$root/current")" "$root/previous"
fi
ln -s "$path" "$root/.promote-$$"
mv -T "$root/.promote-$$" "$root/current"
systemctl daemon-reload
echo 'Tested image selected. Enable slots or drain existing ones separately.'
