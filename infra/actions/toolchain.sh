#!/bin/bash
# Use the exact image pin when present. A Dependabot change can run on the previous image.
set -euo pipefail
version=$(node -e '
  if (Number(process.versions.node.split(".")[0]) < 24) throw new Error("Refresh the Node 24+ image");
  const pin = require("./package.json").packageManager;
  if (typeof pin !== "string" || !/^pnpm@[0-9]+\.[0-9]+\.[0-9]+$/.test(pin))
    throw new Error("The repository must specify an exact pnpm version.");
  process.stdout.write(pin);
')
# Ask the installed program outside the checkout so version management
# cannot download a different binary before our explicit version check.
actual=$(cd / && COREPACK_ENABLE_NETWORK=0 pnpm --version)
if [[ "$actual" != "${version#pnpm@}" ]]; then
    : "${RUNNER_TEMP:?Need the disposable runner directory}" "${GITHUB_PATH:?Need the Actions path file}"
    npm install --global --prefix "$RUNNER_TEMP/manager" --no-fund --no-audit --ignore-scripts "$version"
    export PATH="$RUNNER_TEMP/manager/bin:$PATH"
    echo "$RUNNER_TEMP/manager/bin" >>"$GITHUB_PATH"
    actual=$(cd / && COREPACK_ENABLE_NETWORK=0 pnpm --version)
fi
node --version
echo "$actual"
[[ "$actual" == "${version#pnpm@}" ]]
