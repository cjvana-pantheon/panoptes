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
ver="${version#pnpm@}"
# Ask the installed program outside the checkout so version management
# cannot download a different binary before our explicit version check.
actual=$(cd / && COREPACK_ENABLE_NETWORK=0 pnpm --version)
if [[ "$actual" != "$ver" ]]; then
    : "${RUNNER_TEMP:?Need the disposable runner directory}" "${GITHUB_PATH:?Need the Actions path file}"
    case "$(uname -s)" in
        Linux) os=linux ;;
        Darwin) os=darwin ;;
        *) echo "Unsupported OS: $(uname -s)" >&2; exit 1 ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64) arch=x64 ;;
        aarch64|arm64) arch=arm64 ;;
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
    esac
    asset="pnpm-${os}-${arch}.tar.gz"
    digest=$(node -e '
      const fs = require("node:fs");
      const [targetVer, osName, archName] = process.argv.slice(1);
      if (osName === "linux" && archName === "x64" && fs.existsSync("./infra/actions/versions.json")) {
        const data = JSON.parse(fs.readFileSync("./infra/actions/versions.json", "utf8"));
        if (data.pnpm === targetVer && typeof data.pnpmSha256 === "string" && /^[0-9a-f]{64}$/.test(data.pnpmSha256)) {
          process.stdout.write(data.pnpmSha256);
        }
      }
    ' "$ver" "$os" "$arch")
    if [[ -z "$digest" ]]; then
        meta=$(curl --fail --silent --show-error --retry 3 --proto '=https' --proto-redir '=https' \
            --connect-timeout 15 --max-time 60 \
            -H 'Accept: application/vnd.github+json' \
            "https://api.github.com/repos/pnpm/pnpm/releases/tags/v${ver}")
        digest=$(printf '%s' "$meta" | node -e '
          const fs = require("node:fs");
          const target = process.argv[1];
          const release = JSON.parse(fs.readFileSync(0, "utf8"));
          const entry = Array.isArray(release.assets)
            ? release.assets.find((item) => item && item.name === target)
            : null;
          const raw = typeof entry?.digest === "string" ? entry.digest : "";
          const match = /^sha256:([0-9a-f]{64})$/.exec(raw);
          if (!match) throw new Error("Missing verified sha256 digest for " + target);
          process.stdout.write(match[1]);
        ' "$asset")
    fi
    archive="$RUNNER_TEMP/pnpm-${ver}-${os}-${arch}.tar.gz"
    curl --fail --silent --show-error --retry 3 --proto '=https' --proto-redir '=https' \
        --connect-timeout 15 --max-time 240 -L \
        "https://github.com/pnpm/pnpm/releases/download/v${ver}/${asset}" -o "$archive"
    node -e '
      const fs = require("node:fs");
      const crypto = require("node:crypto");
      const [file, expected] = process.argv.slice(1);
      const actualHex = crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
      if (actualHex !== expected) {
        throw new Error("SHA-256 mismatch for " + file + ": " + actualHex + " !== " + expected);
      }
    ' "$archive" "$digest"
    mkdir -p "$RUNNER_TEMP/manager/lib/pnpm" "$RUNNER_TEMP/manager/bin"
    tar -xzf "$archive" -C "$RUNNER_TEMP/manager/lib/pnpm"
    rm -f "$archive"
    ln -sf "$RUNNER_TEMP/manager/lib/pnpm/pnpm" "$RUNNER_TEMP/manager/bin/pnpm"
    export PATH="$RUNNER_TEMP/manager/bin:$PATH"
    echo "$RUNNER_TEMP/manager/bin" >>"$GITHUB_PATH"
    actual=$(cd / && COREPACK_ENABLE_NETWORK=0 pnpm --version)
fi
node --version
echo "$actual"
[[ "$actual" == "$ver" ]]
