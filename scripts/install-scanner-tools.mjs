// Downloads and verifies the 9 optional Panoptes scanner binaries from upstream GitHub
// Releases for a target Linux architecture (`amd64` or `arm64`).
//
// Each tool defaults to the latest upstream release (`<TOOL>_VERSION=latest`) and can be
// overridden by environment variable or build ARG. While the latest release is still without its
// files, the newest earlier release is used. Every download is verified against the release
// asset's live SHA-256 digest from the GitHub Releases API (or a release checksum file when an
// older release lacks an API digest) before extraction.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

function isMainModule() {
  if (typeof import.meta.main === 'boolean') return import.meta.main;
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === import.meta.filename;
  } catch {
    return false;
  }
}

export const SCANNER_TOOLS = [
  {
    name: 'opengrep',
    bin: 'opengrep',
    repo: 'opengrep/opengrep',
    envVar: 'OPENGREP_VERSION',
    license: 'LGPL-2.1',
    format: 'raw',
    patterns: {
      amd64: /^opengrep_linux_x86$/,
      arm64: /^opengrep_linux_aarch64$/,
    },
  },
  {
    name: 'gitleaks',
    bin: 'gitleaks',
    repo: 'gitleaks/gitleaks',
    envVar: 'GITLEAKS_VERSION',
    license: 'MIT',
    format: 'tar.gz',
    patterns: {
      amd64: /^gitleaks_[^/]+_linux_x64\.tar\.gz$/,
      arm64: /^gitleaks_[^/]+_linux_arm64\.tar\.gz$/,
    },
  },
  {
    name: 'kingfisher',
    bin: 'kingfisher',
    repo: 'mongodb/kingfisher',
    envVar: 'KINGFISHER_VERSION',
    license: 'Apache-2.0',
    format: 'tar.gz',
    patterns: {
      amd64: /^kingfisher-linux-x64\.tgz$/,
      arm64: /^kingfisher-linux-arm64\.tgz$/,
    },
  },
  {
    name: 'trivy',
    bin: 'trivy',
    repo: 'aquasecurity/trivy',
    envVar: 'TRIVY_VERSION',
    license: 'Apache-2.0',
    format: 'tar.gz',
    patterns: {
      amd64: /^trivy_[^/]+_Linux-64bit\.tar\.gz$/,
      arm64: /^trivy_[^/]+_Linux-ARM64\.tar\.gz$/,
    },
  },
  {
    name: 'syft',
    bin: 'syft',
    repo: 'anchore/syft',
    envVar: 'SYFT_VERSION',
    license: 'Apache-2.0',
    format: 'tar.gz',
    patterns: {
      amd64: /^syft_[^/]+_linux_amd64\.tar\.gz$/,
      arm64: /^syft_[^/]+_linux_arm64\.tar\.gz$/,
    },
  },
  {
    name: 'osv-scanner',
    bin: 'osv-scanner',
    repo: 'google/osv-scanner',
    envVar: 'OSV_SCANNER_VERSION',
    license: 'Apache-2.0',
    format: 'raw',
    patterns: {
      amd64: /^osv-scanner_linux_amd64$/,
      arm64: /^osv-scanner_linux_arm64$/,
    },
  },
  {
    name: 'zizmor',
    bin: 'zizmor',
    repo: 'zizmorcore/zizmor',
    envVar: 'ZIZMOR_VERSION',
    license: 'MIT',
    format: 'tar.gz',
    patterns: {
      amd64: /^zizmor-x86_64-unknown-linux-gnu\.tar\.gz$/,
      arm64: /^zizmor-aarch64-unknown-linux-gnu\.tar\.gz$/,
    },
  },
  {
    name: 'actionlint',
    bin: 'actionlint',
    repo: 'rhysd/actionlint',
    envVar: 'ACTIONLINT_VERSION',
    license: 'MIT',
    format: 'tar.gz',
    patterns: {
      amd64: /^actionlint_[^/]+_linux_amd64\.tar\.gz$/,
      arm64: /^actionlint_[^/]+_linux_arm64\.tar\.gz$/,
    },
  },
  {
    name: 'nuclei',
    bin: 'nuclei',
    repo: 'projectdiscovery/nuclei',
    envVar: 'NUCLEI_VERSION',
    license: 'MIT',
    format: 'zip',
    patterns: {
      amd64: /^nuclei_[^/]+_linux_amd64\.zip$/,
      arm64: /^nuclei_[^/]+_linux_arm64\.zip$/,
    },
  },
];

const ALLOWED_DOWNLOAD_HOSTS = new Set([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]);

const ALLOWED_API_HOSTS = new Set(['api.github.com', ...ALLOWED_DOWNLOAD_HOSTS]);
const MAX_REDIRECTS = 5;
const UPLOAD_GRACE_MS = 24 * 60 * 60 * 1000;

function assertSafeApiOrReleaseUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:' || !ALLOWED_API_HOSTS.has(parsed.hostname)) {
    throw new Error(`Refusing URL outside GitHub API/release hosts: ${rawUrl}`);
  }
  return parsed.toString();
}

export function normalizeArch(raw) {
  const value = String(raw || '').toLowerCase();
  if (value === 'amd64' || value === 'x64' || value === 'x86_64') return 'amd64';
  if (value === 'arm64' || value === 'aarch64') return 'arm64';
  throw new Error(`Unsupported target architecture: ${raw}`);
}

export function resolveToolVersion(tool, env = process.env) {
  const raw = (env[tool.envVar] ?? 'latest').trim();
  if (raw === '' || raw.toLowerCase() === 'latest') return 'latest';
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(raw)) {
    throw new Error(`Invalid version override for ${tool.name}: ${raw}`);
  }
  return raw;
}

export function buildReleaseApiUrl(repo, version) {
  if (version === 'latest') {
    return `https://api.github.com/repos/${repo}/releases/latest`;
  }
  return `https://api.github.com/repos/${repo}/releases/tags/${encodeURIComponent(version)}`;
}

export function assertSafeReleaseUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:' || !ALLOWED_DOWNLOAD_HOSTS.has(parsed.hostname)) {
    throw new Error(`Refusing download URL outside GitHub release hosts: ${rawUrl}`);
  }
  return parsed.toString();
}

export function selectReleaseAsset(tool, assets, arch) {
  const pattern = tool.patterns[arch];
  if (!pattern) throw new Error(`No asset pattern for ${tool.name} on ${arch}`);
  const matches = (assets ?? []).filter(
    (asset) => typeof asset?.name === 'string' && pattern.test(asset.name)
  );
  if (matches.length !== 1) {
    const names = (assets ?? []).map((a) => a?.name).filter(Boolean);
    throw new Error(
      `Expected exactly 1 release asset for ${tool.name} (${arch}), found ${matches.length}. Available: ${names.slice(0, 12).join(', ')}`
    );
  }
  const chosen = matches[0];
  assertSafeReleaseUrl(chosen.browser_download_url);
  return chosen;
}

export function parseApiDigest(digest) {
  if (typeof digest !== 'string') return null;
  const match = /^sha256:([0-9a-f]{64})$/i.exec(digest.trim());
  return match ? match[1].toLowerCase() : null;
}

export function parseChecksumFile(text, assetName) {
  for (const line of String(text).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = /^([0-9a-f]{64})\s+\*?(.+)$/i.exec(trimmed);
    if (!match) continue;
    const candidate = match[2].trim().replace(/^\.\//, '');
    if (candidate === assetName || candidate.endsWith('/' + assetName)) {
      return match[1].toLowerCase();
    }
  }
  return null;
}

export function verifyBufferSha256(buffer, expectedHex, label) {
  const actual = createHash('sha256').update(buffer).digest('hex');
  if (actual !== expectedHex.toLowerCase()) {
    throw new Error(
      `SHA-256 mismatch for ${label}: expected ${expectedHex.toLowerCase()}, got ${actual}`
    );
  }
  return actual;
}

function readGithubToken(env = process.env) {
  const secretPath = env.GITHUB_TOKEN_FILE || '/run/secrets/github_token';
  try {
    if (existsSync(secretPath)) {
      const token = readFileSync(secretPath, 'utf8').trim();
      if (token) return token;
    }
  } catch {
    // Secret file is optional in local builds.
  }
  const fromEnv = (env.GITHUB_TOKEN || '').trim();
  return fromEnv || null;
}

export async function fetchWithRetry(url, init = {}, attempts = 3, fetchImpl = fetch) {
  let lastError;
  let currentInit = init;
  const isApiRequest = new URL(url).hostname === 'api.github.com';
  const validateUrl = isApiRequest ? assertSafeApiOrReleaseUrl : assertSafeReleaseUrl;
  validateUrl(url);

  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      let currentUrl = url;
      let requestInit = currentInit;
      let response;
      for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
        response = await fetchImpl(currentUrl, {
          ...requestInit,
          redirect: 'manual',
          signal: globalThis.AbortSignal.timeout(120_000),
        });
        if (response.status >= 300 && response.status < 400) {
          const location = response.headers?.get?.('location');
          if (!location) {
            throw new Error(
              `Redirect (${response.status}) missing Location header for ${currentUrl}`
            );
          }
          if (hop === MAX_REDIRECTS) {
            throw new Error(`Too many redirects while fetching ${url}`);
          }
          const nextUrl = validateUrl(new URL(location, currentUrl).toString());
          const prevHost = new URL(currentUrl).hostname;
          const nextHost = new URL(nextUrl).hostname;
          if (
            prevHost !== nextHost &&
            requestInit.headers &&
            typeof requestInit.headers === 'object'
          ) {
            const strippedHeaders = Object.fromEntries(
              Object.entries(requestInit.headers).filter(
                ([key]) => key.toLowerCase() !== 'authorization'
              )
            );
            requestInit = { ...requestInit, headers: strippedHeaders };
          }
          currentUrl = nextUrl;
          continue;
        }
        break;
      }
      if (response.ok) return response;
      const detail = await response.text().catch(() => '');
      // Some public upstream GitHub orgs (e.g. aquasecurity) enforce an org IP allowlist
      // on authenticated requests carrying another repo's GITHUB_TOKEN while permitting
      // anonymous reads of public releases. Drop Authorization once and retry immediately.
      const headers =
        currentInit.headers && typeof currentInit.headers === 'object' ? currentInit.headers : null;
      const hasAuth =
        headers !== null &&
        Object.keys(headers).some(
          (key) => key.toLowerCase() === 'authorization' && Boolean(headers[key])
        );
      if (response.status === 403 && hasAuth && /ip allow list|saml/i.test(detail)) {
        const strippedHeaders = Object.fromEntries(
          Object.entries(headers).filter(([key]) => key.toLowerCase() !== 'authorization')
        );
        currentInit = { ...currentInit, headers: strippedHeaders };
        continue;
      }
      const retryable = response.status === 429 || response.status >= 500;
      lastError = new Error(`HTTP ${response.status} for ${url}: ${detail.slice(0, 200)}`);
      if (!retryable || attempt === attempts) {
        if (!retryable) lastError.nonRetryable = true;
        throw lastError;
      }
    } catch (error) {
      lastError = error;
      // Never retry explicit URL/redirect policy refusals or non-retryable HTTP 4xx errors.
      if (
        attempt === attempts ||
        (error instanceof Error &&
          (/^Refusing /.test(error.message) || error.nonRetryable === true))
      ) {
        throw error;
      }
    }
    await new Promise((r) => globalThis.setTimeout(r, 1000 * attempt));
  }
  throw lastError;
}

function findBinaryRecursive(dir, targetName, depth = 0) {
  if (depth > 4) return null;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isFile() && entry.name === targetName) return full;
    if (entry.isDirectory()) {
      const nested = findBinaryRecursive(full, targetName, depth + 1);
      if (nested) return nested;
    }
  }
  return null;
}

async function resolveExpectedSha256(asset, releaseAssets, downloadHeaders) {
  const direct = parseApiDigest(asset.digest);
  if (direct) return direct;

  const checksumAsset = (releaseAssets ?? []).find(
    (entry) =>
      typeof entry?.name === 'string' &&
      /(?:checksums?\.txt|sha256sums(?:\.txt)?)$/i.test(entry.name)
  );
  if (!checksumAsset) {
    throw new Error(`Release asset ${asset.name} has no API digest and no checksums file.`);
  }
  const checksumUrl = assertSafeReleaseUrl(checksumAsset.browser_download_url);
  const checksumResp = await fetchWithRetry(checksumUrl, { headers: downloadHeaders });
  const checksumBuf = Buffer.from(await checksumResp.arrayBuffer());
  const checksumAssetDigest = parseApiDigest(checksumAsset.digest);
  if (checksumAssetDigest) {
    verifyBufferSha256(checksumBuf, checksumAssetDigest, checksumAsset.name);
  }
  const parsed = parseChecksumFile(checksumBuf.toString('utf8'), asset.name);
  if (!parsed) {
    throw new Error(`Checksum entry for ${asset.name} not found in ${checksumAsset.name}.`);
  }
  return parsed;
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

async function fetchWebReleaseMetadata(repo, requestedVersion, downloadHeaders, fetchImpl = fetch) {
  let tag = requestedVersion;
  if (tag === 'latest') {
    const latestUrl = assertSafeReleaseUrl(`https://github.com/${repo}/releases/latest`);
    const resp = await fetchImpl(latestUrl, {
      headers: downloadHeaders,
      redirect: 'manual',
      signal: globalThis.AbortSignal.timeout(120_000),
    });
    const location = resp.headers?.get?.('location');
    if (resp.status < 300 || resp.status >= 400 || !location) {
      throw new Error(`Unable to resolve latest release redirect for ${repo}: HTTP ${resp.status}`);
    }
    const targetUrl = assertSafeReleaseUrl(new URL(location, latestUrl).toString());
    const parsedTarget = new URL(targetUrl);
    const tagMatch = new RegExp(`^/${escapeRegExp(repo)}/releases/tag/([^/?#]+)$`, 'i').exec(
      parsedTarget.pathname
    );
    if (!tagMatch?.[1]) {
      throw new Error(`Unexpected release redirect path for ${repo}: ${targetUrl}`);
    }
    tag = decodeURIComponent(tagMatch[1]);
  }

  const expandedUrl = assertSafeReleaseUrl(
    `https://github.com/${repo}/releases/expanded_assets/${encodeURIComponent(tag)}`
  );
  const expandedResp = await fetchWithRetry(
    expandedUrl,
    { headers: downloadHeaders },
    3,
    fetchImpl
  );
  const html = await expandedResp.text();
  const escapedRepo = escapeRegExp(repo);
  const escapedTag = escapeRegExp(tag);
  const escapedEncodedTag = escapeRegExp(encodeURIComponent(tag));
  const tagPattern =
    escapedTag === escapedEncodedTag ? escapedTag : `(?:${escapedTag}|${escapedEncodedTag})`;
  const hrefRe = new RegExp(
    `href=["']/${escapedRepo}/releases/download/${tagPattern}/([^"'/?#]+)["']`,
    'gi'
  );
  const seen = new Set();
  const assets = [];
  for (const match of html.matchAll(hrefRe)) {
    const rawName = match[1];
    if (!rawName) continue;
    const name = decodeURIComponent(rawName);
    if (seen.has(name) || name.includes('/')) continue;
    seen.add(name);
    assets.push({
      name,
      browser_download_url: assertSafeReleaseUrl(
        `https://github.com/${repo}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(name)}`
      ),
    });
  }
  if (assets.length === 0) {
    throw new Error(`No release assets parsed from ${expandedUrl}`);
  }
  return { tag_name: tag, assets };
}

export async function fetchReleaseMetadata(
  repo,
  requestedVersion,
  apiHeaders,
  downloadHeaders,
  fetchImpl = fetch
) {
  const apiUrl = buildReleaseApiUrl(repo, requestedVersion);
  try {
    const releaseResp = await fetchWithRetry(apiUrl, { headers: apiHeaders }, 3, fetchImpl);
    return await releaseResp.json();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (!/^HTTP (?:403|429) for https:\/\/api\.github\.com\//.test(message)) {
      throw error;
    }
    return await fetchWebReleaseMetadata(repo, requestedVersion, downloadHeaders, fetchImpl);
  }
}

function uploadedAssets(release) {
  return (release.assets ?? []).filter(
    (asset) => asset?.state === undefined || asset.state === 'uploaded'
  );
}

function hasEveryArchitecture(tool, release) {
  const uploaded = uploadedAssets(release);
  return Object.values(tool.patterns).every((pattern) =>
    uploaded.some((asset) => pattern.test(asset.name))
  );
}

// Some projects publish a release before they upload its files. Such a release is not usable yet:
// it has no files at all, or it is new and lacks a file for one of the architectures. An older
// release that has files, but not under the expected names, is a change that needs a maintainer.
function isStillPublishing(tool, release, now) {
  if (uploadedAssets(release).length === 0) return true;
  const isNew = now - Date.parse(release.published_at) < UPLOAD_GRACE_MS;
  return isNew && !hasEveryArchitecture(tool, release);
}

function parseStableVersion(tag) {
  const match = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(String(tag));
  return match ? match.slice(1).map(Number) : null;
}

function compareVersions(a, b) {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

function newestEarlierRelease(tool, releases, latestTag) {
  const latest = parseStableVersion(latestTag);
  if (!latest || !Array.isArray(releases)) return null;
  const earlier = releases
    .filter((release) => !release.draft && !release.prerelease)
    .filter((release) => hasEveryArchitecture(tool, release))
    .map((release) => ({ release, version: parseStableVersion(release.tag_name) }))
    .filter(({ version }) => version && compareVersions(version, latest) < 0)
    .sort((a, b) => compareVersions(b.version, a.version));
  return earlier[0]?.release ?? null;
}

// Only `latest` may resolve to an earlier release. A requested version is installed or fails, so
// the images are published with exactly the versions that the compatibility check tested.
export async function fetchToolRelease(
  tool,
  requestedVersion,
  apiHeaders,
  downloadHeaders,
  fetchImpl = fetch,
  now = Date.now()
) {
  const release = await fetchReleaseMetadata(
    tool.repo,
    requestedVersion,
    apiHeaders,
    downloadHeaders,
    fetchImpl
  );
  if (requestedVersion !== 'latest' || !isStillPublishing(tool, release, now)) return release;

  const listUrl = `https://api.github.com/repos/${tool.repo}/releases?per_page=30`;
  const listResp = await fetchWithRetry(listUrl, { headers: apiHeaders }, 3, fetchImpl);
  const earlier = newestEarlierRelease(tool, await listResp.json(), release.tag_name);
  if (!earlier) {
    throw new Error(
      `${tool.name} ${release.tag_name} has no usable files yet, and neither does an earlier release.`
    );
  }
  console.warn(
    `${tool.name} ${release.tag_name} has no usable files yet, using ${earlier.tag_name} instead.`
  );
  return earlier;
}

export async function installAllScannerTools({ arch, outDir, env = process.env }) {
  const normalizedArch = normalizeArch(arch);
  const targetDir = resolve(outDir);
  mkdirSync(targetDir, { recursive: true });

  const token = readGithubToken(env);
  const apiHeaders = {
    accept: 'application/vnd.github+json',
    'user-agent': 'panoptes-scanner-installer',
    'x-github-api-version': '2022-11-28',
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  };
  const downloadHeaders = {
    'user-agent': 'panoptes-scanner-installer',
  };

  const manifest = {
    schema_version: 1,
    arch: normalizedArch,
    generated_at: new Date().toISOString(),
    tools: {},
  };

  const workDir = mkdtempSync(join(tmpdir(), 'panoptes-engines-'));
  try {
    const installed = await Promise.all(
      SCANNER_TOOLS.map(async (tool) => {
        const requestedVersion = resolveToolVersion(tool, env);
        const release = await fetchToolRelease(tool, requestedVersion, apiHeaders, downloadHeaders);
        const tag = String(release.tag_name ?? '');
        if (!tag) throw new Error(`Missing tag_name in release metadata for ${tool.repo}`);

        const asset = selectReleaseAsset(tool, release.assets, normalizedArch);
        const expectedSha256 = await resolveExpectedSha256(asset, release.assets, downloadHeaders);

        const downloadUrl = assertSafeReleaseUrl(asset.browser_download_url);
        const binResp = await fetchWithRetry(downloadUrl, { headers: downloadHeaders });
        const buffer = Buffer.from(await binResp.arrayBuffer());
        const verifiedSha256 = verifyBufferSha256(
          buffer,
          expectedSha256,
          `${tool.name} (${asset.name})`
        );

        const destBin = join(targetDir, tool.bin);
        if (tool.format === 'raw') {
          writeFileSync(destBin, buffer, { mode: 0o755 });
        } else {
          const archivePath = join(workDir, `${tool.name}-${asset.name}`);
          const extractDir = join(workDir, `${tool.name}-extract`);
          mkdirSync(extractDir, { recursive: true });
          writeFileSync(archivePath, buffer);
          if (tool.format === 'tar.gz') {
            execFileSync('tar', ['--no-same-owner', '-xzf', archivePath, '-C', extractDir], {
              stdio: 'pipe',
            });
          } else if (tool.format === 'zip') {
            execFileSync('unzip', ['-q', '-o', archivePath, '-d', extractDir], {
              stdio: 'pipe',
            });
          } else {
            throw new Error(`Unsupported archive format for ${tool.name}: ${tool.format}`);
          }
          const extractedBin = findBinaryRecursive(extractDir, tool.bin);
          if (!extractedBin) {
            throw new Error(`Could not locate binary ${tool.bin} inside ${asset.name}`);
          }
          copyFileSync(extractedBin, destBin);
          rmSync(extractDir, { recursive: true, force: true });
          rmSync(archivePath, { force: true });
        }
        chmodSync(destBin, 0o755);

        console.log(
          `Installed ${tool.name} ${tag} (${normalizedArch}) sha256:${verifiedSha256.slice(0, 12)}...`
        );
        return [
          tool.name,
          {
            repo: tool.repo,
            tag,
            asset: asset.name,
            url: downloadUrl,
            sha256: verifiedSha256,
            license: tool.license,
          },
        ];
      })
    );

    for (const [name, entry] of installed) {
      manifest.tools[name] = entry;
    }

    writeFileSync(join(targetDir, 'versions.json'), JSON.stringify(manifest, null, 2) + '\n', {
      mode: 0o644,
    });
    return manifest;
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

function parseCliArgs(argv) {
  let arch = process.arch === 'arm64' ? 'arm64' : 'amd64';
  let outDir = '/engines';
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') return { help: true };
    if (arg === '--arch' && argv[i + 1]) {
      arch = argv[++i];
    } else if (arg === '--out' && argv[i + 1]) {
      outDir = argv[++i];
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return { help: false, arch, outDir };
}

if (isMainModule()) {
  const args = parseCliArgs(process.argv.slice(2));
  if (args.help) {
    console.log('Usage: node scripts/install-scanner-tools.mjs --arch <amd64|arm64> --out <dir>');
  } else {
    void installAllScannerTools({ arch: args.arch, outDir: args.outDir }).catch((error) => {
      console.error(error instanceof Error ? error.message : String(error));
      process.exitCode = 1;
    });
  }
}
