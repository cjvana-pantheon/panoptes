// Verifies or updates the vendored copy of cloudflare/security-audit-skill.
// Verification (--check) performs zero network calls and confirms every listed file matches its
// pinned SHA-256 digest and byte length, with no extra or missing files under the vendor tree.
// Updating (--update <clone-dir> --commit <40-hex>) copies only the reviewed allowlist from an
// already fetched local checkout and rewrites manifest.json for human review.
import { createHash } from 'node:crypto';
import {
  closeSync,
  constants,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isCommand } from './entrypoint.mjs';

export const REPOSITORY_URL = 'https://github.com/cloudflare/security-audit-skill';
export const VENDOR_DIR = fileURLToPath(
  new URL('../vendor/cloudflare-security-audit-skill', import.meta.url)
);
export const MANIFEST_NAME = 'manifest.json';

/** Exact upstream files vendored for unit-review and diff-review (MIT licensed). */
export const VENDORED_FILES = Object.freeze([
  'LICENSE',
  'skills/security-audit/AI-AND-LLM.md',
  'skills/security-audit/ATTACK-CLASSES.md',
  'skills/security-audit/CLIENT-SIDE.md',
  'skills/security-audit/CLOUD-AND-DEPLOYMENT.md',
  'skills/security-audit/DATA-ISOLATION-AND-LIFECYCLE.md',
  'skills/security-audit/DESKTOP-MOBILE-AND-LOCAL-IPC.md',
  'skills/security-audit/FRAMEWORK-DEFAULTS.md',
  'skills/security-audit/MEMORY-SAFETY-AND-BINARY.md',
  'skills/security-audit/PROTOCOLS-RPC-AND-MESSAGING.md',
  'skills/security-audit/RESOURCE-EXHAUSTION-AND-AVAILABILITY.md',
  'skills/security-audit/SUPPLY-CHAIN-AND-RELEASE.md',
  'skills/security-audit/WEB-PROTOCOL-AND-AUTH.md',
  'skills/security-audit/attack-classes.cjs',
  'skills/security-audit/diff-review/build-packet.cjs',
  'skills/security-audit/diff-review/gate.cjs',
  'skills/security-audit/diff-review/instructions.host.md',
  'skills/security-audit/diff-review/instructions.md',
  'skills/security-audit/diff-review/review-schema.json',
  'skills/security-audit/diff-review/verify.md',
  'skills/security-audit/framework-defaults.cjs',
  'skills/security-audit/org-context.cjs',
  'skills/security-audit/prompt-parts.md',
  'skills/security-audit/safe-git.cjs',
  'skills/security-audit/safe-open.cjs',
  'skills/security-audit/target-files.cjs',
  'skills/security-audit/unit-review/candidate-rules.md',
  'skills/security-audit/unit-review/instructions.md',
  'skills/security-audit/unit-review/merge-units.cjs',
  'skills/security-audit/unit-review/plan-units.cjs',
  'skills/security-audit/unit-review/verify.md',
]);

const COMMIT_RE = /^[0-9a-f]{40}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

function sha256Buffer(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function listFiles(rootDir, current = rootDir) {
  const found = [];
  for (const entry of readdirSync(current, { withFileTypes: true })) {
    const full = join(current, entry.name);
    if (entry.isSymbolicLink()) throw new Error('Unexpected symlink in vendor tree: ' + full);
    if (entry.isDirectory()) found.push(...listFiles(rootDir, full));
    else if (entry.isFile()) found.push(relative(rootDir, full).replaceAll('\\', '/'));
  }
  return found.sort();
}

function computeSkillVersion(vendorDir) {
  const skillDir = join(vendorDir, 'skills/security-audit');
  const require = createRequire(import.meta.url);
  const attackClassesPath = join(skillDir, 'attack-classes.cjs');
  delete require.cache[attackClassesPath];
  const attackClasses = require(attackClassesPath);
  return attackClasses.skillVersion(skillDir);
}

function readRegularFileSync(fullPath, rel, missingPrefix = null) {
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  let fd;
  try {
    fd = openSync(fullPath, flags);
    const info = fstatSync(fd);
    if (!info.isFile()) {
      throw new Error((missingPrefix ?? 'Expected regular file: ') + rel);
    }
    return readFileSync(fd);
  } catch (error) {
    if (error?.code === 'ENOENT' && missingPrefix !== null) {
      throw new Error(missingPrefix + rel, { cause: error });
    }
    if (error?.code === 'ELOOP') {
      throw new Error((missingPrefix ?? 'Expected regular file: ') + rel, { cause: error });
    }
    throw error;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

export function verifyVendoredSkill(vendorDir = VENDOR_DIR) {
  const manifestPath = join(vendorDir, MANIFEST_NAME);
  const manifest = JSON.parse(
    readRegularFileSync(manifestPath, manifestPath, 'Missing vendor manifest: ').toString('utf8')
  );
  if (manifest.repository !== REPOSITORY_URL)
    throw new Error('Unexpected repository in manifest: ' + String(manifest.repository));
  if (typeof manifest.commit !== 'string' || !COMMIT_RE.test(manifest.commit))
    throw new Error('Invalid commit SHA in manifest.');
  if (manifest.shortCommit !== manifest.commit.slice(0, 7))
    throw new Error('shortCommit does not match commit prefix in manifest.');
  if (manifest.license !== 'MIT') throw new Error('Expected MIT license in manifest.');
  if (typeof manifest.copyright !== 'string' || !manifest.copyright.includes('Cloudflare'))
    throw new Error('Missing Cloudflare copyright line in manifest.');
  if (!manifest.files || typeof manifest.files !== 'object' || Array.isArray(manifest.files))
    throw new Error('Invalid files map in manifest.');

  const listed = Object.keys(manifest.files).sort();
  const actual = listFiles(vendorDir).filter((file) => file !== MANIFEST_NAME);
  if (JSON.stringify(listed) !== JSON.stringify([...VENDORED_FILES].sort()))
    throw new Error('Manifest file list does not match reviewed allowlist.');
  if (JSON.stringify(actual) !== JSON.stringify(listed))
    throw new Error('Vendor directory files do not match manifest.');

  for (const rel of listed) {
    const entry = manifest.files[rel];
    if (
      !entry ||
      typeof entry.sha256 !== 'string' ||
      !SHA256_RE.test(entry.sha256) ||
      !Number.isSafeInteger(entry.bytes) ||
      entry.bytes <= 0
    )
      throw new Error('Invalid manifest entry for ' + rel);
    const full = join(vendorDir, rel);
    const bytes = readRegularFileSync(full, rel);
    if (bytes.length !== entry.bytes)
      throw new Error('Byte size mismatch for ' + rel + ': expected ' + entry.bytes);
    const digest = sha256Buffer(bytes);
    if (digest !== entry.sha256)
      throw new Error('SHA-256 mismatch for ' + rel + ': expected ' + entry.sha256);
  }

  const licenseText = readFileSync(join(vendorDir, 'LICENSE'), 'utf8');
  if (!licenseText.includes('MIT License') || !licenseText.includes(manifest.copyright))
    throw new Error('Vendored LICENSE does not match manifest license and copyright.');

  const version = computeSkillVersion(vendorDir);
  if (manifest.skillVersion !== version)
    throw new Error(
      'skillVersion mismatch: manifest has ' +
        String(manifest.skillVersion) +
        ', computed ' +
        version
    );

  return manifest;
}

export function updateVendoredSkill({ sourceDir, commit, vendorDir = VENDOR_DIR }) {
  if (!COMMIT_RE.test(commit)) throw new Error('Commit must be a 40-character lowercase hex SHA.');
  const root = resolve(sourceDir);
  const staged = new Map();
  for (const rel of [...VENDORED_FILES].sort()) {
    const src = join(root, rel);
    staged.set(rel, readRegularFileSync(src, rel, 'Missing expected upstream file: '));
  }
  rmSync(vendorDir, { recursive: true, force: true });
  mkdirSync(vendorDir, { recursive: true });
  const files = {};
  for (const [rel, bytes] of staged) {
    const dst = join(vendorDir, rel);
    mkdirSync(dirname(dst), { recursive: true });
    writeFileSync(dst, bytes);
    files[rel] = { sha256: sha256Buffer(bytes), bytes: bytes.length };
  }
  const licenseText = readFileSync(join(vendorDir, 'LICENSE'), 'utf8');
  const copyrightLine =
    licenseText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line.startsWith('Copyright')) ?? '';
  if (!copyrightLine) throw new Error('Could not find copyright line in upstream LICENSE.');
  const skillVersion = computeSkillVersion(vendorDir);
  const manifest = {
    repository: REPOSITORY_URL,
    commit,
    shortCommit: commit.slice(0, 7),
    license: 'MIT',
    copyright: copyrightLine,
    skillVersion,
    files,
  };
  writeFileSync(join(vendorDir, MANIFEST_NAME), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  return verifyVendoredSkill(vendorDir);
}

if (isCommand(import.meta)) {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === '--check') {
    const manifest = verifyVendoredSkill();
    console.log(
      'Verified cloudflare/security-audit-skill@' +
        manifest.shortCommit +
        ' (' +
        Object.keys(manifest.files).length +
        ' files, skillVersion ' +
        manifest.skillVersion +
        ').'
    );
  } else if (args.length === 4 && args[0] === '--update' && args[2] === '--commit') {
    const manifest = updateVendoredSkill({ sourceDir: args[1], commit: args[3] });
    console.log(
      'Updated cloudflare/security-audit-skill@' +
        manifest.shortCommit +
        ' (' +
        Object.keys(manifest.files).length +
        ' files, skillVersion ' +
        manifest.skillVersion +
        ').'
    );
  } else {
    console.error(
      'Usage: node scripts/vendor-audit-skill.mjs --check | --update <source-dir> --commit <40-hex>'
    );
    process.exitCode = 2;
  }
}
