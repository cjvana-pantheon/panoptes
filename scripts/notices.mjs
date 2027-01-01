// Carry the installed runtime licenses with the files we ship. Build tools
// that emit client code/styles get their notices too. No network or registry.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const check = process.argv[2] === '--check';
if (process.argv.length !== (check ? 3 : 2))
  throw new Error('Usage: node scripts/notices.mjs [--check]');
const read = (directory, file) =>
  readFileSync(join(directory, file), 'utf8').replace(/\r\n/g, '\n').trim();
// These openai/codex release tags ship identical notices. Check both files
// against the tag before extending this list, including on a rollback.
const reviewed = new Set(['0.162.0', '0.175.0', '0.177.1', '0.178.0', '0.179.0', '0.180.0']);
const codex = '@openai/codex';
const platform = process.platform + '-' + process.arch;
const nativeName = codex + '-' + platform;
const release = JSON.parse(read(join(root, 'apps/api'), 'package.json')).dependencies[codex];
function pinnedFile(subdir, file, digest) {
  const contents = readFileSync(join(root, 'third-party', subdir, file), 'utf8').replace(
    /\r\n/g,
    '\n'
  );
  if (createHash('sha256').update(contents).digest('hex') !== digest)
    throw new Error(
      'Review third-party/' + subdir + '/' + file + ' against the approved releases.'
    );
  return contents.trim();
}
const workspaces = JSON.parse(
  execFileSync('pnpm', ['-r', 'list', '--prod', '--depth', 'Infinity', '--json'], {
    encoding: 'utf8',
    cwd: root,
    timeout: 15_000,
    killSignal: 'SIGKILL',
    maxBuffer: 16 * 1024 * 1024,
  })
);
function noticeFiles(dir) {
  return readdirSync(dir, { withFileTypes: true })
    .filter(
      (file) =>
        file.isFile() &&
        /^(?:(?:un)?licen[cs]e|notice|copying|ofl)(?:\.(?:md|txt))?$/i.test(file.name)
    )
    .map((file) => file.name)
    .sort();
}

// Both packages use the same npm name. Validate their distinct dependency
// keys and installed manifests before combining the notices into one entry.
function verifyCodex(item, version) {
  const key = codex + '@' + version;
  if (item?.from !== codex || item.version !== version)
    throw new Error(
      'Expected ' + key + ' in the API dependency tree. Install with optional dependencies.'
    );
  const pkg = JSON.parse(read(item.path, 'package.json'));
  if (pkg.name !== codex || pkg.version !== version)
    throw new Error('Expected ' + key + ' in the installed package manifest.');
  if (!reviewed.has(release) || pkg.license !== 'Apache-2.0' || noticeFiles(item.path).length)
    throw new Error('Review NOTICE and LICENSE for ' + key + '. See docs/runners.md.');
}
const cli = workspaces.find((pkg) => pkg.name === '@panoptes/api')?.dependencies?.[codex];
verifyCodex(cli, release);
const native = cli.dependencies?.[nativeName] ?? cli.optionalDependencies?.[nativeName];
verifyCodex(native, release + '-' + platform);
const sections = new Map();
sections.set(
  codex + '@' + release,
  [
    codex + '@' + release + ' (Apache-2.0)',
    pinnedFile(
      'codex',
      'NOTICE',
      '9d71575ecfd9a843fc1677b0efb08053c6ba9fd686a0de1a6f5382fd3c220915'
    ),
    pinnedFile(
      'codex',
      'LICENSE',
      'd17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc'
    ),
  ].join('\n\n')
);
// Optional scanner container binaries, pinned by release SHA-256 in Dockerfile.
sections.set(
  'pnpm@12.3.4',
  [
    'pnpm@12.3.4 (MIT, standalone scanner build tool)',
    pinnedFile(
      'scanner',
      'pnpm-LICENSE',
      '4b8e2a57502758b2d034ece9cabf19dd098c5609003ed8dbdafd085274f25bd9'
    ),
  ].join('\n\n')
);
sections.set(
  'bubblewrap@0.8.0',
  [
    'bubblewrap@0.8.0 (LGPL-2.1, unmodified standalone executable)',
    pinnedFile(
      'scanner',
      'bubblewrap-NOTICE',
      '19da1dcd87686056e3313efac36817efce5ac097edc7c57d8e45fab23f14bfae'
    ),
    pinnedFile(
      'scanner',
      'bubblewrap-COPYING',
      'b7993225104d90ddd8024fd838faf300bea5e83d91203eab98e29512acebd69c'
    ),
    pinnedFile(
      'scanner',
      'bubblewrap-LICENSE',
      '20c17d8b8c48a600800dfd14f95d5cb9ff47066a9641ddeab48dc54aec96e331'
    ),
  ].join('\n\n')
);
sections.set(
  'opengrep@2.2.0',
  [
    'opengrep@2.2.0 (LGPL-2.1)',
    pinnedFile(
      'scanner',
      'opengrep-LICENSE',
      '20c17d8b8c48a600800dfd14f95d5cb9ff47066a9641ddeab48dc54aec96e331'
    ),
  ].join('\n\n')
);
sections.set(
  'gitleaks@8.30.1',
  [
    'gitleaks@8.30.1 (MIT)',
    pinnedFile(
      'scanner',
      'gitleaks-LICENSE',
      'e3884b252b3bfc045e55be43a34d1e80da070bc6f804ac95bf4660e97d62ebc6'
    ),
  ].join('\n\n')
);
sections.set(
  'kingfisher@2.23.0',
  [
    'kingfisher@2.23.0 (Apache-2.0)',
    pinnedFile(
      'scanner',
      'kingfisher-NOTICE',
      '3ed6dd0cc608a82599b27477e09b28efd9a00667a142d0fd1d63a66ad91ddde7'
    ),
    pinnedFile(
      'scanner',
      'kingfisher-LICENSE',
      '43070e2d4e532684de521b885f385d0841030efa2b1a20bafb76133a5e1379c1'
    ),
  ].join('\n\n')
);
sections.set(
  'trivy@0.77.0',
  [
    'trivy@0.77.0 (Apache-2.0)',
    pinnedFile(
      'scanner',
      'trivy-NOTICE',
      'aed9bc6dab87c6f6567d20bf0f5c0433a8ccd3ad7873322cf79b9244eb720a1f'
    ),
    pinnedFile(
      'scanner',
      'trivy-LICENSE',
      'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4'
    ),
  ].join('\n\n')
);
sections.set(
  'syft@1.58.0',
  [
    'syft@1.58.0 (Apache-2.0)',
    pinnedFile(
      'scanner',
      'syft-LICENSE',
      'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4'
    ),
  ].join('\n\n')
);
sections.set(
  'osv-scanner@2.8.0',
  [
    'osv-scanner@2.8.0 (Apache-2.0)',
    pinnedFile(
      'scanner',
      'osv-scanner-LICENSE',
      'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30'
    ),
  ].join('\n\n')
);
sections.set(
  'zizmor@1.33.1',
  [
    'zizmor@1.33.1 (MIT)',
    pinnedFile(
      'scanner',
      'zizmor-LICENSE',
      'a6fd1bd18da7cec8284639d5b0d351b90934317be1b9f9ea94a077621c6f35af'
    ),
  ].join('\n\n')
);
sections.set(
  'actionlint@1.7.12',
  [
    'actionlint@1.7.12 (MIT)',
    pinnedFile(
      'scanner',
      'actionlint-LICENSE',
      '03a26b06d224380a02bf100e05fff3b2dfc71b14d4e2fa685ec9963a87563c22'
    ),
  ].join('\n\n')
);
sections.set(
  'nuclei@3.11.1',
  [
    'nuclei@3.11.1 (MIT)',
    pinnedFile(
      'scanner',
      'nuclei-LICENSE',
      '5fa6644d2dd1987a79c06f4af210d2cf8cfc4ee799999029d0f9980c9cf95a2c'
    ),
  ].join('\n\n')
);

// Vendored Cloudflare security-audit-skill prompts and scripts (MIT).
const auditSkillCommit = 'ff8913ca900023b4b50b7d0db54fb9c321d7d29f';
const auditSkillLicenseDigest = 'e598e694aa506650c7192d5ea3be0e50aca0d356ea00551c53429f0b01eb6391';
const auditSkillDir = join(root, 'vendor/cloudflare-security-audit-skill');
const auditSkillManifest = JSON.parse(read(auditSkillDir, 'manifest.json'));
const auditSkillLicense = readFileSync(join(auditSkillDir, 'LICENSE'), 'utf8').replace(
  /\r\n/g,
  '\n'
);
if (
  auditSkillManifest.commit !== auditSkillCommit ||
  auditSkillManifest.license !== 'MIT' ||
  auditSkillManifest.files?.LICENSE?.sha256 !== auditSkillLicenseDigest ||
  createHash('sha256').update(auditSkillLicense).digest('hex') !== auditSkillLicenseDigest
)
  throw new Error(
    'Review vendor/cloudflare-security-audit-skill/LICENSE and manifest.json against the pinned commit.'
  );
sections.set(
  'cloudflare/security-audit-skill@' + auditSkillCommit.slice(0, 7),
  [
    'cloudflare/security-audit-skill@' + auditSkillCommit.slice(0, 7) + ' (MIT)',
    'Source: https://github.com/cloudflare/security-audit-skill (' + auditSkillCommit + ')',
    auditSkillLicense.trim(),
  ].join('\n\n')
);

function include(dir) {
  if (dir === cli.path || dir === native.path) return;
  const { name, version, license } = JSON.parse(read(dir, 'package.json'));
  const key = name + '@' + version;
  if (sections.has(key)) return;
  const files = noticeFiles(dir);
  if (!files.length) throw new Error('Review the missing license file for ' + key);
  const content = files.map((file) => read(dir, file)).join('\n\n');
  if (!content) throw new Error('Empty license file for ' + key);
  sections.set(key, [key + ' (' + license + ')', content].join('\n\n'));
}
const seen = new Set();
function visit(dependencies) {
  for (const [name, item] of Object.entries(dependencies ?? {})) {
    // The lock lists Codex builds for every OS. Only the current architecture is installed.
    if (item.from === codex && name.startsWith(codex + '-') && name !== nativeName) continue;
    if (seen.has(item.path)) continue;
    seen.add(item.path);
    if (!item.version.startsWith('link:')) include(item.path);
    visit(item.dependencies);
    visit(item.optionalDependencies);
  }
}
for (const pkg of workspaces) {
  visit(pkg.dependencies);
  visit(pkg.optionalDependencies);
}
for (const tool of ['tailwindcss', 'vite']) include(join(root, 'apps/site/node_modules', tool));
if (!workspaces.some((pkg) => pkg.name === '@panoptes/site'))
  throw new Error('Run from the installed workspace.');
const text =
  [
    'Panoptes\n\n' + read(root, 'LICENSE'),
    'Third-party software\n\nThe following packages retain their respective licenses and notices.',
    ...Array.from(sections.keys())
      .sort()
      .map((key) => sections.get(key)),
  ].join('\n\n' + '-'.repeat(72) + '\n\n') + '\n';
if (!check) writeFileSync(join(root, 'apps/site/dist/NOTICE.txt'), text);
console.log(
  (check ? 'Verified' : 'Included') + ' notices for ' + sections.size + ' third-party packages.'
);
