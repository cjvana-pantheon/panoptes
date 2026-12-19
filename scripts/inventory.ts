/** Build a local production inventory per workspace and exercise the real intake parser. */
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { reportInput, inspectDocument } from '../packages/capabilities/src/intake-document.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const manifests = z.array(z.object({ name: z.string(), path: z.string() })).parse(
  JSON.parse(
    execFileSync('pnpm', ['-r', 'list', '--depth', '-1', '--json'], {
      cwd: root,
      encoding: 'utf8',
    })
  )
);
const folders = new Map(
  manifests.map((pkg) => [pkg.name, relative(root, pkg.path).replaceAll('\\', '/') || '.'])
);
if (!folders.size || folders.size !== manifests.length) throw new Error('Check workspace names.');
const target = join(root, 'inventory');
mkdirSync(target, { recursive: true, mode: 0o700 });
const out = mkdtempSync(join(target, 'run-'));
execFileSync(
  'pnpm',
  [
    'sbom',
    '--sbom-format',
    'cyclonedx',
    '--prod',
    '--lockfile-only',
    '--split',
    '--out',
    join(out, '%s.cdx.json'),
  ],
  { cwd: root }
);
const bill = z.object({
  metadata: z.object({ component: z.object({ name: z.string(), group: z.string().optional() }) }),
  components: z.array(z.unknown()),
});
for (const file of readdirSync(out).sort()) {
  const report = readFileSync(join(out, file), 'utf8');
  const raw = bill.parse(JSON.parse(report));
  const { name, group } = raw.metadata.component;
  const key = group ? group + '/' + name : name;
  const workspace = folders.get(key);
  if (!workspace) throw new Error('Unexpected or duplicate inventory for ' + key);
  // These values are used only to validate the document shape. This command
  // never creates a receipt or attributes a build to a commit.
  const { summary } = inspectDocument(
    reportInput.parse({
      report,
      repository: 'local/preview',
      workspace,
      branch: 'local',
      commit_sha: '0'.repeat(40),
    })
  );
  if (
    summary.format !== 'cyclonedx' ||
    summary.skipped ||
    summary.count + summary.duplicates !== raw.components.length
  )
    throw new Error('Review inventory for ' + key);
  console.log(workspace + '  ' + summary.count + ' components  ' + relative(root, join(out, file)));
  folders.delete(key);
}
if (folders.size) throw new Error('Missing inventory for ' + Array.from(folders.keys()).join(', '));
