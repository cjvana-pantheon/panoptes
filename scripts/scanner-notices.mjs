// Relabel the hash-verified license sections with the exact resolved scanner binary identities.
// Ordinary desk/development notices stay deterministic and never resolve scanner releases.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SCANNER_NOTICE_PROVENANCE } from './scanner-notices-data.mjs';
import { isCommand } from './entrypoint.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

function reviewRequired(engine, tag) {
  return new Error(
    `Unreviewed scanner release ${engine} ${JSON.stringify(tag)}. Review the exact upstream LICENSE and NOTICE for this tag, update scripts/scanner-notices-data.mjs and third-party/scanner hash pins, then rebuild.`
  );
}

export function renderScannerNotices(input, manifest, directory = root) {
  if (
    manifest === null ||
    typeof manifest !== 'object' ||
    Array.isArray(manifest) ||
    manifest.tools === null ||
    typeof manifest.tools !== 'object' ||
    Array.isArray(manifest.tools)
  )
    throw new Error('The scanner version manifest must contain its resolved tools map.');
  const expected = new Set(SCANNER_NOTICE_PROVENANCE.map((engine) => engine.name));
  for (const name of Object.keys(manifest.tools)) {
    if (!expected.has(name)) throw reviewRequired(name, manifest.tools[name]?.tag);
  }
  let output = input;
  for (const engine of SCANNER_NOTICE_PROVENANCE) {
    const resolved = manifest.tools[engine.name];
    if (
      resolved === null ||
      typeof resolved !== 'object' ||
      Array.isArray(resolved) ||
      typeof resolved.tag !== 'string'
    )
      throw new Error(
        `Missing resolved tag for scanner engine ${engine.name}; rebuild the complete scanner version manifest.`
      );
    if (!engine.reviewedTags.includes(resolved.tag))
      throw reviewRequired(engine.name, resolved.tag);
    if (
      resolved.repo !== engine.repo ||
      resolved.license !== engine.license ||
      typeof resolved.sha256 !== 'string' ||
      !/^[0-9a-f]{64}$/.test(resolved.sha256)
    )
      throw new Error(
        `Invalid resolved release identity or digest for scanner engine ${engine.name}.`
      );
    const texts = engine.files.map((file) => {
      const text = readFileSync(join(directory, 'third-party/scanner', file.name), 'utf8').replace(
        /\r\n/g,
        '\n'
      );
      if (createHash('sha256').update(text).digest('hex') !== file.sha256)
        throw new Error(`Review third-party/scanner/${file.name} against the approved releases.`);
      return text.trim();
    });
    const baseline = `${engine.name}@${engine.baselineVersion} (${engine.license})`;
    const block = [baseline, ...texts].join('\n\n');
    if (output.indexOf(block) < 0 || output.indexOf(block) !== output.lastIndexOf(block))
      throw new Error(
        `The base NOTICE must contain exactly one verified ${engine.name} license section; run node scripts/notices.mjs first.`
      );
    const label = `${engine.name}@${resolved.tag.replace(/^v/, '')} (${engine.license})`;
    const provenance = [
      `Reviewed release: https://github.com/${engine.repo}/releases/tag/${resolved.tag}`,
      `Release asset SHA-256: ${resolved.sha256}`,
    ].join('\n');
    output = output.replace(block, () => [label, provenance, ...texts].join('\n\n'));
  }
  return output;
}

function main(args) {
  const usage =
    'Usage: node scripts/scanner-notices.mjs --manifest <versions.json> --input <NOTICE.txt> --output <scanner-NOTICE.txt>';
  const options = new Map();
  if (args.length !== 6) throw new Error(usage);
  for (let index = 0; index < args.length; index += 2) {
    const key = args[index];
    if (
      !['--manifest', '--input', '--output'].includes(key) ||
      options.has(key) ||
      !args[index + 1]
    )
      throw new Error(usage);
    options.set(key, args[index + 1]);
  }
  const manifest = JSON.parse(readFileSync(options.get('--manifest'), 'utf8'));
  const input = readFileSync(options.get('--input'), 'utf8');
  // Complete all identity, license and input validation before replacing an existing artifact.
  const output = renderScannerNotices(input, manifest);
  writeFileSync(options.get('--output'), output, { mode: 0o644 });
  console.log(
    `Generated scanner notices for ${SCANNER_NOTICE_PROVENANCE.length} reviewed release tags.`
  );
}

if (isCommand(import.meta)) main(process.argv.slice(2));
