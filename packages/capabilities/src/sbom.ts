// sbom.export: a software bill of materials for one branch of a watched repository, from its last
// inventory sync, as a CycloneDX JSON document (specification 1.7, the current version: the
// CycloneDX Go library's NewBOM, read 2026-12-11, sets specVersion 1.7, bomFormat "CycloneDX",
// version 1 and the 1.7 JSON schema). Each component carries its package URL where the ecosystem
// has a purl type (npm, cargo, pypi, github, docker) and its scope: required for what ships,
// excluded for development only, none where the lockfile does not say. An npm, crates.io or PyPI
// package carries its licence as its registry named it (the supply check's cache,
// registry_versions): an SPDX expression as `expression`, any other name as `license.name`, as
// CycloneDX's licence choice allows; a package no registry answered for, and container images,
// action pins and runtimes, carry none. The whole document is repository content and is returned
// as outside text.

import { randomUUID } from 'node:crypto';
import { PanoptesError, untrusted, untrustedTextSchema } from '@panoptes/core';
import { z } from 'zod';
import { defineCapability } from './define.js';
import { branchSchema, repoNameSchema } from './repos.js';

export const CYCLONEDX_SPEC_VERSION = '1.7';

const rowSchema = z.object({
  ecosystem: z.string(),
  kind: z.string(),
  package: z.string(),
  version: z.string(),
  scope: z.string().nullable(),
  commit_sha: z.string().nullable(),
  licence: z.string().nullable(),
});

/** An SPDX licence expression: ids, `+`, AND, OR, WITH and parentheses only. */
const SPDX_EXPRESSION = /^[A-Za-z0-9.+-]+(?:\s+(?:AND|OR|WITH)\s+\(?[A-Za-z0-9.+-]+\)?)*$/;

/** A licence as CycloneDX's `licenses` holds it. */
function licensesOf(licence: string | null): Record<string, unknown>[] | undefined {
  if (licence === null) return undefined;
  const bare = licence.replace(/[()]/g, '').trim();
  return SPDX_EXPRESSION.test(bare) && !/\s/.test(licence.replace(/\s+(AND|OR|WITH)\s+/g, ''))
    ? [{ expression: licence }]
    : [{ license: { name: licence } }];
}

/** A purl path segment: percent-encoded, `@` included (pkg:npm/%40scope/name). */
function segment(text: string): string {
  return encodeURIComponent(text);
}

/** The package URL of an inventory item, or undefined where the ecosystem has no purl type. */
export function purlOf(ecosystem: string, name: string, version: string): string | undefined {
  const at = `@${segment(version)}`;
  switch (ecosystem) {
    case 'npm':
      return `pkg:npm/${name.split('/').map(segment).join('/')}${at}`;
    case 'cargo':
      return `pkg:cargo/${segment(name)}${at}`;
    case 'pypi':
      return `pkg:pypi/${segment(name.toLowerCase())}${at}`;
    case 'github_actions': {
      const [owner, repo] = name.split('/');
      return owner === undefined || repo === undefined
        ? undefined
        : `pkg:github/${segment(owner)}/${segment(repo)}${at}`;
    }
    case 'docker':
      return `pkg:docker/${name.split('/').map(segment).join('/')}${at}`;
    default:
      return undefined;
  }
}

export const sbomExport = defineCapability({
  name: 'sbom.export',
  title: 'Export a software bill of materials',
  description:
    "Exports one branch's packages, action pins and container images, as its last inventory sync " +
    'recorded them, as a CycloneDX 1.7 JSON document: each component with its package URL and ' +
    'scope (required for what ships, excluded for development only), and the licence its ' +
    'registry names where the supply check read one. The document is repository content and is ' +
    'returned as outside text.',
  scope: 'read',
  write: false,
  input: z.strictObject({ repo: repoNameSchema, branch: branchSchema }),
  output: z.object({
    repo: z.string(),
    branch: z.string(),
    commit: z.string().nullable(),
    spec_version: z.literal(CYCLONEDX_SPEC_VERSION),
    components: z.int(),
    document: untrustedTextSchema,
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const repos = await db<{ id: string }[]>`select id from repos where name = ${input.repo}`;
    const repoId = repos[0]?.id;
    if (repoId === undefined)
      throw new PanoptesError('not_found', 'No watched repository has this name.');
    const rows = (
      await db`
        select i.ecosystem, i.kind, i.package, i.version, i.scope, i.commit_sha,
               case when r.outcome = 'ok' then r.licence end as licence
        from inventory_items i
        left join registry_versions r
          on r.ecosystem = i.ecosystem and r.package = i.package and r.version = i.version
        where i.repo_id = ${repoId} and i.branch = ${input.branch}
          and i.kind in ('dependency', 'action', 'image')
        order by i.package collate "C", i.version collate "C", i.ecosystem`
    ).map((row) => rowSchema.parse(row));
    if (rows.length === 0) {
      throw new PanoptesError('not_found', 'The branch has no inventory. It was never read.');
    }
    const commit = rows[0]?.commit_sha ?? null;
    const seen = new Set<string>();
    const components: Record<string, unknown>[] = [];
    for (const row of rows) {
      const purl = purlOf(row.ecosystem, row.package, row.version);
      const ref = purl ?? `${row.ecosystem}:${row.package}@${row.version}`;
      if (seen.has(ref)) continue;
      seen.add(ref);
      components.push({
        type: row.kind === 'image' ? 'container' : 'library',
        'bom-ref': ref,
        name: row.package,
        version: row.version,
        ...(purl === undefined ? {} : { purl }),
        ...(licensesOf(row.licence) === undefined ? {} : { licenses: licensesOf(row.licence) }),
        ...(row.scope === 'prod'
          ? { scope: 'required' }
          : row.scope === 'dev'
            ? { scope: 'excluded' }
            : {}),
      });
    }
    const document = {
      $schema: `http://cyclonedx.org/schema/bom-${CYCLONEDX_SPEC_VERSION}.schema.json`,
      bomFormat: 'CycloneDX',
      specVersion: CYCLONEDX_SPEC_VERSION,
      serialNumber: `urn:uuid:${randomUUID()}`,
      version: 1,
      metadata: {
        timestamp: ctx.now().toISOString(),
        tools: { components: [{ type: 'application', name: 'panoptes' }] },
        component: {
          type: 'application',
          'bom-ref': `repo:${input.repo}`,
          name: input.repo,
          version: commit ?? input.branch,
        },
      },
      components,
    };
    return {
      repo: input.repo,
      branch: input.branch,
      commit,
      spec_version: CYCLONEDX_SPEC_VERSION,
      components: components.length,
      document: untrusted(JSON.stringify(document)),
    };
  },
});
