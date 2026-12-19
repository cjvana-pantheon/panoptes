// Deployed commit tracking for multi-environment deployment-to-finding correlation.
import { z } from 'zod';
import { DEPLOYMENT_STATUSES } from './enums.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const DEPLOYED_ENVIRONMENTS = ['staging', 'production'] as const;
export type DeployedEnvironment = (typeof DEPLOYED_ENVIRONMENTS)[number];

export const DEPLOYED_COMMIT_PROVIDERS = ['netlify', 'github', 'manual'] as const;
export type DeployedCommitProvider = (typeof DEPLOYED_COMMIT_PROVIDERS)[number];

export const deploymentStatusSchema = z.enum(DEPLOYMENT_STATUSES);

const deployedCommitRow = z.object({
  repo_name: z.string().min(1).max(200),
  environment: z.enum(DEPLOYED_ENVIRONMENTS),
  commit_sha: z.string().regex(/^[0-9a-f]{7,64}$/),
  provider: z.enum(DEPLOYED_COMMIT_PROVIDERS),
  deployment_url: z.string().max(500).nullable(),
  deployed_at: z.date(),
  updated_at: z.date(),
});

export const deployedCommitSchema = deployedCommitRow.extend({
  deployment_url: untrustedTextSchema.nullable(),
});
export type DeployedCommit = z.output<typeof deployedCommitSchema>;

export function deployedCommitFromRow(this: void, input: unknown): DeployedCommit {
  const row = deployedCommitRow.parse(input);
  return {
    ...row,
    deployment_url: row.deployment_url === null ? null : untrusted(row.deployment_url),
  };
}

export const deploymentRecords = {
  deployed_commits: {
    row: deployedCommitRow,
    schema: deployedCommitSchema,
    fromRow: deployedCommitFromRow,
    untrusted: ['deployment_url'],
  },
} as const;
