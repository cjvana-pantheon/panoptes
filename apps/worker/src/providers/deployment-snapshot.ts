import type { Deployment } from './deployment.js';

const isRelease = (row: Deployment) =>
  row.deployment_environment === 'production' || row.deployment_environment === 'staging';
const isLive = (row: Deployment) =>
  row.deployment_state === 'published' || row.deployment_state === 'success';

/**
 * Picks what a feed shows as its current deployment, from deployments sorted newest first.
 * Every push creates a preview, so the newest deployment is rarely the release. A production or
 * staging deployment that is not live only counts when there is nothing else to show.
 */
export function currentDeployment(rows: readonly Deployment[]): Deployment {
  return (
    rows.find((row) => isRelease(row) && isLive(row)) ??
    rows.find((row) => !isRelease(row)) ??
    rows[0] ?? {
      deployment_at: null,
      deployment_state: null,
      deployment_environment: null,
      commit_sha: null,
    }
  );
}
