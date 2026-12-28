import { type Capability, type Ctx, exposedOverMcp, mcpToolName } from './define.js';
import { invokeWith } from './invoke.js';
import { governanceCapabilities } from './governance.js';
import { inboxCapabilities } from './inbox.js';
import { intakeCapabilities } from './intake.js';
import { investigatorCapabilities } from './investigator.js';
import { timelineCapabilities } from './timeline.js';
import { servicesCapabilities } from './services.js';
import { controlsCapabilities } from './controls.js';
import { viewsCapabilities } from './views.js';
import { sharingCapabilities } from './sharing.js';
import { releasesCapabilities } from './releases.js';
import { playbooksCapabilities } from './playbooks.js';
import { providersCapabilities } from './providers.js';
import { dependabotList } from './dependabot.js';
import { reportsCapabilities } from './reports.js';
import { responseCapabilities } from './response.js';
import { workflowCapabilities } from './workflow.js';
import { assetsCapabilities } from './assets.js';
import { findingsCapabilities } from './findings.js';
import { refinedCapabilities } from './refined.js';
import { jobsCapabilities } from './jobs.js';
import { sourcesCapabilities, sourcesCatalog } from './sources.js';
import { detectionsCapabilities } from './detections.js';
import { identitiesCapabilities } from './identities.js';
import { listsCapabilities } from './lists.js';
import { modelsCapabilities } from './models.js';
import { deepAuditCapabilities } from './deep-audit.js';
import { inventorySearch } from './inventory.js';
import { graphCapabilities } from './graph.js';
import { imagesCapabilities } from './images.js';
import { intelCapabilities } from './intel.js';
import { postureCapabilities } from './posture.js';
import { chokepointsCapabilities } from './chokepoints.js';
import { pullsCapabilities } from './pulls.js';
import { reposCapabilities } from './repos.js';
import { reposRetirementCapabilities } from './repos-retirement.js';
import { sbomExport } from './sbom.js';
import { scansCapabilities } from './scans.js';
import { searchCapabilities } from './search.js';
import { supplyCapabilities } from './supply.js';
import { domainsCapabilities } from './domains.js';
import { hostsCapabilities } from './hosts.js';
import { ciemCapabilities } from './ciem.js';
import { dspmCapabilities } from './dspm.js';
import { hostedCapabilities } from './hosted.js';
import { desktopFeedsCapabilities } from './desktop-feeds.js';
import { controlsDrillsCapabilities, frameworkCoverageCapabilities } from './framework-coverage.js';
import { suppressionsCapabilities } from './suppressions.js';
import { remediationBriefCapabilities } from './remediation-brief.js';
import { scannersV2Capabilities } from './scanners-v2.js';
import { alertSinksCapabilities } from './alert-sinks.js';
import { oidcConfigCapabilities } from './oidc-config.js';
import { modelsGatewayCapabilities, modelsMultiCapabilities } from './models-multi.js';
import { modelScorecardCapabilities } from './model-scorecard.js';
import { complianceV2Capabilities } from './compliance-v2.js';
import { ctemThreatCapabilities } from './ctem-threat.js';
import { ptaasCapabilities } from './ptaas.js';
import { vexCapabilities } from './vex-import.js';
import { triageMemoryCapabilities } from './triage-memory.js';
import { ciGateCapabilities } from './ci-gate.js';
import { architectureCapabilities } from './arch-diff.js';
import { licensePolicyCapabilities } from './license-policies.js';
import { inventoryClassificationRulePreview } from './classification-preview.js';
import { fleetInventoryCapabilities } from './fleet-inventory.js';
import { exploitabilityCapabilities } from './exploitability.js';
import { advisoryCapabilities } from './advisories.js';
import { ticketingSyncCapabilities } from './ticketing-sync.js';
import * as accounts from './accounts.js';
import * as audit from './audit.js';
import * as cases from './cases.js';
import * as events from './events.js';
import * as health from './health.js';
import * as hunts from './hunts.js';
import * as tokens from './tokens.js';
import * as overview from './overview.js';
import { rundownList } from './rundown.js';
import { forensicsCapabilities } from './forensics.js';
import { endpointCredentialCapabilities } from './endpoint-credentials.js';
import { interimMitigationCapabilities } from './interim-mitigations.js';
import { workspaceList, workspaceComponents, workspacePackages } from './workspaces.js';
import * as people from './people.js';

export * from './accounts.js';
export * from './passwords.js';
export * from './audit.js';
export * from './call-events.js';
export * from './cases.js';
export * from './define.js';
export * from './events.js';
export * from './health.js';
export * from './hunts.js';
export * from './tokens.js';
export * from './overview.js';
export * from './rundown.js';
export * from './people.js';
export * from './workspaces.js';
export * from './detect/hunt.js';
export * from './governance.js';
export * from './inbox.js';
export * from './intake.js';
export * from './investigator.js';
export * from './investigator-server.js';
export * from './investigator-eval.js';
export * from './triage-benchmark.js';
export * from './search.js';
export * from './timeline.js';
export * from './services.js';
export * from './controls.js';
export * from './views.js';
export * from './sharing.js';
export * from './releases.js';
export * from './playbooks.js';
export * from './providers.js';
export { dependabotList } from './dependabot.js';
export { saveDependabotSnapshot } from './dependabot-snapshot.js';
export * from './reports.js';
export * from './response.js';
export * from './workflow.js';
export * from './assets.js';
export * from './findings.js';
export * from './finding-verification.js';
export * from './refined.js';
export * from './jobs.js';
export * from './sources.js';
export * from './detections.js';
export * from './identities.js';
export * from './lists.js';
export * from './models.js';
export * from './deep-audit.js';
export * from './scan-queue.js';
export * from './graph/model.js';
export * from './graph/paths.js';
export * from './graph/live.js';
export * from './graph/store.js';
export * from './graph.js';
export * from './images.js';
export * from './intel.js';
export * from './inventory.js';
export * from './posture.js';
export * from './chokepoints.js';
export * from './pulls.js';
export * from './sbom.js';
export * from './license-policies.js';
export * from './repos.js';
export * from './repo-scope.js';
export * from './repos-retirement.js';
export * from './scans.js';
export * from './supply.js';
export * from './domains.js';
export * from './hosts.js';
export * from './ciem.js';
export * from './dspm.js';
export * from './hosted.js';
export * from './desktop-feeds.js';
export * from './framework-coverage.js';
export * from './suppressions.js';
export * from './suppressions-match.js';
export * from './remediation-brief.js';
export * from './scanners-v2.js';
export * from './alert-sinks.js';
export * from './oidc-config.js';
export * from './models-multi.js';
export * from './model-scorecard.js';
export * from './clock-policy.js';
export * from './installation.js';
export * from './compliance-v2.js';
export * from './ctem-threat.js';
export * from './risk-score.js';
export * from './ptaas.js';
export * from './vex-import.js';
export * from './triage-memory.js';
export * from './ci-gate.js';
export * from './arch-diff.js';
export * from './license-policies.js';
export * from './fleet-inventory.js';
export * from './forensics.js';
export * from './endpoint-credentials.js';
export * from './interim-mitigations.js';
export * from './fleet-admin.js';
export * from './classification-preview.js';
export * from './fleet-ingest.js';
export {
  RETIRED,
  RETIRED_AT,
  type Classifier,
  cloudAccountLock,
  inventorySettings,
  loadClassifier,
} from './fleet-shared.js';
export * from './exploitability.js';
export {
  claimDueReview,
  failReview,
  noteEvidenceChanges,
  noteInventoryChanges,
} from './exploitability-state.js';
export * from './advisories.js';
export * from './ticketing-plan.js';
export * from './ticketing-sync.js';
export { INVOKE_TIMEOUT_MS, UNKNOWN_CAPABILITY, isAbandonedCall } from './invoke.js';
export const registry: readonly Capability<unknown, unknown>[] = Object.freeze([
  health.healthGet,
  overview.overviewGet,
  rundownList,
  workspaceList,
  workspaceComponents,
  workspacePackages,
  accounts.accountsCreate,
  accounts.accountsCreateSigninLink,
  accounts.accountsResetCredentials,
  ...people.peopleCapabilities,
  tokens.tokensCreate,
  tokens.tokensList,
  tokens.tokensRevoke,
  audit.auditSearch,
  events.eventsIngest,
  events.eventsSearch,
  events.eventsVolume,
  events.eventsHunt,
  cases.casesSearch,
  cases.casesGet,
  cases.alertsSearch,
  cases.casesUpdate,
  cases.casesAddNote,
  hunts.huntsStart,
  hunts.huntsList,
  hunts.huntsGet,
  hunts.huntsOpenCase,
  ...governanceCapabilities,
  ...inboxCapabilities,
  ...intakeCapabilities,
  ...investigatorCapabilities,
  ...timelineCapabilities,
  ...servicesCapabilities,
  ...controlsCapabilities,
  ...viewsCapabilities,
  ...sharingCapabilities,
  ...releasesCapabilities,
  ...playbooksCapabilities,
  ...providersCapabilities,
  dependabotList,
  ...reportsCapabilities,
  ...responseCapabilities,
  ...workflowCapabilities,
  ...assetsCapabilities,
  ...findingsCapabilities,
  ...refinedCapabilities,
  ...jobsCapabilities,
  ...sourcesCapabilities,
  sourcesCatalog,
  ...detectionsCapabilities,
  ...identitiesCapabilities,
  ...listsCapabilities,
  ...modelsCapabilities,
  ...deepAuditCapabilities,
  ...reposCapabilities,
  ...reposRetirementCapabilities,
  ...scansCapabilities,
  ...postureCapabilities,
  ...chokepointsCapabilities,
  ...intelCapabilities,
  ...supplyCapabilities,
  ...imagesCapabilities,
  ...graphCapabilities,
  ...pullsCapabilities,
  ...domainsCapabilities,
  ...hostsCapabilities,
  ...ciemCapabilities,
  ...dspmCapabilities,
  ...hostedCapabilities,
  ...desktopFeedsCapabilities,
  ...frameworkCoverageCapabilities,
  ...controlsDrillsCapabilities,
  ...suppressionsCapabilities,
  ...remediationBriefCapabilities,
  ...scannersV2Capabilities,
  ...alertSinksCapabilities,
  ...oidcConfigCapabilities,
  ...modelsMultiCapabilities,
  ...modelsGatewayCapabilities,
  ...modelScorecardCapabilities,
  ...complianceV2Capabilities,
  ...ctemThreatCapabilities,
  ...ptaasCapabilities,
  ...vexCapabilities,
  ...triageMemoryCapabilities,
  ...ciGateCapabilities,
  ...architectureCapabilities,
  ...licensePolicyCapabilities,
  ...fleetInventoryCapabilities,
  inventoryClassificationRulePreview,
  ...exploitabilityCapabilities,
  ...advisoryCapabilities,
  ...ticketingSyncCapabilities,
  ...forensicsCapabilities,
  ...endpointCredentialCapabilities,
  ...interimMitigationCapabilities,
  inventorySearch,
  sbomExport,
  ...searchCapabilities,
]);
type Operation = Capability<unknown, unknown>;
export const mcpCapabilities = Object.freeze(registry.filter(exposedOverMcp));
// The lookup map is never handed to clients. Keep the execution allowlist separate from REST.
const byTool = new Map(mcpCapabilities.map((c) => [mcpToolName(c), c] as const));
if (
  byTool.size !== mcpCapabilities.length ||
  new Set(registry.map((c) => c.name)).size !== registry.length
)
  throw new Error('Operation names must be unique');
export const mcpTools: ReadonlyMap<string, Operation> = Object.freeze({
  size: byTool.size,
  get: (key: string) => byTool.get(key),
  has: (key: string) => byTool.has(key),
  keys: () => byTool.keys(),
  values: () => byTool.values(),
  entries: () => byTool.entries(),
  [Symbol.iterator]: () => byTool.entries(),
  forEach: (
    visit: (v: Operation, k: string, m: ReadonlyMap<string, Operation>) => void,
    self?: unknown
  ) => {
    for (const [k, v] of byTool) visit.call(self, v, k, mcpTools);
  },
});
export function invokeMcpTool(ctx: Ctx, name: string, input: unknown): Promise<unknown> {
  const cap =
    ctx.actor.kind === 'token' && (ctx.actor.ci || ctx.actor.collector)
      ? undefined
      : byTool.get(name);
  return cap ? invokeWith(mcpCapabilities, ctx, cap.name, input) : invokeWith([], ctx, name, input);
}
export function invoke(ctx: Ctx, name: string, input: unknown): Promise<unknown> {
  return invokeWith(registry, ctx, name, input);
}
