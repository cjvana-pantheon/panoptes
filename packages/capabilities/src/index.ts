import {
  type Actor,
  type Capability,
  type Ctx,
  INPUT_REFUSAL_MESSAGE,
  actorAllows,
  exposedOverMcp,
  mcpToolName,
} from './define.js';
import { auditArgs, redact, writeAudit } from './audit.js';
import { INVOKE_TIMEOUT_MS, invokeWith } from './invoke.js';
import { PanoptesError, type ErrorCode } from '@panoptes/core';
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
import { redteamCapabilities } from './redteam.js';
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
import { behaviorCapabilities } from './behavior.js';
import { mitigationsCapabilities } from './mitigations.js';
import { remediationFollowupsCapabilities } from './remediation-followups.js';
import {
  edrCapabilities,
  edrHeartbeat,
  edrIngest,
  ingestEdrEvents,
  recordEdrHeartbeat,
} from './edr.js';
import { iocActivityCapabilities } from './ioc-activity.js';
import { ingestSiemRecords, siemCapabilities, siemIngest } from './siem.js';
import { logSourceCapabilities } from './log-sources.js';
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
export { planRedteamWorkflow } from './redteam.js';
export { redteamAgentExecution, type RedteamAgentConfig } from './redteam-agent.js';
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
export * from './behavior.js';
export * from './mitigations.js';
export * from './remediation-followups.js';
export * from './edr.js';
export * from './ioc-activity.js';
export * from './siem.js';
export * from './log-sources.js';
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
  ...redteamCapabilities,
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
  ...behaviorCapabilities,
  ...mitigationsCapabilities,
  ...remediationFollowupsCapabilities,
  ...edrCapabilities,
  ...siemCapabilities,
  ...iocActivityCapabilities,
  ...logSourceCapabilities,
  ...forensicsCapabilities,
  ...endpointCredentialCapabilities,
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
export type TelemetryIngestCapabilityName = 'edr.heartbeat' | 'edr.ingest' | 'siem.ingest';

export const TELEMETRY_INGEST_CAPABILITIES: ReadonlySet<string> = Object.freeze(
  new Set<TelemetryIngestCapabilityName>(['edr.heartbeat', 'edr.ingest', 'siem.ingest'])
);

export function isTelemetryIngestCapability(name: string): name is TelemetryIngestCapabilityName {
  return TELEMETRY_INGEST_CAPABILITIES.has(name);
}

/**
 * Matches the HTTP telemetry intake caller policy on /v1/siem/ingest,
 * /v1/edr/ingest, and /v1/edr/heartbeat: requires a non-CI Bearer token
 * that is either a collector grant or a run-scoped service token.
 */
export function permitsTelemetryIngestActor(
  actor: Actor
): actor is Extract<Actor, { kind: 'token' }> {
  if (actor.kind !== 'token' || actor.ci) return false;
  if (actor.collector) return true;
  return actorAllows(actor, 'run');
}

async function safeWriteTelemetryAudit(
  db: Ctx['db'],
  actor: Actor,
  capability: TelemetryIngestCapabilityName,
  outcome: 'denied' | 'error',
  errorCode: ErrorCode,
  meta: Readonly<Record<string, unknown>>
): Promise<void> {
  try {
    await writeAudit(db, {
      actor,
      capability,
      args: auditArgs(redact({ transport: 'rest', ...meta })),
      outcome,
      errorCode,
    });
  } catch {
    // Never mask the original capability error if failure auditing fails.
  }
}

/**
 * Invokes a telemetry ingest capability (siem.ingest, edr.ingest, edr.heartbeat)
 * over the generic REST capability route using the same non-CI collector / run-scoped
 * bearer token rules, live collector grant verification, collector namespace pinning,
 * and redacted receipt auditing (including failure auditing outside rolled-back transactions)
 * as the dedicated /v1/siem/* and /v1/edr/* intake endpoints.
 */
export async function invokeTelemetryIngestCapability(
  ctx: Ctx,
  name: TelemetryIngestCapabilityName,
  rawInput: unknown
): Promise<unknown> {
  if (!permitsTelemetryIngestActor(ctx.actor)) {
    await safeWriteTelemetryAudit(ctx.db, ctx.actor, name, 'denied', 'forbidden', {});
    throw new PanoptesError('forbidden', 'A collector or run-scoped service grant is required.');
  }

  const actor = ctx.actor;
  const receiptMeta: Record<string, unknown> = {};
  let auditedFailure = false;

  const parseWithAudit = <T>(schema: {
    safeParse: (
      input: unknown
    ) => { success: true; data: T } | { success: false; error: { issues: unknown } };
  }): Promise<T> => {
    let parsed: { success: true; data: T } | { success: false; error: { issues: unknown } };
    try {
      parsed = schema.safeParse(rawInput);
    } catch {
      auditedFailure = true;
      return safeWriteTelemetryAudit(ctx.db, actor, name, 'error', 'internal', receiptMeta).then(
        () => {
          throw new PanoptesError('internal', 'internal error');
        }
      );
    }
    if (!parsed.success) {
      auditedFailure = true;
      return safeWriteTelemetryAudit(
        ctx.db,
        actor,
        name,
        'error',
        'invalid_input',
        receiptMeta
      ).then(() => {
        throw new PanoptesError('invalid_input', INPUT_REFUSAL_MESSAGE, parsed.error.issues);
      });
    }
    return Promise.resolve(parsed.data);
  };

  const at = ctx.now();
  const signal = ctx.signal;

  const assertLiveGrant = async (tx: Parameters<typeof ingestSiemRecords>[0]) => {
    if (!actor.collector) return;
    const [owner] = await tx`
      select id from accounts
      where id = ${actor.ownerAccountId}
        and role = 'admin'
        and disabled_at is null
      for share`;
    const [grant] = await tx`
      select id from api_tokens
      where id = ${actor.id}
        and owner_account_id = ${actor.ownerAccountId}
        and revoked_at is null
        and expires_at > ${at}
        and ci is null
        and collector is not distinct from ${actor.collector}::text
      for share`;
    if (!owner || !grant) {
      throw new PanoptesError('forbidden', 'The collector grant is no longer active.');
    }
  };

  try {
    if (name === 'siem.ingest') {
      const input = await parseWithAudit(siemIngest.input);
      receiptMeta.format = input.format;
      if (input.source_name !== undefined) receiptMeta.source_name = input.source_name;
      receiptMeta.received = input.records.length;

      const wrapped = await ctx.db.begin('read write', async (tx) => {
        if (signal?.aborted) throw new PanoptesError('internal', 'Request aborted.');
        await tx`select set_config('statement_timeout', ${String(INVOKE_TIMEOUT_MS)}, true)`;
        await assertLiveGrant(tx);
        const rawOut = await ingestSiemRecords(tx, input, at, { pinCollector: actor.collector });
        const validated = siemIngest.output.safeParse(rawOut);
        if (!validated.success) throw new PanoptesError('internal', 'internal error');
        await writeAudit(tx, {
          actor,
          capability: 'siem.ingest',
          args: auditArgs(
            redact({
              transport: 'rest',
              ...receiptMeta,
              inserted: validated.data.inserted,
              duplicates: validated.data.duplicates,
            })
          ),
          outcome: 'ok',
          errorCode: null,
        });
        if (signal?.aborted) throw new PanoptesError('internal', 'Request aborted.');
        return { output: validated.data };
      });
      return wrapped.output;
    }

    if (name === 'edr.ingest') {
      const input = await parseWithAudit(edrIngest.input);
      if (input.sensor_key !== undefined) receiptMeta.sensor_key = input.sensor_key;
      if (input.producer !== undefined) receiptMeta.producer = input.producer;
      receiptMeta.received = input.events.length;

      const wrapped = await ctx.db.begin('read write', async (tx) => {
        if (signal?.aborted) throw new PanoptesError('internal', 'Request aborted.');
        await tx`select set_config('statement_timeout', ${String(INVOKE_TIMEOUT_MS)}, true)`;
        await assertLiveGrant(tx);
        const rawOut = await ingestEdrEvents(tx, input, at, { pinCollector: actor.collector });
        const validated = edrIngest.output.safeParse(rawOut);
        if (!validated.success) throw new PanoptesError('internal', 'internal error');
        await writeAudit(tx, {
          actor,
          capability: 'edr.ingest',
          args: auditArgs(
            redact({
              transport: 'rest',
              ...receiptMeta,
              inserted: validated.data.inserted,
              detections_upserted: validated.data.detections_upserted,
            })
          ),
          outcome: 'ok',
          errorCode: null,
        });
        if (signal?.aborted) throw new PanoptesError('internal', 'Request aborted.');
        return { output: validated.data };
      });
      return wrapped.output;
    }

    const input = await parseWithAudit(edrHeartbeat.input);
    receiptMeta.sensor_key = input.sensor_key;
    receiptMeta.producer = input.producer;
    receiptMeta.status = input.status;

    const wrapped = await ctx.db.begin('read write', async (tx) => {
      if (signal?.aborted) throw new PanoptesError('internal', 'Request aborted.');
      await tx`select set_config('statement_timeout', ${String(INVOKE_TIMEOUT_MS)}, true)`;
      await assertLiveGrant(tx);
      const rawOut = await recordEdrHeartbeat(tx, input, at, { pinCollector: actor.collector });
      const validated = edrHeartbeat.output.safeParse(rawOut);
      if (!validated.success) throw new PanoptesError('internal', 'internal error');
      await writeAudit(tx, {
        actor,
        capability: 'edr.heartbeat',
        args: auditArgs(
          redact({
            transport: 'rest',
            sensor_key: validated.data.sensor_key,
            producer: input.producer,
            status: validated.data.status,
          })
        ),
        outcome: 'ok',
        errorCode: null,
      });
      if (signal?.aborted) throw new PanoptesError('internal', 'Request aborted.');
      return { output: validated.data };
    });
    return wrapped.output;
  } catch (error) {
    const normalized =
      error instanceof PanoptesError ? error : new PanoptesError('internal', 'internal error');
    if (!auditedFailure) {
      const outcome =
        normalized.code === 'forbidden' || normalized.code === 'unauthenticated'
          ? 'denied'
          : 'error';
      await safeWriteTelemetryAudit(ctx.db, actor, name, outcome, normalized.code, receiptMeta);
    }
    throw normalized;
  }
}

export function invoke(ctx: Ctx, name: string, input: unknown): Promise<unknown> {
  return invokeWith(registry, ctx, name, input);
}
