// Decides what a ticketing policy does with the stored inventory: which findings get a ticket, which
// ticket each one stays on, and when a ticket may close. Pure: the caller reads the database and
// Jira, and passes the time.
import { createHash } from 'node:crypto';
import { SEVERITIES, type Severity } from './enums.js';
import { type KevState, highestSeverity } from './exploitability.js';
import type { FixedBuildVerdict, ResourceSoftwareLayer, TrustLevel } from './fleet-inventory.js';
import { TRUST_LEVELS } from './fleet-inventory.js';
import { matchLicenseGlob } from './licenses.js';
import type { CloudExposure } from './parity-v2.js';
import {
  type JiraFieldMapping,
  type TicketFacts,
  type YesNoUnknown,
  sameJiraOption,
} from './ticketing-fields.js';

export const TICKETING_SYNC_MODES = ['preview', 'live'] as const;
export type TicketingSyncMode = (typeof TICKETING_SYNC_MODES)[number];

export const TICKETING_GROUPING_MODES = [
  'per_resource_severity_date',
  'per_owner_remediation_unit',
  'per_finding',
] as const;
export type TicketingGroupingMode = (typeof TICKETING_GROUPING_MODES)[number];

/**
 * `creating`: the row is stored and the ticket was not confirmed yet. `create_unknown`: the answer
 * was lost, so Jira may or may not have the ticket. `create_failed`: Jira has no such ticket, and
 * the next run may create it. `missing`: Jira no longer shows the ticket.
 */
export const TICKETING_SYNC_LINK_STATES = [
  'creating',
  'create_unknown',
  'create_failed',
  'open',
  'closed_by_automation',
  'closed_manual',
  'missing',
] as const;
export type TicketingSyncLinkState = (typeof TICKETING_SYNC_LINK_STATES)[number];

/** Only `resolved` and `resource_retired` count toward closing a ticket. */
export const TICKETING_ITEM_STATES = [
  'open',
  'resolved',
  'withdrawn_claim',
  'resource_retired',
  'filtered_by_policy',
  'moved',
] as const;
export type TicketingItemState = (typeof TICKETING_ITEM_STATES)[number];

const DAY_MS = 24 * 60 * 60 * 1000;
/** How old a complete package list may be and still show that a finding is gone. */
export const SNAPSHOT_PROOF_MAX_DAYS = 3;
/** The most findings one ticket tracks. Further ones open another part. */
export const TICKET_FINDINGS_MAX = 2_000;

const rank = (severity: Severity): number => SEVERITIES.indexOf(severity);
export const isLowerSeverity = (a: Severity, b: Severity): boolean => rank(a) < rank(b);
export const utcDate = (time: Date): string => time.toISOString().slice(0, 10);
export const sha256 = (value: unknown): string =>
  createHash('sha256').update(JSON.stringify(value)).digest('hex');

/** One vulnerability in one package at one path on one resource, as the inventory has it now. */
export interface TicketingFinding {
  readonly vuln_id: string;
  /** `vuln_id`, then every other id of the same vulnerability. */
  readonly vulnerability_ids: readonly string[];
  /** The ids its claims use. */
  readonly claimed_as: readonly string[];
  readonly cloud_resource_id: string;
  readonly resource_uid: string;
  readonly resource_name: string;
  readonly resource_group: string | null;
  readonly cloud_project: string;
  readonly owner_team: string | null;
  readonly trust_level: TrustLevel | null;
  readonly exposure: CloudExposure;
  readonly software_ids: readonly string[];
  readonly package_name: string;
  readonly installed_versions: readonly string[];
  readonly fixed_versions: readonly string[];
  readonly fixed_os_builds: readonly string[];
  readonly source_layer: ResourceSoftwareLayer;
  readonly location_path: string;
  /** Null when nothing stored gives one. It is unknown, never low. */
  readonly original_severity: Severity | null;
  readonly effective_severity: Severity | null;
  /** The level a rating or the running build lowers a higher severity to, or null without one. */
  readonly lowers_to: Severity | null;
  readonly kev_state: KevState;
  readonly urgent_sla: boolean;
  readonly risk_score: number;
  /** A live rating or the running build says it can't be exploited here. */
  readonly not_exploitable: boolean;
  readonly os_build_verdict: FixedBuildVerdict;
  /** The last build it reported has the fix, and that report is too old to prove it now. */
  readonly os_build_fix_aged: boolean;
  readonly vex_not_affected: boolean;
  readonly first_detected_at: Date;
  /** The resource's last complete package list. */
  readonly snapshot_at: Date | null;
}

/** One line of text from outside, with no control, invisible or direction-changing character. */
export const plainLine = (text: string): string =>
  text.replace(/[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]/gu, ' ').trim();

/** Two spellings of one package are the same one. `lower(name collate "C")` is the same rule in SQL. */
export const packageKey = (name: string): string =>
  name.replace(/[A-Z]/g, (letter) => letter.toLowerCase());

const union = (lists: readonly (readonly string[])[]): string[] =>
  [...new Set(lists.flat())].sort();

/** Joins the versions of a package that sit at one path, so each finding is counted once. */
export function mergeFindingCopies(copies: readonly TicketingFinding[]): TicketingFinding[] {
  const groups = new Map<string, TicketingFinding[]>();
  for (const copy of copies) {
    const key = JSON.stringify([
      copy.cloud_resource_id,
      copy.vuln_id,
      packageKey(copy.package_name),
      copy.location_path,
    ]);
    const members = groups.get(key);
    if (members === undefined) groups.set(key, [copy]);
    else members.push(copy);
  }
  return [...groups.values()].map((members) => {
    const first = members[0]!;
    if (members.length === 1) return first;
    const verdicts = members.map((copy) => copy.os_build_verdict);
    return {
      ...first,
      vulnerability_ids: [
        first.vuln_id,
        ...union(members.map((copy) => copy.vulnerability_ids)).filter(
          (id) => id !== first.vuln_id
        ),
      ],
      claimed_as: union(members.map((copy) => copy.claimed_as)),
      software_ids: union(members.map((copy) => copy.software_ids)),
      package_name: members.map((copy) => copy.package_name).sort()[0]!,
      installed_versions: union(members.map((copy) => copy.installed_versions)),
      fixed_versions: union(members.map((copy) => copy.fixed_versions)),
      fixed_os_builds: union(members.map((copy) => copy.fixed_os_builds)),
      original_severity: highestSeverity(members.map((copy) => copy.original_severity)),
      effective_severity: members.some((copy) => copy.effective_severity === null)
        ? null
        : highestSeverity(members.map((copy) => copy.effective_severity)),
      lowers_to: members.some((copy) => copy.lowers_to !== null)
        ? highestSeverity(members.map((copy) => copy.lowers_to ?? copy.original_severity))
        : null,
      urgent_sla: members.some((copy) => copy.urgent_sla),
      risk_score: Math.max(...members.map((copy) => copy.risk_score)),
      not_exploitable: members.every((copy) => copy.not_exploitable),
      os_build_verdict: verdicts.every((verdict) => verdict === 'fixed')
        ? 'fixed'
        : verdicts.includes('vulnerable')
          ? 'vulnerable'
          : 'unknown',
      os_build_fix_aged:
        members.some((copy) => copy.os_build_fix_aged) &&
        members.every((copy) => copy.os_build_fix_aged || copy.os_build_verdict === 'fixed'),
      vex_not_affected: members.every((copy) => copy.vex_not_affected),
      first_detected_at: new Date(
        Math.min(...members.map((copy) => copy.first_detected_at.getTime()))
      ),
    };
  });
}

/** The policy settings that decide what is ticketed and how. */
export interface TicketingPolicySettings {
  readonly grouping_mode: TicketingGroupingMode;
  readonly min_severity: Severity;
  readonly kev_bypasses_min_severity: boolean;
  readonly require_fix_available: boolean;
  readonly bypass_fix_gate_for_kev: boolean;
  readonly skip_p2_not_exploitable: boolean;
  readonly honor_vex_not_affected: boolean;
  readonly allow_lower_only_writeback: boolean;
  readonly auto_close_resolved: boolean;
  readonly reopen_window_days: number;
  readonly exclude_path_globs: readonly string[];
  readonly field_mapping: JiraFieldMapping;
}

export const TICKETING_SKIP_REASONS = [
  'fixed_build',
  'excluded_path',
  'vex_not_affected',
  'not_exploitable',
  'no_fix_available',
  'severity_unknown',
  'below_min_severity',
] as const;
export type TicketingSkipReason = (typeof TICKETING_SKIP_REASONS)[number];

/** Why the policy leaves a finding without a ticket, or null when it wants one. */
export function skipReason(
  finding: TicketingFinding,
  policy: TicketingPolicySettings
): TicketingSkipReason | null {
  const kev = finding.kev_state === 'listed';
  if (finding.os_build_verdict === 'fixed') return 'fixed_build';
  if (
    finding.location_path !== '' &&
    policy.exclude_path_globs.some((glob) => matchLicenseGlob(glob, finding.location_path))
  ) {
    return 'excluded_path';
  }
  if (policy.honor_vex_not_affected && finding.vex_not_affected) return 'vex_not_affected';
  if (policy.skip_p2_not_exploitable && finding.not_exploitable && !kev) return 'not_exploitable';
  if (
    policy.require_fix_available &&
    finding.fixed_versions.length === 0 &&
    finding.fixed_os_builds.length === 0 &&
    !(policy.bypass_fix_gate_for_kev && kev)
  ) {
    return 'no_fix_available';
  }
  const severity = finding.effective_severity ?? finding.original_severity;
  if (finding.original_severity === null || severity === null) return 'severity_unknown';
  if (
    isLowerSeverity(severity, policy.min_severity) &&
    !(policy.kev_bypasses_min_severity && kev)
  ) {
    return 'below_min_severity';
  }
  return null;
}

const LABEL_MAX = 220;

export interface TicketGroup {
  readonly key: string;
  /** What the ticket is about, on one line. It is the ticket's summary. */
  readonly label: string;
}

/**
 * The ticket a finding belongs to. The key holds the original severity, so a rating that lowers the
 * current one never moves a finding. Every part of it is encoded, so no two groups can join up, and
 * a missing owner is not a team called "unowned".
 */
export function ticketGroup(
  mode: TicketingGroupingMode,
  finding: Pick<
    TicketingFinding,
    | 'vuln_id'
    | 'cloud_resource_id'
    | 'resource_name'
    | 'resource_group'
    | 'cloud_project'
    | 'owner_team'
    | 'package_name'
    | 'location_path'
  >,
  original: Severity,
  detected: string
): TicketGroup {
  const { resource_group: group, owner_team: owner } = finding;
  const [parts, before, subject, after]: [unknown[], string, string, string] =
    mode === 'per_resource_severity_date'
      ? [
          group === null
            ? ['resource', finding.cloud_resource_id, original, detected]
            : ['group', finding.cloud_project, group, original, detected],
          `${original[0]!.toUpperCase()}${original.slice(1)} vulnerabilities on `,
          `${finding.cloud_project} / ${group ?? finding.resource_name}`,
          `, first detected ${detected}`,
        ]
      : mode === 'per_owner_remediation_unit'
        ? [
            [owner, packageKey(finding.package_name)],
            'Vulnerable ',
            `${finding.package_name} owned by ${owner ?? '(no recorded owner)'}`,
            '',
          ]
        : [
            [
              finding.vuln_id,
              finding.cloud_resource_id,
              packageKey(finding.package_name),
              finding.location_path,
            ],
            `${finding.vuln_id} in `,
            `${finding.package_name} on ${finding.resource_name}`,
            '',
          ];
  const key = sha256([mode, ...parts]);
  const name = plainLine(subject);
  const room = LABEL_MAX - before.length - after.length;
  // A cut name ends in part of the key, so two long names never read the same.
  const shown =
    name.length <= room
      ? name
      : `${name.slice(0, room - 13).toWellFormed()}... #${key.slice(0, 8)}`;
  return { key, label: `${before}${shown}${after}` };
}

/** A label that finds the ticket again in Jira. The same policy, group and part always give it. */
export const ticketMarker = (policyId: string, groupKey: string, partIndex: number): string =>
  `panoptes-${sha256([policyId, groupKey, partIndex]).slice(0, 24)}`;

/** What a ticket shows about one finding. */
export interface TicketItem {
  readonly vuln_id: string;
  readonly claimed_as: readonly string[];
  readonly cloud_resource_id: string | null;
  readonly resource_uid: string;
  readonly resource_name: string;
  readonly owner_team: string | null;
  readonly software_ids: readonly string[];
  readonly package_name: string;
  readonly installed_versions: readonly string[];
  readonly fixed_versions: readonly string[];
  readonly fixed_os_builds: readonly string[];
  readonly source_layer: ResourceSoftwareLayer;
  readonly location_path: string;
  readonly original_severity: Severity;
  readonly effective_severity: Severity | null;
  readonly kev_state: KevState;
  /** The day it was first detected, as YYYY-MM-DD in UTC. */
  readonly first_detected: string;
  /** The complete package list that last showed it, or the run that did when there is none. */
  readonly affected_at: Date;
  readonly state: TicketingItemState;
  readonly state_reason: string;
}

/** A stored finding on a ticket. */
export interface TrackedItem extends TicketItem {
  readonly id: string;
  readonly link_id: string;
  readonly state_changed_at: Date;
  /** Whether the ticket already lists it. */
  readonly listed: boolean;
}

export interface TrackedLink {
  readonly id: string;
  readonly group_key: string;
  readonly group_label: string;
  readonly part_index: number;
  readonly marker: string;
  readonly state: TicketingSyncLinkState;
  readonly external_issue_key: string | null;
  readonly original_severity: Severity;
  /** The level Jira last showed, or null when no mapped option matched. */
  readonly synced_severity: Severity | null;
  readonly kev_flagged: boolean;
  readonly manual_override_fields: readonly string[];
  readonly content_hash: string | null;
  readonly attachment_hash: string | null;
  /** Under a risk exception that has not run out. */
  readonly excepted: boolean;
  /** On another Jira site than the policy's sink points at now. Nothing is written to it. */
  readonly elsewhere: boolean;
  readonly closed_at: Date | null;
  /** When Jira last refused to create it. */
  readonly refused_at: Date | null;
}

/** What the inventory holds where a tracked finding was, for a finding that is no longer affected. */
export interface ItemEvidence {
  /** `unknown` when the resource's row is gone, which shows nothing about the resource. */
  readonly resource: 'live' | 'retired' | 'unknown';
  readonly snapshot_at: Date | null;
  /** Why a review leaves the resource or path out. */
  readonly hidden: 'excluded_resource' | 'sandbox' | 'excluded_path' | null;
  /** Every version of the package that is at the same path now. */
  readonly copies: readonly {
    readonly software_id: string;
    readonly version: string;
    /** Whether anyone checked this copy for vulnerabilities. */
    readonly checked: boolean;
    /** Whether a live claim still names the vulnerability for it. */
    readonly claimed: boolean;
  }[];
}

const NO_EVIDENCE: ItemEvidence = {
  resource: 'unknown',
  snapshot_at: null,
  hidden: null,
  copies: [],
};

export interface ItemVerdict {
  readonly state: TicketingItemState;
  readonly reason: string;
}

export const isDone = (state: TicketingItemState): boolean =>
  state === 'resolved' || state === 'resource_retired';

/**
 * The state of a tracked finding. It is resolved only on proof: the running build has the fix, or a
 * complete package list newer than the one that showed it has the package gone or at a version that
 * was checked. A fixed version that only another account names is no proof. Anything else leaves it
 * unresolved, so missing data never closes a ticket.
 */
export function evaluateItem(input: {
  readonly item: TicketItem;
  readonly finding: TicketingFinding | null;
  readonly skipped: TicketingSkipReason | null;
  readonly moved: boolean;
  readonly evidence: ItemEvidence;
  readonly now: Date;
}): ItemVerdict {
  const { item, finding, skipped, evidence, now } = input;
  if (finding !== null) {
    if (skipped === 'fixed_build') return { state: 'resolved', reason: 'os_build_fixed' };
    // An old build report no longer proves the fix, but it doesn't show that the host lost it.
    if (item.state_reason === 'os_build_fixed' && finding.os_build_fix_aged) {
      return { state: 'resolved', reason: 'os_build_fixed' };
    }
    if (skipped !== null) return { state: 'filtered_by_policy', reason: skipped };
    return input.moved
      ? { state: 'moved', reason: 'group_changed' }
      : { state: 'open', reason: 'affected' };
  }
  if (evidence.resource === 'retired') {
    return { state: 'resource_retired', reason: 'resource_retired' };
  }
  if (evidence.copies.some((copy) => copy.claimed)) {
    return { state: 'filtered_by_policy', reason: evidence.hidden ?? 'left_out' };
  }
  // A retired resource that is listed again has to prove its fix like any other.
  if (item.state === 'resolved' || (isDone(item.state) && evidence.resource === 'unknown')) {
    return { state: item.state, reason: item.state_reason };
  }
  if (evidence.copies.some((copy) => item.software_ids.includes(copy.software_id))) {
    return { state: 'withdrawn_claim', reason: 'claim_withdrawn' };
  }
  const { snapshot_at: listed } = evidence;
  const proves =
    evidence.resource === 'live' &&
    listed !== null &&
    listed > item.affected_at &&
    listed.getTime() >= now.getTime() - SNAPSHOT_PROOF_MAX_DAYS * DAY_MS;
  if (!proves) return { state: 'open', reason: 'not_confirmed' };
  if (evidence.copies.length === 0) return { state: 'resolved', reason: 'package_removed' };
  return evidence.copies.every((copy) => copy.checked)
    ? { state: 'resolved', reason: 'version_changed' }
    : { state: 'open', reason: 'not_checked' };
}

/** Finds each tracked item's finding, by its id first, then by another id of the same one. */
function matchFindings(
  items: readonly TrackedItem[],
  findings: readonly TicketingFinding[]
): ReadonlyMap<string, TicketingFinding> {
  // By package name and by catalog id, because a package can be renamed in the catalog.
  const places = (
    resource: string,
    entry: Pick<TicketItem, 'location_path' | 'package_name' | 'software_ids'>
  ) =>
    [`name ${packageKey(entry.package_name)}`, ...entry.software_ids].map((what) =>
      JSON.stringify([resource, entry.location_path, what])
    );
  const byPlace = new Map<string, TicketingFinding[]>();
  for (const finding of findings) {
    for (const key of places(finding.cloud_resource_id, finding)) {
      const here = byPlace.get(key);
      if (here === undefined) byPlace.set(key, [finding]);
      else here.push(finding);
    }
  }
  const matched = new Map<string, TicketingFinding>();
  for (const item of items) {
    if (item.cloud_resource_id === null) continue;
    const here = places(item.cloud_resource_id, item).flatMap((key) => byPlace.get(key) ?? []);
    const found =
      here.find((finding) => finding.vuln_id === item.vuln_id) ??
      here.find((finding) => finding.vulnerability_ids.includes(item.vuln_id)) ??
      here.find((finding) => finding.claimed_as.every((id) => item.claimed_as.includes(id)));
    if (found !== undefined) matched.set(item.id, found);
  }
  return matched;
}

/** A finding that has no ticket yet. */
export interface NewFinding {
  readonly finding: TicketingFinding;
  readonly item: TicketItem;
  /** The stored item it takes over from, when it came back after its ticket was closed for good. */
  readonly replaces: string | null;
}

export interface TrackedChange {
  readonly before: TrackedItem;
  readonly after: TicketItem;
  readonly finding: TicketingFinding | null;
}

/** What to do with a ticket Jira has. */
export interface TicketWork {
  readonly link: TrackedLink;
  readonly tracked: readonly TrackedChange[];
  readonly added: readonly NewFinding[];
  readonly action: 'close' | 'reopen' | 'none';
  /** The level to lower the ticket to, or null to leave it. */
  readonly severity: Severity | null;
  /** The level the inventory has now, when Jira shows a lower one. Only a person raises it. */
  readonly raised: Severity | null;
  readonly raise_kev: boolean;
}

/** A ticket to create. `link` is set when an earlier attempt left a row and no ticket. */
export interface CreateWork {
  readonly link: TrackedLink | null;
  readonly group_key: string;
  readonly label: string;
  readonly part_index: number;
  readonly original_severity: Severity;
  readonly severity: Severity;
  readonly facts: TicketFacts;
  readonly tracked: readonly TrackedChange[];
  readonly added: readonly NewFinding[];
}

export interface TicketingPlan {
  /** Every affected finding the inventory has, ticketed or not. */
  readonly finding_count: number;
  readonly tracked_count: number;
  readonly skipped: Readonly<Record<string, number>>;
  readonly tickets: readonly TicketWork[];
  /** Worst first, so a cap on creates leaves the least urgent for later. Refused ones come last. */
  readonly creates: readonly CreateWork[];
  /** Items of a ticket that was never created, which no longer need one. */
  readonly superseded: readonly string[];
}

const itemFrom = (
  finding: TicketingFinding,
  original: Severity,
  detected: string,
  now: Date
): TicketItem => ({
  vuln_id: finding.vuln_id,
  claimed_as: finding.claimed_as,
  cloud_resource_id: finding.cloud_resource_id,
  resource_uid: finding.resource_uid,
  resource_name: finding.resource_name,
  owner_team: finding.owner_team,
  software_ids: finding.software_ids,
  package_name: finding.package_name,
  installed_versions: finding.installed_versions,
  fixed_versions: finding.fixed_versions,
  fixed_os_builds: finding.fixed_os_builds,
  source_layer: finding.source_layer,
  location_path: finding.location_path,
  original_severity: original,
  effective_severity: severityNow(original, finding),
  kev_state: finding.kev_state,
  first_detected: detected,
  affected_at: finding.snapshot_at ?? now,
  state: 'open',
  state_reason: 'affected',
});

/**
 * How severe a tracked finding is now. Only a rating or the running build makes it less than it was
 * when it got its ticket: a scanner that lowers its own claim does not.
 */
function severityNow(original: Severity, finding: TicketingFinding): Severity | null {
  const { original_severity: claimed, effective_severity: effective, lowers_to: target } = finding;
  if (claimed === null || effective === null) return null;
  const worst = isLowerSeverity(original, claimed) ? claimed : original;
  return target !== null && isLowerSeverity(target, worst) ? target : worst;
}

function refreshed(
  item: TrackedItem,
  finding: TicketingFinding | null,
  verdict: ItemVerdict
): TicketItem {
  const seen: Partial<TicketItem> =
    finding === null
      ? {}
      : {
          claimed_as: union([item.claimed_as, finding.claimed_as]),
          resource_name: finding.resource_name,
          owner_team: finding.owner_team,
          software_ids: finding.software_ids,
          installed_versions: finding.installed_versions,
          fixed_versions: finding.fixed_versions,
          fixed_os_builds: finding.fixed_os_builds,
          effective_severity: severityNow(item.original_severity, finding),
          kev_state: finding.kev_state,
          affected_at:
            finding.snapshot_at === null
              ? item.affected_at
              : new Date(Math.max(item.affected_at.getTime(), finding.snapshot_at.getTime())),
        };
  return { ...item, ...seen, state: verdict.state, state_reason: verdict.reason };
}

const yesNo = (answers: readonly YesNoUnknown[]): YesNoUnknown =>
  answers.includes('yes') ? 'yes' : answers.includes('unknown') ? 'unknown' : 'no';

function ticketFacts(findings: readonly TicketingFinding[], severity: Severity): TicketFacts {
  const kev = yesNo(
    findings.map(({ kev_state: state }) =>
      state === 'listed' ? 'yes' : state === 'not_listed' ? 'no' : 'unknown'
    )
  );
  const publicFacing = yesNo(
    findings.map(({ exposure }) =>
      exposure === 'public' ? 'yes' : exposure === 'unknown' ? 'unknown' : 'no'
    )
  );
  const levels = findings.map((finding) => finding.trust_level);
  const riskiest = TRUST_LEVELS.find((level) => levels.includes(level)) ?? null;
  return {
    severity,
    owner_teams: [...new Set(findings.map((finding) => finding.owner_team))],
    risk_score: Math.max(...findings.map((finding) => finding.risk_score)),
    kev,
    public_facing: publicFacing,
    urgent_sla: findings.some((finding) => finding.urgent_sla)
      ? 'yes'
      : kev === 'unknown' || publicFacing === 'unknown'
        ? 'unknown'
        : 'no',
    // An unclassified resource could be the riskiest one, unless that level is already present.
    trust_level: levels.includes(null) && riskiest !== TRUST_LEVELS[0] ? null : riskiest,
  };
}

/** Whether Jira shows two levels as the same option, so that going from one to the other is no change. */
const sameOption = (mapping: JiraFieldMapping, a: Severity, b: Severity): boolean =>
  mapping.severity_options !== undefined &&
  sameJiraOption(mapping.severity_options[a], mapping.severity_options[b]);

const later = (a: string, b: string): string => (a > b ? a : b);
const compareText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * Plans one policy's run. A tracked finding never changes ticket: a new rating, owner or group only
 * changes its state. New findings join the open ticket of their group while it shows a severity that
 * covers them. Otherwise they open another part.
 */
export function planTicketing(input: {
  readonly policy: TicketingPolicySettings;
  readonly links: readonly TrackedLink[];
  /** Every item that was not superseded. */
  readonly items: readonly TrackedItem[];
  readonly findings: readonly TicketingFinding[];
  readonly evidence: ReadonlyMap<string, ItemEvidence>;
  readonly now: Date;
}): TicketingPlan {
  const { policy, now } = input;
  const links = new Map(input.links.map((link) => [link.id, link]));
  const matched = matchFindings(input.items, input.findings);
  const ticketed = new Set(matched.values());
  const skipped: Record<string, number> = {};
  const fresh: {
    finding: TicketingFinding;
    original: Severity;
    detected: string;
    replaces: string | null;
  }[] = [];
  for (const finding of input.findings) {
    if (ticketed.has(finding)) continue;
    const reason = skipReason(finding, policy);
    if (reason !== null) skipped[reason] = (skipped[reason] ?? 0) + 1;
    else {
      fresh.push({
        finding,
        original: finding.original_severity!,
        detected: utcDate(finding.first_detected_at),
        replaces: null,
      });
    }
  }

  const tracked = new Map<string, TrackedChange[]>();
  const reopening = new Set<string>();
  const superseded: string[] = [];
  const canReopen = (link: TrackedLink): boolean =>
    link.state === 'closed_by_automation' &&
    !link.elsewhere &&
    policy.reopen_window_days > 0 &&
    link.closed_at !== null &&
    now.getTime() - link.closed_at.getTime() <= policy.reopen_window_days * DAY_MS;
  for (const item of input.items) {
    const link = links.get(item.link_id);
    if (link === undefined) continue;
    const finding = matched.get(item.id) ?? null;
    const reason = finding === null ? null : skipReason(finding, policy);
    let verdict = evaluateItem({
      item,
      finding,
      skipped: reason,
      moved:
        finding !== null &&
        finding.original_severity !== null &&
        ticketGroup(
          policy.grouping_mode,
          { ...finding, vuln_id: item.vuln_id, package_name: item.package_name },
          finding.original_severity,
          item.first_detected
        ).key !== link.group_key,
      evidence: input.evidence.get(item.id) ?? NO_EVIDENCE,
      now,
    });
    const wantsTicket = finding !== null && reason === null && !isDone(verdict.state);
    if (link.state === 'create_failed' && (!wantsTicket || verdict.state === 'moved')) {
      if (wantsTicket) {
        fresh.push({
          finding,
          original: finding.original_severity!,
          detected: utcDate(finding.first_detected_at),
          replaces: item.id,
        });
      } else {
        superseded.push(item.id);
      }
      continue;
    }
    // A person who closed a ticket accepted the open findings it listed. One it never listed, or that
    // was fixed and came back, is new.
    const cameBack =
      !isDone(verdict.state) &&
      (link.state === 'closed_by_automation' ||
        (link.state === 'closed_manual' && (isDone(item.state) || !item.listed)));
    if (cameBack) {
      if (!wantsTicket) {
        if (isDone(item.state) && finding === null) {
          verdict = { state: item.state, reason: item.state_reason };
        }
      } else if (canReopen(link)) {
        reopening.add(link.id);
      } else {
        fresh.push({
          finding,
          original: finding.original_severity!,
          detected: later(
            utcDate(finding.first_detected_at),
            // The day of the close can be read from Jira again after a restore, so the marker of the
            // new ticket stays the same.
            link.state === 'closed_by_automation' && link.closed_at !== null
              ? utcDate(link.closed_at)
              : isDone(item.state)
                ? utcDate(item.state_changed_at)
                : ''
          ),
          replaces: item.id,
        });
        continue;
      }
    }
    const change = { before: item, after: refreshed(item, finding, verdict), finding };
    const members = tracked.get(link.id);
    if (members === undefined) tracked.set(link.id, [change]);
    else members.push(change);
  }

  const wanted = (severity: Severity, current: Severity | null): Severity =>
    policy.allow_lower_only_writeback && current !== null && isLowerSeverity(current, severity)
      ? current
      : severity;
  const covers = (link: TrackedLink, severity: Severity): boolean => {
    if (link.state === 'create_failed') return true;
    const shown =
      link.synced_severity ??
      (policy.field_mapping.severity_field_id === undefined ? link.original_severity : null);
    return shown !== null && !isLowerSeverity(shown, severity);
  };
  const joinable: readonly TicketingSyncLinkState[] = [
    'creating',
    'create_unknown',
    'create_failed',
    'open',
  ];
  const byGroup = new Map<string, TrackedLink[]>();
  for (const link of [...input.links].sort((a, b) => a.part_index - b.part_index)) {
    const parts = byGroup.get(link.group_key);
    if (parts === undefined) byGroup.set(link.group_key, [link]);
    else parts.push(link);
  }
  const added = new Map<string, NewFinding[]>();
  const opened = new Map<string, { group: TicketGroup; part_index: number; added: NewFinding[] }>();
  const order = (item: TicketItem): string =>
    JSON.stringify([
      item.vuln_id,
      item.package_name,
      item.resource_uid,
      item.cloud_resource_id,
      item.location_path,
    ]);
  const entries = fresh
    .map(({ finding, original, detected, replaces }) => ({
      finding,
      replaces,
      item: itemFrom(finding, original, detected, now),
      group: ticketGroup(policy.grouping_mode, finding, original, detected),
    }))
    .sort((a, b) => compareText(order(a.item), order(b.item)));
  for (const { finding, item, replaces, group } of entries) {
    const severity = wanted(item.original_severity, item.effective_severity);
    const parts = byGroup.get(group.key) ?? [];
    const link = parts.find(
      (part) =>
        (joinable.includes(part.state) || reopening.has(part.id)) &&
        !part.excepted &&
        !part.elsewhere &&
        covers(part, severity) &&
        (tracked.get(part.id)?.length ?? 0) + (added.get(part.id)?.length ?? 0) <
          TICKET_FINDINGS_MAX
    );
    if (link !== undefined) {
      const joined = added.get(link.id);
      if (joined === undefined) added.set(link.id, [{ finding, item, replaces }]);
      else joined.push({ finding, item, replaces });
      continue;
    }
    let part = Math.max(0, ...parts.map((existing) => existing.part_index)) + 1;
    let slot = opened.get(`${group.key} ${part}`);
    while (slot !== undefined && slot.added.length >= TICKET_FINDINGS_MAX) {
      part += 1;
      slot = opened.get(`${group.key} ${part}`);
    }
    if (slot === undefined) {
      opened.set(`${group.key} ${part}`, {
        group,
        part_index: part,
        added: [{ finding, item, replaces }],
      });
    } else {
      slot.added.push({ finding, item, replaces });
    }
  }

  const creates: CreateWork[] = [];
  const create = (
    link: TrackedLink | null,
    group: TicketGroup,
    partIndex: number,
    changes: readonly TrackedChange[],
    joined: readonly NewFinding[]
  ) => {
    const findings = [
      ...changes.flatMap(({ finding }) => finding ?? []),
      ...joined.map((n) => n.finding),
    ];
    const items = [...changes.map(({ after }) => after), ...joined.map(({ item }) => item)];
    const original = highestSeverity(items.map((item) => item.original_severity));
    if (original === null) return;
    const current = items.some((item) => item.effective_severity === null)
      ? null
      : highestSeverity(items.map((item) => item.effective_severity));
    const severity = wanted(highestSeverity([original, current ?? original])!, current);
    creates.push({
      link,
      group_key: group.key,
      label: group.label,
      part_index: partIndex,
      original_severity: original,
      severity,
      facts: ticketFacts(findings, severity),
      tracked: changes,
      added: joined,
    });
  };
  for (const { group, part_index: part, added: joined } of opened.values()) {
    create(null, group, part, [], joined);
  }

  const tickets: TicketWork[] = [];
  for (const link of input.links) {
    const changes = tracked.get(link.id) ?? [];
    const joined = added.get(link.id) ?? [];
    if (link.state === 'create_failed') {
      create(
        link,
        { key: link.group_key, label: link.group_label },
        link.part_index,
        changes,
        joined
      );
      continue;
    }
    if (changes.length === 0 && joined.length === 0) continue;
    const left = [...changes.map(({ after }) => after), ...joined.map(({ item }) => item)].filter(
      (item) => !isDone(item.state)
    );
    const reopen = reopening.has(link.id);
    const active = (link.state === 'open' || reopen) && !link.elsewhere;
    const current = left.some((item) => item.effective_severity === null)
      ? null
      : highestSeverity(left.map((item) => item.effective_severity));
    const { severity_field_id: severityField, kev_field_id: kevField } = policy.field_mapping;
    const differs =
      active &&
      severityField !== undefined &&
      !link.excepted &&
      !link.manual_override_fields.includes(severityField) &&
      link.synced_severity !== null &&
      current !== null &&
      !sameOption(policy.field_mapping, current, link.synced_severity)
        ? { shown: link.synced_severity, current }
        : null;
    tickets.push({
      link,
      tracked: changes,
      added: joined,
      action: reopen
        ? 'reopen'
        : link.state === 'open' &&
            !link.elsewhere &&
            left.length === 0 &&
            policy.auto_close_resolved
          ? 'close'
          : 'none',
      severity:
        differs !== null &&
        policy.allow_lower_only_writeback &&
        isLowerSeverity(differs.current, differs.shown)
          ? differs.current
          : null,
      raised:
        differs !== null && isLowerSeverity(differs.shown, differs.current)
          ? differs.current
          : null,
      raise_kev:
        active &&
        kevField !== undefined &&
        !link.kev_flagged &&
        !link.manual_override_fields.includes(kevField) &&
        left.some((item) => item.kev_state === 'listed'),
    });
  }
  // One that Jira refused before comes after the others, the longest ago first, so that a few it
  // always refuses can't hold up the rest.
  creates.sort(
    (a, b) =>
      (a.link?.refused_at?.getTime() ?? 0) - (b.link?.refused_at?.getTime() ?? 0) ||
      Number(b.facts.kev === 'yes') - Number(a.facts.kev === 'yes') ||
      rank(b.severity) - rank(a.severity) ||
      compareText(a.label, b.label) ||
      compareText(a.group_key, b.group_key) ||
      a.part_index - b.part_index
  );
  tickets.sort(
    (a, b) =>
      compareText(a.link.group_label, b.link.group_label) ||
      compareText(a.link.group_key, b.link.group_key) ||
      a.link.part_index - b.link.part_index
  );
  return {
    finding_count: input.findings.length,
    tracked_count:
      input.items.length -
      superseded.length -
      fresh.filter(({ replaces }) => replaces !== null).length,
    skipped,
    tickets,
    creates,
    superseded: superseded.sort(),
  };
}
