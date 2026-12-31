import { createHash, randomUUID } from 'node:crypto';
import {
  type DependabotAlert,
  type FindingStatus,
  PanoptesError,
  SEVERITIES,
  type Severity,
  fingerprint,
  providerSnapshotSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { acceptedSeverity, DEPENDABOT_RULE, reviewAcceptance, setStatus } from './findings.js';
import { repositoryAsset } from './intake.js';
import {
  type ActiveSuppressionRule,
  isFixtureManifestPath,
  loadActiveSuppressions,
  loweredSeverity,
  matchWorkspaceSuppression,
  recordSuppressionHits,
} from './suppressions-match.js';

type Snapshot = {
  source: string;
  repository: string;
  checkedAt: Date;
  alerts: DependabotAlert[];
};

type Change = DependabotAlert & {
  prior_state: DependabotAlert['state'] | null;
  finding_id: string | null;
};

const system = { kind: 'system' } as const;

async function syncFindings(
  db: TransactionSql,
  snapshot: Snapshot,
  changes: Change[],
  missing: string[],
  activeSuppressions: readonly ActiveSuppressionRule[]
) {
  const { repository, checkedAt } = snapshot;
  const linked = changes.filter((alert) => alert.finding_id || alert.state === 'open');
  // Lock all affected tickets in the same order as a group decision. This
  // includes missing rows, which can share a group with changed alerts.
  const ids = linked.flatMap((a) => (a.finding_id ? [a.finding_id] : [])).concat(missing);
  if (ids.length)
    await db`select id from findings where id=any(${ids}::uuid[]) order by id for update`;
  if (missing.length)
    await db`update findings set evidence=evidence||'{"missing":true}'::jsonb
      where id=any(${missing}::uuid[])`;
  if (!linked.length) return;
  const suppressionHits = new Map<string, number>();
  const autoFalsePositives: { id: string; reason: string }[] = [];
  const asset = await repositoryAsset(db, repository, checkedAt);
  const items: {
    id: string;
    key: string;
    title: string;
    severity: Severity;
    location: { path: string };
    evidence: Record<string, string | number | boolean>;
  }[] = [];
  for (const alert of linked) {
    const fixtureManifest = isFixtureManifestPath(alert.manifest_path);
    let effectiveSeverity: Severity = fixtureManifest
      ? loweredSeverity(alert.severity, 'low')
      : alert.severity;
    const matchedSuppression =
      alert.state === 'open'
        ? matchWorkspaceSuppression(
            {
              repoName: repository,
              source: 'scanner',
              ruleId: DEPENDABOT_RULE,
              path: alert.manifest_path,
              severity: effectiveSeverity,
            },
            activeSuppressions,
            checkedAt
          )
        : null;
    if (matchedSuppression !== null) {
      suppressionHits.set(
        matchedSuppression.id,
        (suppressionHits.get(matchedSuppression.id) ?? 0) + 1
      );
      if (
        matchedSuppression.action === 'lower_severity' &&
        matchedSuppression.target_severity !== null
      ) {
        effectiveSeverity = loweredSeverity(effectiveSeverity, matchedSuppression.target_severity);
      }
    }
    // A previously closed alert gets a ticket only if we actually observe it open.
    // Open dependabot_alerts rows require a non-null finding_id (0053 check constraint), so
    // suppress_at_scan and auto_false_positive file and immediately mark the finding false_positive.
    alert.finding_id ??= randomUUID();
    const evidence: Record<string, string | number | boolean> = {
      provider: 'dependabot',
      repository,
      number: alert.number,
      package_name: alert.package_name,
      ecosystem: alert.ecosystem,
      state: alert.state,
      updated_at: alert.updated_at,
      missing: false,
      ...(fixtureManifest ? { fixture_manifest: true } : {}),
    };
    if (matchedSuppression !== null) {
      evidence.suppression_rule_id = matchedSuppression.id;
      evidence.suppression_action = matchedSuppression.action;
      evidence.suppression_reason = matchedSuppression.reason.slice(0, 500);
      if (
        matchedSuppression.action === 'auto_false_positive' ||
        matchedSuppression.action === 'suppress_at_scan'
      ) {
        evidence.suppressed_by = 'workspace_rule';
        autoFalsePositives.push({
          id: alert.finding_id,
          reason:
            `Workspace suppression (${matchedSuppression.name}): ${matchedSuppression.reason}`.slice(
              0,
              1_900
            ),
        });
      }
    }
    items.push({
      id: alert.finding_id,
      key: fingerprint({
        source: 'scanner',
        ruleId: DEPENDABOT_RULE,
        assetKey: asset.key,
        anchor: String(alert.number),
      }),
      title: `Dependabot #${alert.number} · ${repository} · ${alert.package_name}`,
      severity: effectiveSeverity,
      location: { path: alert.manifest_path },
      evidence,
    });
  }

  if (items.length > 0) {
    const accepted = await db<{ id: string; severity: Severity }[]>`select id,severity from findings
      where id=any(${items.map((item) => item.id)}::uuid[]) and status='accepted_risk'`;
    const byId = new Map(items.map((item) => [item.id, item]));
    for (const { id, severity: before } of accepted) {
      const item = byId.get(id);
      if (!item) continue;
      // A closed alert can carry another severity, such as the raw one of an alert that a rule had
      // lowered. Only an open alert says something about the risk that was accepted.
      item.severity =
        item.evidence.state === 'open'
          ? await acceptedSeverity(db, { id, before, after: item.severity })
          : before;
    }
    const updated = await db`insert into findings as f
        (id,asset_id,fingerprint,source,rule_id,title,severity,location,evidence,first_seen_at,last_seen_at)
      select id,${asset.id},key,'scanner',${DEPENDABOT_RULE},title,severity,location,evidence,${checkedAt},${checkedAt}
        from jsonb_to_recordset(${db.json(items)}) as item
          (id uuid,key text,title text,severity text,location jsonb,evidence jsonb)
      on conflict(fingerprint) do update set
        title=excluded.title,severity=excluded.severity,location=excluded.location,evidence=excluded.evidence,
        last_seen_at=greatest(f.last_seen_at,excluded.last_seen_at)
      where f.id=excluded.id and f.asset_id=excluded.asset_id
        and f.rule_id=excluded.rule_id and f.source=excluded.source`;
    if (updated.count !== items.length)
      throw new PanoptesError('conflict', 'Dependabot finding identity changed.');
    for (const { id, severity: before } of accepted) {
      const [stored] = await db<{ status: FindingStatus; severity: Severity }[]>`
        select status,severity from findings where id=${id}`;
      if (!stored) continue;
      await reviewAcceptance(
        db,
        { id, status: stored.status, before, after: stored.severity },
        checkedAt
      );
    }
  }
  if (autoFalsePositives.length > 0) {
    for (const entry of autoFalsePositives) {
      const [eligible] = await db<{ id: string }[]>`select f.id from findings f
        where f.id=${entry.id} and f.status in ('open', 'awaiting_promotion')
          and not exists (select 1 from finding_comments c where c.finding_id=f.id and c.author_kind<>'system')`;
      if (eligible) {
        await setStatus(db, [eligible.id], 'false_positive', entry.reason, system, checkedAt);
      }
    }
  }
  await recordSuppressionHits(db, suppressionHits, checkedAt);

  // Dismissal and disappearance say nothing about a local decision. An open
  // replay must not undo a manual fix. Only an actual GitHub recurrence can.
  const filedIds = new Set(items.map((item) => item.id));
  const closing = linked.filter(
    (a) =>
      a.finding_id && filedIds.has(a.finding_id) && a.state === 'fixed' && a.prior_state !== 'fixed'
  );
  const reopening = linked.filter(
    (a) =>
      a.finding_id &&
      filedIds.has(a.finding_id) &&
      a.state === 'open' &&
      a.prior_state &&
      a.prior_state !== 'open'
  );
  if (closing.length) {
    const eligible = await db<{ id: string }[]>`select f.id from findings f
      where f.id=any(${closing.map((a) => a.finding_id)}::uuid[]) and f.status='open'
        and f.owner_account_id is null
        and not exists (select 1 from finding_comments c where c.finding_id=f.id and c.author_kind<>'system')
        and not exists (select 1 from workflow_exceptions x where x.finding_id=f.id)
        and not exists (select 1 from sharing_events s where s.finding_id=f.id)
        and not exists (select 1 from workflow_ticket_meta m where m.kind='finding' and m.id=f.id
          and (m.due_days is not null or cardinality(m.labels)>0))`;
    if (eligible.length)
      await setStatus(
        db,
        eligible.map((row) => row.id),
        'fixed',
        'GitHub marked the Dependabot alert fixed.',
        system,
        checkedAt
      );
  }
  if (reopening.length) {
    // A GitHub recurrence can predate our observation of its earlier fix.
    // A local decision still takes precedence over an older upstream report.
    const eligible = await db<{ id: string }[]>`select f.id from findings f
      join jsonb_to_recordset(${db.json(reopening)}) as item(finding_id uuid,updated_at timestamptz)
        on item.finding_id=f.id
      where f.status='fixed' and (f.resolved_at<item.updated_at or not exists
        (select 1 from finding_comments c where c.finding_id=f.id and c.author_kind<>'system'))`;
    if (eligible.length)
      await setStatus(
        db,
        eligible.map((row) => row.id),
        'open',
        'GitHub reopened the Dependabot alert.',
        system,
        checkedAt
      );
  }
}

/** The caller holds a valid feed claim. Commit all rows, links, checkpoint and
 * audit together. This is a worker helper, never a callable write capability. */
export async function saveDependabotSnapshot(db: TransactionSql, input: Snapshot): Promise<number> {
  const { source, repository, checkedAt } = input;
  const parsed = providerSnapshotSchema.safeParse({
    version: 1,
    provider: 'dependabot',
    source,
    repository,
    observed_at: checkedAt.toJSON(),
    alerts: input.alerts,
  });
  if (
    !parsed.success ||
    !('alerts' in parsed.data) ||
    source !==
      'provider-dependabot-' + createHash('sha256').update(repository).digest('hex').slice(0, 16)
  )
    throw new PanoptesError('invalid_input', 'Invalid Dependabot snapshot.');
  const { alerts } = parsed.data;
  const [feed] = await db<
    { collected_through: Date | null; invalid_asset: boolean }[]
  >`select collected_through, exists(select 1 from assets
      where key=${'repo:' + repository} and (kind<>'repo' or retired_at is not null or parent_id is not null))
      as invalid_asset from provider_feeds
    where source=${source} and provider='dependabot' and configured and current_scope for update`;
  if (!feed) throw new PanoptesError('not_found', 'Dependabot feed unavailable.');
  if (feed.invalid_asset) throw new PanoptesError('conflict', 'Dependabot repository unavailable.');
  const prior = feed.collected_through;
  if (prior && prior > checkedAt) throw new PanoptesError('conflict', 'Older Dependabot snapshot.');

  // Compare the upstream timestamps in PostgreSQL at full precision. A changed
  // record with the same GitHub timestamp is ambiguous. Reject the entire read.
  const byNumber = new Map(alerts.map((a) => [a.number, a]));
  const revisions = await db<
    {
      number: number;
      prior_state: DependabotAlert['state'] | null;
      finding_id: string | null;
      invalid: boolean | null;
    }[]
  >`select i.number,p.state as prior_state,p.finding_id,
      p.last_seen_at>${checkedAt} or p.created_at<>i.created_at or p.updated_at>i.updated_at or
      (p.updated_at=i.updated_at and (p.state,p.package_name,p.ecosystem,p.manifest_path,p.severity)
        is distinct from (i.state,i.package_name,i.ecosystem,i.manifest_path,i.severity)) as invalid
    from jsonb_populate_recordset(null::dependabot_alerts,${db.json(alerts)}) i
    left join dependabot_alerts p on p.source=${source} and p.number=i.number
    where p.number is null or p.missing or p.last_seen_at>${checkedAt} or
      (p.state,p.package_name,p.ecosystem,p.manifest_path,p.severity,p.created_at,p.updated_at)
        is distinct from (i.state,i.package_name,i.ecosystem,i.manifest_path,i.severity,i.created_at,i.updated_at)`;
  const changes = revisions.map(({ number, prior_state, finding_id, invalid }) => {
    const alert = byNumber.get(number);
    if (invalid || !alert)
      throw new PanoptesError('conflict', 'Inconsistent Dependabot alert revision.');
    return { ...alert, prior_state, finding_id };
  });

  // The feed checkpoint is the last observation of every present row. Freeze
  // that date only on disappearance, avoiding a rewrite of all history per poll.
  const absent = await db<{ finding_id: string | null; last_seen_at: Date }[]>`
    update dependabot_alerts set missing=true,last_seen_at=greatest(last_seen_at,${prior})
    where source=${source} and not missing and not(number=any(${[...byNumber.keys()]}::int[]))
    returning finding_id,last_seen_at`;
  if (
    absent.some((a) => a.last_seen_at > checkedAt) ||
    ((changes.length || absent.length) && prior?.getTime() === checkedAt.getTime())
  )
    throw new PanoptesError('conflict', 'Inconsistent Dependabot snapshot.');
  const missing = absent.flatMap((row) => (row.finding_id ? [row.finding_id] : []));
  const activeSuppressions = await loadActiveSuppressions(db, checkedAt);

  // Reconcile already-ingested open alerts whose upstream Dependabot record did not change, so
  // fixture manifest demotions and newly created workspace suppressions take effect on the next
  // poll without rewriting unchanged dependabot_alerts rows.
  const changedNumbers = new Set(changes.map((c) => c.number));
  const unchangedOpenNumbers = alerts
    .filter((a) => a.state === 'open' && !changedNumbers.has(a.number))
    .map((a) => a.number);
  const reconcile: Change[] = [];
  if (unchangedOpenNumbers.length > 0) {
    const existingOpen = await db<
      {
        number: number;
        finding_id: string;
        finding_severity: Severity;
        fixture_manifest: string | null;
        suppression_rule_id: string | null;
        has_human_comment: boolean;
      }[]
    >`
      select p.number, p.finding_id, f.severity as finding_severity,
             f.evidence->>'fixture_manifest' as fixture_manifest,
             f.evidence->>'suppression_rule_id' as suppression_rule_id,
             exists (
               select 1 from finding_comments c
               where c.finding_id = f.id and c.author_kind <> 'system'
             ) as has_human_comment
      from dependabot_alerts p
      join findings f on f.id = p.finding_id
      where p.source = ${source}
        and not p.missing
        and p.state = 'open'
        and f.status in ('open', 'awaiting_promotion')
        and p.number = any(${unchangedOpenNumbers}::int[])`;
    for (const row of existingOpen) {
      const alert = byNumber.get(row.number);
      if (!alert) continue;
      const fixture = isFixtureManifestPath(alert.manifest_path);
      let targetSeverity: Severity = fixture
        ? loweredSeverity(alert.severity, 'low')
        : alert.severity;
      const matched = matchWorkspaceSuppression(
        {
          repoName: repository,
          source: 'scanner',
          ruleId: DEPENDABOT_RULE,
          path: alert.manifest_path,
          severity: targetSeverity,
        },
        activeSuppressions,
        checkedAt
      );
      if (matched?.action === 'lower_severity' && matched.target_severity !== null) {
        targetSeverity = loweredSeverity(targetSeverity, matched.target_severity);
      }
      // Also true after an acceptance held the severity while GitHub reported a lower one.
      const needsLowerSeverity =
        SEVERITIES.indexOf(targetSeverity) < SEVERITIES.indexOf(row.finding_severity);
      const needsFixtureDemotion = fixture && row.fixture_manifest !== 'true';
      const needsAutoFalsePositive =
        matched !== null &&
        (matched.action === 'auto_false_positive' || matched.action === 'suppress_at_scan') &&
        !row.has_human_comment;
      const needsLoweringRule =
        matched !== null &&
        matched.action === 'lower_severity' &&
        matched.target_severity !== null &&
        row.suppression_rule_id !== matched.id;
      if (
        needsLowerSeverity ||
        needsFixtureDemotion ||
        needsAutoFalsePositive ||
        needsLoweringRule
      ) {
        reconcile.push({ ...alert, prior_state: 'open', finding_id: row.finding_id });
      }
    }
  }

  await syncFindings(db, input, [...changes, ...reconcile], missing, activeSuppressions);
  if (changes.length === 0) return 0;
  await db`insert into dependabot_alerts
    (source,number,state,package_name,ecosystem,manifest_path,severity,created_at,updated_at,last_seen_at,finding_id)
    select ${source},number,state,package_name,ecosystem,manifest_path,severity,created_at,updated_at,${checkedAt},finding_id
    from jsonb_populate_recordset(null::dependabot_alerts,${db.json(changes)})
    on conflict(source,number) do update set
      state=excluded.state,package_name=excluded.package_name,ecosystem=excluded.ecosystem,
      manifest_path=excluded.manifest_path,severity=excluded.severity,updated_at=excluded.updated_at,
      last_seen_at=excluded.last_seen_at,missing=false,finding_id=excluded.finding_id`;
  return changes.length;
}
