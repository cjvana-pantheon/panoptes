import {
  computeCircadianDistance,
  computeNormalizedEntropy,
  computeRobustMadZScore,
  detectBeaconingCadence,
  parseDuration,
  ruleListNames,
  type RuleCondition,
  type ListValueType,
  type RuleField,
  type RuleDocument,
  type FixtureEvent,
} from '@panoptes/core';
import type { EnrichedBaseline } from './baselines.js';
import {
  type DetectionRule,
  type Alerting,
  type JudgedEvent,
  asEvent,
  maxSeverity,
  targetSubjectKeyOf,
  userAgentSubjectKeyOf,
} from './engine.js';
import { type ListLookup, entryMatches, normaliseValue } from './lists.js';
import { isAddress } from './net.js';

export type LanguageRule = DetectionRule;
type Compilation = { ok: true; rule: LanguageRule } | { ok: false; issues: string[] };
export function compileRule(
  document: RuleDocument,
  options: { knownLists: ReadonlySet<string> }
): Compilation {
  const issues = ruleListNames(document)
    .filter((k) => !options.knownLists.has(k))
    .map((k) => 'Unknown list ' + k + '.');
  for (const test of document.tests ?? []) {
    if (test.events.some((e) => e.ip !== undefined && !isAddress(e.ip)))
      issues.push('Check the address in ' + test.name + '.');
  }
  if (issues.length) return { ok: false, issues };
  const { threshold, sequence, first_seen: first, anomaly } = document.match;
  const span = threshold?.window ?? sequence?.window ?? anomaly?.window ?? (first ? '90d' : '1h');
  const anomalyNeedsBaseline =
    anomaly !== undefined &&
    (anomaly.baseline_multiplier !== undefined ||
      anomaly.mad_zscore_min !== undefined ||
      anomaly.off_hours_circadian_min !== undefined ||
      anomaly.needs_history === true);
  return {
    ok: true,
    rule: {
      document,
      key: document.key,
      title: document.title,
      severity: document.severity,
      description: document.description,
      actions: document.events.actions,
      windowMs: parseDuration(span),
      needsBaseline: first !== undefined || anomalyNeedsBaseline,
      readsContext: document.alert.severity_for_team_admins !== undefined,
    },
  };
}
function matches(condition: RuleCondition, row: JudgedEvent, lookup: ListLookup) {
  const value = row[condition.field];
  if (condition.exists !== undefined)
    return condition.exists === (value !== null && (!Array.isArray(value) || value.length > 0));
  if (value === null) return false;
  const values = Array.isArray(value) ? value : [value];
  if (condition.equals !== undefined) return values.some((v) => v === condition.equals);
  if (condition.in !== undefined) return values.some((v) => condition.in?.includes(v));
  if (Array.isArray(value)) return false;
  if (condition.in_list !== undefined) return lookup(condition.in_list, value);
  if (condition.not_in_list !== undefined) return !lookup(condition.not_in_list, value);
  if (condition.prefix !== undefined)
    return typeof value === 'string' && value.startsWith(condition.prefix);
  if (typeof value !== 'number') return false;
  if (condition.lt !== undefined) return value < condition.lt;
  if (condition.gt !== undefined) return value > condition.gt;
  if (condition.lte !== undefined) return value <= condition.lte;
  return condition.gte !== undefined && value >= condition.gte;
}
const tuple = (...values: unknown[]) => JSON.stringify(values);
function distinctValueOf(row: JudgedEvent, fields: readonly RuleField[]): string | number | null {
  for (const field of fields) {
    const value = row[field];
    if (value !== null && !Array.isArray(value)) return value;
  }
  return null;
}
// Each record enters and leaves its subject's sliding window once. Keep index
// positions for ordered stages and counts for distinct fields, so large historical
// reviews do not rescan or re-append the full lookback for every match.
class ActivityWindow {
  private readonly rows: JudgedEvent[] = [];
  private readonly stages: number[][];
  private readonly totals = new Map<RuleField, Map<string | number, number>>();
  private readonly distinctSpecs: readonly (readonly RuleField[])[];
  private readonly distinctTotals: Map<string | number, number>[];
  private readonly sprayField: RuleField | undefined;
  private readonly sprayCounts: Map<string, number> | undefined;
  private readonly onExpire: ((row: JudgedEvent) => void) | undefined;
  private sprayTotal = 0;
  private spraySumCLogC = 0;
  private oldest = 0;
  private counted = 0;
  private included = 0;
  constructor(
    private readonly historyOnly: boolean,
    fields: readonly RuleField[],
    stages: number,
    options: {
      distinctSpecs?: readonly (readonly RuleField[])[];
      sprayField?: RuleField;
      onExpire?: (row: JudgedEvent) => void;
    } = {}
  ) {
    this.stages = Array.from({ length: stages }, () => []);
    for (const field of fields) this.totals.set(field, new Map());
    this.distinctSpecs = options.distinctSpecs ?? [];
    this.distinctTotals = this.distinctSpecs.map(() => new Map<string | number, number>());
    this.sprayField = options.sprayField;
    this.sprayCounts = options.sprayField !== undefined ? new Map() : undefined;
    this.onExpire = options.onExpire;
  }
  get size() {
    return this.rows.length - this.oldest;
  }
  values(field: RuleField) {
    return this.totals.get(field);
  }
  distinctCount(index: number) {
    return this.distinctTotals[index]?.size ?? 0;
  }
  sprayDistinctCount() {
    return this.sprayCounts?.size ?? 0;
  }
  sprayEntropyAtLeast(minEntropy: number) {
    if (!this.sprayCounts) return false;
    if (this.sprayTotal <= 1 || this.sprayCounts.size <= 1) return 0 >= minEntropy;
    const denom = this.sprayTotal * Math.log2(this.sprayTotal);
    if (denom <= 0) return 0 >= minEntropy;
    const approx = Math.max(0, Math.min(1, 1 - Math.max(0, this.spraySumCLogC) / denom));
    if (Math.abs(approx - minEntropy) < 1e-4) {
      return computeNormalizedEntropy(this.sprayCounts) >= minEntropy;
    }
    return approx >= minEntropy;
  }
  private adjust(row: JudgedEvent, change: number) {
    for (const [field, values] of this.totals) {
      const value = row[field];
      if (value === null || Array.isArray(value)) continue;
      const updated = (values.get(value) ?? 0) + change;
      if (updated > 0) values.set(value, updated);
      else values.delete(value);
    }
    for (let i = 0; i < this.distinctSpecs.length; i++) {
      const value = distinctValueOf(row, this.distinctSpecs[i]!);
      if (value === null) continue;
      const counts = this.distinctTotals[i]!;
      const updated = (counts.get(value) ?? 0) + change;
      if (updated > 0) counts.set(value, updated);
      else counts.delete(value);
    }
    if (this.sprayField !== undefined && this.sprayCounts !== undefined) {
      const value = row[this.sprayField];
      if (value !== null && !Array.isArray(value)) {
        const key = String(value);
        const prev = this.sprayCounts.get(key) ?? 0;
        const updated = prev + change;
        if (updated > 0) this.sprayCounts.set(key, updated);
        else this.sprayCounts.delete(key);
        this.sprayTotal += change;
        const prevTerm = prev > 1 ? prev * Math.log2(prev) : 0;
        const nextTerm = updated > 1 ? updated * Math.log2(updated) : 0;
        this.spraySumCLogC += nextTerm - prevTerm;
        if (this.sprayTotal <= 0) {
          this.sprayTotal = 0;
          this.spraySumCLogC = 0;
        }
      }
    }
  }
  observe(row: JudgedEvent, stage: number, width: number) {
    const lower = row.at - width;
    for (let old = this.rows[this.oldest]; old && old.at < lower; old = this.rows[this.oldest]) {
      if (this.oldest < this.counted) this.adjust(old, -1);
      this.onExpire?.(old);
      this.oldest++;
    }
    this.stages[stage]?.push(this.rows.length);
    this.rows.push(row);
    this.counted = Math.max(this.counted, this.oldest);
    for (let next = this.rows[this.counted]; next; next = this.rows[this.counted]) {
      if (this.historyOnly && next.at >= row.at) break;
      this.adjust(next, 1);
      this.counted++;
    }
  }
  currentWindowRows() {
    return this.rows.slice(this.oldest);
  }
  thresholdEvidence() {
    const rows = this.rows.slice(Math.max(this.oldest, this.included));
    this.included = this.rows.length;
    return rows;
  }
  sequenceEvidence(count: number) {
    let cursor = this.oldest;
    const selected: JudgedEvent[] = [];
    for (const [index, positions] of this.stages.entries()) {
      let lo = 0,
        hi = positions.length;
      while (lo < hi) {
        const mid = Math.floor((lo + hi) / 2);
        if ((positions[mid] ?? -1) < cursor) lo = mid + 1;
        else hi = mid;
      }
      const at = positions[lo];
      if (at === undefined) return;
      if (index < this.stages.length - 1) {
        const row = this.rows[at];
        if (!row) return;
        selected.push(row);
        cursor = at + 1;
      } else {
        if (positions.length - lo < count) return;
        for (let i = Math.max(lo, this.included); i < positions.length; i++) {
          const row = this.rows[positions[i] ?? -1];
          if (row) selected.push(row);
        }
        this.included = positions.length;
      }
    }
    return selected;
  }
}

const DAY_MS = 86_400_000;
const FALLBACK_USUAL_HOURS_UTC = [8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18];

function medianOf(sorted: readonly number[]): number {
  const n = sorted.length;
  if (n === 0) return 0;
  const mid = Math.floor(n / 2);
  if (n % 2 === 1) return sorted[mid] ?? 0;
  return ((sorted[mid - 1] ?? 0) + (sorted[mid] ?? 0)) / 2;
}

interface ResolvedAnomalyBaseline {
  enoughHistory: boolean;
  expectedCountPerWindow: number;
  madPerWindow: number;
  usualHoursUtc: number[];
}

class BaselineHistory {
  private readonly bucketCounts = new Map<number, number>();
  private readonly dayKeys = new Set<string>();
  private readonly hours = new Set<number>();
  private count = 0;
  private readonly bucketMs: number;
  private cached: ResolvedAnomalyBaseline | null | undefined = undefined;
  constructor(windowMs: number) {
    this.bucketMs = windowMs > 0 && Number.isFinite(windowMs) ? Math.max(windowMs, 1000) : 60_000;
  }
  add(row: JudgedEvent) {
    const bucket = Math.floor(row.at / this.bucketMs);
    this.bucketCounts.set(bucket, (this.bucketCounts.get(bucket) ?? 0) + 1);
    this.dayKeys.add(new Date(row.at).toISOString().slice(0, 10));
    this.hours.add(row.hour_utc);
    this.count++;
    this.cached = undefined;
  }
  resolve(): ResolvedAnomalyBaseline | null {
    if (this.cached !== undefined) return this.cached;
    if (this.count === 0) {
      this.cached = null;
      return null;
    }
    const counts = [...this.bucketCounts.values()].sort((a, b) => a - b);
    const med = medianOf(counts);
    const absDevs = counts.map((c) => Math.abs(c - med)).sort((a, b) => a - b);
    const mad = medianOf(absDevs);
    this.cached = {
      enoughHistory: this.dayKeys.size >= 3 || counts.length >= 3,
      expectedCountPerWindow: med,
      madPerWindow: mad,
      usualHoursUtc: [...this.hours].sort((a, b) => a - b),
    };
    return this.cached;
  }
}

function resolveAnomalyBaseline(
  stored: EnrichedBaseline | undefined,
  priorHistory: BaselineHistory | undefined,
  actions: readonly string[],
  windowMs: number
): ResolvedAnomalyBaseline | null {
  const windowDays = windowMs > 0 && Number.isFinite(windowMs) ? windowMs / DAY_MS : 1 / 24;
  if (stored) {
    let expectedDaily = 0;
    let madDaily = 0;
    if (stored.action_daily_median) {
      let madSqSum = 0;
      for (const action of actions) {
        const med = stored.action_daily_median[action];
        if (typeof med === 'number' && Number.isFinite(med) && med > 0) {
          expectedDaily += med;
          const mad = stored.action_daily_mad?.[action] ?? 0;
          if (typeof mad === 'number' && Number.isFinite(mad) && mad > 0) madSqSum += mad * mad;
        }
      }
      madDaily = Math.sqrt(madSqSum);
    }
    if (expectedDaily <= 0 && stored.events > 0 && stored.active_days > 0) {
      expectedDaily = stored.events / Math.max(1, stored.active_days);
    }
    const usualHours =
      stored.usual_hours_utc.length > 0
        ? [...stored.usual_hours_utc]
        : stored.hourly_counts
          ? Object.entries(stored.hourly_counts)
              .filter(([, count]) => count > 0)
              .map(([hour]) => Number(hour))
              .filter((hour) => Number.isInteger(hour) && hour >= 0 && hour <= 23)
          : [];
    return {
      enoughHistory: stored.enough_history,
      expectedCountPerWindow: expectedDaily * windowDays,
      madPerWindow: madDaily * windowDays,
      usualHoursUtc: usualHours,
    };
  }
  return priorHistory?.resolve() ?? null;
}

interface MatchOptions {
  accepted: ReadonlySet<string>;
  lists: ListLookup;
  admins: ReadonlySet<string>;
  baselines?: ReadonlyMap<string, EnrichedBaseline>;
  baselineHistory?: readonly JudgedEvent[];
}
export function evaluateRule(rule: LanguageRule, records: JudgedEvent[], options: MatchOptions) {
  const { match, events, alert } = rule.document;
  const { threshold, sequence, first_seen: first, anomaly } = match;
  const matchesRuleEvent = (e: JudgedEvent) => {
    if (!rule.actions.some((a) => e.action === a)) return false;
    if (!(events.where ?? []).every((c) => matches(c, e, options.lists))) return false;
    if ((events.unless ?? []).some((c) => matches(c, e, options.lists))) return false;
    const actionConditions = events.action_where?.[e.action as keyof typeof events.action_where];
    if (actionConditions && !actionConditions.every((c) => matches(c, e, options.lists)))
      return false;
    return true;
  };
  const rows = records
    .filter(matchesRuleEvent)
    .sort((a, b) => a.at - b.at || (BigInt(a.id) < BigInt(b.id) ? -1 : 1));
  const tracked =
    first?.fields.flatMap((c) => (c.fallback ? [c.field, c.fallback] : [c.field])) ?? [];
  const distinctSpecs: (readonly RuleField[])[] = (threshold?.distinct ?? []).map((entry) => [
    entry.field,
    ...(entry.fallback === undefined
      ? []
      : Array.isArray(entry.fallback)
        ? entry.fallback
        : [entry.fallback]),
  ]);
  const sprayField = anomaly?.spray_entropy?.field;
  const needsPriorBaselineHistory =
    anomaly !== undefined &&
    (anomaly.baseline_multiplier !== undefined ||
      anomaly.mad_zscore_min !== undefined ||
      anomaly.off_hours_circadian_min !== undefined ||
      anomaly.needs_history === true);
  const historyBySubject = new Map<string, { rows: JudgedEvent[]; cursor: number }>();
  if (needsPriorBaselineHistory && options.baselineHistory && options.baselineHistory.length > 0) {
    const recordIds = new Set(rows.map((r) => r.id));
    const prior = options.baselineHistory
      .filter((e) => !recordIds.has(e.id) && matchesRuleEvent(e))
      .sort((a, b) => a.at - b.at || (BigInt(a.id) < BigInt(b.id) ? -1 : 1));
    for (const histEvent of prior) {
      const histActor = alert.subject.includes('identity') ? histEvent.identity : null;
      const histNetwork = alert.subject.includes('network') ? histEvent.network : null;
      const histSubjectKey = alert.subject.includes('target')
        ? targetSubjectKeyOf(histEvent.target_kind, histEvent.target_id)
        : alert.subject.includes('user_agent')
          ? userAgentSubjectKeyOf(histEvent.user_agent)
          : null;
      if (
        (alert.subject.includes('identity') && !histActor) ||
        (alert.subject.includes('network') && !histNetwork) ||
        (alert.subject.includes('target') && !histSubjectKey) ||
        (alert.subject.includes('user_agent') && !histSubjectKey)
      )
        continue;
      const histKey = tuple(histEvent.source, histActor, histNetwork, histSubjectKey);
      const bucket = historyBySubject.get(histKey) ?? { rows: [], cursor: 0 };
      bucket.rows.push(histEvent);
      historyBySubject.set(histKey, bucket);
    }
  }
  const windows = new Map<string, ActivityWindow>();
  const baselineHistories = new Map<string, BaselineHistory>();
  const hits = new Map<
    string,
    {
      sample: JudgedEvent;
      identity: string | null;
      network: string | null;
      subjectKey: string | null;
      events: Map<string, JudgedEvent>;
    }
  >();
  let skippedNoHistory = 0;
  for (const event of rows) {
    const stage =
      sequence?.steps.findIndex((s) => s.actions.some((action) => action === event.action)) ?? 0;
    if (stage < 0) continue;
    const step = sequence?.steps[stage];
    if (
      step &&
      (!(step.where ?? []).every((c) => matches(c, event, options.lists)) ||
        (step.unless ?? []).some((c) => matches(c, event, options.lists)))
    )
      continue;
    const sequenceKey = step?.key ?? sequence?.by;
    const identity =
      sequenceKey === 'target_identity' ||
      (threshold?.group_by.includes('target_identity') && !threshold.group_by.includes('identity'))
        ? event.target_identity
        : event.identity;
    const actor = alert.subject.includes('identity') ? identity : null;
    const network = alert.subject.includes('network') ? event.network : null;
    const subjectKey = alert.subject.includes('target')
      ? targetSubjectKeyOf(event.target_kind, event.target_id)
      : alert.subject.includes('user_agent')
        ? userAgentSubjectKeyOf(event.user_agent)
        : null;
    if (
      (alert.subject.includes('identity') && !actor) ||
      (alert.subject.includes('network') && !network) ||
      (alert.subject.includes('target') && !subjectKey) ||
      (alert.subject.includes('user_agent') && !subjectKey)
    )
      continue;
    const group = threshold
      ? alert.subject.includes('target') &&
        (!threshold.group_by.includes('target_kind') || !threshold.group_by.includes('target_id'))
        ? [...threshold.group_by.map((k) => event[k]), subjectKey]
        : threshold.group_by.map((k) => event[k])
      : [actor, network, subjectKey];
    if (threshold && group.some((v) => v === null)) continue;
    const key = tuple(event.source, ...group);
    let window = windows.get(key);
    if (!match.single) {
      if (!window) {
        let baselineHistory: BaselineHistory | undefined;
        if (needsPriorBaselineHistory) {
          baselineHistory = new BaselineHistory(rule.windowMs);
          baselineHistories.set(key, baselineHistory);
        }
        window = new ActivityWindow(!!first, tracked, sequence?.steps.length ?? 0, {
          distinctSpecs,
          ...(sprayField !== undefined ? { sprayField } : {}),
          ...(baselineHistory !== undefined
            ? { onExpire: (expired: JudgedEvent) => baselineHistory.add(expired) }
            : {}),
        });
        windows.set(key, window);
      }
      window.observe(event, stage, rule.windowMs);
    }
    if (!options.accepted.has(event.id)) continue;
    let evidence = [event];
    if (threshold && window) {
      if (window.size < (threshold.count ?? 1)) continue;
      if (threshold.distinct?.some((d, index) => window.distinctCount(index) < d.count)) continue;
      evidence = window.thresholdEvidence();
    } else if (sequence && window) {
      if (stage !== sequence.steps.length - 1) continue;
      const selected = window.sequenceEvidence(sequence.steps[stage]?.count ?? 1);
      if (!selected) continue;
      evidence = selected;
    } else if (first && window) {
      const fresh: boolean[] = [];
      for (const choice of first.fields) {
        const field = event[choice.field] === null ? choice.fallback : choice.field;
        if (field === undefined || event[field] === null) continue;
        const values = window.values(field);
        if (!values?.size && first.needs_history !== false) continue;
        fresh.push(!values?.has(event[field]));
      }
      if (!fresh.length || (first.combine === 'all' && fresh.length !== first.fields.length)) {
        skippedNoHistory++;
        continue;
      }
      if (first.combine === 'all' ? !fresh.every(Boolean) : !fresh.some(Boolean)) continue;
    } else if (anomaly && window) {
      const windowCount = window.size;
      if (windowCount < (anomaly.min_events ?? 1)) continue;

      const needsVelocity =
        anomaly.baseline_multiplier !== undefined || anomaly.mad_zscore_min !== undefined;
      const needsCircadian = anomaly.off_hours_circadian_min !== undefined;
      const requiresHistory = anomaly.needs_history !== false && (needsVelocity || needsCircadian);
      const storedBaseline =
        anomaly.by === 'identity' && actor !== null ? options.baselines?.get(actor) : undefined;
      const priorHistory = baselineHistories.get(key);
      if (priorHistory) {
        const feed = historyBySubject.get(key);
        if (feed) {
          const lower = event.at - rule.windowMs;
          while (feed.cursor < feed.rows.length && feed.rows[feed.cursor]!.at < lower) {
            priorHistory.add(feed.rows[feed.cursor]!);
            feed.cursor++;
          }
        }
      }
      const resolvedBaseline = needsPriorBaselineHistory
        ? resolveAnomalyBaseline(storedBaseline, priorHistory, rule.actions, rule.windowMs)
        : null;

      if (requiresHistory && (!resolvedBaseline || !resolvedBaseline.enoughHistory)) {
        skippedNoHistory++;
        continue;
      }
      if (
        anomaly.needs_history === true &&
        (!resolvedBaseline || !resolvedBaseline.enoughHistory)
      ) {
        skippedNoHistory++;
        continue;
      }

      let matched = true;
      if (needsVelocity) {
        const expected = resolvedBaseline?.expectedCountPerWindow ?? 0;
        const mad = resolvedBaseline?.madPerWindow ?? 0;
        if (anomaly.baseline_multiplier !== undefined) {
          if (expected <= 0) {
            if (anomaly.needs_history !== false) {
              skippedNoHistory++;
              continue;
            }
            matched = false;
          } else if (windowCount / expected < anomaly.baseline_multiplier) {
            matched = false;
          }
        }
        if (matched && anomaly.mad_zscore_min !== undefined) {
          if (expected <= 0 && mad <= 0 && anomaly.needs_history !== false) {
            skippedNoHistory++;
            continue;
          }
          const zScore = computeRobustMadZScore(
            windowCount,
            expected,
            mad,
            Math.max(1, expected * 0.25)
          );
          if (zScore < anomaly.mad_zscore_min) matched = false;
        }
      }

      let currentRows: JudgedEvent[] | undefined;
      const getCurrentRows = () => (currentRows ??= window.currentWindowRows());

      if (matched && needsCircadian && anomaly.off_hours_circadian_min !== undefined) {
        const usualHours =
          resolvedBaseline && resolvedBaseline.usualHoursUtc.length > 0
            ? resolvedBaseline.usualHoursUtc
            : anomaly.needs_history === false
              ? FALLBACK_USUAL_HOURS_UTC
              : [];
        if (usualHours.length === 0) {
          skippedNoHistory++;
          continue;
        }
        const circadian = computeCircadianDistance(
          getCurrentRows().map((row) => row.hour_utc),
          usualHours
        );
        if (circadian < anomaly.off_hours_circadian_min) matched = false;
      }

      if (matched && anomaly.spray_entropy !== undefined) {
        if (window.sprayDistinctCount() < anomaly.spray_entropy.min_distinct) {
          matched = false;
        } else if (
          anomaly.spray_entropy.min_entropy !== undefined &&
          !window.sprayEntropyAtLeast(anomaly.spray_entropy.min_entropy)
        ) {
          matched = false;
        }
      }

      if (matched && anomaly.beaconing !== undefined) {
        const cadence = detectBeaconingCadence(getCurrentRows().map((row) => row.at));
        const minIntervals = anomaly.beaconing.min_intervals ?? 3;
        if (
          cadence.intervalCount < minIntervals ||
          cadence.beaconingRegularity < anomaly.beaconing.min_regularity ||
          (anomaly.beaconing.max_cv !== undefined &&
            cadence.interArrivalCv > anomaly.beaconing.max_cv)
        ) {
          matched = false;
        }
      }

      if (!matched) continue;
      evidence = window.thresholdEvidence();
    }
    // Merge only overlapping windows for a subject. Distinct source labels never mix.
    const subject = tuple(event.source, actor, network, subjectKey);
    const current = hits.get(subject);
    const span = first ? 86400000 : rule.windowMs;
    if (current && current.sample.at + span < event.at) {
      hits.set(tuple(subject, current.sample.id), current);
      hits.delete(subject);
    }
    const hit = hits.get(subject) ?? {
      sample: event,
      identity: actor,
      network,
      subjectKey,
      events: new Map<string, JudgedEvent>(),
    };
    hit.sample = event;
    for (const row of evidence) hit.events.set(row.id, row);
    hits.set(subject, hit);
  }
  const alerts: Alerting[] = [];
  for (const hit of hits.values()) {
    const evidence = [...hit.events.values()].sort((a, b) => a.at - b.at);
    const firstAt = evidence[0]?.at ?? hit.sample.at;
    const lastAt = hit.sample.at;
    const count = hit.events.size;
    const minutes = Math.ceil((lastAt - firstAt) / 60_000);
    const elevated = hit.identity !== null && options.admins.has(hit.identity);
    alerts.push({
      source: hit.sample.source,
      identity: hit.identity,
      network: hit.network,
      subjectKey: hit.subjectKey,
      firstAt,
      lastAt,
      severity: elevated
        ? maxSeverity(rule.severity, alert.severity_for_team_admins ?? rule.severity)
        : rule.severity,
      summary: alert.title
        .replaceAll('{count}', String(count))
        .replaceAll('{minutes}', String(minutes)),
      eventIds: evidence.map((e) => e.id),
      evidence: { count, minutes },
    });
  }
  return { alerts, skippedNoHistory };
}
function sampleEvents(fixtures: FixtureEvent[]) {
  const rows: JudgedEvent[] = [];
  for (const f of fixtures) {
    for (let n = 0; n < (f.repeat ?? 1); n++) {
      const at = new Date(
        Date.UTC(2025, 0, 1, 12) + parseDuration(f.at) + n * parseDuration(f.every ?? '1s')
      );
      rows.push(
        asEvent({
          id: String(rows.length + 1),
          at,
          action: f.action,
          source: f.source ?? 'sample',
          outcome: f.outcome ?? 'success',
          actor_kind: f.actor?.kind ?? 'user',
          actor_id: f.actor ? (f.actor.id ?? null) : 'sample-user',
          target_kind: f.target?.kind ?? null,
          target_id: f.target?.id ?? null,
          ip: f.ip ?? null,
          asn: f.asn ?? null,
          country: f.country ?? null,
          user_agent: f.user_agent ?? null,
          address_lists: f.address_lists ?? [],
        })
      );
    }
  }
  return rows;
}
export function runRuleTests(
  document: RuleDocument,
  types: ReadonlyMap<string, ListValueType> = new Map()
) {
  const built = compileRule(document, { knownLists: new Set(ruleListNames(document)) });
  if (!built.ok) throw new Error('Invalid examples.');
  return (document.tests ?? []).map((t) => {
    const samples = sampleEvents(t.events);
    const { alerts } = evaluateRule(built.rule, samples, {
      accepted: new Set(samples.map((s) => s.id)),
      lists: (name, value) => {
        if (!t.lists || !Object.hasOwn(t.lists, name)) return false;
        const type = types.get(name) ?? 'string';
        return (
          t.lists[name]?.some((raw) => {
            const entry = normaliseValue(type, raw);
            return entry !== null && entryMatches(type, entry, value);
          }) ?? false
        );
      },
      admins: new Set(
        t.context?.filter((record) => record.team_admin).map((record) => record.identity)
      ),
    });
    return {
      name: t.name,
      expect: t.expect,
      alerts: alerts.length,
      passed: alerts.length > 0 === (t.expect === 'fire'),
    };
  });
}
