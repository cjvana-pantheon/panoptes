import {
  parseDuration,
  ruleListNames,
  type RuleCondition,
  type ListValueType,
  type RuleField,
  type RuleDocument,
  type FixtureEvent,
} from '@panoptes/core';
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
  const { threshold, sequence, first_seen: first } = document.match;
  const span = threshold?.window ?? sequence?.window ?? (first ? '90d' : '1h');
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
      needsBaseline: first !== undefined,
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
// Each record enters and leaves its subject's sliding window once. Keep index
// positions for ordered stages and counts for distinct fields, so large historical
// reviews do not rescan or re-append the full lookback for every match.
class ActivityWindow {
  private readonly rows: JudgedEvent[] = [];
  private readonly stages: number[][];
  private readonly totals = new Map<RuleField, Map<string | number, number>>();
  private oldest = 0;
  private counted = 0;
  private included = 0;
  constructor(
    private readonly historyOnly: boolean,
    fields: readonly RuleField[],
    stages: number
  ) {
    this.stages = Array.from({ length: stages }, () => []);
    for (const field of fields) this.totals.set(field, new Map());
  }
  get size() {
    return this.rows.length - this.oldest;
  }
  values(field: RuleField) {
    return this.totals.get(field);
  }
  private adjust(row: JudgedEvent, change: number) {
    for (const [field, values] of this.totals) {
      const value = row[field];
      if (value === null || Array.isArray(value)) continue;
      const updated = (values.get(value) ?? 0) + change;
      if (updated > 0) values.set(value, updated);
      else values.delete(value);
    }
  }
  observe(row: JudgedEvent, stage: number, width: number) {
    const lower = row.at - width;
    for (let old = this.rows[this.oldest]; old && old.at < lower; old = this.rows[this.oldest]) {
      if (this.oldest < this.counted) this.adjust(old, -1);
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

interface MatchOptions {
  accepted: ReadonlySet<string>;
  lists: ListLookup;
  admins: ReadonlySet<string>;
}
export function evaluateRule(rule: LanguageRule, records: JudgedEvent[], options: MatchOptions) {
  const { match, events, alert } = rule.document;
  const { threshold, sequence, first_seen: first } = match;
  const rows = records
    .filter(
      (e) =>
        rule.actions.some((a) => e.action === a) &&
        (events.where ?? []).every((c) => matches(c, e, options.lists)) &&
        !(events.unless ?? []).some((c) => matches(c, e, options.lists))
    )
    .sort((a, b) => a.at - b.at || (BigInt(a.id) < BigInt(b.id) ? -1 : 1));
  const tracked =
    threshold?.distinct?.map((d) => d.field) ??
    first?.fields.flatMap((c) => (c.fallback ? [c.field, c.fallback] : [c.field])) ??
    [];
  const windows = new Map<string, ActivityWindow>();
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
    const sequenceKey = sequence?.steps[stage]?.key ?? sequence?.by;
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
        window = new ActivityWindow(!!first, tracked, sequence?.steps.length ?? 0);
        windows.set(key, window);
      }
      window.observe(event, stage, rule.windowMs);
    }
    if (!options.accepted.has(event.id)) continue;
    let evidence = [event];
    if (threshold && window) {
      if (window.size < (threshold.count ?? 1)) continue;
      if (threshold.distinct?.some((d) => (window.values(d.field)?.size ?? 0) < d.count)) continue;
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
