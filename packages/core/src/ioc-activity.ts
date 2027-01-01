// Decides whether activity for one indicator has stopped. The capability `siem.ioc_activity`
// collects the numbers; the rules live here so they can be tested without a database.

export const IOC_ACTIVITY_STATUSES = ['active', 'unclear', 'watching', 'stopped'] as const;
export type IocActivityStatus = (typeof IOC_ACTIVITY_STATUSES)[number];

export const IOC_ACTIVITY_VERDICTS = [...IOC_ACTIVITY_STATUSES, 'not_seen', 'no_logs'] as const;
export type IocActivityVerdict = (typeof IOC_ACTIVITY_VERDICTS)[number];

export const IOC_UNCLEAR_REASONS = ['log_behind', 'clock_ahead'] as const;
export type IocUnclearReason = (typeof IOC_UNCLEAR_REASONS)[number];

const MIN_QUIET_SECONDS = 15 * 60;
const UNKNOWN_RHYTHM_QUIET_SECONDS = 24 * 3600;
const QUIET_GAPS = 3;
const RHYTHM_MIN_HITS = 10;
const RHYTHM_MIN_SPAN_SECONDS = 3600;
export const IOC_LOG_BEHIND_SECONDS = 3600;

const secondsBetween = (from: Date, to: Date) =>
  Math.max(0, Math.floor((to.getTime() - from.getTime()) / 1000));

export interface IocActivityFacts {
  readonly hits: number;
  /** Hits stamped later than now, which means that a clock is wrong. `lastSeen` ignores them. */
  readonly hitsAhead: number;
  readonly firstSeen: Date;
  readonly lastSeen: Date;
  /** The longest pause between two hits in the window. */
  readonly longestGapSeconds: number;
  /** False when the log names no host, so several hosts may share these numbers. */
  readonly hostNamed: boolean;
  /** The newest event of any kind from the same host in the same log. */
  readonly hostThrough: Date;
  /** When the newest event from that host arrived, by the clock here. */
  readonly hostReceived: Date;
  readonly now: Date;
}

export interface IocActivityJudgement {
  readonly status: IocActivityStatus;
  readonly reason: IocUnclearReason | null;
  readonly quietSeconds: number;
  readonly requiredQuietSeconds: number;
}

/**
 * Silence is measured to the newest event from the same host, by that host's own clock. Other
 * hosts in the log prove nothing about it: its sensor may be dead, late or on a wrong clock.
 */
export function judgeIocActivity(facts: IocActivityFacts): IocActivityJudgement {
  const quietSeconds = secondsBetween(facts.lastSeen, facts.hostThrough);
  // A burst of retries is one event, not a rhythm, so it must not shorten the wait.
  const rhythm =
    facts.hostNamed &&
    facts.hits >= RHYTHM_MIN_HITS &&
    secondsBetween(facts.firstSeen, facts.lastSeen) >= RHYTHM_MIN_SPAN_SECONDS;
  const requiredQuietSeconds = rhythm
    ? Math.max(MIN_QUIET_SECONDS, Math.ceil(facts.longestGapSeconds * QUIET_GAPS))
    : UNKNOWN_RHYTHM_QUIET_SECONDS;
  const behind =
    secondsBetween(facts.hostThrough, facts.now) > IOC_LOG_BEHIND_SECONDS ||
    secondsBetween(facts.hostReceived, facts.now) > IOC_LOG_BEHIND_SECONDS;

  const judged = (status: IocActivityStatus, reason: IocUnclearReason | null = null) => ({
    status,
    reason,
    quietSeconds,
    requiredQuietSeconds,
  });
  const recent = quietSeconds <= (rhythm ? facts.longestGapSeconds : MIN_QUIET_SECONDS);
  if (recent && !behind && facts.hitsAhead < facts.hits) return judged('active');
  if (facts.hitsAhead > 0) return judged('unclear', 'clock_ahead');
  if (behind) return judged('unclear', 'log_behind');
  return judged(quietSeconds >= requiredQuietSeconds ? 'stopped' : 'watching');
}

/** The least reassuring status wins. `complete` is false when some results were left out. */
export function overallIocVerdict(
  statuses: readonly IocActivityStatus[],
  options: {
    readonly complete: boolean;
    readonly logsSearched: number;
    readonly logsBehind: number;
  }
): IocActivityVerdict {
  if (statuses.length === 0) {
    if (options.logsSearched === 0) return 'no_logs';
    return options.logsBehind < options.logsSearched ? 'not_seen' : 'unclear';
  }
  const worst = IOC_ACTIVITY_STATUSES.find((status) => statuses.includes(status)) ?? 'unclear';
  return worst === 'stopped' && !options.complete ? 'unclear' : worst;
}
