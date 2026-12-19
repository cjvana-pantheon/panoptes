// Run-local counters for diagnostics. No visitor ID, property values, persistence or network.
import type { EventName, OwnProps } from '@panoptes/analytics';
export interface SiteAnalytics {
  track<N extends EventName>(event: N, details: OwnProps<N>): void;
}
export function localMetrics(): SiteAnalytics {
  const counts = new Map<string, number>();
  return {
    track(event) {
      counts.set(event, (counts.get(event) ?? 0) + 1);
    },
  };
}
