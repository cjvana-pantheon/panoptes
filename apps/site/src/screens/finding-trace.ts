/** Join the actual UTC counts at the center of each day. Keep the same
 * coordinates in the console and offline reference, including zero days. */
export function findingTrace(
  days: readonly { opened: number; closed: number }[],
  name: 'opened' | 'closed',
  ceiling: number
) {
  return days
    .map((day, i) => (i === 0 ? 'M' : 'L') + (i + 0.5) + ' ' + (ceiling - day[name]))
    .join(' ');
}
