export * from '@panoptes/core/enums';
export const HUNT_GROUPS = [
  'action',
  'actor_kind',
  'actor_id',
  'source',
  'outcome',
  'country',
  'asn',
  'network',
  'org_id',
  'project_id',
  'target_kind',
] as const;
export type HuntGroup = (typeof HUNT_GROUPS)[number];
export const HUNT_BUCKETS = ['minute', 'hour', 'day'] as const;
export const label = (s: string): string =>
  s.charAt(0).toUpperCase() + s.slice(1).replaceAll('_', ' ');
