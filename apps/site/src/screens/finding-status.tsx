// Shared finding status presentation keeping `retired` visually distinct from `fixed`.
// Retired decommissioned repository findings always render with a neutral/muted badge,
// never a green Fixed badge.
import type { ReactNode } from 'react';
import { type FindingStatus, label } from '../enums.js';
import { StatusPill, type Tone } from './parity-ui.js';

export function findingStatusTone(status: FindingStatus): Tone {
  switch (status) {
    case 'fixed':
      return 'go';
    case 'open':
      return 'stop';
    case 'triaged':
    case 'awaiting_promotion':
    case 'accepted_risk':
      return 'warn';
    case 'false_positive':
    case 'retired':
      return 'neutral';
  }
}

export function findingStatusLabel(status: FindingStatus): string {
  return label(status);
}

export function findingStatusTitle(status: FindingStatus): string | undefined {
  if (status === 'retired') {
    return 'Retired because the repository was decommissioned; not a code fix.';
  }
  return undefined;
}

export function FindingStatusBadge({ status }: { status: FindingStatus }): ReactNode {
  const title = findingStatusTitle(status);
  return (
    <span data-finding-status={status} title={title}>
      <StatusPill tone={findingStatusTone(status)}>{findingStatusLabel(status)}</StatusPill>
    </span>
  );
}
