// Shared normalized cloud resource and posture check snapshot shapes emitted by read-only
// cloud providers (AWS, GCP, Azure) and persisted into 0067 cloud_accounts/cloud_resources/posture_checks.
import type {
  CloudExposure,
  CloudPostureProvider,
  CloudResourceKind,
  CollectionSection,
  EventInput,
  PostureCheckStatus,
  Severity,
} from '@panoptes/core';
import type { Snapshot } from './deployment.js';

export interface CloudResourceSnapshot {
  readonly resourceKind: CloudResourceKind;
  readonly resourceUid: string;
  readonly name: string;
  readonly region: string | null;
  readonly exposure: CloudExposure;
  readonly crownJewel?: boolean;
  /** What the resource belongs to, such as its cluster. A label or rule wins over it. */
  readonly resourceGroup?: string;
  readonly tags?: Readonly<Record<string, string>>;
  readonly postureAttrs: Readonly<Record<string, unknown>>;
}

export interface CloudPostureCheckSnapshot {
  readonly resourceUid?: string;
  readonly checkId: string;
  readonly title: string;
  readonly severity: Severity;
  readonly status: PostureCheckStatus;
  readonly evidence: Readonly<Record<string, unknown>>;
}

export interface SnapshotSection extends CollectionSection {
  /** What a complete section lists in full. Empty for one that only adds detail to others. */
  readonly kinds: readonly CloudResourceKind[];
}

export interface LabelSet {
  readonly values: Readonly<Record<string, string>>;
  /** False when some may be missing, so the ones stored earlier still count. */
  readonly complete: boolean;
}

export interface CloudAccountSnapshot {
  readonly provider: CloudPostureProvider;
  readonly accountKey: string;
  readonly displayName: string;
  readonly resources: readonly CloudResourceSnapshot[];
  readonly checks: readonly CloudPostureCheckSnapshot[];
  /** How each part of the listing went. Without it, nothing is ever taken to be gone. */
  readonly sections?: Readonly<Record<string, SnapshotSection>>;
  /** Labels and tags on the account itself, used where a resource has none. A tag wins. */
  readonly accountLabels?: { readonly labels: LabelSet; readonly tags: LabelSet };
  /** How long a rate limited section asked to be left alone. */
  readonly retryAfterMs?: number;
}

export interface ProviderCollectionResult {
  readonly events: EventInput[];
  readonly through: Date;
  readonly deployment?: Snapshot['deployment'];
  readonly cloudSnapshot?: CloudAccountSnapshot;
  /** How long a provider that refused part of the read asked to be left alone. The rest is kept. */
  readonly retryAfterMs?: number;
  /**
   * New rows of a log could not be read. The feed only counts as updated if `through` still moved.
   * Not for a checkpoint that waits for late rows when all new ones were read, as in Auth0.
   */
  readonly logUnread?: boolean;
}

export interface ProviderHealthResult {
  readonly ok: boolean;
  readonly provider: string;
  readonly error?: string;
}
