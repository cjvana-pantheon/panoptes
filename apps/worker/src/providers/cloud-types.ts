// Shared normalized cloud resource and posture check snapshot shapes emitted by read-only
// cloud providers (AWS, GCP, Azure) and persisted into 0067 cloud_accounts/cloud_resources/posture_checks.
import type {
  CloudExposure,
  CloudPostureProvider,
  CloudResourceKind,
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

export interface CloudAccountSnapshot {
  readonly provider: CloudPostureProvider;
  readonly accountKey: string;
  readonly displayName: string;
  readonly resources: readonly CloudResourceSnapshot[];
  readonly checks: readonly CloudPostureCheckSnapshot[];
}

export interface ProviderCollectionResult {
  readonly events: EventInput[];
  readonly through: Date;
  readonly deployment?: Snapshot['deployment'];
  readonly cloudSnapshot?: CloudAccountSnapshot;
}

export interface ProviderHealthResult {
  readonly ok: boolean;
  readonly provider: string;
  readonly error?: string;
}
