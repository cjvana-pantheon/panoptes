import { useState } from 'react';
import { z } from 'zod';
import {
  ArrowUpRight,
  ArrowDownRight,
  CheckCircle,
  WarningCircle,
  Cube,
  Graph,
  Path,
  GitBranch,
  Stack,
  PlugsConnected,
} from '@phosphor-icons/react';
import { SERVICE_CRITICALITY } from '@panoptes/core/services';
import { formatTime, shortCommit } from '../format.js';
import { Button } from '../ui.js';
import { ReceiptDialog } from './intake-receipt.js';
import assembly from './assembly-small.webp';
import './workspace-map.css';

const label = z.object({ text: z.string() });
export const relationship = z.object({
  repository: label,
  workspace: label,
  service: z
    .object({
      name: label,
      owner: label,
      active: z.boolean(),
      criticality: z.enum(SERVICE_CRITICALITY),
    })
    .nullable(),
  inventory: z
    .object({
      id: z.guid(),
      channel: label,
      branch: label,
      commit_sha: z.string(),
      received_at: z.iso.datetime(),
      streams: z.int(),
      stale: z.int(),
    })
    .nullable(),
});
type Relationship = z.output<typeof relationship>;
export const packageEntry = z.object({
  name: label,
  workspaces: z.int(),
  services: z.int(),
  missing_owner: z.int(),
  streams: z.int(),
  stale: z.int(),
  latest: z.iso.datetime(),
});
type Entry = z.output<typeof packageEntry>;

function plural(n: number, one: string, many = one + 's') {
  return n.toLocaleString() + ' ' + (n === 1 ? one : many);
}
function Name({ value }: { value: string }) {
  const separator = value.indexOf(' / ');
  const component = separator === -1 ? value : value.slice(separator + 3);
  const at = component.lastIndexOf('@');
  const version = at > 0 && !component.slice(at).includes('/') ? component.slice(at) : '';
  return (
    <span className="part-name">
      <span className="sr-only">{separator === -1 ? '' : value.slice(0, separator + 3)}</span>
      <span>{version ? component.slice(0, at) : component}</span>
      {version && <span className="part-version">{version}</span>}
      <small aria-hidden="true">{separator === -1 ? 'Component' : value.slice(0, separator)}</small>
    </span>
  );
}

export function ComponentRows({
  items,
  select,
}: {
  items: Entry[];
  select: (name: string) => void;
}) {
  return (
    <div className="component-index ph-no-capture">
      <div className="component-labels tag-type" aria-hidden="true">
        <span>Component</span>
        <span>Workspaces</span>
        <span>Services</span>
        <span>Coverage</span>
        <span>Last received</span>
      </div>
      <ul>
        {items.map((r) => (
          <li key={r.name.text}>
            <button type="button" className="index-line" onClick={() => select(r.name.text)}>
              <span className="index-label">
                <Cube size={18} />
                <Name value={r.name.text} />
              </span>
              <span className="index-count">
                <span>{r.workspaces.toLocaleString()}</span>
                <span className="index-unit">
                  {r.workspaces === 1 ? ' workspace' : ' workspaces'}
                </span>
              </span>
              <span className="index-count">
                <span>{r.services.toLocaleString()}</span>
                <span className="index-unit">{r.services === 1 ? ' service' : ' services'}</span>
              </span>
              <span className="index-coverage">
                {r.missing_owner > 0 ? (
                  <span className="attention">
                    <WarningCircle size={16} aria-hidden="true" />
                    {r.missing_owner.toLocaleString()} without owner
                  </span>
                ) : (
                  <span>
                    <CheckCircle size={16} aria-hidden="true" />
                    Owners active
                  </span>
                )}
                <small className={r.stale ? 'attention' : ''}>
                  {r.stale
                    ? plural(r.stale, 'stale inventory', 'stale inventories')
                    : plural(r.streams, 'inventory', 'inventories')}
                </small>
              </span>
              <span className="index-time">
                <time dateTime={r.latest}>{formatTime(r.latest)}</time>
              </span>
              <ArrowUpRight className="index-open" size={16} />
              <span className="sr-only">View workspace map</span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function focusLocation(id: string) {
  const target = document.getElementById(id);
  if (!target) return;
  target.focus({ preventScroll: true });
  (target.closest('li') ?? target).scrollIntoView({ block: 'start', inline: 'nearest' });
}

export function WorkspaceMap({
  component,
  items,
  mapId,
}: {
  component: string;
  items: Relationship[];
  mapId: string;
}) {
  const [receipt, open] = useState<string | null>(null);
  const services = new Set(items.map((r) => r.service?.name.text).filter(Boolean));
  const unowned = items.filter((r) => !r.service?.active).length;
  const stale = items.filter((r) => (r.inventory?.stale ?? 0) > 0).length;
  return (
    <section tabIndex={-1} aria-label="Component map" className="component-map ph-no-capture">
      <div className="map-heading">
        <span className="map-title">
          <Graph size={20} aria-hidden="true" />
          Component map
        </span>
        <span>
          {plural(items.length, 'workspace')} &middot; {plural(services.size, 'service')} on this
          page
        </span>
      </div>
      <div className="map-canvas">
        <div className="map-hub">
          <div className="map-origin">
            <img
              src={assembly}
              alt=""
              width="800"
              height="752"
              decoding="async"
              onError={(event) => {
                event.currentTarget.hidden = true;
              }}
            />
            <Cube className="map-fallback" size={28} weight="duotone" aria-hidden="true" />
            <Name value={component} />
          </div>
          <div className="map-coverage">
            <span className={unowned ? 'attention' : ''}>
              {unowned ? (
                <WarningCircle size={16} aria-hidden="true" />
              ) : (
                <CheckCircle size={16} aria-hidden="true" />
              )}
              {unowned
                ? unowned.toLocaleString() + ' without an active owner'
                : 'All owners active'}
            </span>
            {stale > 0 && (
              <span className="attention">
                <WarningCircle size={16} aria-hidden="true" />
                {plural(stale, 'workspace')} with old inventory
              </span>
            )}
          </div>
        </div>
        <ul>
          {items.map(
            ({ workspace, repository, inventory, service }, i) =>
              inventory && (
                <li key={inventory.id} data-missing={!service?.active}>
                  <div className="map-node">
                    <button
                      type="button"
                      className="map-jump"
                      id={mapId + '-' + i + '-node'}
                      aria-controls={mapId + '-' + i + '-record'}
                      onClick={() => focusLocation(mapId + '-' + i + '-record')}
                    >
                      <Stack size={16} aria-hidden="true" />
                      <span>{workspace.text === '.' ? 'Repository root' : workspace.text}</span>
                      <ArrowDownRight size={15} aria-hidden="true" />
                      <span className="sr-only"> View workspace details in {repository.text}</span>
                    </button>
                    <small>{repository.text}</small>
                    <small>
                      <GitBranch size={16} aria-hidden="true" />
                      <span>
                        {inventory.branch.text} &middot;{' '}
                        <code title={inventory.commit_sha}>
                          {shortCommit(inventory.commit_sha)}
                        </code>
                      </span>
                    </small>
                  </div>
                  <div className="map-owner">
                    {service ? (
                      <>
                        <span>
                          <PlugsConnected size={16} aria-hidden="true" />
                          {service.name.text}
                        </span>
                        <small className={service.active ? '' : 'attention'}>
                          {service.owner.text}
                          {!service.active ? <> &middot; Inactive owner</> : null}
                        </small>
                        <small data-impact={service.criticality}>
                          Impact &middot; {service.criticality[0]?.toUpperCase()}
                          {service.criticality.slice(1)}
                        </small>
                      </>
                    ) : (
                      <>
                        <span className="attention">
                          <WarningCircle size={16} aria-hidden="true" />
                          No service
                        </span>
                        <small>Ownership unassigned</small>
                      </>
                    )}
                  </div>
                  <div className="map-evidence">
                    <Button
                      variant="secondary"
                      onClick={() => open(inventory.id)}
                      title={inventory.channel.text + ' / ' + formatTime(inventory.received_at)}
                    >
                      Latest inventory <ArrowUpRight size={16} aria-hidden="true" />
                      <span className="sr-only">
                        {' '}
                        for {repository.text} / {workspace.text}
                      </span>
                    </Button>
                    <small>
                      <time dateTime={inventory.received_at}>
                        {formatTime(inventory.received_at)}
                      </time>
                    </small>
                    {inventory.stale > 0 ? (
                      <small className="attention">
                        {inventory.stale} of {inventory.streams} over 7 days old
                      </small>
                    ) : (
                      <small>
                        {plural(inventory.streams, 'matching inventory', 'matching inventories')}
                      </small>
                    )}
                  </div>
                </li>
              )
          )}
        </ul>
      </div>
      <div className="map-foot">
        <Path size={16} aria-hidden="true" /> Choose a workspace for details or open its latest
        matching inventory. A report alone cannot confirm deployment.
      </div>
      <ReceiptDialog id={receipt} onClose={() => open(null)} />
    </section>
  );
}
