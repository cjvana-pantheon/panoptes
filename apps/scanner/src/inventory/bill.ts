// What the inventory sync hands to report intake: one CycloneDX bill per workspace folder of a
// branch, at the commit it read. Filing it through intake (the same code path a CI upload takes)
// is what puts the scanner's inventory in front of the workspace list and the component index,
// which read the latest CycloneDX receipt of each repository, workspace, branch and channel. A
// release policy reads it when one of its streams names the scanner's channel.
//
// Intake refuses a whole bill for one component it cannot take, and has hard limits. So a
// component is built only from a package name and version intake accepts; anything else is left
// out and counted, and a workspace whose bill would pass a limit gets no bill at all and is
// counted too. Nothing is cut short silently. The full inventory stays in inventory_items and in
// sbom.export either way.

import path from 'node:path';
import { CYCLONEDX_SPEC_VERSION, purlOf } from '@panoptes/capabilities';
import { REPORT_BYTES, SCANNER_CHANNEL, reportInput } from '@panoptes/core';

/**
 * The channel of every receipt the scanner files: who the report came from. Intake keeps this
 * name for the system, so no pipeline or person can file under it.
 */
export const BILL_CHANNEL = SCANNER_CHANNEL;
/** Intake's limit on the components of one bill. */
export const BILL_MAX_COMPONENTS = 4000;

/** Intake's own rules for a component's name and version (intake-document.ts). */
const NAME = /^[A-Za-z0-9@_.~+/-]{1,180}$/;
const VERSION = /^[A-Za-z0-9._+~-]{1,96}$/;
/** The inventory kinds that are components; overrides, patches and runtime pins are not. */
const COMPONENT_KINDS = new Set(['dependency', 'action', 'image']);

export interface BillRow {
  ecosystem: string;
  kind: string;
  package: string;
  version: string;
  source_path: string;
}

export interface Bill {
  workspace: string;
  components: number;
  /** The CycloneDX document, as report intake takes it. */
  report: string;
}

export interface Bills {
  bills: Bill[];
  /** Components left out because intake accepts no such name or version. */
  skippedComponents: number;
  /** Workspace folders left out because a report cannot name them. */
  skippedWorkspaces: number;
  /** Workspaces with more components, or a larger bill, than intake takes. */
  tooLarge: number;
  /**
   * Every workspace that still holds a component, with a bill or without one (all of its
   * components left out, or too large). Only a workspace absent from this list is gone.
   */
  present: string[];
}

/**
 * The workspace a file's packages belong to: the folder it is in, `.` at the root and for
 * everything under `.github` (workflows and actions belong to the repository, not to a folder of
 * their own). Undefined for a folder a report cannot name.
 */
export function workspaceOf(sourcePath: string): string | undefined {
  const dir = sourcePath.startsWith('.github/') ? '.' : path.posix.dirname(sourcePath);
  return reportInput.shape.workspace.safeParse(dir).success ? dir : undefined;
}

interface Component {
  type: 'library' | 'container';
  name: string;
  version: string;
  purl?: string;
}

const order = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** The bills of one branch, from the rows its sync read. The same rows give the same bills. */
export function billsOf(rows: readonly BillRow[]): Bills {
  const byWorkspace = new Map<string, Map<string, Component>>();
  const unnamed = new Set<string>();
  const present = new Set<string>();
  let skippedComponents = 0;
  for (const row of rows) {
    if (!COMPONENT_KINDS.has(row.kind)) continue;
    const workspace = workspaceOf(row.source_path);
    if (workspace === undefined) {
      unnamed.add(path.posix.dirname(row.source_path));
      continue;
    }
    present.add(workspace);
    const purl = purlOf(row.ecosystem, row.package, row.version);
    if (!NAME.test(row.package) || !VERSION.test(row.version) || (purl?.length ?? 0) > 1800) {
      skippedComponents += 1;
      continue;
    }
    const component: Component = {
      type: row.kind === 'image' ? 'container' : 'library',
      name: row.package,
      version: row.version,
      ...(purl === undefined ? {} : { purl }),
    };
    const key = JSON.stringify([component.type, component.name, component.version, purl ?? '']);
    let components = byWorkspace.get(workspace);
    if (components === undefined) {
      components = new Map();
      byWorkspace.set(workspace, components);
    }
    components.set(key, component);
  }
  const bills: Bill[] = [];
  let tooLarge = 0;
  for (const workspace of [...byWorkspace.keys()].sort(order)) {
    const components = [...(byWorkspace.get(workspace) ?? new Map<string, Component>()).entries()]
      .sort(([a], [b]) => order(a, b))
      .map(([, component]) => component)
      .sort(
        (a, b) => order(a.name, b.name) || order(a.version, b.version) || order(a.type, b.type)
      );
    const report = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: CYCLONEDX_SPEC_VERSION,
      version: 1,
      components,
    });
    if (components.length > BILL_MAX_COMPONENTS || Buffer.byteLength(report) > REPORT_BYTES) {
      tooLarge += 1;
      continue;
    }
    bills.push({ workspace, components: components.length, report });
  }
  return {
    bills,
    skippedComponents,
    skippedWorkspaces: unnamed.size,
    tooLarge,
    present: [...present].sort(order),
  };
}

/** A bill with no components: what closes the series of a workspace that no longer has any. */
export const EMPTY_BILL = JSON.stringify({
  bomFormat: 'CycloneDX',
  specVersion: CYCLONEDX_SPEC_VERSION,
  version: 1,
  components: [],
});
