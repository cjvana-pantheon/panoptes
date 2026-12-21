// Inbound OpenVEX and CycloneDX VEX management panel (for /intake) and compact finding
// provenance card (for /findings/:id). Vendor VEX statements are strictly advisory provenance
// and never auto-close findings.

import {
  ArrowClockwise,
  CheckCircle,
  FileArrowUp,
  Prohibit,
  ShieldCheck,
  ShieldWarning,
} from '@phosphor-icons/react';
import {
  VEX_ADVISORY_NOTE,
  VEX_FORMATS,
  VEX_JUSTIFICATIONS,
  VEX_MAX_BYTES,
  VEX_STATUSES,
  parseVexDocument,
  sanitizeVexText,
  type VexFormat,
  type VexJustification,
  type VexStatus,
} from '@panoptes/core/vex-import';
import { type ChangeEvent, type FormEvent, type ReactNode, useId, useRef, useState } from 'react';
import { z } from 'zod';
import { errorCodeOf, pageOf } from '../api.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
  Pager,
  TD,
  TH,
  TableFrame,
  Text,
  useApp,
} from '../ui.js';
import { StatusPill, type Tone } from './parity-ui.js';
import { ErrorLine, bar, card, column, hint, outside } from './workflow-ui.js';

export const vexStatementClientSchema = z.object({
  id: z.guid(),
  format: z.enum(VEX_FORMATS),
  document_id: outside,
  author: outside,
  issued_at: z.string(),
  vuln_id: z.string(),
  product_id: outside,
  status: z.enum(VEX_STATUSES),
  justification: z.enum(VEX_JUSTIFICATIONS).nullable(),
  impact_statement: outside.nullable(),
  action_statement: outside.nullable(),
  imported_by_account_id: z.guid().nullable(),
  imported_at: z.string(),
  revoked_at: z.string().nullable(),
  revoked_by_account_id: z.guid().nullable(),
  revocation_reason: outside.nullable(),
});
export type VexStatementClient = z.output<typeof vexStatementClientSchema>;

export const vexStatementListItemClientSchema = vexStatementClientSchema.extend({
  matched_findings_count: z.int().nonnegative(),
});
export type VexStatementListItemClient = z.output<typeof vexStatementListItemClientSchema>;

export const vexListPageClientSchema = pageOf(vexStatementListItemClientSchema);

export const vexImportResponseClientSchema = z.object({
  format: z.enum(VEX_FORMATS),
  document_id: outside,
  imported: z.int().nonnegative(),
  skipped_duplicates: z.int().nonnegative(),
  matched_findings_count: z.int().nonnegative(),
  matched_finding_ids: z.array(z.guid()),
  advisory_note: z.string(),
  statements: z.array(vexStatementClientSchema),
});
export type VexImportResponseClient = z.output<typeof vexImportResponseClientSchema>;

export const vexForFindingClientSchema = z.object({
  finding_id: z.guid(),
  advisory_ids: z.array(z.string()),
  advisory_note: z.string(),
  statements: z.array(vexStatementClientSchema),
});
export type VexForFindingClient = z.output<typeof vexForFindingClientSchema>;

const VEX_STATUS_LABELS: Record<VexStatus, string> = {
  not_affected: 'Not affected',
  affected: 'Affected',
  fixed: 'Fixed',
  under_investigation: 'Under investigation',
};

const VEX_FORMAT_LABELS: Record<VexFormat, string> = {
  openvex: 'OpenVEX',
  cyclonedx: 'CycloneDX',
};

const VEX_JUSTIFICATION_LABELS: Record<VexJustification, string> = {
  component_not_present: 'Component not present',
  vulnerable_code_not_present: 'Vulnerable code not present',
  vulnerable_code_not_in_execute_path: 'Vulnerable code not in execute path',
  vulnerable_code_cannot_be_controlled_by_adversary: 'Cannot be controlled by adversary',
  inline_mitigations_already_exist: 'Inline mitigations already exist',
};

export function vexStatusLabel(status: VexStatus): string {
  return VEX_STATUS_LABELS[status];
}

export function vexFormatLabel(format: VexFormat): string {
  return VEX_FORMAT_LABELS[format];
}

export function vexJustificationLabel(justification: VexJustification | null): string | null {
  return justification === null ? null : VEX_JUSTIFICATION_LABELS[justification];
}

export function vexStatusTone(status: VexStatus): Tone {
  switch (status) {
    case 'not_affected':
      return 'neutral';
    case 'fixed':
      return 'go';
    case 'affected':
      return 'stop';
    case 'under_investigation':
      return 'warn';
  }
}

interface VexFilterState {
  vulnId: string;
  status: '' | VexStatus;
  includeRevoked: boolean;
}

const EMPTY_FILTER: VexFilterState = {
  vulnId: '',
  status: '',
  includeRevoked: false,
};

export function normalizeVexFilterVulnId(raw: string): string {
  return sanitizeVexText(raw).slice(0, 120).toUpperCase();
}

export function VexPanel(): ReactNode {
  const { api, account, analytics } = useApp();
  const importHeadingId = useId();
  const listHeadingId = useId();
  const fileInputId = useId();
  const jsonInputId = useId();
  const jsonErrorId = useId();
  const filterVulnId = useId();
  const filterStatusId = useId();
  const filterRevokedId = useId();
  const revokeReasonId = useId();
  const revokeErrorId = useId();

  const fileInputRef = useRef<HTMLInputElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  const [rawJson, setRawJson] = useState('');
  const [selectedFileName, setSelectedFileName] = useState<string | null>(null);
  const [importBusy, setImportBusy] = useState(false);
  const [importProblem, setImportProblem] = useState<string | null>(null);
  const [importError, setImportError] = useState<string | null>(null);
  const [importReceipt, setImportReceipt] = useState<VexImportResponseClient | null>(null);

  const [draftFilter, setDraftFilter] = useState<VexFilterState>(EMPTY_FILTER);
  const [filter, setFilter] = useState<VexFilterState>(EMPTY_FILTER);
  const [cursors, setCursors] = useState<string[]>([]);
  const cursor = cursors.at(-1);

  const [revokeTarget, setRevokeTarget] = useState<VexStatementListItemClient | null>(null);
  const [revokeReason, setRevokeReason] = useState('');
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [revokeProblem, setRevokeProblem] = useState<string | null>(null);
  const [revokeError, setRevokeError] = useState<string | null>(null);
  const [revokeNotice, setRevokeNotice] = useState<string | null>(null);

  const canImport = account.role === 'admin' || account.role === 'member';
  const canRevoke = account.role === 'admin';

  const statements = useLoad(
    () =>
      api.call(
        'vex.list',
        {
          ...(filter.vulnId ? { vuln_id: filter.vulnId } : {}),
          ...(filter.status ? { status: filter.status } : {}),
          include_revoked: filter.includeRevoked,
          limit: 25,
          ...(cursor !== undefined ? { cursor } : {}),
        },
        vexListPageClientSchema
      ),
    JSON.stringify([filter, cursor])
  );

  function applyFilter(next: VexFilterState): void {
    const normalized: VexFilterState = {
      ...next,
      vulnId: normalizeVexFilterVulnId(next.vulnId),
    };
    setDraftFilter(normalized);
    setFilter(normalized);
    setCursors([]);
    statements.reload();
  }

  async function handleFileSelect(event: ChangeEvent<HTMLInputElement>): Promise<void> {
    setImportProblem(null);
    setImportError(null);
    setImportReceipt(null);
    const file = event.target.files?.[0];
    if (!file) {
      setSelectedFileName(null);
      return;
    }
    if (file.size === 0 || file.size > VEX_MAX_BYTES) {
      setSelectedFileName(null);
      setImportProblem('Choose a non-empty VEX JSON file of at most 2 MiB.');
      return;
    }
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
      setRawJson(text);
      setSelectedFileName(file.name);
    } catch {
      setSelectedFileName(null);
      setImportProblem('Cannot read the selected file as UTF-8 JSON.');
    }
  }

  async function handleImportSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (importBusy || !canImport) return;
    setImportProblem(null);
    setImportError(null);
    setImportReceipt(null);

    try {
      parseVexDocument(rawJson);
    } catch (error) {
      setImportProblem(
        error instanceof Error
          ? error.message
          : 'Provide a valid OpenVEX or CycloneDX VEX JSON document.'
      );
      textareaRef.current?.focus();
      return;
    }

    setImportBusy(true);
    try {
      const saved = await api.call(
        'vex.import',
        { document: rawJson },
        vexImportResponseClientSchema
      );
      setImportReceipt(saved);
      setRawJson('');
      setSelectedFileName(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      applyFilter(EMPTY_FILTER);
    } catch (error) {
      const code = errorCodeOf(error);
      if (code === 'invalid_input') {
        setImportProblem(
          'Server rejected the VEX document. Check format, fields, and justifications.'
        );
      } else {
        setImportError(code);
      }
    } finally {
      setImportBusy(false);
    }
  }

  function openRevokeDialog(stmt: VexStatementListItemClient): void {
    setRevokeTarget(stmt);
    setRevokeReason('');
    setRevokeProblem(null);
    setRevokeError(null);
  }

  function closeRevokeDialog(): void {
    if (revokeBusy) return;
    setRevokeTarget(null);
    setRevokeReason('');
    setRevokeProblem(null);
    setRevokeError(null);
  }

  async function confirmRevoke(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (revokeBusy || !revokeTarget) return;
    const trimmed = sanitizeVexText(revokeReason);
    if (trimmed.length === 0) {
      setRevokeProblem('Enter a reason for revoking this vendor VEX statement.');
      return;
    }
    if (trimmed.length > 500) {
      setRevokeProblem('Revocation reason must be at most 500 characters.');
      return;
    }
    setRevokeBusy(true);
    setRevokeProblem(null);
    setRevokeError(null);
    try {
      await api.call(
        'vex.revoke',
        { id: revokeTarget.id, reason: trimmed },
        vexStatementClientSchema
      );
      const revokedVuln = revokeTarget.vuln_id;
      setRevokeTarget(null);
      setRevokeReason('');
      setRevokeNotice(`Revoked vendor VEX statement for ${revokedVuln}.`);
      statements.reload();
    } catch (error) {
      setRevokeError(errorCodeOf(error));
    } finally {
      setRevokeBusy(false);
    }
  }

  const filtered = Boolean(filter.vulnId || filter.status || filter.includeRevoked);
  const items = statements.data?.items ?? [];

  return (
    <div className={column + ' ph-no-capture'}>
      <div
        className="rounded-[var(--radius-control)] border border-line bg-surface p-3 text-sm"
        role="note"
      >
        <div className={bar}>
          <ShieldWarning size={16} aria-hidden="true" />
          <strong>Advisory provenance only</strong>
          <StatusPill tone="signal">Never auto-closes findings</StatusPill>
        </div>
        <p className="mt-1 text-muted">{VEX_ADVISORY_NOTE}</p>
      </div>

      <section aria-labelledby={importHeadingId} className={card}>
        <div className="intake-section-title">
          <h2 id={importHeadingId} className="text-base font-semibold">
            <FileArrowUp size={20} aria-hidden="true" />
            Import VEX document
          </h2>
          <span className="text-xs text-muted">
            OpenVEX v0.2.0 or CycloneDX 1.4-1.6 JSON (max 2 MiB, 500 statements)
          </span>
        </div>

        {canImport ? (
          <form
            aria-label="Import a VEX document"
            className={column}
            onSubmit={(e) => void handleImportSubmit(e)}
          >
            <Field
              label="Load VEX JSON file (optional)"
              htmlFor={fileInputId}
              hint="Loads UTF-8 JSON locally into the editor below before submission."
            >
              <input
                ref={fileInputRef}
                id={fileInputId}
                type="file"
                accept=".json,application/json"
                disabled={importBusy}
                className={INPUT + ' py-1.5'}
                onChange={(e) => void handleFileSelect(e)}
              />
            </Field>
            {selectedFileName ? <p className={hint}>Loaded file: {selectedFileName}</p> : null}

            <Field
              label="VEX JSON document"
              htmlFor={jsonInputId}
              hint="Paste OpenVEX v0.2.0 or CycloneDX 1.4-1.6 VEX JSON. not_affected statements require a justification or impact statement."
            >
              <textarea
                ref={textareaRef}
                id={jsonInputId}
                name="vex_document"
                rows={8}
                disabled={importBusy}
                spellCheck={false}
                value={rawJson}
                onChange={(e) => {
                  setRawJson(e.target.value);
                  setImportProblem(null);
                  setImportError(null);
                }}
                aria-invalid={importProblem ? 'true' : undefined}
                aria-describedby={importProblem ? jsonErrorId : undefined}
                placeholder='{"@context":"https://openvex.dev/ns/v0.2.0","@id":"...","author":"...","timestamp":"2026-12-20T00:00:00Z","statements":[...]}'
                className={INPUT + ' min-h-36 py-2 font-mono text-xs'}
              />
            </Field>

            {importProblem ? (
              <p id={jsonErrorId} role="alert" className="text-sm text-danger">
                {importProblem}
              </p>
            ) : null}

            {importError ? (
              <ErrorNotice
                code={importError}
                surface="form"
                capability="vex.import"
                analytics={analytics}
              />
            ) : null}

            <div className="intake-actions">
              <p className="intake-hint">
                Documents are validated strictly offline with zero network fetches. Imported vendor
                claims never close active findings.
              </p>
              <Button
                type="submit"
                variant="primary"
                busy={importBusy}
                busyLabel="Importing VEX..."
              >
                <FileArrowUp size={16} aria-hidden="true" />
                Import VEX document
              </Button>
            </div>

            {importReceipt ? (
              <div
                role="status"
                className="rounded-[var(--radius-control)] border border-line bg-sunken p-3 text-sm"
              >
                <div className={bar}>
                  <CheckCircle size={16} aria-hidden="true" />
                  <strong>
                    Imported {importReceipt.imported} statement
                    {importReceipt.imported === 1 ? '' : 's'} (
                    {vexFormatLabel(importReceipt.format)})
                  </strong>
                  {importReceipt.skipped_duplicates > 0 ? (
                    <StatusPill tone="neutral">
                      {importReceipt.skipped_duplicates} duplicate
                      {importReceipt.skipped_duplicates === 1 ? '' : 's'} skipped
                    </StatusPill>
                  ) : null}
                  <StatusPill tone={importReceipt.matched_findings_count > 0 ? 'warn' : 'neutral'}>
                    {importReceipt.matched_findings_count} active finding
                    {importReceipt.matched_findings_count === 1 ? '' : 's'} correlated
                  </StatusPill>
                </div>
                <p className="mt-1 text-xs text-muted">
                  Document:{' '}
                  <code>
                    <Text value={importReceipt.document_id} />
                  </code>
                </p>
                <p className="mt-1 text-xs text-muted">{importReceipt.advisory_note}</p>
              </div>
            ) : null}
          </form>
        ) : (
          <p className={hint}>
            Read-only viewers can inspect imported VEX provenance below. Members and administrators
            can import OpenVEX or CycloneDX VEX documents.
          </p>
        )}
      </section>

      <section aria-labelledby={listHeadingId} className={card}>
        <div className="intake-section-title">
          <h2 id={listHeadingId} className="text-base font-semibold">
            <ShieldCheck size={20} aria-hidden="true" />
            Imported VEX statements
          </h2>
          <Button
            variant="quiet"
            onClick={() => statements.reload()}
            busy={statements.loading}
            busyLabel="Refreshing..."
          >
            <ArrowClockwise size={16} aria-hidden="true" />
            Refresh
          </Button>
        </div>

        <form
          aria-label="Filter VEX statements"
          className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_12rem_auto] sm:items-end"
          onSubmit={(e) => {
            e.preventDefault();
            applyFilter({ ...draftFilter, vulnId: draftFilter.vulnId.trim().toUpperCase() });
          }}
        >
          <Field label="Vulnerability ID" htmlFor={filterVulnId}>
            <input
              id={filterVulnId}
              className={INPUT + ' font-mono'}
              type="search"
              maxLength={120}
              placeholder="CVE-2025-12345 or GHSA-..."
              value={draftFilter.vulnId}
              onChange={(e) => setDraftFilter({ ...draftFilter, vulnId: e.target.value })}
            />
          </Field>
          <Field label="VEX status" htmlFor={filterStatusId}>
            <select
              id={filterStatusId}
              className={INPUT}
              value={draftFilter.status}
              onChange={(e) =>
                setDraftFilter({
                  ...draftFilter,
                  status: e.target.value as '' | VexStatus,
                })
              }
            >
              <option value="">All statuses</option>
              {VEX_STATUSES.map((status) => (
                <option key={status} value={status}>
                  {vexStatusLabel(status)}
                </option>
              ))}
            </select>
          </Field>
          <div className={bar}>
            <Button type="submit" busy={statements.loading}>
              Filter statements
            </Button>
            {filtered ? (
              <Button variant="quiet" onClick={() => applyFilter(EMPTY_FILTER)}>
                Clear filters
              </Button>
            ) : null}
          </div>
          <label
            htmlFor={filterRevokedId}
            className="flex min-h-9 cursor-pointer items-center gap-2 text-sm sm:col-span-3"
          >
            <input
              id={filterRevokedId}
              type="checkbox"
              checked={draftFilter.includeRevoked}
              onChange={(e) => {
                const next = { ...draftFilter, includeRevoked: e.target.checked };
                applyFilter(next);
              }}
            />
            <span>Include revoked statements</span>
          </label>
        </form>

        {revokeNotice ? (
          <p role="status" className="text-sm text-success">
            {revokeNotice}
          </p>
        ) : null}

        {statements.error ? (
          <div className={column}>
            <ErrorNotice
              code={statements.error}
              surface="page"
              capability="vex.list"
              analytics={analytics}
            />
            <div>
              <Button onClick={statements.reload}>Retry</Button>
            </div>
          </div>
        ) : !statements.data || (statements.loading && items.length === 0) ? (
          <p role="status" className={hint}>
            Loading VEX statements...
          </p>
        ) : items.length === 0 ? (
          <div className="intake-empty" role="status">
            <ShieldCheck size={32} aria-hidden="true" />
            <p>
              {filtered
                ? 'No VEX statements match these filters.'
                : 'No vendor VEX statements imported yet.'}
            </p>
            <span>
              {filtered
                ? 'Adjust the vulnerability ID or status filters, or clear filters to inspect all active statements.'
                : 'Import an OpenVEX v0.2.0 or CycloneDX 1.4-1.6 VEX JSON document above to correlate vendor advisory provenance against findings.'}
            </span>
          </div>
        ) : (
          <div aria-busy={statements.loading}>
            <TableFrame label="Imported VEX statements">
              <thead>
                <tr>
                  <th className={TH} scope="col">
                    Vulnerability
                  </th>
                  <th className={TH} scope="col">
                    Status
                  </th>
                  <th className={TH} scope="col">
                    Author &amp; format
                  </th>
                  <th className={TH} scope="col">
                    Product / justification
                  </th>
                  <th className={TH} scope="col">
                    Active findings
                  </th>
                  <th className={TH} scope="col">
                    Issued (UTC)
                  </th>
                  {canRevoke ? (
                    <th className={TH} scope="col">
                      Actions
                    </th>
                  ) : null}
                </tr>
              </thead>
              <tbody>
                {items.map((stmt) => {
                  const justLabel = vexJustificationLabel(stmt.justification);
                  return (
                    <tr key={stmt.id} className="border-t border-line align-top">
                      <td className={TD + ' font-mono text-xs'}>
                        <div>{stmt.vuln_id}</div>
                        <div className="mt-1 text-muted [overflow-wrap:anywhere]">
                          <Text value={stmt.document_id} />
                        </div>
                      </td>
                      <td className={TD}>
                        <div className="flex flex-col items-start gap-1">
                          <StatusPill tone={vexStatusTone(stmt.status)}>
                            {vexStatusLabel(stmt.status)}
                          </StatusPill>
                          {stmt.revoked_at ? <StatusPill tone="stop">Revoked</StatusPill> : null}
                        </div>
                      </td>
                      <td className={TD}>
                        <div className="font-medium [overflow-wrap:anywhere]">
                          <Text value={stmt.author} />
                        </div>
                        <div className="mt-0.5 text-xs text-muted">
                          {vexFormatLabel(stmt.format)}
                        </div>
                      </td>
                      <td className={TD + ' max-w-md [overflow-wrap:anywhere]'}>
                        <code className="text-xs">
                          <Text value={stmt.product_id} />
                        </code>
                        {justLabel ? (
                          <div className="mt-1 text-xs font-medium">{justLabel}</div>
                        ) : null}
                        {stmt.impact_statement ? (
                          <p className="mt-1 text-xs text-muted">
                            <Text value={stmt.impact_statement} />
                          </p>
                        ) : null}
                        {stmt.action_statement ? (
                          <p className="mt-1 text-xs text-muted">
                            Action: <Text value={stmt.action_statement} />
                          </p>
                        ) : null}
                        {stmt.revoked_at && stmt.revocation_reason ? (
                          <p className="mt-1 text-xs text-danger">
                            Revoked (
                            <time dateTime={stmt.revoked_at}>{formatTime(stmt.revoked_at)}</time>
                            ): <Text value={stmt.revocation_reason} />
                          </p>
                        ) : null}
                      </td>
                      <td className={TD + ' font-mono tabular-nums'}>
                        {stmt.matched_findings_count}
                      </td>
                      <td className={TD + ' whitespace-nowrap text-xs text-muted'}>
                        <time dateTime={stmt.issued_at}>{formatTime(stmt.issued_at)}</time>
                      </td>
                      {canRevoke ? (
                        <td className={TD}>
                          {stmt.revoked_at ? (
                            <span className="text-xs text-muted">Revoked</span>
                          ) : (
                            <Button variant="danger" onClick={() => openRevokeDialog(stmt)}>
                              <Prohibit size={14} aria-hidden="true" />
                              Revoke
                            </Button>
                          )}
                        </td>
                      ) : null}
                    </tr>
                  );
                })}
              </tbody>
            </TableFrame>
          </div>
        )}

        <Pager
          canPrevious={cursors.length > 0}
          canNext={Boolean(statements.data?.next_cursor)}
          busy={statements.loading}
          onPrevious={() => setCursors(cursors.slice(0, -1))}
          onNext={() => {
            const next = statements.data?.next_cursor;
            if (next) setCursors([...cursors, next]);
          }}
        />
      </section>

      <Dialog
        open={revokeTarget !== null}
        title={
          revokeTarget
            ? `Revoke VEX statement for ${revokeTarget.vuln_id}?`
            : 'Revoke VEX statement'
        }
        onClose={closeRevokeDialog}
      >
        {revokeTarget ? (
          <form className={column} onSubmit={(e) => void confirmRevoke(e)}>
            <p className="text-sm text-muted">
              Revoking marks this vendor statement inactive for future correlation while preserving
              the immutable audit trail. This action cannot be undone.
            </p>
            <p className="text-xs text-muted [overflow-wrap:anywhere]">
              Author: <Text value={revokeTarget.author} /> | Product:{' '}
              <code>
                <Text value={revokeTarget.product_id} />
              </code>
            </p>
            <Field
              label="Revocation reason"
              htmlFor={revokeReasonId}
              hint="Required (1 to 500 characters). Recorded in the audit trail."
            >
              <input
                id={revokeReasonId}
                className={INPUT}
                maxLength={500}
                required
                disabled={revokeBusy}
                value={revokeReason}
                onChange={(e) => {
                  setRevokeReason(e.target.value);
                  setRevokeProblem(null);
                  setRevokeError(null);
                }}
                aria-invalid={revokeProblem ? 'true' : undefined}
                aria-describedby={revokeProblem ? revokeErrorId : undefined}
                placeholder="Superseded by updated vendor advisory"
              />
            </Field>
            {revokeProblem ? (
              <p id={revokeErrorId} role="alert" className="text-sm text-danger">
                {revokeProblem}
              </p>
            ) : null}
            {revokeError ? <ErrorLine error={revokeError} /> : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button variant="secondary" onClick={closeRevokeDialog} disabled={revokeBusy}>
                Cancel
              </Button>
              <Button type="submit" variant="danger" busy={revokeBusy} busyLabel="Revoking...">
                Revoke statement
              </Button>
            </div>
          </form>
        ) : null}
      </Dialog>
    </div>
  );
}

/**
 * Compact advisory provenance card shown on /findings/:id whenever active vendor VEX statements
 * correlate with the finding's CVE, GHSA, or OSV identifiers.
 */
export function FindingVexCard({ findingId }: { findingId: string }): ReactNode {
  const { api } = useApp();
  const headingId = useId();
  const loaded = useLoad(
    () => api.call('vex.for_finding', { finding_id: findingId }, vexForFindingClientSchema),
    findingId
  );

  if (loaded.error) {
    return (
      <section aria-labelledby={headingId} className={card + ' text-sm'}>
        <h2 id={headingId} className="font-semibold">
          Vendor VEX provenance
        </h2>
        <ErrorLine error={loaded.error} retry={loaded.reload} />
      </section>
    );
  }

  if (!loaded.data || loaded.data.statements.length === 0) {
    return null;
  }

  const { statements, advisory_note: advisoryNote } = loaded.data;

  return (
    <section aria-labelledby={headingId} className={card + ' ph-no-capture text-sm'}>
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <ShieldCheck size={18} aria-hidden="true" />
          <h2 id={headingId} className="font-semibold">
            Vendor VEX provenance ({statements.length})
          </h2>
        </div>
        <StatusPill tone="signal">Advisory only</StatusPill>
      </div>
      <p className="text-xs text-muted">{advisoryNote}</p>
      <ul className="space-y-2 border-t border-line pt-3">
        {statements.map((stmt) => {
          const justLabel = vexJustificationLabel(stmt.justification);
          return (
            <li
              key={stmt.id}
              className="rounded-[var(--radius-control)] border border-line bg-sunken p-3 text-xs"
            >
              <div className={bar}>
                <code className="font-semibold">{stmt.vuln_id}</code>
                <StatusPill tone={vexStatusTone(stmt.status)}>
                  {vexStatusLabel(stmt.status)}
                </StatusPill>
                <StatusPill tone="neutral">{vexFormatLabel(stmt.format)}</StatusPill>
                <time className="text-muted" dateTime={stmt.issued_at}>
                  {formatTime(stmt.issued_at)}
                </time>
              </div>
              <dl className="mt-2 grid gap-1 sm:grid-cols-[120px_minmax(0,1fr)]">
                <dt className="text-muted">Author</dt>
                <dd className="[overflow-wrap:anywhere]">
                  <Text value={stmt.author} />
                </dd>
                <dt className="text-muted">Document</dt>
                <dd className="font-mono [overflow-wrap:anywhere]">
                  <Text value={stmt.document_id} />
                </dd>
                <dt className="text-muted">Product</dt>
                <dd className="font-mono [overflow-wrap:anywhere]">
                  <Text value={stmt.product_id} />
                </dd>
                {justLabel ? (
                  <>
                    <dt className="text-muted">Justification</dt>
                    <dd>{justLabel}</dd>
                  </>
                ) : null}
                {stmt.impact_statement ? (
                  <>
                    <dt className="text-muted">Impact</dt>
                    <dd className="[overflow-wrap:anywhere]">
                      <Text value={stmt.impact_statement} />
                    </dd>
                  </>
                ) : null}
                {stmt.action_statement ? (
                  <>
                    <dt className="text-muted">Action</dt>
                    <dd className="[overflow-wrap:anywhere]">
                      <Text value={stmt.action_statement} />
                    </dd>
                  </>
                ) : null}
              </dl>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
