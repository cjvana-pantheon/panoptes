// Two-step repository finding retirement dialog for watched and already-unwatched repositories.
// Step 1 calls read-only `repos.retirement_preview` to inspect active repo, linked PR, detached PR,
// overdue, and already-closed counts plus a deterministic SHA-256 `scope_digest`.
// Step 2 requires an explicit decommission reason and calls `repos.retire_findings` with the
// reviewed `expected_scope_digest` and a per-snapshot `idempotency_key` for safe retries.
import { isRepoName } from '@panoptes/core';
import { type FormEvent, type ReactNode, useEffect, useId, useState } from 'react';
import { z } from 'zod';
import { errorCodeOf } from '../api.js';
import { FINDING_SOURCES, SEVERITIES, label } from '../enums.js';
import { formatTime } from '../format.js';
import { Button, Dialog, Field, INPUT, Mark, Text, useApp } from '../ui.js';
import { StatusPill } from './parity-ui.js';
import { outside, useAction } from './workflow-ui.js';

const countSchema = z.int().min(0);
const sha256Schema = z.string().regex(/^[0-9a-f]{64}$/);

export const retirementPreviewItemSchema = z.object({
  id: z.guid(),
  title: outside,
  severity: z.enum(SEVERITIES),
  status: z.enum(['open', 'triaged', 'awaiting_promotion']),
  asset_key: z.string(),
  overdue: z.boolean(),
  due_at: z.string().nullable(),
  source: z.enum(FINDING_SOURCES),
  rule_id: z.string(),
});

export const retirementLinkedPullSchema = z.object({
  asset_key: z.string(),
  pull_number: z.int().nonnegative().nullable(),
  detached: z.boolean(),
  active_count: countSchema,
  overdue_count: countSchema,
});

export const retirementPreviewSchema = z.object({
  repo: z.string(),
  watched: z.boolean(),
  watch_enabled: z.boolean().nullable(),
  include_pulls: z.boolean(),
  counts: z.object({
    repo_active: countSchema,
    pull_active: countSchema,
    detached_pull_active: countSchema,
    total_active: countSchema,
    overdue_active: countSchema,
    already_closed: countSchema,
    already_retired: countSchema,
  }),
  by_severity: z.object({
    critical: countSchema,
    high: countSchema,
    medium: countSchema,
    low: countSchema,
    info: countSchema,
  }),
  linked_pulls: z.array(retirementLinkedPullSchema),
  overdue_finding_ids: z.array(z.guid()),
  overdue_truncated: z.boolean(),
  items: z.array(retirementPreviewItemSchema),
  next_cursor: z.string().nullable(),
  scope_digest: sha256Schema,
});
export type RetirementPreview = z.output<typeof retirementPreviewSchema>;

export const retireFindingsResultSchema = z.object({
  run_id: z.guid(),
  repo: z.string(),
  include_pulls: z.boolean(),
  replayed: z.boolean(),
  retired_count: countSchema,
  skipped_already_closed: countSchema,
  retired_finding_ids: z.array(z.guid()),
  scope_digest: sha256Schema,
  reason: outside,
  retired_at: z.string(),
});
export type RetireFindingsResult = z.output<typeof retireFindingsResultSchema>;

export function validateRetirementReason(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length < 8) {
    return 'Enter a decommission reason of at least 8 characters.';
  }
  if (trimmed.length > 500) {
    return 'Keep the decommission reason within 500 characters.';
  }
  return null;
}

export function generateRetirementIdempotencyKey(): string {
  const id =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
  return `retire-${id}`;
}

export function buildRetireAnnouncement(result: RetireFindingsResult): string {
  const retiredWord = result.retired_count === 1 ? 'finding' : 'findings';
  const base = result.replayed
    ? `Replayed retirement for ${result.repo}: ${result.retired_count} active ${retiredWord} retired`
    : `Retired ${result.retired_count} active ${retiredWord} for ${result.repo}`;
  return result.skipped_already_closed > 0
    ? `${base} (${result.skipped_already_closed} already closed left untouched).`
    : `${base}.`;
}

export function RepoRetirementDialog({
  open,
  initialRepo,
  onClose,
  onRetired,
}: {
  open: boolean;
  initialRepo: string;
  onClose: () => void;
  onRetired: (result: RetireFindingsResult) => void;
}): ReactNode {
  const { api } = useApp();
  const repoId = useId();
  const includePullsId = useId();
  const reasonId = useId();
  const reasonErrorId = useId();

  const [repoInput, setRepoInput] = useState(initialRepo);
  const [includePulls, setIncludePulls] = useState(true);
  const [reason, setReason] = useState('');
  const [reasonError, setReasonError] = useState<string | null>(null);
  const [repoError, setRepoError] = useState<string | null>(null);
  const [preview, setPreview] = useState<RetirementPreview | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [moreLoading, setMoreLoading] = useState(false);
  const [idempotencyKey, setIdempotencyKey] = useState<string>(() =>
    generateRetirementIdempotencyKey()
  );

  const retireAction = useAction();

  async function loadPreview(targetRepo: string, withPulls: boolean): Promise<void> {
    const trimmed = targetRepo.trim();
    if (!isRepoName(trimmed)) {
      setRepoError('Use a repository name such as acme/service without spaces.');
      return;
    }
    setRepoError(null);
    setPreviewError(null);
    retireAction.reset();
    setPreviewLoading(true);
    try {
      const next = await api.call(
        'repos.retirement_preview',
        { repo: trimmed, include_pulls: withPulls, limit: 25 },
        retirementPreviewSchema
      );
      setPreview(next);
      setIdempotencyKey(generateRetirementIdempotencyKey());
    } catch (error: unknown) {
      setPreview(null);
      setPreviewError(errorCodeOf(error));
    } finally {
      setPreviewLoading(false);
    }
  }

  async function loadMoreItems(): Promise<void> {
    if (!preview || !preview.next_cursor || moreLoading) return;
    setMoreLoading(true);
    try {
      const nextPage = await api.call(
        'repos.retirement_preview',
        {
          repo: preview.repo,
          include_pulls: preview.include_pulls,
          limit: 25,
          cursor: preview.next_cursor,
        },
        retirementPreviewSchema
      );
      setPreview((current) =>
        current
          ? {
              ...nextPage,
              items: [...current.items, ...nextPage.items],
            }
          : nextPage
      );
    } catch (error: unknown) {
      setPreviewError(errorCodeOf(error));
    } finally {
      setMoreLoading(false);
    }
  }

  useEffect(() => {
    if (!open) return;
    setRepoInput(initialRepo);
    setIncludePulls(true);
    setReason('');
    setReasonError(null);
    setRepoError(null);
    setPreview(null);
    setPreviewError(null);
    retireAction.reset();
    if (initialRepo && isRepoName(initialRepo)) {
      void loadPreview(initialRepo, true);
    }
  }, [open, initialRepo]);

  function handlePreviewSubmit(event: FormEvent): void {
    event.preventDefault();
    void loadPreview(repoInput, includePulls);
  }

  function handleRetire(): void {
    if (!preview || preview.counts.total_active === 0) return;
    const validation = validateRetirementReason(reason);
    if (validation) {
      setReasonError(validation);
      return;
    }
    setReasonError(null);
    retireAction.run(async () => {
      const result = await api.call(
        'repos.retire_findings',
        {
          repo: preview.repo,
          include_pulls: preview.include_pulls,
          reason: reason.trim(),
          expected_scope_digest: preview.scope_digest,
          idempotency_key: idempotencyKey,
        },
        retireFindingsResultSchema
      );
      onRetired(result);
    });
  }

  const busy = previewLoading || retireAction.busy;
  const trimmedRepo = repoInput.trim();
  const previewMatchesInput =
    preview !== null && preview.repo === trimmedRepo && preview.include_pulls === includePulls;
  const reasonValid = validateRetirementReason(reason) === null;
  const canConfirm =
    previewMatchesInput &&
    preview.counts.total_active > 0 &&
    reasonValid &&
    !busy &&
    retireAction.error !== 'conflict';

  return (
    <Dialog
      open={open}
      title="Retire repository findings"
      onClose={() => {
        if (!busy) onClose();
      }}
    >
      <div className="flex max-h-[75vh] flex-col gap-4 overflow-y-auto pr-1 text-sm">
        <p className="text-muted">
          Mark active findings for a decommissioned repository as <strong>Retired</strong> (never
          Fixed). Already-closed findings stay untouched, and watched repository settings are not
          changed. Works for both watched and already-unwatched repositories.
        </p>

        <form className="flex flex-col gap-3" onSubmit={handlePreviewSubmit}>
          <Field
            label="Repository name"
            htmlFor={repoId}
            hint="Exact repository slug (for example acme/legacy-api). Prefix collisions are never matched."
          >
            <input
              id={repoId}
              className={INPUT + ' ph-no-capture'}
              required
              maxLength={100}
              pattern="^[A-Za-z0-9._\-]+(?:\/[A-Za-z0-9._\-]+)*$"
              placeholder="acme/legacy-api"
              value={repoInput}
              disabled={busy}
              aria-invalid={repoError ? 'true' : undefined}
              onChange={(e) => {
                setRepoInput(e.target.value);
                setRepoError(null);
                retireAction.reset();
              }}
            />
          </Field>

          <label htmlFor={includePullsId} className="flex items-center gap-2 text-sm text-ink">
            <input
              id={includePullsId}
              type="checkbox"
              checked={includePulls}
              disabled={busy}
              onChange={(e) => {
                const next = e.target.checked;
                setIncludePulls(next);
                retireAction.reset();
                if (preview && trimmedRepo && isRepoName(trimmedRepo)) {
                  void loadPreview(trimmedRepo, next);
                }
              }}
            />
            <span>Include linked and detached pull request findings</span>
          </label>

          {repoError ? (
            <p role="alert" className="text-xs text-danger">
              {repoError}
            </p>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" busy={previewLoading} busyLabel="Previewing..." disabled={busy}>
              {previewMatchesInput ? 'Refresh preview' : 'Preview scope'}
            </Button>
          </div>
        </form>

        {previewError ? (
          <p role="alert" className="text-xs text-danger">
            Could not load retirement preview ({previewError}). Check the repository name and retry.
          </p>
        ) : null}

        {previewMatchesInput ? (
          <div className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-line bg-sunken p-3 ph-no-capture">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <code className="font-mono text-xs font-semibold text-ink">{preview.repo}</code>
                <StatusPill
                  tone={preview.watched ? (preview.watch_enabled ? 'go' : 'warn') : 'neutral'}
                >
                  {preview.watched
                    ? preview.watch_enabled
                      ? 'Watched (active)'
                      : 'Watched (paused)'
                    : 'Unwatched'}
                </StatusPill>
              </div>
              <span className="font-mono text-xs text-muted" title={preview.scope_digest}>
                Digest {preview.scope_digest.slice(0, 12)}...
              </span>
            </div>

            <dl className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
              <div className="rounded border border-line bg-surface p-2">
                <dt className="text-muted">Active to retire</dt>
                <dd className="mt-0.5 font-mono text-base font-semibold text-ink">
                  {preview.counts.total_active}
                </dd>
              </div>
              <div className="rounded border border-line bg-surface p-2">
                <dt className="text-muted">Repo / PR</dt>
                <dd className="mt-0.5 font-mono text-xs text-ink">
                  {preview.counts.repo_active} repo &middot; {preview.counts.pull_active} PR
                  {preview.counts.detached_pull_active > 0
                    ? ` (${preview.counts.detached_pull_active} detached)`
                    : ''}
                </dd>
              </div>
              <div className="rounded border border-line bg-surface p-2">
                <dt className="text-muted">Overdue active</dt>
                <dd
                  className={
                    preview.counts.overdue_active > 0
                      ? 'mt-0.5 font-mono text-base font-semibold text-danger'
                      : 'mt-0.5 font-mono text-base font-semibold text-ink'
                  }
                >
                  {preview.counts.overdue_active}
                </dd>
              </div>
              <div className="rounded border border-line bg-surface p-2">
                <dt className="text-muted">Already closed</dt>
                <dd className="mt-0.5 font-mono text-xs text-muted">
                  {preview.counts.already_closed} untouched
                  {preview.counts.already_retired > 0
                    ? ` (${preview.counts.already_retired} retired)`
                    : ''}
                </dd>
              </div>
            </dl>

            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-muted">Active by severity:</span>
              {SEVERITIES.toReversed().map((sev) =>
                preview.by_severity[sev] > 0 ? (
                  <StatusPill key={sev}>
                    {label(sev)}: {preview.by_severity[sev]}
                  </StatusPill>
                ) : null
              )}
              {preview.counts.total_active === 0 ? <span className="text-muted">None</span> : null}
            </div>

            {preview.linked_pulls.length > 0 ? (
              <div className="flex flex-col gap-1">
                <p className="text-xs font-medium text-ink">
                  Pull requests in scope ({preview.linked_pulls.length})
                </p>
                <ul className="flex max-h-28 flex-col gap-1 overflow-y-auto text-xs">
                  {preview.linked_pulls.map((pr) => (
                    <li
                      key={pr.asset_key}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-line bg-surface px-2 py-1"
                    >
                      <span className="flex items-center gap-1.5 font-mono">
                        <span>{pr.asset_key}</span>
                        {pr.detached ? <StatusPill tone="warn">Detached</StatusPill> : null}
                      </span>
                      <span className="font-mono text-muted">
                        {pr.active_count} active
                        {pr.overdue_count > 0 ? ` (${pr.overdue_count} overdue)` : ''}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}

            {preview.items.length > 0 ? (
              <div className="flex flex-col gap-1">
                <p className="text-xs font-medium text-ink">
                  Matching active findings (showing {preview.items.length} of{' '}
                  {preview.counts.total_active})
                </p>
                <ul className="flex max-h-40 flex-col gap-1 overflow-y-auto text-xs">
                  {preview.items.map((item) => (
                    <li
                      key={item.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-line bg-surface px-2 py-1"
                    >
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <Mark value={item.severity} />
                        <span className="font-medium text-ink [overflow-wrap:anywhere]">
                          <Text value={item.title} />
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 font-mono text-muted">
                        <code>{item.asset_key}</code>
                        {item.overdue ? (
                          <StatusPill tone="stop">Overdue</StatusPill>
                        ) : item.due_at ? (
                          <span>Due {formatTime(item.due_at)}</span>
                        ) : null}
                      </div>
                    </li>
                  ))}
                </ul>
                {preview.next_cursor ? (
                  <Button
                    variant="quiet"
                    busy={moreLoading}
                    busyLabel="Loading..."
                    onClick={() => void loadMoreItems()}
                    className="self-start"
                  >
                    Load more matching findings
                  </Button>
                ) : null}
              </div>
            ) : (
              <p className="text-xs text-muted">
                No active findings match this scope. Nothing to retire.
              </p>
            )}
          </div>
        ) : null}

        {previewMatchesInput && preview.counts.total_active > 0 ? (
          <div className="flex flex-col gap-2">
            <Field
              label="Decommission reason"
              htmlFor={reasonId}
              hint="Required (8 to 500 characters). Recorded on every retired finding and in the retirement ledger."
            >
              <textarea
                id={reasonId}
                rows={3}
                minLength={8}
                maxLength={500}
                required
                disabled={busy}
                className={INPUT + ' py-2 ph-no-capture'}
                placeholder="Repository archived and decommissioned after service migration."
                value={reason}
                aria-invalid={reasonError ? 'true' : undefined}
                aria-describedby={reasonError ? reasonErrorId : undefined}
                onChange={(e) => {
                  setReason(e.target.value);
                  if (reasonError) setReasonError(null);
                }}
              />
            </Field>
            {reasonError ? (
              <p id={reasonErrorId} role="alert" className="text-xs text-danger">
                {reasonError}
              </p>
            ) : null}
          </div>
        ) : null}

        {retireAction.error === 'conflict' ? (
          <div className="v2-callout" data-tone="warn" role="alert">
            <div className="flex flex-col gap-2">
              <span>
                Active findings in this repository changed since the preview was taken. Refresh the
                preview before confirming retirement; your typed reason is preserved.
              </span>
              <Button
                onClick={() => void loadPreview(trimmedRepo, includePulls)}
                disabled={busy}
                className="self-start"
              >
                Refresh preview
              </Button>
            </div>
          </div>
        ) : (
          retireAction.feedback
        )}

        <div className="flex justify-end gap-2 border-t border-line pt-3">
          <Button disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="danger"
            busy={retireAction.busy}
            busyLabel="Retiring..."
            disabled={!canConfirm}
            onClick={handleRetire}
          >
            {previewMatchesInput && preview.counts.total_active > 0
              ? `Retire ${preview.counts.total_active} active ${preview.counts.total_active === 1 ? 'finding' : 'findings'}`
              : 'Retire active findings'}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}
