import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { z } from 'zod';
import { INTAKE_FORMATS } from '@panoptes/core/intake';
import { SEVERITIES } from '@panoptes/core/enums';
import {
  releaseDraft,
  releasePolicyView,
  releasePreview,
  type ReleaseDraft,
  type ReleasePolicyView,
  type releaseReport,
} from '@panoptes/core/releases';
import { errorCodeOf } from '../api.js';
import { Button, Dialog, Field, INPUT, Text, useApp } from '../ui.js';
import { formats } from './intake-model.js';

type Report = z.output<typeof releaseReport>;
type Editing = ReleasePolicyView | 'new' | null;
type Stream = ReleaseDraft['streams'][number];

export function evidenceLabel(report: Report) {
  switch (report.state) {
    case 'complete':
      return report.count + ' ' + (report.count === 1 ? 'entry' : 'entries');
    case 'missing':
      return 'Missing report';
    case 'empty_inventory':
      return 'Empty inventory';
    case 'skipped':
      return report.skipped + ' skipped';
    case 'inconsistent':
      return 'Entry count mismatch';
  }
}
export function PolicyScope({ rule }: { rule: ReleasePolicyView }) {
  return (
    <div className="ph-no-capture min-w-0 [overflow-wrap:anywhere]">
      <p className="text-sm font-semibold">
        <Text value={rule.repository} /> / <Text value={rule.workspace} />
      </p>
      <p className="text-xs leading-5 text-muted">
        <Text value={rule.branch} /> / Version {rule.version} / {rule.threshold} and above
      </p>
    </div>
  );
}

function message(error: unknown) {
  switch (errorCodeOf(error)) {
    case 'conflict':
      return 'The policy or baseline changed. Close this window, refresh and review the latest version.';
    case 'forbidden':
      return 'An active signed-in administrator must change a policy.';
    default:
      return 'Could not complete this action. Refresh policies before retrying a change.';
  }
}
function blank(): Stream {
  return { format: 'issues', channel: '' };
}

type FormProps = {
  rule: ReleasePolicyView | null;
  busy: boolean;
  setBusy: (value: boolean) => void;
  onClose: () => void;
  onDone: (rule: ReleasePolicyView) => void;
};
function PolicyForm({ rule, busy, setBusy, onClose, onDone }: FormProps) {
  const { api } = useApp();
  const [streams, setStreams] = useState<Stream[]>(
    () => rule?.streams.map((s) => ({ format: s.format, channel: s.channel.text })) ?? [blank()]
  );
  const [review, setReview] = useState<{
    draft: ReleaseDraft;
    result: z.output<typeof releasePreview>;
  } | null>(null);
  const [error, setError] = useState('');
  const info = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (review || error) info.current?.focus();
  }, [review, error]);
  function reset() {
    setReview(null);
    setError('');
  }
  function change(rows: Stream[]) {
    reset();
    setStreams(rows);
  }
  async function preview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || review?.result.digest) return;
    const raw = new FormData(event.currentTarget);
    const parsed = releaseDraft.safeParse({
      repository: raw.get('repository'),
      workspace: raw.get('workspace'),
      branch: raw.get('branch'),
      baseline_branch: raw.get('baseline_branch'),
      baseline_sha: raw.get('baseline_sha'),
      threshold: raw.get('threshold'),
      previous_id: rule?.id ?? null,
      streams,
    });
    reset();
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message ?? 'Check the policy fields.');
      return;
    }
    setBusy(true);
    try {
      const result = await api.call('releases.preview', parsed.data, releasePreview);
      setReview({ draft: parsed.data, result });
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }
  async function activate() {
    if (busy || !review?.result.digest) return;
    setBusy(true);
    setError('');
    try {
      const saved = await api.call(
        'releases.activate',
        { ...review.draft, digest: review.result.digest },
        releasePolicyView
      );
      onDone(saved);
    } catch (e) {
      setReview(null);
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }
  const fields = [
    {
      key: 'repository',
      label: 'Repository',
      initial: rule?.repository.text ?? '',
      placeholder: 'demo/shop',
    },
    {
      key: 'workspace',
      label: 'Workspace folder',
      initial: rule?.workspace.text ?? '.',
      placeholder: 'apps/site',
    },
    {
      key: 'branch',
      label: 'Release branch',
      initial: rule?.branch.text ?? 'main',
      placeholder: 'main',
    },
    {
      key: 'baseline_branch',
      label: 'Baseline branch',
      initial: rule?.baseline_branch.text ?? 'main',
      placeholder: 'main',
    },
    {
      key: 'baseline_sha',
      label: 'Baseline commit SHA',
      initial: rule?.baseline_sha.text ?? '',
      placeholder: 'Full 40 or 64 character hash',
    },
  ];
  return (
    <form
      className="ph-no-capture grid min-w-0 gap-4"
      onChange={reset}
      onSubmit={(event) => void preview(event)}
    >
      <p className="text-sm leading-5 text-muted">
        Pin a known commit for comparison. A new unresolved finding at or above your threshold will
        block a release.
      </p>
      <fieldset disabled={busy} className="grid min-w-0 gap-3 sm:grid-cols-2">
        {fields.map((f) => (
          <div key={f.key} className={f.key === 'baseline_sha' ? 'sm:col-span-2' : ''}>
            <Field label={f.label} htmlFor={'release-' + f.key}>
              <input
                id={'release-' + f.key}
                className={INPUT}
                name={f.key}
                required
                autoComplete="off"
                spellCheck={false}
                readOnly={!!rule && !f.key.startsWith('baseline_')}
                defaultValue={f.initial}
                placeholder={f.placeholder}
              />
            </Field>
          </div>
        ))}
        <div className="sm:col-span-2">
          <Field htmlFor="release-threshold" label="Block new findings at or above">
            <select
              id="release-threshold"
              name="threshold"
              className={INPUT}
              defaultValue={rule?.threshold ?? 'high'}
            >
              {SEVERITIES.map((level) => (
                <option value={level} key={level}>
                  {level}
                </option>
              ))}
            </select>
          </Field>
        </div>
      </fieldset>
      <fieldset disabled={busy} className="grid min-w-0 gap-3">
        <legend className="mb-1 text-sm font-semibold">Required reports</legend>
        <p className="text-xs leading-5 text-muted">
          Match each format and channel exactly on both commits. Include an Issues v1, OpenGrep or
          SARIF report.
        </p>
        {streams.map((stream, index) => (
          <div key={index} className="flex flex-wrap items-end gap-2">
            <div className="min-w-28 flex-1">
              <Field htmlFor={'kind-' + index} label={'Format ' + (index + 1)}>
                <select
                  id={'kind-' + index}
                  className={INPUT}
                  value={stream.format}
                  onChange={(e) => {
                    const value = e.target.value;
                    const format = INTAKE_FORMATS.find((k) => k === value);
                    if (format) change(streams.map((s, i) => (i === index ? { ...s, format } : s)));
                  }}
                >
                  {Object.entries(formats).map(([key, label]) => (
                    <option key={key} value={key}>
                      {label}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="min-w-32 grow basis-36">
              <Field htmlFor={'channel-' + index} label={'Channel ' + (index + 1)}>
                <input
                  id={'channel-' + index}
                  className={INPUT}
                  required
                  maxLength={96}
                  value={stream.channel}
                  onChange={(e) =>
                    change(
                      streams.map((s, i) => (i === index ? { ...s, channel: e.target.value } : s))
                    )
                  }
                  autoComplete="off"
                  placeholder={stream.format === 'cyclonedx' ? 'Components' : 'Tool or job name'}
                />
              </Field>
            </div>
            {streams.length > 1 && (
              <Button
                aria-label={'Remove report ' + (index + 1)}
                onClick={() => change(streams.filter((_, i) => index !== i))}
              >
                Remove
              </Button>
            )}
          </div>
        ))}
        {streams.length < 4 && (
          <div>
            <Button variant="quiet" onClick={() => change([...streams, blank()])}>
              Add report
            </Button>
          </div>
        )}
      </fieldset>
      {error && (
        <div role="alert" ref={info} tabIndex={-1} className="text-sm text-danger">
          {error}
        </div>
      )}
      {review && (
        <div
          role="status"
          ref={info}
          tabIndex={-1}
          className="space-y-2 rounded-lg bg-sunken p-3 text-sm"
        >
          <p className="font-semibold">
            {review.result.digest
              ? 'Version ' + review.result.version + ' is ready for activation.'
              : 'The baseline is incomplete.'}
          </p>
          {review.result.baseline.map((item, index) => (
            <p key={index} className="text-xs [overflow-wrap:anywhere]">
              {review.draft.streams[index]?.channel} / {evidenceLabel(item)}
            </p>
          ))}
          <p className="text-xs leading-5 text-muted">
            {review.result.digest
              ? 'These receipts stay pinned until the next revision. Update CI to require this version.'
              : 'Import the missing or corrected baseline reports, then preview again.'}
          </p>
        </div>
      )}
      <div className="sticky bottom-0 -mx-5 -mb-5 flex flex-wrap justify-end gap-2 border-t border-line bg-surface px-5 py-3">
        <Button disabled={busy} onClick={onClose}>
          Cancel
        </Button>
        {review?.result.digest ? (
          <Button
            variant="primary"
            busy={busy}
            busyLabel="Activating..."
            onClick={() => void activate()}
          >
            Activate version {review.result.version}
          </Button>
        ) : (
          <Button type="submit" variant="primary" busy={busy} busyLabel="Checking baseline...">
            Preview policy
          </Button>
        )}
      </div>
    </form>
  );
}

export function PolicyEditor({
  editing,
  onClose,
  onDone,
}: {
  editing: Editing;
  onClose: () => void;
  onDone: (rule: ReleasePolicyView) => void;
}) {
  const [busy, setBusy] = useState(false);
  return (
    <Dialog
      open={editing !== null}
      title={editing === 'new' ? 'New release policy' : 'Revise policy'}
      onClose={() => {
        if (!busy) onClose();
      }}
    >
      {editing && (
        <PolicyForm
          rule={editing === 'new' ? null : editing}
          busy={busy}
          setBusy={setBusy}
          onClose={onClose}
          onDone={onDone}
        />
      )}
    </Dialog>
  );
}

export function RetirePolicy({
  rule,
  onClose,
  onDone,
}: {
  rule: ReleasePolicyView | null;
  onClose: () => void;
  onDone: (rule: ReleasePolicyView) => void;
}) {
  const { api } = useApp();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  function close() {
    if (!busy) {
      setError('');
      onClose();
    }
  }
  async function retire() {
    if (!rule || busy) return;
    setBusy(true);
    setError('');
    try {
      onDone(await api.call('releases.retire', { id: rule.id }, releasePolicyView));
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog title="Retire policy" open={!!rule} onClose={close}>
      {rule && <PolicyScope rule={rule} />}
      <p className="text-sm leading-6">
        New checks will stop for this workspace and branch. CI will return an incomplete result.
        Existing decisions remain available.
      </p>
      {error && (
        <p className="text-sm text-danger" role="alert">
          {error}
        </p>
      )}
      <div className="flex flex-wrap justify-end gap-2">
        <Button disabled={busy} onClick={close}>
          Cancel
        </Button>
        <Button variant="danger" busy={busy} busyLabel="Retiring..." onClick={() => void retire()}>
          Confirm retirement
        </Button>
      </div>
    </Dialog>
  );
}
