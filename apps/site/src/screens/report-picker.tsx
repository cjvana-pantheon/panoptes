import { useState, type RefObject } from 'react';
import { FileArrowUp, FileText, X } from '@phosphor-icons/react';
import { Button, Field } from '../ui.js';

type Properties = {
  control: RefObject<HTMLInputElement | null>;
  selected: File | null;
  busy: boolean;
  problem: string | null;
  select: (file: File | null, error?: string) => void;
};

export function ReportPicker({ control, selected, busy, select, problem }: Properties) {
  const [drag, setDrag] = useState(false);
  function reset(message?: string) {
    if (!control.current || busy) return;
    control.current.value = '';
    select(null, message);
    control.current.focus({ preventScroll: true });
  }
  return (
    <div className="intake-full">
      <Field label="Report file" htmlFor="report-file">
        <div className="report-picker-row">
          <div
            className="report-picker"
            data-drag={drag && !busy}
            data-busy={busy}
            data-selected={!!selected}
            data-invalid={!!problem}
            onDragOver={(e) => {
              e.preventDefault();
              const files = e.dataTransfer.types.includes('Files');
              e.dataTransfer.dropEffect = !busy && files ? 'copy' : 'none';
              setDrag(!busy && files);
            }}
            onDragLeave={() => setDrag(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDrag(false);
              const picker = control.current;
              if (!picker || busy || !e.dataTransfer.types.includes('Files')) return;
              if (e.dataTransfer.files.length !== 1) {
                reset('Drop one report at a time.');
                return;
              }
              // Keep the native FileList authoritative for validation and assistive
              // technology. A drop must invalidate the previous confirmation.
              try {
                picker.files = e.dataTransfer.files;
              } catch {
                reset('Choose the file with the file picker instead.');
                return;
              }
              select(picker.files[0] ?? null);
              picker.focus({ preventScroll: true });
            }}
          >
            <input
              required
              ref={control}
              type="file"
              id="report-file"
              aria-invalid={problem ? true : undefined}
              aria-describedby={
                problem ? 'report-problem file-detail file-help' : 'file-detail file-help'
              }
              accept=".sarif,.json,application/json,application/sarif+json"
              onChange={(e) => select(e.currentTarget.files?.[0] ?? null)}
            />
            {selected ? (
              <FileText size={24} aria-hidden="true" />
            ) : (
              <FileArrowUp size={24} aria-hidden="true" />
            )}
            <div id="file-detail" aria-live="polite" aria-atomic="true">
              {selected ? (
                <>
                  <bdi>{selected.name}</bdi>
                  <small>
                    {selected.size.toLocaleString()} {selected.size === 1 ? 'byte' : 'bytes'}{' '}
                    &middot; Choose another file
                  </small>
                </>
              ) : (
                <>
                  <span>
                    Choose a file <span className="drop-hint">or drop it here</span>
                  </span>
                  <small>UTF-8 JSON &middot; Up to 448 KiB</small>
                </>
              )}
            </div>
          </div>
          {selected ? (
            <Button
              variant="quiet"
              aria-label="Remove selected file"
              title="Remove selected file"
              disabled={busy}
              onClick={() => reset()}
            >
              <X size={17} aria-hidden="true" />
            </Button>
          ) : null}
        </div>
        {problem && (
          <p className="intake-issue" id="report-problem" role="alert">
            {problem}
          </p>
        )}
        <p id="file-help" className="intake-hint">
          Issues v1, SARIF 2.1.0, OpenGrep JSON or CycloneDX JSON 1.4 to 1.7.
        </p>
      </Field>
    </div>
  );
}
