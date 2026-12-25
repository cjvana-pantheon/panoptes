import {
  type FormEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
} from 'react';
import { z } from 'zod';
import { errorCodeOf, pageOf } from '../api.js';
import { label } from '../enums.js';
import { errorSentence } from '../errors.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { navigate, useHistoryState } from '../navigation.js';
import { Button, Field, INPUT, Pager, useApp } from '../ui.js';

export const outside = z.object({ untrusted: z.literal(true), text: z.string() }).readonly();
export const ack = z.object({ id: z.guid() });
export const column = 'flex min-w-0 flex-col gap-4';
export const card = column + ' rounded-[var(--radius-control)] border border-line bg-surface p-4';
export const rows =
  'ph-no-capture min-w-0 divide-y divide-line rounded-[var(--radius-control)] border border-line bg-surface text-sm [overflow-wrap:anywhere]';
export const actionLink = 'font-medium text-accent underline-offset-2 hover:underline';
export const check = 'flex min-h-9 cursor-pointer items-center gap-2 text-sm';
export const hint = 'text-sm text-muted';
export const bar = 'flex flex-wrap items-center gap-2';

export function Deadline({ date, late }: { date: string | null; late: boolean }): ReactNode {
  return date ? (
    <span className={late ? 'work-due text-danger' : 'work-due text-muted'}>
      <span>{late ? 'Overdue since' : 'Due'}</span> <time dateTime={date}>{formatTime(date)}</time>
    </span>
  ) : (
    <span className="text-muted">No deadline</span>
  );
}
export function ErrorLine({
  error,
  retry,
}: {
  error: string | null;
  retry?: () => void;
}): ReactNode {
  if (!error) return null;
  return (
    <div className={bar}>
      <p role="alert" className="text-sm text-danger">
        {errorSentence(error)}
      </p>
      {retry ? <Button onClick={retry}>Retry</Button> : null}
    </div>
  );
}

export function useAction({ focusSuccess = false } = {}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState('');
  const result = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (message && focusSuccess && document.activeElement === document.body) {
      result.current?.focus();
    }
  }, [message, focusSuccess]);
  const reset = useCallback(() => {
    setError(null);
    setMessage('');
  }, []);
  const announce = useCallback((status: string) => {
    setError(null);
    setMessage(status);
  }, []);
  function run(task: () => Promise<string | void>): void {
    if (busy) return;
    reset();
    setBusy(true);
    void task()
      .then(
        (status) => setMessage(status ?? ''),
        (e: unknown) => setError(errorCodeOf(e))
      )
      .finally(() => setBusy(false));
  }
  const feedback = error ? (
    <ErrorLine error={error} />
  ) : message ? (
    <p
      role="status"
      ref={result}
      tabIndex={focusSuccess ? -1 : undefined}
      className="scroll-mt-20 text-sm text-success"
    >
      {message}
    </p>
  ) : null;
  return { run, feedback, busy, error, reset, announce };
}

export function useListState(): Record<string, string> {
  return z.record(z.string(), z.string()).catch({}).parse(JSON.parse(useHistoryState()));
}

// Only full-page lists keep the cursor trail in their existing history entry.
// Dialogs and the list inside a selected group keep their own local stack.
function savedPages(raw: string | undefined): string[] {
  if (!raw) return [];
  try {
    return z.array(z.string()).parse(JSON.parse(raw));
  } catch {
    return [];
  }
}

export function useRows<S extends z.ZodType, E extends z.ZodRawShape = Record<string, never>>(
  name: string,
  // Alternate views pass null until selected. An empty object requests all records.
  params: object | null,
  item: S,
  route?: Record<string, string>,
  extra?: E
) {
  const { api } = useApp();
  const identity = JSON.stringify(params);
  const [stack, setStack] = useState<{ identity: string; pages: string[] }>({
    identity,
    pages: [],
  });
  const path = route && typeof window !== 'undefined' ? window.location.pathname : '';
  const moving = useRef(false);
  const trail = route ? savedPages(route[name]) : stack.identity === identity ? stack.pages : [];
  function move(pages: string[], focus = true) {
    moving.current = focus;
    if (route) {
      // A claim or group action may finish after the operator left this list.
      if (!pages.length && !route[name]) return;
      if (
        window.location.pathname !== path ||
        JSON.stringify(window.history.state ?? {}) !== JSON.stringify(route)
      )
        return;
      const state = { ...route };
      if (pages.length) state[name] = JSON.stringify(pages);
      else delete state[name];
      navigate(path, { state, replace: true });
    } else {
      setStack({ identity, pages });
    }
  }
  function pageStart(list: HTMLUListElement | null) {
    if (!list || !moving.current) return;
    moving.current = false;
    list.querySelector<HTMLElement>('a,button:enabled,summary')?.focus();
  }
  const cursor = trail.at(-1);
  const query = { ...params, ...(cursor ? { cursor } : {}), limit: 20 };
  const key = params === null ? '' : name + JSON.stringify(query);
  const read = useLoad(
    async () => {
      if (params === null) return null;
      const schema = extra ? pageOf(item).extend(extra) : pageOf(item);
      return {
        key,
        result: (await api.call(name, query, schema)) as z.output<ReturnType<typeof pageOf<S>>> &
          z.output<z.ZodObject<E>>,
      };
    },
    key,
    { enabled: params !== null }
  );
  const data = read.data?.key === key ? read.data.result : null;
  const next = data?.next_cursor;
  const busy = params !== null && (read.loading || (!data && !read.error));
  const empty = data?.items.length === 0;
  const state = read.error ? (
    <ErrorLine error={read.error} retry={read.reload} />
  ) : busy ? (
    <p role="status" className={hint}>
      Loading...
    </p>
  ) : null;
  const reset = () => move([], false);
  const reload = () => {
    reset();
    read.reload();
  };
  const pager = (
    <Pager
      canNext={!!next}
      canPrevious={trail.length > 0}
      busy={busy}
      onNext={() => {
        if (next) move([...trail, next]);
      }}
      onPrevious={() => move(trail.slice(0, -1))}
    />
  );
  return {
    items: data?.items ?? [],
    data,
    pageIndex: trail.length,
    pageSize: 20,
    busy,
    empty,
    state,
    pager,
    reload,
    reset,
    pageStart,
  };
}

export function field(data: FormData, name: string): string {
  const value = data.get(name);
  return typeof value === 'string' ? value.trim() : '';
}
export function form(event: FormEvent<HTMLFormElement>): FormData {
  event.preventDefault();
  return new FormData(event.currentTarget);
}
export function Select({
  title,
  name,
  choices,
  first,
  set,
  value,
  disabled = false,
}: {
  title: string;
  name: string;
  choices: readonly string[];
  first?: string;
  set?: (v: string) => void;
  value?: string;
  disabled?: boolean;
}): ReactNode {
  const id = useId();
  return (
    <Field label={title} htmlFor={id}>
      <select
        id={id}
        name={name}
        className={INPUT}
        value={value}
        disabled={disabled}
        onChange={(e) => set?.(e.target.value)}
      >
        {first ? <option value="">{first}</option> : null}
        {choices.map((option) => (
          <option key={option} value={option}>
            {label(option)}
          </option>
        ))}
      </select>
    </Field>
  );
}
export function TextArea({
  title,
  name,
  max = 2000,
  problem = '',
  required = true,
  defaultValue,
  placeholder,
}: {
  title: string;
  name: string;
  max?: number;
  problem?: string;
  required?: boolean;
  defaultValue?: string | undefined;
  placeholder?: string | undefined;
}): ReactNode {
  const id = useId();
  return (
    <Field label={title} htmlFor={id}>
      <textarea
        className={INPUT + ' ph-no-capture py-2'}
        id={id}
        name={name}
        required={required}
        rows={3}
        maxLength={max}
        defaultValue={defaultValue}
        placeholder={placeholder}
        aria-invalid={problem ? true : undefined}
        aria-describedby={problem ? id + '-error' : undefined}
      />
      {problem ? (
        <p id={id + '-error'} className="text-sm text-danger" role="alert">
          {problem}
        </p>
      ) : null}
    </Field>
  );
}
export function Days({
  title,
  name,
  initial,
  max,
  required = false,
}: {
  title: string;
  name: string;
  initial?: number;
  max: number;
  required?: boolean;
}): ReactNode {
  const id = useId();
  return (
    <Field label={title} htmlFor={id}>
      <input
        className={INPUT}
        id={id}
        name={name}
        type="number"
        min={1}
        max={max}
        required={required}
        defaultValue={initial}
      />
    </Field>
  );
}
export function Problem({ id, text }: { id: string; text: string | undefined }): ReactNode {
  return text === undefined ? null : (
    <p id={id} role="alert" className="text-xs text-danger [overflow-wrap:anywhere]">
      {text}
    </p>
  );
}

export function Lines({
  title,
  help,
  value,
  problem,
  placeholder,
  set,
}: {
  title: string;
  help: string;
  value: string;
  problem: string | undefined;
  placeholder?: string | undefined;
  set: (value: string) => void;
}): ReactNode {
  const id = useId();
  return (
    <Field label={title} htmlFor={id} hint={help}>
      <textarea
        id={id}
        rows={3}
        className={INPUT + ' ph-no-capture py-2 font-mono'}
        value={value}
        placeholder={placeholder}
        spellCheck={false}
        aria-invalid={problem !== undefined}
        aria-describedby={problem === undefined ? undefined : `${id}-error`}
        onChange={(e) => set(e.target.value)}
      />
      <Problem id={`${id}-error`} text={problem} />
    </Field>
  );
}

export function Empty({ children }: { children: ReactNode }): ReactNode {
  return (
    <p className="rounded-[var(--radius-control)] border border-line bg-surface p-4 text-sm text-muted">
      {children}
    </p>
  );
}

export function Notice({ text }: { text: string }): ReactNode {
  return text ? (
    <p role="status" className="text-sm text-success">
      {text}
    </p>
  ) : null;
}

export function TextField({
  title,
  help,
  value,
  max,
  problem,
  placeholder,
  set,
}: {
  title: string;
  help?: string;
  value: string;
  max: number;
  problem?: string | undefined;
  placeholder?: string | undefined;
  set: (value: string) => void;
}): ReactNode {
  const id = useId();
  return (
    <Field label={title} htmlFor={id} {...(help === undefined ? {} : { hint: help })}>
      <input
        id={id}
        className={INPUT + ' ph-no-capture'}
        value={value}
        maxLength={max}
        placeholder={placeholder}
        autoComplete="off"
        spellCheck={false}
        aria-invalid={problem !== undefined}
        aria-describedby={problem === undefined ? undefined : `${id}-error`}
        onChange={(e) => set(e.target.value)}
      />
      <Problem id={`${id}-error`} text={problem} />
    </Field>
  );
}

export function Choice<Value extends string>({
  title,
  help,
  value,
  options,
  problem,
  set,
}: {
  title: string;
  help?: string;
  value: Value;
  options: readonly { readonly value: Value; readonly name: string }[];
  problem?: string | undefined;
  set: (value: Value) => void;
}): ReactNode {
  const id = useId();
  return (
    <Field label={title} htmlFor={id} {...(help === undefined ? {} : { hint: help })}>
      <select
        id={id}
        className={INPUT}
        value={value}
        aria-invalid={problem !== undefined}
        aria-describedby={problem === undefined ? undefined : `${id}-error`}
        onChange={(e) => {
          const next = options.find((option) => option.value === e.target.value);
          if (next) set(next.value);
        }}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.name}
          </option>
        ))}
      </select>
      <Problem id={`${id}-error`} text={problem} />
    </Field>
  );
}
