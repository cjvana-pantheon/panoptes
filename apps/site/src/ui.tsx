// Shared parts of every screen: the app context, buttons, marks, error notices, table states and
// the dialog. Outside text is only ever rendered as a React text node (Text below).

import './table-layout.css';
import { WarningCircle } from '@phosphor-icons/react';
import type { ErrorSurface } from '@panoptes/analytics';
import type { UntrustedText } from '@panoptes/core';
import {
  Children,
  cloneElement,
  isValidElement,
  type ReactElement,
  type ReactNode,
  type MouseEvent,
  type ComponentPropsWithRef,
  createContext,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from 'react';
import type { SiteAnalytics } from './analytics.js';
import type { Account, ApiClient } from './api.js';
import { getInstallationIdentity } from './brand-mark.js';
import { label } from './enums.js';
import { errorSentence, reportedCode } from './errors.js';
import { navigate } from './navigation.js';

export interface AppContextValue {
  analytics: SiteAnalytics;
  api: ApiClient;
  account: Account;
  cloudflareAccess: boolean;
}

export const AppContext = createContext<AppContextValue | null>(null);

/** The signed-in app's context. Only screens inside the signed-in shell call it. */
export function useApp(): AppContextValue {
  const value = useContext(AppContext);
  if (value === null) throw new Error('useApp outside the signed-in shell');
  return value;
}

/** Outside text, as a text node and nothing else. */
export function Text({ value }: { value: UntrustedText | null }): ReactNode {
  return value === null ? null : value.text;
}

type Variant = 'primary' | 'secondary' | 'danger' | 'quiet';

const VARIANTS: Record<Variant, string> = {
  primary: 'bg-accent text-accent-ink border-transparent',
  secondary: 'bg-surface text-ink border-line-strong hover:bg-sunken',
  danger: 'text-danger border-danger hover:bg-sunken',
  quiet: 'bg-transparent text-ink border-transparent hover:bg-sunken',
};

export function Button({
  variant = 'secondary',
  busy = false,
  busyLabel,
  className = '',
  children,
  disabled,
  onClick,
  type = 'button',
  ...rest
}: ComponentPropsWithRef<'button'> & {
  variant?: Variant;
  /** While busy keep focus and suppress activation. Show `busyLabel`. */
  busy?: boolean;
  busyLabel?: string;
}): ReactNode {
  return (
    <button
      type={type}
      disabled={disabled === true && !busy}
      aria-disabled={busy || undefined}
      onClick={(event) => {
        if (busy) {
          event.preventDefault();
          event.stopPropagation();
          return;
        }
        onClick?.(event);
      }}
      aria-busy={busy || undefined}
      data-variant={variant}
      className={`press inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-[var(--radius-control)] border px-3 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-55 ${VARIANTS[variant]} ${className}`}
      {...rest}
    >
      {busy && busyLabel !== undefined ? busyLabel : children}
    </button>
  );
}

/** A link inside the site, routed without a page load. */
export function Link({
  to,
  className = '',
  children,
  current = false,
  state,
  title,
  onNavigate,
  tab,
  option,
}: {
  to: string;
  title?: string;
  className?: string;
  children: ReactNode;
  /**
   * Marks the link as the current page (`aria-current`). `'within'` marks a link whose section
   * holds the current page without being that page.
   */
  current?: boolean | 'within';
  state?: Record<string, string>;
  onNavigate?: () => void;
  /** Presents the link as one tab of a tab list. Only the selected tab is in the Tab order. */
  tab?: { selected: boolean };
  /** Presents the link as a listbox option controlled by an aria-activedescendant combobox. */
  option?: { id: string; selected: boolean; onHover?: () => void };
}): ReactNode {
  return (
    <a
      id={option?.id}
      href={to}
      title={title}
      className={className}
      role={option ? 'option' : tab ? 'tab' : undefined}
      aria-selected={option ? option.selected : tab ? tab.selected : undefined}
      tabIndex={option ? -1 : tab && !tab.selected ? -1 : undefined}
      aria-current={current === 'within' ? 'true' : current ? 'page' : undefined}
      onMouseEnter={option?.onHover}
      onMouseDown={
        option
          ? (event) => {
              if (!event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) {
                event.preventDefault();
              }
            }
          : undefined
      }
      onClick={(event: MouseEvent<HTMLAnchorElement>) => {
        if (
          event.metaKey ||
          event.ctrlKey ||
          event.shiftKey ||
          event.altKey ||
          event.button !== 0
        ) {
          return;
        }
        event.preventDefault();
        onNavigate?.();
        navigate(to, state ? { state } : {});
      }}
    >
      {children}
    </a>
  );
}

const MARKS: Record<string, string> = {
  critical: 'bg-mark-critical',
  high: 'bg-mark-high',
  medium: 'bg-mark-medium',
  low: 'bg-mark-low',
  info: 'bg-mark-info',
  queued: 'bg-mark-queued',
  claimed: 'bg-mark-claimed',
  done: 'bg-mark-done',
  failed: 'bg-mark-failed',
};

/** Severity is visible in the label and bar height even without colour. */
const level: Record<string, number> = { info: 1, low: 2, medium: 3, high: 4, critical: 5 };
export function Mark({ value }: { value: string }): ReactNode {
  if (Object.hasOwn(level, value))
    return (
      <span
        data-level={value}
        className="severity inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-1.5 py-0.5 text-xs font-bold"
      >
        <span aria-hidden="true" className="inline-flex h-[11px] items-end gap-px">
          {[1, 2, 3, 4, 5].map((i) => (
            <span
              key={i}
              className="w-0.5 rounded-sm bg-current"
              style={{ height: 1 + 2 * i, opacity: (level[value] ?? 0) >= i ? 1 : 0.25 }}
            />
          ))}
        </span>
        {label(value)}
      </span>
    );
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span aria-hidden="true" className={`size-2 shrink-0 rounded-[2px] ${MARKS[value] ?? ''}`} />
      {label(value)}
    </span>
  );
}

/**
 * The site's sentence for an error, in place, reported once to analytics as `error_shown`.
 */
export function ErrorNotice({
  code,
  surface,
  capability,
  analytics,
  internalMessage,
}: {
  code: string;
  surface: ErrorSurface;
  capability: string | null;
  analytics: SiteAnalytics;
  /** Site-authored recovery instructions for an internal error. Never display server text. */
  internalMessage?: ReactNode;
}): ReactNode {
  useEffect(() => {
    analytics.track('error_shown', { code: reportedCode(code), surface, capability });
  }, [analytics, code, surface, capability]);
  return (
    <p role="alert" className="flex items-start gap-2 text-sm text-danger">
      <WarningCircle aria-hidden="true" size={17} className="mt-0.5 shrink-0" />
      <span>
        {code === 'internal' && internalMessage != null ? internalMessage : errorSentence(code)}
      </span>
    </p>
  );
}

/** The loading, error and empty rows of a table, or nothing when it has rows to show. */
export function TableState({
  columns,
  loading,
  error,
  empty,
  emptyText,
}: {
  columns: number;
  loading: boolean;
  error: ReactNode;
  empty: boolean;
  emptyText: string;
}): ReactNode {
  let content: ReactNode = null;
  if (loading)
    content = (
      <span className="row-loader" role="status">
        <span className="sr-only">Loading...</span>
      </span>
    );
  else if (error !== null) content = error;
  else if (empty) content = <span className="text-muted">{emptyText}</span>;
  if (content === null) return null;
  return (
    <tr>
      <td colSpan={columns} className="px-3 py-6 text-sm">
        {content}
      </td>
    </tr>
  );
}

/**
 * A table that scrolls inside its own frame, never the page. The frame is positioned so that
 * screen-reader-only cells (absolutely positioned) are clipped by it too.
 */
export function DataCell({
  label,
  children,
  className,
}: {
  label?: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <td role="cell" className={className ?? TD}>
      {label ? <span className="mobile-cell-label" aria-hidden="true" data-label={label} /> : null}
      {children}
    </td>
  );
}

export function TableFrame({
  layout,
  label: name,
  children,
}: {
  layout?: 'cases' | 'alerts' | 'activity' | 'audit' | 'tokens' | 'signals' | 'hunt';
  label: string;
  children: ReactNode;
}): ReactNode {
  const frame = useRef<HTMLDivElement>(null);
  const [overflow, setOverflow] = useState(false);
  useEffect(() => {
    const element = frame.current;
    if (!element) return;
    const measure = () => setOverflow(element.scrollWidth > element.clientWidth + 1);
    const resize = new ResizeObserver(measure);
    resize.observe(element);
    if (element.firstElementChild) resize.observe(element.firstElementChild);
    measure();
    return () => resize.disconnect();
  }, []);
  return (
    <div
      ref={frame}
      data-layout={layout}
      tabIndex={overflow ? 0 : undefined}
      aria-label={overflow ? name + ' horizontal scroll' : undefined}
      role={overflow ? 'region' : undefined}
      className="desk-table relative min-w-0 overflow-x-auto rounded-[var(--radius-control)] border border-line bg-surface"
    >
      <table role="table" aria-label={name} className="w-full border-collapse text-left text-sm">
        {children}
      </table>
    </div>
  );
}

export const TH =
  'border-b border-line px-3 py-2 text-xs font-semibold text-muted whitespace-nowrap';
export const TD = 'border-b border-line px-3 py-2 align-top';

/** Previous and next page controls for cursor paging. */
export function Pager({
  canPrevious,
  canNext,
  onPrevious,
  onNext,
  busy,
}: {
  canPrevious: boolean;
  canNext: boolean;
  onPrevious: () => void;
  onNext: () => void;
  busy: boolean;
}): ReactNode {
  if (!canPrevious && !canNext) return null;
  return (
    <nav aria-label="Pages" className="flex items-center justify-end gap-2">
      <Button onClick={onPrevious} disabled={!canPrevious || busy}>
        Previous page
      </Button>
      <Button onClick={onNext} disabled={!canNext || busy}>
        Next page
      </Button>
    </nav>
  );
}

/**
 * A modal dialog (the native one: it traps focus, closes on Escape and makes the page behind it
 * inert). It returns focus to whatever had it when it opened.
 */
export function Dialog({
  open,
  title,
  onClose,
  dismissOnBackdrop = false,
  side,
  children,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  dismissOnBackdrop?: boolean;
  /** A sheet against one edge, full height. Its title names it without being drawn. */
  side?: 'left' | 'right';
  children: ReactNode;
}): ReactNode {
  const ref = useRef<HTMLDialogElement>(null);
  const opener = useRef<Element | null>(null);
  const titleId = useId();
  // Restore focus before the next screen or dialog takes it. A native close event
  // runs later and can otherwise move focus back after the user has moved on.
  useLayoutEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      opener.current = document.activeElement;
      dialog.showModal();
    } else if (!open && dialog.open) {
      const target = opener.current;
      opener.current = null;
      dialog.close();
      if (target instanceof HTMLElement && target.isConnected)
        target.focus({ preventScroll: true });
    }
  }, [open]);
  return (
    <dialog
      ref={ref}
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (!dismissOnBackdrop || e.target !== e.currentTarget) return;
        const { left, right, top, bottom } = e.currentTarget.getBoundingClientRect();
        if (e.clientX < left || e.clientX > right || e.clientY < top || e.clientY > bottom)
          onClose();
      }}
      data-side={side}
      className={
        side === undefined
          ? 'm-auto w-[min(32rem,calc(100vw-2rem))] max-h-[calc(100dvh-2rem)] overflow-y-auto rounded-[var(--radius-control)] border border-line bg-surface p-0 text-ink'
          : 'desk-sheet bg-surface p-0 text-ink'
      }
    >
      {open && side === undefined ? (
        <div className="flex flex-col gap-4 p-5">
          <h2 id={titleId} className="text-base font-semibold">
            {title}
          </h2>
          {children}
        </div>
      ) : null}
      {open && side !== undefined ? (
        <>
          <h2 id={titleId} className="sr-only">
            {title}
          </h2>
          {children}
        </>
      ) : null}
    </dialog>
  );
}

/** Canonical ID of a Field's hint paragraph so controls can reference it via aria-describedby. */
export function fieldHintId(htmlFor: string): string {
  return `${htmlFor}-hint`;
}

function attachDescribedBy(node: ReactNode, htmlFor: string, hintId: string, depth = 0): ReactNode {
  if (depth > 2) return node;
  return Children.map(node, (child) => {
    if (!isValidElement(child)) return child;
    const props = child.props as Record<string, unknown>;
    if (props.id === htmlFor) {
      const existing =
        typeof props['aria-describedby'] === 'string' ? props['aria-describedby'] : '';
      const ids = existing.split(/\s+/).filter(Boolean);
      if (ids.includes(hintId)) return child;
      const merged = ids.length > 0 ? `${existing} ${hintId}` : hintId;
      return cloneElement(child as ReactElement<Record<string, unknown>>, {
        'aria-describedby': merged,
      });
    }
    if (typeof child.type === 'string' && props.children !== undefined) {
      const updated = attachDescribedBy(props.children as ReactNode, htmlFor, hintId, depth + 1);
      if (updated !== props.children) {
        return cloneElement(child as ReactElement<Record<string, unknown>>, undefined, updated);
      }
    }
    return child;
  });
}

/** A labelled form control with accessible hint wiring via aria-describedby. */
export function Field({
  label: name,
  htmlFor,
  hint,
  children,
}: {
  label: string;
  htmlFor: string;
  hint?: string;
  children: ReactNode;
}): ReactNode {
  const hintId = hint === undefined ? undefined : fieldHintId(htmlFor);
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <label htmlFor={htmlFor} className="text-[13px] font-medium text-ink">
        {name}
      </label>
      {hintId ? attachDescribedBy(children, htmlFor, hintId) : children}
      {hint === undefined ? null : (
        <p id={hintId} className="break-words text-xs text-muted">
          {hint}
        </p>
      )}
    </div>
  );
}

export const INPUT =
  'desk-field w-full min-w-0 rounded-[var(--radius-control)] border border-line-strong bg-surface px-2.5 text-sm text-ink';

/** The area the current screen sits in. The shell provides it; a screen header shows it as a tag. */
export const PlaceContext = createContext<string | null>(null);

/** Safely invokes browser print without throwing in restricted or headless contexts. */
export function printCurrentBriefing(): boolean {
  if (typeof window === 'undefined' || typeof window.print !== 'function') return false;
  try {
    window.print();
    return true;
  } catch {
    return false;
  }
}

/** Print-only executive header showing product identity, briefing title, and UTC timestamp. */
export function PrintBriefingHeader({
  title,
  subtitle,
  generatedAt,
}: {
  title: string;
  subtitle?: string;
  generatedAt?: string | null;
}): ReactNode {
  const [fallbackStamp] = useState(() => new Date().toISOString());
  const installation = getInstallationIdentity();
  const stamp = generatedAt || fallbackStamp;
  const formatted = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(stamp)
    ? `${stamp.slice(0, 16).replace('T', ' ')} UTC`
    : stamp;
  return (
    <div className="print-briefing-header" data-print-briefing-header="true">
      <div className="print-briefing-brand">
        <span className="print-briefing-kicker">Panoptes Executive Security Briefing</span>
        <strong className="print-briefing-title">{title}</strong>
        {subtitle ? <span className="print-briefing-sub">{subtitle}</span> : null}
      </div>
      <div className="print-briefing-meta">
        <span className="print-briefing-kicker">Installation</span>
        <span className="print-briefing-install" data-print-installation="true">
          {installation.summary}
        </span>
        <span className="print-briefing-kicker">Snapshot</span>
        <time dateTime={stamp}>{formatted}</time>
      </div>
    </div>
  );
}

/**
 * A screen's heading row: the area as a tag, the title, optional state chips and, on the right,
 * the actions. The tag names the product when the area and the screen share a title.
 */
export function ScreenHeader({
  title,
  chips,
  children,
}: {
  title: string;
  /** Short state facts under the title, each in its own chip. */
  chips?: ReactNode;
  children?: ReactNode;
}): ReactNode {
  const area = useContext(PlaceContext);
  return (
    <div className="screen-header">
      {/* Screen styles address the actions as the header's only div. Keep it that way. */}
      <hgroup>
        {area === null ? null : (
          <p className="page-tag tag-type">{area === title ? 'Security' : area}</p>
        )}
        <h1>{title}</h1>
      </hgroup>
      {children === undefined ? null : <div className="page-actions">{children}</div>}
      {chips === undefined ? null : (
        <ul className="page-chips" aria-label="State">
          {chips}
        </ul>
      )}
    </div>
  );
}
