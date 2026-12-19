import {
  ArrowDownRight,
  BellRinging,
  Briefcase,
  CaretDown,
  ClockCounterClockwise,
  ListChecks,
  ListBullets,
  MagnifyingGlass,
  NotePencil,
  Rows,
  UsersThree,
  WarningCircle,
  X,
} from '@phosphor-icons/react';
import { useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { Dialog } from '../ui.js';
import './case-review.css';

const sections = [
  ['case-title', 'Case summary', Briefcase],
  ['case-alerts', 'Alerts', BellRinging, 'Alerts'],
  ['case-about', 'Who and where', UsersThree],
  ['case-tasks', 'Case tasks', ListChecks, 'Tasks'],
  ['case-findings', 'Open findings', WarningCircle],
  ['case-analysis', 'Analysis', MagnifyingGlass],
  ['case-notes', 'Notes', NotePencil, 'Notes'],
  ['case-history', 'History and handoff', ClockCounterClockwise, 'History'],
  ['case-timeline', 'Event timeline', Rows],
] as const;
type Destination = (typeof sections)[number][0];

function jump(id: Destination) {
  const heading = document.getElementById(id);
  heading?.focus({ preventScroll: true });
  heading?.scrollIntoView({ block: 'start' });
}

export function CaseNavigation({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const selected = useRef<Destination | null>(null);
  // The native dialog has to close and restore its opener before a heading
  // outside the dialog can receive focus. Dismissal leaves it on the opener.
  useLayoutEffect(() => {
    if (open || !selected.current) return;
    jump(selected.current);
    selected.current = null;
  }, [open]);
  return (
    <>
      <nav aria-label="Case navigation" className="case-route">
        {children}
        <div className="case-shortcuts">
          {sections.map(([id, , Icon, label]) =>
            label ? (
              <button type="button" key={id} onClick={() => jump(id)}>
                <Icon size={16} aria-hidden />
                {label}
              </button>
            ) : null
          )}
        </div>
        <button
          type="button"
          className="case-section-trigger"
          aria-label="Case sections"
          aria-haspopup="dialog"
          aria-expanded={open}
          onClick={() => setOpen(true)}
        >
          <ListBullets size={17} aria-hidden />
          Sections
          <CaretDown size={12} aria-hidden />
        </button>
      </nav>
      <Dialog title="Case sections" open={open} onClose={() => setOpen(false)} dismissOnBackdrop>
        <button
          className="case-menu-close"
          type="button"
          onClick={() => setOpen(false)}
          aria-label="Close case sections"
        >
          <X size={17} aria-hidden />
        </button>
        <nav aria-label="Jump to a section" className="case-section-list">
          {sections.map(([id, title, Icon]) => (
            <button
              type="button"
              key={id}
              onClick={() => {
                selected.current = id;
                setOpen(false);
              }}
            >
              <Icon size={18} aria-hidden />
              {title}
              <ArrowDownRight size={15} aria-hidden />
            </button>
          ))}
        </nav>
      </Dialog>
    </>
  );
}
