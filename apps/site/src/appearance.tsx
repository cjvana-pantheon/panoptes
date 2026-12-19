import { useEffect, useRef, useState } from 'react';
import { Check, Rows, List } from '@phosphor-icons/react';

const modes = {
  comfortable: { label: 'Comfortable', icon: Rows },
  compact: { label: 'Compact', icon: List },
};
type Mode = keyof typeof modes;
export function preference(key: string) {
  try {
    return localStorage.getItem('desk.' + key);
  } catch {
    return null;
  }
}
export function savePreference(key: string, value: string) {
  try {
    localStorage.setItem('desk.' + key, value);
  } catch {
    /* Stay usable in private browsing. */
  }
}
const read = (): Mode => (preference('density') === 'compact' ? 'compact' : 'comfortable');
function apply(mode: Mode) {
  document.documentElement.dataset.density = mode;
}
export function initializeDensity() {
  apply(read());
}
export function Density() {
  const [mode, setMode] = useState<Mode>(read);
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null),
    container = useRef<HTMLDivElement>(null);
  const Glyph = modes[mode].icon;
  useEffect(() => {
    const onChange = (event: StorageEvent) => {
      if (event.key === 'desk.density' || event.key === null) {
        const next = read();
        apply(next);
        setMode(next);
      }
    };
    window.addEventListener('storage', onChange);
    return () => window.removeEventListener('storage', onChange);
  }, []);
  useEffect(() => {
    if (!open) return;
    const outside = (e: Event) => {
      if (e.target instanceof Node && !container.current?.contains(e.target)) setOpen(false);
    };
    document.addEventListener('pointerdown', outside);
    document.addEventListener('focusin', outside);
    return () => {
      document.removeEventListener('pointerdown', outside);
      document.removeEventListener('focusin', outside);
    };
  }, [open]);
  function close() {
    setOpen(false);
    trigger.current?.focus();
  }
  return (
    <div
      className="relative"
      ref={container}
      onKeyDown={(event) => {
        if (open && event.key === 'Escape') {
          event.preventDefault();
          close();
        }
      }}
    >
      <button
        className="grid size-8 place-items-center rounded-lg text-muted hover:bg-sunken hover:text-ink"
        ref={trigger}
        aria-expanded={open}
        aria-label="Table density"
        title={'Table density / ' + modes[mode].label}
        onClick={() => setOpen(!open)}
      >
        <Glyph size={19} aria-hidden="true" />
      </button>
      {open ? (
        <div
          role="group"
          aria-label="Choose table density"
          className="theme-picker absolute top-full right-0 z-50 mt-1 w-48 space-y-0.5 border border-line bg-surface p-1.5"
        >
          <p className="px-3 pt-2 pb-1.5 text-xs font-semibold text-muted">Table density</p>
          {(['comfortable', 'compact'] as const).map((key) => {
            const { label, icon: Icon } = modes[key];
            return (
              <button
                key={key}
                aria-pressed={mode === key}
                onClick={() => {
                  setMode(key);
                  apply(key);
                  savePreference('density', key);
                  close();
                }}
                className="flex min-h-8 w-full items-center gap-2 rounded-lg px-3 text-sm font-semibold hover:bg-sunken aria-pressed:bg-accent-soft aria-pressed:text-accent"
              >
                <Icon aria-hidden="true" size={17} />
                {label}
                {mode === key ? (
                  <Check size={16} className="ml-auto" weight="bold" aria-hidden="true" />
                ) : null}
              </button>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}
