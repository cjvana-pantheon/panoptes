// Global Cmd+K / Ctrl+K Command Palette and Keyboard Shortcuts help dialog.
// Preserves the 7 canonical sidebar areas from routes.ts, adds instant fuzzy/substring route
// filtering plus quick actions (refresh view, light/dark paper preview, keyboard shortcuts),
// and implements full ARIA dialog/combobox/listbox/option keyboard navigation.
import {
  ArrowClockwise,
  CircleHalf,
  Keyboard,
  MagnifyingGlass,
  Monitor,
  Printer,
  X,
  type Icon,
} from '@phosphor-icons/react';
import {
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from 'react';
import { navigate } from './navigation.js';
import { menu, routeAliases, tabPath, type Area, type resolveRoute } from './routes.js';
import { Button, Dialog, INPUT, Link, printCurrentBriefing } from './ui.js';
import './command-palette.css';

export type AppearanceMode = 'dark' | 'light';

export interface PaletteAction {
  id: 'refresh' | 'appearance' | 'theme-system' | 'print' | 'shortcuts';
  title: string;
  description: string;
  keywords: string;
  shortcut?: string;
  icon: Icon;
}

export interface ShortcutKeyInfo {
  key: string;
  metaKey: boolean;
  ctrlKey: boolean;
  altKey: boolean;
  target?: EventTarget | null;
}

export type ShortcutCategory = 'Global' | 'Command palette' | 'Attack graph & tables';

export const CONSOLE_SHORTCUTS: readonly {
  category: ShortcutCategory;
  action: string;
  keys: readonly string[];
}[] = [
  { category: 'Global', action: 'Open command palette', keys: ['Cmd K', 'Ctrl K'] },
  { category: 'Global', action: 'Open keyboard shortcuts help', keys: ['?'] },
  { category: 'Global', action: 'Print current briefing', keys: ['Cmd P', 'Ctrl P'] },
  { category: 'Global', action: 'Move across area tabs', keys: ['ArrowLeft', 'ArrowRight'] },
  {
    category: 'Command palette',
    action: 'Move through palette results',
    keys: ['ArrowUp', 'ArrowDown'],
  },
  {
    category: 'Command palette',
    action: 'Jump to first or last palette item',
    keys: ['Home', 'End'],
  },
  { category: 'Command palette', action: 'Activate selected page or action', keys: ['Enter'] },
  { category: 'Command palette', action: 'Close dialog and restore focus', keys: ['Escape'] },
  {
    category: 'Attack graph & tables',
    action: 'Zoom in, zoom out, or reset attack graph',
    keys: ['+', '-', '0'],
  },
  {
    category: 'Attack graph & tables',
    action: 'Inspect focused graph node or table row',
    keys: ['Enter', 'Space'],
  },
] as const;

const SHORTCUT_CATEGORIES: readonly ShortcutCategory[] = [
  'Global',
  'Command palette',
  'Attack graph & tables',
];

/** Supplementary command-palette search aliases layered atop routes.ts aliases. */
const PALETTE_EXTRA_ALIASES: Readonly<Record<string, string>> = {
  '': 'rundown briefing queue',
  overview: 'trends overview executive briefing',
  tokens: 'mcp bearer api token onboarding client',
  'attack-paths': 'visual graph choke point zoom svg',
  pqc: 'quantum cbom ml-kem ml-dsa fips',
  'cloud-posture': 'cloud posture k8s kspm cspm',
  pentests: 'pentests retests ptaas',
  'threat-model': 'threat model mitre stride',
  'deep-audit': 'deep audit security review',
};

/** Returns pure-ASCII platform shortcut label for the masthead command palette trigger. */
export function platformShortcutLabel(
  platform = typeof navigator !== 'undefined' ? navigator.platform : ''
): 'Cmd K' | 'Ctrl K' {
  return /Mac|iPhone|iPad|iPod/i.test(platform) ? 'Cmd K' : 'Ctrl K';
}

/** Returns pure-ASCII platform shortcut label for printing the active briefing. */
export function platformPrintShortcutLabel(
  platform = typeof navigator !== 'undefined' ? navigator.platform : ''
): 'Cmd P' | 'Ctrl P' {
  return /Mac|iPhone|iPad|iPod/i.test(platform) ? 'Cmd P' : 'Ctrl P';
}

/** True when keyboard focus is inside an editable field where single-key shortcuts must not fire. */
export function isEditableTarget(target: EventTarget | null | undefined): boolean {
  if (!target || typeof target !== 'object') return false;
  const el = target as {
    tagName?: unknown;
    isContentEditable?: unknown;
    getAttribute?: (name: string) => string | null;
    closest?: (selector: string) => Element | null;
  };
  if (el.isContentEditable === true) return true;
  if (typeof el.getAttribute === 'function') {
    const editable = el.getAttribute('contenteditable');
    if (editable === '' || editable === 'true' || editable === 'plaintext-only') return true;
  }
  if (
    typeof el.closest === 'function' &&
    el.closest('[contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]')
  ) {
    return true;
  }
  const tag = typeof el.tagName === 'string' ? el.tagName.toUpperCase() : '';
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
}

/** True for Cmd+K (macOS) or Ctrl+K (Linux/Windows), including while focused inside an input. */
export function isCommandPaletteShortcut(event: ShortcutKeyInfo): boolean {
  return (
    (event.metaKey || event.ctrlKey) &&
    !event.altKey &&
    !(event.metaKey && event.ctrlKey) &&
    event.key.toLowerCase() === 'k'
  );
}

/** True for plain `?` when focus is outside editable inputs and no modifier is held. */
export function isShortcutsHelpShortcut(event: ShortcutKeyInfo): boolean {
  return (
    !event.metaKey &&
    !event.ctrlKey &&
    !event.altKey &&
    event.key === '?' &&
    !isEditableTarget(event.target)
  );
}

function isWordBoundary(text: string, index: number): boolean {
  if (index <= 0) return true;
  const prev = text.charCodeAt(index - 1);
  // space, '-', '/', '_', '&', '.', ':'
  return (
    prev === 32 ||
    prev === 45 ||
    prev === 47 ||
    prev === 95 ||
    prev === 38 ||
    prev === 46 ||
    prev === 58
  );
}

/**
 * Scores a single lowercase query token against a lowercase target string.
 * Supports exact, prefix, word-prefix, substring, and compact ordered fuzzy subsequence matching.
 */
export function fuzzyTokenScore(rawToken: string, rawTarget: string): number {
  const token = rawToken.trim().toLowerCase();
  const target = rawTarget.toLowerCase();
  if (!token || !target) return 0;
  if (target === token) return 100;
  if (target.startsWith(token)) return 85;

  const subIndex = target.indexOf(token);
  if (subIndex !== -1) {
    return isWordBoundary(target, subIndex) ? 72 : 55;
  }

  // Ordered compact subsequence fuzzy match for tokens of 3+ chars (e.g. "atkp" -> "attack paths").
  if (token.length < 3) return 0;

  let bestScore = 0;
  for (let start = 0; start < target.length; start += 1) {
    if (target[start] !== token[0] || !isWordBoundary(target, start)) continue;
    let pos = start;
    let boundaryHits = 1;
    let consecutiveHits = 0;
    let matched = true;
    for (let i = 1; i < token.length; i += 1) {
      const ch = token[i];
      if (!ch) break;
      const next = target.indexOf(ch, pos + 1);
      if (next === -1) {
        matched = false;
        break;
      }
      if (next === pos + 1) consecutiveHits += 1;
      if (isWordBoundary(target, next)) boundaryHits += 1;
      pos = next;
    }
    if (!matched) continue;
    const span = pos - start + 1;
    // Reject loose scattered matches across unrelated words.
    if (span > Math.max(token.length * 3, token.length + 8)) continue;
    const compactness = token.length / span;
    const score = Math.round(15 + compactness * 18 + boundaryHits * 3 + consecutiveHits * 2);
    if (score > bestScore) bestScore = score;
  }

  return Math.min(48, bestScore);
}

/**
 * Filters and ranks all console routes across the 7 canonical sidebar areas.
 * Returns canonical sidebar order unchanged when `query` is blank.
 */
export function filterPaletteRoutes(admin: boolean, query: string): Area[] {
  const trimmed = query.trim();
  const visibleAreas = menu(admin);
  if (!trimmed) return visibleAreas;

  const words = trimmed.toLowerCase().split(/\s+/).filter(Boolean);
  const scoredAreas: { area: Area; score: number; order: number }[] = [];

  visibleAreas.forEach((area, areaIndex) => {
    const scoredTabs: { tab: Area['tabs'][number]; score: number; order: number }[] = [];
    area.tabs.forEach((tab, tabIndex) => {
      // Preserve routes.ts behavior: unqualified "alert(s)" resolves to Alerts, not Integrations.
      if (tab.name === 'providers' && /^alerts?$/i.test(trimmed)) return;

      const title = tab.title.toLowerCase();
      const slug = (tab.name || 'rundown').toLowerCase();
      const path = tabPath(tab).toLowerCase();
      const aliasText = `${routeAliases[tab.name] ?? ''} ${PALETTE_EXTRA_ALIASES[tab.name] ?? ''}`
        .trim()
        .toLowerCase();
      const areaTitle = area.title.toLowerCase();
      const combined = `${title} ${slug} ${path} ${aliasText} ${areaTitle}`;

      let totalScore = 0;
      for (const word of words) {
        const titleScore = fuzzyTokenScore(word, title);
        const slugScore = fuzzyTokenScore(word, slug);
        const pathScore = word.startsWith('/') ? fuzzyTokenScore(word, path) : 0;
        const aliasScore = fuzzyTokenScore(word, aliasText);
        const areaScore = fuzzyTokenScore(word, areaTitle);
        const best = Math.max(
          titleScore * 1.4,
          slugScore * 1.15,
          pathScore * 1.2,
          aliasScore,
          areaScore * 0.8,
          fuzzyTokenScore(word, combined) * 0.7
        );
        if (best <= 0) {
          totalScore = 0;
          break;
        }
        totalScore += best;
      }

      if (totalScore > 0) {
        // Exact full-query match on title gets a strong tie-breaking boost (e.g. "Reports").
        if (title === trimmed.toLowerCase()) totalScore += 60;
        scoredTabs.push({ tab, score: totalScore, order: tabIndex });
      }
    });

    if (scoredTabs.length > 0) {
      scoredTabs.sort((a, b) => b.score - a.score || a.order - b.order);
      const topScore = scoredTabs[0]?.score ?? 0;
      scoredAreas.push({
        area: { ...area, tabs: scoredTabs.map((entry) => entry.tab) },
        score: topScore,
        order: areaIndex,
      });
    }
  });

  scoredAreas.sort((a, b) => b.score - a.score || a.order - b.order);
  return scoredAreas.map((entry) => entry.area);
}

/** Builds the canonical quick actions offered inside the command palette. */
export function buildQuickActions(appearance: AppearanceMode): PaletteAction[] {
  return [
    {
      id: 'refresh',
      title: 'Refresh current view',
      description: 'Reload data on the active screen',
      keywords: 'refresh reload sync update screen view data',
      icon: ArrowClockwise,
    },
    {
      id: 'appearance',
      title: 'Toggle light / dark appearance',
      description:
        appearance === 'dark'
          ? 'Switch to warm paper preview (session only)'
          : 'Return to dark ink operations console',
      keywords: 'toggle light dark appearance theme mode paper ink contrast',
      icon: CircleHalf,
    },
    {
      id: 'theme-system',
      title: 'Match system appearance (session)',
      description: 'Align session preview with your OS color scheme preference',
      keywords: 'system os device auto appearance theme mode session preference',
      icon: Monitor,
    },
    {
      id: 'print',
      title: 'Print current briefing',
      description: 'Open board-ready print or PDF layout for this screen',
      keywords: 'print pdf briefing report executive paper export',
      shortcut: platformPrintShortcutLabel(),
      icon: Printer,
    },
    {
      id: 'shortcuts',
      title: 'Open keyboard shortcuts help',
      description: 'View global navigation, graph, and palette keys',
      keywords: 'keyboard shortcuts help hotkeys keys navigation reference',
      shortcut: '?',
      icon: Keyboard,
    },
  ];
}

/** Filters quick actions using the same fuzzy/substring engine as console routes. */
export function filterQuickActions(
  actions: readonly PaletteAction[],
  query: string
): PaletteAction[] {
  const trimmed = query.trim();
  if (!trimmed) return [...actions];
  const words = trimmed.toLowerCase().split(/\s+/).filter(Boolean);
  return actions
    .map((action, index) => {
      const title = action.title.toLowerCase();
      const desc = action.description.toLowerCase();
      const kw = action.keywords.toLowerCase();
      let total = 0;
      for (const word of words) {
        const best = Math.max(
          fuzzyTokenScore(word, title) * 1.4,
          fuzzyTokenScore(word, kw),
          fuzzyTokenScore(word, desc) * 0.8
        );
        if (best <= 0) {
          total = 0;
          break;
        }
        total += best;
      }
      return { action, total, index };
    })
    .filter((entry) => entry.total > 0)
    .sort((a, b) => b.total - a.total || a.index - b.index)
    .map((entry) => entry.action);
}

type Route = ReturnType<typeof resolveRoute>;

/** Masthead keyboard-hint trigger button for opening the Command Palette. */
export function CommandPaletteTrigger({
  open,
  onOpen,
}: {
  open: boolean;
  onOpen: () => void;
}): ReactNode {
  const shortcut = platformShortcutLabel();
  return (
    <button
      type="button"
      aria-haspopup="dialog"
      aria-expanded={open}
      aria-keyshortcuts="Meta+K Control+K"
      title={`Quick jump (${shortcut})`}
      onClick={onOpen}
      className="desk-finder"
    >
      <MagnifyingGlass size={16} aria-hidden="true" />
      <span className="desk-finder-label">Find a page</span>
      <kbd aria-hidden="true">{shortcut}</kbd>
    </button>
  );
}

/** Accessible Global Cmd+K / Ctrl+K Command Palette dialog. */
export function CommandPalette({
  open,
  admin,
  route,
  appearance,
  onClose,
  onRefresh,
  onToggleAppearance,
  onOpenShortcuts,
}: {
  open: boolean;
  admin: boolean;
  route: Route;
  appearance: AppearanceMode;
  onClose: () => void;
  onRefresh: () => void;
  onToggleAppearance: () => void;
  onOpenShortcuts: () => void;
}): ReactNode {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(-1);
  const inputRef = useRef<HTMLInputElement>(null);
  const listboxId = useId();
  const actionsLabelId = useId();

  useLayoutEffect(() => {
    if (!open) {
      setQuery('');
      setActiveIndex(-1);
      return;
    }
    inputRef.current?.focus();
  }, [open]);

  const allActions = useMemo(() => buildQuickActions(appearance), [appearance]);
  const filteredActions = useMemo(() => filterQuickActions(allActions, query), [allActions, query]);
  const filteredAreas = useMemo(() => filterPaletteRoutes(admin, query), [admin, query]);

  type PaletteItem =
    | { kind: 'action'; id: string; action: PaletteAction }
    | { kind: 'page'; id: string; areaKey: string; tab: Area['tabs'][number] };

  const flatItems = useMemo<PaletteItem[]>(() => {
    const items: PaletteItem[] = [];
    for (const action of filteredActions) {
      items.push({ kind: 'action', id: `${listboxId}-action-${action.id}`, action });
    }
    for (const area of filteredAreas) {
      for (const tab of area.tabs) {
        items.push({
          kind: 'page',
          id: `${listboxId}-page-${area.key}-${tab.name || 'rundown'}`,
          areaKey: area.key,
          tab,
        });
      }
    }
    return items;
  }, [filteredActions, filteredAreas, listboxId]);

  const hasAnyResults = flatItems.length > 0;
  const clampedActiveIndex =
    activeIndex >= 0 && activeIndex < flatItems.length
      ? activeIndex
      : query.trim().length > 0 && flatItems.length > 0
        ? 0
        : -1;
  const activeItem = clampedActiveIndex >= 0 ? (flatItems[clampedActiveIndex] ?? null) : null;

  useEffect(() => {
    if (!open || !activeItem) return;
    const node = document.getElementById(activeItem.id);
    if (node && typeof node.scrollIntoView === 'function') {
      node.scrollIntoView({ block: 'nearest' });
    }
  }, [open, activeItem]);

  function executeAction(action: PaletteAction): void {
    onClose();
    if (action.id === 'refresh') onRefresh();
    else if (action.id === 'appearance') onToggleAppearance();
    else if (action.id === 'theme-system') {
      const prefersLight =
        typeof window !== 'undefined' &&
        typeof window.matchMedia === 'function' &&
        window.matchMedia('(prefers-color-scheme: light)').matches;
      const desired: AppearanceMode = prefersLight ? 'light' : 'dark';
      if (desired !== appearance) onToggleAppearance();
    } else if (action.id === 'print') {
      printCurrentBriefing();
    } else if (action.id === 'shortcuts') onOpenShortcuts();
  }

  function activateItem(item: PaletteItem): void {
    if (item.kind === 'action') {
      executeAction(item.action);
      return;
    }
    onClose();
    navigate(tabPath(item.tab));
  }

  function onInputKeyDown(event: ReactKeyboardEvent<HTMLInputElement>): void {
    if (event.nativeEvent.isComposing) return;
    if (event.key === 'Enter') {
      const target = activeItem ?? (query.trim().length > 0 ? (flatItems[0] ?? null) : null);
      if (target) {
        event.preventDefault();
        activateItem(target);
      }
      return;
    }
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (flatItems.length === 0) return;
      const step = event.key === 'ArrowDown' ? 1 : -1;
      setActiveIndex((current) => {
        const base =
          current >= 0 && current < flatItems.length ? current : query.trim().length > 0 ? 0 : -1;
        if (base === -1) return step > 0 ? 0 : flatItems.length - 1;
        const next = base + step;
        if (next < 0) return flatItems.length - 1;
        if (next >= flatItems.length) return 0;
        return next;
      });
      return;
    }
    if (query === '' && (event.key === 'Home' || event.key === 'End')) {
      event.preventDefault();
      if (flatItems.length === 0) return;
      setActiveIndex(event.key === 'Home' ? 0 : flatItems.length - 1);
    }
  }

  const indexById = useMemo(
    () => new Map(flatItems.map((item, idx) => [item.id, idx] as const)),
    [flatItems]
  );

  return (
    <Dialog title="Find a page" open={open} onClose={onClose} dismissOnBackdrop>
      <div className="cmdp">
        <div className="cmdp-search">
          <MagnifyingGlass size={16} className="cmdp-search-icon" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-expanded={hasAnyResults}
            aria-autocomplete="list"
            aria-controls={listboxId}
            aria-activedescendant={activeItem?.id}
            aria-label="Filter pages"
            placeholder="Search pages or quick actions"
            className={`${INPUT} cmdp-input ph-no-capture`}
            value={query}
            onChange={(e) => {
              const next = e.target.value;
              setQuery(next);
              setActiveIndex(next.trim().length > 0 ? 0 : -1);
            }}
            onKeyDown={onInputKeyDown}
          />
          <Button aria-label="Close search" onClick={onClose}>
            <X size={17} aria-hidden="true" />
          </Button>
        </div>

        <div className="cmdp-results">
          {!hasAnyResults ? (
            <p role="status" className="cmdp-empty">
              No matching pages. Try a shorter name.
            </p>
          ) : null}

          <div
            id={listboxId}
            role="listbox"
            aria-label="Quick actions and pages"
            className="cmdp-listbox-root"
            hidden={!hasAnyResults}
          >
            {filteredActions.length > 0 ? (
              <div role="group" aria-labelledby={actionsLabelId} className="cmdp-section">
                <p id={actionsLabelId} aria-hidden="true" className="nav-category tag-type">
                  Quick actions
                </p>
                {filteredActions.map((action) => {
                  const IconComp = action.icon;
                  const optionId = `${listboxId}-action-${action.id}`;
                  const selected = activeItem?.id === optionId;
                  return (
                    <div
                      key={action.id}
                      id={optionId}
                      role="option"
                      tabIndex={-1}
                      aria-selected={selected}
                      className="cmdp-option"
                      onMouseEnter={() => setActiveIndex(indexById.get(optionId) ?? -1)}
                      onMouseDown={(e) => e.preventDefault()}
                      onClick={() => executeAction(action)}
                    >
                      <span className="cmdp-option-main">
                        <IconComp size={16} aria-hidden="true" />
                        <span className="cmdp-option-text">
                          <span className="cmdp-option-label">{action.title}</span>
                          <span className="cmdp-option-hint">{action.description}</span>
                        </span>
                      </span>
                      {action.shortcut ? (
                        <kbd className="cmdp-kbd" aria-hidden="true">
                          {action.shortcut}
                        </kbd>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            ) : null}

            {filteredAreas.map((area) => {
              const areaLabelId = `${listboxId}-area-${area.key}`;
              return (
                <div
                  key={area.key}
                  role="group"
                  aria-labelledby={areaLabelId}
                  className="cmdp-section"
                >
                  <p id={areaLabelId} aria-hidden="true" className="nav-category tag-type">
                    {area.title}
                  </p>
                  {area.tabs.map((tab) => {
                    const optionId = `${listboxId}-page-${area.key}-${tab.name || 'rundown'}`;
                    const selected = activeItem?.id === optionId;
                    return (
                      <Link
                        key={tab.name}
                        to={tabPath(tab)}
                        current={route.section === tab.name && route.area === area.key}
                        onNavigate={onClose}
                        option={{
                          id: optionId,
                          selected,
                          onHover: () => setActiveIndex(indexById.get(optionId) ?? -1),
                        }}
                        className="page-link cmdp-page-link"
                      >
                        <span className="cmdp-page-title">{tab.title}</span>
                        <span className="cmdp-page-path" aria-hidden="true">
                          {tabPath(tab)}
                        </span>
                      </Link>
                    );
                  })}
                </div>
              );
            })}
          </div>
        </div>

        <div className="finder-ask">
          <span>Looking for records instead?</span>
          <Link
            to="/search"
            {...(query.trim() ? { state: { q: query.trim() } } : {})}
            onNavigate={onClose}
            className="finder-ask-link"
          >
            Ask in plain language
          </Link>
        </div>

        <div className="cmdp-hints" aria-hidden="true">
          <span className="cmdp-hint-item">
            <kbd className="cmdp-kbd">Up</kbd>
            <kbd className="cmdp-kbd">Down</kbd>
            <span>Navigate</span>
          </span>
          <span className="cmdp-hint-item">
            <kbd className="cmdp-kbd">Home</kbd>
            <kbd className="cmdp-kbd">End</kbd>
            <span>Jump</span>
          </span>
          <span className="cmdp-hint-item">
            <kbd className="cmdp-kbd">Enter</kbd>
            <span>Open</span>
          </span>
          <span className="cmdp-hint-item">
            <kbd className="cmdp-kbd">Esc</kbd>
            <span>Close</span>
          </span>
        </div>
      </div>
    </Dialog>
  );
}

/** Keyboard shortcuts reference dialog opened from the command palette or via `?`. */
export function KeyboardShortcutsDialog({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}): ReactNode {
  return (
    <Dialog title="Keyboard shortcuts" open={open} onClose={onClose} dismissOnBackdrop>
      <p className="text-sm text-muted">
        Every Panoptes console view can be navigated by keyboard alone. Single-key shortcuts pause
        automatically while focus is inside an input, textarea, select, or editable field.
      </p>
      <div className="cmdp-shortcuts-groups">
        {SHORTCUT_CATEGORIES.map((category) => {
          const entries = CONSOLE_SHORTCUTS.filter((entry) => entry.category === category);
          if (entries.length === 0) return null;
          return (
            <section key={category} aria-label={category} className="cmdp-shortcuts-group">
              <p className="tag-type cmdp-shortcuts-heading">{category}</p>
              <dl className="cmdp-shortcuts-list">
                {entries.map((entry) => (
                  <div key={entry.action} className="cmdp-shortcut-row">
                    <dt>{entry.action}</dt>
                    <dd>
                      {entry.keys.map((keyLabel) => (
                        <kbd key={keyLabel} className="cmdp-kbd">
                          {keyLabel}
                        </kbd>
                      ))}
                    </dd>
                  </div>
                ))}
              </dl>
            </section>
          );
        })}
      </div>
      <div className="cmdp-shortcuts-foot">
        <span className="text-xs text-muted">Press Escape to close and return focus.</span>
        <Button onClick={onClose}>Close</Button>
      </div>
    </Dialog>
  );
}
