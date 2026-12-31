import {
  Component,
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent,
  type ReactNode,
} from 'react';
import {
  CaretDown,
  ChartBar,
  Gauge,
  WifiSlash,
  CaretRight,
  SidebarSimple,
  List,
  MagnifyingGlass,
  ShieldCheck,
  SignOut,
  X,
} from '@phosphor-icons/react';
import { flushSync } from 'react-dom';
import { confirmSessionCookiePersisted, createApi, errorCodeOf, type Account } from './api.js';
import { SessionCookieBlockedError } from './errors.js';
import { fetchAuthMethods } from './auth-api.js';
import { localMetrics } from './analytics.js';
import { createUsage, UsageScreen, UsageSharing, type Usage } from './usage.js';
import { keptPage, navigate, openSignin, returnPath, usePathname } from './navigation.js';
import {
  accessProblem,
  accountChanged,
  gatewayMetaInfo,
  openShared,
  signOutOfAccess,
  useAccessCheck,
  type AccessProblem,
} from './access.js';
import { Density, preference, savePreference } from './appearance.js';
import {
  CommandPalette,
  CommandPaletteTrigger,
  KeyboardShortcutsDialog,
  isCommandPaletteShortcut,
  isShortcutsHelpShortcut,
  type AppearanceMode,
} from './command-palette.js';
import { SIDEBAR_QUERY, useMedia } from './media.js';
import { areaOf, menu, resolveRoute, tabPath } from './routes.js';
import { AppContext, Button, Dialog, Link, PlaceContext, useApp } from './ui.js';
import {
  InstallationIdentityBadge,
  PanoptesMark,
  customInstanceTag,
  getInstallationIdentity,
  getInstanceName,
} from './brand-mark.js';
import { InboxLink } from './screens/inbox-link.js';
import { SpendMeter } from './screens/spend-meter.js';
import { AccountSecurityDialog } from './screens/account-security.js';
import {
  accessCopy,
  AccessProblemScreen,
  AccessHold,
  EntryBrand,
  SigninScreen,
  type SignedOutReason,
} from './screens/signin.js';
const RundownScreen = lazy(async () => ({
  default: (await import('./screens/rundown.js')).RundownScreen,
}));
const OverviewScreen = lazy(async () => ({
  default: (await import('./screens/overview.js')).OverviewScreen,
}));
const InboxScreen = lazy(async () => ({
  default: (await import('./screens/inbox.js')).InboxScreen,
}));
const Alerts = lazy(async () => ({ default: (await import('./screens/alerts.js')).AlertsScreen }));
const Audit = lazy(async () => ({ default: (await import('./screens/audit.js')).AuditScreen }));
const Events = lazy(async () => ({ default: (await import('./screens/events.js')).EventsScreen }));
const Cases = lazy(async () => ({ default: (await import('./screens/cases.js')).CasesScreen }));
const Hunts = lazy(async () => ({ default: (await import('./screens/hunts.js')).HuntsScreen }));
const Intake = lazy(async () => ({ default: (await import('./screens/intake.js')).IntakeScreen }));
const Workflow = lazy(async () => ({
  default: (await import('./screens/workflow.js')).WorkflowScreen,
}));
const Findings = lazy(async () => ({
  default: (await import('./screens/findings.js')).FindingsScreen,
}));
const Workspaces = lazy(async () => ({
  default: (await import('./screens/workspaces.js')).WorkspacesScreen,
}));
const Response = lazy(async () => ({
  default: (await import('./screens/response.js')).ResponseScreen,
}));
const Reports = lazy(async () => ({
  default: (await import('./screens/reports.js')).ReportsScreen,
}));
const Investigations = lazy(async () => ({
  default: (await import('./screens/investigations.js')).InvestigationsScreen,
}));
const Providers = lazy(async () => ({
  default: (await import('./screens/providers.js')).ProvidersScreen,
}));
const People = lazy(async () => ({ default: (await import('./screens/people.js')).PeopleScreen }));
const Tokens = lazy(async () => ({ default: (await import('./screens/tokens.js')).TokensScreen }));
const Controls = lazy(async () => ({
  default: (await import('./screens/controls.js')).ControlsScreen,
}));
const Releases = lazy(async () => ({
  default: (await import('./screens/releases.js')).ReleasesScreen,
}));
const Services = lazy(async () => ({
  default: (await import('./screens/services.js')).ServicesScreen,
}));
const Governance = lazy(async () => ({
  default: (await import('./screens/governance.js')).GovernanceScreen,
}));
const Playbooks = lazy(async () => ({
  default: (await import('./screens/playbooks.js')).PlaybooksScreen,
}));
const Jobs = lazy(async () => ({ default: (await import('./screens/jobs.js')).JobsScreen }));
const Identities = lazy(async () => ({
  default: (await import('./screens/identities.js')).IdentitiesScreen,
}));
const Identity = lazy(async () => ({
  default: (await import('./screens/identities.js')).IdentityScreen,
}));
const Lists = lazy(async () => ({ default: (await import('./screens/lists.js')).ListsScreen }));
const Detections = lazy(async () => ({
  default: (await import('./screens/detections.js')).DetectionsScreen,
}));
const Search = lazy(async () => ({
  default: (await import('./screens/search.js')).SearchScreen,
}));
const Assets = lazy(async () => ({
  default: (await import('./screens/assets.js')).AssetsScreen,
}));
const Repositories = lazy(async () => ({
  default: (await import('./screens/repositories.js')).RepositoriesScreen,
}));
const Domains = lazy(async () => ({
  default: (await import('./screens/domains.js')).DomainsScreen,
}));
const Images = lazy(async () => ({
  default: (await import('./screens/images.js')).ImagesScreen,
}));
const AttackPaths = lazy(async () => ({
  default: (await import('./screens/attack-paths.js')).AttackPathsScreen,
}));
const Pulls = lazy(async () => ({
  default: (await import('./screens/pulls.js')).PullsScreen,
}));
const Advisories = lazy(async () => ({
  default: (await import('./screens/advisories.js')).AdvisoriesScreen,
}));
const Exploitability = lazy(async () => ({
  default: (await import('./screens/exploitability.js')).ExploitabilityScreen,
}));
const Ticketing = lazy(async () => ({
  default: (await import('./screens/ticketing.js')).TicketingScreen,
}));
const Licenses = lazy(async () => ({
  default: (await import('./screens/licenses.js')).LicensesScreen,
}));
const Fleet = lazy(async () => ({
  default: (await import('./screens/fleet.js')).FleetScreen,
}));
const DeepAudit = lazy(async () => ({
  default: (await import('./screens/deep-audit.js')).DeepAuditScreen,
}));
const AiPosture = lazy(async () => ({
  default: (await import('./screens/ai-posture.js')).AiPostureScreen,
}));
const AccessData = lazy(async () => ({
  default: (await import('./screens/access-data.js')).AccessDataScreen,
}));
const HostedDrift = lazy(async () => ({
  default: (await import('./screens/hosted-drift.js')).HostedDriftScreen,
}));
const Models = lazy(async () => ({
  default: (await import('./screens/models.js')).ModelsScreen,
}));
const CloudPosture = lazy(async () => ({
  default: (await import('./screens/cloud-posture.js')).CloudPostureScreen,
}));
const PqcReadiness = lazy(async () => ({
  default: (await import('./screens/pqc.js')).PqcReadinessScreen,
}));
const ThreatModel = lazy(async () => ({
  default: (await import('./screens/threat-model.js')).ThreatModelScreen,
}));
const Pentests = lazy(async () => ({
  default: (await import('./screens/pentests.js')).PentestsScreen,
}));

type Route = ReturnType<typeof resolveRoute>;
function Screen({ route }: { route: Route }): ReactNode {
  switch (route.name) {
    case '':
      return <RundownScreen />;
    case 'overview':
      return <OverviewScreen />;
    case 'inbox':
      return <InboxScreen />;
    case 'alerts':
      return <Alerts />;
    case 'audit':
      return <Audit />;
    case 'events':
      return <Events />;
    case 'cases':
      return <Cases caseId={route.id} />;
    case 'hunts':
      return <Hunts huntId={route.id} />;
    case 'intake':
      return <Intake />;
    case 'work':
      return <Workflow />;
    case 'findings':
      return <Findings findingId={route.id} />;
    case 'workspaces':
      return <Workspaces />;
    case 'response':
      return <Response responseId={route.id} />;
    case 'reports':
      return <Reports />;
    case 'investigations':
      return <Investigations />;
    case 'providers':
      return <Providers />;
    case 'people':
      return <People />;
    case 'tokens':
      return <Tokens />;
    case 'controls':
      return <Controls />;
    case 'releases':
      return <Releases />;
    case 'services':
      return <Services />;
    case 'governance':
      return <Governance />;
    case 'playbooks':
      return <Playbooks />;
    case 'jobs':
      return <Jobs />;
    case 'identities':
      return <Identities />;
    case 'identity':
      return <Identity />;
    case 'lists':
      return <Lists />;
    case 'detections':
      return <Detections />;
    case 'search':
      return <Search />;
    case 'assets':
      return <Assets />;
    case 'repositories':
      return <Repositories />;
    case 'domains':
      return <Domains />;
    case 'images':
      return <Images />;
    case 'attack-paths':
      return <AttackPaths />;
    case 'pulls':
      return <Pulls />;
    case 'advisories':
      return <Advisories />;
    case 'exploitability':
      return <Exploitability />;
    case 'ticketing':
      return <Ticketing />;
    case 'licenses':
      return <Licenses />;
    case 'deep-audit':
      return <DeepAudit />;
    case 'ai-posture':
      return <AiPosture />;
    case 'access-data':
      return <AccessData />;
    case 'hosted-drift':
      return <HostedDrift />;
    case 'models':
      return <Models />;
    case 'fleet':
      return <Fleet />;
    case 'cloud-posture':
      return <CloudPosture key={route.view} runtime={route.view === 'runtime'} />;
    case 'pqc':
      return <PqcReadiness />;
    case 'threat-model':
      return <ThreatModel />;
    case 'pentests':
      return <Pentests />;
    default:
      return (
        <div className="flex flex-col gap-3 py-12">
          <h1 className="text-xl font-bold">{route.title}</h1>
          <p className="text-sm text-muted">
            {route.name === 'denied'
              ? 'Only administrators can open this page. Ask a workspace administrator for access.'
              : 'Check the link or use Find a page to locate the workspace you need.'}
          </p>
          <Link to="/" className="text-accent underline">
            Return to the rundown
          </Link>
        </div>
      );
  }
}
class ScreenBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  override state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  override render() {
    if (!this.state.failed) return this.props.children;
    return (
      <section role="alert" className="space-y-3">
        <h1 className="text-xl font-semibold">This view could not load</h1>
        <p>A newer version may be available. Reload to try again.</p>
        <Button onClick={() => window.location.reload()}>Reload page</Button>
      </section>
    );
  }
}
function Progress({ children }: { children: ReactNode }) {
  return (
    <div className="loading-shape" role="status">
      <span className="sr-only">{children}</span>
      <span aria-hidden="true" />
      <span aria-hidden="true" />
      <span aria-hidden="true" />
    </div>
  );
}
function Brand() {
  const instanceName = getInstanceName();
  const tag = customInstanceTag(instanceName);
  return (
    <Link to="/" className="panoptes-brand-link" title={instanceName}>
      <PanoptesMark size={20} decorative />
      <span className="panoptes-brand-name">Panoptes</span>
      {tag ? <span className="panoptes-instance-tag">{tag}</span> : null}
    </Link>
  );
}
function Network() {
  const [offline, setOffline] = useState(!navigator.onLine);
  useEffect(() => {
    const update = () => setOffline(!navigator.onLine);
    window.addEventListener('online', update);
    window.addEventListener('offline', update);
    return () => {
      window.removeEventListener('online', update);
      window.removeEventListener('offline', update);
    };
  }, []);
  return offline ? (
    <p className="network-status" role="status">
      <WifiSlash size={16} aria-hidden="true" />
      Offline. Reconnect before saving changes.
    </p>
  ) : null;
}

/** The seven areas, as the sidebar and the menu sheet list them. */
function AreaLinks({ route, close }: { route: Route; close: () => void }) {
  const { account } = useApp();
  return (
    <ul className="area-list">
      {menu(account.role === 'admin').map((area) => {
        const Icon = area.icon;
        const first = area.tabs[0];
        if (!first) return null;
        const active = route.area === area.key;
        return (
          <li key={area.key}>
            <Link
              title={area.title}
              to={tabPath(first)}
              current={active ? (route.section === first.name ? true : 'within') : false}
              onNavigate={close}
              className="area-link"
            >
              <Icon
                size={18}
                className="shrink-0"
                aria-hidden="true"
                weight={active ? 'bold' : 'regular'}
              />
              <span className="nav-label">{area.title}</span>
            </Link>
          </li>
        );
      })}
    </ul>
  );
}

/**
 * The screens of the current area as tabs on a hairline. Arrow keys, Home and End move focus;
 * Enter or Space opens the focused tab. An area with one screen shows no tabs.
 */
function AreaTabs({ route }: { route: Route }) {
  const { account } = useApp();
  const area = menu(account.role === 'admin').find((entry) => entry.key === route.area);
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const strip = list.current;
    const selected = strip?.querySelector<HTMLElement>('[aria-selected="true"]');
    // Bring the selected tab into the strip without moving the page.
    if (strip && selected)
      strip.scrollLeft = Math.max(
        0,
        selected.offsetLeft - (strip.clientWidth - selected.offsetWidth) / 2
      );
  }, [route.section]);
  if (!area || area.tabs.length < 2) return null;
  const move = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    const tabs = Array.from(list.current?.querySelectorAll<HTMLElement>('[role="tab"]') ?? []);
    const at = tabs.findIndex((tab) => tab === document.activeElement);
    if (at === -1) return;
    if (event.key === ' ') {
      event.preventDefault();
      tabs[at]?.click();
      return;
    }
    const next =
      event.key === 'ArrowRight'
        ? (at + 1) % tabs.length
        : event.key === 'ArrowLeft'
          ? (at - 1 + tabs.length) % tabs.length
          : event.key === 'Home'
            ? 0
            : event.key === 'End'
              ? tabs.length - 1
              : -1;
    if (next === -1) return;
    event.preventDefault();
    const tab = tabs[next];
    const strip = list.current;
    if (!tab || !strip) return;
    tab.focus();
    // A browser leaves a partly visible element where it is on focus. Bring the whole tab into
    // the strip, 8 px clear of the edge it was cut by, without moving the page.
    const row = strip.getBoundingClientRect();
    const box = tab.getBoundingClientRect();
    if (box.left < row.left + 8) strip.scrollLeft -= row.left + 8 - box.left;
    else if (box.right > row.right - 8) strip.scrollLeft += box.right - (row.right - 8);
  };
  return (
    <div className="area-tabs">
      <div role="tablist" aria-label={area.title + ' views'} ref={list} onKeyDown={move}>
        {area.tabs.map((tab) => (
          <Link
            key={tab.name}
            to={tabPath(tab)}
            tab={{ selected: route.section === tab.name }}
            className="area-tab"
          >
            {tab.title}
          </Link>
        ))}
      </div>
    </div>
  );
}

const accountAction =
  'flex min-h-11 w-full items-center gap-3 rounded-lg px-2 text-sm font-medium text-ink hover:bg-sunken';

// A WebKit pointer click can focus the body or a focusable ancestor like
// main. Focus the button before its handler opens a dialog, without taking
// focus away from a different field or changing keyboard navigation.
function focusPointerButton(event: MouseEvent<HTMLDivElement>) {
  if (event.detail === 0 || event.defaultPrevented || !(event.target instanceof Element)) return;
  const button = event.target.closest('button');
  const focused = document.activeElement;
  if (
    button &&
    focused !== button &&
    focused?.contains(button) &&
    button.tabIndex >= 0 &&
    !button.matches(':disabled, [aria-disabled="true"]')
  )
    button.focus({ preventScroll: true });
}

function Shell({
  route,
  signOut,
  usage,
  held,
}: {
  held: boolean;
  route: Route;
  signOut: () => Promise<void>;
  usage: Usage;
}) {
  const { account, cloudflareAccess } = useApp();
  const [compact, setCompact] = useState(() => preference('sidebar') === 'compact');
  // From 1024 px the sidebar sits in the frame and the person chooses its width. Below that it
  // is the narrow rail, and below 768 px it is gone: a menu button opens the areas over the page.
  // The stylesheet alone sizes the sidebar for the window (theme.css), so the frame fits a new
  // width before any script runs. `wide` only picks the button and the hover labels.
  const wide = useMedia(SIDEBAR_QUERY);
  const rail = compact || !wide;
  // The sidebar eases only when the person collapses or expands it. A window that crosses a
  // breakpoint is laid out at once, so nothing on the page is measured or read mid-move.
  const [easing, setEasing] = useState(false);
  useEffect(() => {
    if (!wide) setEasing(false);
  }, [wide]);
  const [finder, setFinder] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [appearance, setAppearance] = useState<AppearanceMode>('dark');
  const [refreshTick, setRefreshTick] = useState(0);
  const [shellNotice, setShellNotice] = useState('');
  const [menuOpen, setMenuOpen] = useState(false);
  const [profile, setProfile] = useState<'account' | 'sharing' | 'security' | null>(null);
  const [localAuthEnabled, setLocalAuthEnabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (cloudflareAccess) {
      setLocalAuthEnabled(false);
      return;
    }
    const controller = new AbortController();
    void fetchAuthMethods(controller.signal).then((methods) => {
      if (!controller.signal.aborted) {
        setLocalAuthEnabled(!methods.gateway && (methods.password || methods.passkey));
      }
    });
    return () => controller.abort();
  }, [cloudflareAccess]);
  // A failed sign-out can resume only while the same signed-in shell survives.
  useLayoutEffect(() => {
    if (!busy && !held) usage.start();
    return usage.stop;
  }, [busy, held, usage]);
  const [hint, setHint] = useState<{ name: string; y: number; x: number } | null>(null);
  const showLabel = (el: EventTarget) => {
    if (!rail || !(el instanceof Element)) return;
    const a = el.closest('a');
    if (!a) {
      setHint(null);
      return;
    }
    const box = a.getBoundingClientRect();
    const label = a.textContent?.trim();
    setHint(label ? { name: label, y: box.top + box.height / 2, x: box.right + 12 } : null);
  };

  const main = useRef<HTMLElement>(null);
  const current = route.name + '/' + (route.id ?? route.view ?? '');
  const openFinder = () => {
    setFinder(true);
  };
  useEffect(() => {
    const key = (event: KeyboardEvent) => {
      if (isCommandPaletteShortcut(event)) {
        if (finder) {
          event.preventDefault();
          setFinder(false);
          return;
        }
        if (!document.querySelector('dialog[open]')) {
          event.preventDefault();
          setFinder(true);
        }
        return;
      }
      if (isShortcutsHelpShortcut(event) && !document.querySelector('dialog[open]')) {
        event.preventDefault();
        setShortcutsOpen(true);
      }
    };
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, [finder]);
  useEffect(() => {
    if (wide) setMenuOpen(false);
  }, [wide]);
  useEffect(() => {
    setHint(null);
    setShellNotice('');
    document.title = route.title + ' | ' + getInstanceName();
    window.scrollTo(0, 0);
    // A tab keeps the focus when it opens its screen, so the arrow keys still reach its
    // neighbours. Every other move puts focus on the page that opened.
    if (!document.activeElement?.closest('[role="tablist"]'))
      main.current?.focus({ preventScroll: true });
  }, [current, route.title]);
  const leave = async () => {
    usage.stop();
    setBusy(true);
    setFailed(false);
    try {
      await signOut();
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  };
  const placed = route.name !== 'denied' && route.name !== 'missing';
  return (
    <div
      data-sidebar={compact ? 'compact' : 'full'}
      data-appearance={appearance === 'light' ? 'light' : undefined}
      className="desk-shell"
      inert={held}
      onClickCapture={focusPointerButton}
    >
      <a
        className="sr-only z-50 rounded-lg bg-surface p-3 focus:not-sr-only focus:fixed focus:left-4 focus:top-4"
        href="#main"
      >
        Skip to content
      </a>
      <header className="desk-header">
        <div className="mast">
          {wide ? (
            <button
              className="mast-button"
              type="button"
              aria-label={compact ? 'Expand sidebar' : 'Collapse sidebar'}
              title={compact ? 'Expand sidebar' : 'Collapse sidebar'}
              onClick={() => {
                savePreference('sidebar', compact ? 'full' : 'compact');
                setHint(null);
                setEasing(true);
                setCompact(!compact);
              }}
            >
              <SidebarSimple size={18} aria-hidden="true" />
            </button>
          ) : (
            <button
              type="button"
              aria-label="Open menu"
              aria-haspopup="dialog"
              aria-expanded={menuOpen}
              className="mast-button"
              onClick={() => setMenuOpen(true)}
            >
              <List size={18} aria-hidden="true" />
            </button>
          )}
          <Brand />
          <InstallationIdentityBadge />
          <span className="mast-space" />
          <CommandPaletteTrigger open={finder} onOpen={openFinder} />
          <div className="mast-tools">
            <span className="inline-flex items-center">
              <SpendMeter />
            </span>
            <Density />
            <InboxLink />
            <button
              type="button"
              aria-haspopup="dialog"
              aria-expanded={profile !== null}
              onClick={() => setProfile('account')}
              className="profile-trigger"
            >
              <span className="sr-only">Account menu for </span>
              <span
                className="desk-avatar ph-no-capture"
                aria-hidden="true"
                data-initials={account.display_name
                  .trim()
                  .split(/\s+/)
                  .slice(0, 2)
                  .map((s) => Array.from(s)[0]?.toUpperCase())
                  .join('')}
              />
              <span className="profile-name ph-no-capture">{account.display_name}</span>
              <CaretDown className="profile-caret" size={14} aria-hidden="true" />
            </button>
          </div>
        </div>
        <Network />
      </header>
      <div className="desk-body">
        <aside
          className="desk-side"
          data-easing={easing && wide ? '' : undefined}
          onTransitionEnd={(event) => {
            if (event.target === event.currentTarget) setEasing(false);
          }}
        >
          <nav
            aria-label="Main"
            onPointerOver={(e) => showLabel(e.target)}
            onPointerLeave={() => setHint(null)}
            onFocus={(e) => showLabel(e.target)}
            onBlur={() => setHint(null)}
            onScroll={() => setHint(null)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') setHint(null);
            }}
          >
            <AreaLinks route={route} close={() => setHint(null)} />
          </nav>
          {rail && hint ? (
            <span aria-hidden="true" className="nav-hint" style={{ top: hint.y, left: hint.x }}>
              {hint.name}
            </span>
          ) : null}
        </aside>
        <div className="desk-work">
          <AreaTabs route={route} />
          <main
            id="main"
            tabIndex={-1}
            ref={main}
            className="desk-main"
            data-bleed={route.name === '' ? '' : undefined}
          >
            <PlaceContext.Provider value={placed ? (areaOf(route.section)?.title ?? null) : null}>
              <ScreenBoundary key={current}>
                <Suspense fallback={<Progress>Opening {route.title}...</Progress>}>
                  <Screen key={refreshTick} route={route} />
                  {placed ? <UsageScreen usage={usage} name={route.name} /> : null}
                </Suspense>
              </ScreenBoundary>
            </PlaceContext.Provider>
          </main>
        </div>
      </div>
      <Dialog
        title="Menu"
        side="left"
        open={menuOpen}
        onClose={() => setMenuOpen(false)}
        dismissOnBackdrop
      >
        <div className="sheet-bar">
          <p className="tag-type">Areas</p>
          <button
            type="button"
            className="mast-button"
            aria-label="Close menu"
            onClick={() => setMenuOpen(false)}
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>
        <nav aria-label="Areas" className="sheet-nav">
          <AreaLinks route={route} close={() => setMenuOpen(false)} />
        </nav>
        <div className="sheet-foot">
          <Button
            aria-haspopup="dialog"
            onClick={() => {
              setMenuOpen(false);
              openFinder();
            }}
          >
            <MagnifyingGlass size={16} aria-hidden="true" />
            Find a page
          </Button>
        </div>
      </Dialog>
      <CommandPalette
        open={finder}
        admin={account.role === 'admin'}
        route={route}
        appearance={appearance}
        onClose={() => setFinder(false)}
        onRefresh={() => {
          setRefreshTick((tick) => tick + 1);
          setShellNotice(`Refreshed ${route.title}.`);
        }}
        onToggleAppearance={() => {
          setAppearance((prev) => {
            const next = prev === 'dark' ? 'light' : 'dark';
            setShellNotice(
              next === 'light'
                ? 'Switched to warm paper appearance preview.'
                : 'Returned to dark ink console appearance.'
            );
            return next;
          });
        }}
        onOpenShortcuts={() => setShortcutsOpen(true)}
      />
      <KeyboardShortcutsDialog open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
      {shellNotice ? (
        <p role="status" className="sr-only">
          {shellNotice}
        </p>
      ) : null}
      <Dialog
        title="Your account"
        open={profile === 'account'}
        onClose={() => {
          if (!busy) setProfile(null);
        }}
      >
        <div className="ph-no-capture text-sm [overflow-wrap:anywhere]">
          <p className="font-semibold">{account.display_name}</p>
          <p className="text-muted">
            {account.email} &middot; {account.role === 'admin' ? 'Administrator' : 'Member'}
          </p>
          <p className="mt-1 font-mono text-xs text-muted">
            Installation: {getInstallationIdentity().summary}
          </p>
        </div>
        <div className="border-y border-line py-1">
          <Link
            to="/investigations"
            state={{ panel: 'usage' }}
            onNavigate={() => setProfile(null)}
            className={accountAction}
          >
            <Gauge size={18} className="shrink-0 text-muted" aria-hidden="true" />
            My draft usage
            <CaretRight className="ml-auto shrink-0 text-muted" size={14} aria-hidden="true" />
          </Link>
          {!cloudflareAccess && localAuthEnabled ? (
            <button
              type="button"
              aria-haspopup="dialog"
              className={accountAction}
              disabled={busy}
              onClick={() => setProfile('security')}
            >
              <ShieldCheck size={18} className="shrink-0 text-muted" aria-hidden="true" />
              Account security
              <CaretRight className="ml-auto shrink-0 text-muted" size={14} aria-hidden="true" />
            </button>
          ) : null}
          <button
            type="button"
            aria-haspopup="dialog"
            className={accountAction}
            disabled={busy}
            onClick={() => setProfile('sharing')}
          >
            <ChartBar size={18} className="shrink-0 text-muted" aria-hidden="true" />
            Usage sharing
            <CaretRight className="ml-auto shrink-0 text-muted" size={14} aria-hidden="true" />
          </button>
        </div>
        {(() => {
          const logoutNote = cloudflareAccess ? gatewayMetaInfo().logoutNote : null;
          return (
            <>
              {logoutNote ? (
                <p id="cloudflare-logout-notice" className="text-sm leading-6 text-muted">
                  {logoutNote}
                </p>
              ) : null}
              {failed ? (
                <p role="alert" className="text-sm text-danger">
                  Sign out failed. Check the connection and try again.
                </p>
              ) : null}
              <div className="flex flex-wrap justify-end gap-2">
                <Button disabled={busy} onClick={() => setProfile(null)}>
                  Close
                </Button>
                <Button
                  busy={busy}
                  onClick={() => void leave()}
                  aria-describedby={logoutNote ? 'cloudflare-logout-notice' : undefined}
                >
                  <SignOut size={17} />
                  Sign out
                </Button>
              </div>
            </>
          );
        })()}
      </Dialog>
      <UsageSharing usage={usage} open={profile === 'sharing'} onClose={() => setProfile(null)} />
      {!cloudflareAccess && localAuthEnabled ? (
        <AccountSecurityDialog open={profile === 'security'} onClose={() => setProfile(null)} />
      ) : null}
    </div>
  );
}

export function App({
  token,
  cloudflareAccess,
}: {
  token: string | null;
  cloudflareAccess: boolean;
}) {
  const pathname = usePathname();
  const [session, setSession] = useState<Account | null | 'checking' | AccessProblem>('checking');
  const [reason, setReason] = useState<SignedOutReason>(null);
  const [analytics] = useState(localMetrics);
  const [usage] = useState(createUsage);
  const [retry, setRetry] = useState(0);
  const pending = useRef<{ promise: Promise<Account>; fromExchange: boolean } | null>(null);
  const initialToken = useRef(cloudflareAccess ? null : token);
  // The page to reopen if the session survives a change in another tab. Held in memory only, so a
  // sign-out there leaves nothing behind.
  const interrupted = useRef<string | null>(null);
  const lastAccount = useRef<Pick<Account, 'id' | 'role'> | null>(null);
  const enter = useCallback((account: Account) => {
    const next = interrupted.current ?? keptPage();
    // Someone else on this tab, or the same person with another role, starts at Rundown and not on
    // the previous page.
    const last = lastAccount.current;
    const unchanged = last === null || (last.id === account.id && last.role === account.role);
    interrupted.current = null;
    lastAccount.current = account;
    setSession(account);
    if (window.location.pathname === '/signin')
      navigate(unchanged ? returnPath(next, account.role === 'admin') : '/', { replace: true });
  }, []);
  const invalidate = useCallback(
    (problem: AccessProblem) => {
      usage.stop();
      pending.current = null;
      initialToken.current = null;
      if (cloudflareAccess) {
        // A response from the outgoing account cannot supersede a confirmed sign-out.
        setSession((previous) => (previous === 'signed-out' ? previous : problem));
        return;
      }
      setReason(problem === 'expired' ? 'expired' : null);
      if (problem === 'expired') {
        interrupted.current = null;
        openSignin({ keepPage: true });
        setSession(null);
        return;
      }
      const { pathname: page } = window.location;
      if (page !== '/signin') interrupted.current = page;
      openSignin({ keepPage: false });
      setSession('checking');
      setRetry((n) => n + 1);
    },
    [cloudflareAccess, usage]
  );
  const [api] = useState(() =>
    createApi({
      cloudflareAccess,
      onTaskStart: usage.onTaskStart,
      onUnauthenticated: (status) => invalidate(status === 403 ? 'denied' : 'expired'),
    })
  );
  const guard = useAccessCheck(
    typeof session === 'string' ? null : session,
    api,
    invalidate,
    cloudflareAccess
  );
  useEffect(() => {
    let here = true;
    const value = initialToken.current;
    const entry =
      pending.current ??
      (value
        ? {
            fromExchange: true,
            promise: api.exchange(value).then(async () => {
              // Token is consumed once exchange succeeds; retries should probe the session, not replay it.
              initialToken.current = null;
              return confirmSessionCookiePersisted(() => api.session());
            }),
          }
        : {
            fromExchange: false,
            promise: (cloudflareAccess ? openShared(api) : api.session()).then((s) => s.account),
          });
    pending.current = entry;
    entry.promise.then(
      (account) => {
        if (here && pending.current === entry) {
          initialToken.current = null;
          pending.current = null;
          enter(account);
          if (entry.fromExchange) accountChanged();
        }
      },
      (err) => {
        if (!here || pending.current !== entry) return;
        if (cloudflareAccess) {
          invalidate(accessProblem(err));
          return;
        }
        if (err instanceof SessionCookieBlockedError) {
          initialToken.current = null;
          pending.current = null;
          setSession(null);
          setReason(err.reason);
          openSignin({ keepPage: true });
          return;
        }
        if (errorCodeOf(err) === 'internal') {
          setSession('offline');
          return;
        }
        initialToken.current = null;
        pending.current = null;
        interrupted.current = null;
        setSession(null);
        setReason(entry.fromExchange ? 'failed' : null);
        openSignin({ keepPage: true });
      }
    );
    return () => {
      here = false;
    };
  }, [api, cloudflareAccess, enter, invalidate, token, retry]);
  useEffect(() => {
    if (typeof session === 'string' || !session) {
      const name =
        session === 'checking'
          ? 'Opening workspace'
          : session === null
            ? 'Sign in'
            : cloudflareAccess
              ? accessCopy[session].title
              : 'Connection unavailable';
      document.title = name + ' | ' + getInstanceName();
    }
  }, [cloudflareAccess, session]);
  if (session === 'checking')
    return (
      <main className="opening">
        <EntryBrand />
        <p role="status">Opening your workspace...</p>
      </main>
    );
  if (typeof session === 'string' && cloudflareAccess)
    return <AccessProblemScreen reason={session} />;
  if (typeof session === 'string')
    return (
      <main className="opening">
        <EntryBrand />
        <h1 className="text-xl font-bold">Unable to reach this workspace</h1>
        <p>Check the connection and try again.</p>
        <Button
          variant="primary"
          onClick={() => {
            pending.current = null;
            setSession('checking');
            setRetry((n) => n + 1);
          }}
        >
          Retry
        </Button>
      </main>
    );
  if (!session)
    return (
      <SigninScreen
        reason={reason}
        analytics={analytics}
        verifySession={() => confirmSessionCookiePersisted(() => api.session())}
        onSessionBlocked={(blockedReason) => {
          setReason(blockedReason);
        }}
        onSignedIn={(signedInAccount) => {
          accountChanged();
          setReason(null);
          enter(signedInAccount);
        }}
      />
    );
  const route = resolveRoute(pathname, session.role === 'admin');
  const leave = async () => {
    if (cloudflareAccess) {
      await signOutOfAccess(async () => {
        await api.signOut();
        flushSync(() => setSession('signed-out'));
      });
      return;
    }
    await api.signOut();
    accountChanged();
    setReason(null);
    setSession(null);
    openSignin({ keepPage: false });
  };
  return (
    <AppContext.Provider value={{ account: session, analytics, api, cloudflareAccess }}>
      <Shell route={route} signOut={leave} usage={usage} held={!!guard.hold} />
      {guard.hold ? <AccessHold state={guard.hold} retry={guard.retry} /> : null}
    </AppContext.Provider>
  );
}
