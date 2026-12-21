# UI and brand engineering guide

[Agent handbook](README.md) / [Panoptes Brand Guide](../BRAND_GUIDE.md) / [Panoptes Design Guide](../DESIGN_GUIDE.md)

Every coding agent modifying `apps/site/`, `brand/`, `scripts/brand.mjs`, or any user-visible string MUST treat [docs/BRAND_GUIDE.md](../BRAND_GUIDE.md) and [docs/DESIGN_GUIDE.md](../DESIGN_GUIDE.md) as hard engineering specifications, not optional suggestions.

## Mandatory pre-edit brand check

Before writing JSX or CSS in `apps/site/`:

1. Confirm naming and copy rules from [docs/BRAND_GUIDE.md](../BRAND_GUIDE.md): `Panoptes` (capital P) in prose and UI labels, `panoptes` (lowercase) in code/CLI/env/roles/rule IDs; calm, factual, evidence-first tone; zero FUD, zero emoji, zero exclamation marks.
2. Confirm exact colors, fonts, spacing, radii, and motion tokens in `apps/site/src/brand.css` and `apps/site/src/parts.css` -- never introduce raw hex colors, ad-hoc shadows, or arbitrary font sizes.
3. Confirm status vs severity separation: `pass`/`warn`/`fail`/`not_run` process states remain visually and semantically distinct from 5-tier severity bars (`critical`/`high`/`medium`/`low`/`info`). A check that did not run MUST render `Not run`, never `Pass` or `0 findings`.
4. Confirm role and session boundaries: view-only (`read`) users never see mutation buttons; account-only operations stay behind signed-in human sessions; losing access clears cached sensitive state immediately.

## Stylesheet and token architecture (`apps/site/src/`)

| File                                     | Responsibility                                                                                                                                                                                                                                          | Rules for agents                                                                                                                                                                                          |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `apps/site/src/brand.css`                | Canonical `@font-face` WOFF2 declarations (Bricolage Grotesque, Inter, JetBrains Mono), palette tokens (`--ink-*`, `--paper-*`, `--signal`, `--status-*`), type sizes, spacing, radii, motion tokens, and `.wordmark`/`.data-type`/`.tag-type` helpers. | Shared directly with `scripts/brand.mjs`. Never break token names or hex format (`#rrggbb`) read by the brand builder. Run `pnpm run brand` after any edit.                                               |
| `apps/site/src/parts.css`                | Shared interactive controls (`.press[data-variant]`, `.desk-field`, `.option-track`, `.status-tag`).                                                                                                                                                    | Reused verbatim by offline HTML handbooks. Preserve focus rings (`2 px solid var(--signal)`, `2 px` offset) and `44 px` touch heights on coarse pointers.                                                 |
| `apps/site/src/queue-filters.css`        | Native `<select>` filter bar styling across My work, Findings, Workspaces, Alerts, and Cases.                                                                                                                                                           | Reused verbatim by `dist/design.html`. Keep native selects; verify `320 px` (`305 px` usable with scrollbar) across Chromium, Firefox, and WebKit so caption, longest option, and arrow never collide.    |
| `apps/site/src/theme.css`                | Tailwind `@theme inline` bindings, density overrides (`data-density="compact"`), sticky `48 px` masthead, `240/56 px` sidebar rail, and dialog backdrop.                                                                                                | Keep console dark in both OS themes (`color-scheme: dark`); preserve `forced-colors: active` and `@media print` warm-paper layouts.                                                                       |
| `apps/site/src/command-palette.css`      | Global `Cmd+K` / `Ctrl+K` command palette dialog (`role="combobox"` / `role="listbox"` / `role="option"`), keyboard shortcuts reference dialog (`?`), and session-only warm-paper preview (`data-appearance="light"`).                                  | Consume only `brand.css` tokens with zero raw hex; keep `.desk-finder` hidden below `480 px` (accessible via the Menu sheet) so `320 px` mastheads never overflow; preserve `color-scheme: dark` on load. |
| `apps/site/src/screens/parity-v2.css`    | Enterprise posture, PQC, MITRE/STRIDE, pentest, and 7-framework scorecard grids plus warm-paper `@media print` executive summary layout rules.                                                                                                          | Hide chrome, toolbars, filter inputs, and modal drawers in `@media print` while preserving tables, KPI strips, MITRE cells, framework cards, and high-contrast status pills on `--paper-0`.               |
| `apps/site/src/screens/finding-trace.ts` | Shared UTC chart SVG path geometry.                                                                                                                                                                                                                     | Imported directly by `scripts/brand.mjs`. Keep pure and DOM-free so both React and Node brand builds consume the same math.                                                                               |

## Core UI invariants agents frequently break

Check these twelve invariants on every frontend PR:

1. **Focus stability on filter reset (`apps/site/src/screens/filter-reset.ts`):** Keep focus management above forms that remount. Clearing filters by keyboard or touch must keep focus in the filter bar and never fire duplicate API calls during a pending refresh.
2. **Stale-response protection:** When a user updates filters or switches tabs/accounts while an earlier fetch is in flight, ignore stale responses and abort abandoned read exports cleanly (`AbortController`).
3. **Pessimistic write recovery:** Never show a security write (triage, owner assignment, spend cap, key rotation) as saved before server confirmation. Keep unsent edits intact on network failure and force reload on `409 conflict`.
4. **Native `<dialog>` focus return:** Pressing `Escape` or clicking **Cancel** (including after clicking an SVG icon nested inside the trigger button) MUST restore focus to the opener. Destructive modals put initial focus on **Cancel** and apply solid `--status-stop` fill only on the confirming button inside `<dialog>`.
5. **Accessible link naming:** Where a severity badge renders visually before a finding or case title, keep the title/subject as the first words in the link's accessible name.
6. **Attack-path inspector ergonomics:** Dock the `320 px` stepped hop-by-hop inspector beside the queue at `>= 1280 px` and fall back to a dismissible sheet below `1280 px`. Keep `LIVE: CONFIRMED` (`--status-stop`) and `STATIC: INFERRED` (neutral) badges unambiguous and fully keyboard-navigable.
7. **AI spend meter and untrusted draft framing:** Display tabular spend (`$14.80 / $100`) linking to `/models`, frame all LLM briefs as **Draft** with explicit model ID, router mode (`Pinned ZDR` vs `Auto`), and untrusted container styling, and never echo raw provider keys in inputs or logs.
8. **Brand assets and favicon:** Use the compact sentinel mark (`brand/panoptes-mark.svg`) + live typographic `Panoptes` in the masthead; keep the browser favicon out of the masthead DOM; keep `brand/panoptes-wordmark.svg` unmodified on sign-in and offline covers.
9. **Privacy capture hygiene:** Mark sensitive drawers, secret configuration panels, evidence panes, and operator details with `.ph-no-capture` so optional analytics never capture sensitive UI content.
10. **Command palette and keyboard shortcut boundaries (`apps/site/src/command-palette.tsx`):** Keep `Cmd+K` / `Ctrl+K` working even while focused inside an input (restoring focus on `Escape`), ignore plain `?` while focused inside editable controls (`isEditableTarget`), preserve `<nav aria-label="Pages">` real `<a href>` links across all 7 canonical sidebar areas alongside `role="listbox"` / `role="option"` quick actions, and keep the optional paper appearance toggle session-only so initial loads honor dark-only chrome (`color-scheme: dark`).
11. **Safe Markdown copy and executive print exports (`apps/site/src/screens/parity-ui.tsx`, `parity-v2.css`):** Route one-click Markdown summary copy actions on `/pqc` and `/cloud-posture` through `copyTextSafely` so headless Chromium and permission-denied browsers never log console errors or unhandled rejections, announce outcomes cleanly via `role="status"`, and verify `@media print` across `/pqc`, `/cloud-posture`, `/threat-model`, `/pentests`, and `/controls` renders high-contrast `--paper-0` / `--paper-fg` summaries with chrome and toolbars hidden.
12. **Client-side filter-drafting helpers (`apps/site/src/screens/events.tsx`):** Wrap local natural-language filter drafters such as **Draft hunt filters** in `<div role="region" aria-label="Draft hunt filters">` with the prompt `<textarea>` isolated inside `<fieldset disabled={busy}>` and an explicit `<Button type="button">` (handling `Enter` without `Shift` directly) rather than a data-submission `<form>`, while preserving `aria-invalid`, `aria-errormessage`, `role="alert"` on refusal, and zero API calls until the operator chooses **Run hunt**.
13. **Local authentication, Account security, and live OIDC panels (`apps/site/src/screens/signin.tsx`, `account-security.tsx`, `oidc-settings-panel.tsx`):** Keep all password inputs, passkey flows, and OIDC credential fields wrapped in `.ph-no-capture`; hide local password/passkey/reset controls completely whenever an upstream access gateway is active; preserve the 44-route sidebar by hosting **Account security** as a modal `<Dialog>` opened from the header **Account menu**; keep wrong-current-password `401` errors inside Account Security without signing out the active session; validate OIDC settings client-side before `oidc.config_save` and route Callback URL copy through `copyTextSafely`.
14. **Investigation queue separation and sanitized diagnostics (`apps/site/src/screens/investigations.tsx`, `investigation-diagnostics.ts`, `cases.tsx`, `models.tsx`):** Render active server blockers (`AI off`, `Missing key`, `Profile held`, `Budget cap reached`), ready queued cases, delayed retries, manual retries, active server runs, drafts awaiting review, recent sanitized `failure_breakdown` stages (`Wire`, `Local validation`, `Provider`, `Lifecycle`), and `model_call_id` correlation metadata (`model_call_outcome`, latency, micro-dollar cost) distinctly using `brand.css` tokens and `StatusPill` tones -- never conflating blocked/delayed/manual queues and never displaying raw provider text.

## Playwright viewport, accessibility, and handbook verification

Run these exact checks whenever changing `apps/site/`, `brand/`, `docs/BRAND_GUIDE.md`, or `docs/DESIGN_GUIDE.md`:

1. **Build and verify offline handbooks:**
   ```sh
   pnpm run brand
   pnpm run docs:check
   ```
   Confirm `dist/brand.html`, `dist/design.html`, and `dist/panoptes.tokens.json` build cleanly with zero missing specimens, zero external network dependencies, all three WOFF2 fonts embedded with `font-display: swap`, and passing WCAG swatch contrast assertions.
2. **Multi-viewport layout and zero horizontal overflow (`pnpm e2e`):** Exercise `320 px`, `375 px`, `640 px`, `717 px`, `820 px`, `1024 px`, `1280 px`, and `1440 px` (plus `data-density="compact"` and coarse-pointer touch targets `>= 44 px`), verifying `documentElement.scrollWidth <= innerWidth` on every changed screen.
3. **Automated and keyboard accessibility (`@axe-core/playwright`):** Run axe-core scans on populated, empty, error, modal-open, and mobile-menu states with zero serious/critical violations. Verify full keyboard-only traversal (`Tab`, `Shift+Tab`, `Cmd/Ctrl+K`, `ArrowUp`/`ArrowDown`, `Enter`, `Space`, `Escape`), `prefers-reduced-motion: reduce`, and `forced-colors: active`.
4. **Print layout check:** Emulate `@media print` (`1280 x 820 px` for handbooks via `e2e/guides.operations.spec.ts` and `pnpm run guides:print` when updating PDFs) and verify zero clipped content and dark ink on warm paper (`--paper-0`).
5. **Cross-browser checks:** Confirm native `<select>` queue filters and dialog focus behavior across Chromium, Firefox, and WebKit (note Firefox restores form values on reload unless explicitly reset in offline guide specimens).

## Screenshot and demo fixture discipline

When capturing updated documentation or release screenshots:

- Spin up a clean disposable PostgreSQL 17 instance seeded exclusively with synthetic fixtures (`Northwind Ledger`, `Acme Cloud`, `demo/api-service`, `demo/web-app`, `demo/desktop-app`, `Security Lead <security@example.com>`, `*.example.com`, RFC 5737 test IPs, masked synthetic keys like `sk-or-v1-...demo`).
- Capture at `2x` Retina (`1440 px` desktop, `375 px` phone when needed) after all fonts and requests settle -- zero loading spinners, zero console errors, zero clipped tables.
- Visually inspect every captured PNG before committing, and immediately tear down temporary containers and volumes.

## Same-PR documentation sync

Update `docs/agents/ui-and-brand-engineering.md`, [docs/BRAND_GUIDE.md](../BRAND_GUIDE.md), [docs/DESIGN_GUIDE.md](../DESIGN_GUIDE.md), and [AGENTS.md](../../AGENTS.md) in the same PR whenever you add or change CSS tokens, component contracts, breakpoints, accessibility rules, or brand assets.
