# Panoptes design guide

This is the implementation and interaction companion to the [Panoptes Brand Guide](BRAND_GUIDE.md). Run `pnpm run brand` to build offline HTML editions of both handbooks in `dist/` alongside `dist/panoptes.tokens.json`. Every interactive specimen in the HTML handbook uses synthetic fixtures and the same shipped styles ([brand.css](../apps/site/src/brand.css) and [parts.css](../apps/site/src/parts.css)) as the live console. Reloading resets local examples. Always validate changed screens in the running application across desktop, tablet, phone, keyboard, forced-colors, reduced-motion, and print views.

## Design for the responder on duty.

<!-- page:purpose chapter:Principles tone:paper layout:xl -->

During an incident or release freeze, a responder needs to see what is urgent, which service or asset is exposed, how pieces connect, and who can act next. Present those answers in that order on every screen.

<!-- example:path -->

### Start with the exception

Lead with urgent items (`ACT NOW`, overdue SLAs, KEV matches, confirmed attack chains, or missing baseline receipts). Let every summary count link directly to the matching filtered queue.

### Keep the evidence nearby

Every status requires source, scope, and UTC timestamp. Display repository, workspace, and owning service beside the finding, and preserve branch and commit SHA across drill-downs.

### Close the loop

A saved write must produce a visible, confirmed result from the server. Return the operator to the same queue and filters, and ensure the saved state survives a full page reload.

## Evidence-backed interface decisions.

<!-- page:research chapter:Principles tone:night -->

Every layout, table, chart, and error pattern in Panoptes exists to pass an observable operator test inside the running console.

| Principle                    | Product implementation                                                                | Verification test in Panoptes                                                          |
| ---------------------------- | ------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| Quiet persistent frame       | Dark `--ink-1` top bar and rail framing the darkest `--ink-0` work area.              | Can an operator identify the active area instantly in the `56 px` rail?                |
| Dual-density tables          | Comfortable (`40 px`) and Compact (`32 px`) desktop rows with `48 px` touch floors.   | Do labels, status pills, and controls remain legible and tappable at compact density?  |
| Service-linked inventory     | Place owning service beside repository and workspace on every package or finding row. | Can a developer move from a vulnerable package to its owner and receipt in two clicks? |
| Filter-preserving drill-down | Opening a queue from a summary card preserves the exact filter scope.                 | Does the queue total match the summary card count under identical filters?             |
| Decision-focused panels      | Each overview card answers one operational question with a labeled count.             | Which operator decision would change if this panel were removed?                       |
| Recoverable errors           | Separate inline field validation from network, conflict, and authorization errors.    | Can an operator fix a validation error or retry a failed save without retyping?        |

## One frame for the whole console.

<!-- page:frame chapter:Layout tone:night -->

Panoptes uses one `48 px` sticky masthead, one left navigation rail grouping core operational areas, and one horizontal tab bar inside multi-screen areas. Below `768 px`, a modal navigation sheet replaces the sidebar while keeping the page title and primary action visible.

<!-- example:frame -->

### Masthead (`48 px`)

Align the top bar with the rail (`max-width: 2000 px`). Put the sentinel mark and live `Panoptes` home link at left. Group `Cmd/Ctrl+K` search, top-bar AI spend meter, table density toggle, inbox unread count, and account menu at right. Below `480 px`, move search into the menu sheet.

### Working area (`<= 1520 px`)

Cap ordinary prose and queue layouts at `1520 px` with `32 px` desktop insets, `24 px` tablet insets, and `16 px` phone insets. Align page headers, filter bars, and the first table column cleanly.

### Side navigation (`240 px` / `56 px`)

Expand to `240 px` on desktop (`>= 1024 px`), collapse to a `56 px` icon rail with accessible names and focus/hover tooltips, and lock to the `56 px` rail between `768` and `1023 px`.

## Headers, area tabs, and the Rundown.

<!-- page:titles chapter:Layout tone:paper -->

### Page header

Render the parent area as an `11 px` uppercase `.tag-type` eyebrow above a `28 px` Bricolage Grotesque `<h1>`. Place state summary chips directly beneath the title and screen actions at top right, with at most one `--signal` primary button. Keep exactly one `<h1>` per route.

### Area tabs

List sibling pages inside an area as real links on a `1 px` bottom hairline so browser Back, copy-link, and reload preserve the exact tab. Omit the tab strip for single-page areas. Allow horizontal scrolling on narrow viewports while keeping the active tab scrolled into view.

### Edge-to-edge Rundown

The **Rundown** (`/`) runs edge to edge so high-density triage rows (`ACT NOW`, `THIS WEEK`, `WATCHING`, `KEV`, `EXPLOIT`, `EXPOSED`, and inline attack-path chips) sit beside a docked `320 px` inspector drawer at `>= 1280 px` and a dismissible sheet below `1280 px`. A monospace summary strip beneath the table anchors queue totals and feed freshness.

### Active area indicator

Mark the active rail destination with `--active-fill` (`--ink-2`), a `2 px` left `--signal` bar, bold `18 px` icon, and `aria-current="page"`. Display a badge count only when backed by a real server count.

## A 4 px spatial rhythm.

<!-- page:spacing chapter:Layout tone:paper -->

Build all margins, paddings, and gaps from the `4 px` base grid (`--unit`). Place controls belonging to one decision closer together than separate functional groups.

<!-- example:spacing -->

| Element         | Token or measurement                       | Design purpose                                                         |
| --------------- | ------------------------------------------ | ---------------------------------------------------------------------- |
| Label and field | `4` to `8 px` (`--unit`, `--space-2`)      | Bind field hints and inline errors visually to their input.            |
| Sibling actions | `8 px` (`--space-2`)                       | Keep adjacent buttons distinct without wasting toolbar width.          |
| Icon and text   | `8 px` gap, `16` or `18 px` icon           | Center icons optically with text baseline and prevent shrinking.       |
| Major sections  | `16` to `24 px` (`--space-4`, `--space-6`) | Separate filter bars, tables, inspectors, and summary footers.         |
| Corner radii    | `4 px` mark, `8 px` control, `14 px` panel | Distinguish small badges, interactive controls, and containing panels. |
| Boundaries      | `1 px` hairline (`--ink-3`)                | Group flat surfaces cleanly; reserve shadows for floating layers only. |

## Start narrow. Expand the evidence.

<!-- page:responsive chapter:Layout tone:night -->

Design every screen and split-view container to survive narrow widths without horizontal page overflow (`scrollWidth <= innerWidth`). Test both full viewport breakpoints and constrained container widths.

| Viewport or input class       | Layout adaptation                                                                                                     | Required visible content                                                            |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| Phone (`320` to `639 px`)     | Single column; menu sheet replaces rail; stack or wrap header actions cleanly; `16 px` input text.                    | Asset/title, severity, status, owner, due time, primary action, and error recovery. |
| Tablet (`640` to `1023 px`)   | Collapsed `56 px` rail (`768-1023 px`) or drawer (`< 768 px`); two-column summaries only where long names fit.        | Filters, context chips, and full readable identifiers without clipping.             |
| Desktop (`1024` to `1279 px`) | Expanded `240 px` rail + dominant working area; inspector opens as sheet/overlay.                                     | Full queue columns, inline signals, and owner links.                                |
| Wide desktop (`>= 1280 px`)   | Expanded rail + full queue + docked `320 px` right inspector on Rundown and Attack paths.                             | Stepped attack-path diagram and triage controls side by side with the queue.        |
| Narrow table (`<= 970 px`)    | Reflow dense case/event rows into labeled vertical blocks preserving table header semantics.                          | Complete repository names, paths, SHAs, and UTC timestamps.                         |
| Coarse pointer (touch)        | Enforce `--action-touch: 44 px` targets and `--table-touch: 48 px` minimum row heights regardless of compact density. | Reachable controls with zero hover-only affordances.                                |

Verify `320 px`, `375 px`, `717 px`, `820 px`, `1024 px`, and `1440 px` in Playwright. Keep any unavoidable 2D scroll (such as wide code diffs or graphs) inside an explicitly labeled scrollable region.

## Keyboard shortcuts and focus management.

<!-- page:navigation chapter:Layout tone:paper -->

Every operation in Panoptes MUST be completable with a keyboard alone. Render a crisp `2 px solid var(--signal)` focus outline with `2 px` offset on dark surfaces (and high-contrast dark `--paper-fg` outline on warm paper) on `:focus-visible`.

| Interaction            | Required keyboard and focus behavior                                                                                                                                              |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Command palette        | `Cmd+K` (macOS) or `Ctrl+K` (Linux/Windows) opens the combobox palette with fuzzy route search across all 7 areas and quick actions (refresh, paper preview, `?` shortcuts help). |
| Palette navigation     | `ArrowUp` / `ArrowDown` / `Home` / `End` traverse listbox quick actions and route links; `Enter` activates; `Escape` closes and restores focus to the trigger.                    |
| Skip navigation        | The first `Tab` stop is `Skip to main content` (`Skip to contents` in handbooks). Keep portal link targets below the masthead even when it wraps.                                 |
| Tabs and option tracks | `ArrowLeft` / `ArrowRight` move across tabs; `Home` / `End` jump to ends; `Enter` or `Space` activates.                                                                           |
| In-page case sections  | **Sections** jumps focus to the selected heading with `scroll-padding-block` clear of the sticky `48 px` masthead, preserving unsent drafts.                                      |
| Route transitions      | Use real `<a href>` links for navigation; update `document.title` and move focus to the main region on client-side route change.                                                  |
| Account or role change | Discard previous account views and unsaved form state before rendering the new session.                                                                                           |

## Show one primary action.

<!-- page:buttons chapter:Controls tone:night -->

Use `parts.css` `.press[data-variant]` tokens so action hierarchy is consistent across every screen: one `primary` (`--signal` fill), supporting `secondary` (`--ink-4` outline), subtle `quiet` (transparent), and explicit `danger` (`--status-stop` outline, filled only inside a confirmation modal).

<!-- example:buttons -->

### Default

Use `8 px` radius, `12 px` horizontal padding, and a specific verb + object (`Preview report`, `Launch scan`). Keep labels stable during execution so layout does not jump.

### Busy

Set `aria-busy="true"` and `aria-disabled="true"` while keeping keyboard focus on the button. Block duplicate submissions, display concise progress text, and announce the final outcome once in a live region.

### Disabled or unauthorized

Never leave a disabled button unexplained. If a role lacks authority to perform an action, omit the action entirely and state who can perform it; if prerequisites are missing, state the missing input right beside the control.

## Validate fields in place.

<!-- page:forms chapter:Controls tone:night -->

All forms validate client-side for immediate ergonomics AND enforce authoritative Zod validation on the server. Try invalid inputs in the live specimen below (`blank`, `0`, `2.5`, and `5`).

<!-- example:forms -->

### Labels and hints

Keep a persistent `<label>` above every field -- never rely on placeholder text as a label. State accepted ranges and units (`1 to 100`, `USD / month`, `UTC`) in hint text linked via `aria-describedby`. A hint can hold a long address or path: let it break inside the word, so that it never widens the page on a phone.

### Inline errors

Mark failing inputs with `aria-invalid="true"` (`--status-stop` border), preserve every character the operator typed, bind the error message with `aria-describedby`, and move focus to the first invalid control on submit.

### Service and conflict failures

Keep input on network errors and `409` conflicts. Distinguish failed from unconfirmed writes. Reload before overwriting changes. Refresh open insight evidence and keep conflicts visible if a filter hides the row.

## Pick the control that fits.

<!-- page:choices chapter:Controls tone:paper -->

Semantic HTML controls guarantee predictable keyboard, screen-reader, and mobile-picker behavior across Chromium, Firefox, and WebKit.

| UI need                           | Component choice                                      | Accessibility contract                                                                                       |
| --------------------------------- | ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| 2 to 5 mutually exclusive filters | `.option-track` radio or toggle group                 | Expose `aria-pressed` on toggle buttons or native `<input type="radio">`.                                    |
| Switching subviews or routes      | Route-backed tabs on `1 px` hairline                  | Follow W3C APG tabs pattern; `2 px` `--signal` active underline.                                             |
| Independent boolean options       | Native `<input type="checkbox">` inside `<fieldset>`  | Provide a visible `<legend>` and full-row clickable `<label>`.                                               |
| Filter dropdowns                  | Native `<select class="desk-field">`                  | Test closed width at `320 px` (`305 px` with scrollbar) so caption, longest option, and arrow never overlap. |
| Expandable detail or raw evidence | Native `<details>` / `<summary>` or disclosure button | Toggle with `Enter` / `Space`; expose `aria-expanded` and `aria-controls`.                                   |
| Navigation to another record      | Real `<a href>`                                       | Preserve right-click, copy link, and `Cmd/Ctrl+click` new-tab behavior.                                      |

## Consequences belong in the dialog.

<!-- page:dialogs chapter:Controls tone:night -->

Use native `<dialog>` modals for high-impact decisions: revoking access, removing repositories, clearing keys, releasing model holds, closing linked cases, or authorizing offensive red-team actions.

<!-- example:dialog -->

### Open

Bind `aria-labelledby` to the specific question ("Revoke token ci-checkout?") and `aria-describedby` to the exact consequence. Place initial focus on **Cancel** for destructive actions and render the background inert (`::backdrop` at `rgb(10 10 11 / 0.75)`).

### Confirm

Order actions with **Cancel** (`secondary`) first and the named destructive verb (`danger` solid fill inside `<dialog>`) last. State explicitly whether the operation can be undone.

### Dismiss

`Escape` and **Cancel** leave all records untouched and return keyboard focus cleanly to the button that opened the dialog (even when the trigger was clicked via a nested SVG icon). When the confirmed action succeeds and removes that button, move focus to a control that stays on the page. When it fails, leave focus in the dialog.

## Keep status separate from severity.

<!-- page:status chapter:Controls tone:night -->

Status reports process outcome (`pass`, `warn`, `fail`, `not_run`). Severity reports security impact (`critical`, `high`, `medium`, `low`, `info`). A single finding can be `critical` severity and `assigned` status simultaneously; a disabled scanner check is `not_run`, never `pass`.

<!-- example:status -->

| Signal tone              | Semantic states                                                  | Never use for                                                                     |
| ------------------------ | ---------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `go` (`--status-go`)     | `Pass`, `Connected`, `Current`, `Active`, `Verified`             | Skipped, disabled, or `not_run` checks; implying an import proves runtime safety. |
| `warn` (`--status-warn`) | `Warn`, `Needs review`, `Catching up`, `Stale`, `High` severity  | Routine primary CTA buttons (use `--signal` instead).                             |
| `stop` (`--status-stop`) | `Fail`, `Blocked`, `Overdue`, `Held`, `Critical` severity        | Coloring entire table rows solid red when a pill + bar scale is clearer.          |
| `neutral` (`--ink-fg-3`) | `Not run`, `Draft`, `Off`, `Paused`, `Queued`, `Medium/Low/Info` | Hiding an actual service failure behind neutral styling.                          |

Always pair color with explicit text AND shape (5-bar `.rank-bars` indicator for severity, dot or Phosphor icon for process status). Verify every badge in grayscale.

## Empty, unavailable, stale, or not run?

<!-- page:states chapter:Feedback tone:night -->

An operator reading a dashboard must never mistake a failed API call or a disabled scanner engine for "zero findings". Every view MUST implement all six explicit data states.

<!-- example:states -->

### Loading

Preserve container geometry, mark the region `aria-busy="true"`, and keep outlines still (avoid pulsing or shimmering animations). On filter or page changes, clear stale rows from the previous query immediately.

### First use vs empty filter

First use explains what belongs in the view and gives a direct setup CTA (`Add repository`, `Import report`). An empty filtered table keeps column headers visible and offers a single **Clear filters** button that restores focus to the filter bar.

### Failed, stale, or not run

State exactly what failed or was skipped, display the last successful UTC timestamp if cached data remains visible, and provide a manual **Retry** or **Refresh** button. A backend error MUST NEVER render `0 findings`.

## A failed save keeps the work.

<!-- page:recovery chapter:Feedback tone:night -->

Panoptes avoids misleading optimistic commits on security decisions (triage, assignments, exception approvals, spend caps). Show the saved server record separately from the local draft until the server confirms the write.

<!-- example:recovery -->

### Before commit

Display the persisted value (`Current owner: Commerce`) independently from the edited input so the operator always sees what is actually stored.

### On failure or uncertain write

Keep focus near the submit button, preserve the operator's edits in memory, and clearly distinguish a definite rejection (`400`/`403`/`409`) from a lost response or timeout where the operator should reload before retrying.

### After confirmation

Replace UI state with the authoritative response record, update the revision token, and announce completion once via `role="status"`. On `409 conflict`, display the concurrent update and require a fresh confirmation.

## Match controls to caller authority.

<!-- page:access chapter:Feedback tone:paper -->

UI controls mirror server-side capability authorization (`read`, `triage`, `run`, `admin`, plus `account_only` human-session gates). Never rely on hidden buttons as security boundaries -- the API rechecks authority on every call.

<!-- example:access -->

### View-only access (`read`)

Render all permitted evidence, attack paths, reports, and audit facts cleanly, remove mutation controls the role cannot invoke, and note concisely which role can modify the setting.

### Elevated access (`triage` / `admin`)

Keep column widths and reading order identical across roles; append permitted edit controls beside the affected object and show impact before committing.

### Session expiry or revocation

Immediately discard cached sensitive views and unsaved edits upon `401`/`403` or sign-out in another tab. Focus the sign-in heading or permitted landing route cleanly.

## Motion explains state changes.

<!-- page:motion chapter:Feedback tone:night -->

Use one easing curve (`--ease: cubic-bezier(0.2, 0, 0, 1)`) and four explicit duration tokens across the entire product. Under `prefers-reduced-motion: reduce`, set all four durations to `0s` and snap state changes instantaneously.

<!-- example:motion -->

| Token     | Duration | Interaction class                                                      |
| --------- | -------- | ---------------------------------------------------------------------- |
| `--press` | `80 ms`  | Immediate input acknowledgment (toggle pill, button press).            |
| `--hover` | `140 ms` | Emphasis changes (table row hover, popover reveal, focus transitions). |
| `--move`  | `220 ms` | Geometry transitions (sidebar collapse/expand, inspector drawer open). |
| `--enter` | `340 ms` | One-time entrance on public or cover graphics only.                    |

Keep dialog and menu text at full opacity from frame one. Avoid infinite pulsing dots, bouncing spinners, or animated skeleton waves.

## Compare rows without losing context.

<!-- page:tables chapter:Data tone:night -->

Data tables anchor triage queues, findings, scans, repositories, and audit logs. Support **Comfortable** (`40 px`) and **Compact** (`32 px`) desktop row density while automatically honoring `48 px` touch spacing on phones and coarse pointers.

<!-- example:queue -->

### Filter bar alignment

Align filter selects and reset buttons along their bottom baseline with persistent labels above each field. Keep focus handling above remounting filter forms so pressing **Clear filters** never drops focus to `<body>` or triggers duplicate requests.

### Row hierarchy and selection

Put the link subject (finding title, repository, or case title) first in the link's accessible name even if a severity indicator renders visually before it. Keep keyboard focus rings visually distinct from row selection backgrounds.

### Bounded exports and cancellation

For large queue exports (`<= 10,000` matches), display loaded progress, provide a **Cancel export** control that aborts in-flight reads cleanly, never download partial files on failure, and return focus to **Export JSON** on completion.

## Show the values behind the shape.

<!-- page:charts chapter:Data tone:night -->

Charts illuminate trends without hiding underlying numbers. Every visualization uses shared geometry (`apps/site/src/screens/finding-trace.ts`), a zero baseline, labeled UTC intervals, and an expandable accessible HTML data table.

<!-- example:chart -->

### Dual-encoded series

Encode opened findings with a solid `--desk-opened` (`#ff8752`) line and circle markers, and closed findings with a dashed `--desk-closed` (`#9cbfc9`) line and square markers. Render both markers cleanly on ties and leave visible breaks for missing observations.

### Keyboard scrubbing

Bind a native `<input type="range">` with descriptive `aria-valuetext` ("Dec 12, 2026 UTC. 4 opened, 2 closed.") so keyboard, pointer, and screen-reader users inspect every day identically.

### Tabular disclosure

Pair every plot with a **View totals** disclosure button revealing the exact `<table class="demo-table">` with `<caption>` and `<th scope="row">`.

## Make every count traceable.

<!-- page:measures chapter:Data tone:paper -->

Every metric tile in Panoptes names what it counts, the UTC time window, and the exact filtered queue reached on click.

| Label               | Exact definition                                                                         | Misreading to prevent                                                          |
| ------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `ACT NOW`           | Open items with KEV, live-confirmed attack path, active secret, or overdue SLA.          | Treating non-urgent backlog as active incident response.                       |
| `Open work`         | Active findings and cases at summary query time.                                         | Lifetime cumulative events received.                                           |
| `Overdue`           | Open items whose SLA deadline is strictly in the past.                                   | Items due later today or without an SLA.                                       |
| `Assigned to me`    | Active findings and cases directly owned by the signed-in account.                       | Every item assigned to their broader service team.                             |
| `Feeds current`     | Configured providers with a successful read AND checkpoint within `15 min`.              | Disabled providers or stale feeds that had one old success.                    |
| `Control readiness` | Ratio of mapped framework controls passing automated checks vs failing or `not_run`.     | Implying external audit certification or substituting for manual controls.     |
| `ATT&CK coverage`   | Count of MITRE ATT&CK techniques covered by active detection rules with fresh telemetry. | Claiming runtime prevention when a detector only observes a subset of sources. |
| `Component matches` | Workspaces reporting a package in selected inventory receipts.                           | Proof that the package is deployed and reachable in production.                |

Format numbers with tabular monospace figures and keep totals independent of pagination page size (or state explicitly when a count reflects only the current page).

## Attack-path graph and chain inspector.

<!-- page:attack-paths chapter:Workflows tone:night -->

Attack paths connect isolated findings into a concrete exploit chain so responders prioritize the highest-leverage chokepoints. Use a clean, stepped hop-by-hop layout rather than an unreadable force-directed hairball.

<!-- example:attack-path -->

### Node taxonomy and badges

Label every node clearly by layer: `Entry` (public route, edge function, ingress), `Compute` (handler, workflow, service, K8s workload), `Privilege` (IAM role, `service_role`, secret), and `Target` (crown-jewel table, bucket, production cluster). Pair **Blast radius** and **Crown-jewel** tags beside chain score (`0.0` to `10.0`), and distinguish **LIVE: CONFIRMED** (`--status-stop` badge, corroborated by safe runtime/probe evidence) from **STATIC: INFERRED** (`--ink-fg-2` neutral badge, derived from code/config graph alone).

### Stepped inspector layout

At `>= 1280 px`, dock the `320 px` path inspector beside the Rundown, Attack paths, or Purple-team coverage matrix, rendering hops vertically with `1 px` directional connectors, rule/file links, and linked MITRE ATT&CK techniques or STRIDE threats. Below `1280 px`, open the same stepped inspector inside a focus-trapped sheet.

### Keyboard and triage flow

Allow full keyboard traversal from chain row to hop list, evidence notes, linked findings, and the signed-in `triage` decision form (`Investigating`, `Mitigated`, `Accepted`, `False positive`). Never auto-dismiss a chain without recording actor, UTC time, and reason.

## AI brief, ZDR routing, and spend-meter UX.

<!-- page:ai-ux chapter:Workflows tone:paper -->

Panoptes is deterministic-first: every core workflow works with AI turned off. When an administrator enables an optional LLM provider, the UI surfaces cost, privacy posture, and human review boundaries at all times.

<!-- example:ai-meter -->

### Top-bar spend meter

Display compact tabular spend (`$14.80 / $100`) in the masthead linking directly to **Settings -> Models & budget** (`/models`). Show both UTC day spend and UTC month spend with a linear progress bar (`--status-go` below `80%`, `--status-warn` at `80-99%`, `--status-stop` at `100%` or when a profile is held). Hide or show `AI: Off` cleanly when disabled.

### Draft vs human decision framing

Label every AI investigation summary and plain-language search plan explicitly as **Draft** with model ID, router mode (**Pinned ZDR** vs **Auto**), token/cost metadata, and bounded citation indices (`1..N`). Frame model output inside an untrusted-content container distinct from verified audit logs and human analyst decisions.

### Vault, holds, and graceful fallback

In **Settings -> Models & budget**, show key source (`Mounted secret file`, `Configured via UI: sk-or-v1-...demo`, `Key from the OIDC broker`, `No key reported yet` or `Not configured`), never echo plaintext keys, display profile-hold warnings (`unexpected_model` or `cost_over_bound`) with administrator-only release confirmation, and ensure plain-language search degrades to keyword search with a calm banner whenever AI is off, held, or over cap.

## Trace packages across workspaces.

<!-- page:packages chapter:Workflows tone:night -->

When a vulnerable dependency or runtime cycle surfaces, trace from the component name to every affected workspace, repository, branch, commit SHA, and owning service before filing or assigning work.

<!-- example:component -->

### Receipt provenance

Read repository, branch, full commit SHA, workspace path, and intake channel (`scanner` vs CI upload) directly from the receipt. Display a version only when present in the submitted inventory.

### Service ownership

Resolve folders through the service catalog while keeping unmapped workspaces visibly marked **Unassigned** so ownership gaps are never hidden.

### Focus continuity

Selecting a workspace moves focus to its detail heading and restores focus to the originating map row on return. Keep repository prefixes visible whenever two repositories share identical folder names (such as `apps/web`).

## Review exact builds and cases.

<!-- page:cases chapter:Workflows tone:night -->

Release checks and incident cases share one strict discipline: keep immutable receipts, automated suggestions, and signed human decisions visually and structurally distinct.

<!-- example:case -->

### Release comparison rules

Always show candidate commit SHA, pinned baseline SHA, policy revision, required report channels, and exact status (`Pass`, `Block`, `Incomplete`). If a previewed file changes before apply, invalidate the preview immediately. A passing policy check never triggers automatic deployment.

### Case timeline clarity

Separate event occurrence time from ingestion time in UTC. Keep linked alerts, affected identities, redacted evidence, AI drafts, and analyst decisions clearly labeled in chronological order. Reopening a closed case never silently reopens previously closed alerts without explicit confirmation.

### Pentest intake, SLAs, and proof-of-fix retests

Display imported pentest and audit findings (SARIF, Burp/ZAP/Nuclei JSON, CSV, Markdown) with engagement source, remediation SLA countdown, and explicit retest state (`Pending fix`, `Retest requested`, `Verified fixed`, `Reopened`). Never mark a finding verified without linking the fresh passive/static check receipt or signed human retest record.

### Operator consent and limits

Keep provider pairing, API key encryption, model enablement, and daily/monthly spend caps behind explicit signed-in administrator actions with revision concurrency checks (`409 conflict` protection).

## Review authorized red-team work.

<!-- page:redteam-workspace chapter:Workflows tone:paper -->

Keep **Pentests -> Red team** inside the existing screen and shared design system. Show the linked engagement, exact scope, principal authorization state, source, and execution consent. Treat source, evidence, and agent prose as untrusted. Keep secret inputs marked `.ph-no-capture`, showing only **Configured** status and fingerprints after saving, never authorization fragments.

### Evidence and human review

Show check execution outcome and human review separately. Keep `todo`, `queued`, `running`, `blocked`, `failed`, `not_run`, and `pass` distinct with existing tokens and text labels. Retain unsaved row decisions across reloads and disable writes during a save. Preserve draft findings, confirmed findings, and recheck history as separate facts in both the console and report.

### Draft actions

Display the complete model proposal before acceptance. **Review and queue action** opens a prefilled confirmation dialog with a fresh unchecked acknowledgement. Acceptance or opening the dialog never queues execution. State the exact request or build command, scope, and one-attempt behavior; preserve drafts after failed saves. Label `brute_force` as **Credential variations** and its bound as **Total attempts (1-100)**. Beside acknowledgement, explain selection-order rotation, the original first authorization value, later whole-value `:1`/`:2` suffixes in both the header and `{{authorization}}` body placeholder, and the absence of password-list or dictionary search.

### Consent and complete ledgers

Hide administrator-only controls from members and explain the role. **Revoke execution consent** blocks future dispatches; an in-flight request or build may finish. Recon drafts remain available. Each large ledger has independent **Previous page** and **Next page** controls. A partial page is never the complete record. See [the red-team workflow](redteam.md).

## Verify without a mouse.

<!-- page:accessibility chapter:Assurance tone:night -->

Every changed screen MUST pass automated `@axe-core/playwright` checks AND manual keyboard, zoom, high-contrast, and narrow-viewport inspection before merge. References include [W3C focus appearance](https://www.w3.org/WAI/WCAG22/Understanding/focus-appearance.html), [target size](https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum.html), and [status messages](https://www.w3.org/WAI/WCAG22/Understanding/status-messages.html).

| Gate                | Mandatory pass condition                                                                                                                       |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Keyboard flow       | Reach every control, open `Cmd/Ctrl+K`, navigate tabs/filters/tables, open and dismiss `<dialog>`, and complete a form without a pointer.      |
| Focus visibility    | `2 px solid var(--signal)` with `2 px` offset stays unclipped inside scroll containers and clear of sticky headers.                            |
| Semantics and names | Every interactive element has a clear accessible name matching visible text; inputs link labels, hints, and errors via `aria-describedby`.     |
| Color and contrast  | Normal text `>= 4.5:1`, UI cues `>= 3.0:1`; every status, severity, and chart series remains legible in grayscale and `forced-colors: active`. |
| Touch targets       | Minimum `44 px` tappable area on coarse pointers and phones with non-overlapping spacing.                                                      |
| Live announcements  | Status changes announce once via `role="status"` or `role="alert"` without stealing focus or disrupting typing/scrolling.                      |

## From design token to verified screen.

<!-- page:review chapter:Assurance tone:paper -->

Treat design, code, brand verification, and agent documentation as one indivisible PR deliverable. Review the running screen with synthetic data after your final edit.

| Deliverable                | Required evidence before PR handoff                                                                                                                                                                                                              |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Brand alignment            | Verified against [BRAND_GUIDE.md](BRAND_GUIDE.md) and [ui-and-brand-engineering.md](agents/ui-and-brand-engineering.md) (naming, tone, tokens, zero FUD, honest `not_run`).                                                                      |
| Shared tokens              | Reuses [brand.css](../apps/site/src/brand.css), [parts.css](../apps/site/src/parts.css), and Phosphor icons; `pnpm run brand` regenerates `dist/brand.html`, `dist/design.html`, and `dist/panoptes.tokens.json`.                                |
| State coverage             | Exercised loading, populated, first use, empty filter, stale, error, retry, conflict, and read-only role states.                                                                                                                                 |
| Responsive and print proof | Verified zero horizontal overflow at `320` to `1440 px`, comfortable/compact density, reduced motion, warm-paper `@media print` summaries (`/pqc`, `/cloud-posture`, `/threat-model`, `/pentests`, `/controls`), and safe Markdown summary copy. |
| Automated checks           | Passed `pnpm check`, `pnpm build`, `pnpm run docs:check`, and affected `pnpm e2e` + axe-core specs with synthetic fixtures.                                                                                                                      |
| Doc sync                   | Updated [BRAND_GUIDE.md](BRAND_GUIDE.md), [DESIGN_GUIDE.md](DESIGN_GUIDE.md), [ui-and-brand-engineering.md](agents/ui-and-brand-engineering.md), and [AGENTS.md](../AGENTS.md) in the same PR if any pattern changed.                            |
