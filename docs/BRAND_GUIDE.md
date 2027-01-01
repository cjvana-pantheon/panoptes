# Panoptes brand guide

Use this guide to name, position, illustrate, and write for **Panoptes** (`github.com/eventools-io/panoptes`). For interactive layouts, controls, and accessibility implementation, read the [design guide](DESIGN_GUIDE.md). Run `pnpm run brand` after installing dependencies to build both offline HTML handbooks and the design token export in `dist/`. Every contributor and coding agent MUST follow this guide on every UI, copy, icon, badge, screenshot, and documentation change. All sample organizations, repositories, people, counts, and timestamps in this guide are synthetic.

## One watchman across every layer.

<!-- page:purpose chapter:Positioning tone:paper layout:xl -->

Panoptes takes its name from **Argus Panoptes**, the all-seeing hundred-eyed watchman of Greek mythology. In modern engineering organizations, security evidence is scattered across static analyzers, secret scanners, SBOMs, container registries, cloud accounts, database catalogs, and incident queues. Panoptes watches every layer continuously from your own infrastructure and brings the facts to the team that owns the fix.

<!-- example:path -->

### Who it serves

Developers, security engineers, release owners, incident responders, and platform administrators who want open-source, self-hosted visibility without surrendering source code or operational telemetry to a closed vendor.

### What it does

Runs a deterministic, multi-engine scanning and posture pipeline across code, secrets, SBOMs, cloud/instance/Kubernetes posture (CSPM/CWPP/KSPM), and PQC readiness; maps findings to services, compliance controls (SOC 2, ISO 27001, NIST CSF 2.0, CIS, OWASP ASVS, OWASP LLM Top 10, CNSA 2.0), attack paths, and pentest retest workflows; and offers optional budgeted AI drafts that humans review and decide.

### Where it stops

Panoptes is defensive by default, authorized, and non-destructive outside the explicitly acknowledged red-team `offensive` mode. That mode requires scoped, admin-only, one-attempt actions and human review; it does not make other scans or agents offensive. A scan, control check, or report describes a specific revision at a specific time. A check that did not run is never a pass, and a draft never replaces a human decision. State the evidence, the timestamp, and the gaps.

## Lead with the operator decision.

<!-- page:audience chapter:Positioning tone:night -->

Different people inspect the same security record for different reasons. Choose one audience and one concrete decision before writing a headline, label, or documentation section.

| Reader                 | The question to answer            | Evidence to put first                                                                        |
| ---------------------- | --------------------------------- | -------------------------------------------------------------------------------------------- |
| App developer          | "Is this in my service?"          | Repository, workspace folder, affected version or line, owner, and finding link.             |
| Release owner          | "Which build passed policy?"      | Full commit SHA, pinned baseline, required receipts, and exact policy outcome.               |
| Incident responder     | "What is live and who acts next?" | Case owner, linked alerts, exploit or exposure signals, due time, and last verified step.    |
| Security engineer      | "Can an attacker chain these?"    | Entry point, intermediate hops, credential boundary, target asset, and live vs static proof. |
| Platform administrator | "What leaves this host?"          | Enabled engines or providers, exact scopes, spend cap, redaction policy, and off switch.     |
| Autonomous agent       | "What is permitted and verified?" | Allowed capability scope, read vs write boundary, untrusted data framing, and readback ID.   |

Use the exact nouns visible in the product. When no owner is assigned, write "Unassigned" and keep the assignment control nearby.

## A description for each space.

<!-- page:positioning chapter:Positioning tone:paper -->

Keep every claim small enough to verify in the running software. Lead with concrete security work rather than abstract marketing slogans.

| Placement              | Canonical copy                                                                                                                                                                                |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Product name           | Panoptes                                                                                                                                                                                      |
| Tagline                | All-seeing security operations, self-hosted on your terms.                                                                                                                                    |
| Short description      | Open-source, self-hosted security operations platform.                                                                                                                                        |
| Repository description | Self-hosted open-source security operations platform: multi-engine code, secret, SBOM, IaC, cloud posture, PQC, attack-path, and AI-assisted investigation desk.                              |
| Search snippet         | Scan repositories, containers, and cloud posture on your own infrastructure, trace multi-hop attack paths, and review release evidence with human-in-the-loop AI drafts.                      |
| Public headline        | Every scanner reports. Few tell you what connects.                                                                                                                                            |
| Supporting sentence    | Panoptes runs 9 upstream external binaries plus native deterministic security engines on your own host, links findings to services and attack paths, and keeps every decision in human hands. |
| Primary action         | Preview a report                                                                                                                                                                              |

### What Panoptes is

A transparent, MIT-licensed, defensive-by-default self-hosted security operations console and scanner suite built on PostgreSQL, deterministic rulepacks, pinned open-source engines, cloud/Kubernetes posture checks, compliance control mapping, purple-team detection validation, pentest retest tracking, and auditable human approvals. Its explicitly authorized red-team mode adds scoped offensive actions without removing human review.

### What Panoptes is not

Not a general offensive exploitation harness or autonomous pentest attack framework, not a black-box SaaS threat score, not an autonomous remediation bot that pushes unreviewed code, and not a substitute for release engineering or incident command. The red team's narrow, acknowledged action lanes are not autonomous exploitation.

### Context adaptation

On setup, sign-in, and operational pages, replace marketing headlines with the exact task name, such as "Sign in to Panoptes" or "Configure scanner engines".

## Keep the claim close to the proof.

<!-- page:claims chapter:Positioning tone:night -->

Words carry real operational risk in an incident case, a release gate, or a security README. Whenever coverage is partial or an engine is disabled, put that limit in the same sentence as the summary.

| Claim to avoid               | Publishable Panoptes wording                                                                                         | What to verify                                                           |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| "100% secure and covered."   | "4 watched branches completed inventory and code scans."                                                             | Count distinct branches and state the UTC timestamp.                     |
| "100% compliant with SOC 2." | "24 of 26 mapped SOC 2 controls passed automated evidence checks; 2 require manual review."                          | Cite framework version, automated vs manual controls, and UTC timestamp. |
| "Safe to deploy."            | "Commit 8ba036c passed policy version 3 with 0 blocking findings."                                                   | Confirm full SHA, policy version, and required receipts.                 |
| "No vulnerabilities found."  | "0 findings in this completed scan. 2 engines were off."                                                             | Distinguish clean scan results from disabled or failed engines.          |
| "AI resolved the incident."  | "Investigation draft ready for review. Verdict: needs more data."                                                    | Only a signed-in person closes a case or accepts a conclusion.           |
| "Zero data ever leaves."     | "All engines and models start off. Enabling an external model provider sends redacted case evidence under your cap." | Enumerate every enabled outbound connection honestly.                    |

Never use fear, uncertainty, and doubt (FUD), superlatives ("unhackable", "military-grade", "next-gen"), unverified certifications, or competitor attacks. Link every consequential statement to its receipt, policy, or boundary document.

## Panoptes in prose, panoptes in code.

<!-- page:identity chapter:Identity tone:night -->

Write **Panoptes** with an initial capital P in prose, headings, UI labels, titles, and documentation. Use lowercase `panoptes` in CLI invocations, package scopes (`@panoptes/*`), repository slugs (`github.com/eventools-io/panoptes`), container images (`ghcr.io/eventools-io/panoptes`), database roles (`panoptes_app`, `panoptes_worker`, `panoptes_scanner`), rule prefixes (`panoptes:<rule>`), and environment variables (`PANOPTES_*`).

<!-- example:identity -->

### Outside the console

Use the horizontal wordmark ([panoptes-wordmark.svg](../brand/panoptes-wordmark.svg) on dark surfaces, [panoptes-wordmark-light.svg](../brand/panoptes-wordmark-light.svg) on light surfaces) on READMEs, documentation covers, sign-in pages, and social previews. Keep the product name legible in surrounding text or alt text.

### Inside the console

Display the compact sentinel mark ([panoptes-mark.svg](../brand/panoptes-mark.svg)) beside live typographic `Panoptes` in the 48 px masthead. One home link wraps both elements and reads as "Panoptes" to assistive technology.

### Abbreviations and references

Do not abbreviate Panoptes to "PAN", "PNS", or "P-Desk" in user-facing copy. After first mention on a page, "the console", "the scanner", or "the platform" is clear and natural.

## The Panoptes sentinel emblem.

<!-- page:mark chapter:Identity tone:paper layout:showcase -->

The Panoptes sentinel emblem ([panoptes-mark.svg](../brand/panoptes-mark.svg)) pairs an architectural chamfered-octagon watch frame with a precision almond eye, concentric iris ring, zenith/nadir reticle ticks, and a solid watchful signal pupil (`#ff6b35`). Every vertex sits on a symmetric `64 x 64` integer grid centered at `(32, 32)` with crisp `3 px` primary strokes so the mark holds together from a `16 px` browser favicon to a `240 px` hero plate.

<!-- example:mark -->

### Geometry specification

Outer chamfered octagon spans `(19,5)` to `(59,45)` (`54 px` across) with `3 px` miter stroke; vertical watch ticks span `y=5..12` and `y=52..59` at `x=32`; eye aperture curves from `(12,32)` to `(52,32)` via symmetric cubic Beziers; iris ring sits at `r=9.5`; watchful signal pupil fills `r=4.5`.

### Surface variants

On dark ink (`#0a0a0b`, `#111113`), render strokes in `#f5f4f0` and the pupil in `#ff6b35`. On warm paper (`#f5f4f0`, `#eceae3`), invert strokes to `#0a0a0b` while keeping the pupil `#ff6b35` (or `#0a0a0b` in single-color print).

### Monochrome usage

For single-ink print, engraved badges, or `forced-colors: active` high-contrast mode, set all strokes and the pupil fill to `currentColor` (`#0a0a0b` on light, `#f5f4f0` on dark) with zero opacity loss.

## Clearspace, scale, and integrity.

<!-- page:logo chapter:Identity tone:night layout:showcase -->

Protect the sentinel mark and wordmark from crowding. For the standalone mark (`64 x 64`, ratio `1:1`), let **x** equal `25%` of mark width (`16 px` at native size) and keep at least `1x` clear on every side. For the horizontal wordmark (`280 x 64`, ratio `4.375:1`), let **x** equal the lowercase x-height (`23 px` at native size, roughly `36%` of height) and maintain `1x` clearspace around the bounding box.

<!-- example:logo -->

### Minimum sizes

Standalone mark: `16 px` minimum for browser favicons, `20 px` inside navigation bars, `32 px` for standalone badges. Horizontal wordmark: `160 px` wide on desktop sign-in (`>= 1000 px`), `144 px` on tablets (`681-999 px`), and `128 px` minimum on phones (`<= 680 px`).

### Do

Place the vector unmodified on flat `--ink-0`, `--ink-1`, `--paper-0`, or `--paper-1` surfaces. Preserve exact native aspect ratios (`1:1` mark, `4.375:1` wordmark) and round pixel dimensions up to whole integers.

### Do not

Never stretch, rotate, skew, outline the wordmark, swap the pupil to unapproved neon hues, apply drop shadows or glow filters, place the mark over busy photography, or crop the chamfered frame.

## Set the console wordmark as type.

<!-- page:lockup chapter:Identity tone:paper layout:showcase -->

Inside the authenticated web console, combine a `20 px` sentinel mark with live text so the header stays razor-sharp at every zoom level, responds to forced colors, and never duplicates the favicon.

<!-- example:lockup -->

| Element               | Desktop (`> 640 px`)                                                      | Narrow screens (`<= 640 px`)                                    |
| --------------------- | ------------------------------------------------------------------------- | --------------------------------------------------------------- |
| Mark                  | `20 x 20 px` sentinel SVG, `aria-hidden="true"`                           | `18 x 18 px` sentinel SVG                                       |
| Wordmark (`Panoptes`) | `Inter 600`, `16 px`, tracking `-0.025em`, color `--ink-fg`               | `14 px` at `<= 640 px`                                          |
| Optional context tag  | `1 px` divider (`--ink-4`) + `JetBrains Mono 500`, `12 px` (`--ink-fg-2`) | Hide secondary divider below `384 px` to protect action targets |
| Accessible name       | Single `<a href="/">` with accessible name `Panoptes`                     | Identical accessible name at every viewport width               |
| Browser `<title>`     | `Page name \| Panoptes` (e.g., `Attack paths \| Panoptes`)                | Keep identical format for bookmarks and browser history         |

## Pick an icon by its job.

<!-- page:icons chapter:Identity tone:night -->

Use **Phosphor Icons** (MIT license) consistently across the console. Never mix icon libraries or rely on an icon alone to explain a security state. The visible word or accessible label carries the meaning.

<!-- example:icons -->

| Use                   | Size and weight                                           | Rule                                                                                               |
| --------------------- | --------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| Primary navigation    | `18 px`, regular (`400`) or bold (`700`)                  | Use bold for the active area alongside the `2 px` `--signal` edge and `aria-current="page"`.       |
| Inline button actions | `16 px`, regular                                          | Place before the verb with an `8 px` gap and `flex-shrink: 0`.                                     |
| Icon-only controls    | `16` to `20 px` inside a `32 px` (`44 px` touch) hit area | Always set an explicit accessible label (`aria-label`) and reveal tooltip text on focus and hover. |
| Status and telemetry  | `6 px` dot or `16 px` semantic icon                       | Always pair with the explicit status word (`Pass`, `Warn`, `Fail`, `Not run`).                     |

## Three typefaces, three jobs.

<!-- page:type chapter:Typography tone:paper -->

Every typeface in Panoptes serves one structural role. All three variable fonts ship locally as self-hosted WOFF2 assets with their license notices, avoiding third-party font CDNs and external network leaks.

<!-- example:type -->

### Editorial display: Bricolage Grotesque Variable

Sets public hero statements, screen `<h1>` page titles, and empty-state headings with tight `-0.035em` tracking. Use sparingly: one page title per screen.

### Interface and prose: Inter Variable

Sets navigation, forms, tables, buttons, prose explanations, and documentation body copy with clean legibility at `13` to `18 px` (`font-display: optional` in the app, `swap` in offline handbooks).

### Technical data: JetBrains Mono Variable

Sets commit SHAs, file paths, rule IDs (`panoptes:sql-rls`), CVE/OSV identifiers, IP ranges, UTC timestamps, spend figures, and uppercase section tags. Always enable `font-variant-numeric: tabular-nums` and disable ligatures (`font-variant-ligatures: none`).

## Set type at reading size.

<!-- page:scale chapter:Typography tone:night -->

Use these exact sizes from `apps/site/src/brand.css` at default `100%` browser zoom. Never shrink a commit SHA, package path, or CVE ID below `12 px` to force it onto one line; wrap cleanly with `overflow-wrap: anywhere` or truncate with a full copyable value.

| Role                               | Typeface and weight     | Size / line-height        | Application and rules                                                                        |
| ---------------------------------- | ----------------------- | ------------------------- | -------------------------------------------------------------------------------------------- |
| Public hero                        | Bricolage Grotesque 700 | `52` to `132 px` / `1.02` | Single concise statement, tracking `-0.035em`.                                               |
| Section display                    | Bricolage Grotesque 700 | `36` to `88 px` / `1.02`  | Balance lines; apply `--signal` highlight to at most one closing word or line.               |
| Page title (`--type-title`)        | Bricolage Grotesque 700 | `28 px` / `1.02`          | One `<h1>` per console screen, tracking `-0.035em`.                                          |
| Section heading (`--type-section`) | Inter 565               | `16 px` / `1.35`          | Panel headers, cards, and modal dialogs.                                                     |
| Body copy (`--type-body`)          | Inter 400               | `14 px` / `1.5`           | Descriptions, case notes, and help text (`16` to `18 px` on public pages).                   |
| Control and table (`--type-label`) | Inter 500               | `13 px` / `1.45`          | Buttons, form labels, and table cells (`16 px` input text on mobile to prevent auto-zoom).   |
| Technical data (`.data-type`)      | JetBrains Mono 500      | `13` to `15 px` / `1.4`   | Tabular numerals, no ligatures, unit kept with value (`$14.80`, `15 min`, `8ba036c`).        |
| Micro tag (`.tag-type`)            | JetBrains Mono 500      | `11 px` / `1.5`           | Table column headers and section eyebrow tags; uppercase with `0.08em` tracking in CSS only. |

## Dark ink canvas, watchful signal accent.

<!-- page:colour chapter:Color tone:night -->

The Panoptes operations console stays dark in both OS color preferences so responders reading long queues, diff fragments, and logs suffer minimal glare. Warm editorial paper (`--paper-0`) is reserved for printed reports, executive exports, and alternating handbook chapters. Honor `forced-colors: active` everywhere.

<!-- example:palette -->

### One primary action

Reserve `--signal` (`#ff6b35`) fill with `--ink-0` (`#0a0a0b`) dark text for the single primary action on a screen. On paper surfaces, use `--signal` only as a fill with dark ink text, an underline, or a border -- never as body text.

### One active direction

A `2 px` `--signal` left edge marks the active navigation area. Outline keyboard focus separately with `2 px solid var(--signal)` and `2 px` offset (or dark `--paper-fg` outer focus on paper).

### Quiet hierarchy

Separate flat dark surfaces with `1 px` hairlines (`--ink-3`), not heavy drop shadows. Reserve `--float-shadow` exclusively for floating modals, menus, and popovers.

## Exact color tokens and surfaces.

<!-- page:tokens chapter:Color tone:paper -->

Define and consume colors exclusively through CSS custom properties in [apps/site/src/brand.css](../apps/site/src/brand.css). Never hardcode raw hex values in components or feature stylesheets.

| Role                 | CSS token                         | Hex                   | RGB                              | Intended surface or text job                                       |
| -------------------- | --------------------------------- | --------------------- | -------------------------------- | ------------------------------------------------------------------ |
| Dark canvas          | `--ink-0` / `--desk-canvas`       | `#0a0a0b`             | `10, 10, 11`                     | Primary authenticated work area canvas.                            |
| Panel and rail       | `--ink-1` / `--desk-panel`        | `#111113`             | `17, 17, 19`                     | Masthead, side rail, cards, tables, charts, dialogs.               |
| Hover and sunken     | `--ink-2` / `--desk-hover`        | `#1a1a1d`             | `26, 26, 29`                     | Clickable row hover, active nav fill, form inputs.                 |
| Hairline rule        | `--ink-3` / `--desk-line`         | `#2a2a2e`             | `42, 42, 46`                     | Structural `1 px` dividers and card borders.                       |
| Strong control edge  | `--ink-4`                         | `#3d3d43`             | `61, 61, 67`                     | Editable field edges, secondary button outlines.                   |
| Primary ink text     | `--ink-fg`                        | `#f5f4f0`             | `245, 244, 240`                  | Headings, primary labels, active icons on dark surfaces.           |
| Secondary ink text   | `--ink-fg-2` / `--desk-body`      | `#a7a6a1`             | `167, 166, 161`                  | Supporting prose, table metadata, medium/low labels.               |
| Muted ink label      | `--ink-fg-3` / `--desk-label`     | `#8b8a85`             | `139, 138, 133`                  | Field hints, timestamps, eyebrow tags, info labels.                |
| Warm paper base      | `--paper-0`                       | `#f5f4f0`             | `245, 244, 240`                  | Print reports, PDF exports, light handbook pages.                  |
| Paper inset          | `--paper-1`                       | `#eceae3`             | `236, 234, 227`                  | Report callout boxes and light tables.                             |
| Paper rule           | `--paper-2`                       | `#dcdad1`             | `220, 218, 209`                  | Hairlines and borders on paper surfaces.                           |
| Paper primary text   | `--paper-fg`                      | `#0a0a0b`             | `10, 10, 11`                     | Primary text and headings on paper.                                |
| Paper secondary text | `--paper-fg-2`                    | `#4a4944`             | `74, 73, 68`                     | Supporting prose on paper.                                         |
| Paper muted text     | `--paper-fg-3`                    | `#6c6a64`             | `108, 106, 100`                  | Secondary metadata on paper.                                       |
| Watchful signal      | `--signal` / `--signal-hover`     | `#ff6b35` / `#ff7b4a` | `255, 107, 53` / `255, 123, 74`  | Primary action fill, active rail marker, focus ring, emblem pupil. |
| Activity series      | `--desk-opened` / `--desk-closed` | `#ff8752` / `#9cbfc9` | `255, 135, 82` / `156, 191, 201` | Solid line + circles (opened) vs dashed line + squares (closed).   |

## Severity scale and status pills.

<!-- page:severity chapter:Color tone:night -->

Severity measures reported security impact. Status measures what happened to a scan, check, feed, or workflow step. Never merge the two scales, never communicate either by color alone, and never style `not_run` as `pass`.

| Category    | Level or state | CSS token       | Hex       | Visual cue and meaning                                                             |
| ----------- | -------------- | --------------- | --------- | ---------------------------------------------------------------------------------- |
| Severity    | `critical`     | `--status-stop` | `#ff4d5e` | 5 of 5 bars filled; immediate action required (KEV, live secret, confirmed chain). |
| Severity    | `high`         | `--status-warn` | `#ffd166` | 4 of 5 bars filled; high-impact issue scheduled for this week.                     |
| Severity    | `medium`       | `--desk-medium` | `#a7a6a1` | 3 of 5 bars filled; neutral ink so red and amber stay high-signal.                 |
| Severity    | `low`          | `--desk-low`    | `#a7a6a1` | 2 of 5 bars filled; low-impact hygiene or hardening issue.                         |
| Severity    | `info`         | `--desk-info`   | `#8b8a85` | 1 of 5 bars filled; informational inventory (such as PQC crypto-agility baseline). |
| Status pill | `pass`         | `--status-go`   | `#74e0b5` | Check executed to completion and met policy (`Connected`, `Current`, `Passed`).    |
| Status pill | `warn`         | `--status-warn` | `#ffd166` | Attention needed (`Needs review`, `Catching up`, `Approaching cap`, `Stale`).      |
| Status pill | `fail`         | `--status-stop` | `#ff4d5e` | Check executed and failed, overdue SLA, or error (`Failed`, `Blocked`, `Held`).    |
| Status pill | `not_run`      | `--ink-fg-3`    | `#8b8a85` | Neutral outline pill; engine disabled, missing scope, or skipped -- never green.   |

## Every color pair is verified.

<!-- page:contrast chapter:Color tone:paper -->

All text and interactive cues MUST meet WCAG 2.2 Level AA minimums: at least `4.5 : 1` for normal text, `3.0 : 1` for large text and non-text UI boundaries, and `7.0 : 1` AAA where practical. See [W3C text contrast](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html) and [non-text contrast](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html). The table below lists exact ratios verified against [apps/site/src/brand.css](../apps/site/src/brand.css).

<!-- example:contrast -->

| Foreground / Background | Token pair                   | Exact ratio | WCAG 2.2 rating and usage rule                                                         |
| ----------------------- | ---------------------------- | ----------- | -------------------------------------------------------------------------------------- |
| `#f5f4f0` on `#0a0a0b`  | `--ink-fg` / `--ink-0`       | `17.98 : 1` | AAA -- primary text on dark canvas.                                                    |
| `#f5f4f0` on `#111113`  | `--ink-fg` / `--ink-1`       | `17.14 : 1` | AAA -- primary text on dark panels and rail.                                           |
| `#a7a6a1` on `#111113`  | `--ink-fg-2` / `--ink-1`     | `7.73 : 1`  | AAA -- supporting prose on dark panels.                                                |
| `#8b8a85` on `#111113`  | `--ink-fg-3` / `--ink-1`     | `5.45 : 1`  | AA -- hints, tags, and `not_run` labels on dark panels.                                |
| `#0a0a0b` on `#ff6b35`  | `--ink-0` / `--signal`       | `6.98 : 1`  | AA+ (near AAA) -- primary button text on signal fill.                                  |
| `#74e0b5` on `#111113`  | `--status-go` / `--ink-1`    | `11.74 : 1` | AAA -- pass/connected status text on dark panels.                                      |
| `#ffd166` on `#111113`  | `--status-warn` / `--ink-1`  | `13.08 : 1` | AAA -- warn/high text on dark panels.                                                  |
| `#ff4d5e` on `#111113`  | `--status-stop` / `--ink-1`  | `5.82 : 1`  | AA -- fail/critical text on dark panels (`6.10 : 1` inverted on `--status-stop` fill). |
| `#0a0a0b` on `#f5f4f0`  | `--paper-fg` / `--paper-0`   | `17.98 : 1` | AAA -- primary print and handbook text.                                                |
| `#4a4944` on `#f5f4f0`  | `--paper-fg-2` / `--paper-0` | `8.20 : 1`  | AAA -- supporting print and handbook copy.                                             |
| `#6c6a64` on `#f5f4f0`  | `--paper-fg-3` / `--paper-0` | `4.91 : 1`  | AA -- muted metadata on warm paper.                                                    |
| `#ff6b35` on `#f5f4f0`  | `--signal` / `--paper-0`     | `2.58 : 1`  | Fails text contrast -- decoration, underline, or dark-ink button fill only on paper.   |

## Previews, diagrams, and alt text.

<!-- page:social chapter:Imagery tone:night layout:showcase -->

Repository social cards, architecture diagrams, and attack-path plates use the same dark ink ground, crisp `1 px` hairlines, and watchful signal accent as the console.

<!-- example:social -->

### Social preview specification

Export GitHub repository previews at `1280 x 640 px` PNG under `1 MB`. Keep the Panoptes wordmark and headline inside a `64 px` safe inset and verify readability at `50%` scale. See [GitHub preview guidance](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/customizing-your-repositorys-social-media-preview).

### Technical diagrams

Prefer clean SVG diagrams over raster screenshots for architecture and attack-path flows. Label every node with its exact domain noun (`Entry`, `Compute`, `Role`, `Data`) and avoid decorative gradients.

### Text alternatives

Provide concise `alt` text for informative imagery and explain critical relationships in adjacent prose. Use `alt=""` or `aria-hidden="true"` for decorative marks inside already-labeled links or buttons.

## Screenshots, demos, and redaction.

<!-- page:screenshots chapter:Imagery tone:paper -->

Public screenshots, demo videos, test fixtures, and documentation examples MUST NEVER expose real customer data, live tokens, production hostnames, private IP addresses, personal emails, or internal infrastructure identifiers.

| Rule                      | Approved Panoptes standard                                                                                                        | Strictly prohibited                                                                    |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| Fictional organizations   | `Northwind Ledger`, `Acme Cloud`, `Lantern Commerce`                                                                              | Any real company, maintainer org, or private production domain.                        |
| Fictional repos and hosts | `demo/api-service`, `demo/web-app`, `demo/desktop-app`, `*.example.com`, `*.example.test`                                         | Any real production domain, staging host, or internal VPS alias.                       |
| Fictional identities      | `Security Lead <security@example.com>`, `Alex Rivera <alex@example.test>`                                                         | Real team emails, personal GitHub handles, or real account UUIDs.                      |
| Synthetic IPs and secrets | RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and clearly synthetic markers (`sk-or-v1-...demo`)                 | Live or rotated keys, real hashes, bearer tokens, or private IPs from production logs. |
| Privacy capture hygiene   | Apply `.ph-no-capture` on any sensitive pane, secret form, evidence drawer, or operator detail when optional analytics is enabled | Allowing session replay or capture tools to record evidence text or secret inputs.     |

Offensive red-team forms use the same tokens, labels, shared controls, and privacy-capture rules as every other form. Do not add a new color, icon, or warning treatment for offensive actions; make the acknowledgement and consequences visible in the existing dialog. Name the controlled authorization-suffix action **Credential variations**, keeping its total attempt bound and exact transformation visible before acknowledgement.

Capture release screenshots from an isolated disposable database seeded solely with synthetic fixtures at `2x` Retina (`1440 px` desktop, plus `375 px` mobile when documenting responsive views) with zero loading spinners, zero error banners, and zero clipped text.

## Calm, factual, evidence-first voice.

<!-- page:voice chapter:Voice tone:night -->

Panoptes speaks like a seasoned principal security engineer at 03:00 UTC: calm, direct, concise, and on the operator's side. Never exaggerate risk, never joke during an incident, and never blame the operator.

| Level | Where                                                      | Voice standard                                                              | Example                                                                                                |
| ----- | ---------------------------------------------------------- | --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| 4     | Public hero or release announcement                        | Sharp, understated observation grounded in real operational friction.       | "Every scanner reports. Few tell you what connects."                                                   |
| 3     | Feature overview or README                                 | Literal mechanism plus verifiable boundary.                                 | "Inspect a shared package to see every workspace and service that depends on it."                      |
| 2     | Empty states and onboarding                                | What belongs here and the exact next action.                                | "No repositories watched yet. Add a repository to start inventory scans."                              |
| 1     | Navigation, buttons, form labels, and help                 | Specific verbs and canonical product nouns.                                 | "Launch scan", "Save daily cap", "Download Markdown"                                                   |
| 0     | Security warnings, status, errors, and destructive dialogs | Fact, consequence, and recovery step. No humor, no idioms, no contractions. | "This token will be revoked immediately. Jobs using it will lose access. You cannot undo this action." |

When two levels could apply, choose the calmer, lower-numbered level. A security warning on a public page still uses Level 0.

## Edit until the action is clear.

<!-- page:edits chapter:Voice tone:paper -->

Rewrite vague system messages until an operator knows exactly what happened, what remains unconfirmed, and what to click next.

| Surface           | Avoid                        | Panoptes standard                                                                                          |
| ----------------- | ---------------------------- | ---------------------------------------------------------------------------------------------------------- |
| Empty search      | "Nothing here!"              | "No cases match these filters. Clear the filters to view all cases."                                       |
| Disabled engine   | "All checks passed"          | "Code scan not run. Enable PANOPTES_SCANNER_CODE_ENABLED to scan this branch."                             |
| Permission error  | "Access denied"              | "Only signed-in administrators can rotate provider keys. Ask an administrator for access."                 |
| Input validation  | "Invalid input"              | "Enter a whole number from 1 to 100."                                                                      |
| Network failure   | "Oops, something went wrong" | "The request failed. Check your connection and try again. No changes were saved."                          |
| Budget refusal    | "AI unavailable"             | "Monthly model cap reached ($100.00 / $100.00). Deterministic search and triage remain active."            |
| Destructive modal | "Are you sure?"              | "Revoke token ci-checkout? Pipelines using this token will fail immediately. You cannot undo this action." |

Pair every destructive confirmation verb with a clear neutral **Cancel** button (for example, **Cancel** and **Revoke token**). Never label a confirmation button "OK" or "Yes".

Loading and failed cursor-page states must name the recovery action (for example, **Previous page** or **Retry**) and must not show an empty create-workflow message while a workflow is active.

## Consistent nouns across every surface.

<!-- page:terms chapter:Voice tone:night -->

Use the same domain noun across the web console, REST capabilities, MCP tools, CLI output, alerts, and documentation. Preserve exact casing and punctuation of user-supplied paths, repositories, and identifiers.

| Term                | Definition                                                                                                                                                            | Keep distinct from                                                                                               |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| Repository          | Named code repository (`owner/repo`) watched or reported to Panoptes.                                                                                                 | The host installation or organization account.                                                                   |
| Workspace           | Specific app, package, or directory inside a repository.                                                                                                              | A runtime service owned by a team.                                                                               |
| Service             | Named operational responsibility with team ownership and workspace mapping rules.                                                                                     | A single folder or cloud account.                                                                                |
| Scan                | Execution of one or more Panoptes scanner engines against a repository, image, or domain.                                                                             | An external CI report upload.                                                                                    |
| Report              | External CI artifact imported via intake (SARIF, CycloneDX, OpenGrep JSON, issues JSON).                                                                              | The immutable receipt created on import.                                                                         |
| Finding             | Static, dependency, posture, IaC, secret, or PQC issue tied to an asset and rule ID.                                                                                  | A runtime activity alert.                                                                                        |
| Alert               | Runtime or provider activity signal queued for analyst review.                                                                                                        | A case that groups one or more alerts.                                                                           |
| Case                | Coordinated investigation record holding owner, timeline, evidence, notes, and decisions.                                                                             | An unreviewed AI draft.                                                                                          |
| Attack path         | Multi-hop graph chain linking an entry surface through code or privileges to a crown-jewel target with blast-radius scoring.                                          | A standalone isolated finding.                                                                                   |
| Compliance control  | Mapped requirement across SOC 2, ISO 27001, NIST CSF 2.0, CIS, OWASP ASVS, OWASP LLM Top 10, or NIST PQC / CNSA 2.0 linked to verifiable evidence.                    | A legal certification or external auditor sign-off.                                                              |
| Threat model        | Defensive STRIDE or purple-team control validation brief and MITRE ATT&CK detection coverage map highlighting blind spots.                                            | An offensive exploit chain or automated attack script outside the authorized red-team boundary.                  |
| Pentest retest      | Structured proof-of-fix verification of an imported pentest or audit finding using safe static/passive checks and SLA tracking.                                       | Unauthenticated active exploitation against production hosts.                                                    |
| Authorized red team | Scope-first mapping, safe GET/HEAD probes, encrypted principals, draft-only local/cloud agents, and explicitly acknowledged offensive action lanes with human review. | Unacknowledged production traffic, automatic exploitation, or a model decision presented as a confirmed finding. |
| Release check       | Recorded comparison of a candidate commit against a pinned baseline and policy version.                                                                               | Production deployment approval.                                                                                  |
| Draft               | Read-only AI-generated brief or search plan awaiting human inspection.                                                                                                | A human-verified conclusion or closed ticket.                                                                    |

## Writing mechanics and honest states.

<!-- page:mechanics chapter:Voice tone:paper -->

Use active voice, present tense and "you" for operator actions. Keep docs and source ASCII-only (straight quotes, `--`, `x`, plain bullets). In Behavioral intelligence, **None recorded** and filtered **No matches** describe results. Neither proves a run.

<!-- example:privacy -->

| Detail                | Rule                                                                                                                                          | Example                                                            |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| Capitalization        | Sentence case for headings, buttons, and labels; CSS handles uppercase tags.                                                                  | `Attack paths`, `Launch scan`, `Models & budget`                   |
| Action verbs          | Start with an imperative verb plus the exact target noun.                                                                                     | `Assign owner`, `Pause repository`, `Clear filter`                 |
| Timestamps            | Always specify UTC when comparing across systems; include date on exports and handoffs.                                                       | `19 Dec 2026, 18:04 UTC`                                           |
| Counts and units      | Use numerals with a space before units and match singular/plural nouns.                                                                       | `1 case`, `4 chains`, `15 min`, `$14.80 / $100`                    |
| Honest unknowns       | Distinguish zero findings, partial fleet coverage, incomplete license checks and unexecuted checks.                                           | `0 findings`, `No report received`, `Not run`                      |
| Punctuation           | Zero emoji, zero exclamation marks, zero non-ASCII symbols. Split complex steps into two sentences.                                           | `The import failed. Review the schema error and try again.`        |
| Connection disclosure | Before enabling any external integration or LLM provider, state what leaves the host, what is redacted, the cost cap, and how to turn it off. | `Mounted key file or AES-256-GCM encrypted vault; off by default.` |

## Handoffs, exports, and brand governance.

<!-- page:handoff chapter:Applications tone:night -->

Operational notifications, executive digests, and print exports stay calm, compact, and evidence-rich. Every contributor and coding agent enforces this guide during PR authoring and code review.

<!-- example:handoff -->

### Notifications and exports

Lead notifications with the event and destination ("Case #1042 assigned to you. Open My work to review it.") without leaking raw evidence into third-party chat webhooks. Audit-ready posture, compliance, and pentest attestation exports display scope, framework revision, UTC window, evidence timestamps, and known omissions on `--paper-0` with dark text and the sentinel wordmark placed once.

### PR and agent review checklist

Before merging any PR touching `apps/site/`, `brand/`, `docs/`, or user-facing strings, verify: (1) `Panoptes` / `panoptes` naming is exact, (2) all colors/fonts/spacing come from `apps/site/src/brand.css` and `apps/site/src/parts.css`, (3) WCAG 2.2 AA contrast and non-color cues hold in grayscale and high-contrast mode, (4) `not_run` is never presented as `pass`, (5) all examples use synthetic data, (6) red-team copy names the authorized scope, active-administrator acknowledgement, and human review boundary, and (7) `pnpm run brand` and `pnpm run docs:check` pass cleanly. See [docs/redteam.md](redteam.md).

### Updating this guide

Whenever a PR introduces a new visual token, semantic status, severity cue, product noun, icon convention, or brand asset, update this guide, [DESIGN_GUIDE.md](DESIGN_GUIDE.md), [ui-and-brand-engineering.md](agents/ui-and-brand-engineering.md), and [AGENTS.md](../AGENTS.md) in the same PR.
