// Narrow compatibility transforms for buttonmash@0.5.0 when crawling WAI-ARIA React apps.
// Applied only to a temporary runtime copy in node_modules/.cache (never mutating
// node_modules/buttonmash). Never suppresses console warnings/errors, HTTP failures,
// crashes, hangs, blank screens, broken images, error overlays, or driver errors.

export function isVerifiedAuditRecord(signal) {
  if (signal?.kind === 'guardrail' && signal?.severity === 'info') {
    if (typeof signal.detail !== 'string') return false;
    return (
      /^skipped form \([^)]+\): /.test(signal.detail) ||
      /^skipped destructive control \([^)]+\): /.test(signal.detail) ||
      /^skipped Enter \([^)]+\): /.test(signal.detail) ||
      signal.detail.startsWith('skipped link into a blocked path: ') ||
      /^left a (?:excluded|blocked) path: /.test(signal.detail)
    );
  }
  return (
    signal?.kind === 'reflected-input' &&
    signal?.severity === 'low' &&
    signal?.meta?.auditOutcome === 'plain-text-dom-echo' &&
    signal?.meta?.domVerified === true &&
    /^cnry[0-9a-f]{8}zz$/.test(signal?.meta?.canary ?? '') &&
    typeof signal.detail === 'string' &&
    signal.detail.startsWith('input reflected into page text: ')
  );
}

// Runs inside the browser to prove a reflected canary string appears strictly as inert
// plain text inside <main> phrasing/display elements with zero attribute or script sinks.
export function inspectPlainTextReflection(canary) {
  if (!/^cnry[0-9a-f]{8}zz$/.test(canary)) {
    return false;
  }
  const main = globalThis.document.querySelector('main');
  if (!main) return false;
  const allowedTags = new Set([
    'H1',
    'H2',
    'H3',
    'H4',
    'P',
    'SPAN',
    'BUTTON',
    'LI',
    'CODE',
    'DD',
    'TD',
    'STRONG',
    'EM',
    'PRE',
    'BLOCKQUOTE',
  ]);
  let hits = 0;
  const walker = globalThis.document.createTreeWalker(
    globalThis.document.body,
    globalThis.NodeFilter.SHOW_TEXT
  );
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    if (!node.textContent || !node.textContent.includes(canary)) continue;
    const el = node.parentElement;
    if (!el || el.tagName === 'TEXTAREA') continue;
    if (!main.contains(el) || !allowedTags.has(el.tagName)) return false;
    hits += 1;
  }
  for (const el of globalThis.document.querySelectorAll('*')) {
    for (const attr of el.attributes) {
      if (/^on/i.test(attr.name) || attr.name === 'srcdoc') return false;
      if (!attr.value.includes(canary)) continue;
      if (attr.name === 'value' && el.tagName === 'INPUT') continue;
      return false;
    }
  }
  return hits > 0;
}

export function patchButtonmashCli(source) {
  const patches = [
    // 0. Run buttonmash@0.5.0's Zod v3 schemas on patched zod@4.6.7's built-in zod/v3 subpath
    //    so pnpm-lock.yaml never installs vulnerable zod@3.x (GHSA-mrhx-c7xc-m3w5).
    ['import { z } from "zod";', 'import { z } from "zod/v3";'],
    ['import { z as z2 } from "zod";', 'import { z as z2 } from "zod/v3";'],
    // 1. Honor aria-disabled="true" and pointer-events: none alongside native :disabled
    //    (Panoptes Button preserves focus with aria-disabled="true", and floating filter
    //    labels use pointer-events: none so clicks pass directly to the native control).
    [
      '    const el = e;\n    const tag = el.tagName.toLowerCase();',
      '    const el = e;\n    if (el.disabled || el.matches(":disabled") || el.getAttribute("aria-disabled") === "true" || getComputedStyle(el).pointerEvents === "none" || (el.tagName === "LABEL" && (el.control?.disabled || el.control?.matches(":disabled")))) return;\n    const tag = el.tagName.toLowerCase();',
    ],
    // 2. Scope element discovery to a focused skip link or open foreground popover so
    //    clicks do not time out against elements covered underneath them.
    [
      '  const modal = nativeModals.at(-1) ?? ariaModals.at(-1) ?? null;',
      '  const isForeground = (el) => {\n    if (!isVisible(el)) return false;\n    const r = el.getBoundingClientRect();\n    const hit = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);\n    return hit === el || el.contains(hit);\n  };\n  const focusedSkipLink = document.activeElement?.matches("a[href=\'#main\']") && isForeground(document.activeElement) ? document.activeElement : null;\n  const popovers = Array.from(document.querySelectorAll(".theme-picker, [role=\\"menu\\"]")).filter(isForeground);\n  const modal = focusedSkipLink ?? popovers.at(-1) ?? nativeModals.at(-1) ?? ariaModals.at(-1) ?? null;',
    ],
    // 3. Focus keyboard-only sr-only skip links (clip: rect(0,0,0,0)) before clicking or
    //    hovering so focus:not-sr-only reveals them cleanly instead of hitting the header.
    [
      '      switch (plan.kind) {\n        case "click":',
      '      if (loc && ["click", "dblclick", "hover"].includes(plan.kind)) {\n        const keyboardSkipLink = await loc.evaluate((el) => el.tagName === "A" && /^#[^#]+$/.test(el.getAttribute("href") || "") && (/^rect\\(0(?:px)?,? 0(?:px)?,? 0(?:px)?,? 0(?:px)?\\)$/.test(getComputedStyle(el).clip) || getComputedStyle(el).clipPath === "inset(50%)"));\n        if (keyboardSkipLink) await loc.focus({ timeout: opTimeout });\n      }\n      switch (plan.kind) {\n        case "click":',
    ],
    // 3b. When skipFileUploads is true (default), treat forms requiring file uploads as
    //     guardrailed skips instead of looping 3x on a form buttonmash refuses to populate.
    [
      '  if (form.isAuthForm && !cfg.explore.forms.submitAuthForms) return "auth/login form";',
      '  if (form.isAuthForm && !cfg.explore.forms.submitAuthForms) return "auth/login form";\n  if (cfg.explore.forms.skipFileUploads && form.fields.some((f) => f.kind === "file")) return "file upload form";',
    ],
    // 3c. Its generator knows `pattern`, `min` and `max`, but not a format only the page checks,
    //     such as a CVE ID. On the last try, a text field that was refused gets the example in
    //     its own placeholder. Without one, an optional field stays empty, such as a list of record
    //     IDs. A form that refuses its own example or an empty optional field is still a finding.
    [
      '  const v = valueForField(ctx.runId, field, attempt);\n  try {\n',
      '  const v = valueForField(ctx.runId, field, attempt);\n  try {\n    if ((field.placeholder || !field.required) && attempt > 0 && attempt === cfg.explore.forms.maxRetries && ["text", "textarea"].includes(field.kind) && await loc.evaluate((el) => el.getAttribute("aria-invalid") === "true" || el.validity?.valid === false, void 0, { timeout: t })) {\n      v.value = field.placeholder || "";\n      v.canary = void 0;\n    }\n',
    ],
    // 4. Verify inert plain-text echoes (e.g. /search query, saved finding comments) directly
    //    in the live DOM so real attribute/script/HTML sinks always remain findings.
    [
      '      recorder.add("reflected-input", `input reflected into page text: \\u2026${ctx}\\u2026`, {\n        severity: "low"\n      });',
      '      const domVerified = await withDeadline(page.evaluate(inspectPlainTextReflection, canary), 3000, "page-checks/plain-text-reflection").catch(() => false);\n      recorder.add("reflected-input", `input reflected into page text: \\u2026${ctx}\\u2026`, {\n        severity: "low",\n        meta: domVerified ? { auditOutcome: "plain-text-dom-echo", domVerified: true, canary } : void 0\n      });',
    ],
    // 5. Separate strictly verified guardrail and inert plain-text echo audit records
    //    into auditRecords so --fail-on info still fails on every real warning/error.
    [
      'function finalizeRun(input) {\n  let findings = aggregateFindings({\n    signals: input.signals,',
      `${isVerifiedAuditRecord.toString()}\n${inspectPlainTextReflection.toString()}\nfunction finalizeRun(input) {\n  const auditRecords = input.signals.filter(isVerifiedAuditRecord);\n  let findings = aggregateFindings({\n    signals: input.signals.filter((signal) => !isVerifiedAuditRecord(signal)),`,
    ],
    [
      '    actions: input.actions,\n    findings,\n    baseline:',
      '    actions: input.actions,\n    findings,\n    auditRecords,\n    baseline:',
    ],
  ];

  let output = source;
  for (const [before, after] of patches) {
    if (output.split(before).length !== 2) {
      throw new Error(`Unexpected buttonmash@0.5.0 CLI bundle at anchor: ${before.slice(0, 60)}`);
    }
    output = output.replace(before, () => after);
  }
  return output;
}
