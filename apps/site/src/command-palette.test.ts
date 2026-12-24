// Unit, ARIA markup, fuzzy search, shortcut guard, clipboard fallback, and Brand Guide hygiene
// tests for the Global Cmd+K / Ctrl+K Command Palette and executive Markdown/print polish.
import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import {
  CONSOLE_SHORTCUTS,
  CommandPalette,
  CommandPaletteTrigger,
  KeyboardShortcutsDialog,
  buildQuickActions,
  filterPaletteRoutes,
  filterQuickActions,
  fuzzyTokenScore,
  isCommandPaletteShortcut,
  isEditableTarget,
  isShortcutsHelpShortcut,
  platformPrintShortcutLabel,
  platformShortcutLabel,
} from './command-palette.js';
import { areas, items, resolveRoute } from './routes.js';
import { extractStepNodeIds, parseChainSteps } from './screens/attack-paths.js';
import {
  AttackPathsVisualGraph,
  buildAttackGraphExportJson,
  buildChainVisualGraph,
  buildNeighborhoodVisualGraph,
  buildSanitizedAttackGraphSvg,
  escapeXml,
  filterAttackGraph,
  layoutAttackGraph,
} from './screens/attack-paths-graph.js';
import { buildCloudPostureSummaryMarkdown } from './screens/cloud-posture.js';
import { copyTextSafely } from './screens/parity-ui.js';
import { buildPqcSummaryMarkdown } from './screens/pqc.js';

describe('Command palette keyboard shortcuts and editable-target guard', () => {
  it('formats pure-ASCII platform shortcut hints', () => {
    expect(platformShortcutLabel('MacIntel')).toBe('Cmd K');
    expect(platformShortcutLabel('MacARM64')).toBe('Cmd K');
    expect(platformShortcutLabel('Linux x86_64')).toBe('Ctrl K');
    expect(platformShortcutLabel('Win32')).toBe('Ctrl K');
    expect(platformPrintShortcutLabel('MacIntel')).toBe('Cmd P');
    expect(platformPrintShortcutLabel('Linux x86_64')).toBe('Ctrl P');
  });

  it('recognizes Cmd+K and Ctrl+K while rejecting conflicting modifiers', () => {
    expect(
      isCommandPaletteShortcut({ key: 'k', metaKey: true, ctrlKey: false, altKey: false })
    ).toBe(true);
    expect(
      isCommandPaletteShortcut({ key: 'K', metaKey: false, ctrlKey: true, altKey: false })
    ).toBe(true);
    expect(
      isCommandPaletteShortcut({ key: 'k', metaKey: false, ctrlKey: false, altKey: false })
    ).toBe(false);
    expect(
      isCommandPaletteShortcut({ key: 'k', metaKey: true, ctrlKey: true, altKey: false })
    ).toBe(false);
    expect(
      isCommandPaletteShortcut({ key: 'k', metaKey: false, ctrlKey: true, altKey: true })
    ).toBe(false);
  });

  it('ignores single-key ? shortcut inside editable fields and enables it elsewhere', () => {
    const input = { tagName: 'INPUT', isContentEditable: false };
    const textarea = { tagName: 'TEXTAREA', isContentEditable: false };
    const select = { tagName: 'SELECT', isContentEditable: false };
    const editableDiv = { tagName: 'DIV', isContentEditable: true };
    const editableAttr = {
      tagName: 'DIV',
      isContentEditable: false,
      getAttribute: (name: string) => (name === 'contenteditable' ? 'true' : null),
    };
    const nestedInEditable = {
      tagName: 'SPAN',
      isContentEditable: false,
      closest: (sel: string) => (sel.includes('contenteditable') ? ({} as Element) : null),
    };
    const button = { tagName: 'BUTTON', isContentEditable: false };

    expect(isEditableTarget(input as unknown as EventTarget)).toBe(true);
    expect(isEditableTarget(textarea as unknown as EventTarget)).toBe(true);
    expect(isEditableTarget(select as unknown as EventTarget)).toBe(true);
    expect(isEditableTarget(editableDiv as unknown as EventTarget)).toBe(true);
    expect(isEditableTarget(editableAttr as unknown as EventTarget)).toBe(true);
    expect(isEditableTarget(nestedInEditable as unknown as EventTarget)).toBe(true);
    expect(isEditableTarget(button as unknown as EventTarget)).toBe(false);
    expect(isEditableTarget(null)).toBe(false);

    expect(
      isShortcutsHelpShortcut({
        key: '?',
        metaKey: false,
        ctrlKey: false,
        altKey: false,
        target: button as unknown as EventTarget,
      })
    ).toBe(true);
    expect(
      isShortcutsHelpShortcut({
        key: '?',
        metaKey: false,
        ctrlKey: false,
        altKey: false,
        target: input as unknown as EventTarget,
      })
    ).toBe(false);
    expect(
      isShortcutsHelpShortcut({
        key: '?',
        metaKey: true,
        ctrlKey: false,
        altKey: false,
        target: button as unknown as EventTarget,
      })
    ).toBe(false);
  });
});

describe('Command palette fuzzy and substring route filtering', () => {
  it('preserves all 7 canonical sidebar areas and role restrictions on blank query', () => {
    const adminAreas = filterPaletteRoutes(true, '');
    expect(adminAreas.map((a) => a.title)).toEqual(areas.map((a) => a.title));
    expect(adminAreas.flatMap((a) => a.tabs)).toHaveLength(items.length);

    const memberTabs = filterPaletteRoutes(false, '').flatMap((a) => a.tabs.map((t) => t.name));
    expect(memberTabs).not.toContain('people');
    expect(memberTabs).not.toContain('tokens');
    expect(memberTabs).not.toContain('audit');
    expect(memberTabs).toContain('pqc');
    expect(memberTabs).toContain('cloud-posture');
  });

  it('supports substring, alias, path, exact-title ranking, and compact fuzzy queries', () => {
    const slugs = (q: string, admin = true) =>
      filterPaletteRoutes(admin, q).flatMap((a) => a.tabs.map((t) => t.name));

    expect(slugs('ChatGPT')).toEqual(['investigations']);
    expect(slugs('codex')).toEqual(['investigations']);
    for (const term of [
      'claude',
      'anthropic',
      'openrouter',
      'openai',
      'gemini',
      'ollama',
      'llamacpp',
      'llama-server',
      'litellm',
      'drafts',
      'provider',
    ]) {
      expect(slugs(term)).toContain('investigations');
      expect(slugs(term)).toContain('models');
    }
    expect(slugs('Dependabot')).toEqual(['providers']);
    expect(slugs('dependency alerts')).toEqual(['providers']);
    expect(slugs('Alerts')).toEqual(['alerts']);
    expect(slugs('Reports')[0]).toBe('reports');
    expect(slugs('pqc')[0]).toBe('pqc');
    expect(slugs('/cloud-posture')[0]).toBe('cloud-posture');
    expect(slugs('mitre')).toContain('threat-model');
    expect(slugs('pentests')).toContain('pentests');
    expect(slugs('controls')).toContain('controls');
    expect(slugs('sbom')).toContain('repositories');
    expect(slugs('models')).toContain('models');
    expect(slugs('ai posture')).toContain('ai-posture');
    expect(slugs('detections')).toContain('detections');
    expect(slugs('playbooks')).toContain('playbooks');
    expect(slugs('assets')).toContain('assets');
    expect(slugs('tokens', true)).toContain('tokens');
    expect(slugs('tokens', false)).not.toContain('tokens');
    expect(slugs('mcp', true)).toContain('tokens');
    expect(slugs('mcp', false)).not.toContain('tokens');
    expect(slugs('deep audit')).toContain('deep-audit');
    expect(slugs('choke point')).toContain('attack-paths');
    expect(slugs('workspaces')).toContain('workspaces');

    // Novel scanners, HNDL-PQC, dogfood PTaaS, and SSO/gateway aliases
    expect(slugs('agent-guard')).toContain('ai-posture');
    expect(slugs('agent-guard')).toContain('findings');
    expect(slugs('intent-drift')).toContain('findings');
    expect(slugs('auth-parity')).toContain('findings');
    expect(slugs('attack-delta')).toContain('attack-paths');
    expect(slugs('hndl')).toContain('pqc');
    expect(slugs('dogfood')).toContain('pentests');
    for (const gw of [
      'authentik',
      'authelia',
      'pomerium',
      'iap',
      'tailscale',
      'oauth2-proxy',
      'oidc',
      'sso',
      'gateway',
    ]) {
      expect(slugs(gw, true)).toContain('people');
    }

    // Compact fuzzy subsequences
    expect(fuzzyTokenScore('atkp', 'attack paths')).toBeGreaterThan(0);
    expect(slugs('atkp')).toContain('attack-paths');
    expect(slugs('cldp')).toContain('cloud-posture');
    expect(slugs('thrm')).toContain('threat-model');
    expect(slugs('pqcr')).toContain('pqc');

    // Nonsense queries return zero false positives
    expect(slugs('there is no such screen')).toEqual([]);
  });

  it('filters quick actions accurately for refresh, appearance, system theme, print, and shortcuts', () => {
    const darkActions = buildQuickActions('dark');
    expect(darkActions.map((a) => a.id)).toEqual([
      'refresh',
      'appearance',
      'theme-system',
      'print',
      'shortcuts',
    ]);
    expect(filterQuickActions(darkActions, '').length).toBe(5);
    expect(filterQuickActions(darkActions, 'refresh').map((a) => a.id)).toEqual(['refresh']);
    expect(filterQuickActions(darkActions, 'light dark').map((a) => a.id)).toEqual(['appearance']);
    expect(filterQuickActions(darkActions, 'system').map((a) => a.id)).toEqual(['theme-system']);
    expect(filterQuickActions(darkActions, 'print briefing').map((a) => a.id)).toEqual(['print']);
    expect(filterQuickActions(darkActions, 'shortcuts').map((a) => a.id)).toEqual(['shortcuts']);
    expect(filterQuickActions(darkActions, 'ChatGPT')).toEqual([]);
    expect(filterQuickActions(darkActions, 'there is no such screen')).toEqual([]);

    const lightActions = buildQuickActions('light');
    expect(lightActions.find((a) => a.id === 'appearance')?.description).toContain('dark ink');
  });
});

describe('Command palette ARIA markup and KeyboardShortcutsDialog', () => {
  it('renders accessible trigger, combobox, listbox options, and all 7 area groups', () => {
    const triggerHtml = renderToStaticMarkup(
      createElement(CommandPaletteTrigger, { open: false, onOpen: () => {} })
    );
    expect(triggerHtml).toContain('aria-haspopup="dialog"');
    expect(triggerHtml).toContain('aria-expanded="false"');
    expect(triggerHtml).toContain('aria-keyshortcuts="Meta+K Control+K"');
    expect(triggerHtml).toContain('Find a page');

    const paletteHtml = renderToStaticMarkup(
      createElement(CommandPalette, {
        open: true,
        admin: true,
        route: resolveRoute('/pqc', true),
        appearance: 'dark',
        onClose: () => {},
        onRefresh: () => {},
        onToggleAppearance: () => {},
        onOpenShortcuts: () => {},
      })
    );
    expect(paletteHtml).toContain('role="combobox"');
    expect(paletteHtml).toContain('aria-label="Filter pages"');
    expect(paletteHtml).toContain('aria-autocomplete="list"');
    expect(paletteHtml).toContain('aria-expanded="true"');
    expect(paletteHtml).toContain('role="listbox"');
    expect(paletteHtml).toContain('aria-label="Quick actions and pages"');
    expect(paletteHtml).toContain('role="group"');
    expect(paletteHtml).toContain('role="option"');
    expect(paletteHtml).toContain('Refresh current view');
    expect(paletteHtml).toContain('Toggle light / dark appearance');
    expect(paletteHtml).toContain('Match system appearance (session)');
    expect(paletteHtml).toContain('Print current briefing');
    expect(paletteHtml).toContain('Open keyboard shortcuts help');
    expect(paletteHtml).toContain('PQC readiness');
    expect(paletteHtml).toContain('Cloud &amp; K8s posture');
    expect(paletteHtml).toContain('Ask in plain language');

    const shortcutsHtml = renderToStaticMarkup(
      createElement(KeyboardShortcutsDialog, { open: true, onClose: () => {} })
    );
    expect(shortcutsHtml).toContain('role="dialog"');
    expect(shortcutsHtml).toContain('aria-modal="true"');
    expect(shortcutsHtml).toContain('Keyboard shortcuts');
    expect(shortcutsHtml).toContain('Attack graph &amp; tables');
    for (const item of CONSOLE_SHORTCUTS) {
      expect(shortcutsHtml).toContain(item.action);
    }
  });
});

describe('Interactive Attack Path visual graph helpers and sanitized exports', () => {
  const entryId = '11111111-1111-4111-8111-111111111111';
  const hopId = '22222222-2222-4222-8222-222222222222';
  const targetId = '33333333-3333-4333-8333-333333333333';
  const highEntryId = '44444444-4444-4444-8444-444444444444';
  const findingId = '55555555-5555-4555-8555-555555555555';

  const criticalChain = {
    id: 'aaaa1111-1111-4111-8111-111111111111',
    kind: 'combination',
    rule: 'jwt-off-service-role-target',
    title: { untrusted: true as const, text: 'Anonymous caller writes billing_accounts' },
    severity: 'critical',
    score: 9.2,
    status: 'open',
    repo: 'northwind/ledger-api',
    branch: 'main',
    entry: { id: entryId, label: { untrusted: true as const, text: 'Anonymous HTTPS caller' } },
    target: { id: targetId, label: { untrusted: true as const, text: 'public.billing_accounts' } },
    live_state: 'confirmed',
  };

  const highChain = {
    id: 'bbbb2222-2222-4222-8222-222222222222',
    kind: 'path',
    rule: 'partner-webhook-write',
    title: { untrusted: true as const, text: 'Partner webhook writes billing_accounts' },
    severity: 'high',
    score: 7.4,
    status: 'open',
    repo: 'northwind/ledger-api',
    branch: 'main',
    entry: { id: highEntryId, label: { untrusted: true as const, text: 'Partner webhook <test>' } },
    target: { id: targetId, label: { untrusted: true as const, text: 'public.billing_accounts' } },
    live_state: 'not_checked',
  };

  const stepsText = JSON.stringify([
    {
      kind: 'may_call',
      from: 'entry:anonymous',
      to: 'edge_function:verify-share',
      from_id: entryId,
      to_id: hopId,
      text: 'Calls verify-share without JWT.',
    },
    {
      kind: 'may_write',
      from: 'edge_function:verify-share',
      to: 'table:public.billing_accounts',
      from_id: hopId,
      to_id: targetId,
      text: 'Writes public.billing_accounts.',
    },
    { kind: 'target', from: null, to: 'table:public.billing_accounts' },
  ]);

  const activeDetail = {
    ...criticalChain,
    steps: { untrusted: true as const, text: stepsText },
    findings: [
      {
        id: findingId,
        rule_id: 'panoptes:supabase-verify-jwt-off',
        title: { untrusted: true as const, text: 'verify-share skips JWT verification' },
        severity: 'high',
        status: 'open',
      },
    ],
  };

  it('builds a deduplicated multi-chain graph with choke-point detection, filtering, and layout', () => {
    const steps = parseChainSteps({
      kind: 'combination',
      entry: criticalChain.entry,
      target: criticalChain.target,
      steps: activeDetail.steps,
    });
    const stepNodeIds = extractStepNodeIds(stepsText);
    expect(stepNodeIds.get('edge_function:verify-share')).toBe(hopId);

    const graph = buildChainVisualGraph(
      [criticalChain, highChain],
      activeDetail,
      steps,
      stepNodeIds
    );
    expect(graph.nodes).toHaveLength(4);
    expect(graph.edges).toHaveLength(3);

    const hop = graph.nodes.find((n) => n.label === 'verify-share');
    expect(hop).toMatchObject({
      graphNodeId: hopId,
      inDegree: 1,
      outDegree: 1,
      isChokePoint: true,
    });
    expect(hop?.linkedFindings).toHaveLength(1);
    expect(hop?.linkedControls).toContain('Auth & JWT verification');

    const target = graph.nodes.find((n) => n.id === targetId);
    expect(target).toMatchObject({
      inDegree: 2,
      outDegree: 0,
      chainCount: 2,
      isChokePoint: true,
      severity: 'critical',
    });

    // Filter pills isolate critical, high, and choke-point nodes cleanly without dangling edges.
    const onlyCritical = filterAttackGraph(graph, 'critical');
    expect(onlyCritical.nodes.map((n) => n.id)).not.toContain(highEntryId);
    expect(onlyCritical.edges).toHaveLength(2);

    const onlyHigh = filterAttackGraph(graph, 'high');
    expect(onlyHigh.nodes.map((n) => n.id)).toEqual([highEntryId]);
    expect(onlyHigh.edges).toHaveLength(0);

    const onlyChokes = filterAttackGraph(graph, 'choke_points');
    expect(onlyChokes.nodes.every((n) => n.isChokePoint)).toBe(true);
    expect(onlyChokes.nodes).toHaveLength(2);
    expect(onlyChokes.edges).toHaveLength(1);

    const layout = layoutAttackGraph(graph);
    expect(layout.nodes).toHaveLength(4);
    expect(layout.edges).toHaveLength(3);
    expect(layout.width).toBeGreaterThanOrEqual(760);
    expect(layout.edges[0]?.path).toMatch(/^M \d+ \d+ C /);

    // Ego-graph builder works cleanly for Graph Explorer neighborhoods.
    const ego = buildNeighborhoodVisualGraph({
      node: {
        id: hopId,
        kind: 'edge_function',
        natural_key: { text: 'northwind/ledger-api|edge_function:verify-share' },
        label: { text: 'verify-share' },
        repo: 'northwind/ledger-api',
        branch: 'main',
        target: null,
        edges_in: 1,
        edges_out: 1,
      },
      edges: [
        {
          id: 'e-in',
          kind: 'may_call',
          direction: 'in',
          node: { id: entryId, kind: 'entry', label: { text: 'Anonymous HTTPS caller' } },
        },
        {
          id: 'e-out',
          kind: 'may_write',
          direction: 'out',
          node: { id: targetId, kind: 'table', label: { text: 'public.billing_accounts' } },
        },
      ],
      chains: [criticalChain],
    });
    expect(ego.nodes).toHaveLength(3);
    expect(ego.edges).toHaveLength(2);
  });

  it('produces strictly sanitized SVG and JSON exports and renders accessible graph controls', () => {
    expect(escapeXml('<script>alert("x") & \'y\'</script>\u0007')).toBe(
      '&lt;script&gt;alert(&quot;x&quot;) &amp; &#39;y&#39;&lt;/script&gt;'
    );

    const adversarialEntry = {
      id: highEntryId,
      label: { untrusted: true as const, text: '<script>onload=1</script> & api' },
    };
    const adversarialGraph = buildChainVisualGraph(
      [
        {
          ...highChain,
          entry: adversarialEntry,
        },
      ],
      null,
      []
    );
    const svg = buildSanitizedAttackGraphSvg(adversarialGraph, {
      title: 'Panoptes Attack Graph <Audit>',
      filter: 'all',
      generatedAt: '2026-12-21T00:00:00Z',
    });
    expect(svg).toContain('xmlns="http://www.w3.org/2000/svg"');
    expect(svg).toContain('&lt;script&gt;');
    expect(svg).not.toContain('<script');
    expect(svg).not.toMatch(/javascript:/i);
    expect(svg).not.toMatch(/\son[a-z]+\s*=/i);

    const json = JSON.parse(
      buildAttackGraphExportJson(adversarialGraph, {
        filter: 'all',
        mode: 'chains',
        generatedAt: '2026-12-21T00:00:00Z',
      })
    ) as {
      schema: string;
      summary: { nodes: number; edges: number };
      nodes: unknown[];
      edges: unknown[];
    };
    expect(json.schema).toBe('panoptes-attack-graph-v1');
    expect(json.summary).toMatchObject({ nodes: 2, edges: 1 });
    expect(json.nodes).toHaveLength(2);
    expect(json.edges).toHaveLength(1);

    const graphHtml = renderToStaticMarkup(
      createElement(AttackPathsVisualGraph, { graph: adversarialGraph, mode: 'chains' })
    );
    expect(graphHtml).toContain('aria-label="Filter attack graph"');
    expect(graphHtml).toContain('Choke points');
    expect(graphHtml).toContain('aria-label="Zoom in"');
    expect(graphHtml).toContain('aria-label="Zoom out"');
    expect(graphHtml).toContain('Reset zoom');
    expect(graphHtml).toContain('Export SVG');
    expect(graphHtml).toContain('Export JSON');
    expect(graphHtml).toContain('role="button"');
    expect(graphHtml).toContain('tabindex="0"');
  });
});

describe('Executive Markdown summaries and safe clipboard fallback', () => {
  it('builds honest Markdown summaries for /pqc and /cloud-posture in empty and populated states', () => {
    const emptyPqc = buildPqcSummaryMarkdown([], [], '2026-12-19T18:00:00Z');
    expect(emptyPqc).toContain('# Panoptes PQC Readiness Summary');
    expect(emptyPqc).toContain('CBOM readiness: Not run');
    expect(emptyPqc).toContain('Live TLS 1.3 X25519MLKEM768 probes: Not run');

    const filledPqc = buildPqcSummaryMarkdown(
      [
        {
          id: 'pqc-1',
          repo_id: null,
          repo: 'demo/api-service',
          branch: 'main',
          source_path: { untrusted: true, text: 'src/jwt.ts' },
          line_number: 18,
          asset_type: 'jwt',
          algorithm: { untrusted: true, text: 'RSA-2048' },
          key_size_bits: 2048,
          primitive: 'signature',
          pqc_status: 'vulnerable_2030',
          cnsa2_target: { untrusted: true, text: 'ML-DSA-65 (FIPS 204)' },
          rule_id: 'pqc:jwt-rs256',
          finding_id: null,
          observed_at: '2026-12-19T18:00:00Z',
        },
        {
          id: 'pqc-2',
          repo_id: null,
          repo: 'demo/api-service',
          branch: 'main',
          source_path: { untrusted: true, text: 'src/kem.ts' },
          line_number: 9,
          asset_type: 'algorithm',
          algorithm: { untrusted: true, text: 'ML-KEM-768' },
          key_size_bits: 768,
          primitive: 'kem',
          pqc_status: 'quantum_safe',
          cnsa2_target: { untrusted: true, text: 'CNSA 2.0 compliant' },
          rule_id: null,
          finding_id: null,
          observed_at: '2026-12-19T18:00:00Z',
        },
      ],
      [
        {
          id: 'tls-1',
          domain_id: null,
          hostname: { untrusted: true, text: 'api.example.com' },
          port: 443,
          tls_version: { untrusted: true, text: 'TLSv1.3' },
          cipher_suite: { untrusted: true, text: 'TLS_AES_256_GCM_SHA384' },
          key_exchange_group: { untrusted: true, text: 'X25519MLKEM768' },
          key_exchange_code: 0x11ec,
          pqc_hybrid_negotiated: true,
          cert_sig_alg: { untrusted: true, text: 'ecdsa-with-SHA384' },
          cert_key_alg: { untrusted: true, text: 'EC' },
          cert_key_bits: 384,
          cnsa2_verdict: 'hybrid_ready',
          error: null,
          probed_at: '2026-12-19T18:00:00Z',
        },
      ],
      '2026-12-19T18:00:00Z'
    );
    expect(filledPqc).toContain('CBOM readiness: 50% (1 of 2 safe or hybrid)');
    expect(filledPqc).toContain('1 / 1 hybrid negotiated');
    expect(filledPqc).toContain('RSA-2048 (2048 bit)');
    expect(filledPqc).toContain('api.example.com:443');

    const emptyCloud = buildCloudPostureSummaryMarkdown([], [], [], '2026-12-19T18:00:00Z');
    expect(emptyCloud).toContain('# Panoptes Cloud & K8s Posture Summary');
    expect(emptyCloud).toContain('Posture score: Not run');
    expect(emptyCloud).toContain('AWS CSPM**: Not run');

    const filledCloud = buildCloudPostureSummaryMarkdown(
      [
        {
          id: 'acct-1',
          provider: 'aws',
          account_key: 'acme-prod-aws',
          display_name: { untrusted: true, text: 'Acme Cloud AWS' },
          environment: 'production',
          enabled: true,
          last_scanned_at: '2026-12-19T18:00:00Z',
          last_status: 'ok',
        },
      ],
      [
        {
          id: 'res-1',
          cloud_account_id: 'acct-1',
          provider: 'aws',
          resource_kind: 'storage_bucket',
          resource_uid: { untrusted: true, text: 'arn:aws:s3:::acme-exports' },
          name: { untrusted: true, text: 'acme-exports' },
          region: { untrusted: true, text: 'us-east-1' },
          exposure: 'public',
          crown_jewel: true,
          last_seen_at: '2026-12-19T18:00:00Z',
        },
      ],
      [
        {
          id: 'chk-1',
          cloud_account_id: 'acct-1',
          cloud_resource_id: 'res-1',
          repo_id: null,
          engine: 'cspm',
          check_id: 'cspm:aws:s3-public-read',
          title: { untrusted: true, text: 'Public S3 bucket allows anonymous read' },
          severity: 'critical',
          status: 'fail',
          finding_id: null,
          remediation: null,
          checked_at: '2026-12-19T18:00:00Z',
        },
      ],
      '2026-12-19T18:00:00Z'
    );
    expect(filledCloud).toContain('Posture score: 0% (0 pass / 1 fail of 1 evaluated checks)');
    expect(filledCloud).toContain('1 public exposed, 1 crown jewels');
    expect(filledCloud).toContain('cspm:aws:s3-public-read');
  });

  it('handles clipboard success, rejection, and missing APIs without throwing or logging errors', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const originalNav = globalThis.navigator;
    try {
      Object.defineProperty(globalThis, 'navigator', {
        value: { clipboard: { writeText: vi.fn().mockResolvedValue(undefined) } },
        configurable: true,
      });
      await expect(copyTextSafely('# Summary')).resolves.toBe('copied');

      Object.defineProperty(globalThis, 'navigator', {
        value: {
          clipboard: {
            writeText: vi.fn().mockRejectedValue(new Error('NotAllowedError')),
          },
        },
        configurable: true,
      });
      await expect(copyTextSafely('# Summary')).resolves.toBe('unavailable');

      Object.defineProperty(globalThis, 'navigator', {
        value: {},
        configurable: true,
      });
      await expect(copyTextSafely('# Summary')).resolves.toBe('unavailable');
      expect(errorSpy).not.toHaveBeenCalled();
    } finally {
      Object.defineProperty(globalThis, 'navigator', { value: originalNav, configurable: true });
      errorSpy.mockRestore();
    }
  });
});

describe('Brand Guide compliance: pure ASCII, zero raw hex, zero forbidden leak tokens', () => {
  it('enforces pure ASCII, zero raw hex in CSS, and zero leak tokens across UX polish files', () => {
    const forbidden = ['eventools' + '.io', 'ev' + 'sec', 'cj-' + 'vps'];
    const files = [
      'command-palette.tsx',
      'command-palette.css',
      'parts.css',
      'table-layout.css',
      'ui.tsx',
      'theme.css',
      'screens/attack-paths.tsx',
      'screens/attack-paths-graph.tsx',
      'screens/rundown.tsx',
      'screens/overview.tsx',
      'screens/parity-v2.css',
      'screens/reports.css',
      'screens/welcome.css',
      'screens/workspace-map.css',
      'screens/intake.css',
      'screens/usage.css',
      'screens/pqc.tsx',
      'screens/cloud-posture.tsx',
      'screens/models.tsx',
      'screens/pentests.tsx',
      'screens/repositories.tsx',
      'screens/findings.tsx',
      'screens/form-validation.ts',
    ];
    for (const rel of files) {
      const content = readFileSync(new URL('./' + rel, import.meta.url), 'utf8');
      for (let i = 0; i < content.length; i += 1) {
        expect(content.charCodeAt(i), `${rel} has non-ASCII at offset ${i}`).toBeLessThanOrEqual(
          0x7f
        );
      }
      const lower = content.toLowerCase();
      for (const token of forbidden) {
        expect(lower, `${rel} contains forbidden token`).not.toContain(token);
      }
      if (rel.endsWith('.css')) {
        expect(content, `${rel} must use brand.css tokens instead of raw hex`).not.toMatch(
          /#[0-9a-fA-F]{3,8}\b/
        );
      }
    }
  });
});
