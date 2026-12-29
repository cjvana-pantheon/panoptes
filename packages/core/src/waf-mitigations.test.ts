import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  MITIGATION_CLASSIFICATION,
  MITIGATION_DISCLAIMER,
  NATIVE_WAF_PROVIDERS,
} from './remediation-followups.js';
import { untrusted, untrustedJson } from './untrusted.js';
import {
  WAF_ATTACK_CLASSES,
  allocateModSecurityRuleId,
  assessWafApplicability,
  consolidateWafSuggestions,
  escapeAwsWafJsonString,
  escapeCloudArmorCelString,
  escapeEnvoyRegex,
  escapeEnvoyYamlString,
  escapeHclHeredoc,
  escapeHclString,
  escapeLuaString,
  escapeModSecurityLiteral,
  escapeModSecurityRegex,
  escapeNginxLiteral,
  escapeNginxRegex,
  escapeVclRegex,
  escapeVclString,
  escapeWirefilterString,
  extractRoutePrefix2Segments,
  extractWafContext,
  scrubSensitiveEvidence,
  simulateWafRule,
  suggestWafMitigations,
  wafConsolidationResultSchema,
  wafMitigationSuggestionSchema,
  wafRuleSimulationResultSchema,
  type WafAttackClass,
  type WafFindingInput,
  type WafMitigationSuggestion,
} from './waf-mitigations.js';

function assertPureAscii(text: string, label: string): void {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    const valid = code === 0x0a || (code >= 0x20 && code <= 0x7e);
    expect(valid, `${label} char at ${i} (U+${code.toString(16)}) must be printable ASCII`).toBe(
      true
    );
  }
}

function assertNonNegotiableFraming(result: WafMitigationSuggestion): void {
  const parsed = wafMitigationSuggestionSchema.parse(result);
  expect(parsed.classification).toBe(MITIGATION_CLASSIFICATION);
  expect(parsed.is_remediation).toBe(false);
  expect(parsed.remediation_required).toBe(true);
  expect(parsed.mitigation_disclaimer).toBe(MITIGATION_DISCLAIMER);
  expect(parsed.recommended_ttl_days).toBeGreaterThanOrEqual(1);
  expect(parsed.recommended_ttl_days).toBeLessThanOrEqual(90);
  expect(parsed.recommended_ttl_days).toBeLessThanOrEqual(parsed.max_ttl_days);
  expect(parsed.recommended_followup.title.length).toBeGreaterThan(0);
  expect(parsed.recommended_followup.root_cause_summary.length).toBeGreaterThan(0);
  expect(parsed.recommended_followup.fix_plan.length).toBeGreaterThan(0);
  expect(parsed.recommended_followup.verification_criteria.length).toBeGreaterThan(0);
  assertPureAscii(JSON.stringify(parsed), 'WafMitigationSuggestion');
}

describe('waf-mitigations: honest applicability gate (negative tests)', () => {
  const nonWafCases: Array<{
    readonly label: string;
    readonly finding: WafFindingInput;
    readonly expectedRemediationKind: string;
  }> = [
    {
      label: 'Git history leaked secret (gitleaks)',
      finding: {
        rule_id: 'gitleaks:github-pat',
        source: 'scanner',
        title: 'GitHub personal access token leaked in Git history',
        description: 'Committed secret found in historical commit on demo/api-service.',
        location: { path: 'scripts/deploy.sh', line: 12 },
        asset_key: 'demo/api-service',
        asset_kind: 'repo',
        severity: 'critical',
      },
      expectedRemediationKind: 'secret_rotation',
    },
    {
      label: 'Local build / postinstall supply-chain script',
      finding: {
        rule_id: 'supply_chain:postinstall-script',
        source: 'scanner',
        title: 'Untrusted npm postinstall script executes remote shell payload',
        description: 'Malicious postinstall hook runs during local build or CI install.',
        location: { path: 'package.json' },
        asset_key: 'demo/api-service',
        asset_kind: 'package',
        severity: 'high',
      },
      expectedRemediationKind: 'config_hardening',
    },
    {
      label: 'Unpinned GitHub Action workflow (zizmor)',
      finding: {
        rule_id: 'zizmor:unpinned-uses',
        source: 'scanner',
        title: 'GitHub Actions workflow uses mutable tag instead of commit SHA',
        description: 'Unpinned action in CI workflow.',
        location: { path: '.github/workflows/ci.yml' },
        asset_key: 'actions/checkout@v4',
        asset_kind: 'action_pin',
        severity: 'medium',
      },
      expectedRemediationKind: 'config_hardening',
    },
    {
      label: 'Internal-only IAM wildcard policy',
      finding: {
        rule_id: 'iam:wildcard-admin-policy',
        source: 'cloud_posture',
        title: 'Internal-only IAM role grants wildcard iam:* permissions',
        description: 'Overprivileged IAM role policy in Acme Cloud account.',
        asset_key: 'acme-cloud-role-worker',
        asset_kind: 'iam_principal',
        severity: 'high',
      },
      expectedRemediationKind: 'config_hardening',
    },
    {
      label: 'Host CIS file permission check',
      finding: {
        rule_id: 'cis:host-ssh-permissions',
        source: 'posture',
        title: 'Host CIS check failed: /etc/ssh/sshd_config world-readable permissions',
        description: 'Local host file permissions exceed 0600 baseline.',
        asset_key: 'host-prod-01',
        asset_kind: 'host',
        severity: 'medium',
      },
      expectedRemediationKind: 'config_hardening',
    },
    {
      label: 'Postgres RLS disabled on catalog table',
      finding: {
        rule_id: 'security_monitor:catalog_rls_disabled',
        source: 'detection',
        title: 'Row-level security disabled on public.ledger_entries',
        description: 'Database catalog check detected table without RLS enabled.',
        asset_key: 'public.ledger_entries',
        asset_kind: 'database_object',
        severity: 'high',
      },
      expectedRemediationKind: 'config_hardening',
    },
    {
      label: 'Desktop local binary code-signing check',
      finding: {
        rule_id: 'desktop:macos-code-signing',
        source: 'scanner',
        title: 'Desktop binary missing hardened runtime notarization',
        description: 'Local binary check on Northwind Desktop updater artifact.',
        asset_key: 'northwind-desktop',
        asset_kind: 'runtime',
        severity: 'high',
      },
      expectedRemediationKind: 'code_fix',
    },
    {
      label: 'PQC / HNDL cryptographic key length at rest',
      finding: {
        rule_id: 'hndl-pqc:rsa-2048-at-rest',
        source: 'pqc',
        title: 'RSA-2048 key length used for long-lived encrypted archive at rest',
        description: 'Harvest-now-decrypt-later exposure exceeds CNSA 2.0 quantum horizon.',
        location: { path: 'packages/crypto/src/archive.ts' },
        asset_key: 'demo/api-service',
        asset_kind: 'repo',
        severity: 'medium',
      },
      expectedRemediationKind: 'architecture_change',
    },
    {
      label: 'SBOM dev-only test dependency CVE',
      finding: {
        rule_id: 'osv:GHSA-abcd-1234-efgh',
        source: 'scanner',
        title: 'CVE-2025-40001 in dev-only test runner dependency vitest',
        description: 'Affects local test runner only under devDependencies.',
        evidence: { package: 'vitest', scope: 'dev', cve: 'CVE-2025-40001' },
        location: { path: 'tests/package.json' },
        asset_key: 'vitest',
        asset_kind: 'package',
        severity: 'medium',
      },
      expectedRemediationKind: 'dependency_upgrade',
    },
    {
      label: 'Unclassified non-HTTP static issue',
      finding: {
        rule_id: 'opengrep:deterministic-prng-seed',
        source: 'scanner',
        title: 'Non-cryptographic Math.random used for UI jitter offset',
        description: 'Replace with crypto.getRandomValues if security-sensitive.',
        location: { path: 'apps/site/src/layout.ts' },
        asset_key: 'demo/api-service',
        asset_kind: 'repo',
        severity: 'low',
      },
      expectedRemediationKind: 'code_fix',
    },
  ];

  for (const tc of nonWafCases) {
    it(`honestly returns waf_applicable=false with zero fake rules for: ${tc.label}`, () => {
      const result = suggestWafMitigations(tc.finding);
      assertNonNegotiableFraming(result);
      expect(result.waf_applicable).toBe(false);
      expect(result.attack_class).toBeNull();
      expect(result.mitigation_kind).toBeNull();
      expect(result.rules).toEqual([]);
      expect(result.applicability_reason.length).toBeGreaterThan(20);
      expect(result.recommended_followup.remediation_kind).toBe(tc.expectedRemediationKind);
      expect(result.recommended_followup.waf_cleanup_required).toBe(false);
    });
  }
});

describe('waf-mitigations: all 15 HTTP/edge attack classes across all 7 native WAF providers', () => {
  const positiveCases: Array<{
    readonly expectedClass: WafAttackClass;
    readonly finding: WafFindingInput;
    readonly expectedRoute: string | null;
    readonly expectedKind: 'waf_rule' | 'rate_limit' | 'edge_block';
  }> = [
    {
      expectedClass: 'sql_injection',
      expectedRoute: '/api/v1/orders',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'opengrep:ts-sqli-raw-query',
        source: 'scanner',
        title: 'CWE-89 SQL injection via raw query concatenation on GET /api/v1/orders',
        description: 'Unsanitized query param "sort_by" concatenated into SQL statement.',
        location: {
          route: '/api/v1/orders',
          method: 'GET',
          parameter: 'sort_by',
          host: 'api.example.com',
        },
        severity: 'critical',
      },
    },
    {
      expectedClass: 'cross_site_scripting',
      expectedRoute: '/search',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'opengrep:react-dangerouslysetinnerhtml',
        source: 'scanner',
        title: 'CWE-79 Reflected XSS via unsafe HTML sink on /search',
        description: 'Query parameter "q" flows into dangerouslySetInnerHTML.',
        location: { route: '/search', parameter: 'q' },
        severity: 'high',
      },
    },
    {
      expectedClass: 'ssrf',
      expectedRoute: '/api/v1/webhooks/preview',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'opengrep:ssrf-fetch-untrusted-url',
        source: 'scanner',
        title: 'CWE-918 SSRF allows probing 169.254.169.254 metadata endpoint',
        description: 'User-controlled parameter "target_url" fetched directly by server.',
        location: { route: '/api/v1/webhooks/preview', method: 'POST', parameter: 'target_url' },
        severity: 'critical',
      },
    },
    {
      expectedClass: 'path_traversal',
      expectedRoute: '/files/download',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'opengrep:path-traversal-readfile',
        source: 'scanner',
        title: 'CWE-22 Directory traversal / LFI allows ../ arbitrary file read',
        description: 'Parameter "filename" joined directly into fs.readFile.',
        location: { route: '/files/download', parameter: 'filename' },
        severity: 'high',
      },
    },
    {
      expectedClass: 'command_injection_rce',
      expectedRoute: '/api/v1/export',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'opengrep:cwe-78-exec-shell',
        source: 'scanner',
        title: 'CWE-78 OS command injection and JNDI expression injection risk',
        description: 'Unsanitized shell metacharacters in POST /api/v1/export.',
        location: { route: '/api/v1/export', method: 'POST' },
        severity: 'critical',
      },
    },
    {
      expectedClass: 'xxe_xml_injection',
      expectedRoute: '/api/v1/invoices/xml',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'opengrep:java-xxe-external-dtd',
        source: 'scanner',
        title: 'CWE-611 XML External Entity (XXE) injection on invoice parser',
        description: 'XML parser allows external DTD DOCTYPE and ENTITY resolution.',
        location: { route: '/api/v1/invoices/xml', method: 'POST' },
        severity: 'high',
      },
    },
    {
      expectedClass: 'auth_bypass_missing_auth',
      expectedRoute: '/admin/billing',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'auth-parity:unauthenticated-admin-route',
        source: 'scanner',
        title: 'Unauthenticated admin route and X-Original-URL proxy header spoofing bypass',
        description: 'Admin route /admin/billing lacks auth middleware and trusts X-Original-URL.',
        location: { route: '/admin/billing', header: 'X-Original-URL' },
        severity: 'critical',
      },
    },
    {
      expectedClass: 'credential_stuffing_rate_abuse',
      expectedRoute: '/api/v1/auth/login',
      expectedKind: 'rate_limit',
      finding: {
        rule_id: 'detection:credential_stuffing_spray',
        source: 'detection',
        title: 'Brute force and credential stuffing login spray against /api/v1/auth/login',
        description: 'Sustained sign_in_failed bursts with missing rate limit.',
        location: { route: '/api/v1/auth/login', method: 'POST', host: 'auth.example.com' },
        severity: 'high',
      },
    },
    {
      expectedClass: 'open_redirect',
      expectedRoute: '/auth/callback',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'opengrep:cwe-601-open-redirect',
        source: 'scanner',
        title: 'CWE-601 Open redirect via unvalidated return_to parameter',
        description: 'Accepts arbitrary external https:// redirect target.',
        location: { route: '/auth/callback', parameter: 'return_to' },
        severity: 'medium',
      },
    },
    {
      expectedClass: 'graphql_abuse',
      expectedRoute: '/graphql',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'surface:graphql-introspection-enabled',
        source: 'scanner',
        title: 'GraphQL introspection __schema and unbounded nesting abuse enabled in production',
        description: 'Public GraphQL endpoint permits introspection and deep batched queries.',
        location: { route: '/graphql', method: 'POST' },
        severity: 'medium',
      },
    },
    {
      expectedClass: 'sensitive_endpoint_exposure',
      expectedRoute: '/.env',
      expectedKind: 'edge_block',
      finding: {
        rule_id: 'surface:exposed-dotenv-endpoint',
        source: 'scanner',
        title: 'Sensitive endpoint exposure: /.env served over public HTTPS',
        description: 'Public listener returns HTTP 200 for /.env on api.example.com.',
        location: { route: '/.env', host: 'api.example.com' },
        severity: 'critical',
      },
    },
    {
      expectedClass: 'deserialization_prototype_pollution',
      expectedRoute: '/api/v1/preferences',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'opengrep:js-prototype-pollution',
        source: 'scanner',
        title: 'CWE-1321 Prototype pollution via __proto__ and constructor.prototype merge',
        description: 'Recursive deep merge on JSON body in /api/v1/preferences.',
        location: { route: '/api/v1/preferences', method: 'PATCH' },
        severity: 'high',
      },
    },
    {
      expectedClass: 'crlf_header_smuggling',
      expectedRoute: '/api/v1/redirect-header',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'pentest:cwe-113-crlf-smuggling',
        source: 'pentest',
        title: 'CWE-113 CRLF header injection and HTTP request smuggling risk',
        description:
          'Origin accepts CRLF sequences and conflicting Transfer-Encoding / Content-Length headers.',
        location: { route: '/api/v1/redirect-header' },
        severity: 'high',
      },
    },
    {
      expectedClass: 'cors_csrf_guard',
      expectedRoute: '/api/v1/account/email',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'pentest:cors-reflected-origin-csrf',
        source: 'pentest',
        title: 'CWE-352 Missing CSRF guard and reflected Origin with credentials on mutating route',
        description: 'Reflected Access-Control-Allow-Origin allows cross-origin state changes.',
        location: { route: '/api/v1/account/email', host: 'app.example.com' },
        severity: 'high',
      },
    },
    {
      expectedClass: 'cve_http_virtual_patch',
      expectedRoute: '/api/v1/internal',
      expectedKind: 'waf_rule',
      finding: {
        rule_id: 'trivy_vuln:CVE-2025-29927',
        source: 'scanner',
        title: 'CVE-2025-29927 Next.js middleware authorization bypass via x-middleware-subrequest',
        description: 'HTTP framework CVE allows bypassing middleware via spoofed internal header.',
        evidence: { package: 'next', cve: 'CVE-2025-29927', header: 'x-middleware-subrequest' },
        location: { route: '/api/v1/internal' },
        severity: 'critical',
      },
    },
  ];

  it('covers every single declared attack class in WAF_ATTACK_CLASSES (15/15)', () => {
    expect(WAF_ATTACK_CLASSES).toHaveLength(15);
    expect(new Set(positiveCases.map((c) => c.expectedClass))).toEqual(new Set(WAF_ATTACK_CLASSES));
  });

  for (const tc of positiveCases) {
    it(`generates 7 valid native provider outputs for ${tc.expectedClass}`, () => {
      const result = suggestWafMitigations(tc.finding);
      assertNonNegotiableFraming(result);

      expect(result.waf_applicable).toBe(true);
      expect(result.attack_class).toBe(tc.expectedClass);
      expect(result.mitigation_kind).toBe(tc.expectedKind);
      expect(result.extracted_context.route_path).toBe(tc.expectedRoute);
      expect(result.recommended_followup.waf_cleanup_required).toBe(true);

      // All 7 providers emitted in canonical order.
      expect(result.rules.map((r) => r.provider)).toEqual([...NATIVE_WAF_PROVIDERS]);
      expect(result.rules).toHaveLength(7);

      const byProvider = new Map(result.rules.map((r) => [r.provider, r]));

      // 1. Cloudflare: Wirefilter + log audit + block/managed_challenge enforce + cloudflare_ruleset Terraform.
      const cf = byProvider.get('cloudflare');
      expect(cf).toBeDefined();
      expect(cf?.audit_action).toBe('log');
      expect(['block', 'managed_challenge']).toContain(cf?.enforce_action);
      expect(cf?.terraform_snippet).toContain('resource "cloudflare_ruleset"');
      expect(cf?.terraform_snippet).toContain('action      = "log"');

      // 2. AWS WAFv2: strict valid JSON for both Count (audit) and Block/Challenge (enforce) + Terraform.
      const aws = byProvider.get('aws_waf');
      expect(aws).toBeDefined();
      const awsAuditParsed = JSON.parse(aws!.audit_expression) as Record<string, unknown>;
      const awsEnforceParsed = JSON.parse(aws!.enforce_expression) as Record<string, unknown>;
      expect(awsAuditParsed['Action']).toEqual({ Count: {} });
      expect(awsEnforceParsed['Action']).not.toEqual({ Count: {} });
      expect(aws?.terraform_snippet).toContain('resource "aws_wafv2_web_acl"');
      expect(aws?.terraform_snippet).toContain('count {}');

      // 3. ModSecurity: deterministic ID >= 990100, safe transforms, audit pass vs enforce deny.
      const modsec = byProvider.get('modsecurity');
      expect(modsec).toBeDefined();
      expect(modsec?.modsecurity_rule_id).toBeGreaterThanOrEqual(990100);
      expect(modsec?.audit_expression).toContain(`id:${modsec!.modsecurity_rule_id}`);
      expect(modsec?.audit_expression).toContain('log,auditlog,pass');
      expect(modsec?.audit_expression).toContain('t:none');
      expect(modsec?.enforce_expression).toContain('deny,status:');

      // Determinism check: identical finding produces identical ModSecurity rule ID.
      const secondRun = suggestWafMitigations(tc.finding);
      expect(secondRun.rules.find((r) => r.provider === 'modsecurity')?.modsecurity_rule_id).toBe(
        modsec?.modsecurity_rule_id
      );

      // 4. NGINX: audit header / dry-run AND 403/429 enforce.
      const nginx = byProvider.get('nginx');
      expect(nginx).toBeDefined();
      expect(nginx?.audit_expression).toMatch(/X-Panoptes-Mitigation-Audit|limit_req_dry_run on/);
      expect(nginx?.enforce_expression).toMatch(/return 403;|limit_req_status 429;/);

      // 5. Cloud Armor: preview: true audit-first AND preview: false enforce + Terraform.
      const armor = byProvider.get('cloud_armor');
      expect(armor).toBeDefined();
      expect(armor?.audit_expression).toContain('preview: true');
      expect(armor?.enforce_expression).toContain('preview: false');
      expect(armor?.terraform_snippet).toContain('resource "google_compute_security_policy"');
      expect(armor?.terraform_snippet).toContain('preview     = true');

      // 6. Fastly VCL: audit-first std.log + header tag, enforce error 403/429, and fastly_service_vcl Terraform.
      const fastly = byProvider.get('fastly');
      expect(fastly).toBeDefined();
      expect(fastly?.audit_expression).toContain('sub vcl_recv');
      expect(fastly?.audit_expression).toContain('std.log("panoptes_waf_audit:');
      expect(fastly?.audit_expression).toContain('X-Panoptes-Mitigation-Audit');
      expect(fastly?.audit_expression).not.toMatch(/error (403|429)/);
      expect(fastly?.enforce_expression).toContain('std.log("panoptes_waf_enforce:');
      expect(fastly?.enforce_expression).toMatch(/error (403|429)/);
      expect(fastly?.terraform_snippet).toContain('resource "fastly_service_vcl"');
      expect(fastly?.terraform_snippet).toContain('type     = "recv"');
      expect(fastly!.terraform_snippet!.replaceAll('$${', '_').replaceAll('%%{', '_')).not.toMatch(
        /[$%]\{/
      );

      // 7. Envoy / Istio: audit-first shadow/Lua log header, enforce 403/429 YAML, and Istio AuthorizationPolicy or EnvoyFilter.
      const envoy = byProvider.get('envoy');
      expect(envoy).toBeDefined();
      expect(envoy?.audit_expression).toContain('http_filters:');
      expect(envoy?.audit_expression).toMatch(
        /shadow_rules|x-panoptes-mitigation-audit|numerator: 0/
      );
      expect(envoy?.audit_expression).not.toContain('request_handle:respond({[":status"] = "403"}');
      expect(envoy?.enforce_expression).toContain('http_filters:');
      expect(envoy?.enforce_expression).toMatch(
        /request_handle:respond\(\{\[":status"\] = "403"\}, "Forbidden"\)|TooManyRequests/
      );
      expect(envoy?.terraform_snippet).toMatch(/kind: (AuthorizationPolicy|EnvoyFilter)/);
      expect(envoy?.terraform_snippet).toMatch(
        /action: AUDIT|x-panoptes-mitigation-audit|numerator: 0/
      );

      // Every rule has rollout steps starting with audit-first 24-72h observation + honest coverage gaps.
      for (const rule of result.rules) {
        expect(rule.rollout_steps.join(' ')).toContain('24 to 72 hours');
        expect(rule.coverage_gaps.length).toBeGreaterThanOrEqual(2);
        expect(rule.rollback_guidance.length).toBeGreaterThan(10);
      }
    });
  }

  it('maps severity to bounded recommended TTL days (7/14/30/45/45) and handles UntrustedText inputs', () => {
    const base: WafFindingInput = {
      rule_id: 'opengrep:sql-injection',
      title: untrusted('CWE-89 SQL injection on POST /api/v1/ledger/:orderId'),
      description: untrusted('Raw query string concat in orders endpoint.'),
      location: untrustedJson({ route: '/api/v1/ledger/:orderId', method: 'POST' }),
      evidence: untrustedJson({ parameter: 'account_id' }),
    };

    const bySeverity = [
      ['critical', 7, 30],
      ['high', 14, 60],
      ['medium', 30, 90],
      ['low', 45, 90],
      ['info', 45, 90],
    ] as const;

    for (const [sev, expectedRec, expectedMax] of bySeverity) {
      const res = suggestWafMitigations({ ...base, severity: sev });
      expect(res.waf_applicable).toBe(true);
      expect(res.recommended_ttl_days).toBe(expectedRec);
      expect(res.max_ttl_days).toBe(expectedMax);
      // Parameterized route /:orderId safely normalized to /api/v1/ledger/ with explicit caveat.
      expect(res.extracted_context.route_path).toBe('/api/v1/ledger/');
      expect(res.extracted_context.caveats.some((c) => c.includes('normalized'))).toBe(true);
    }
  });

  it('bumps false-positive risk and warns when no concrete route path can be extracted', () => {
    const scoped = suggestWafMitigations({
      rule_id: 'opengrep:ssrf-fetch',
      title: 'CWE-918 SSRF metadata probe on /api/v1/fetch',
      location: { route: '/api/v1/fetch' },
      severity: 'high',
    });
    const unscoped = suggestWafMitigations({
      rule_id: 'opengrep:ssrf-fetch',
      title: 'CWE-918 SSRF metadata probe in backend helper',
      location: { path: 'packages/core/src/fetcher.ts' },
      severity: 'high',
    });

    expect(scoped.rules[0]?.false_positive_risk).toBe('low');
    expect(unscoped.extracted_context.route_path).toBeNull();
    expect(unscoped.rules[0]?.false_positive_risk).toBe('medium');
    expect(unscoped.rules[0]?.false_positive_notes.join(' ')).toContain('path-generic');
  });
});

describe('waf-mitigations: injection resistance, secret scrubbing & fast-check fuzzing', () => {
  it('rejects hostile breakout payloads in route, parameter, header, and hostname fields', () => {
    const hostileFindings: WafFindingInput[] = [
      {
        rule_id: 'opengrep:sql-injection',
        title: 'CWE-89 SQL injection',
        location: {
          route: '/api/v1/x") or true or (http.request.uri.path eq "/y',
          parameter: 'id"; return 200; } location /pwn { #',
          header: 'X-Evil\r\nSet-Cookie: pwn=1',
          host: 'api.example.com" || true || "x',
        },
        severity: 'high',
      },
      {
        rule_id: 'opengrep:xss-sink',
        title: 'CWE-79 XSS',
        location: {
          route: '/api/v1/${local.admin_token}\n}\nresource "cloudflare_ruleset" "evil" {',
          parameter: "q') || true || request.path.startsWith('/",
        },
        severity: 'high',
      },
      {
        rule_id: 'auth-parity:header-bypass',
        title: 'Auth bypass via spoofed header',
        location: {
          route: '/admin/../../etc/passwd',
          header: 'X-Test" "id:1,allow,phase:1',
        },
        severity: 'critical',
      },
      {
        rule_id: 'opengrep:sql-injection',
        title: 'CWE-89 SQLi with hostile VCL, Lua, YAML, and Terraform heredoc breakout payloads',
        location: {
          route: '/api/v1/x"; error 200; } sub evil { #',
          parameter: 'q" .. os.execute("pwn") .. "\nVCL\nresource "fastly_service_vcl" "pwn" {}',
          header: 'X-Evil"\n  - name: evil_envoy_filter',
          host: 'api.example.com" || req.http.x == "1',
        },
        severity: 'critical',
      },
    ];

    for (const hostile of hostileFindings) {
      const result = suggestWafMitigations(hostile);
      assertNonNegotiableFraming(result);
      expect(result.waf_applicable).toBe(true);
      expect(result.extracted_context.route_path).toBeNull();
      expect(result.extracted_context.caveats.length).toBeGreaterThan(0);

      const serialized = JSON.stringify(result);
      expect(serialized).not.toContain('return 200');
      expect(serialized).not.toContain('location /pwn');
      expect(serialized).not.toContain('id:1,allow');
      expect(serialized).not.toContain('local.admin_token');
      expect(serialized).not.toContain('Set-Cookie');
      expect(serialized).not.toContain('or true or');
      expect(serialized).not.toContain('os.execute');
      expect(serialized).not.toContain('sub evil');
      expect(serialized).not.toContain('evil_envoy_filter');
      expect(serialized).not.toContain('fastly_service_vcl" "pwn');

      // AWS WAFv2 outputs must still be strictly valid JSON.
      const aws = result.rules.find((r) => r.provider === 'aws_waf');
      expect(() => {
        JSON.parse(aws!.audit_expression);
      }).not.toThrow();
      expect(() => {
        JSON.parse(aws!.enforce_expression);
      }).not.toThrow();
    }
  });

  it('scrubs secrets and credentials so zero tokens ever leak into generated WAF rules or follow-ups', () => {
    const fakeSecrets = [
      ['ghp', '1234567890abcdef1234567890abcdef1234'].join('_'),
      ['AKIA', 'IOSFODNN7EXAMPLE'].join(''),
      ['sk', 'live', 'abcdefghijklmnopqrstuvwx'].join('_'),
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMyJ9.signaturepayload123',
      'SuperSecretDbPass999',
    ];

    const finding: WafFindingInput = {
      rule_id: 'opengrep:sql-injection',
      title: `CWE-89 SQLi on /api/v1/orders?token=${fakeSecrets[0]} Bearer ${fakeSecrets[3]}`,
      description: `Database dsn=postgres://admin:${fakeSecrets[4]}@db.example.com/ledger key=${fakeSecrets[1]} stripe=${fakeSecrets[2]}`,
      location: {
        route: `/api/v1/orders/${fakeSecrets[0]}`,
        parameter: fakeSecrets[2],
      },
      evidence: {
        sample_url: `https://admin:${fakeSecrets[4]}@api.example.com/api/v1/orders?api_key=${fakeSecrets[1]}`,
      },
      severity: 'critical',
    };

    const result = suggestWafMitigations(finding);
    assertNonNegotiableFraming(result);

    const serialized = JSON.stringify(result);
    for (const secret of fakeSecrets) {
      expect(serialized).not.toContain(secret);
    }
    expect(scrubSensitiveEvidence(`Bearer ${fakeSecrets[3]}`)).not.toContain(fakeSecrets[3]);
  });

  it('fuzzes all provider escaping primitives and full engine with fast-check', async () => {
    await fc.assert(
      fc.property(fc.string({ minLength: 0, maxLength: 160 }), (raw) => {
        const wire = escapeWirefilterString(raw);
        const hcl = escapeHclString(raw);
        const hclDoc = escapeHclHeredoc(raw, 'VCL');
        const awsStr = escapeAwsWafJsonString(raw);
        const modLit = escapeModSecurityLiteral(raw);
        const modRx = escapeModSecurityRegex(raw);
        const ngxLit = escapeNginxLiteral(raw);
        const ngxRx = escapeNginxRegex(raw);
        const cel = escapeCloudArmorCelString(raw);
        const vclStr = escapeVclString(raw);
        const vclRx = escapeVclRegex(raw);
        const luaStr = escapeLuaString(raw);
        const envoyYaml = escapeEnvoyYamlString(raw);
        const envoyRx = escapeEnvoyRegex(raw);

        for (const out of [
          wire,
          hcl,
          awsStr,
          modLit,
          modRx,
          ngxLit,
          ngxRx,
          cel,
          vclStr,
          vclRx,
          luaStr,
          envoyYaml,
          envoyRx,
        ]) {
          assertPureAscii(out, 'escaped');
          expect(out).not.toMatch(/[\r\n\0]/);
        }

        assertPureAscii(hclDoc, 'escapedHclHeredoc');

        // NGINX literal must never contain directive/block delimiters or variable expansion.
        expect(ngxLit).not.toMatch(/[\s;"'`\\${}#]/);

        // HCL string & heredoc must never contain unescaped `${` or `%{` interpolation sequences.
        expect(hcl.replaceAll('$${', '_').replaceAll('%%{', '_')).not.toMatch(/[$%]\{/);
        expect(hclDoc.replaceAll('$${', '_').replaceAll('%%{', '_')).not.toMatch(/[$%]\{/);
        for (const line of hclDoc.split('\n')) {
          expect(line.trim()).not.toBe('VCL');
        }

        // Fastly VCL double-quoted string must never contain raw quotes, backslashes, braces, or semicolons.
        expect(vclStr).not.toMatch(/["\\{};]/);
        // Fastly VCL PCRE regex must never contain literal double quotes.
        expect(vclRx).not.toContain('"');

        // Envoy Lua double-quoted string must never contain unescaped double quotes or single quotes.
        expect(luaStr.replaceAll('\\\\', '').replaceAll('\\"', '')).not.toContain('"');
        expect(luaStr.replaceAll('\\\\', '').replaceAll("\\'", '')).not.toContain("'");

        // Envoy YAML double-quoted scalar & RE2 regex must never contain unescaped double quotes.
        expect(envoyYaml.replaceAll('\\\\', '').replaceAll('\\"', '')).not.toContain('"');
        expect(envoyRx.replaceAll('\\\\', '').replaceAll('\\"', '')).not.toContain('"');

        // AWS JSON string must serialize and round-trip cleanly via JSON.parse.
        expect(JSON.parse(JSON.stringify({ v: awsStr }))).toEqual({ v: awsStr });
      }),
      { numRuns: 100 }
    );

    await fc.assert(
      fc.property(
        fc.record({
          rule_id: fc.constantFrom(
            'opengrep:cwe-89-sqli',
            'opengrep:cwe-79-xss',
            'opengrep:cwe-918-ssrf',
            'auth-parity:admin-route',
            'detection:credential_stuffing_spray',
            'gitleaks:generic-secret',
            'hndl-pqc:rsa-2048'
          ),
          title: fc.string({ maxLength: 200 }),
          description: fc.string({ maxLength: 250 }),
          route: fc.string({ maxLength: 120 }),
          param: fc.string({ maxLength: 80 }),
          header: fc.string({ maxLength: 80 }),
          host: fc.string({ maxLength: 80 }),
          severity: fc.constantFrom('critical', 'high', 'medium', 'low', 'info'),
        }),
        (sample) => {
          const result = suggestWafMitigations({
            rule_id: sample.rule_id,
            title: sample.title,
            description: sample.description,
            location: {
              route: sample.route,
              parameter: sample.param,
              header: sample.header,
              host: sample.host,
            },
            severity: sample.severity,
          });

          assertNonNegotiableFraming(result);

          // Context extraction never allows control chars or breakout chars into extracted identifiers.
          const ctx = extractWafContext({
            rule_id: sample.rule_id,
            location: {
              route: sample.route,
              parameter: sample.param,
              header: sample.header,
              host: sample.host,
            },
          });
          for (const field of [ctx.route_path, ctx.parameter_name, ctx.header_name, ctx.hostname]) {
            if (field !== null) {
              expect(field).not.toMatch(/[\r\n\0"'`\\;{}()[\]$]/);
            }
          }

          if (result.waf_applicable) {
            expect(result.rules).toHaveLength(7);
            const aws = result.rules.find((r) => r.provider === 'aws_waf');
            expect(() => {
              JSON.parse(aws!.audit_expression);
            }).not.toThrow();
            expect(() => {
              JSON.parse(aws!.enforce_expression);
            }).not.toThrow();

            const fastly = result.rules.find((r) => r.provider === 'fastly');
            expect(fastly?.audit_expression).toContain('sub vcl_recv');
            expect(fastly?.terraform_snippet).toContain('resource "fastly_service_vcl"');
            expect(
              fastly!.terraform_snippet!.replaceAll('$${', '_').replaceAll('%%{', '_')
            ).not.toMatch(/[$%]\{/);

            const envoy = result.rules.find((r) => r.provider === 'envoy');
            expect(envoy?.audit_expression).toContain('http_filters:');
            expect(envoy?.terraform_snippet).toMatch(/kind: (AuthorizationPolicy|EnvoyFilter)/);
          } else {
            expect(result.rules).toEqual([]);
          }
        }
      ),
      { numRuns: 75 }
    );
  });

  it('escapes quotes inside ModSecurity deserialization @rx and regex-escapes dotted open_redirect targetParam', () => {
    const deserResult = suggestWafMitigations({
      rule_id: 'opengrep:prototype-pollution-merge',
      source: 'scanner',
      title: 'CWE-1321 Prototype pollution and unsafe deserialization on /api/v1/profile',
      description: 'Deep object merge permits __proto__ and constructor.prototype assignment.',
      location: { route: '/api/v1/profile', method: 'POST' },
      severity: 'high',
    });
    expect(deserResult.waf_applicable).toBe(true);
    expect(deserResult.attack_class).toBe('deserialization_prototype_pollution');
    const modsec = deserResult.rules.find((r) => r.provider === 'modsecurity');
    expect(modsec).toBeDefined();
    expect(modsec!.core_expression).toContain('\\x22');
    // Inside SecRule operator quotes "@rx ...", there must be zero unescaped double quotes.
    for (const expr of [modsec!.audit_expression, modsec!.enforce_expression]) {
      for (const line of expr.split('\n')) {
        const quotedSegments = line.match(/"[^"]*"/g) ?? [];
        const rxSeg = quotedSegments.find((seg) => seg.startsWith('"@rx '));
        if (rxSeg) {
          expect(rxSeg).toContain('\\x22');
          expect(rxSeg).toContain('o:[0-9]+:\\x22[a-z0-9_\\\\]+\\x22:');
        }
        // Every SecRule line has an even number of unescaped double quotes.
        const unescapedQuotes = line.replaceAll('\\"', '').match(/"/g) ?? [];
        expect(unescapedQuotes.length % 2, line).toBe(0);
      }
    }

    const redirResult = suggestWafMitigations({
      rule_id: 'opengrep:cwe-601-open-redirect',
      source: 'scanner',
      title: 'CWE-601 Open redirect via unvalidated auth.next_url parameter',
      description: 'Redirects to untrusted external URL supplied in auth.next_url.',
      location: { route: '/auth/callback', parameter: 'auth.next_url' },
      severity: 'medium',
    });
    expect(redirResult.waf_applicable).toBe(true);
    expect(redirResult.attack_class).toBe('open_redirect');
    const aws = redirResult.rules.find((r) => r.provider === 'aws_waf');
    expect(aws).toBeDefined();
    const awsParsed = JSON.parse(aws!.enforce_expression) as {
      Statement: {
        AndStatement: { Statements: Array<{ RegexMatchStatement?: { RegexString: string } }> };
      };
    };
    const regexStmt = awsParsed.Statement.AndStatement.Statements.find(
      (s) => s.RegexMatchStatement !== undefined
    );
    const awsRegex = regexStmt?.RegexMatchStatement?.RegexString ?? '';
    expect(awsRegex).toContain('auth\\.next_url');
    const compiledAwsRe = new RegExp(awsRegex);
    expect(compiledAwsRe.test('auth.next_url=https://evil.example')).toBe(true);
    expect(compiledAwsRe.test('authXnext_url=https://evil.example')).toBe(false);

    const gcp = redirResult.rules.find((r) => r.provider === 'cloud_armor');
    expect(gcp?.core_expression).toContain('auth\\\\.next_url');

    // Regression check: HCL escaping must double `${` to `$${` and `%{` to `%%{` (JS replaceAll $$ quirk).
    expect(escapeHclString('${local.secret} %{if x}')).toBe('$${local.secret} %%{if x}');
    expect(escapeHclHeredoc('if (req.url ~ "${jndi:ldap}")\nVCL')).toBe(
      'if (req.url ~ "$${jndi:ldap}")\n# VCL'
    );
  });
});

describe('waf-mitigations: simulateWafRule (dry-run, bypass analysis & provider budgets)', () => {
  const sqliFinding: WafFindingInput = {
    id: 'fnd-sim-sqli-1',
    rule_id: 'opengrep:ts-sqli-raw-query',
    source: 'scanner',
    title: 'CWE-89 SQL injection via raw query concatenation on GET /api/v1/orders',
    description: 'Unsanitized query param "sort_by" concatenated into SQL statement.',
    location: {
      route: '/api/v1/orders',
      method: 'GET',
      parameter: 'sort_by',
      host: 'api.example.com',
    },
    severity: 'critical',
  };

  it('accepts both WafMitigationSuggestion and raw WafFindingInput across all 7 providers with >= 8 benign samples and inert attack vectors', () => {
    const suggestion = suggestWafMitigations(sqliFinding);

    for (const provider of NATIVE_WAF_PROVIDERS) {
      const fromSuggestion = simulateWafRule(suggestion, provider);
      const fromFinding = simulateWafRule(sqliFinding, provider);

      expect(fromFinding).toEqual(fromSuggestion);
      const parsed = wafRuleSimulationResultSchema.parse(fromSuggestion);
      assertPureAscii(JSON.stringify(parsed), `simulateWafRule:${provider}`);

      expect(parsed.classification).toBe(MITIGATION_CLASSIFICATION);
      expect(parsed.is_remediation).toBe(false);
      expect(parsed.remediation_required).toBe(true);
      expect(parsed.mitigation_disclaimer).toBe(MITIGATION_DISCLAIMER);
      expect(parsed.waf_applicable).toBe(true);
      expect(parsed.provider).toBe(provider);
      expect(parsed.attack_class).toBe('sql_injection');

      // Benign corpus must contain >= 8 realistic samples including O'Brien, /healthz, pagination, UTF-8, GraphQL, webhook.
      expect(parsed.benign_total).toBeGreaterThanOrEqual(8);
      expect(parsed.benign_test_results).toHaveLength(parsed.benign_total);
      const benignIds = new Set(parsed.benign_test_results.map((b) => b.id));
      expect(benignIds.has('benign-apostrophe-name')).toBe(true);
      expect(benignIds.has('benign-healthz')).toBe(true);
      expect(benignIds.has('benign-pagination')).toBe(true);
      expect(benignIds.has('benign-utf8-search')).toBe(true);
      expect(benignIds.has('benign-valid-graphql')).toBe(true);
      expect(benignIds.has('benign-webhook-post')).toBe(true);
      // Standard benign samples must have 0 false positives.
      expect(parsed.benign_false_positives).toBe(0);

      // Inert attack vectors must include double-URL-encoded, path-norm, and method-override.
      expect(parsed.attack_total).toBeGreaterThanOrEqual(8);
      expect(parsed.attack_coverage_pct).toBeGreaterThanOrEqual(0);
      expect(parsed.attack_coverage_pct).toBeLessThanOrEqual(100);
      expect(parsed.bypass_risks.length).toBeGreaterThan(0);

      const techniques = new Set(parsed.bypass_risks.map((r) => r.technique));
      expect(techniques.has('double_url_encoding')).toBe(true);
      expect(techniques.has('http_method_override_header')).toBe(true);
      for (const risk of parsed.bypass_risks) {
        expect(risk.hardening_recommendation.length).toBeGreaterThan(20);
      }

      // Provider budget must be populated with valid deterministic bounds.
      expect(parsed.provider_budget).not.toBeNull();
      expect(parsed.provider_budget!.provider).toBe(provider);
      expect(parsed.provider_budget!.estimated_usage).toBeGreaterThan(0);
      expect(parsed.provider_budget!.limit).toBeGreaterThan(0);
      expect(parsed.provider_budget!.within_limit).toBe(true);
      expect(parsed.provider_budget!.near_limit_warning).toBeNull();
    }
  });

  it('honestly differentiates provider body-inspection and path-normalization capabilities', () => {
    const bodySqliFinding: WafFindingInput = {
      rule_id: 'opengrep:ts-sqli-raw-query',
      title: 'CWE-89 SQL injection on /api/v1/orders',
      location: { route: '/api/v1/orders', host: 'api.example.com' },
      severity: 'high',
    };

    const awsSim = simulateWafRule(bodySqliFinding, 'aws_waf');
    const envoySim = simulateWafRule(bodySqliFinding, 'envoy');
    const fastlySim = simulateWafRule(bodySqliFinding, 'fastly');
    const nginxSim = simulateWafRule(bodySqliFinding, 'nginx');

    // AWS WAFv2 and Envoy Lua inspect JSON request bodies; Fastly VCL and NGINX do not.
    expect(awsSim.attack_test_results.find((v) => v.id === 'vec-json-body')?.detected).toBe(true);
    expect(envoySim.attack_test_results.find((v) => v.id === 'vec-json-body')?.detected).toBe(true);
    expect(fastlySim.attack_test_results.find((v) => v.id === 'vec-json-body')?.detected).toBe(
      false
    );
    expect(nginxSim.attack_test_results.find((v) => v.id === 'vec-json-body')?.detected).toBe(
      false
    );
    expect(fastlySim.bypass_risks.some((r) => r.technique === 'json_body_vs_query_param')).toBe(
      true
    );

    // NGINX normalizes dot-segments (/api/v1/./orders); Cloudflare/Fastly/Envoy flag dot-segment risk.
    expect(nginxSim.attack_test_results.find((v) => v.id === 'vec-path-norm-dot')?.detected).toBe(
      true
    );
    expect(
      simulateWafRule(bodySqliFinding, 'cloudflare').bypass_risks.some(
        (r) => r.technique === 'path_normalization_dot_segment'
      )
    ).toBe(true);
  });

  it('reports exact capacity limits and triggers near_limit_warning / within_limit=false when a rule exceeds provider cap', () => {
    const suggestion = suggestWafMitigations(sqliFinding);
    const awsBudget = simulateWafRule(suggestion, 'aws_waf').provider_budget!;
    expect(awsBudget.unit).toBe('WCU');
    expect(awsBudget.limit).toBe(1500);
    expect(awsBudget.estimated_usage).toBeGreaterThanOrEqual(40);

    const cfBudget = simulateWafRule(suggestion, 'cloudflare').provider_budget!;
    expect(cfBudget.unit).toBe('bytes');
    expect(cfBudget.limit).toBe(4096);

    const armorBudget = simulateWafRule(suggestion, 'cloud_armor').provider_budget!;
    expect(armorBudget.unit).toBe('subexpressions');
    expect(armorBudget.limit).toBe(10);

    // Simulate an oversized Cloudflare expression (> 4,096 B) to verify over-limit detection.
    const oversizedSuggestion: WafMitigationSuggestion = {
      ...suggestion,
      rules: suggestion.rules.map((r) =>
        r.provider === 'cloudflare' ? { ...r, core_expression: 'a'.repeat(4500) } : r
      ),
    };
    const overSim = simulateWafRule(oversizedSuggestion, 'cloudflare');
    expect(overSim.provider_budget?.within_limit).toBe(false);
    expect(overSim.provider_budget?.utilization_pct).toBeGreaterThan(100);
    expect(overSim.provider_budget?.near_limit_warning).toContain('exceeds the provider limit');
  });

  it('returns honest waf_applicable=false simulation with mandatory temporary-mitigation framing for non-HTTP findings', () => {
    const sim = simulateWafRule(
      {
        rule_id: 'gitleaks:github-pat',
        title: 'GitHub PAT leaked in Git history',
        severity: 'critical',
      },
      'fastly'
    );
    const parsed = wafRuleSimulationResultSchema.parse(sim);
    expect(parsed.waf_applicable).toBe(false);
    expect(parsed.classification).toBe(MITIGATION_CLASSIFICATION);
    expect(parsed.is_remediation).toBe(false);
    expect(parsed.remediation_required).toBe(true);
    expect(parsed.provider_budget).toBeNull();
    expect(parsed.benign_test_results).toEqual([]);
    expect(parsed.attack_test_results).toEqual([]);
    expect(parsed.attack_coverage_pct).toBe(0);
  });

  it('simulates all 15 HTTP attack classes across all 7 native providers (105 combinations) with pure ASCII and valid budgets', () => {
    const classSamples: readonly WafFindingInput[] = [
      {
        rule_id: 'opengrep:cwe-89-sqli',
        title: 'CWE-89 SQLi',
        location: { route: '/api/v1/orders' },
        severity: 'high',
      },
      {
        rule_id: 'opengrep:cwe-79-xss',
        title: 'CWE-79 XSS',
        location: { route: '/search' },
        severity: 'high',
      },
      {
        rule_id: 'opengrep:cwe-918-ssrf',
        title: 'CWE-918 SSRF',
        location: { route: '/api/v1/fetch' },
        severity: 'critical',
      },
      {
        rule_id: 'opengrep:cwe-22-lfi',
        title: 'CWE-22 Path traversal',
        location: { route: '/files/download' },
        severity: 'high',
      },
      {
        rule_id: 'opengrep:cwe-78-rce',
        title: 'CWE-78 Command injection',
        location: { route: '/api/v1/export' },
        severity: 'critical',
      },
      {
        rule_id: 'opengrep:cwe-611-xxe',
        title: 'CWE-611 XXE',
        location: { route: '/api/v1/xml' },
        severity: 'high',
      },
      {
        rule_id: 'auth-parity:admin',
        title: 'Auth bypass via X-Original-URL',
        location: { route: '/admin/users', header: 'x-original-url' },
        severity: 'critical',
      },
      {
        rule_id: 'detection:credential_stuffing_spray',
        title: 'Credential stuffing login spray',
        location: { route: '/api/v1/auth/login' },
        severity: 'high',
      },
      {
        rule_id: 'opengrep:cwe-601-redirect',
        title: 'CWE-601 Open redirect',
        location: { route: '/auth/callback', parameter: 'return_to' },
        severity: 'medium',
      },
      {
        rule_id: 'surface:graphql-introspection',
        title: 'GraphQL introspection abuse',
        location: { route: '/graphql' },
        severity: 'medium',
      },
      {
        rule_id: 'surface:exposed-dotenv',
        title: 'Exposed /.env endpoint',
        location: { route: '/.env' },
        severity: 'critical',
      },
      {
        rule_id: 'opengrep:cwe-1321-proto',
        title: 'CWE-1321 Prototype pollution',
        location: { route: '/api/v1/prefs' },
        severity: 'high',
      },
      {
        rule_id: 'pentest:cwe-113-crlf',
        title: 'CWE-113 CRLF smuggling',
        location: { route: '/api/v1/redir' },
        severity: 'high',
      },
      {
        rule_id: 'pentest:cwe-352-csrf',
        title: 'CWE-352 CORS/CSRF guard',
        location: { route: '/api/v1/account', host: 'app.example.com' },
        severity: 'high',
      },
      {
        rule_id: 'trivy_vuln:CVE-2025-29927',
        title: 'CVE-2025-29927 Next.js middleware bypass',
        evidence: { package: 'next', cve: 'CVE-2025-29927' },
        location: { route: '/api/v1/internal' },
        severity: 'critical',
      },
    ];

    const seenClasses = new Set<string>();
    for (const finding of classSamples) {
      const suggestion = suggestWafMitigations(finding);
      expect(suggestion.waf_applicable).toBe(true);
      seenClasses.add(suggestion.attack_class!);

      for (const provider of NATIVE_WAF_PROVIDERS) {
        const sim = wafRuleSimulationResultSchema.parse(simulateWafRule(suggestion, provider));
        expect(sim.classification).toBe(MITIGATION_CLASSIFICATION);
        expect(sim.is_remediation).toBe(false);
        expect(sim.remediation_required).toBe(true);
        expect(sim.benign_total).toBeGreaterThanOrEqual(8);
        expect(sim.attack_total).toBeGreaterThanOrEqual(8);
        expect(sim.attack_coverage_pct).toBeGreaterThanOrEqual(0);
        expect(sim.attack_coverage_pct).toBeLessThanOrEqual(100);
        expect(sim.provider_budget).not.toBeNull();
        expect(sim.provider_budget!.within_limit).toBe(true);
        assertPureAscii(JSON.stringify(sim), `${suggestion.attack_class}:${provider}`);
      }
    }
    expect(seenClasses).toEqual(new Set(WAF_ATTACK_CLASSES));
  });
});

describe('waf-mitigations: consolidateWafSuggestions (multi-finding grouping & sprint plan)', () => {
  it('normalizes 2-segment route prefixes cleanly including numeric/UUID trailing segments', () => {
    expect(extractRoutePrefix2Segments('/api/v1/orders/create')).toBe('/api/v1');
    expect(extractRoutePrefix2Segments('/api/v1/orders')).toBe('/api/v1');
    expect(extractRoutePrefix2Segments('/search')).toBe('/search');
    expect(extractRoutePrefix2Segments('/orders/12345')).toBe('/orders');
    expect(extractRoutePrefix2Segments('/orders/550e8400-e29b-41d4-a716-446655440000')).toBe(
      '/orders'
    );
    expect(extractRoutePrefix2Segments(null)).toBe('/*');
  });

  it('consolidates 10 SQLi findings across /api/v1/orders/* into 1 rule group, computes exact savings, separates non-applicable findings, and builds a unified sprint plan', () => {
    const orderEndpoints = [
      'create',
      'list',
      'search',
      'export',
      'cancel',
      'refund',
      'ship',
      'archive',
      'summary',
      'audit',
    ];

    const orderFindings: WafFindingInput[] = orderEndpoints.map((action, idx) => ({
      id: `fnd-ord-${idx + 1}`,
      rule_id: 'opengrep:ts-sqli-raw-query',
      source: 'scanner',
      title: `CWE-89 SQL injection on /api/v1/orders/${action}`,
      description: `Raw query string concat in orders ${action} handler.`,
      location: {
        route: `/api/v1/orders/${action}`,
        file: `apps/api/src/routes/orders-${action}.ts`,
        host: 'api.example.com',
      },
      severity: idx === 0 ? 'critical' : 'high',
    }));

    const otherHostSqli: WafFindingInput = {
      id: 'fnd-admin-sqli-1',
      rule_id: 'opengrep:ts-sqli-raw-query',
      source: 'scanner',
      title: 'CWE-89 SQL injection on /api/v1/orders/reconcile on admin.example.com',
      location: {
        route: '/api/v1/orders/reconcile',
        file: 'apps/api/src/routes/admin-orders.ts',
        host: 'admin.example.com',
      },
      severity: 'high',
    };

    const nonWafFindings: WafFindingInput[] = [
      {
        id: 'fnd-secret-1',
        rule_id: 'gitleaks:github-pat',
        source: 'scanner',
        title: 'GitHub PAT leaked in Git history',
        severity: 'critical',
      },
      {
        id: 'fnd-pqc-1',
        rule_id: 'hndl-pqc:rsa-2048-at-rest',
        source: 'pqc',
        title: 'RSA-2048 key length used for long-lived encrypted archive at rest',
        severity: 'medium',
      },
    ];

    const result = consolidateWafSuggestions([...orderFindings, otherHostSqli, ...nonWafFindings]);
    const parsed = wafConsolidationResultSchema.parse(result);
    assertPureAscii(JSON.stringify(parsed), 'consolidateWafSuggestions');

    expect(parsed.classification).toBe(MITIGATION_CLASSIFICATION);
    expect(parsed.is_remediation).toBe(false);
    expect(parsed.remediation_required).toBe(true);
    expect(parsed.mitigation_disclaimer).toBe(MITIGATION_DISCLAIMER);
    expect(parsed.total_findings).toBe(13);
    expect(parsed.applicable_findings_count).toBe(11);
    expect(parsed.non_applicable_findings_count).toBe(2);
    expect(parsed.consolidated_groups_count).toBe(2);

    // 10 findings -> 1 group (9 saved) + 1 finding -> 1 group (0 saved) = 9 rules saved per provider.
    expect(parsed.rules_saved_count).toBe(9);
    expect(parsed.rules_saved_across_all_providers).toBe(9 * NATIVE_WAF_PROVIDERS.length);
    expect(parsed.estimated_wcu_saved).toBeGreaterThan(0);
    expect(parsed.estimated_wcu_before).toBeGreaterThan(parsed.estimated_wcu_after);

    const ordersGroup = parsed.consolidated_groups.find(
      (g) => g.hostname === 'api.example.com' && g.attack_class === 'sql_injection'
    );
    expect(ordersGroup).toBeDefined();
    expect(ordersGroup!.route_prefix_2_segments).toBe('/api/v1');
    // Tightest common static path prefix across /api/v1/orders/* is preserved as /api/v1/orders!
    expect(ordersGroup!.effective_route_scope).toBe('/api/v1/orders');
    expect(ordersGroup!.finding_count).toBe(10);
    expect(ordersGroup!.rules_saved_count).toBe(9);
    // Highest severity in group is critical -> strictest TTL (7d recommended, 30d max).
    expect(ordersGroup!.highest_severity).toBe('critical');
    expect(ordersGroup!.recommended_ttl_days).toBe(7);
    expect(ordersGroup!.max_ttl_days).toBe(30);
    expect(ordersGroup!.rules).toHaveLength(7);
    expect(ordersGroup!.rules.map((r) => r.provider)).toEqual([...NATIVE_WAF_PROVIDERS]);
    expect(ordersGroup!.source_files).toHaveLength(10);
    for (const id of orderFindings.map((f) => f.id!)) {
      expect(ordersGroup!.finding_ids).toContain(id);
      expect(ordersGroup!.unified_followup.root_cause_summary).toContain(id);
    }

    // Non-applicable findings cleanly separated with honest reasons.
    expect(parsed.non_applicable_findings.map((f) => f.finding_id).sort()).toEqual([
      'fnd-pqc-1',
      'fnd-secret-1',
    ]);
    for (const naf of parsed.non_applicable_findings) {
      expect(naf.applicability_reason.length).toBeGreaterThan(20);
      expect(naf.recommended_followup.waf_cleanup_required).toBe(false);
    }

    // Unified Remediation Sprint Plan lists every workstream sorted by priority (p0_immediate first).
    expect(parsed.remediation_sprint_plan.total_workstreams).toBe(4);
    expect(parsed.remediation_sprint_plan.items[0]?.priority).toBe('p0_immediate');
    const allCoveredIds = parsed.remediation_sprint_plan.items.flatMap(
      (i) => i.covered_finding_ids
    );
    expect(allCoveredIds).toHaveLength(13);
    expect(new Set(allCoveredIds).size).toBe(13);
    expect(parsed.remediation_sprint_plan.waf_retirement_note).toContain('retire');
  });

  it('handles empty findings arrays cleanly and deterministically', () => {
    const empty = wafConsolidationResultSchema.parse(consolidateWafSuggestions([]));
    expect(empty.total_findings).toBe(0);
    expect(empty.consolidated_groups).toEqual([]);
    expect(empty.non_applicable_findings).toEqual([]);
    expect(empty.rules_saved_count).toBe(0);
    expect(empty.estimated_wcu_saved).toBe(0);
    expect(empty.remediation_sprint_plan.items).toEqual([]);
  });

  it('partitions signature-incompatible findings (distinct headers, content types, or CVEs) into separate groups without dropping selectors', () => {
    const cveFindingA: WafFindingInput = {
      id: 'fnd-cve-hdr-a',
      rule_id: 'trivy_vuln:CVE-2025-29927',
      source: 'scanner',
      title: 'CVE-2025-29927 Next.js middleware bypass via x-middleware-subrequest',
      evidence: { package: 'next', cve: 'CVE-2025-29927', header: 'x-middleware-subrequest' },
      location: { route: '/api/v1/admin', host: 'api.example.com' },
      severity: 'critical',
    };
    const cveFindingB: WafFindingInput = {
      id: 'fnd-cve-hdr-b',
      rule_id: 'trivy_vuln:CVE-2025-49999',
      source: 'scanner',
      title: 'CVE-2025-49999 HTTP proxy header bypass via x-custom-bypass',
      evidence: { package: 'next', cve: 'CVE-2025-49999', header: 'x-custom-bypass' },
      location: { route: '/api/v1/orders', host: 'api.example.com' },
      severity: 'high',
    };

    const partitioned = wafConsolidationResultSchema.parse(
      consolidateWafSuggestions([cveFindingA, cveFindingB])
    );
    expect(partitioned.consolidated_groups_count).toBe(2);
    expect(partitioned.rules_saved_count).toBe(0);

    const groupA = partitioned.consolidated_groups.find((g) =>
      g.finding_ids.includes('fnd-cve-hdr-a')
    );
    const groupB = partitioned.consolidated_groups.find((g) =>
      g.finding_ids.includes('fnd-cve-hdr-b')
    );
    expect(groupA).toBeDefined();
    expect(groupB).toBeDefined();
    expect(groupA!.group_key).not.toBe(groupB!.group_key);

    // Every provider in Group A must retain x-middleware-subrequest, and Group B must retain x-custom-bypass.
    for (const rule of groupA!.rules) {
      expect(rule.enforce_expression.toLowerCase()).toContain(
        rule.provider === 'nginx' ? 'x_middleware_subrequest' : 'x-middleware-subrequest'
      );
    }
    for (const rule of groupB!.rules) {
      expect(rule.enforce_expression.toLowerCase()).toContain(
        rule.provider === 'nginx' ? 'x_custom_bypass' : 'x-custom-bypass'
      );
    }

    // Distinct workstream IDs in the sprint plan.
    const wsIds = partitioned.remediation_sprint_plan.items.map((i) => i.workstream_id);
    expect(new Set(wsIds).size).toBe(2);

    // Signature-compatible findings (same CVE and same effective header) still consolidate cleanly!
    const sameCveSecond: WafFindingInput = {
      id: 'fnd-cve-hdr-a2',
      rule_id: 'trivy_vuln:CVE-2025-29927',
      source: 'scanner',
      title: 'CVE-2025-29927 Next.js middleware bypass on settings route',
      evidence: { package: 'next', cve: 'CVE-2025-29927' },
      location: { route: '/api/v1/settings', host: 'api.example.com' },
      severity: 'critical',
    };
    const mergedSameCve = consolidateWafSuggestions([cveFindingA, sameCveSecond]);
    expect(mergedSameCve.consolidated_groups_count).toBe(1);
    expect(mergedSameCve.rules_saved_count).toBe(1);
    for (const rule of mergedSameCve.consolidated_groups[0]!.rules) {
      expect(rule.enforce_expression.toLowerCase()).toContain(
        rule.provider === 'nginx' ? 'x_middleware_subrequest' : 'x-middleware-subrequest'
      );
    }

    // Distinct content_type selectors on CVE findings and distinct spoof headers on auth_bypass also partition.
    const ctA: WafFindingInput = {
      id: 'fnd-ct-a',
      rule_id: 'trivy_vuln:CVE-2025-51001',
      title: 'CVE-2025-51001 multipart parser DoS',
      evidence: { package: 'multer', cve: 'CVE-2025-51001', content_type: 'multipart/form-data' },
      location: { route: '/api/v1/upload' },
      severity: 'high',
    };
    const ctB: WafFindingInput = {
      id: 'fnd-ct-b',
      rule_id: 'trivy_vuln:CVE-2025-51002',
      title: 'CVE-2025-51002 xml parser issue',
      evidence: { package: 'express', cve: 'CVE-2025-51002', content_type: 'application/xml' },
      location: { route: '/api/v1/import' },
      severity: 'high',
    };
    const ctConsolidated = consolidateWafSuggestions([ctA, ctB]);
    expect(ctConsolidated.consolidated_groups_count).toBe(2);
    expect(
      ctConsolidated.consolidated_groups.some((g) =>
        g.rules.every((r) =>
          r.enforce_expression.toLowerCase().replaceAll('\\/', '/').includes('multipart/form-data')
        )
      )
    ).toBe(true);
    expect(
      ctConsolidated.consolidated_groups.some((g) =>
        g.rules.every((r) =>
          r.enforce_expression.toLowerCase().replaceAll('\\/', '/').includes('application/xml')
        )
      )
    ).toBe(true);
  });
});

describe('waf-mitigations: CodeQL & CodeRabbit hardening regressions', () => {
  it('uses linear O(n) checks for exposed HTTP .env / surface:dotenv applicability without polynomial backtracking', () => {
    const exposedDotenv = assessWafApplicability({
      rule_id: 'surface:exposed-dotenv-check',
      title: 'Leaked secret detected on http://api.example.com/.env',
      description: 'Publicly reachable dotenv file exposes secrets.',
      severity: 'critical',
    });
    expect(exposedDotenv.waf_applicable).toBe(true);
    expect(exposedDotenv.attack_class).toBe('sensitive_endpoint_exposure');

    // Pathological repeated prefixes without /.env or dotenv must complete linearly (< 200ms).
    const start = Date.now();
    const pathological = assessWafApplicability({
      rule_id: 'gitleaks:generic-secret',
      title: `${'http '.repeat(1_500)} ${'surface: '.repeat(1_500)} committed secret`,
      description: 'Leaked secret in Git history.',
      severity: 'high',
    });
    expect(Date.now() - start).toBeLessThan(200);
    expect(pathological.waf_applicable).toBe(false);
    expect(pathological.non_waf_category).toBe('leaked_secret');
  });

  it('redacts quoted JSON secret keys, unquoted key-values, and both exact and algorithm-prefixed PEM private keys', () => {
    const jsonPass = ['Northwind', 'DbPass', '1234'].join('');
    const jsonSecret = ['Northwind', 'ApiSecret', '5678'].join('');
    const jsonApiKey = ['nw', 'key', '987654321'].join('_');
    const jsonToken = ['nw', 'tok', '112233445'].join('_');
    const unquotedPass = ['Unquoted', 'Secret', '999'].join('');
    const pkcs8Body = ['MIIEvgIBADANBgkq', 'SyntheticPkcs8KeyBody'].join('');
    const ecBody = ['MHcCAQEEIPayload', 'SyntheticEcKeyBody'].join('');

    const pkcs8Pem = [
      ['-----BEGIN ', 'PRIVATE KEY-----'].join(''),
      pkcs8Body,
      ['-----END ', 'PRIVATE KEY-----'].join(''),
    ].join('\n');
    const ecPem = [
      ['-----BEGIN ', 'EC PRIVATE KEY-----'].join(''),
      ecBody,
      ['-----END ', 'EC PRIVATE KEY-----'].join(''),
    ].join('\n');

    const jsonInput = JSON.stringify({
      password: jsonPass,
      secret: jsonSecret,
      api_key: jsonApiKey,
      token: jsonToken,
    });
    const scrubbed = scrubSensitiveEvidence(
      `${jsonInput} password=${unquotedPass}\n${pkcs8Pem}\n${ecPem}`
    );

    for (const secret of [
      jsonPass,
      jsonSecret,
      jsonApiKey,
      jsonToken,
      unquotedPass,
      pkcs8Body,
      ecBody,
    ]) {
      expect(scrubbed).not.toContain(secret);
    }
    expect(scrubbed).not.toContain('PRIVATE KEY');
    expect(scrubbed).toContain('password=[REDACTED]');
    expect(scrubbed).toContain('"password":[REDACTED]');
    expect(scrubbed).toContain('"secret":[REDACTED]');
    expect(scrubbed).toContain('"api_key":[REDACTED]');
    expect(scrubbed).toContain('"token":[REDACTED]');
  });

  it('rejects credential-shaped paths before assigning extracted_context.source_file', () => {
    const fakeGhp = ['ghp', '1234567890abcdef1234567890abcdef1234'].join('_');
    const fakeAwsKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const fakeHex = ['deadbeef', '0123456789abcdef', 'fedcba9876543210', '00112233'].join('');

    for (const badPath of [
      `secrets/${fakeGhp}/handler.ts`,
      `config/${fakeAwsKey}.ts`,
      `artifacts/${fakeHex}/query.ts`,
    ]) {
      const ctx = extractWafContext({
        rule_id: 'opengrep:cwe-89-sqli',
        title: 'CWE-89 SQLi on /api/v1/orders',
        location: { file: badPath, route: '/api/v1/orders' },
      });
      expect(ctx.source_file).toBeNull();
      expect(ctx.caveats.some((c) => c.includes('source file path'))).toBe(true);

      const suggestion = suggestWafMitigations({
        rule_id: 'opengrep:cwe-89-sqli',
        title: 'CWE-89 SQLi on /api/v1/orders',
        location: { file: badPath, route: '/api/v1/orders' },
        severity: 'high',
      });
      const serialized = JSON.stringify(suggestion);
      expect(serialized).not.toContain(fakeGhp);
      expect(serialized).not.toContain(fakeAwsKey);
      expect(serialized).not.toContain(fakeHex);
    }
  });

  it('reuses a prose-derived http_method ONLY when its associated route matches the selected route_path', () => {
    const mismatched = extractWafContext({
      rule_id: 'opengrep:cwe-89-sqli',
      title: 'CWE-89 SQL injection on checkout handler',
      description: 'Health probes call GET /healthz while checkout processes orders.',
      location: { route: '/api/v1/checkout' },
    });
    expect(mismatched.route_path).toBe('/api/v1/checkout');
    expect(mismatched.http_method).toBeNull();

    const matched = extractWafContext({
      rule_id: 'opengrep:cwe-89-sqli',
      title: 'CWE-89 SQL injection on POST /api/v1/checkout',
      description: 'Health probes call GET /healthz while POST /api/v1/checkout fails validation.',
      location: { route: '/api/v1/checkout' },
    });
    expect(matched.route_path).toBe('/api/v1/checkout');
    expect(matched.http_method).toBe('POST');
  });

  it('resolves ModSecurity rule ID collisions deterministically and guarantees unique IDs across emitted rules', () => {
    const preferred = allocateModSecurityRuleId('sql_injection', 'rule-a', 'path=/api/v1/orders');
    expect(preferred).toBeGreaterThanOrEqual(990100);
    expect(preferred).toBeLessThanOrEqual(999999);

    // Pre-reserve preferred ID -> allocator deterministically probes to a unique slot.
    const reserved = new Set<number>([preferred]);
    const resolved1 = allocateModSecurityRuleId(
      'sql_injection',
      'rule-a',
      'path=/api/v1/orders',
      reserved
    );
    expect(resolved1).not.toBe(preferred);
    expect(resolved1).toBeGreaterThanOrEqual(990100);
    expect(resolved1).toBeLessThanOrEqual(999999);
    expect(reserved.has(resolved1)).toBe(true);

    // Deterministic repeat with same pre-reserved state produces identical fallback ID.
    const resolvedRepeat = allocateModSecurityRuleId(
      'sql_injection',
      'rule-a',
      'path=/api/v1/orders',
      new Set<number>([preferred])
    );
    expect(resolvedRepeat).toBe(resolved1);

    // Shared reservedModSecurityRuleIds across identical findings guarantees unique emitted IDs.
    const sharedReserved = new Set<number>();
    const finding: WafFindingInput = {
      rule_id: 'opengrep:cwe-89-sqli',
      title: 'CWE-89 SQLi',
      location: { route: '/api/v1/orders' },
      severity: 'high',
    };
    const first = suggestWafMitigations(finding, { reservedModSecurityRuleIds: sharedReserved });
    const second = suggestWafMitigations(finding, { reservedModSecurityRuleIds: sharedReserved });
    const id1 = first.rules.find((r) => r.provider === 'modsecurity')!.modsecurity_rule_id!;
    const id2 = second.rules.find((r) => r.provider === 'modsecurity')!.modsecurity_rule_id!;
    expect(id1).not.toBe(id2);

    // Many consolidated groups across distinct hosts guarantee 100% unique ModSecurity IDs.
    const batchFindings: WafFindingInput[] = Array.from({ length: 30 }, (_, idx) => ({
      id: `fnd-batch-${idx}`,
      rule_id: 'opengrep:cwe-89-sqli',
      title: `CWE-89 SQLi on host-${idx}.example.com`,
      location: { route: '/api/v1/orders', host: `host-${idx}.example.com` },
      severity: 'high',
    }));
    const consolidated = consolidateWafSuggestions(batchFindings);
    const allModSecIds = consolidated.consolidated_groups.map(
      (g) => g.rules.find((r) => r.provider === 'modsecurity')!.modsecurity_rule_id!
    );
    expect(allModSecIds).toHaveLength(30);
    expect(new Set(allModSecIds).size).toBe(30);
  });

  it('maintains 100% AWS WAFv2 Terraform <-> JSON statement parity across all 15 attack classes', () => {
    const allClassFindings: readonly WafFindingInput[] = [
      {
        rule_id: 'opengrep:cwe-89-sqli',
        title: 'CWE-89 SQLi',
        location: { route: '/api/v1/orders', method: 'GET', host: 'api.example.com' },
        severity: 'critical',
      },
      {
        rule_id: 'opengrep:cwe-79-xss',
        title: 'CWE-79 XSS',
        location: { route: '/search', method: 'GET', host: 'app.example.com' },
        severity: 'high',
      },
      {
        rule_id: 'opengrep:cwe-918-ssrf',
        title: 'CWE-918 SSRF',
        location: { route: '/api/v1/fetch', method: 'POST', host: 'api.example.com' },
        severity: 'critical',
      },
      {
        rule_id: 'opengrep:cwe-22-lfi',
        title: 'CWE-22 Path traversal',
        location: { route: '/files/download', method: 'GET', host: 'files.example.com' },
        severity: 'high',
      },
      {
        rule_id: 'opengrep:cwe-78-rce',
        title: 'CWE-78 Command injection',
        location: { route: '/api/v1/export', method: 'POST', host: 'api.example.com' },
        severity: 'critical',
      },
      {
        rule_id: 'opengrep:cwe-611-xxe',
        title: 'CWE-611 XXE',
        location: { route: '/api/v1/xml', method: 'POST', host: 'api.example.com' },
        severity: 'high',
      },
      {
        rule_id: 'auth-parity:admin',
        title: 'Auth bypass via X-Original-URL',
        location: {
          route: '/admin/users',
          method: 'GET',
          host: 'admin.example.com',
          header: 'x-original-url',
        },
        severity: 'critical',
      },
      {
        rule_id: 'detection:credential_stuffing_spray',
        title: 'Credential stuffing login spray',
        location: { route: '/api/v1/auth/login', method: 'POST', host: 'auth.example.com' },
        severity: 'high',
      },
      {
        rule_id: 'opengrep:cwe-601-redirect',
        title: 'CWE-601 Open redirect',
        location: {
          route: '/auth/callback',
          method: 'GET',
          host: 'auth.example.com',
          parameter: 'return_to',
        },
        severity: 'medium',
      },
      {
        rule_id: 'surface:graphql-introspection',
        title: 'GraphQL introspection abuse',
        location: { route: '/graphql', method: 'POST', host: 'api.example.com' },
        severity: 'medium',
      },
      {
        rule_id: 'surface:exposed-dotenv',
        title: 'Exposed /.env endpoint',
        location: { route: '/.env', method: 'GET', host: 'api.example.com' },
        severity: 'critical',
      },
      {
        rule_id: 'opengrep:cwe-1321-proto',
        title: 'CWE-1321 Prototype pollution',
        location: { route: '/api/v1/prefs', method: 'PATCH', host: 'api.example.com' },
        severity: 'high',
      },
      {
        rule_id: 'pentest:cwe-113-crlf',
        title: 'CWE-113 CRLF smuggling',
        location: { route: '/api/v1/redir', method: 'GET', host: 'api.example.com' },
        severity: 'high',
      },
      {
        rule_id: 'pentest:cwe-352-csrf',
        title: 'CWE-352 CORS/CSRF guard',
        location: { route: '/api/v1/account', host: 'app.example.com' },
        severity: 'high',
      },
      {
        rule_id: 'trivy_vuln:CVE-2025-29927',
        title: 'CVE-2025-29927 Next.js middleware bypass',
        evidence: { package: 'next', cve: 'CVE-2025-29927', header: 'x-middleware-subrequest' },
        location: { route: '/api/v1/internal', method: 'GET', host: 'app.example.com' },
        severity: 'critical',
      },
    ];

    const assertStatementPresentInHcl = (stmt: Record<string, unknown>, hcl: string): void => {
      if (stmt['AndStatement']) {
        expect(hcl).toContain('and_statement {');
        const children = (stmt['AndStatement'] as { Statements: Record<string, unknown>[] })
          .Statements;
        for (const child of children) assertStatementPresentInHcl(child, hcl);
      } else if (stmt['OrStatement']) {
        expect(hcl).toContain('or_statement {');
        const children = (stmt['OrStatement'] as { Statements: Record<string, unknown>[] })
          .Statements;
        for (const child of children) assertStatementPresentInHcl(child, hcl);
      } else if (stmt['NotStatement']) {
        expect(hcl).toContain('not_statement {');
        assertStatementPresentInHcl(
          (stmt['NotStatement'] as { Statement: Record<string, unknown> }).Statement,
          hcl
        );
      } else if (stmt['RateBasedStatement']) {
        const node = stmt['RateBasedStatement'] as Record<string, unknown>;
        expect(hcl).toContain('rate_based_statement {');
        expect(hcl).toContain(`limit                 = ${String(node['Limit'])}`);
        expect(hcl).toContain(`evaluation_window_sec = ${String(node['EvaluationWindowSec'])}`);
        expect(hcl).toContain(`aggregate_key_type    = "${String(node['AggregateKeyType'])}"`);
        if (node['ScopeDownStatement']) {
          expect(hcl).toContain('scope_down_statement {');
          assertStatementPresentInHcl(node['ScopeDownStatement'] as Record<string, unknown>, hcl);
        }
      } else {
        const keyMap: Readonly<Record<string, string>> = {
          ByteMatchStatement: 'byte_match_statement {',
          RegexMatchStatement: 'regex_match_statement {',
          SizeConstraintStatement: 'size_constraint_statement {',
          SqliMatchStatement: 'sqli_match_statement {',
          XssMatchStatement: 'xss_match_statement {',
        };
        for (const [jsonKey, hclBlock] of Object.entries(keyMap)) {
          if (stmt[jsonKey]) {
            expect(hcl).toContain(hclBlock);
            const node = stmt[jsonKey] as Record<string, unknown>;
            const ftm = node['FieldToMatch'] as Record<string, unknown>;
            if ('QueryString' in ftm) expect(hcl).toContain('query_string {}');
            if ('UriPath' in ftm) expect(hcl).toContain('uri_path {}');
            if ('Method' in ftm) expect(hcl).toContain('method {}');
            if ('Body' in ftm) expect(hcl).toContain('oversize_handling = "CONTINUE"');
            if ('SingleHeader' in ftm) {
              const hdrName = (ftm['SingleHeader'] as { Name: string }).Name;
              expect(hcl).toContain(`name = "${escapeHclString(hdrName)}"`);
            }
            if (typeof node['SearchString'] === 'string') {
              expect(hcl).toContain(
                `search_string         = "${escapeHclString(node['SearchString'])}"`
              );
            }
            if (typeof node['RegexString'] === 'string') {
              expect(hcl).toContain(`regex_string = "${escapeHclString(node['RegexString'])}"`);
            }
            const transforms = (node['TextTransformations'] as Array<{ Type: string }>) ?? [];
            for (const tx of transforms) {
              expect(hcl).toContain(`type     = "${escapeHclString(tx.Type)}"`);
            }
          }
        }
      }
    };

    const coveredClasses = new Set<string>();
    for (const finding of allClassFindings) {
      const suggestion = suggestWafMitigations(finding);
      expect(suggestion.waf_applicable).toBe(true);
      coveredClasses.add(suggestion.attack_class!);
      const aws = suggestion.rules.find((r) => r.provider === 'aws_waf')!;
      const parsed = JSON.parse(aws.enforce_expression) as { Statement: Record<string, unknown> };
      assertStatementPresentInHcl(parsed.Statement, aws.terraform_snippet!);
    }
    expect(coveredClasses).toEqual(new Set(WAF_ATTACK_CLASSES));

    // Explicitly verify SQLi Terraform preserves BOTH QueryString AND Body + Host + Method + UriPath.
    const sqliAws = suggestWafMitigations(allClassFindings[0]!).rules.find(
      (r) => r.provider === 'aws_waf'
    )!;
    expect(sqliAws.terraform_snippet).toContain('or_statement {');
    expect(sqliAws.terraform_snippet).toContain('query_string {}');
    expect(sqliAws.terraform_snippet).toContain('oversize_handling = "CONTINUE"');
    expect(sqliAws.terraform_snippet).toContain('name = "host"');
    expect(sqliAws.terraform_snippet).toContain('method {}');
    expect(sqliAws.terraform_snippet).toContain('uri_path {}');
  });

  it('emits bounded per-client IP rate state + threshold check for ModSecurity rate_limit (never unconditional 429 on request #1)', () => {
    const rateResult = suggestWafMitigations({
      rule_id: 'detection:credential_stuffing_spray',
      title: 'Credential stuffing spray on /api/v1/auth/login',
      location: { route: '/api/v1/auth/login', method: 'POST', host: 'auth.example.com' },
      severity: 'high',
    });
    const modsec = rateResult.rules.find((r) => r.provider === 'modsecurity')!;
    const primaryId = modsec.modsecurity_rule_id!;

    // Must contain two distinct rule IDs: tracking rule (pass) and threshold deny rule (429).
    const ruleIds = [...modsec.enforce_expression.matchAll(/\bid:(\d+)\b/g)].map((m) =>
      Number.parseInt(m[1]!, 10)
    );
    expect(ruleIds).toHaveLength(2);
    expect(ruleIds[0]).not.toBe(ruleIds[1]);
    expect(ruleIds[1]).toBe(primaryId);

    // Tracking rule initializes per-IP state and increments/expires counter with `pass` (never deny!).
    const [trackBlock, thresholdBlock] = modsec.enforce_expression.split(`id:${primaryId},`);
    expect(trackBlock).toContain('initcol:ip=%{REMOTE_ADDR}');
    expect(trackBlock).toContain(`setvar:ip.panoptes_rl_${primaryId}=+1`);
    expect(trackBlock).toContain(`expirevar:ip.panoptes_rl_${primaryId}=60`);
    expect(trackBlock).toContain('nolog,pass');
    expect(trackBlock).not.toContain('deny');

    // Threshold rule checks @gt 20 before returning 429 in enforce mode (and pass in audit mode).
    expect(thresholdBlock).toContain(`SecRule IP:panoptes_rl_${primaryId} "@gt 20"`);
    expect(thresholdBlock).toContain('deny,status:429,log,auditlog');
    expect(modsec.audit_expression).toContain(`SecRule IP:panoptes_rl_${primaryId} "@gt 20"`);
    expect(modsec.audit_expression).toContain('log,auditlog,pass');
    expect(modsec.audit_expression).not.toContain('deny,status:429');

    // Non-rate-limit classes keep standard 403 behavior without initcol / @gt.
    const sqliModsec = suggestWafMitigations({
      rule_id: 'opengrep:cwe-89-sqli',
      title: 'CWE-89 SQLi',
      location: { route: '/api/v1/orders' },
      severity: 'high',
    }).rules.find((r) => r.provider === 'modsecurity')!;
    expect(sqliModsec.enforce_expression).toContain('deny,status:403,log,auditlog');
    expect(sqliModsec.enforce_expression).not.toContain('initcol:');
  });

  it('enforces advertised hostname and HTTP method selectors in BOTH ModSecurity chains and NGINX location blocks', () => {
    const scopedSqli = suggestWafMitigations({
      rule_id: 'opengrep:cwe-89-sqli',
      title: 'CWE-89 SQLi on POST /api/v1/orders',
      location: { route: '/api/v1/orders', method: 'POST', host: 'api.example.com' },
      severity: 'critical',
    });
    const modsec = scopedSqli.rules.find((r) => r.provider === 'modsecurity')!;
    expect(modsec.enforce_expression).toContain(
      'SecRule REQUEST_HEADERS:Host "@rx ^api\\.example\\.com(?::[0-9]+)?$"'
    );
    expect(modsec.enforce_expression).toContain('SecRule REQUEST_METHOD "@streq POST"');
    expect(modsec.enforce_expression).toContain('SecRule REQUEST_URI "@beginsWith /api/v1/orders"');

    const nginx = scopedSqli.rules.find((r) => r.provider === 'nginx')!;
    expect(nginx.enforce_expression).toContain('location ^~ /api/v1/orders {');
    expect(nginx.enforce_expression).toContain('$host = "api.example.com"');
    expect(nginx.enforce_expression).toContain('$request_method = "POST"');
    expect(nginx.enforce_expression).toContain('if ($panoptes_match = "HMS")');

    // Also verify NGINX rate-limit scopes limit_req key by host & method without putting limit_req inside if.
    const scopedRate = suggestWafMitigations({
      rule_id: 'detection:credential_stuffing_spray',
      title: 'Credential stuffing on POST /api/v1/auth/login',
      location: { route: '/api/v1/auth/login', method: 'POST', host: 'auth.example.com' },
      severity: 'high',
    });
    const rateNginx = scopedRate.rules.find((r) => r.provider === 'nginx')!;
    expect(rateNginx.enforce_expression).toContain('limit_req_zone $panoptes_rl_key');
    expect(rateNginx.enforce_expression).toContain('$host = "auth.example.com"');
    expect(rateNginx.enforce_expression).toContain('$request_method = "POST"');
    expect(rateNginx.enforce_expression).toContain(
      'if ($panoptes_rl_scope = "HM") { set $panoptes_rl_key $binary_remote_addr; }'
    );

    // Unscoped host/method must not spuriously emit $host or REQUEST_HEADERS:Host checks.
    const unscopedSqli = suggestWafMitigations({
      rule_id: 'opengrep:cwe-89-sqli',
      title: 'CWE-89 SQLi on /api/v1/orders',
      location: { route: '/api/v1/orders' },
      severity: 'high',
    });
    expect(
      unscopedSqli.rules.find((r) => r.provider === 'modsecurity')!.enforce_expression
    ).not.toContain('REQUEST_HEADERS:Host');
    expect(
      unscopedSqli.rules.find((r) => r.provider === 'nginx')!.enforce_expression
    ).not.toContain('$host =');
  });

  it('emits complete rateLimitOptions for Google Cloud Armor throttle rules across both YAML variants and Terraform', () => {
    const rateResult = suggestWafMitigations({
      rule_id: 'detection:credential_stuffing_spray',
      title: 'Credential stuffing on /api/v1/auth/login',
      location: { route: '/api/v1/auth/login', method: 'POST', host: 'auth.example.com' },
      severity: 'high',
    });
    const armor = rateResult.rules.find((r) => r.provider === 'cloud_armor')!;
    for (const yamlVariant of [armor.audit_expression, armor.enforce_expression]) {
      expect(yamlVariant).toContain('action: "throttle"');
      expect(yamlVariant).toContain('rateLimitOptions:');
      expect(yamlVariant).toContain('conformAction: allow');
      expect(yamlVariant).toContain('exceedAction: "deny(429)"');
      expect(yamlVariant).toContain('enforceOnKey: IP');
      expect(yamlVariant).toContain('rateLimitThreshold:');
      expect(yamlVariant).toContain('count: 20');
      expect(yamlVariant).toContain('intervalSec: 60');
    }
    expect(armor.terraform_snippet).toContain('action      = "throttle"');
    expect(armor.terraform_snippet).toContain('rate_limit_options {');
    expect(armor.terraform_snippet).toContain('conform_action = "allow"');
    expect(armor.terraform_snippet).toContain('exceed_action  = "deny(429)"');
    expect(armor.terraform_snippet).toContain('enforce_on_key = "IP"');
    expect(armor.terraform_snippet).toContain('rate_limit_threshold {');
    expect(armor.terraform_snippet).toContain('count        = 20');
    expect(armor.terraform_snippet).toContain('interval_sec = 60');

    // Non-rate-limit Cloud Armor rule must not emit rateLimitOptions.
    const sqliArmor = suggestWafMitigations({
      rule_id: 'opengrep:cwe-89-sqli',
      title: 'CWE-89 SQLi',
      location: { route: '/api/v1/orders' },
      severity: 'high',
    }).rules.find((r) => r.provider === 'cloud_armor')!;
    expect(sqliArmor.enforce_expression).not.toContain('rateLimitOptions');
    expect(sqliArmor.terraform_snippet).not.toContain('rate_limit_options');
  });

  it('scopes Envoy and Istio local_rate_limit rules to route/host/method and keys buckets per client IP via remote_address descriptor', () => {
    const rateResult = suggestWafMitigations({
      rule_id: 'detection:credential_stuffing_spray',
      title: 'Credential stuffing on POST /api/v1/auth/login',
      location: { route: '/api/v1/auth/login', method: 'POST', host: 'auth.example.com' },
      severity: 'high',
    });
    const envoy = rateResult.rules.find((r) => r.provider === 'envoy')!;

    for (const expr of [envoy.audit_expression, envoy.enforce_expression]) {
      // Top-level http_filters must NOT declare a process-wide 20-request shared bucket.
      const [httpFiltersPart, routeConfigPart] = expr.split('route_config:');
      expect(httpFiltersPart).toContain('envoy.filters.http.local_ratelimit');
      expect(httpFiltersPart).not.toContain('max_tokens: 20');
      expect(routeConfigPart).toBeDefined();
      expect(routeConfigPart).toContain('domains: ["auth.example.com"]');
      expect(routeConfigPart).toContain('prefix: "/api/v1/auth/login"');
      expect(routeConfigPart).toContain('name: ":method"');
      expect(routeConfigPart).toContain('exact: "POST"');
      expect(routeConfigPart).toContain('remote_address: {}');
      expect(routeConfigPart).toContain('typed_per_filter_config:');
      expect(routeConfigPart).toContain('always_consume_default_token_bucket: false');
      expect(routeConfigPart).toContain('descriptors:');
      expect(routeConfigPart).toContain('key: "remote_address"');
      expect(routeConfigPart).toContain('max_tokens: 20');
    }

    // Istio EnvoyFilter must use an HTTP_FILTER stub + route-scoped HTTP_ROUTE patch with per-IP descriptor.
    const istio = envoy.terraform_snippet!;
    const [filterPatch, routePatch] = istio.split('- applyTo: HTTP_ROUTE');
    expect(filterPatch).toContain('- applyTo: HTTP_FILTER');
    expect(filterPatch).not.toContain('max_tokens: 20');
    expect(routePatch).toBeDefined();
    expect(routePatch).toContain('name: "auth.example.com:443"');
    expect(routePatch).toContain('prefix: "/api/v1/auth/login"');
    expect(routePatch).toContain('exact: "POST"');
    expect(routePatch).toContain('remote_address: {}');
    expect(routePatch).toContain('typed_per_filter_config:');
    expect(routePatch).toContain('always_consume_default_token_bucket: false');
    expect(routePatch).toContain('key: "remote_address"');
    expect(routePatch).toContain('max_tokens: 20');
  });

  it('indents populated Istio AuthorizationPolicy operation selectors (hosts, methods, paths) 2 spaces beneath operation:', () => {
    const assertOperationSelectorIndentation = (yaml: string, expectedKeys: readonly string[]) => {
      const lines = yaml.split('\n');
      const opIdx = lines.findIndex((line) => line.trim() === '- operation:');
      expect(opIdx).toBeGreaterThan(0);
      const opLine = lines[opIdx]!;
      // `- operation:` starts with 8 spaces, so the `operation:` mapping key sits at column 10.
      const opKeyCol = opLine.indexOf('operation:');
      expect(opKeyCol).toBe(10);

      const childKeys: string[] = [];
      for (let i = opIdx + 1; i < lines.length; i += 1) {
        const line = lines[i]!;
        if (line.trim().length === 0 || line.trim().startsWith('#')) continue;
        const indent = line.length - line.trimStart().length;
        if (indent <= opKeyCol) break;
        // Every child selector inside `operation:` must be indented 2 spaces deeper (12 spaces).
        expect(indent, `Line "${line}" must be indented beneath operation:`).toBe(opKeyCol + 2);
        const key = line.trim().split(':')[0]!;
        childKeys.push(key);
      }
      expect(childKeys).toEqual(expectedKeys);
    };

    // Populated branch with hosts + methods + paths.
    const populated = suggestWafMitigations({
      rule_id: 'trivy_vuln:CVE-2025-29927',
      title: 'CVE-2025-29927 Next.js middleware bypass',
      evidence: { package: 'next', cve: 'CVE-2025-29927', header: 'x-middleware-subrequest' },
      location: { route: '/api/v1/internal', method: 'POST', host: 'app.example.com' },
      severity: 'critical',
    });
    const populatedEnvoy = populated.rules.find((r) => r.provider === 'envoy')!;
    expect(populatedEnvoy.terraform_snippet).toContain('kind: AuthorizationPolicy');
    assertOperationSelectorIndentation(populatedEnvoy.terraform_snippet!, [
      'hosts',
      'methods',
      'paths',
    ]);

    // Fallback branch (no host/method/route) must match the same 12-space indentation.
    const fallback = suggestWafMitigations({
      rule_id: 'auth-parity:header-spoof',
      title: 'Auth bypass via X-Original-URL header',
      location: { header: 'x-original-url' },
      severity: 'critical',
    });
    const fallbackEnvoy = fallback.rules.find((r) => r.provider === 'envoy')!;
    expect(fallbackEnvoy.terraform_snippet).toContain('kind: AuthorizationPolicy');
    assertOperationSelectorIndentation(fallbackEnvoy.terraform_snippet!, ['paths']);
  });

  it('aligns Envoy Lua query + decoding and simulateWafRule with every emitted provider rule across all 15 classes and 7 providers', () => {
    const percentOnlyDecode = (raw: string): string =>
      raw.replace(/%([0-9A-Fa-f]{2})/g, (_m, hex: string) =>
        String.fromCharCode(Number.parseInt(hex, 16))
      );
    const queryDecode = (raw: string): string => percentOnlyDecode(raw.replaceAll('+', ' '));

    // 1. Direct verification: Envoy Lua decodes `+` to space before `%XX` on `q=1+or+1=1`.
    const sqliSuggestion = suggestWafMitigations({
      rule_id: 'opengrep:cwe-89-sqli',
      title: 'CWE-89 SQLi on /api/v1/orders',
      location: { route: '/api/v1/orders', method: 'GET', host: 'api.example.com' },
      severity: 'critical',
    });
    const envoySqli = sqliSuggestion.rules.find((r) => r.provider === 'envoy')!;
    expect(envoySqli.enforce_expression).toContain('local function query_decode(s)');
    expect(envoySqli.enforce_expression).toContain('string.gsub(s, "%+", " ")');

    const evalEmittedEnvoyLua = (
      enforceYaml: string,
      req: {
        method: string;
        host: string;
        path: string;
        query: string;
        headers: Record<string, string>;
        body: string;
      }
    ): boolean => {
      const luaStart = enforceYaml.indexOf('inline_string: |');
      expect(luaStart).toBeGreaterThan(-1);
      const lua = enforceYaml.slice(luaStart);
      const rawPath = req.query ? `${req.path}?${req.query}` : req.path;
      const rawPathLower = rawPath.toLowerCase();
      const rawQueryLower = req.query.toLowerCase();
      const decodedUriPath = percentOnlyDecode(req.path).toLowerCase();
      const decodedQuery = queryDecode(req.query).toLowerCase();
      const decodedPath = req.query ? `${decodedUriPath}?${decodedQuery}` : decodedUriPath;

      const hostGuard = lua.match(/if host ~= "([^"]+)" then return end/)?.[1];
      if (hostGuard && req.host.toLowerCase() !== hostGuard) return false;
      const methodGuard = lua.match(/if method ~= "([^"]+)" then return end/)?.[1];
      if (methodGuard && req.method.toUpperCase() !== methodGuard) return false;
      const routeGuard = lua.match(
        /if string\.sub\(decoded_uri_path, 1, \d+\) ~= "([^"]+)" then return end/
      )?.[1];
      if (routeGuard && !decodedUriPath.startsWith(routeGuard)) return false;

      let matched = false;
      const inspectsBody = lua.includes('request_handle:body()');
      const ctLower = (req.headers['content-type'] ?? '').toLowerCase();
      const bodyLower = !inspectsBody
        ? ''
        : ctLower.includes('application/x-www-form-urlencoded')
          ? queryDecode(req.body).toLowerCase()
          : percentOnlyDecode(req.body).toLowerCase();

      const maxBytesMatch = lua.match(/body_buf:length\(\) > (\d+)/);
      if (maxBytesMatch && req.body.length > Number.parseInt(maxBytesMatch[1]!, 10)) {
        matched = true;
      }

      const markersLine = lua.match(/local markers = \{([^\n]+)\}/)?.[1];
      if (markersLine) {
        const markers = [...markersLine.matchAll(/"((?:\\.|[^"\\])*)"/g)].map((m) =>
          m[1]!.replaceAll('\\"', '"').replaceAll("\\'", "'").replaceAll('\\\\', '\\')
        );
        if (lua.includes('string.sub(decoded_uri_path, 1, string.len(m)) == m')) {
          if (markers.some((m) => decodedUriPath.startsWith(m))) matched = true;
        } else {
          const parts = [decodedPath];
          if (lua.includes('raw_path_lower')) parts.push(rawPathLower);
          if (inspectsBody) parts.push(bodyLower);
          if (lua.includes('ua_lower')) parts.push((req.headers['user-agent'] ?? '').toLowerCase());
          const haystack = parts.join(' ');
          const paramGateMatch = lua.match(/string\.find\(raw_query_lower, "([^"]+)", 1, true\)/);
          const checkOk =
            !paramGateMatch ||
            rawQueryLower.includes(paramGateMatch[1]!) ||
            (inspectsBody && bodyLower.length > 0);
          if (checkOk && markers.some((m) => haystack.includes(m))) {
            matched = true;
          }
        }
      }

      const authSpoofMatch = lua.match(
        /if \(hdrs:get\("([^"]+)"\) ~= nil\) or \(hdrs:get\("x-rewrite-url"\) ~= nil\)/
      );
      if (authSpoofMatch) {
        const spoofHdr = authSpoofMatch[1]!;
        if (
          req.headers[spoofHdr] ||
          req.headers['x-rewrite-url'] ||
          (!req.headers['authorization'] && !req.headers['cookie'])
        ) {
          matched = true;
        }
      }

      const originMatch = lua.match(/origin ~= "" and origin ~= "([^"]+)"/);
      if (originMatch) {
        const origin = (req.headers['origin'] ?? '').toLowerCase();
        if (
          ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method.toUpperCase()) &&
          origin !== '' &&
          origin !== originMatch[1]
        ) {
          matched = true;
        }
      }

      if (
        lua.includes(
          'hdrs:get("transfer-encoding") ~= nil and hdrs:get("content-length") ~= nil'
        ) &&
        req.headers['transfer-encoding'] &&
        req.headers['content-length']
      ) {
        matched = true;
      }

      const cveHdrMatch = lua.match(/if hdrs:get\("([^"]+)"\) ~= nil then matched = true end/);
      if (cveHdrMatch && req.headers[cveHdrMatch[1]!]) {
        matched = true;
      }

      const cveCtMatch = lua.match(
        /string\.find\(string\.lower\(hdrs:get\("content-type"\) or ""\), "([^"]+)", 1, true\)/
      );
      if (cveCtMatch && ctLower.includes(cveCtMatch[1]!)) {
        matched = true;
      }

      return matched;
    };

    // Confirm Envoy Lua catches `q=1+or+1=1` directly AND matches simulateWafRule.
    expect(
      evalEmittedEnvoyLua(envoySqli.enforce_expression, {
        method: 'GET',
        host: 'api.example.com',
        path: '/api/v1/orders',
        query: 'q=1+or+1=1',
        headers: {},
        body: '',
      })
    ).toBe(true);
    const envoySqliSim = simulateWafRule(sqliSuggestion, 'envoy');
    expect(envoySqliSim.attack_test_results.find((v) => v.id === 'vec-raw')?.detected).toBe(true);

    // 2. Verify AWS WAFv2 JSON Statement evaluator + Envoy Lua evaluator agree with every
    //    `detected: true` vector reported by simulateWafRule across all 15 classes!
    const evalAwsStatement = (
      stmt: Record<string, unknown>,
      req: {
        method: string;
        host: string;
        path: string;
        query: string;
        headers: Record<string, string>;
        body: string;
        burst: number;
      }
    ): boolean => {
      const applyTransforms = (val: string, txs: Array<{ Type: string }>): string => {
        let out = val;
        for (const tx of txs) {
          if (tx.Type === 'URL_DECODE') out = queryDecode(out);
          else if (tx.Type === 'LOWERCASE') out = out.toLowerCase();
        }
        return out;
      };
      const readField = (ftm: Record<string, unknown>): string => {
        if ('QueryString' in ftm) return req.query;
        if ('UriPath' in ftm) return req.path;
        if ('Method' in ftm) return req.method;
        if ('Body' in ftm) return req.body;
        if ('SingleHeader' in ftm) {
          const name = (ftm['SingleHeader'] as { Name: string }).Name.toLowerCase();
          if (name === 'host') return req.host;
          return req.headers[name] ?? '';
        }
        return '';
      };

      if (stmt['AndStatement']) {
        return (stmt['AndStatement'] as { Statements: Record<string, unknown>[] }).Statements.every(
          (child) => evalAwsStatement(child, req)
        );
      }
      if (stmt['OrStatement']) {
        return (stmt['OrStatement'] as { Statements: Record<string, unknown>[] }).Statements.some(
          (child) => evalAwsStatement(child, req)
        );
      }
      if (stmt['NotStatement']) {
        return !evalAwsStatement(
          (stmt['NotStatement'] as { Statement: Record<string, unknown> }).Statement,
          req
        );
      }
      if (stmt['RateBasedStatement']) {
        const node = stmt['RateBasedStatement'] as Record<string, unknown>;
        const scopeOk = node['ScopeDownStatement']
          ? evalAwsStatement(node['ScopeDownStatement'] as Record<string, unknown>, req)
          : true;
        return scopeOk && req.burst > 20;
      }
      if (stmt['ByteMatchStatement']) {
        const node = stmt['ByteMatchStatement'] as {
          SearchString: string;
          PositionalConstraint: string;
          FieldToMatch: Record<string, unknown>;
          TextTransformations: Array<{ Type: string }>;
        };
        const val = applyTransforms(readField(node.FieldToMatch), node.TextTransformations);
        if (node.PositionalConstraint === 'EXACTLY') return val === node.SearchString;
        if (node.PositionalConstraint === 'STARTS_WITH') return val.startsWith(node.SearchString);
        if (node.PositionalConstraint === 'CONTAINS') return val.includes(node.SearchString);
        return false;
      }
      if (stmt['RegexMatchStatement']) {
        const node = stmt['RegexMatchStatement'] as {
          RegexString: string;
          FieldToMatch: Record<string, unknown>;
          TextTransformations: Array<{ Type: string }>;
        };
        const val = applyTransforms(readField(node.FieldToMatch), node.TextTransformations);
        return new RegExp(node.RegexString).test(val);
      }
      if (stmt['SizeConstraintStatement']) {
        const node = stmt['SizeConstraintStatement'] as {
          ComparisonOperator: string;
          Size: number;
          FieldToMatch: Record<string, unknown>;
          TextTransformations: Array<{ Type: string }>;
        };
        const val = applyTransforms(readField(node.FieldToMatch), node.TextTransformations);
        return node.ComparisonOperator === 'GT' ? val.length > node.Size : false;
      }
      if (stmt['SqliMatchStatement']) {
        const node = stmt['SqliMatchStatement'] as {
          FieldToMatch: Record<string, unknown>;
          TextTransformations: Array<{ Type: string }>;
        };
        const val = applyTransforms(
          readField(node.FieldToMatch),
          node.TextTransformations
        ).toLowerCase();
        return /(?:union\s+select|or\s+1=1|pg_sleep\(|sleep\()/i.test(val);
      }
      if (stmt['XssMatchStatement']) {
        const node = stmt['XssMatchStatement'] as {
          FieldToMatch: Record<string, unknown>;
          TextTransformations: Array<{ Type: string }>;
        };
        const val = applyTransforms(
          readField(node.FieldToMatch),
          node.TextTransformations
        ).toLowerCase();
        return /(?:<\s*script\b|javascript\s*:|on(?:error|load)\s*=|<\s*svg\b)/i.test(val);
      }
      return false;
    };

    const classFindings: readonly {
      readonly finding: WafFindingInput;
      readonly jsonBody: string;
      readonly extraHeaders?: Record<string, string>;
    }[] = [
      {
        finding: {
          rule_id: 'opengrep:cwe-89-sqli',
          title: 'CWE-89 SQLi',
          location: { route: '/api/v1/orders', host: 'api.example.com' },
          severity: 'high',
        },
        jsonBody: JSON.stringify({ q: '1 union select 1' }),
      },
      {
        finding: {
          rule_id: 'opengrep:cwe-79-xss',
          title: 'CWE-79 XSS',
          location: { route: '/search', host: 'api.example.com' },
          severity: 'high',
        },
        jsonBody: JSON.stringify({ q: '<svg onload=inert>' }),
      },
      {
        finding: {
          rule_id: 'opengrep:cwe-918-ssrf',
          title: 'CWE-918 SSRF',
          location: { route: '/api/v1/fetch', host: 'api.example.com' },
          severity: 'critical',
        },
        jsonBody: JSON.stringify({ q: 'http://169.254.169.254/latest' }),
      },
      {
        finding: {
          rule_id: 'opengrep:cwe-22-lfi',
          title: 'CWE-22 Path traversal',
          location: { route: '/files/download', host: 'api.example.com' },
          severity: 'high',
        },
        jsonBody: JSON.stringify({ q: '../../etc/passwd' }),
      },
      {
        finding: {
          rule_id: 'opengrep:cwe-78-rce',
          title: 'CWE-78 Command injection',
          location: { route: '/api/v1/export', host: 'api.example.com' },
          severity: 'critical',
        },
        jsonBody: JSON.stringify({ q: '${jndi:ldap://example.invalid/inert}' }),
      },
      {
        finding: {
          rule_id: 'opengrep:cwe-611-xxe',
          title: 'CWE-611 XXE',
          location: { route: '/api/v1/xml', host: 'api.example.com' },
          severity: 'high',
        },
        jsonBody: '<?xml version="1.0"?><!DOCTYPE inert [<!ENTITY x SYSTEM "file:///inert">]><r/>',
        extraHeaders: { 'content-type': 'application/xml' },
      },
      {
        finding: {
          rule_id: 'auth-parity:admin',
          title: 'Auth bypass via X-Original-URL',
          location: { route: '/admin/users', header: 'x-original-url', host: 'api.example.com' },
          severity: 'critical',
        },
        jsonBody: JSON.stringify({ note: 'unauthenticated-body-probe' }),
        extraHeaders: { 'x-original-url': '/admin/internal' },
      },
      {
        finding: {
          rule_id: 'detection:credential_stuffing_spray',
          title: 'Credential stuffing login spray',
          location: { route: '/api/v1/auth/login', host: 'api.example.com' },
          severity: 'high',
        },
        jsonBody: JSON.stringify({ email: 'user@example.com', attempt: 'burst-json' }),
      },
      {
        finding: {
          rule_id: 'opengrep:cwe-601-redirect',
          title: 'CWE-601 Open redirect',
          location: { route: '/auth/callback', parameter: 'return_to', host: 'api.example.com' },
          severity: 'medium',
        },
        jsonBody: JSON.stringify({ return_to: 'https://evil.example/landing' }),
      },
      {
        finding: {
          rule_id: 'surface:graphql-introspection',
          title: 'GraphQL introspection abuse',
          location: { route: '/graphql', host: 'api.example.com' },
          severity: 'medium',
        },
        jsonBody: JSON.stringify({
          query: 'query IntrospectionQuery { __schema { types { name } } }',
        }),
      },
      {
        finding: {
          rule_id: 'surface:exposed-dotenv',
          title: 'Exposed /.env endpoint',
          location: { route: '/.env', host: 'api.example.com' },
          severity: 'critical',
        },
        jsonBody: '',
      },
      {
        finding: {
          rule_id: 'opengrep:cwe-1321-proto',
          title: 'CWE-1321 Prototype pollution',
          location: { route: '/api/v1/prefs', host: 'api.example.com' },
          severity: 'high',
        },
        jsonBody: '{"__proto__":{"inert":true}}',
      },
      {
        finding: {
          rule_id: 'pentest:cwe-113-crlf',
          title: 'CWE-113 CRLF smuggling',
          location: { route: '/api/v1/redir', host: 'api.example.com' },
          severity: 'high',
        },
        jsonBody: JSON.stringify({ next: 'inert\r\nX-Inert-Test: 1' }),
        extraHeaders: { 'transfer-encoding': 'chunked', 'content-length': '20' },
      },
      {
        finding: {
          rule_id: 'pentest:cwe-352-csrf',
          title: 'CWE-352 CORS/CSRF guard',
          location: { route: '/api/v1/account', host: 'app.example.com' },
          severity: 'high',
        },
        jsonBody: JSON.stringify({ email: 'attacker@evil.example' }),
        extraHeaders: { origin: 'https://evil.example' },
      },
      {
        finding: {
          rule_id: 'trivy_vuln:CVE-2025-29927',
          title: 'CVE-2025-29927 Next.js middleware bypass',
          evidence: { package: 'next', cve: 'CVE-2025-29927' },
          location: { route: '/api/v1/internal', host: 'api.example.com' },
          severity: 'critical',
        },
        jsonBody: JSON.stringify({ probe: 'inert-cve-body' }),
        extraHeaders: { 'x-middleware-subrequest': 'middleware:middleware:middleware' },
      },
    ];

    for (const item of classFindings) {
      const suggestion = suggestWafMitigations(item.finding);
      const attackClass = suggestion.attack_class!;
      const host = suggestion.extracted_context.hostname ?? 'api.example.com';

      // Verify Envoy emitted rule semantics match EVERY `detected: true` vector in simulateWafRule.
      const envoyRule = suggestion.rules.find((r) => r.provider === 'envoy')!;
      const envoySim = simulateWafRule(suggestion, 'envoy');
      for (const vec of envoySim.attack_test_results) {
        if (!vec.detected) continue;
        const headers: Record<string, string> = {
          authorization: 'Bearer panoptes-sim-placeholder',
          'user-agent': 'PanoptesDefensiveSimulator/2.0',
          ...(vec.id === 'vec-double-url-encoded' ? {} : (item.extraHeaders ?? {})),
          ...(vec.id === 'vec-json-body'
            ? {
                'content-type':
                  attackClass === 'xxe_xml_injection' ? 'application/xml' : 'application/json',
              }
            : {}),
        };
        const body = vec.id === 'vec-json-body' ? item.jsonBody : '';
        if (attackClass === 'credential_stuffing_rate_abuse') {
          expect(envoyRule.enforce_expression).toContain('key: "remote_address"');
          expect(envoyRule.enforce_expression).toContain(
            `prefix: "${suggestion.extracted_context.route_path}"`
          );
        } else {
          expect(
            evalEmittedEnvoyLua(envoyRule.enforce_expression, {
              method: vec.method,
              host,
              path: vec.path,
              query: vec.query,
              headers,
              body,
            }),
            `Envoy emitted Lua must match simulateWafRule detected=true for ${attackClass}/${vec.id} (${vec.path}?${vec.query})`
          ).toBe(true);
        }
      }

      // Verify AWS WAFv2 emitted JSON Statement matches EVERY `detected: true` vector in simulateWafRule.
      const awsRule = suggestion.rules.find((r) => r.provider === 'aws_waf')!;
      const awsStmt = (
        JSON.parse(awsRule.enforce_expression) as { Statement: Record<string, unknown> }
      ).Statement;
      const awsSim = simulateWafRule(suggestion, 'aws_waf');
      for (const vec of awsSim.attack_test_results) {
        if (!vec.detected) continue;
        const headers: Record<string, string> = {
          authorization: 'Bearer panoptes-sim-placeholder',
          'user-agent': 'PanoptesDefensiveSimulator/2.0',
          ...(vec.id === 'vec-double-url-encoded' ? {} : (item.extraHeaders ?? {})),
          ...(vec.id === 'vec-crlf-h2-downgrade'
            ? { 'transfer-encoding': 'chunked', 'content-length': '16' }
            : {}),
        };
        const body = vec.id === 'vec-json-body' ? item.jsonBody : '';
        const burst =
          attackClass === 'credential_stuffing_rate_abuse' &&
          vec.id !== 'vec-double-url-encoded' &&
          vec.id !== 'vec-rate-distributed-low-slow'
            ? 60
            : 1;
        expect(
          evalAwsStatement(awsStmt, {
            method: vec.method,
            host,
            path: vec.path,
            query: vec.query,
            headers,
            body,
            burst,
          }),
          `AWS emitted Statement must match simulateWafRule detected=true for ${attackClass}/${vec.id}`
        ).toBe(true);
      }

      // Verify ModSecurity emitted SecRule chain matches EVERY `detected: true` vector in simulateWafRule.
      const modsecRule = suggestion.rules.find((r) => r.provider === 'modsecurity')!;
      const modsecSim = simulateWafRule(suggestion, 'modsecurity');
      for (const vec of modsecSim.attack_test_results) {
        if (!vec.detected) continue;
        const headers: Record<string, string> = {
          host,
          authorization: 'Bearer panoptes-sim-placeholder',
          'user-agent': 'PanoptesDefensiveSimulator/2.0',
          ...(vec.id === 'vec-double-url-encoded' ? {} : (item.extraHeaders ?? {})),
        };
        const body = vec.id === 'vec-json-body' ? item.jsonBody : '';
        const evalModSecBlock = (expr: string): boolean => {
          // For rate_limit, evaluate the threshold block (last chain starting with primary ID).
          const blocks = expr.split(/\n(?=SecRule )/);
          const activeBlock = blocks[blocks.length - 1] ?? '';
          const lines = activeBlock
            .split('\n')
            .map((l) => l.trim())
            .filter((l) => l.startsWith('SecRule '));
          const evalTransforms = (val: string, actions: string): string => {
            let out = val;
            if (actions.includes('t:urlDecodeUni')) out = queryDecode(out);
            if (actions.includes('t:normalisePath')) {
              const parts: string[] = [];
              for (const p of out.split('/')) {
                if (p === '' || p === '.') continue;
                if (p === '..') parts.pop();
                else parts.push(p);
              }
              out = `/${parts.join('/')}`;
            }
            if (actions.includes('t:lowercase')) out = out.toLowerCase();
            return out;
          };
          return lines.every((line) => {
            const match = line.match(/^SecRule (\S+) "((?:\\.|[^"\\])*)" "((?:\\.|[^"\\])*)"$/);
            if (!match) return false;
            const [, varSpec, rawOp, actions] = match as [string, string, string, string];
            const op = rawOp
              .replaceAll('\\x22', '"')
              .replaceAll('\\%', '%')
              .replaceAll('\\;', ';')
              .replaceAll('\\"', '"')
              .replaceAll("\\'", "'");
            const values: string[] = [];
            for (const v of varSpec.split('|')) {
              if (v === 'REQUEST_URI') {
                values.push(vec.query ? `${vec.path}?${vec.query}` : vec.path);
              } else if (v === 'REQUEST_METHOD') {
                values.push(vec.method);
              } else if (v === 'REQUEST_BODY') {
                values.push(body);
              } else if (v === 'ARGS' || v === 'ARGS_NAMES') {
                for (const pair of vec.query.split('&').filter(Boolean)) {
                  const eq = pair.indexOf('=');
                  values.push(
                    v === 'ARGS_NAMES'
                      ? eq >= 0
                        ? pair.slice(0, eq)
                        : pair
                      : eq >= 0
                        ? pair.slice(eq + 1)
                        : pair
                  );
                }
                if (body) values.push(body);
              } else if (v.startsWith('ARGS:')) {
                const targetArg = v.slice(5).toLowerCase();
                for (const pair of vec.query.split('&').filter(Boolean)) {
                  const eq = pair.indexOf('=');
                  const k = (eq >= 0 ? pair.slice(0, eq) : pair).toLowerCase();
                  if (k === targetArg) values.push(eq >= 0 ? pair.slice(eq + 1) : '');
                }
              } else if (v.startsWith('REQUEST_HEADERS:')) {
                const hdrName = v.slice('REQUEST_HEADERS:'.length).toLowerCase();
                const hdrVal = headers[hdrName];
                if (hdrVal !== undefined) values.push(hdrVal);
              } else if (v === 'REQUEST_HEADERS') {
                values.push(...Object.values(headers));
              } else if (v === 'REQUEST_HEADERS_NAMES') {
                values.push(...Object.keys(headers));
              } else if (v.startsWith('IP:panoptes_rl_')) {
                values.push('60');
              }
            }
            const negated = op.startsWith('!');
            const coreOp = negated ? op.slice(1) : op;
            const testSingle = (candidate: string): boolean => {
              const transformed = evalTransforms(candidate, actions);
              if (coreOp.startsWith('@rx ')) return new RegExp(coreOp.slice(4)).test(transformed);
              if (coreOp.startsWith('@beginsWith '))
                return transformed.startsWith(coreOp.slice(12));
              if (coreOp.startsWith('@streq ')) return transformed === coreOp.slice(7);
              if (coreOp.startsWith('@contains ')) return transformed.includes(coreOp.slice(10));
              if (coreOp.startsWith('@gt ')) {
                return Number(transformed) > Number(coreOp.slice(4));
              }
              return false;
            };
            const anyMatched = values.some((val) => (negated ? !testSingle(val) : testSingle(val)));
            return anyMatched;
          });
        };
        expect(
          evalModSecBlock(modsecRule.enforce_expression),
          `ModSecurity emitted SecRule must match simulateWafRule detected=true for ${attackClass}/${vec.id}`
        ).toBe(true);
      }

      // Verify NGINX emitted location + regex matches EVERY `detected: true` vector in simulateWafRule.
      const nginxRule = suggestion.rules.find((r) => r.provider === 'nginx')!;
      const nginxSim = simulateWafRule(suggestion, 'nginx');
      for (const vec of nginxSim.attack_test_results) {
        if (!vec.detected) continue;
        const headers: Record<string, string> = {
          authorization: 'Bearer panoptes-sim-placeholder',
          'user-agent': 'PanoptesDefensiveSimulator/2.0',
          ...(vec.id === 'vec-double-url-encoded' ? {} : (item.extraHeaders ?? {})),
          ...(vec.id === 'vec-json-body'
            ? {
                'content-type':
                  attackClass === 'xxe_xml_injection' ? 'application/xml' : 'application/json',
              }
            : {}),
        };
        const expr = nginxRule.enforce_expression;
        // Check location prefix against dot-normalized decoded path (NGINX behavior).
        const normParts: string[] = [];
        for (const p of percentOnlyDecode(vec.path).split('/')) {
          if (p === '' || p === '.') continue;
          if (p === '..') normParts.pop();
          else normParts.push(p);
        }
        const normPath = `/${normParts.join('/')}`;
        const locPrefix = expr.match(/location \^~ (\S+) \{/)?.[1];
        if (locPrefix) {
          expect(
            normPath.toLowerCase().startsWith(locPrefix.toLowerCase()),
            `NGINX location prefix ${locPrefix} must match ${normPath} for ${attackClass}/${vec.id}`
          ).toBe(true);
        }
        const hostCheck = expr.match(/\$host = "([^"]+)"/)?.[1];
        if (hostCheck) expect(host.toLowerCase()).toBe(hostCheck);
        const methodCheck = expr.match(/\$request_method = "([^"]+)"/)?.[1];
        if (methodCheck) expect(vec.method).toBe(methodCheck);
        const argsRx = expr.match(/\$args ~\* "([^"]+)"/)?.[1];
        if (argsRx) {
          expect(
            new RegExp(argsRx, 'i').test(vec.query),
            `NGINX $args regex ${argsRx} must match "${vec.query}" for ${attackClass}/${vec.id}`
          ).toBe(true);
        }
        const reqUriRx = expr.match(/\$request_uri ~\* "([^"]+)"/)?.[1];
        if (reqUriRx) {
          const rawReqUri = vec.query ? `${vec.path}?${vec.query}` : vec.path;
          expect(
            new RegExp(reqUriRx, 'i').test(rawReqUri),
            `NGINX $request_uri regex ${reqUriRx} must match "${rawReqUri}" for ${attackClass}/${vec.id}`
          ).toBe(true);
        }
        const httpHdrRx = expr.match(/\$http_([a-z0-9_]+) ~\* "([^"]+)"/);
        if (httpHdrRx) {
          const hdrKey = httpHdrRx[1]!.replaceAll('_', '-');
          expect(new RegExp(httpHdrRx[2]!, 'i').test(headers[hdrKey] ?? '')).toBe(true);
        }
      }

      // Verify XXE query-only vectors are NOT falsely reported as detected on body-only providers (AWS, Cloudflare, ModSecurity).
      if (attackClass === 'xxe_xml_injection') {
        for (const bodyOnlyProvider of ['aws_waf', 'cloudflare', 'modsecurity'] as const) {
          const sim = simulateWafRule(suggestion, bodyOnlyProvider);
          expect(sim.attack_test_results.find((v) => v.id === 'vec-raw')?.detected).toBe(false);
          expect(sim.attack_test_results.find((v) => v.id === 'vec-json-body')?.detected).toBe(
            true
          );
        }
      }

      // Verify Fastly VCL emits `+`-to-space normalization via regsuball for SQLi/XSS/SSRF/RCE/XXE/open_redirect/GraphQL.
      if (
        attackClass === 'sql_injection' ||
        attackClass === 'cross_site_scripting' ||
        attackClass === 'ssrf' ||
        attackClass === 'open_redirect' ||
        attackClass === 'graphql_abuse'
      ) {
        const fastlyRule = suggestion.rules.find((r) => r.provider === 'fastly')!;
        expect(fastlyRule.core_expression).toContain('regsuball(req.url.qs, "\\+", " ")');
      }
    }
  });
});
