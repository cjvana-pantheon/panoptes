import { randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { type Actor, exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import {
  effectiveLicensePolicy,
  licensePolicyCapabilities,
  licensesEvaluateSbom,
  licensesIgnoreList,
  licensesIgnoreRevoke,
  licensesIgnoreUpsert,
  licensesPolicyList,
  licensesPolicyUpsert,
  recordLicenseRuleUse,
} from './license-policies.js';
import { NOW, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

describe('distribution-aware open-source license policy capabilities', () => {
  it('enforces admin/MCP boundaries, distribution precedence, scoped ignores, and zero-match diagnostics', () =>
    withRuntimeTestDb(async (db) => {
      expect(exposedOverMcp(licensesPolicyList)).toBe(true);
      expect(exposedOverMcp(licensesIgnoreList)).toBe(true);
      expect(exposedOverMcp(licensesEvaluateSbom)).toBe(true);
      expect(exposedOverMcp(licensesPolicyUpsert)).toBe(false);
      expect(exposedOverMcp(licensesIgnoreUpsert)).toBe(false);
      expect(exposedOverMcp(licensesIgnoreRevoke)).toBe(false);

      const adminId = await insertAccount(db, { role: 'admin', email: 'lic-admin@example.test' });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'read'] };
      const reader = tokenActor(randomUUID(), ['read']);

      // Non-admin read token cannot upsert policies.
      await expectCode(
        invokeWith(licensePolicyCapabilities, ctxFor(db, reader), 'licenses.policy_upsert', {
          scope_kind: 'org',
          scope_target: '*',
          distribution_context: 'saas_internal',
        }),
        'forbidden'
      );
      await watch(db, 'demo/saas-app');

      // Org default SaaS policy + distributed repo override.
      await invokeWith(licensePolicyCapabilities, ctxFor(db, admin), 'licenses.policy_upsert', {
        scope_kind: 'org',
        scope_target: '*',
        distribution_context: 'saas_internal',
      });
      const repoPolicy = (await invokeWith(
        licensePolicyCapabilities,
        ctxFor(db, admin),
        'licenses.policy_upsert',
        {
          scope_kind: 'repo',
          scope_target: 'demo/cli-tool',
          distribution_context: 'distributed_customer',
        }
      )) as { id: string; strong_copyleft_action: string };
      expect(repoPolicy.strong_copyleft_action).toBe('deny');

      // Add one matching ignore rule and one zero-match ignore rule.
      const matchedRule = (await invokeWith(
        licensePolicyCapabilities,
        ctxFor(db, admin),
        'licenses.ignore_upsert',
        {
          repo_pattern: 'demo/*',
          package_pattern: 'k6-runner',
          license_pattern: 'AGPL-*',
          rationale: 'Internal load generator only; never distributed',
          ticket_ref: 'SEC-101',
          approved_by: 'Legal Review',
        }
      )) as { id: string };
      const unmatchedRule = (await invokeWith(
        licensePolicyCapabilities,
        ctxFor(db, admin),
        'licenses.ignore_upsert',
        {
          package_pattern: 'stale-pkg',
          rationale: 'Legacy exception to test zero-match detection',
        }
      )) as { id: string };

      const ignoreList = (await invokeWith(
        licensePolicyCapabilities,
        ctxFor(db, reader),
        'licenses.ignore_list',
        {}
      )) as { items: { id: string; zero_match_warning: boolean }[] };
      expect(ignoreList.items).toHaveLength(2);
      // Nothing has evaluated either rule yet, so neither can be called unused.
      expect(ignoreList.items.some((r) => r.zero_match_warning)).toBe(false);

      // Evaluate distributed repo: GPL denied, AGPL on k6-runner ignored, unmatchedRule flagged.
      const evalRes = (await invokeWith(
        licensePolicyCapabilities,
        ctxFor(db, reader),
        'licenses.evaluate_sbom',
        {
          repo: 'demo/cli-tool',
          components: [
            { name: 'chalk', version: '5.0.0', ecosystem: 'npm', license: 'MIT' },
            { name: 'gpl-lib', version: '1.0.0', ecosystem: 'npm', license: 'GPL-3.0-only' },
            { name: 'k6-runner', version: '0.50.0', ecosystem: 'golang', license: 'AGPL-3.0-only' },
          ],
        }
      )) as {
        passed: boolean;
        distribution_context: string;
        counts: Record<string, number>;
        matched_ignore_rule_ids: string[];
        unmatched_active_ignore_rule_ids: string[];
      };
      expect(evalRes.distribution_context).toBe('distributed_customer');
      expect(evalRes.passed).toBe(false);
      expect(evalRes.counts).toEqual({ allow: 1, warn: 0, deny: 1, ignored: 1 });
      expect(evalRes.matched_ignore_rule_ids).toEqual([matchedRule.id]);
      expect(evalRes.unmatched_active_ignore_rule_ids).toEqual([unmatchedRule.id]);

      // Revoking unmatchedRule removes it from active unmatched list.
      await invokeWith(licensePolicyCapabilities, ctxFor(db, admin), 'licenses.ignore_revoke', {
        id: unmatchedRule.id,
      });
      const evalAfterRevoke = (await invokeWith(
        licensePolicyCapabilities,
        ctxFor(db, reader),
        'licenses.evaluate_sbom',
        {
          repo: 'demo/saas-app',
          components: [
            { name: 'gpl-lib', version: '1.0.0', ecosystem: 'npm', license: 'GPL-3.0-only' },
          ],
        }
      )) as {
        passed: boolean;
        distribution_context: string;
        unmatched_active_ignore_rule_ids: string[];
      };
      expect(evalAfterRevoke.distribution_context).toBe('saas_internal');
      expect(evalAfterRevoke.passed).toBe(true);
      expect(evalAfterRevoke.unmatched_active_ignore_rule_ids).toEqual([matchedRule.id]);

      // Explicit distribution_context override must apply that context's defaults instead of org saas_internal.
      const evalOverride = (await invokeWith(
        licensePolicyCapabilities,
        ctxFor(db, reader),
        'licenses.evaluate_sbom',
        {
          repo: 'demo/saas-app',
          distribution_context: 'distributed_customer',
          components: [
            { name: 'gpl-lib', version: '1.0.0', ecosystem: 'npm', license: 'GPL-3.0-only' },
          ],
        }
      )) as { passed: boolean; distribution_context: string; counts: Record<string, number> };
      expect(evalOverride.distribution_context).toBe('distributed_customer');
      expect(evalOverride.passed).toBe(false);
      expect(evalOverride.counts.deny).toBe(1);

      // Evaluate persisted sbom_snapshots row joined through repos.
      const [repoRow] = await db<{ id: string }[]>`
        insert into repos (name, url, branches)
        values ('demo/cli-tool', 'https://github.com/demo/cli-tool.git', array['main'])
        returning id`;
      const [snapRow] = await db<{ id: string }[]>`
        insert into sbom_snapshots
          (repo_id, branch, format, generator, generator_version, digest_sha256, component_count, document)
        values (
          ${repoRow!.id}::uuid, 'main', 'cyclonedx_1_7', 'syft', '1.0.0',
          ${'a'.repeat(64)}, 1,
          ${db.json({
            bomFormat: 'CycloneDX',
            components: [
              {
                name: 'bad-pkg',
                version: '1.0.0',
                purl: 'pkg:npm/bad-pkg@1.0.0',
                licenses: [{ expression: 'GPL-3.0-only' }, { expression: 'AGPL-3.0-only OR MIT' }],
              },
            ],
          })}::jsonb
        )
        returning id`;
      const evalSnap = (await invokeWith(
        licensePolicyCapabilities,
        ctxFor(db, reader),
        'licenses.evaluate_sbom',
        { sbom_snapshot_id: snapRow!.id }
      )) as { passed: boolean; distribution_context: string; counts: Record<string, number> };
      expect(evalSnap.distribution_context).toBe('distributed_customer');
      expect(evalSnap.passed).toBe(false);
      expect(evalSnap.counts.deny).toBe(1);

      // Reject whitespace-only scope_target / rationale / criteria and unknown policy_id cleanly.
      await expectCode(
        invokeWith(licensePolicyCapabilities, ctxFor(db, admin), 'licenses.policy_upsert', {
          scope_kind: 'repo',
          scope_target: '   ',
        }),
        'invalid_input'
      );
      await expectCode(
        invokeWith(licensePolicyCapabilities, ctxFor(db, admin), 'licenses.ignore_upsert', {
          package_pattern: '   ',
          rationale: 'Valid rationale text',
        }),
        'invalid_input'
      );
      await expectCode(
        invokeWith(licensePolicyCapabilities, ctxFor(db, admin), 'licenses.ignore_upsert', {
          policy_id: randomUUID(),
          package_pattern: 'foo',
          rationale: 'References missing policy',
        }),
        'not_found'
      );
    }));
});

const DAY = 86_400_000;

async function asAdmin(db: Sql): Promise<(name: string, input: object) => Promise<unknown>> {
  const id = await insertAccount(db, { role: 'admin', email: 'lic-admin@example.test' });
  const actor: Actor = { kind: 'account', id, scopes: ['admin', 'read'] };
  return (name, input) => invokeWith(licensePolicyCapabilities, ctxFor(db, actor), name, input);
}
const reader = tokenActor(randomUUID(), ['read']);
const evaluate = async (db: Sql, input: object): Promise<Record<string, unknown>> =>
  (await invokeWith(
    licensePolicyCapabilities,
    ctxFor(db, reader),
    'licenses.evaluate_sbom',
    input
  )) as Record<string, unknown>;
const gpl = { name: 'gpl-lib', version: '1.0.0', ecosystem: 'npm', license: 'GPL-3.0-only' };

async function snapshot(db: Sql, document: object, count: number, repoId: string): Promise<string> {
  const [row] = await db<{ id: string }[]>`
    insert into sbom_snapshots (repo_id, branch, format, generator, generator_version,
                                digest_sha256, component_count, document)
    values (${repoId}::uuid, 'main', 'cyclonedx_1_7', 'syft', '1.0.0', ${'a'.repeat(64)},
            ${count}, ${db.json(document)}::jsonb)
    returning id`;
  return row!.id;
}
async function watch(db: Sql, name: string): Promise<string> {
  const [row] = await db<{ id: string }[]>`
    insert into repos (name, url, branches)
    values (${name}, ${`https://github.com/${name}.git`}, array['main']) returning id`;
  return row!.id;
}

describe('license policy storage', () => {
  it('keeps every field an update leaves out', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await asAdmin(db);
      const target = { scope_kind: 'repo', scope_target: 'demo/cli-tool' };
      await admin('licenses.policy_upsert', {
        ...target,
        distribution_context: 'distributed_customer',
        weak_copyleft_action: 'deny',
        deny_licenses: ['BSD-4-Clause'],
        first_party_packages: ['@northwind/*'],
        notes: 'Shipped as a binary',
      });
      expect(
        await admin('licenses.policy_upsert', { ...target, allow_licenses: ['MIT'] })
      ).toMatchObject({
        distribution_context: 'distributed_customer',
        strong_copyleft_action: 'deny',
        weak_copyleft_action: 'deny',
        allow_licenses: ['MIT'],
        deny_licenses: ['BSD-4-Clause'],
        first_party_packages: ['@northwind/*'],
        notes: { text: 'Shipped as a binary' },
      });
      expect(await evaluate(db, { repo: 'demo/cli-tool', components: [gpl] })).toMatchObject({
        passed: false,
      });
      // A new context moves what was at the old context's default, and keeps what was chosen.
      expect(
        await admin('licenses.policy_upsert', {
          ...target,
          distribution_context: 'saas_internal',
          deny_licenses: [],
          notes: null,
        })
      ).toMatchObject({
        strong_copyleft_action: 'allow',
        network_copyleft_action: 'deny',
        weak_copyleft_action: 'deny',
        allow_licenses: ['MIT'],
        deny_licenses: [],
        notes: null,
      });
    }));

  it('starts a new policy from the one that judged its target until then', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await asAdmin(db);
      await watch(db, 'demo/cli-tool');
      const mpl = { ...gpl, name: 'mpl-lib', license: 'MPL-2.0' };
      const judged = async () =>
        (await evaluate(db, { repo: 'demo/cli-tool', components: [gpl, mpl] })).counts;
      expect(await judged()).toEqual({ allow: 0, warn: 1, deny: 1, ignored: 0 });

      const org = { scope_kind: 'org', scope_target: '*' };
      expect(
        await admin('licenses.policy_upsert', { ...org, deny_licenses: ['BUSL-1.1'] })
      ).toMatchObject({
        distribution_context: 'distributed_customer',
        strong_copyleft_action: 'deny',
        deny_licenses: ['BUSL-1.1'],
      });
      expect(await judged()).toEqual({ allow: 0, warn: 1, deny: 1, ignored: 0 });

      await admin('licenses.policy_upsert', {
        ...org,
        deny_licenses: ['MPL-2.0'],
        prohibited_action: 'warn',
        first_party_packages: ['@northwind/*'],
      });
      const repo = { scope_kind: 'repo', scope_target: 'demo/cli-tool' };
      expect(
        await admin('licenses.policy_upsert', { ...repo, allow_licenses: ['EPL-2.0'] })
      ).toMatchObject({
        distribution_context: 'distributed_customer',
        prohibited_action: 'warn',
        allow_licenses: ['EPL-2.0'],
        deny_licenses: ['MPL-2.0'],
        first_party_packages: ['@northwind/*'],
      });
      expect(await judged()).toEqual({ allow: 0, warn: 0, deny: 2, ignored: 0 });

      // A context the caller names moves the inherited defaults, and a list it sends is the list.
      expect(
        await admin('licenses.policy_upsert', {
          scope_kind: 'repo',
          scope_target: 'demo/service',
          distribution_context: 'saas_internal',
          deny_licenses: [],
        })
      ).toMatchObject({
        strong_copyleft_action: 'allow',
        prohibited_action: 'warn',
        deny_licenses: [],
      });
    }));

  it('saves a policy only for a target it can match', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await asAdmin(db);
      await watch(db, 'Demo/Api-Service');
      await expectCode(
        admin('licenses.policy_upsert', { scope_kind: 'service', scope_target: 'billing' }),
        'invalid_input'
      );
      await expectCode(
        admin('licenses.policy_upsert', { scope_kind: 'service', scope_target: randomUUID() }),
        'not_found'
      );
      await expectCode(
        admin('licenses.policy_upsert', { scope_kind: 'repo', scope_target: 'not a repo' }),
        'invalid_input'
      );
      const input = { scope_kind: 'repo', distribution_context: 'distributed_customer' };
      expect(
        await admin('licenses.policy_upsert', { ...input, scope_target: 'demo/api-service' })
      ).toMatchObject({ scope_target: 'Demo/Api-Service' });
      await admin('licenses.policy_upsert', { ...input, scope_target: 'DEMO/api-service' });
      expect(await admin('licenses.policy_list', {})).toMatchObject({ items: { length: 1 } });
      expect(await evaluate(db, { repo: 'demo/API-service', components: [gpl] })).toMatchObject({
        policy_source: 'repo',
        passed: false,
      });
    }));

  it('lets the policy of a named service win over the policy of its repository', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await asAdmin(db);
      const [service] = await db<{ id: string }[]>`
        insert into services (name, owner_account_id, criticality, sensitivity, changed_by)
        select 'Northwind Ledger', id, 'high', 'internal', id from accounts limit 1 returning id`;
      await admin('licenses.policy_upsert', {
        scope_kind: 'repo',
        scope_target: 'demo/ledger',
        distribution_context: 'saas_internal',
      });
      await admin('licenses.policy_upsert', {
        scope_kind: 'service',
        scope_target: service!.id,
        distribution_context: 'distributed_customer',
      });
      expect(
        await evaluate(db, { repo: 'demo/ledger', service_id: service!.id, components: [gpl] })
      ).toMatchObject({ policy_source: 'service', passed: false });
      expect(await evaluate(db, { repo: 'demo/ledger', components: [gpl] })).toMatchObject({
        policy_source: 'repo',
        passed: true,
      });
    }));

  it('refuses list entries and ignore rules that could never match or never end', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await asAdmin(db);
      const org = { scope_kind: 'org', scope_target: '*' };
      for (const input of [
        { ...org, deny_licenses: ['MIT OR GPL-3.0-only'] },
        { ...org, allow_licenses: ['GPL-*'] },
        { ...org, first_party_packages: ['*'] },
        // The CI gate's script carries printable ASCII, and must judge as the scanner does.
        { ...org, deny_licenses: ['Licence Libre du Qu\u00e9bec'] },
        { ...org, deny_licenses: ['\u2018GPL-3.0-only\u2019'] },
        { ...org, allow_licenses: ['GPL-3.0-only\nMIT'] },
        { ...org, first_party_packages: ['@n\u00f6rth/*'] },
      ]) {
        await expectCode(admin('licenses.policy_upsert', input), 'invalid_input');
      }
      const rule = { package_pattern: 'k6-runner', rationale: 'Load generator, never shipped' };
      const at = (days: number) => new Date(NOW.getTime() + days * DAY).toISOString();
      for (const input of [
        { ...rule, expires_at: at(-1) },
        { ...rule, expires_at: at(400) },
        { ...rule, expires_at: null },
        { package_pattern: '*', rationale: 'Everything' },
        { ...rule, license_pattern: 'GPL-2.0-only AND SSPL-1.0' },
        { ...rule, package_pattern: 'k\u00f6nig' },
        { ...rule, path_pattern: 'dienste/\u00fcber/*' },
      ]) {
        await expectCode(admin('licenses.ignore_upsert', input), 'invalid_input');
      }
      const saved = (await admin('licenses.ignore_upsert', rule)) as {
        expires_at: Date;
        created_at: Date;
      };
      expect(saved.expires_at.getTime() - saved.created_at.getTime()).toBe(90 * DAY);
    }));

  it('warns about a rule only when every repository it covers was read for it', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await asAdmin(db);
      const add = async (input: object): Promise<string> => {
        const rule = { ecosystem: 'npm', rationale: 'Reviewed', ...input };
        return ((await admin('licenses.ignore_upsert', rule)) as { id: string }).id;
      };
      const [shop, ledger] = [await watch(db, 'demo/shop'), await watch(db, 'demo/ledger')];
      await admin('licenses.policy_upsert', { scope_kind: 'org', scope_target: '*' });
      const ledgerPolicy = (await admin('licenses.policy_upsert', {
        scope_kind: 'repo',
        scope_target: 'demo/ledger',
      })) as { id: string };
      const used = await add({ package_pattern: 'used' });
      const everywhere = await add({ package_pattern: 'unused' });
      const shopOnly = await add({ package_pattern: 'unused', repo_pattern: 'demo/sh*' });
      const ofLedger = await add({ package_pattern: 'unused', policy_id: ledgerPolicy.id });
      const nowhere = await add({ package_pattern: 'unused', repo_pattern: 'other/*' });
      const names = new Map([
        [used, 'used'],
        [everywhere, 'everywhere'],
        [shopOnly, 'shopOnly'],
        [ofLedger, 'ofLedger'],
        [nowhere, 'nowhere'],
      ]);
      const at = new Date('2026-12-20T00:00:00.000Z');
      const scan = (repo_id: string, evaluated: string[], unread: string[] = [], hits = 0) =>
        recordLicenseRuleUse(
          db,
          {
            hits: new Map(hits === 0 ? [] : [[used, hits]]),
            coverage: { repo_id, evaluated: new Set(evaluated), unread: new Set(unread) },
          },
          at
        );
      const items = async () =>
        (
          (await admin('licenses.ignore_list', {})) as {
            items: {
              id: string;
              hit_count: number;
              last_hit_at: Date;
              zero_match_warning: boolean;
            }[];
          }
        ).items;
      const unused = async () =>
        (await items())
          .filter((item) => item.zero_match_warning)
          .map((item) => names.get(item.id))
          .sort();

      expect(await unused()).toEqual([]);
      // One repository out of two says nothing about the rule that covers both.
      await scan(shop, [used, everywhere, shopOnly], [], 2);
      expect(await unused()).toEqual(['shopOnly']);
      await scan(ledger, [ofLedger], [everywhere]);
      expect(await unused()).toEqual(['ofLedger', 'shopOnly']);
      await scan(ledger, [everywhere, ofLedger]);
      expect(await unused()).toEqual(['everywhere', 'ofLedger', 'shopOnly']);
      // A later scan that could not read everything takes its earlier word back.
      await scan(shop, [], [everywhere, shopOnly]);
      expect(await unused()).toEqual(['ofLedger']);
      // A repository nobody scans any more no longer counts.
      await db`update repos set enabled = false where id = ${shop}`;
      expect(await unused()).toEqual(['everywhere', 'ofLedger']);

      await recordLicenseRuleUse(db, { hits: new Map([[used, 1]]) }, new Date(at.getTime() - DAY));
      expect((await items()).find((item) => item.id === used)).toMatchObject({
        hit_count: 3,
        last_hit_at: at,
      });
      await db`update license_ignore_rules set hit_count = 2147483646 where id = ${used}`;
      await recordLicenseRuleUse(db, { hits: new Map([[used, 5]]) }, at);
      expect((await items()).find((item) => item.id === used)?.hit_count).toBe(2_147_483_647);
    }));

  it('falls back to the policy that restricts the most when none is stored', () =>
    withRuntimeTestDb(async (db) => {
      expect(await effectiveLicensePolicy(db, { repo: 'demo/new' }, new Date())).toMatchObject({
        source: 'built_in',
        policy_id: null,
        policy: { distribution_context: 'distributed_customer' },
      });
      expect(await evaluate(db, { repo: 'demo/new', components: [gpl] })).toMatchObject({
        policy_source: 'built_in',
        passed: false,
      });
    }));
});

describe('licenses.evaluate_sbom coverage', () => {
  it('previews default tier actions even for the saved context and keeps scoped exceptions', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await asAdmin(db);
      const repo = 'demo/api-service';
      await admin('licenses.policy_upsert', {
        scope_kind: 'repo',
        scope_target: repo,
        distribution_context: 'saas_internal',
        strong_copyleft_action: 'deny',
        deny_licenses: ['BSD-3-Clause'],
        allow_licenses: ['AGPL-3.0-only'],
        first_party_packages: ['@northwind/*'],
      });
      await admin('licenses.ignore_upsert', {
        repo_pattern: repo,
        package_pattern: 'waived',
        rationale: 'Reviewed for this service',
      });
      const components = [
        gpl,
        { ...gpl, name: 'denied', license: 'BSD-3-Clause' },
        { ...gpl, name: 'allowed', license: 'AGPL-3.0-only' },
        { ...gpl, name: 'waived', license: 'SSPL-1.0' },
        { ...gpl, name: '@northwind/ledger', license: null },
      ];
      const saved = { counts: { allow: 2, deny: 2, ignored: 1, warn: 0 } };
      expect(await evaluate(db, { repo, components })).toMatchObject(saved);
      expect(
        await evaluate(db, { repo, components, distribution_context: 'saas_internal' })
      ).toMatchObject({
        counts: { allow: 3, deny: 1, ignored: 1, warn: 0 },
        violations: [{ name: { text: 'denied' } }],
      });
      expect(await evaluate(db, { repo, components })).toMatchObject(saved);
    }));

  it('never passes when it read nothing, or not all of a document', () =>
    withRuntimeTestDb(async (db) => {
      const repoId = await watch(db, 'demo/cli-tool');
      const cdx = (...components: object[]) => ({ bomFormat: 'CycloneDX', components });
      const mit = { name: 'left', version: '1', licenses: [{ license: { id: 'MIT' } }] };
      const cases: [object, string, string][] = [
        [{}, 'not_run', 'no_input'],
        [{ repo: 'demo/cli-tool' }, 'not_run', 'no_input'],
        [{ repo: 'demo/unheard-of' }, 'not_run', 'unknown_repo'],
        [{ components: [] }, 'not_run', 'no_components'],
        [{ components: [{ ...gpl, license: null }] }, 'not_run', 'no_license_data'],
        [{ sbom_snapshot_id: await snapshot(db, cdx(), 0, repoId) }, 'not_run', 'no_components'],
        [
          { sbom_snapshot_id: await snapshot(db, {}, 250, repoId) },
          'not_run',
          'unsupported_document',
        ],
        [
          { sbom_snapshot_id: await snapshot(db, { '@graph': [{ name: 'gpl' }] }, 1, repoId) },
          'not_run',
          'unsupported_document',
        ],
        [
          { sbom_snapshot_id: await snapshot(db, cdx(mit), 250, repoId) },
          'incomplete',
          'component_count_mismatch',
        ],
      ];
      for (const [input, status, reason] of cases) {
        expect(await evaluate(db, input), JSON.stringify(input)).toMatchObject({
          status,
          status_reason: reason,
          passed: false,
        });
      }
      const whole = await snapshot(db, cdx(mit), 1, repoId);
      expect(await evaluate(db, { sbom_snapshot_id: whole })).toMatchObject({
        status: 'evaluated',
        status_reason: null,
        passed: true,
        document: { recorded_components: 1, entries: 1, not_packages: 0 },
      });
      await expectCode(
        evaluate(db, { sbom_snapshot_id: whole, components: [gpl] }),
        'invalid_input'
      );
      await expectCode(
        evaluate(db, { sbom_snapshot_id: whole, repo: 'demo/other' }),
        'invalid_input'
      );
    }));

  it('does not judge a repository it does not know by the policy of another', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await asAdmin(db);
      await watch(db, 'demo/one');
      const org = { scope_kind: 'org', scope_target: '*', distribution_context: 'saas_internal' };
      await admin('licenses.policy_upsert', org);
      const repo = { scope_kind: 'repo', distribution_context: 'distributed_customer' };
      await admin('licenses.policy_upsert', { ...repo, scope_target: 'demo/one' });
      expect(await evaluate(db, { repo: 'demo/one', components: [gpl] })).toMatchObject({
        status: 'evaluated',
        counts: { deny: 1 },
      });
      expect(await evaluate(db, { repo: 'demo/onee', components: [gpl] })).toMatchObject({
        status: 'incomplete',
        status_reason: 'unknown_repo',
        policy_source: 'org',
        passed: false,
        counts: { allow: 1 },
      });
      // A stored policy is enough to know it, and no repository is judged by the organization's.
      await admin('licenses.policy_upsert', { ...repo, scope_target: 'demo/unwatched' });
      const mit = { ...gpl, license: 'MIT' };
      for (const input of [{ repo: 'demo/unwatched', components: [mit] }, { components: [gpl] }]) {
        expect(await evaluate(db, input)).toMatchObject({ status: 'evaluated', passed: true });
      }
    }));

  it('does not pass when it read the licenses of a part only', () =>
    withRuntimeTestDb(async (db) => {
      const repoId = await watch(db, 'demo/cli-tool');
      const component = (name: string, purl: string, license?: string) => ({
        name,
        version: '1',
        purl: `pkg:${purl}/${name}@1`,
        ...(license === undefined ? {} : { licenses: [{ license: { id: license } }] }),
      });
      const many = (count: number, purl: string, license?: string) =>
        Array.from({ length: count }, (_, i) => component(`${purl}-${String(i)}`, purl, license));
      const judge = async (components: object[]) =>
        evaluate(db, {
          sbom_snapshot_id: await snapshot(
            db,
            { bomFormat: 'CycloneDX', components },
            components.length,
            repoId
          ),
        });
      expect(await judge([...many(9, 'npm', 'MIT'), ...many(2, 'composer')])).toMatchObject({
        status: 'incomplete',
        status_reason: 'ecosystem_without_licenses',
        ecosystems_without_licenses: [{ text: 'composer' }],
        passed: false,
      });
      expect(await judge([...many(2, 'npm', 'MIT'), ...many(3, 'npm')])).toMatchObject({
        status: 'incomplete',
        status_reason: 'mostly_without_license',
        without_license: 3,
        passed: false,
      });
      // A few packages without one are for the policy's unknown action.
      expect(await judge([...many(3, 'npm', 'MIT'), ...many(3, 'npm')])).toMatchObject({
        status: 'evaluated',
        counts: { allow: 3, warn: 3 },
        passed: true,
      });
      // `generic` is no ecosystem, and an ignore rule for one answers for it.
      expect(await judge([...many(3, 'npm', 'MIT'), ...many(1, 'generic')])).toMatchObject({
        status: 'evaluated',
      });
      const admin = await asAdmin(db);
      await admin('licenses.ignore_upsert', { ecosystem: 'composer', rationale: 'Read by hand' });
      expect(await judge([...many(9, 'npm', 'MIT'), ...many(2, 'composer')])).toMatchObject({
        status: 'evaluated',
        counts: { allow: 9, ignored: 2 },
        passed: true,
      });
    }));

  it('lists denied components first and says when the list was cut', () =>
    withRuntimeTestDb(async (db) => {
      const components = [
        ...Array.from({ length: 600 }, (_, i) => ({
          name: `odd-${String(i)}`,
          version: '1',
          license: 'Some License',
        })),
        gpl,
      ];
      const result = await evaluate(db, { components });
      expect(result).toMatchObject({ counts: { warn: 600, deny: 1 }, violations_truncated: true });
      const violations = result.violations as { action: string }[];
      expect(violations).toHaveLength(500);
      expect(violations[0]?.action).toBe('deny');
    }));
});
