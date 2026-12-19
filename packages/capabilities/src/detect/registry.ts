import { readdirSync, readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { type RuleDocument, hasBothTestKinds, validateRuleDocument } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { compileRule, runRuleTests, type LanguageRule } from './language.js';
import { TEAM_ADMINS } from './lists.js';

export function ruleDirectory(folder: 'detections' | 'playbooks') {
  let root = path.dirname(fileURLToPath(import.meta.url));
  for (;;) {
    const candidate = path.join(root, 'rules', folder);
    if (existsSync(candidate)) return candidate;
    const parent = path.dirname(root);
    if (parent === root) throw new Error('Rules directory missing.');
    root = parent;
  }
}
export function readDocuments(folder: 'detections' | 'playbooks') {
  const root = ruleDirectory(folder);
  return readdirSync(root)
    .filter((f) => f.endsWith('.yaml'))
    .sort()
    .map((file) => {
      const input = readFileSync(path.join(root, file), 'utf8');
      if (input.length > 100000) throw new Error('Rule file exceeds size limit.');
      const document: unknown = parse(input, { maxAliasCount: 0, uniqueKeys: true });
      return { file, document };
    });
}
let installed: LanguageRule[] | undefined;
export function platformRules() {
  if (installed) return installed;
  const files = readDocuments('detections');
  if (!files.length) throw new Error('No application rules available.');
  installed = files.map(({ file, document }) => {
    const checked = validateRuleDocument(document);
    if (
      !checked.ok ||
      file !== checked.document.key + '.yaml' ||
      !hasBothTestKinds(checked.document)
    )
      throw new Error('Invalid built-in rule in ' + file);
    const compiled = compileRule(checked.document, { knownLists: new Set([TEAM_ADMINS]) });
    if (!compiled.ok || !runRuleTests(checked.document).every((t) => t.passed))
      throw new Error('Example mismatch in ' + file);
    return compiled.rule;
  });
  return installed;
}
export function builtinDocuments(): RuleDocument[] {
  return platformRules().map((r) => r.document);
}
export async function allDetections(db: Sql | TransactionSql, knownLists: ReadonlySet<string>) {
  const records = await db<{ key: string; version: number; builtin: boolean; document: unknown }[]>`
  select d.key,d.version,d.builtin,v.document from detections d join detection_versions v
   on v.detection_id=d.id and v.version=d.version order by d.key`;
  const rules = new Map(platformRules().map((rule) => [rule.key, rule]));
  for (const row of records) {
    const checked = validateRuleDocument(row.document);
    if (!checked.ok || checked.document.key !== row.key)
      throw new Error('Stored rule version is invalid.');
    const compiled = compileRule(checked.document, { knownLists });
    if (!compiled.ok) throw new Error('Stored rule refers to an unavailable list.');
    rules.set(row.key, { ...compiled.rule, version: row.version });
  }
  return [...rules.values()];
}
