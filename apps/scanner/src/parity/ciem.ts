// Opt-in CIEM analyzer (`ciem.scan`, PANOPTES_SCANNER_CIEM_ENABLED=false).
// Deterministically analyzes repository SQL migrations (including DO $$ blocks via dynamic.ts),
// RLS policies, grants/revokes, SECURITY DEFINER overloads, storage buckets, Supabase config.toml,
// optional `to_regclass`-guarded security_monitor views, and live `activity_sources.catalog`
// snapshots to build a who-can-reach-what access graph and file or close `ciem:*` posture findings.

import {
  branchSchema,
  fileFinding,
  isWatchableUrl,
  repoNameSchema,
  repositoryAsset,
} from '@panoptes/capabilities';
import {
  type CatalogSnapshot,
  type CiemPrincipalKind,
  type CiemPrivilege,
  type CiemResourceKind,
  type Severity,
  catalogSnapshotSchema,
  fingerprint,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { parse as parseToml } from 'smol-toml';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import { type CatalogView, runDoBlock } from '../code/checks/dynamic.js';
import { isStaticAnalysisRulePath, isTestOrFixturePath } from '../code/classification.js';
import { argTypes, roleList } from '../code/checks/migrations.js';
import {
  IDENT,
  QNAME,
  identifier,
  qualifiedName,
  splitStatements,
  splitTopLevel,
} from '../code/checks/sql.js';
import { BLOB_MAX_BYTES, fetchBranch } from '../inventory/git.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { sanitizeJsonObject } from './sanitize.js';

export const DEFAULT_ALLOWED_PUBLIC_BUCKETS = ['blog-assets', 'email-assets'] as const;

export const CIEM_RULES = [
  'table_missing_rls',
  'overly_permissive_grant',
  'permissive_rls_policy',
  'definer_missing_search_path',
  'public_storage_bucket',
  'undocumented_public_function',
  'unbounded_public_share',
] as const;
export type CiemRule = (typeof CIEM_RULES)[number];

interface RuleMeta {
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
}

const RULE_META: Readonly<Record<CiemRule, RuleMeta>> = {
  table_missing_rls: {
    severity: 'high',
    title: 'Public schema tables without row level security',
    description:
      'One or more tables in the public schema have no ENABLE ROW LEVEL SECURITY statement in the scanned migrations.',
    remediation:
      'Enable row level security on every public table or move internal-only tables to a non-exposed schema with client role grants revoked.',
  },
  overly_permissive_grant: {
    severity: 'high',
    title: 'Overly broad PUBLIC or anon SQL grants',
    description:
      'Migrations grant ALL or write/execute privileges to PUBLIC or anon on tables or functions.',
    remediation:
      'Revoke broad grants from PUBLIC and anon and replace them with least-privilege policies and explicitly reviewed function grants.',
  },
  permissive_rls_policy: {
    severity: 'high',
    title: 'Permissive RLS policy with unconditional true expression',
    description:
      'An RLS policy allows broad write or anonymous access using USING (true) or WITH CHECK (true).',
    remediation:
      'Replace unconditional true expressions with scoped membership, ownership or capability predicates.',
  },
  definer_missing_search_path: {
    severity: 'high',
    title: 'SECURITY DEFINER functions without fixed search_path',
    description:
      'One or more SECURITY DEFINER functions lack a fixed SET search_path attribute in their latest SQL definition.',
    remediation:
      "Add SET search_path = '' (or an explicit pinned schema list) to every SECURITY DEFINER function.",
  },
  public_storage_bucket: {
    severity: 'high',
    title: 'Unexpected public storage bucket',
    description:
      'A storage bucket outside the reviewed public-bucket allowlist is configured with public = true.',
    remediation:
      'Set public = false on private buckets and serve downloads through authorized signed URLs.',
  },
  undocumented_public_function: {
    severity: 'medium',
    title: 'Unauthenticated edge functions missing from EDGE_FUNCTIONS.md',
    description:
      'One or more Supabase edge functions have verify_jwt = false in config.toml without a documented authentication contract.',
    remediation:
      'Document the handler authentication contract in docs/EDGE_FUNCTIONS.md or enable verify_jwt = true.',
  },
  unbounded_public_share: {
    severity: 'medium',
    title: 'Active public share links without expiry or password',
    description:
      'Catalog inspection found active share links that have neither an expiration timestamp nor password protection.',
    remediation:
      'Require expirations or password protection for sensitive public shares and revoke stale links.',
  },
};

export interface CiemEntryDraft {
  principal: string;
  principal_kind: CiemPrincipalKind;
  resource_kind: CiemResourceKind;
  resource_name: string;
  privilege: CiemPrivilege;
  overly_permissive: boolean;
  risk_reason: string | null;
  source_path: string | null;
  attrs: Record<string, unknown>;
}

export interface CiemAnalysis {
  entries: CiemEntryDraft[];
  findingsByRule: Map<CiemRule, CiemEntryDraft[]>;
  evaluatedRules: Set<CiemRule>;
  summary: Record<string, number>;
}

export interface RepoFile {
  path: string;
  text: string;
}

/** Roles that inherently possess BYPASSRLS in Supabase/Postgres and should not trigger permissive RLS alerts. */
const BYPASS_RLS_ROLES = new Set(['service_role', 'supabase_admin', 'postgres']);

const WRITE_PRIVILEGES = new Set([
  'all',
  'insert',
  'update',
  'delete',
  'truncate',
  'references',
  'trigger',
]);

const ALL_TABLE_PRIVILEGES = [
  'select',
  'insert',
  'update',
  'delete',
  'truncate',
  'references',
  'trigger',
] as const;

function isSqlMigration(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  if (!lower.endsWith('.sql')) return false;
  if (
    isTestOrFixturePath(filePath) ||
    isStaticAnalysisRulePath(filePath) ||
    lower.includes('fixture')
  ) {
    return false;
  }
  return (
    lower.includes('migrations/') || lower.startsWith('supabase/') || lower.includes('packages/db/')
  );
}

/** Extracts the argument list inside the balanced parentheses starting at `openParenIdx`. */
function balancedArgs(text: string, openParenIdx: number): string {
  let depth = 0;
  for (let i = openParenIdx; i < text.length; i += 1) {
    const c = text[i];
    if (c === '(') depth += 1;
    else if (c === ')') {
      depth -= 1;
      if (depth === 0) return text.slice(openParenIdx + 1, i);
    }
  }
  return '';
}

function normalizeFnKey(qname: string, rawArgs: string): { key: string; display: string } {
  const fn = qualifiedName(qname);
  const args = argTypes(rawArgs);
  return {
    key: `${fn}(${args})`,
    display: args === '' ? fn : `${fn}(${args})`,
  };
}

function parsePrivilegeSet(raw: string): Set<string> {
  const parts = splitTopLevel(raw).map(
    (part) => /^[a-z_]+/i.exec(part.trim())?.[0]?.toLowerCase() ?? ''
  );
  if (parts.includes('all')) return new Set([...ALL_TABLE_PRIVILEGES, 'execute', 'usage']);
  return new Set(parts.filter((p) => p !== ''));
}

function parseBucketInserts(rawStmt: string): { id: string; isPublic: boolean }[] {
  const out: { id: string; isPublic: boolean }[] = [];
  const head = /\binsert\s+into\s+storage\.buckets\s*\(([^)]+)\)\s*values\s*([\s\S]+)/i.exec(
    rawStmt
  );
  if (head === null) return out;
  const cols = head[1]!.split(',').map((c) => identifier(c));
  const idIdx = cols.indexOf('id');
  const pubIdx = cols.indexOf('public');
  if (idIdx < 0) return out;
  const valuesPart = head[2]!;
  // Walk top-level tuples respecting single-quoted strings.
  let i = 0;
  while (i < valuesPart.length) {
    if (valuesPart[i] === "'") {
      i += 1;
      while (i < valuesPart.length) {
        if (valuesPart[i] === "'" && valuesPart[i + 1] === "'") i += 2;
        else if (valuesPart[i] === "'") {
          i += 1;
          break;
        } else i += 1;
      }
      continue;
    }
    if (valuesPart[i] === '(') {
      let depth = 1;
      let j = i + 1;
      let inStr = false;
      while (j < valuesPart.length && depth > 0) {
        const ch = valuesPart[j];
        if (inStr) {
          if (ch === "'" && valuesPart[j + 1] === "'") j += 2;
          else {
            if (ch === "'") inStr = false;
            j += 1;
          }
          continue;
        }
        if (ch === "'") inStr = true;
        else if (ch === '(') depth += 1;
        else if (ch === ')') depth -= 1;
        j += 1;
      }
      const tuple = valuesPart.slice(i + 1, j - 1);
      const vals: string[] = [];
      let cur = '';
      let tInStr = false;
      let tDepth = 0;
      for (let k = 0; k < tuple.length; k += 1) {
        const ch = tuple[k];
        if (tInStr) {
          cur += ch;
          if (ch === "'" && tuple[k + 1] === "'") {
            cur += "'";
            k += 1;
          } else if (ch === "'") tInStr = false;
          continue;
        }
        if (ch === "'") {
          tInStr = true;
          cur += ch;
        } else if (ch === '(') {
          tDepth += 1;
          cur += ch;
        } else if (ch === ')') {
          tDepth = Math.max(0, tDepth - 1);
          cur += ch;
        } else if (ch === ',' && tDepth === 0) {
          vals.push(cur.trim());
          cur = '';
        } else cur += ch;
      }
      vals.push(cur.trim());
      const rawId = vals[idIdx]?.replace(/^'|'$/g, '').replaceAll("''", "'").trim();
      if (rawId) {
        const isPublic = pubIdx >= 0 ? vals[pubIdx]?.toLowerCase() === 'true' : false;
        out.push({ id: rawId, isPublic });
      }
      i = j;
      continue;
    }
    if (/^on\s+conflict\b/i.test(valuesPart.slice(i))) break;
    i += 1;
  }
  return out;
}

/** Loads the latest read `activity_sources.catalog` snapshot tied to `(repoName, branch)`. */
export async function loadLiveCatalog(
  db: Sql | TransactionSql,
  repoName: string,
  branch: string
): Promise<CatalogSnapshot | undefined> {
  try {
    const rows = await db<{ catalog: unknown }[]>`
      select catalog
      from activity_sources
      where catalog_repo = ${repoName}
        and catalog_branch = ${branch}
        and catalog_outcome = 'read'
        and catalog is not null
      order by catalog_taken_at desc nulls last
      limit 1`;
    const raw = rows[0]?.catalog;
    if (raw === undefined || raw === null) return undefined;
    const parsed = catalogSnapshotSchema.safeParse(raw);
    return parsed.success ? parsed.data : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Deterministically builds CIEM access entries and risk findings from repository
 * SQL migrations, Supabase config.toml, docs/EDGE_FUNCTIONS.md, and optional live
 * `activity_sources.catalog` ground truth.
 */
export function analyzeCiemFiles(
  files: readonly RepoFile[],
  options?: { allowedPublicBuckets?: readonly string[]; liveCatalog?: CatalogSnapshot }
): CiemAnalysis {
  const allowedBuckets = new Set(
    (options?.allowedPublicBuckets ?? DEFAULT_ALLOWED_PUBLIC_BUCKETS).map((b) => b.toLowerCase())
  );
  const sorted = [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const sqlFiles = sorted.filter((file) => isSqlMigration(file.path));

  interface TableState {
    schema: string;
    name: string;
    rlsEnabled: boolean;
    revokedFromClients: boolean;
    sourcePath: string;
  }
  interface GrantState {
    resourceKind: CiemResourceKind;
    objectKindRaw: string;
    target: string;
    bareFunction?: string;
    role: string;
    privileges: Set<string>;
    sourcePath: string;
  }
  interface PolicyState {
    table: string;
    name: string;
    command: string;
    restrictive: boolean;
    roles: string[];
    usingTrue: boolean;
    withCheckTrue: boolean;
    sourcePath: string;
  }
  interface DefinerState {
    key: string;
    display: string;
    bareName: string;
    args: string;
    hasSearchPath: boolean;
    sourcePath: string;
  }
  interface BucketState {
    id: string;
    isPublic: boolean;
    sourcePath: string;
  }

  const tables = new Map<string, TableState>();
  const grants = new Map<string, GrantState>();
  const policies = new Map<string, PolicyState>();
  const definers = new Map<string, DefinerState>();
  const buckets = new Map<string, BucketState>();
  const entries: CiemEntryDraft[] = [];
  const findingsByRule = new Map<CiemRule, CiemEntryDraft[]>();
  const evaluatedRules = new Set<CiemRule>();

  const recordFinding = (rule: CiemRule, entry: CiemEntryDraft) => {
    const list = findingsByRule.get(rule) ?? [];
    list.push(entry);
    findingsByRule.set(rule, list);
  };

  if (sqlFiles.length > 0) {
    evaluatedRules.add('table_missing_rls');
    evaluatedRules.add('overly_permissive_grant');
    evaluatedRules.add('permissive_rls_policy');
    evaluatedRules.add('definer_missing_search_path');
    evaluatedRules.add('public_storage_bucket');
  }

  const catalogView: CatalogView = {
    tables: () => tables.keys(),
    views: () => [],
    functions: () => [...definers.values()].map((d) => d.bareName),
    policies: () => [...policies.values()].map((p) => ({ table: p.table, name: p.name })),
  };

  const applyStatement = (text: string, raw: string, filePath: string): void => {
    // 1. CREATE TABLE
    const createTable = new RegExp(
      `^create\\s+(?:unlogged\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?(${QNAME})`,
      'i'
    ).exec(text);
    if (createTable?.[1] !== undefined) {
      const full = qualifiedName(createTable[1]);
      const schema = full.slice(0, full.indexOf('.'));
      if (!tables.has(full)) {
        tables.set(full, {
          schema,
          name: full,
          rlsEnabled: false,
          revokedFromClients: false,
          sourcePath: filePath,
        });
      }
      return;
    }

    // 2. DROP TABLE
    const dropTable = new RegExp(`^drop\\s+table\\s+(?:if\\s+exists\\s+)?(${QNAME})`, 'i').exec(
      text
    );
    if (dropTable?.[1] !== undefined) {
      const full = qualifiedName(dropTable[1]);
      tables.delete(full);
      for (const [k, p] of policies) {
        if (p.table === full) policies.delete(k);
      }
      for (const [k, g] of grants) {
        if (g.resourceKind === 'table' && g.target === full) grants.delete(k);
      }
      return;
    }

    // 3. ALTER TABLE ... RENAME TO
    const renameTable = new RegExp(
      `^alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(${QNAME})\\s+rename\\s+to\\s+(${IDENT})`,
      'i'
    ).exec(text);
    if (renameTable?.[1] !== undefined && renameTable[2] !== undefined) {
      const oldFull = qualifiedName(renameTable[1]);
      const schema = oldFull.slice(0, oldFull.indexOf('.'));
      const newFull = `${schema}.${identifier(renameTable[2])}`;
      const existing = tables.get(oldFull);
      if (existing !== undefined) {
        tables.delete(oldFull);
        existing.name = newFull;
        tables.set(newFull, existing);
      }
      for (const [k, p] of [...policies]) {
        if (p.table === oldFull) {
          policies.delete(k);
          p.table = newFull;
          policies.set(`${newFull}:${p.name.toLowerCase()}`, p);
        }
      }
      for (const [k, g] of [...grants]) {
        if (g.resourceKind === 'table' && g.target === oldFull) {
          grants.delete(k);
          g.target = newFull;
          grants.set(`table|${newFull}|${g.role}`, g);
        }
      }
      return;
    }

    // 4. ALTER TABLE ... ENABLE/DISABLE ROW LEVEL SECURITY
    const alterRls = new RegExp(
      `^alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(${QNAME})\\s+(enable|disable)\\s+row\\s+level\\s+security\\b`,
      'i'
    ).exec(text);
    if (alterRls?.[1] !== undefined && alterRls[2] !== undefined) {
      const full = qualifiedName(alterRls[1]);
      const schema = full.slice(0, full.indexOf('.'));
      const enable = alterRls[2].toLowerCase() === 'enable';
      const existing = tables.get(full) ?? {
        schema,
        name: full,
        rlsEnabled: false,
        revokedFromClients: false,
        sourcePath: filePath,
      };
      existing.rlsEnabled = enable;
      tables.set(full, existing);
      return;
    }

    // 5. GRANT
    const grantMatch =
      /^grant\s+(.+?)\s+on\s+(?:(table|function|routine|procedure|all\s+tables\s+in\s+schema|all\s+functions\s+in\s+schema|schema)\s+)?(.+?)\s+to\s+(.+?)(?:\s+with\s+grant\s+option)?$/i.exec(
        text
      );
    if (grantMatch !== null) {
      const privs = parsePrivilegeSet(grantMatch[1]!);
      if (privs.size === 0) return;
      const objKindRaw = (grantMatch[2] ?? 'table').toLowerCase().replace(/\s+/g, ' ').trim();
      if (
        objKindRaw === 'sequence' ||
        /^(?:sequence|type|domain|database|language)\b/i.test(grantMatch[3]!.trim())
      ) {
        return;
      }
      const roles = roleList(grantMatch[4]!).filter((r) => r !== '');
      const objects = splitTopLevel(grantMatch[3]!);
      const isFunction =
        objKindRaw === 'function' ||
        objKindRaw === 'routine' ||
        objKindRaw === 'procedure' ||
        objKindRaw === 'all functions in schema';
      const resourceKind: CiemResourceKind = isFunction ? 'function' : 'table';

      for (const objRaw of objects) {
        let target: string;
        let bareFn: string | undefined;
        if (objKindRaw === 'schema' || objKindRaw.includes('in schema')) {
          target = identifier(objRaw);
        } else if (isFunction) {
          const openIdx = objRaw.indexOf('(');
          if (openIdx >= 0) {
            const qn = qualifiedName(objRaw.slice(0, openIdx));
            const args = argTypes(balancedArgs(objRaw, openIdx));
            bareFn = qn;
            target = args === '' ? qn : `${qn}(${args})`;
          } else {
            target = qualifiedName(objRaw);
            bareFn = target;
          }
        } else {
          target = qualifiedName(objRaw);
        }

        for (const role of roles) {
          const key = `${resourceKind}|${target}|${role}`;
          const existing = grants.get(key);
          if (existing !== undefined) {
            for (const p of privs) existing.privileges.add(p);
            existing.sourcePath = filePath;
          } else {
            grants.set(key, {
              resourceKind,
              objectKindRaw: objKindRaw,
              target,
              ...(bareFn === undefined ? {} : { bareFunction: bareFn }),
              role,
              privileges: new Set(privs),
              sourcePath: filePath,
            });
          }
          if (resourceKind === 'table' && (role === 'anon' || role === 'public')) {
            const tbl = tables.get(target);
            if (tbl !== undefined) tbl.revokedFromClients = false;
          }
        }
      }
      return;
    }

    // 6. REVOKE
    const revokeMatch =
      /^revoke\s+(?:grant\s+option\s+for\s+)?(.+?)\s+on\s+(?:(table|function|routine|procedure|all\s+tables\s+in\s+schema|all\s+functions\s+in\s+schema|schema)\s+)?(.+?)\s+from\s+(.+?)(?:\s+(?:cascade|restrict))?$/i.exec(
        text
      );
    if (revokeMatch !== null) {
      const revokedPrivs = parsePrivilegeSet(revokeMatch[1]!);
      if (revokedPrivs.size === 0) return;
      const objKindRaw = (revokeMatch[2] ?? 'table').toLowerCase().replace(/\s+/g, ' ').trim();
      const roles = roleList(revokeMatch[4]!).filter((r) => r !== '');
      const objects = splitTopLevel(revokeMatch[3]!);
      const isFunction =
        objKindRaw === 'function' ||
        objKindRaw === 'routine' ||
        objKindRaw === 'procedure' ||
        objKindRaw === 'all functions in schema';
      const resourceKind: CiemResourceKind = isFunction ? 'function' : 'table';

      for (const objRaw of objects) {
        let target: string;
        let hasArgs = false;
        if (objKindRaw === 'schema' || objKindRaw.includes('in schema')) {
          target = identifier(objRaw);
        } else if (isFunction) {
          const openIdx = objRaw.indexOf('(');
          if (openIdx >= 0) {
            hasArgs = true;
            const qn = qualifiedName(objRaw.slice(0, openIdx));
            const args = argTypes(balancedArgs(objRaw, openIdx));
            target = args === '' ? qn : `${qn}(${args})`;
          } else {
            target = qualifiedName(objRaw);
          }
        } else {
          target = qualifiedName(objRaw);
        }

        for (const role of roles) {
          // Track table-level client revocation for table_missing_rls context.
          if (
            resourceKind === 'table' &&
            !objKindRaw.includes('schema') &&
            (role === 'anon' || role === 'public') &&
            (revokedPrivs.has('select') || revokedPrivs.has('insert'))
          ) {
            const tbl = tables.get(target);
            if (tbl !== undefined) tbl.revokedFromClients = true;
          }

          // Match exact key, or for function REVOKE without args match all overloads of that function.
          for (const [k, g] of [...grants]) {
            if (g.resourceKind !== resourceKind) continue;
            if (g.role !== role && role !== 'public') continue;
            const matched =
              g.target === target ||
              (isFunction && !hasArgs && g.bareFunction === target) ||
              (objKindRaw === 'all tables in schema' &&
                resourceKind === 'table' &&
                g.target.startsWith(`${target}.`)) ||
              (objKindRaw === 'all functions in schema' &&
                resourceKind === 'function' &&
                g.target.startsWith(`${target}.`));
            if (!matched) continue;
            for (const p of revokedPrivs) g.privileges.delete(p);
            if (g.privileges.size === 0) grants.delete(k);
          }
        }
      }
      return;
    }

    // 7. CREATE POLICY
    const createPolicy = new RegExp(
      `^create\\s+policy\\s+(${IDENT})\\s+on\\s+(${QNAME})\\s*(.*)$`,
      'i'
    ).exec(text);
    if (createPolicy?.[1] !== undefined && createPolicy[2] !== undefined) {
      const policyName = identifier(createPolicy[1]);
      const full = qualifiedName(createPolicy[2]);
      const body = createPolicy[3] ?? '';
      const restrictive = /\bas\s+restrictive\b/i.test(body);
      const forMatch = /\bfor\s+(all|select|insert|update|delete)\b/i.exec(body);
      const command = (forMatch?.[1] ?? 'all').toLowerCase();
      const toMatch = /\bto\s+(.+?)(?:\s+(?:using|with\s+check)\b|$)/i.exec(body);
      const roles = toMatch ? roleList(toMatch[1]!).filter((r) => r !== '') : ['public'];
      const hasUsingTrue = /\busing\s*\(\s*true\s*\)/i.test(body);
      const hasWithCheckTrue = /\bwith\s+check\s*\(\s*true\s*\)/i.test(body);
      policies.set(`${full}:${policyName.toLowerCase()}`, {
        table: full,
        name: policyName,
        command,
        restrictive,
        roles,
        usingTrue: hasUsingTrue,
        withCheckTrue: hasWithCheckTrue,
        sourcePath: filePath,
      });
      return;
    }

    // 8. ALTER POLICY
    const alterPolicy = new RegExp(
      `^alter\\s+policy\\s+(${IDENT})\\s+on\\s+(${QNAME})\\s*(.*)$`,
      'i'
    ).exec(text);
    if (alterPolicy?.[1] !== undefined && alterPolicy[2] !== undefined) {
      const policyName = identifier(alterPolicy[1]);
      const full = qualifiedName(alterPolicy[2]);
      const key = `${full}:${policyName.toLowerCase()}`;
      const body = alterPolicy[3] ?? '';
      const renamePol = new RegExp(`^rename\\s+to\\s+(${IDENT})`, 'i').exec(body);
      const existing = policies.get(key);
      if (renamePol?.[1] !== undefined && existing !== undefined) {
        policies.delete(key);
        existing.name = identifier(renamePol[1]);
        policies.set(`${full}:${existing.name.toLowerCase()}`, existing);
        return;
      }
      if (existing !== undefined) {
        const toMatch = /\bto\s+(.+?)(?:\s+(?:using|with\s+check)\b|$)/i.exec(body);
        if (toMatch) existing.roles = roleList(toMatch[1]!).filter((r) => r !== '');
        if (/\busing\s*\(/i.test(body)) {
          existing.usingTrue = /\busing\s*\(\s*true\s*\)/i.test(body);
        }
        if (/\bwith\s+check\s*\(/i.test(body)) {
          existing.withCheckTrue = /\bwith\s+check\s*\(\s*true\s*\)/i.test(body);
        }
        existing.sourcePath = filePath;
      }
      return;
    }

    // 9. DROP POLICY
    const dropPolicy = new RegExp(
      `^drop\\s+policy\\s+(?:if\\s+exists\\s+)?(${IDENT})\\s+on\\s+(${QNAME})`,
      'i'
    ).exec(text);
    if (dropPolicy?.[1] !== undefined && dropPolicy[2] !== undefined) {
      const policyName = identifier(dropPolicy[1]);
      const full = qualifiedName(dropPolicy[2]);
      policies.delete(`${full}:${policyName.toLowerCase()}`);
      return;
    }

    // 10. CREATE [OR REPLACE] FUNCTION (keyed by full overload signature)
    const createFn = new RegExp(
      `^create\\s+(?:or\\s+replace\\s+)?function\\s+(${QNAME})\\s*\\(`,
      'i'
    ).exec(text);
    if (createFn?.[1] !== undefined) {
      const openIdx = createFn.index + createFn[0].length - 1;
      const rawArgs = balancedArgs(text, openIdx);
      const { key, display } = normalizeFnKey(createFn[1], rawArgs);
      const bareName = qualifiedName(createFn[1]);
      const args = argTypes(rawArgs);
      if (/\bsecurity\s+definer\b/i.test(text)) {
        const hasSearchPath = /\bset\s+search_path\s*(?:=|\bto\b)/i.test(text);
        definers.set(key, { key, display, bareName, args, hasSearchPath, sourcePath: filePath });
      } else {
        definers.delete(key);
      }
      return;
    }

    // 11. ALTER FUNCTION (search_path / security definer / security invoker)
    const alterFn = new RegExp(`^alter\\s+function\\s+(${QNAME})\\s*(\\()?`, 'i').exec(text);
    if (alterFn?.[1] !== undefined) {
      const bareName = qualifiedName(alterFn[1]);
      const hasParen = alterFn[2] === '(';
      const rawArgs = hasParen ? balancedArgs(text, alterFn.index + alterFn[0].length - 1) : '';
      const sigKey = hasParen ? normalizeFnKey(alterFn[1], rawArgs).key : undefined;
      const targets =
        sigKey !== undefined
          ? definers.has(sigKey)
            ? [definers.get(sigKey)!]
            : []
          : [...definers.values()].filter((d) => d.bareName === bareName);

      if (/\bsecurity\s+invoker\b/i.test(text)) {
        for (const t of targets) definers.delete(t.key);
        return;
      }
      if (/\bsecurity\s+definer\b/i.test(text) && sigKey !== undefined && !definers.has(sigKey)) {
        const { display } = normalizeFnKey(alterFn[1], rawArgs);
        definers.set(sigKey, {
          key: sigKey,
          display,
          bareName,
          args: argTypes(rawArgs),
          hasSearchPath: /\bset\s+search_path\s*(?:=|\bto\b)/i.test(text),
          sourcePath: filePath,
        });
        return;
      }
      if (/\bset\s+search_path\s*(?:=|\bto\b)/i.test(text)) {
        for (const t of targets) t.hasSearchPath = true;
      } else if (/\breset\s+search_path\b/i.test(text)) {
        for (const t of targets) t.hasSearchPath = false;
      }
      return;
    }

    // 12. DROP FUNCTION
    const dropFn = new RegExp(
      `^drop\\s+function\\s+(?:if\\s+exists\\s+)?(${QNAME})\\s*(\\()?`,
      'i'
    ).exec(text);
    if (dropFn?.[1] !== undefined) {
      const bareName = qualifiedName(dropFn[1]);
      if (dropFn[2] === '(') {
        const rawArgs = balancedArgs(text, dropFn.index + dropFn[0].length - 1);
        const { key } = normalizeFnKey(dropFn[1], rawArgs);
        definers.delete(key);
      } else {
        for (const [k, d] of [...definers]) {
          if (d.bareName === bareName) definers.delete(k);
        }
      }
      return;
    }

    // 13. storage.buckets INSERT / UPDATE (verified on blanked `text`, literals read from `raw`)
    if (/^insert\s+into\s+storage\.buckets\b/i.test(text)) {
      for (const b of parseBucketInserts(raw)) {
        buckets.set(b.id.toLowerCase(), { id: b.id, isPublic: b.isPublic, sourcePath: filePath });
      }
      return;
    }
    if (/^update\s+storage\.buckets\b/i.test(text)) {
      const upd =
        /\bupdate\s+storage\.buckets\s+set\s+[\s\S]{0,500}?\bpublic\s*=\s*(true|false)[\s\S]{0,500}?\bwhere\s+(?:id|name)\s*=\s*'([^']{1,200})'/i.exec(
          raw
        );
      if (upd !== null) {
        const isPublic = upd[1]!.toLowerCase() === 'true';
        const bucketId = upd[2]!.trim();
        buckets.set(bucketId.toLowerCase(), { id: bucketId, isPublic, sourcePath: filePath });
      }
    }
  };

  for (const file of sqlFiles) {
    for (const stmt of splitStatements(file.text)) {
      if (/^do\b/i.test(stmt.text)) {
        runDoBlock(stmt.raw, stmt.rawLine, catalogView, (innerSql) => {
          for (const innerStmt of splitStatements(innerSql)) {
            applyStatement(innerStmt.text, innerStmt.raw, file.path);
          }
        });
        continue;
      }
      applyStatement(stmt.text, stmt.raw, file.path);
    }
  }

  // Optional live catalog ground-truth lookup maps (eliminates stale historical migration noise).
  const liveCatalog = options?.liveCatalog;
  const liveRelations = new Map<string, CatalogSnapshot['relations'][number]>();
  const livePolicies = new Map<string, CatalogSnapshot['policies'][number]>();
  const liveFunctionsBySig = new Map<string, CatalogSnapshot['functions'][number]>();
  const liveFunctionsByName = new Map<string, CatalogSnapshot['functions'][number][]>();

  if (liveCatalog !== undefined) {
    for (const rel of liveCatalog.relations) {
      liveRelations.set(`${rel.schema}.${rel.name}`.toLowerCase(), rel);
    }
    for (const pol of liveCatalog.policies) {
      livePolicies.set(`${pol.schema}.${pol.table}:${pol.name}`.toLowerCase(), pol);
    }
    for (const fn of liveCatalog.functions) {
      const bare = `${fn.schema}.${fn.name}`.toLowerCase();
      const normArgs = argTypes(fn.args);
      const sig = `${bare}(${normArgs})`;
      liveFunctionsBySig.set(sig, fn);
      const list = liveFunctionsByName.get(bare) ?? [];
      list.push(fn);
      liveFunctionsByName.set(bare, list);
    }
  }

  // Evaluate deduplicated active grants
  for (const g of grants.values()) {
    const privList = [...g.privileges].sort();
    const isWriteOrAll = privList.some((p) => WRITE_PRIVILEGES.has(p));
    const isExec = g.privileges.has('execute');
    const privilege: CiemPrivilege = isWriteOrAll
      ? g.privileges.size >= ALL_TABLE_PRIVILEGES.length
        ? 'admin'
        : 'write'
      : isExec
        ? 'execute'
        : 'read';
    const riskyRole = g.role === 'public' || g.role === 'anon';
    let overly =
      (riskyRole && (isWriteOrAll || (g.resourceKind === 'function' && isExec))) ||
      (g.role === 'authenticated' && g.objectKindRaw.includes('all tables') && isWriteOrAll);

    // Cross-check against live catalog if available.
    if (overly && liveCatalog !== undefined && !g.objectKindRaw.includes('schema')) {
      if (g.resourceKind === 'table') {
        const rel = liveRelations.get(g.target.toLowerCase());
        if (rel === undefined) {
          overly = false;
        } else if (g.role === 'anon' && rel.write?.anon !== true && isWriteOrAll) {
          overly = false;
        } else if (g.role === 'public' && rel.write?.anon !== true && isWriteOrAll) {
          overly = false;
        }
      } else if (g.resourceKind === 'function' && isExec) {
        const bare = (g.bareFunction ?? g.target).toLowerCase();
        const sigKey = g.target.includes('(') ? g.target.toLowerCase() : `${bare}()`;
        const liveFn = liveFunctionsBySig.get(sigKey);
        const liveList = liveFn ? [liveFn] : (liveFunctionsByName.get(bare) ?? []);
        if (liveList.length === 0) {
          overly = false;
        } else if (
          g.role === 'anon' &&
          !liveList.some((fn) => fn.execute?.anon === true || fn.public_execute)
        ) {
          overly = false;
        } else if (g.role === 'public' && !liveList.some((fn) => fn.public_execute)) {
          overly = false;
        }
      }
    }

    const entry: CiemEntryDraft = {
      principal: g.role,
      principal_kind: 'role',
      resource_kind: g.resourceKind,
      resource_name: g.target,
      privilege,
      overly_permissive: overly,
      risk_reason: overly ? `Broad ${privList.join(', ')} grant to ${g.role} on ${g.target}` : null,
      source_path: g.sourcePath,
      attrs: { grant: privList.join(', '), object_kind: g.objectKindRaw },
    };
    entries.push(entry);
    if (overly) recordFinding('overly_permissive_grant', entry);
  }

  // Evaluate active policies (after DROP POLICY, ALTER POLICY, AS RESTRICTIVE, service_role filter)
  for (const pol of policies.values()) {
    const isWriteCmd =
      pol.command === 'all' ||
      pol.command === 'insert' ||
      pol.command === 'update' ||
      pol.command === 'delete';

    // Cross-check against live catalog if available.
    const livePol =
      liveCatalog !== undefined
        ? livePolicies.get(`${pol.table}:${pol.name}`.toLowerCase())
        : undefined;
    if (liveCatalog !== undefined && livePol === undefined) {
      continue;
    }

    const effectiveRestrictive = livePol !== undefined ? !livePol.permissive : pol.restrictive;
    const effectiveUsingTrue = livePol !== undefined ? livePol.using_true === true : pol.usingTrue;
    const effectiveCheckTrue =
      livePol !== undefined ? livePol.check_true === true : pol.withCheckTrue;
    const effectiveRoles =
      livePol !== undefined && livePol.roles.length > 0
        ? livePol.roles.map((r) => r.toLowerCase())
        : pol.roles;

    for (const role of effectiveRoles) {
      const isBypassRole = BYPASS_RLS_ROLES.has(role);
      const overly =
        !effectiveRestrictive &&
        !isBypassRole &&
        ((isWriteCmd && (effectiveUsingTrue || effectiveCheckTrue)) ||
          ((role === 'public' || role === 'anon') &&
            effectiveUsingTrue &&
            pol.command === 'select'));
      const entry: CiemEntryDraft = {
        principal: role,
        principal_kind: 'role',
        resource_kind: 'policy',
        resource_name: `${pol.table}:${pol.name}`,
        privilege: isWriteCmd ? 'write' : 'read',
        overly_permissive: overly,
        risk_reason: overly
          ? `Permissive RLS policy ${pol.name} (${pol.command}) allows unconditional true for ${role}`
          : null,
        source_path: pol.sourcePath,
        attrs: {
          table: pol.table,
          policy: pol.name,
          command: pol.command,
          restrictive: effectiveRestrictive,
          using_true: effectiveUsingTrue,
          with_check_true: effectiveCheckTrue,
        },
      };
      entries.push(entry);
      if (overly) recordFinding('permissive_rls_policy', entry);
    }
  }

  // Evaluate tables missing RLS in public schema (cross-checked with live catalog)
  for (const tbl of tables.values()) {
    if (tbl.schema !== 'public') continue;
    let rlsEnabled = tbl.rlsEnabled;
    if (liveCatalog !== undefined) {
      const liveRel = liveRelations.get(tbl.name.toLowerCase());
      if (liveRel === undefined) {
        // Table no longer exists in the live database.
        continue;
      }
      rlsEnabled = liveRel.rls;
    }
    const overly = !rlsEnabled;
    const entry: CiemEntryDraft = {
      principal: tbl.revokedFromClients ? 'service_role' : 'authenticated',
      principal_kind: 'role',
      resource_kind: 'table',
      resource_name: tbl.name,
      privilege: overly ? 'bypass_rls' : 'read',
      overly_permissive: overly,
      risk_reason: overly
        ? tbl.revokedFromClients
          ? `Public table ${tbl.name} has no RLS enabled (client grants revoked, but fails Supabase rls_disabled_in_public lint)`
          : `Public table ${tbl.name} has no ENABLE ROW LEVEL SECURITY statement`
        : null,
      source_path: tbl.sourcePath,
      attrs: { rls_enabled: rlsEnabled, revoked_from_clients: tbl.revokedFromClients },
    };
    entries.push(entry);
    if (overly) recordFinding('table_missing_rls', entry);
  }

  // Evaluate SECURITY DEFINER functions (keyed by full overload signature)
  for (const fn of definers.values()) {
    if (liveCatalog !== undefined) {
      const liveFn = liveFunctionsBySig.get(fn.key.toLowerCase());
      const fallback = liveFunctionsByName.get(fn.bareName.toLowerCase()) ?? [];
      if (liveFn !== undefined) {
        if (!liveFn.definer) continue;
      } else if (!fallback.some((f) => f.definer)) {
        continue;
      }
    }
    const overly = !fn.hasSearchPath;
    const entry: CiemEntryDraft = {
      principal: 'security_definer',
      principal_kind: 'definer',
      resource_kind: 'function',
      resource_name: fn.display,
      privilege: 'bypass_rls',
      overly_permissive: overly,
      risk_reason: overly
        ? `SECURITY DEFINER function ${fn.display} lacks fixed search_path`
        : null,
      source_path: fn.sourcePath,
      attrs: { signature: fn.key, search_path_pinned: fn.hasSearchPath },
    };
    entries.push(entry);
    if (overly) recordFinding('definer_missing_search_path', entry);
  }

  // Evaluate storage buckets
  for (const bucket of buckets.values()) {
    const overly = bucket.isPublic && !allowedBuckets.has(bucket.id.toLowerCase());
    const entry: CiemEntryDraft = {
      principal: bucket.isPublic ? 'public' : 'authenticated',
      principal_kind: 'bucket',
      resource_kind: 'bucket',
      resource_name: `storage:${bucket.id}`,
      privilege: bucket.isPublic ? 'public_access' : 'read',
      overly_permissive: overly,
      risk_reason: overly
        ? `Storage bucket ${bucket.id} is public outside the reviewed allowlist`
        : null,
      source_path: bucket.sourcePath,
      attrs: { public: bucket.isPublic, allowlisted: allowedBuckets.has(bucket.id.toLowerCase()) },
    };
    entries.push(entry);
    if (overly) recordFinding('public_storage_bucket', entry);
  }

  // 8. Supabase config.toml verify_jwt = false + docs/EDGE_FUNCTIONS.md contract cross-check
  const configFile = sorted.find((f) => f.path === 'supabase/config.toml');
  const edgeDocFile = sorted.find((f) => f.path === 'docs/EDGE_FUNCTIONS.md');
  if (configFile !== undefined) {
    try {
      const parsed = parseToml(configFile.text) as Record<string, unknown>;
      const functions = parsed.functions;
      if (typeof functions === 'object' && functions !== null && !Array.isArray(functions)) {
        if (edgeDocFile !== undefined) evaluatedRules.add('undocumented_public_function');
        const edgeDoc = edgeDocFile?.text ?? '';
        for (const [rawFnName, rawConfig] of Object.entries(functions)) {
          const fnName = cutText(rawFnName, 300).trim();
          if (fnName === '') continue;
          if (typeof rawConfig !== 'object' || rawConfig === null || Array.isArray(rawConfig))
            continue;
          const verifyJwt = (rawConfig as Record<string, unknown>).verify_jwt;
          if (verifyJwt === false) {
            const documented = edgeDocFile === undefined ? true : edgeDoc.includes(fnName);
            const overly = edgeDocFile !== undefined && !documented;
            const entry: CiemEntryDraft = {
              principal: 'unauthenticated',
              principal_kind: 'function',
              resource_kind: 'edge_function',
              resource_name: fnName,
              privilege: 'public_access',
              overly_permissive: overly,
              risk_reason: overly
                ? `Edge function ${fnName} has verify_jwt = false without a documented contract in docs/EDGE_FUNCTIONS.md`
                : null,
              source_path: configFile.path,
              attrs: { verify_jwt: false, documented },
            };
            entries.push(entry);
            if (overly) recordFinding('undocumented_public_function', entry);
          }
        }
      }
    } catch {
      // Malformed config.toml is ignored rather than crashing CIEM analysis.
    }
  }

  const summary = {
    sql_files: sqlFiles.length,
    tables_analyzed: tables.size,
    definer_functions: definers.size,
    storage_buckets: buckets.size,
    total_entries: entries.length,
    overly_permissive: entries.filter((e) => e.overly_permissive).length,
    live_catalog_checked: liveCatalog === undefined ? 0 : 1,
  };
  return { entries, findingsByRule, evaluatedRules, summary };
}

/**
 * Inspects optional security_monitor catalog views guarded by `to_regclass(...)`.
 * Returns empty results cleanly when the target views are absent.
 */
export async function inspectCiemCatalog(
  db: Sql | TransactionSql,
  allowedPublicBuckets: readonly string[] = DEFAULT_ALLOWED_PUBLIC_BUCKETS
): Promise<{
  entries: CiemEntryDraft[];
  findingsByRule: Map<CiemRule, CiemEntryDraft[]>;
  evaluatedRules: Set<CiemRule>;
}> {
  const entries: CiemEntryDraft[] = [];
  const findingsByRule = new Map<CiemRule, CiemEntryDraft[]>();
  const evaluatedRules = new Set<CiemRule>();
  const allowed = new Set(allowedPublicBuckets.map((b) => b.toLowerCase()));

  const [presence] = await db<
    { buckets: string | null; shares: string | null; overrides: string | null }[]
  >`
    select to_regclass('security_monitor.storage_buckets')::text as buckets,
           to_regclass('security_monitor.share_links')::text as shares,
           to_regclass('security_monitor.member_platform_overrides')::text as overrides`;

  const recordFinding = (rule: CiemRule, entry: CiemEntryDraft) => {
    const list = findingsByRule.get(rule) ?? [];
    list.push(entry);
    findingsByRule.set(rule, list);
  };

  if (presence?.buckets) {
    evaluatedRules.add('public_storage_bucket');
    const rows = await db<{ id: string; name: string; public: boolean }[]>`
      select id::text as id, name::text as name, public from security_monitor.storage_buckets limit 500`;
    for (const row of rows) {
      const overly =
        row.public && !allowed.has(row.id.toLowerCase()) && !allowed.has(row.name.toLowerCase());
      const entry: CiemEntryDraft = {
        principal: row.public ? 'public' : 'authenticated',
        principal_kind: 'bucket',
        resource_kind: 'bucket',
        resource_name: `storage:${row.name}`,
        privilege: row.public ? 'public_access' : 'read',
        overly_permissive: overly,
        risk_reason: overly
          ? `Live storage bucket ${row.name} is public outside the allowlist`
          : null,
        source_path: 'security_monitor.storage_buckets',
        attrs: { id: row.id, public: row.public },
      };
      entries.push(entry);
      if (overly) recordFinding('public_storage_bucket', entry);
    }
  }

  if (presence?.shares) {
    evaluatedRules.add('unbounded_public_share');
    const rows = await db<
      {
        kind: string;
        id: string;
        expires_at: Date | null;
        revoked: boolean;
        has_password: boolean;
      }[]
    >`
      select kind::text as kind, id::text as id, expires_at, revoked, has_password
      from security_monitor.share_links
      where not revoked
      limit 1000`;
    for (const row of rows) {
      const overly = row.expires_at === null && !row.has_password;
      const entry: CiemEntryDraft = {
        principal: 'share_link',
        principal_kind: 'share_link',
        resource_kind: 'share_link',
        resource_name: `${row.kind}:${row.id}`,
        privilege: 'public_access',
        overly_permissive: overly,
        risk_reason: overly
          ? `Active share link ${row.kind}:${row.id} has no expiry and no password`
          : null,
        source_path: 'security_monitor.share_links',
        attrs: {
          kind: row.kind,
          has_password: row.has_password,
          has_expiry: row.expires_at !== null,
        },
      };
      entries.push(entry);
      if (overly) recordFinding('unbounded_public_share', entry);
    }
  }

  if (presence?.overrides) {
    const rows = await db<{ user_id: string; platform: string; capability: string }[]>`
      select user_id::text as user_id, platform::text as platform, capability::text as capability
      from security_monitor.member_platform_overrides
      limit 1000`;
    for (const row of rows) {
      const elevated = row.capability.toLowerCase() === 'manage';
      entries.push({
        principal: `override:${row.user_id}`,
        principal_kind: 'override',
        resource_kind: 'override',
        resource_name: `platform:${row.platform}`,
        privilege: elevated ? 'admin' : 'write',
        overly_permissive: elevated,
        risk_reason: elevated
          ? `Platform override grants manage capability on ${row.platform}`
          : null,
        source_path: 'security_monitor.member_platform_overrides',
        attrs: { platform: row.platform, capability: row.capability },
      });
    }
  }

  return { entries, findingsByRule, evaluatedRules };
}

export interface CiemConfig {
  enabled: boolean;
  scratchDir: string;
  token: () => Promise<string | undefined>;
  checkoutMaxBytes?: number;
  allowedPublicBuckets?: readonly string[];
  /** Optional catalog DB handle for live security_monitor views. */
  catalogDb?: Sql;
  /** Optional test hook bypassing git fetch. */
  readRepo?: (repo: {
    name: string;
    url: string;
    branch: string;
  }) => Promise<{ commit: string; files: RepoFile[]; truncated?: boolean }>;
  now?: () => Date;
}

const payloadSchema = z.object({
  repo: repoNameSchema,
  branch: branchSchema.optional(),
});

const repoRowSchema = z.object({
  id: z.guid(),
  name: z.string(),
  url: z.string(),
  branches: z.array(z.string()),
  enabled: z.boolean(),
});

const MAX_FILES_READ = 2_000;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_ENTRIES_STORED = 10_000;
const INSERT_BATCH = 1_000;

export function ciemScan(config: CiemConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    if (!config.enabled) {
      return { skipped: 1, reason: 'ciem engine is disabled' };
    }
    const payload = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db`
      select id, name, url, branches, enabled from repos where name = ${payload.repo}`;
    if (found[0] === undefined) return { skipped: 1 };
    const repo = repoRowSchema.parse(found[0]);
    if (!repo.enabled) return { skipped: 1 };
    const branch =
      payload.branch ?? (repo.branches.includes('staging') ? 'staging' : repo.branches[0]);
    if (branch === undefined || !repo.branches.includes(branch)) return { skipped: 1 };

    let commit: string;
    let files: RepoFile[];
    let complete = true;
    if (config.readRepo !== undefined) {
      const loaded = await config.readRepo({ name: repo.name, url: repo.url, branch });
      commit = loaded.commit;
      files = loaded.files;
      if (loaded.truncated === true) complete = false;
    } else {
      if (!isWatchableUrl(repo.url)) {
        throw new Error('the repository location is not one the platform fetches');
      }
      const token = repo.url.startsWith('https://github.com/') ? await config.token() : undefined;
      const fetched = await fetchBranch({
        scratchDir: config.scratchDir,
        url: repo.url,
        branch,
        prefix: 'ciem-',
        signal: ctx.signal,
        ...(token === undefined ? {} : { token }),
        ...(config.checkoutMaxBytes === undefined ? {} : { maxBytes: config.checkoutMaxBytes }),
      });
      try {
        commit = fetched.commit;
        const matching = fetched.files.filter(
          (file) =>
            isSqlMigration(file.path) ||
            file.path === 'supabase/config.toml' ||
            file.path === 'docs/EDGE_FUNCTIONS.md'
        );
        const withinSize = matching.filter((file) => file.size <= BLOB_MAX_BYTES);
        if (withinSize.length < matching.length || withinSize.length > MAX_FILES_READ) {
          complete = false;
        }
        const selected: typeof withinSize = [];
        let plannedBytes = 0;
        for (const file of withinSize.slice(0, MAX_FILES_READ)) {
          if (plannedBytes + file.size > MAX_TOTAL_BYTES) {
            complete = false;
            break;
          }
          plannedBytes += file.size;
          selected.push(file);
        }
        const oidToPaths = new Map<string, string[]>();
        for (const file of selected) {
          const list = oidToPaths.get(file.oid) ?? [];
          list.push(file.path);
          oidToPaths.set(file.oid, list);
        }
        const oids = [...oidToPaths.keys()];
        files = [];
        let readCount = 0;
        await fetched.readBlobs(oids, BLOB_MAX_BYTES, async (oid, buf) => {
          if (ctx.signal.aborted) throw new Error('the ciem scan was stopped');
          const text = buf.toString('utf8');
          for (const p of oidToPaths.get(oid) ?? []) {
            files.push({ path: p, text });
          }
          readCount += 1;
          if (readCount % 200 === 0) await ctx.heartbeat();
        });
      } finally {
        await fetched.cleanup();
      }
    }

    const liveCatalog = await loadLiveCatalog(ctx.db, repo.name, branch);
    const analysis = analyzeCiemFiles(files, {
      ...(config.allowedPublicBuckets === undefined
        ? {}
        : { allowedPublicBuckets: config.allowedPublicBuckets }),
      ...(liveCatalog === undefined ? {} : { liveCatalog }),
    });
    const catalog = await inspectCiemCatalog(
      config.catalogDb ?? ctx.db,
      config.allowedPublicBuckets
    );

    const combinedEntries = [...analysis.entries, ...catalog.entries].slice(0, MAX_ENTRIES_STORED);
    const findingsByRule = new Map<CiemRule, CiemEntryDraft[]>(analysis.findingsByRule);
    for (const [rule, list] of catalog.findingsByRule) {
      findingsByRule.set(rule, [...(findingsByRule.get(rule) ?? []), ...list]);
    }
    const evaluatedRules = new Set<CiemRule>([
      ...analysis.evaluatedRules,
      ...catalog.evaluatedRules,
    ]);
    const source =
      catalog.entries.length > 0 || liveCatalog !== undefined ? 'combined' : 'repo_sql';
    const at = now();
    const assetKey = `repo:${repo.name}`;
    let findingsCreated = 0;
    let findingsClosed = 0;

    await ctx.db.begin(async (tx) => {
      await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:ciem.scan:${repo.id}:${branch}`}::text, 0))`;
      await repositoryAsset(tx, repo.name, at);
      const [snapshot] = await tx<{ id: string }[]>`
        insert into ciem_snapshots (repo_id, branch, commit_sha, source, summary, created_at)
        values (${repo.id}, ${branch}, ${commit}, ${source},
                ${tx.json(sanitizeJsonObject({ ...analysis.summary, complete: complete ? 1 : 0 }))}, ${at})
        returning id`;
      if (!snapshot) throw new Error('failed to save ciem snapshot');

      if (complete) {
        await tx`delete from ciem_access_entries where repo_id = ${repo.id} and branch = ${branch}`;
        const rowsToInsert = combinedEntries
          .map((entry) => {
            const principal = cutText(entry.principal, 200).trim();
            const resourceName = cutText(entry.resource_name, 300).trim();
            if (principal === '' || resourceName === '') return null;
            const riskReason =
              entry.risk_reason === null ? null : cutText(entry.risk_reason, 500).trim() || null;
            return {
              principal,
              principal_kind: entry.principal_kind,
              resource_kind: entry.resource_kind,
              resource_name: resourceName,
              privilege: entry.privilege,
              overly_permissive: entry.overly_permissive,
              risk_reason: riskReason,
              source_path: entry.source_path === null ? null : cutText(entry.source_path, 1000),
              attrs: sanitizeJsonObject(entry.attrs),
            };
          })
          .filter((row): row is NonNullable<typeof row> => row !== null);

        for (let start = 0; start < rowsToInsert.length; start += INSERT_BATCH) {
          const batch = rowsToInsert.slice(start, start + INSERT_BATCH);
          await tx`
            insert into ciem_access_entries
              (snapshot_id, repo_id, branch, principal, principal_kind, resource_kind,
               resource_name, privilege, overly_permissive, risk_reason, source_path, attrs, observed_at)
            select ${snapshot.id}, ${repo.id}, ${branch}, x.principal, x.principal_kind,
                   x.resource_kind, x.resource_name, x.privilege, x.overly_permissive,
                   x.risk_reason, x.source_path, x.attrs, ${at}
            from jsonb_to_recordset(${tx.json(batch)}::jsonb) as x(
              principal text,
              principal_kind text,
              resource_kind text,
              resource_name text,
              privilege text,
              overly_permissive boolean,
              risk_reason text,
              source_path text,
              attrs jsonb
            )`;
        }
      }

      for (const rule of evaluatedRules) {
        const ruleId = `ciem:${rule}`;
        const hits = findingsByRule.get(rule) ?? [];
        const meta = RULE_META[rule];
        if (hits.length > 0) {
          const filed = await fileFinding(tx, at, {
            source: 'posture',
            rule_id: ruleId,
            asset_key: assetKey,
            anchor: branch,
            severity: meta.severity,
            title: meta.title,
            description: meta.description,
            remediation: meta.remediation,
            location: { branch, count: hits.length },
            evidence: {
              branch,
              commit: cutText(commit, 64),
              count: hits.length,
              items: hits.slice(0, 50).map((item) => ({
                principal: cutText(item.principal, 200),
                resource: cutText(item.resource_name, 300),
                reason: item.risk_reason === null ? null : cutText(item.risk_reason, 300),
                path: item.source_path === null ? null : cutText(item.source_path, 300),
              })),
            },
            ref: branch,
          });
          if (filed.filed.created) findingsCreated += 1;
        } else if (complete) {
          const fp = fingerprint({ source: 'posture', ruleId, assetKey, anchor: branch });
          const open = await tx<{ id: string }[]>`
            select id from findings where fingerprint = ${fp} and status in ('open', 'awaiting_promotion')`;
          for (const row of open) {
            if (
              await closeFinding(
                tx,
                row.id,
                at,
                `Closed as fixed by the scanner: CIEM check ${ruleId} found no violations on ${branch}.`
              )
            ) {
              findingsClosed += 1;
            }
          }
        }
      }
    });

    return {
      entries_stored: complete ? combinedEntries.length : 0,
      overly_permissive: combinedEntries.filter((e) => e.overly_permissive).length,
      findings_created: findingsCreated,
      findings_closed: findingsClosed,
      complete: complete ? 1 : 0,
    };
  };
}
