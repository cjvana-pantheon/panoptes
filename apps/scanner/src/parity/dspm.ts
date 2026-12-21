// Opt-in DSPM classifier (`dspm.scan`, PANOPTES_SCANNER_DSPM_ENABLED=false).
// Deterministically classifies tables, columns, storage buckets, edge functions
// and database_object assets into data classes (public, internal, pii,
// financial, credentials), infers exposure and encryption posture using the SQL
// statement tokenizer, DO $$ interpreter, and live `activity_sources.catalog`
// cross-checks, persists `data_classifications` while preserving administrator
// manual overrides, and files or closes `dspm:*` posture findings.

import {
  branchSchema,
  fileFinding,
  isWatchableUrl,
  repoNameSchema,
  repositoryAsset,
} from '@panoptes/capabilities';
import {
  type CatalogSnapshot,
  type DspmDataClass,
  type DspmEncryption,
  type DspmExposure,
  type DspmResourceKind,
  type Severity,
  fingerprint,
} from '@panoptes/core';
import { parse as parseToml } from 'smol-toml';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import { type CatalogView, runDoBlock } from '../code/checks/dynamic.js';
import { isStaticAnalysisRulePath, isTestOrFixturePath } from '../code/classification.js';
import { roleList } from '../code/checks/migrations.js';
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
import { type RepoFile, loadLiveCatalog } from './ciem.js';
import { sanitizeJsonObject } from './sanitize.js';

export const DSPM_RULES = [
  'exposed_credentials',
  'exposed_pii',
  'exposed_financial',
  'plaintext_credentials',
  'public_sensitive_bucket',
] as const;
export type DspmRule = (typeof DSPM_RULES)[number];

interface RuleMeta {
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
}

const RULE_META: Readonly<Record<DspmRule, RuleMeta>> = {
  exposed_credentials: {
    severity: 'critical',
    title: 'Credential data exposed publicly',
    description:
      'One or more tables, columns or resources classified as credentials appear publicly accessible.',
    remediation:
      'Restrict credential tables with row level security, revoke public/anon access and move secrets to server-only schemas or Vault.',
  },
  exposed_pii: {
    severity: 'high',
    title: 'PII data exposed publicly',
    description:
      'One or more tables, columns or buckets classified as PII appear publicly exposed without row level security or authentication.',
    remediation:
      'Enable row level security, remove public/anon grants and verify bucket privacy flags for personal data.',
  },
  exposed_financial: {
    severity: 'high',
    title: 'Financial data exposed publicly',
    description:
      'One or more financial or billing columns, tables or buckets appear publicly accessible.',
    remediation:
      'Enforce tenant-scoped row level security and restrict financial tables and webhooks to authorized roles.',
  },
  plaintext_credentials: {
    severity: 'high',
    title: 'Potential plaintext credential columns detected',
    description:
      'One or more credential columns appear to store raw tokens, passwords or secret keys rather than hashed or encrypted values.',
    remediation:
      'Store only salted hashes or digests for passwords and tokens, or encrypt secrets in server-side Vault storage.',
  },
  public_sensitive_bucket: {
    severity: 'high',
    title: 'Public storage bucket classified as sensitive',
    description:
      'A storage bucket holding internal, PII, financial or credential data is configured with public = true.',
    remediation:
      'Set public = false on the storage bucket and issue scoped short-lived signed URLs.',
  },
};

export interface DspmClassificationDraft {
  resource_kind: DspmResourceKind;
  resource_key: string;
  data_class: DspmDataClass;
  exposure: DspmExposure;
  encryption: DspmEncryption;
  source_path: string | null;
  reason: string;
  attrs: Record<string, unknown>;
}

const CREDENTIAL_PATTERN =
  /(?:^|_)(?:password|passphrase|passcode|secret|token|api_key|signing_key|private_key|device_key|webhook_secret|refresh_token|access_token|otp|auth_key|jwt)(?:_hash|_digest|_encrypted|_ciphertext)?$/;
/** Non-credential workflow, optimistic-locking, quota, pagination, and public-share token names. */
const NON_CREDENTIAL_TOKEN_PATTERN =
  /(?:^|_)(?:lease_token|claim_token|sync_token|quota_key|share_token|idempotency_token|csrf_token|page_token|cursor_token|continuation_token|next_token|lock_token|fencing_token|etag_token|version_token)$/;
const SHARE_TABLE_PATTERN = /(?:^|[._])(?:.*_shares|.*_share_links|share_links|shares)$/;
const CONFIG_TABLE_PATTERN = /(?:^|[._])(?:.*_config|.*_configs|.*_quotas|.*_limits|.*_plans)$/;
const CONFIG_LIMIT_FINANCIAL_PATTERN =
  /^(?:max|min|default|limit|quota|budget|threshold)_[a-z0-9_]*_cents$/;

const FINANCIAL_PATTERN =
  /(?:^|_)(?:stripe_[a-z0-9_]+|billing[a-z0-9_]*|payment[a-z0-9_]*|invoice[a-z0-9_]*|card_number|card_last4|iban|tax_id|routing_number|bank_account[a-z0-9_]*|payroll[a-z0-9_]*|salary|revenue|subscription[a-z0-9_]*|unit_rate|cost_cents|amount_cents)$/;
const PII_PATTERN =
  /(?:^|_)(?:email|email_address|phone|phone_number|mobile_number|ssn|social_security[a-z0-9_]*|first_name|last_name|full_name|home_address|postal_address|mailing_address|postal_code|date_of_birth|dob|ip_address|client_address|remote_addr|user_agent)$/;
const PUBLIC_PATTERN =
  /(?:^|[._-])(?:blog[_-]assets|email[_-]assets|public[_-]|marketing[_-]|status[_-]|health)/;
const INTERNAL_PATTERN =
  /(?:^|[._-])(?:admin|audit|ops|crm|internal|config|org[_-]files|feedback[_-]attachments|project[_-]books|venue[_-]library)/;

function normalizeIdent(raw: string): string {
  return raw
    .replace(/"/g, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .trim()
    .toLowerCase();
}

export function classifyIdentifier(
  name: string,
  sqlType?: string | null,
  tableName?: string | null
): { data_class: DspmDataClass; encryption: DspmEncryption; reason: string } {
  const normalized = normalizeIdent(name);
  const type = sqlType?.toLowerCase().trim() ?? '';
  const tableNorm = tableName ? normalizeIdent(tableName) : '';

  // Boolean flags and timestamps are operational metadata rather than raw secrets/PII.
  if (
    /^(?:is|can|has|requires|enable)_/.test(normalized) ||
    /_(?:at|enabled|count|bytes|size|version)$/.test(normalized) ||
    /^(?:bool|boolean|date|time|timestamp|timestamptz|interval)\b/.test(type)
  ) {
    return {
      data_class: 'internal',
      encryption: 'unknown',
      reason: 'Operational flag or timestamp metadata',
    };
  }

  // Non-sensitive workflow/lock/quota/share tokens are operational coordination fields, not secrets.
  if (
    NON_CREDENTIAL_TOKEN_PATTERN.test(normalized) ||
    (normalized === 'token' && SHARE_TABLE_PATTERN.test(tableNorm))
  ) {
    return {
      data_class: 'internal',
      encryption: 'unknown',
      reason: 'Operational workflow, lock, quota or public share lookup token',
    };
  }

  // Non-sensitive pricing/quota configuration limits (e.g. usage_quota_config.max_monthly_cost_cents).
  if (
    CONFIG_LIMIT_FINANCIAL_PATTERN.test(normalized) &&
    (tableNorm === '' || CONFIG_TABLE_PATTERN.test(tableNorm))
  ) {
    return {
      data_class: 'internal',
      encryption: 'unknown',
      reason: 'Operational pricing or quota configuration threshold',
    };
  }

  if (CREDENTIAL_PATTERN.test(normalized)) {
    const encryption: DspmEncryption = /_(?:hash|digest|fingerprint|prefix)$/.test(normalized)
      ? 'hashed'
      : /_(?:encrypted|ciphertext)$/.test(normalized)
        ? 'encrypted'
        : 'plaintext';
    return {
      data_class: 'credentials',
      encryption,
      reason:
        encryption === 'plaintext'
          ? 'Identifier matches credential naming without hash or encryption suffix'
          : `Identifier matches ${encryption} credential material`,
    };
  }

  if (FINANCIAL_PATTERN.test(normalized)) {
    return {
      data_class: 'financial',
      encryption: 'unknown',
      reason: 'Identifier matches billing, payment, Stripe or financial metadata',
    };
  }

  if (PII_PATTERN.test(normalized)) {
    return {
      data_class: 'pii',
      encryption: 'unknown',
      reason: 'Identifier matches personal contact, identity or network PII',
    };
  }

  if (PUBLIC_PATTERN.test(normalized)) {
    return {
      data_class: 'public',
      encryption: 'unknown',
      reason: 'Identifier matches public asset or status resource naming',
    };
  }

  if (INTERNAL_PATTERN.test(normalized)) {
    return {
      data_class: 'internal',
      encryption: 'unknown',
      reason: 'Identifier matches internal operational resource naming',
    };
  }

  return {
    data_class: 'internal',
    encryption: 'unknown',
    reason: 'Default internal classification',
  };
}

function isSqlFile(filePath: string): boolean {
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

const SKIP_COLUMN_WORDS = new Set([
  'constraint',
  'primary',
  'unique',
  'foreign',
  'check',
  'exclude',
  'like',
]);

/** Extracts a balanced `(...)` body respecting single- and double-quoted SQL literals/identifiers. */
function extractBalancedBody(sql: string, openParenIdx: number): string | undefined {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = openParenIdx; i < sql.length; i += 1) {
    const ch = sql[i];
    if (inSingle) {
      if (ch === "'" && sql[i + 1] === "'") i += 1;
      else if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"' && sql[i + 1] === '"') i += 1;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return sql.slice(openParenIdx + 1, i);
    }
  }
  return undefined;
}

/** Splits a comma-separated SQL column list at depth 0, respecting single- and double-quoted literals. */
function splitTopLevelCommas(body: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let start = 0;
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i];
    if (inSingle) {
      if (ch === "'" && body[i + 1] === "'") i += 1;
      else if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"' && body[i + 1] === '"') i += 1;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === '(') depth += 1;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) {
      parts.push(body.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(body.slice(start));
  return parts;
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
      const tuple = extractBalancedBody(valuesPart, i);
      if (tuple === undefined) break;
      const vals = splitTopLevelCommas(tuple).map((v) => v.trim());
      const rawId = vals[idIdx]?.replace(/^'|'$/g, '').replaceAll("''", "'").trim();
      if (rawId) {
        const isPublic = pubIdx >= 0 ? vals[pubIdx]?.toLowerCase() === 'true' : false;
        out.push({ id: rawId, isPublic });
      }
      i += tuple.length + 2;
      continue;
    }
    if (/^on\s+conflict\b/i.test(valuesPart.slice(i))) break;
    i += 1;
  }
  return out;
}

export interface DspmAnalysis {
  items: DspmClassificationDraft[];
  violations: Map<DspmRule, DspmClassificationDraft[]>;
  evaluatedRules: Set<DspmRule>;
}

/**
 * Deterministically extracts and classifies tables, columns, storage buckets and
 * edge functions from repository SQL migrations, Supabase config.toml, and optional
 * live `activity_sources.catalog` ground truth.
 */
export function classifyDspmFiles(
  files: readonly RepoFile[],
  repoPrefix?: string,
  options?: { liveCatalog?: CatalogSnapshot }
): DspmAnalysis {
  const sorted = [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const sqlFiles = sorted.filter((file) => isSqlFile(file.path));

  interface TableMeta {
    schema: string;
    full: string;
    rlsEnabled: boolean;
    anonSelect: boolean;
    anonRevoked: boolean;
    authRevoked: boolean;
    sourcePath: string;
    columns: Map<string, { type: string; sourcePath: string }>;
  }
  interface PolicyMeta {
    table: string;
    name: string;
    command: string;
    restrictive: boolean;
    roles: string[];
  }

  const tables = new Map<string, TableMeta>();
  const policies = new Map<string, PolicyMeta>();
  const buckets = new Map<string, { id: string; isPublic: boolean; sourcePath: string }>();
  const items: DspmClassificationDraft[] = [];
  const evaluatedRules = new Set<DspmRule>();

  if (sqlFiles.length > 0) {
    evaluatedRules.add('exposed_credentials');
    evaluatedRules.add('exposed_pii');
    evaluatedRules.add('exposed_financial');
    evaluatedRules.add('plaintext_credentials');
    evaluatedRules.add('public_sensitive_bucket');
  }

  const catalogView: CatalogView = {
    tables: () => tables.keys(),
    views: () => [],
    functions: () => [],
    policies: () => [...policies.values()].map((p) => ({ table: p.table, name: p.name })),
  };

  const applyStatement = (text: string, raw: string, filePath: string): void => {
    // 1. CREATE TABLE with columns
    const createTable = new RegExp(
      `^create\\s+(?:unlogged\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?(${QNAME})\\s*\\(`,
      'i'
    ).exec(text);
    if (createTable?.[1] !== undefined) {
      const full = qualifiedName(createTable[1]);
      const schema = full.slice(0, full.indexOf('.'));
      const openIdx = createTable.index + createTable[0].length - 1;
      const body = extractBalancedBody(text, openIdx);
      const existing: TableMeta = tables.get(full) ?? {
        schema,
        full,
        rlsEnabled: false,
        anonSelect: false,
        anonRevoked: false,
        authRevoked: false,
        sourcePath: filePath,
        columns: new Map(),
      };
      if (body !== undefined) {
        for (const rawDef of splitTopLevelCommas(body)) {
          const trimmed = rawDef.trim();
          const colMatch = /^"?([a-zA-Z_][a-zA-Z0-9_]*)"?\s+([a-zA-Z0-9_\s()[\]]+)/.exec(trimmed);
          if (!colMatch) continue;
          const colName = normalizeIdent(colMatch[1]!);
          if (SKIP_COLUMN_WORDS.has(colName)) continue;
          const colType = colMatch[2]!.trim().split(/\s+/)[0] ?? '';
          existing.columns.set(colName, { type: colType, sourcePath: filePath });
        }
      }
      tables.set(full, existing);
      return;
    }

    // 2. ALTER TABLE ADD COLUMN
    const addCol = new RegExp(
      `^alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(${QNAME})\\s+(.+)$`,
      'i'
    ).exec(text);
    if (addCol?.[1] !== undefined && addCol[2] !== undefined) {
      const full = qualifiedName(addCol[1]);
      const rest = addCol[2];
      // RENAME TABLE
      const renameMatch = new RegExp(`^rename\\s+to\\s+(${IDENT})`, 'i').exec(rest);
      if (renameMatch?.[1] !== undefined) {
        const tbl = tables.get(full);
        const schema = full.slice(0, full.indexOf('.'));
        const newFull = `${schema}.${identifier(renameMatch[1])}`;
        if (tbl !== undefined) {
          tables.delete(full);
          tbl.full = newFull;
          tables.set(newFull, tbl);
        }
        for (const [k, p] of [...policies]) {
          if (p.table === full) {
            policies.delete(k);
            p.table = newFull;
            policies.set(`${newFull}:${p.name.toLowerCase()}`, p);
          }
        }
        return;
      }
      // ENABLE/DISABLE RLS
      const rlsMatch = /^(enable|disable)\s+row\s+level\s+security\b/i.exec(rest);
      if (rlsMatch !== null) {
        const tbl = tables.get(full);
        if (tbl !== undefined) tbl.rlsEnabled = rlsMatch[1]!.toLowerCase() === 'enable';
        return;
      }
      // ADD / DROP COLUMN clauses
      const tbl = tables.get(full);
      if (tbl !== undefined) {
        for (const clause of splitTopLevelCommas(rest)) {
          const addOne =
            /^\s*add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?\s+([a-zA-Z0-9_]+)/i.exec(
              clause
            );
          if (addOne !== null) {
            const col = normalizeIdent(addOne[1]!);
            if (!SKIP_COLUMN_WORDS.has(col)) {
              tbl.columns.set(col, { type: addOne[2]!, sourcePath: filePath });
            }
            continue;
          }
          const dropOne =
            /^\s*drop\s+(?:column\s+)?(?:if\s+exists\s+)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?/i.exec(
              clause
            );
          if (dropOne !== null) {
            tbl.columns.delete(normalizeIdent(dropOne[1]!));
          }
        }
      }
      return;
    }

    // 3. DROP TABLE
    const dropTable = new RegExp(`^drop\\s+table\\s+(?:if\\s+exists\\s+)?(${QNAME})`, 'i').exec(
      text
    );
    if (dropTable?.[1] !== undefined) {
      const full = qualifiedName(dropTable[1]);
      tables.delete(full);
      for (const [k, p] of [...policies]) {
        if (p.table === full) policies.delete(k);
      }
      return;
    }

    // 4. REVOKE SELECT / ALL from anon / public / authenticated
    const revokeMatch =
      /^revoke\s+(?:grant\s+option\s+for\s+)?(.+?)\s+on\s+(?:(table|all\s+tables\s+in\s+schema)\s+)?(.+?)\s+from\s+(.+?)(?:\s+(?:cascade|restrict))?$/i.exec(
        text
      );
    if (revokeMatch !== null) {
      const privs = revokeMatch[1]!.toLowerCase();
      if (!/\b(?:all|select)\b/.test(privs)) return;
      const objKind = (revokeMatch[2] ?? 'table').toLowerCase().replace(/\s+/g, ' ').trim();
      const roles = roleList(revokeMatch[4]!);
      const revokesAnon = roles.includes('anon') || roles.includes('public');
      const revokesAuth = roles.includes('authenticated') || roles.includes('public');
      if (!revokesAnon && !revokesAuth) return;
      for (const objRaw of splitTopLevel(revokeMatch[3]!)) {
        if (objKind === 'all tables in schema') {
          const schema = identifier(objRaw);
          for (const tbl of tables.values()) {
            if (tbl.schema !== schema) continue;
            if (revokesAnon) {
              tbl.anonSelect = false;
              tbl.anonRevoked = true;
            }
            if (revokesAuth) tbl.authRevoked = true;
          }
        } else {
          const tbl = tables.get(qualifiedName(objRaw));
          if (tbl !== undefined) {
            if (revokesAnon) {
              tbl.anonSelect = false;
              tbl.anonRevoked = true;
            }
            if (revokesAuth) tbl.authRevoked = true;
          }
        }
      }
      return;
    }

    // 5. GRANT SELECT / ALL to anon / public / authenticated (clears prior revoke!)
    const grantMatch =
      /^grant\s+(.+?)\s+on\s+(?:(table|all\s+tables\s+in\s+schema)\s+)?(.+?)\s+to\s+(.+?)(?:\s+with\s+grant\s+option)?$/i.exec(
        text
      );
    if (grantMatch !== null) {
      const privs = grantMatch[1]!.toLowerCase();
      if (!/\b(?:all|select)\b/.test(privs)) return;
      const objKind = (grantMatch[2] ?? 'table').toLowerCase().replace(/\s+/g, ' ').trim();
      const roles = roleList(grantMatch[4]!);
      const grantsAnon = roles.includes('anon') || roles.includes('public');
      const grantsAuth = roles.includes('authenticated') || roles.includes('public');
      if (!grantsAnon && !grantsAuth) return;
      for (const objRaw of splitTopLevel(grantMatch[3]!)) {
        if (objKind === 'all tables in schema') {
          const schema = identifier(objRaw);
          for (const tbl of tables.values()) {
            if (tbl.schema !== schema) continue;
            if (grantsAnon) {
              tbl.anonSelect = true;
              tbl.anonRevoked = false;
            }
            if (grantsAuth) tbl.authRevoked = false;
          }
        } else {
          const tbl = tables.get(qualifiedName(objRaw));
          if (tbl !== undefined) {
            if (grantsAnon) {
              tbl.anonSelect = true;
              tbl.anonRevoked = false;
            }
            if (grantsAuth) tbl.authRevoked = false;
          }
        }
      }
      return;
    }

    // 6. Policies (CREATE / ALTER / DROP) to know whether anon actually has SELECT policy under RLS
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
      policies.set(`${full}:${policyName.toLowerCase()}`, {
        table: full,
        name: policyName,
        command,
        restrictive,
        roles,
      });
      return;
    }

    const alterPolicy = new RegExp(
      `^alter\\s+policy\\s+(${IDENT})\\s+on\\s+(${QNAME})\\s*(.*)$`,
      'i'
    ).exec(text);
    if (alterPolicy?.[1] !== undefined && alterPolicy[2] !== undefined) {
      const policyName = identifier(alterPolicy[1]);
      const full = qualifiedName(alterPolicy[2]);
      const key = `${full}:${policyName.toLowerCase()}`;
      const existing = policies.get(key);
      if (existing !== undefined) {
        const body = alterPolicy[3] ?? '';
        const toMatch = /\bto\s+(.+?)(?:\s+(?:using|with\s+check)\b|$)/i.exec(body);
        if (toMatch) existing.roles = roleList(toMatch[1]!).filter((r) => r !== '');
      }
      return;
    }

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

    // 7. storage.buckets INSERT / UPDATE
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
        const id = upd[2]!.trim();
        buckets.set(id.toLowerCase(), { id, isPublic, sourcePath: filePath });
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

  // Optional live catalog ground-truth lookup maps
  const liveCatalog = options?.liveCatalog;
  const liveRelations = new Map<string, CatalogSnapshot['relations'][number]>();
  const liveAnonPolicyTables = new Set<string>();
  if (liveCatalog !== undefined) {
    for (const rel of liveCatalog.relations) {
      liveRelations.set(`${rel.schema}.${rel.name}`.toLowerCase(), rel);
    }
    for (const pol of liveCatalog.policies) {
      if (
        pol.permissive &&
        (pol.cmd === '*' || pol.cmd === 'r') &&
        pol.roles.some((r) => r.toLowerCase() === 'anon' || r.toLowerCase() === 'public')
      ) {
        liveAnonPolicyTables.add(`${pol.schema}.${pol.table}`.toLowerCase());
      }
    }
  }

  // Static anon SELECT policy lookup
  const staticAnonPolicyTables = new Set<string>();
  for (const pol of policies.values()) {
    if (
      !pol.restrictive &&
      (pol.command === 'all' || pol.command === 'select') &&
      pol.roles.some((r) => r === 'anon' || r === 'public')
    ) {
      staticAnonPolicyTables.add(pol.table.toLowerCase());
    }
  }

  const keyFor = (raw: string): string => (repoPrefix ? `${repoPrefix}:${raw}` : raw);

  for (const tbl of tables.values()) {
    const fullLower = tbl.full.toLowerCase();
    let rlsEnabled = tbl.rlsEnabled;
    let exposure: DspmExposure;

    if (liveCatalog !== undefined) {
      const liveRel = liveRelations.get(fullLower);
      if (liveRel === undefined) {
        // Table no longer exists in live catalog.
        continue;
      }
      rlsEnabled = liveRel.rls;
      const anonCanSelect = liveRel.select?.anon === true;
      const authCanSelect = liveRel.select?.authenticated === true;
      if (tbl.schema !== 'public') {
        exposure = 'private';
      } else if (!anonCanSelect) {
        exposure = authCanSelect ? 'authenticated' : 'private';
      } else if (!rlsEnabled || liveAnonPolicyTables.has(fullLower)) {
        exposure = 'public';
      } else {
        exposure = authCanSelect ? 'authenticated' : 'private';
      }
    } else if (tbl.schema !== 'public') {
      exposure = 'private';
    } else if (tbl.anonRevoked) {
      exposure = tbl.authRevoked ? 'private' : 'authenticated';
    } else if (!rlsEnabled || staticAnonPolicyTables.has(fullLower)) {
      exposure = 'public';
    } else {
      exposure = 'authenticated';
    }

    for (const [colName, colMeta] of tbl.columns) {
      const classified = classifyIdentifier(colName, colMeta.type, tbl.full);
      if (
        classified.data_class === 'internal' &&
        !INTERNAL_PATTERN.test(colName) &&
        !INTERNAL_PATTERN.test(tbl.full)
      ) {
        continue;
      }
      items.push({
        resource_kind: 'column',
        resource_key: keyFor(`${tbl.full}.${colName}`),
        data_class: classified.data_class,
        exposure,
        encryption: classified.encryption,
        source_path: colMeta.sourcePath,
        reason: classified.reason,
        attrs: {
          table: tbl.full,
          column: colName,
          sql_type: colMeta.type,
          rls_enabled: rlsEnabled,
        },
      });
    }
  }

  for (const bucket of buckets.values()) {
    const classified = classifyIdentifier(bucket.id);
    const dataClass: DspmDataClass =
      classified.data_class === 'public'
        ? 'public'
        : /feedback|org|attachment|project|user|photo|mic|venue/i.test(bucket.id)
          ? 'pii'
          : classified.data_class;
    items.push({
      resource_kind: 'bucket',
      resource_key: keyFor(`bucket:${bucket.id}`),
      data_class: dataClass,
      exposure: bucket.isPublic ? 'public' : 'private',
      encryption: 'unknown',
      source_path: bucket.sourcePath,
      reason: bucket.isPublic ? 'Storage bucket declared public in SQL' : 'Private storage bucket',
      attrs: { bucket: bucket.id, public: bucket.isPublic },
    });
  }

  const configFile = sorted.find((f) => f.path === 'supabase/config.toml');
  if (configFile !== undefined) {
    try {
      const parsed = parseToml(configFile.text) as Record<string, unknown>;
      const functions = parsed.functions;
      if (typeof functions === 'object' && functions !== null && !Array.isArray(functions)) {
        for (const [rawFnName, rawConfig] of Object.entries(functions)) {
          const fnName = cutText(rawFnName, 300).trim();
          if (fnName === '') continue;
          if (typeof rawConfig !== 'object' || rawConfig === null || Array.isArray(rawConfig))
            continue;
          const verifyJwt = (rawConfig as Record<string, unknown>).verify_jwt;
          const classified = classifyIdentifier(fnName);
          if (
            classified.data_class === 'financial' ||
            classified.data_class === 'credentials' ||
            classified.data_class === 'pii'
          ) {
            items.push({
              resource_kind: 'edge_function',
              resource_key: keyFor(`edge:${fnName}`),
              data_class: classified.data_class,
              exposure: verifyJwt === false ? 'public' : 'authenticated',
              encryption: 'unknown',
              source_path: configFile.path,
              reason: `Edge function name matches ${classified.data_class} domain`,
              attrs: { function: fnName, verify_jwt: verifyJwt !== false },
            });
          }
        }
      }
    } catch {
      // Ignore malformed config.toml
    }
  }

  const violations = new Map<DspmRule, DspmClassificationDraft[]>();
  const addViolation = (rule: DspmRule, item: DspmClassificationDraft) => {
    const list = violations.get(rule) ?? [];
    list.push(item);
    violations.set(rule, list);
  };

  for (const item of items) {
    if (
      item.data_class === 'credentials' &&
      item.encryption !== 'hashed' &&
      item.exposure === 'public' &&
      item.resource_kind !== 'edge_function'
    ) {
      addViolation('exposed_credentials', item);
    }
    if (
      item.data_class === 'credentials' &&
      item.encryption === 'plaintext' &&
      item.resource_kind === 'column'
    ) {
      addViolation('plaintext_credentials', item);
    }
    if (
      item.data_class === 'pii' &&
      item.exposure === 'public' &&
      item.resource_kind !== 'edge_function'
    ) {
      addViolation('exposed_pii', item);
    }
    if (
      item.data_class === 'financial' &&
      item.exposure === 'public' &&
      item.resource_kind !== 'edge_function'
    ) {
      addViolation('exposed_financial', item);
    }
    if (
      item.resource_kind === 'bucket' &&
      item.exposure === 'public' &&
      item.data_class !== 'public'
    ) {
      addViolation('public_sensitive_bucket', item);
    }
  }

  return { items, violations, evaluatedRules };
}

export interface DspmConfig {
  enabled: boolean;
  scratchDir: string;
  token: () => Promise<string | undefined>;
  checkoutMaxBytes?: number;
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
const INSERT_BATCH = 1_000;

export function dspmScan(config: DspmConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    if (!config.enabled) {
      return { skipped: 1, reason: 'dspm engine is disabled' };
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
        prefix: 'dspm-',
        signal: ctx.signal,
        ...(token === undefined ? {} : { token }),
        ...(config.checkoutMaxBytes === undefined ? {} : { maxBytes: config.checkoutMaxBytes }),
      });
      try {
        commit = fetched.commit;
        const matching = fetched.files.filter(
          (file) => isSqlFile(file.path) || file.path === 'supabase/config.toml'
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
          if (ctx.signal.aborted) throw new Error('the dspm scan was stopped');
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
    const analysis = classifyDspmFiles(files, repo.name, {
      ...(liveCatalog === undefined ? {} : { liveCatalog }),
    });
    const at = now();
    const assetKey = `repo:${repo.name}`;
    let findingsCreated = 0;
    let findingsClosed = 0;

    await ctx.db.begin(async (tx) => {
      // Lock per repo because scanner-owned data_classifications replacement is repo-wide.
      await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:dspm.scan:${repo.id}`}::text, 0))`;
      const repoAsset = await repositoryAsset(tx, repo.name, at);

      const prepared = analysis.items
        .slice(0, 10_000)
        .map((item) => ({
          item,
          resourceKey: cutText(item.resource_key, 400).trim(),
        }))
        .filter((entry) => entry.resourceKey !== '');

      // Only prune stale scanner-owned classifications when the scan was complete and actually
      // evaluated SQL/config inputs (never wipe classifications on empty/truncated runs).
      if (complete && analysis.evaluatedRules.size > 0) {
        const seenKeys = prepared.map(
          ({ item, resourceKey }) => `${item.resource_kind}:${resourceKey}`
        );
        await tx`
          delete from data_classifications
          where repo_id = ${repo.id}
            and not manual_override
            and source = 'scanner'
            and (resource_kind || ':' || resource_key) <> all(${seenKeys}::text[])`;
      }

      // Deduplicate by (resource_kind, resource_key) so jsonb_to_recordset upsert never hits
      // ON CONFLICT DO UPDATE affecting the same row twice.
      const deduped = new Map<
        string,
        {
          resource_kind: DspmResourceKind;
          resource_key: string;
          data_class: DspmDataClass;
          exposure: DspmExposure;
          encryption: DspmEncryption;
          source_path: string | null;
          reason: string | null;
          attrs: Record<string, unknown>;
        }
      >();
      for (const { item, resourceKey } of prepared) {
        deduped.set(`${item.resource_kind}:${resourceKey}`, {
          resource_kind: item.resource_kind,
          resource_key: resourceKey,
          data_class: item.data_class,
          exposure: item.exposure,
          encryption: item.encryption,
          source_path: item.source_path === null ? null : cutText(item.source_path, 1000),
          reason: cutText(item.reason, 500).trim() || null,
          attrs: sanitizeJsonObject(item.attrs),
        });
      }
      const rowsToUpsert = [...deduped.values()];
      for (let start = 0; start < rowsToUpsert.length; start += INSERT_BATCH) {
        const batch = rowsToUpsert.slice(start, start + INSERT_BATCH);
        await tx`
          insert into data_classifications
            (asset_id, repo_id, resource_kind, resource_key, data_class, exposure, encryption,
             source, manual_override, source_path, reason, attrs, classified_at, updated_at)
          select ${repoAsset.id}, ${repo.id}, x.resource_kind, x.resource_key, x.data_class,
                 x.exposure, x.encryption, 'scanner', false, x.source_path, x.reason, x.attrs,
                 ${at}, ${at}
          from jsonb_to_recordset(${tx.json(batch)}::jsonb) as x(
            resource_kind text,
            resource_key text,
            data_class text,
            exposure text,
            encryption text,
            source_path text,
            reason text,
            attrs jsonb
          )
          on conflict (resource_kind, resource_key) do update set
            asset_id = coalesce(excluded.asset_id, data_classifications.asset_id),
            repo_id = excluded.repo_id,
            data_class = excluded.data_class,
            exposure = excluded.exposure,
            encryption = excluded.encryption,
            source_path = excluded.source_path,
            reason = excluded.reason,
            attrs = excluded.attrs,
            updated_at = excluded.updated_at
          where not data_classifications.manual_override`;
      }

      for (const rule of analysis.evaluatedRules) {
        const ruleId = `dspm:${rule}`;
        const hits = analysis.violations.get(rule) ?? [];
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
                kind: item.resource_kind,
                key: cutText(item.resource_key, 300),
                data_class: item.data_class,
                exposure: item.exposure,
                encryption: item.encryption,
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
                `Closed as fixed by the scanner: DSPM check ${ruleId} found no exposed sensitive items on ${branch}.`
              )
            ) {
              findingsClosed += 1;
            }
          }
        }
      }
    });

    return {
      classified: analysis.items.length,
      findings_created: findingsCreated,
      findings_closed: findingsClosed,
      complete: complete ? 1 : 0,
    };
  };
}
