// Reads one branch of one repository into graph nodes and edges (packages/capabilities graph/model):
// the Supabase migrations' model (checks/migrations.ts), supabase/config.toml and the edge functions'
// code, the workflows, the shipped packages of the inventory and the checked domains. Nothing in the
// tree runs. Every edge carries its evidence (file, line, the statement or line as read), whether it
// is inferred, and a reviewed mark on its evidence line (marks.ts), which lowers a path through it.
//
// What is read, and the heuristics:
// - entry points: an anonymous visitor (the anon role), a signed-in user (authenticated), a
//   share-link holder (anon: a share link is opened without signing in), a contributor's pull
//   request, a compromised dependency and anyone who can read the repository;
// - a client role (anon, authenticated) may read or write a table or view in an exposed schema
//   (config.toml [api] schemas, else public and graphql_public) when it holds the privilege
//   (itself or through PUBLIC) and either row-level security is off, or a permissive policy for it
//   covers the command; a policy whose condition is true is stated, any other is guarded;
// - a client role may execute a function in an exposed schema when it holds EXECUTE, itself or
//   through PUBLIC; a function's body writes, reads and calls what checks/migrations.ts reads from it,
//   as its owner (security definer) or as its caller (guarded), and a caller check in the body
//   guards it too;
// - an edge function: the gateway checks a JWT unless config.toml sets verify_jwt = false. Without
//   it an anonymous visitor may call it (guarded when its code shows an authentication call,
//   AUTH_MARKERS, as the verify_jwt check reads it); with it a signed-in user may. Its entry file and
//   the modules it imports by a relative path (one level) are read for the service role key (a name
//   holding SERVICE_ROLE), `.from('<table>')` (a write when the call chain within the statement
//   inserts, updates, upserts or deletes) and `.rpc('<function>')`;
// - a workflow: its triggers, the secrets it names (secrets.NAME), and whether it deploys to
//   production (an environment named like production, or a deploy command: DEPLOY_COMMAND); a
//   contributor's pull request triggers it only through pull_request_target or workflow_run;
// - a package ships (scope prod or unknown) and is used by each folder that imports it (the
//   inventory's importers, else the lockfile's folder); a folder handles sign-in or payment when one
//   of its source files names a sign-in call or Stripe (APP_HANDLES);
// - targets by rule: TABLE_TARGETS and COLUMN_TARGET for tables, the service role, SECRET_CLASSES for
//   secrets, and production deploys.

import path from 'node:path';
import {
  type EdgeEvidence,
  type GraphCounts,
  type GraphEdgeInput,
  type GraphNodeInput,
  ENTRY_POINTS,
  ENTRY_POINT_KEYS,
  type EntryPoint,
  STRENGTH,
  type TargetValue,
} from '@panoptes/capabilities';
import { parse as parseToml } from 'smol-toml';
import { LineCounter, isMap, isNode, isScalar, isSeq, parseDocument } from 'yaml';
import { z } from 'zod';
import { cutText } from '../close.js';
import { callerCheck } from '../code/checks/caller.js';
import {
  edgeModules,
  functionsConfigSchema,
  joinPath,
  supabaseRoots,
} from '../code/checks/platform.js';
import {
  type Access,
  type FunctionState,
  type MigrationModel,
  type PolicyState,
  type UnresolvedDynamic,
  narrowingFor,
  rowCommands,
} from '../code/checks/migrations.js';
import { judgeMark, markFor } from '../code/marks.js';
import { isStaticAnalysisRulePath, isTestOrFixturePath } from '../code/classification.js';

/** One inventory row, as the graph reads it. */
export interface InventoryRow {
  ecosystem: string;
  kind: string;
  package: string;
  version: string;
  scope: string | null;
  source_path: string;
  attrs: Record<string, unknown>;
}

export interface ExtractInput {
  paths: readonly string[];
  read: (path: string) => Promise<string | undefined>;
  /** The migration models the checks read (one per Supabase project). */
  models: readonly MigrationModel[];
  inventory: readonly InventoryRow[];
  domains: readonly string[];
}

export interface ExtractedGraph {
  nodes: GraphNodeInput[];
  edges: GraphEdgeInput[];
  counts: GraphCounts;
}

/** Tables valuable by name: the first rule a table's name (without its schema) matches. */
export const TABLE_TARGETS: readonly { pattern: RegExp; value: number; reason: string }[] = [
  {
    pattern: /(billing|invoice|payment|subscription|stripe|charge|payout|refund|credit)/,
    value: 9,
    reason: 'holds billing rows',
  },
  {
    pattern: /(api_?keys?|_keys?$|^keys?$|token|secret|credential|password|signing|webhook)/,
    value: 9,
    reason: 'holds keys, tokens or secrets',
  },
  { pattern: /share/, value: 8, reason: 'holds share links' },
  {
    pattern:
      /(^|_)(accounts?|users?|profiles?|members?|memberships?|admins?|admin_users|roles?|invites?|invitations?|sessions?)$/,
    value: 8,
    reason: 'holds accounts or memberships',
  },
];

/** A column whose name says the table holds a secret or a payment identity. */
export const COLUMN_TARGET =
  /^(password|password_hash|encrypted_password|token|token_hash|access_token|refresh_token|secret|secret_hash|api_key|key_hash|private_key|signing_key|stripe_customer_id|stripe_subscription_id|iban)$/;

/** Secret classes by name, in order: the first that matches. */
export const SECRET_CLASSES: readonly { name: string; pattern: RegExp; value: number }[] = [
  {
    name: 'signing',
    pattern: /(SERVICE_ROLE|JWT|SIGNING|PRIVATE_KEY|WEBHOOK_SECRET|HMAC|ENCRYPTION_KEY)/,
    value: 10,
  },
  {
    name: 'deploy',
    pattern:
      /(NETLIFY|SUPABASE_ACCESS_TOKEN|DB_PASSWORD|DATABASE_URL|VERCEL|CLOUDFLARE|AWS_|FLY_|DOCKER|NPM_TOKEN|_PAT$|DEPLOY|RELEASE_TOKEN)/,
    value: 9,
  },
  {
    name: 'provider',
    pattern:
      /(STRIPE|RESEND|OPENAI|ANTHROPIC|SENTRY|TWILIO|SENDGRID|POSTHOG|_API_KEY$|_API_TOKEN$|_SECRET$|_TOKEN$|_KEY$)/,
    value: 8,
  },
];

/** A run line that deploys to production. */
export const DEPLOY_COMMAND =
  /(netlify\s+deploy[^\n]*--prod|supabase\s+(?:db\s+push|functions\s+deploy)|vercel[^\n]*--prod|wrangler\s+(?:deploy|publish)|fly(?:ctl)?\s+deploy|docker\s+push|(?:npm|pnpm|yarn)\s+publish|gh\s+release\s+create)/;

/** What a folder's source files show it handles. */
export const APP_HANDLES: readonly { name: 'payment' | 'sign_in'; pattern: RegExp }[] = [
  { name: 'payment', pattern: /\bstripe\b|@stripe\/|checkout\.sessions|paymentIntents/i },
  {
    name: 'sign_in',
    pattern:
      /\.auth\.(?:signIn\w*|signUp|verifyOtp|exchangeCodeForSession)\s*\(|\bsignInWith\w*\s*\(/,
  },
];

const SOURCE = /\.(?:[cm]?[jt]sx?|vue|svelte)$/;
const WORKFLOW_PATH = /^\.github\/workflows\/[^/]+\.ya?ml$/;
const CLIENT_ROLES = ['anon', 'authenticated'] as const;
const READ = new Set(['select']);
const WRITE = new Set(['insert', 'update', 'delete', 'truncate']);
const APP_FILES_MAX = 3_000;
const LABEL_MAX = 300;
const GRAPH_NODES_MAX = 50_000;
const GRAPH_EDGES_MAX = 150_000;
/** How many unresolved DO blocks one node names, and one build keeps in its state. */
const UNRESOLVED_MARKS_MAX = 5;
const UNRESOLVED_LIST_MAX = 100;

/** Known credential/token prefixes redacted regardless of digit presence. */
const PREFIXED_SECRET_TOKEN =
  /(?:^|(?<=[\s=:,({[\]]))(?:nfp|ghp|gho|ghu|ghs|ghr|github_pat|sk_live|sk_test|pk_live|pk_test|rk_live|rk_test|sb_secret|sbp|xox[baprs]|whsec|re|AIza|AKIA|ASIA|eyJ)[_-]?[A-Za-z0-9+/=_-]{8,}/g;

/**
 * A line kept as evidence: whitespace made single, quoted strings (including unclosed single-line
 * quotes/templates), CLI auth flag values, secret-like assignments, known token prefixes, and long
 * mixed tokens replaced, and cut cleanly to 300 characters (stripping NUL bytes and lone
 * surrogates), so a secret sitting on an evidence line is never stored with it.
 */
export function cutLine(text: string): string {
  return cutText(
    text
      .replace(/'[^'\n]*'/g, "''")
      .replace(/"[^"\n]*"/g, '""')
      .replace(/`[^`\n]*`/g, '``')
      // Unclosed quotes or single-line template literals must not leak raw trailing values.
      .replace(/'[^'\n]*$/g, "''")
      .replace(/"[^"\n]*$/g, '""')
      .replace(/`[^`\n]*$/g, '``')
      .replace(
        /(--(?:auth|token|key|secret|password|api-key|apikey|access-token|bearer|pat)(?:\s+|=))([^\s'"`]+)/gi,
        '$1[value]'
      )
      .replace(
        /(\b[A-Za-z_][A-Za-z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD|PASS|AUTH|CREDENTIAL)[A-Za-z0-9_]*=)([^\s'"`]+)/gi,
        '$1[value]'
      )
      .replace(PREFIXED_SECRET_TOKEN, '[value]')
      .replace(/[A-Za-z0-9+/=_-]{16,}/g, (word) =>
        (/[0-9]/.test(word) &&
          /[A-Za-z]/.test(word) &&
          (word.length >= 32 || (!/^[A-Z0-9_]+$/.test(word) && !/^[a-z0-9_]+$/.test(word)))) ||
        (word.length >= 24 && /[A-Z]/.test(word) && /[a-z]/.test(word) && /[+/=-]/.test(word))
          ? '[value]'
          : word
      )
      .replace(/\s+/g, ' ')
      .trim(),
    300
  );
}

/** Strips JS/TS line and block comments (preserving string literals and line numbers). */
function blankJsComments(text: string): string {
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i] ?? '';
    const next = text[i + 1] ?? '';
    if (c === '/' && next === '/') {
      const end = text.indexOf('\n', i);
      const stop = end < 0 ? n : end;
      out += ' '.repeat(stop - i);
      i = stop;
      continue;
    }
    if (c === '/' && next === '*') {
      const end = text.indexOf('*/', i + 2);
      const stop = end < 0 ? n : end + 2;
      out += text.slice(i, stop).replace(/[^\n]/g, ' ');
      i = stop;
      continue;
    }
    if (c === "'" || c === '"' || c === '`') {
      let k = i + 1;
      while (k < n && text[k] !== c) {
        if (text[k] === '\\') k += 1;
        else if (c !== '`' && text[k] === '\n') break;
        k += 1;
      }
      const stop = Math.min(k + 1, n);
      out += text.slice(i, stop);
      i = stop;
      continue;
    }
    out += c;
    i += 1;
  }
  return out;
}

/** Computes line start offsets once for O(log L) offset-to-1-based-line conversion. */
function lineStartsOf(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function lineAtOffset(starts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((starts[mid] ?? 0) <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

/** Recursively strips NUL bytes and unpaired surrogates from graph JSON payloads. */
function sanitizeGraphData<T>(value: T, maxLen = 2_000): T {
  if (typeof value === 'string') return cutText(value, maxLen) as T;
  if (Array.isArray(value))
    return value.map((item: unknown) => sanitizeGraphData(item, maxLen)) as T;
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[cutText(k, 200)] = sanitizeGraphData(v, maxLen);
    }
    return out as T;
  }
  return value;
}

/** The target value of a table, by its name and columns. */
export function tableTarget(name: string, columns: readonly string[]): TargetValue | undefined {
  const bare = name.slice(name.indexOf('.') + 1).toLowerCase();
  for (const rule of TABLE_TARGETS) {
    if (rule.pattern.test(bare)) return { value: rule.value, reason: rule.reason };
  }
  const column = columns.find((c) => COLUMN_TARGET.test(c));
  if (column !== undefined) return { value: 9, reason: `has a column named ${column}` };
  return undefined;
}

export function secretClass(name: string): { name: string; value: number } | undefined {
  return SECRET_CLASSES.find((rule) => rule.pattern.test(name));
}

const apiSchema = z.object({
  api: z
    .object({ schemas: z.array(z.string()).optional() })
    .loose()
    .optional(),
});

export async function extractGraph(input: ExtractInput): Promise<ExtractedGraph> {
  const nodes = new Map<string, GraphNodeInput>();
  const edges = new Map<string, GraphEdgeInput>();
  const notRead: Record<string, number> = {};
  const unresolved: UnresolvedDynamic[] = [];
  const skip = (what: string, n = 1): void => {
    notRead[what] = (notRead[what] ?? 0) + n;
  };
  const node = (
    natural: string,
    kind: GraphNodeInput['kind'],
    label: string,
    attrs: Record<string, unknown> = {},
    target?: TargetValue
  ): string => {
    const safeNatural = cutText(natural, 500);
    const existing = nodes.get(safeNatural);
    if (existing === undefined) {
      if (nodes.size >= GRAPH_NODES_MAX) {
        skip('graph_capped');
        return safeNatural;
      }
      nodes.set(safeNatural, {
        natural: safeNatural,
        kind,
        label: cutText(label, LABEL_MAX),
        attrs: sanitizeGraphData(attrs),
        ...(target === undefined
          ? {}
          : { target: { value: target.value, reason: cutText(target.reason, 300) } }),
      });
    } else {
      Object.assign(existing.attrs, sanitizeGraphData(attrs));
      if (target !== undefined && (existing.target?.value ?? 0) < target.value)
        existing.target = { value: target.value, reason: cutText(target.reason, 300) };
    }
    return safeNatural;
  };
  const edge = (e: GraphEdgeInput): void => {
    const from = cutText(e.from, 500);
    const to = cutText(e.to, 500);
    const key = `${e.kind}|${from}|${to}`;
    const existing = edges.get(key);
    if (existing === undefined && edges.size >= GRAPH_EDGES_MAX) {
      skip('graph_capped');
      return;
    }
    // One edge per kind and pair: the strongest evidence is kept.
    if (existing === undefined || existing.strength < e.strength) {
      edges.set(key, {
        ...e,
        from,
        to,
        evidence: sanitizeGraphData(e.evidence),
        attrs: sanitizeGraphData(e.attrs),
        ...(e.mark === undefined ? {} : { mark: cutText(e.mark, 1_000) }),
      });
    }
  };

  // Memoize per-file APP_HANDLES matches so overlapping workspaces never re-read source files.
  const fileHandlesCache = new Map<string, readonly ('payment' | 'sign_in')[]>();

  const entry = (point: EntryPoint): string =>
    node(`entry:${point}`, 'entry', ENTRY_POINTS[point], { entry: point });
  for (const point of ENTRY_POINT_KEYS) entry(point);

  // Supabase: roles, tables, views, functions, buckets, edge functions.
  const roots = supabaseRoots(input.paths);
  if (roots.length > 0 || input.models.length > 0) {
    node('role:anon', 'role', 'anon', { role: 'anon' });
    node('role:authenticated', 'role', 'authenticated', { role: 'authenticated' });
    node(
      'role:service_role',
      'role',
      'service_role',
      { role: 'service_role' },
      { value: 10, reason: 'bypasses row-level security on every table' }
    );
    edge({
      kind: 'acts_as',
      from: 'entry:anonymous',
      to: 'role:anon',
      strength: STRENGTH.stated,
      inferred: false,
      evidence: { note: 'An unsigned request to the Data API runs as anon.' },
      attrs: {},
    });
    edge({
      kind: 'acts_as',
      from: 'entry:share_link',
      to: 'role:anon',
      strength: STRENGTH.stated,
      inferred: false,
      evidence: { note: 'A share link is opened without signing in, as anon.' },
      attrs: {},
    });
    edge({
      kind: 'acts_as',
      from: 'entry:signed_in',
      to: 'role:authenticated',
      strength: STRENGTH.stated,
      inferred: false,
      evidence: { note: 'A signed-in request to the Data API runs as authenticated.' },
      attrs: {},
    });
  }

  for (const model of input.models) {
    skip('migration_files', model.unreadFiles.length);
    skip('function_bodies', model.counts.functionBodiesNotUnderstood);
    skip('default_privileges_for_other_roles', model.counts.defaultsNotFollowed);
    skip('dynamic_sql_blocks', model.dynamic.unresolved.length);
    unresolved.push(...model.dynamic.unresolved);
    const config = await input.read(`${model.root}/config.toml`);
    let exposed = ['public', 'graphql_public'];
    if (config !== undefined) {
      try {
        const parsed = apiSchema.safeParse(parseToml(config));
        if (parsed.success && parsed.data.api?.schemas !== undefined)
          exposed = parsed.data.api.schemas;
        if (!parsed.success) skip('config_files');
      } catch {
        skip('config_files');
      }
    }
    const isExposed = (name: string): boolean => exposed.includes(name.split('.')[0] ?? 'public');

    for (const [name, table] of model.tables) {
      node(
        `table:${name}`,
        'table',
        name,
        {
          rls: table.rls,
          columns: table.columns.slice(0, 50),
          exposed: isExposed(name),
          path: table.path,
          line: table.line,
          // What the live catalog's drift check compares: the client roles' privileges and the
          // policies, as the migrations leave them.
          grants: clientGrants(model.tableAccess.get(name)),
          policies: [...model.policies.values()]
            .filter((policy) => policy.table === name)
            .slice(0, POLICIES_PER_TABLE_MAX)
            .map((policy) => ({
              name: policy.name,
              permissive: policy.permissive,
              roles: policy.roles,
              command: policy.command,
              using_true: policy.usingTrue,
              check_true: policy.checkTrue,
            })),
        },
        tableTarget(name, table.columns)
      );
    }
    for (const [name, view] of model.views) {
      node(`view:${name}`, 'view', name, {
        security_invoker: view.securityInvoker,
        exposed: isExposed(name),
        path: view.path,
        line: view.line,
        grants: clientGrants(model.tableAccess.get(name)),
      });
      for (const read of view.reads) {
        const to = model.tables.has(read)
          ? `table:${read}`
          : model.views.has(read)
            ? `view:${read}`
            : undefined;
        if (to === undefined) continue;
        edge({
          kind: 'may_read',
          from: `view:${name}`,
          to,
          strength: view.securityInvoker ? STRENGTH.guarded : STRENGTH.inferred,
          inferred: true,
          evidence: { ...view.evidence },
          attrs: { as: view.securityInvoker ? 'caller' : 'owner' },
        });
      }
    }

    // Client roles on tables and views.
    const relationNode = (name: string): string | undefined =>
      model.tables.has(name) ? `table:${name}` : model.views.has(name) ? `view:${name}` : undefined;
    const policiesByTable = new Map<string, PolicyState[]>();
    for (const policy of model.policies.values())
      policiesByTable.set(policy.table, [...(policiesByTable.get(policy.table) ?? []), policy]);
    for (const [name, roles] of model.tableAccess) {
      const to = relationNode(name);
      if (to === undefined || !isExposed(name)) continue;
      const rls = model.tables.get(name)?.rls ?? false;
      for (const role of CLIENT_ROLES) {
        const held = merged(roles.get(role), roles.get('public'));
        if (held === undefined) continue;
        for (const [kind, privileges, commands] of [
          ['may_read', READ, ['select', 'all']],
          ['may_write', WRITE, ['insert', 'update', 'delete', 'all']],
        ] as const) {
          if (![...held.privileges].some((p) => privileges.has(p))) continue;
          if (!rls) {
            edge({
              kind,
              from: `role:${role}`,
              to,
              strength: held.inferred ? STRENGTH.default : STRENGTH.stated,
              inferred: held.inferred,
              evidence: {
                ...held.evidence,
                note: held.inferred
                  ? 'Granted by default privileges; row-level security is off.'
                  : 'Granted; row-level security is off.',
              },
              attrs: { via: 'no_rls', granted: held.inferred ? 'default' : 'grant' },
            });
            continue;
          }
          const tablePolicies = policiesByTable.get(name) ?? [];
          const applying = tablePolicies.filter(
            (policy) =>
              policy.permissive &&
              (policy.roles.includes(role) || policy.roles.includes('public')) &&
              (commands as readonly string[]).includes(policy.command)
          );
          if (applying.length === 0) continue;
          const open = applying.find((policy) =>
            kind === 'may_read' ? policy.usingTrue : policy.usingTrue || policy.checkTrue
          );
          const shown = open ?? applying[0];
          if (shown === undefined) continue;
          // A restrictive policy that is not always true narrows an always-true permissive one.
          const narrowing =
            open === undefined
              ? undefined
              : narrowingFor(tablePolicies, role, rowCommands(open.command, kind === 'may_write'));
          if (narrowing !== undefined) {
            edge({
              kind,
              from: `role:${role}`,
              to,
              strength: STRENGTH.guarded,
              inferred: held.inferred,
              evidence: {
                ...narrowing.evidence,
                note: `Policy ${shown.name} is always true; restrictive policy ${narrowing.name} narrows it.`,
              },
              attrs: { via: 'policy_restricted', policy: shown.name, restrictive: narrowing.name },
            });
            continue;
          }
          edge({
            kind,
            from: `role:${role}`,
            to,
            strength:
              open === undefined
                ? STRENGTH.guarded
                : held.inferred
                  ? STRENGTH.default
                  : STRENGTH.stated,
            inferred: held.inferred,
            evidence: {
              ...shown.evidence,
              note:
                open === undefined
                  ? `Policy ${shown.name} applies, with a condition.`
                  : `Policy ${shown.name} is always true.`,
            },
            attrs: {
              via: open === undefined ? 'policy' : 'policy_always_true',
              policy: shown.name,
            },
          });
        }
      }
    }

    // Functions.
    const byName = new Map<string, FunctionState[]>();
    for (const fn of model.functions.values()) {
      const list = byName.get(fn.name) ?? [];
      list.push(fn);
      byName.set(fn.name, list);
    }
    for (const [name, overloads] of byName) {
      const definer = overloads.some((fn) => fn.definer);
      const callerCheck = overloads.every((fn) => fn.callerCheck);
      const first = overloads[0];
      if (first === undefined) continue;
      node(`function:${name}`, 'db_function', name, {
        definer,
        trigger: overloads.every(
          (fn) => fn.returns === 'trigger' || fn.returns === 'event_trigger'
        ),
        pinned: overloads.filter((fn) => fn.definer).every((fn) => fn.pinned),
        overloads: overloads.length,
        language: first.language,
        caller_check: callerCheck,
        not_understood: overloads.some((fn) => fn.notUnderstood),
        exposed: isExposed(name),
        path: first.path,
        line: first.line,
        // What the live catalog's drift check compares.
        execute: clientExecute(model.functionAccess.get(name)),
      });
      const guarded = !definer || callerCheck;
      for (const fn of overloads) {
        for (const [kind, refs] of [
          ['may_write', fn.writes],
          ['may_read', fn.reads],
        ] as const) {
          for (const ref of refs) {
            const to = relationNode(ref.name);
            if (to === undefined) continue;
            edge({
              kind,
              from: `function:${name}`,
              to,
              strength: guarded ? STRENGTH.guarded : STRENGTH.inferred,
              inferred: true,
              evidence: { ...ref.at },
              attrs: { as: fn.definer ? 'owner' : 'caller', caller_check: fn.callerCheck },
            });
          }
        }
        for (const call of fn.calls) {
          edge({
            kind: 'calls',
            from: `function:${name}`,
            to: `function:${call.name}`,
            // A function that checks its caller calls on for that caller only.
            strength: fn.callerCheck ? STRENGTH.guarded : STRENGTH.inferred,
            inferred: true,
            evidence: { ...call.at },
            attrs: {},
          });
        }
      }
    }
    for (const [name, roles] of model.functionAccess) {
      if (!byName.has(name) || !isExposed(name)) continue;
      // A trigger function cannot be called on its own: no client reaches it.
      if (nodes.get(`function:${name}`)?.attrs.trigger === true) continue;
      for (const role of CLIENT_ROLES) {
        const held = merged(roles.get(role), roles.get('public'));
        if (held === undefined || !held.privileges.has('execute')) continue;
        edge({
          kind: 'may_execute',
          from: `role:${role}`,
          to: `function:${name}`,
          strength: held.inferred ? STRENGTH.default : STRENGTH.stated,
          inferred: held.inferred,
          evidence: {
            ...held.evidence,
            note: held.inferred ? 'EXECUTE by default privileges.' : 'EXECUTE granted.',
          },
          attrs: { granted: held.inferred ? 'default' : 'grant' },
        });
      }
    }
    for (const bucket of model.buckets.values()) {
      node(`bucket:${bucket.id}`, 'bucket', bucket.id, { public: bucket.public });
      if (bucket.public) {
        edge({
          kind: 'may_read',
          from: 'entry:anonymous',
          to: `bucket:${bucket.id}`,
          strength: STRENGTH.stated,
          inferred: false,
          evidence: { ...bucket.evidence, note: 'A public bucket serves its files to anyone.' },
          attrs: {},
        });
      }
    }
  }

  // Edge functions.
  const known = new Set(input.paths);
  for (const root of roots) {
    const configPath = `${root}/config.toml`;
    const text = await input.read(configPath);
    let sections: Record<
      string,
      { verify_jwt?: boolean | undefined; entrypoint?: string | undefined }
    > = {};
    if (text !== undefined) {
      try {
        const parsed = functionsConfigSchema.safeParse(parseToml(text));
        if (parsed.success) sections = parsed.data.functions ?? {};
        else skip('config_files');
      } catch {
        skip('config_files');
      }
    }
    const configLines = text?.split('\n') ?? [];
    const names = new Set(Object.keys(sections));
    for (const file of input.paths) {
      const match = new RegExp(`^${escape(root)}/functions/([^/_.][^/]*)/index\\.ts$`).exec(file);
      if (match?.[1] !== undefined) names.add(match[1]);
    }
    for (const name of [...names].sort()) {
      const section = sections[name] ?? {};
      const entryFile =
        section.entrypoint === undefined
          ? `${root}/functions/${name}/index.ts`
          : joinPath(configPath, section.entrypoint);
      const verifyJwt = section.verify_jwt !== false;
      const header = configLines.findIndex((line) => {
        const trimmed = line.trim();
        return trimmed === `[functions.${name}]` || trimmed === `[functions."${name}"]`;
      });
      const natural = `edge_function:${name}`;
      if (entryFile === undefined || !known.has(entryFile)) {
        skip('edge_function_entries');
        node(natural, 'edge_function', name, { verify_jwt: verifyJwt, entry_read: false });
        continue;
      }
      const modules = await edgeModules(entryFile, input.read, known);
      if (modules === undefined) {
        skip('edge_function_entries');
        continue;
      }
      // The same definition the verify_jwt check uses (caller.ts); where the gateway verifies the
      // JWT, the verified token the code requires binds the caller too (phase 6E).
      const caller = callerCheck(modules, { gatewayVerifiesJwt: verifyJwt });
      const authCall = caller.checks;
      node(natural, 'edge_function', name, {
        verify_jwt: verifyJwt,
        auth_call: authCall,
        entry: entryFile,
        ...(caller.checks
          ? { auth_how: caller.how, auth_file: caller.file, auth_line: caller.line }
          : {}),
      });
      const configEvidence: EdgeEvidence =
        header < 0
          ? { path: configPath, note: 'No section: the gateway checks a JWT.' }
          : { path: configPath, line: header + 1, statement: cutLine(configLines[header] ?? '') };
      if (!verifyJwt) {
        edge({
          kind: 'may_call',
          from: 'entry:anonymous',
          to: natural,
          strength: authCall ? STRENGTH.guarded : STRENGTH.stated,
          inferred: false,
          evidence: {
            ...configEvidence,
            line: configEvidence.line ?? 1,
            note: authCall
              ? 'verify_jwt = false; its code shows an authentication call.'
              : 'verify_jwt = false and no authentication call in its code.',
          },
          attrs: { verify_jwt: false, auth_call: authCall },
        });
      } else {
        edge({
          kind: 'may_call',
          from: 'entry:signed_in',
          to: natural,
          strength: STRENGTH.stated,
          inferred: false,
          evidence: { ...configEvidence, note: 'The gateway checks a JWT.' },
          attrs: { verify_jwt: true },
        });
      }
      let serviceRole = false;
      const prepared = modules.map((module) => {
        const cleaned = blankJsComments(module.text);
        return {
          module,
          cleaned,
          lines: module.text.split('\n'),
          cleanedLines: cleaned.split('\n'),
          starts: lineStartsOf(cleaned),
        };
      });
      for (const item of prepared) {
        item.cleanedLines.forEach((cleanLine, index) => {
          if (!serviceRole && /SERVICE_ROLE/.test(cleanLine)) {
            serviceRole = true;
            edge({
              kind: 'acts_as',
              from: natural,
              to: 'role:service_role',
              // A function that checks its caller first acts as the service role for that caller.
              strength: authCall ? STRENGTH.guarded : STRENGTH.inferred,
              inferred: true,
              evidence: {
                path: item.module.file,
                line: index + 1,
                statement: cutLine(item.lines[index] ?? ''),
              },
              attrs: { caller_checked: authCall },
            });
          }
        });
      }
      for (const item of prepared) {
        const { module, cleaned, lines, starts } = item;
        for (const call of cleaned.matchAll(/\.from\(\s*['"`]([A-Za-z0-9_]+)['"`]\s*\)/g)) {
          const before = cleaned.slice(Math.max(0, call.index - 12), call.index);
          if (/(?:storage|Buffer|Array|Uint8Array)\s*$/.test(before)) continue;
          const table = `public.${(call[1] ?? '').toLowerCase()}`;
          const to = nodes.has(`table:${table}`)
            ? `table:${table}`
            : nodes.has(`view:${table}`)
              ? `view:${table}`
              : undefined;
          if (to === undefined) continue;
          const rest = cleaned.slice(call.index, call.index + 600).split(';')[0] ?? '';
          const writes = /\.(?:insert|update|upsert|delete)\s*\(/.test(rest);
          const line = lineAtOffset(starts, call.index);
          edge({
            kind: writes ? 'may_write' : 'may_read',
            from: natural,
            to,
            strength: serviceRole && !authCall ? STRENGTH.inferred : STRENGTH.guarded,
            inferred: true,
            evidence: {
              path: module.file,
              line,
              statement: cutLine(lines[line - 1] ?? ''),
            },
            attrs: { as: serviceRole ? 'service_role' : 'caller' },
          });
        }
        for (const call of cleaned.matchAll(/\.rpc\(\s*['"`]([A-Za-z0-9_]+)['"`]/g)) {
          const fn = `function:public.${(call[1] ?? '').toLowerCase()}`;
          if (!nodes.has(fn)) continue;
          const line = lineAtOffset(starts, call.index);
          edge({
            kind: 'calls',
            from: natural,
            to: fn,
            strength: serviceRole && !authCall ? STRENGTH.inferred : STRENGTH.guarded,
            inferred: true,
            evidence: {
              path: module.file,
              line,
              statement: cutLine(lines[line - 1] ?? ''),
            },
            attrs: { as: serviceRole ? 'service_role' : 'caller' },
          });
        }
      }
    }
  }

  // Workflows.
  for (const file of input.paths.filter((p) => WORKFLOW_PATH.test(p)).sort()) {
    const text = await input.read(file);
    if (text === undefined) continue;
    const counter = new LineCounter();
    const doc = parseDocument(text, {
      lineCounter: counter,
      prettyErrors: false,
      uniqueKeys: false,
    });
    if (doc.errors.length > 0 || !isMap(doc.contents)) {
      skip('workflows');
      continue;
    }
    const lines = text.split('\n');
    const lineOf = (value: unknown): number => {
      if (!isNode(value) || value.range === undefined || value.range === null) return 1;
      return counter.linePos(value.range[0]).line;
    };
    const triggers: { name: string; line: number }[] = [];
    for (const pair of doc.contents.items) {
      if (!isScalar(pair.key) || (pair.key.value !== 'on' && pair.key.value !== true)) continue;
      const value = pair.value;
      if (isScalar(value)) triggers.push({ name: String(value.value), line: lineOf(value) });
      else if (isSeq(value))
        for (const item of value.items)
          if (isScalar(item)) triggers.push({ name: String(item.value), line: lineOf(item) });
      if (isMap(value))
        for (const trigger of value.items)
          if (isScalar(trigger.key))
            triggers.push({ name: String(trigger.key.value), line: lineOf(trigger.key) });
    }
    const contributor = triggers.filter(
      (t) => t.name === 'pull_request_target' || t.name === 'workflow_run'
    );
    const natural = `workflow:${file}`;
    node(natural, 'workflow', file, {
      triggers: [...new Set(triggers.map((t) => t.name))].slice(0, 20),
      contributor_trigger: contributor.length > 0,
    });
    for (const trigger of contributor) {
      edge({
        kind: 'can_trigger',
        from: 'entry:pull_request',
        to: natural,
        strength: STRENGTH.stated,
        inferred: false,
        evidence: {
          path: file,
          line: trigger.line,
          statement: cutLine(lines[trigger.line - 1] ?? ''),
          note: `Triggered by ${trigger.name}, which runs with the repository's secrets.`,
        },
        attrs: { trigger: trigger.name },
        ...markInLines(lines, trigger.line),
      });
    }
    const seen = new Set<string>();
    for (let index = 0; index < lines.length; index += 1) {
      const lineText = lines[index] ?? '';
      for (const found of lineText.matchAll(
        /\bsecrets\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]*)|\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\])/g
      )) {
        const name = found[1] ?? found[2] ?? '';
        if (name === '' || name === 'GITHUB_TOKEN' || seen.has(name)) continue;
        seen.add(name);
        const secretClassOf = secretClass(name);
        const secret = node(
          `secret:${name}`,
          'secret',
          name,
          { class: secretClassOf?.name ?? 'other' },
          secretClassOf === undefined || secretClassOf.value === 0
            ? undefined
            : { value: secretClassOf.value, reason: `is a ${secretClassOf.name} secret` }
        );
        edge({
          kind: 'holds',
          from: natural,
          to: secret,
          strength: STRENGTH.stated,
          inferred: false,
          evidence: { path: file, line: index + 1, statement: cutLine(lineText) },
          attrs: {},
          ...markInLines(lines, index + 1),
        });
      }
    }
    // Production environment on a job (AST-level so step `name: production` never false-positives)
    // or an uncommented deploy command.
    let deployLine = -1;
    const jobsNode = doc.contents.get('jobs', true);
    if (isMap(jobsNode)) {
      for (const jobPair of jobsNode.items) {
        if (!isMap(jobPair.value)) continue;
        const envNode = jobPair.value.get('environment', true);
        if (isScalar(envNode) && /^(prod|production)$/i.test(String(envNode.value).trim())) {
          deployLine = lineOf(envNode) - 1;
          break;
        }
        if (isMap(envNode)) {
          const envName = envNode.get('name', true);
          if (isScalar(envName) && /^(prod|production)$/i.test(String(envName.value).trim())) {
            deployLine = lineOf(envName) - 1;
            break;
          }
        }
      }
    }
    if (deployLine < 0) {
      deployLine = lines.findIndex((lineText) => {
        if (/^\s*#/.test(lineText)) return false;
        const withoutComment = lineText.replace(/\s+#.*$/, '');
        return DEPLOY_COMMAND.test(withoutComment);
      });
    }
    if (deployLine >= 0) {
      node(
        'deploy:production',
        'deploy',
        'production deploy',
        {},
        {
          value: 9,
          reason: 'is a production deploy',
        }
      );
      edge({
        kind: 'deploys',
        from: natural,
        to: 'deploy:production',
        strength: STRENGTH.inferred,
        inferred: true,
        evidence: { path: file, line: deployLine + 1, statement: cutLine(lines[deployLine] ?? '') },
        attrs: {},
      });
    }
  }

  // Shipped packages and the folders that use them.
  const appFolders = new Map<string, Set<string>>();
  for (const row of input.inventory) {
    if (row.kind !== 'dependency' || row.scope === 'dev') continue;
    const natural = `package:${row.ecosystem}:${row.package}`;
    const existing = nodes.get(natural);
    const versions = new Set<string>(
      Array.isArray(existing?.attrs.versions) ? existing.attrs.versions.map(String) : []
    );
    versions.add(row.version);
    node(natural, 'package', `${row.ecosystem}/${row.package}`, {
      ecosystem: row.ecosystem,
      versions: [...versions].sort().slice(0, 10),
      scope: row.scope ?? 'unknown',
    });
    const lockDir = path.posix.dirname(row.source_path);
    const importers = Array.isArray(row.attrs.importers)
      ? row.attrs.importers.filter((x): x is string => typeof x === 'string')
      : [];
    const folders =
      importers.length === 0
        ? [lockDir]
        : importers.map((importer) => path.posix.normalize(path.posix.join(lockDir, importer)));
    for (const folder of folders) {
      const app = folder === '' ? '.' : folder;
      const users = appFolders.get(app) ?? new Set<string>();
      users.add(natural);
      appFolders.set(app, users);
    }
  }
  for (const [folder, users] of appFolders) {
    const handles = await appHandles(folder, input, fileHandlesCache);
    node(`app:${folder}`, 'app', folder, { handles });
    for (const user of users) {
      edge({
        kind: 'used_by',
        from: user,
        to: `app:${folder}`,
        strength: STRENGTH.inferred,
        inferred: true,
        evidence: {
          path: folder === '.' ? 'package.json' : `${folder}/package.json`,
          note: 'Reached from this folder in the lockfile.',
        },
        attrs: {},
      });
    }
  }

  // Domains.
  for (const name of input.domains) {
    node(`domain:${name}`, 'domain', name, {});
    edge({
      kind: 'can_visit',
      from: 'entry:anonymous',
      to: `domain:${name}`,
      strength: STRENGTH.stated,
      inferred: false,
      evidence: { note: 'A domain the website check reads.' },
      attrs: {},
    });
  }

  // Objects a DO block the reader could not follow may have changed: each carries where, so a
  // chain through it says so.
  for (const block of unresolved) {
    for (const natural of block.touches) {
      const found = nodes.get(natural);
      if (found === undefined) continue;
      const marks = Array.isArray(found.attrs.unresolved_migration)
        ? found.attrs.unresolved_migration.filter((x): x is string => typeof x === 'string')
        : [];
      const where = cutText(`${block.path}:${block.line}`, 500);
      if (!marks.includes(where) && marks.length < UNRESOLVED_MARKS_MAX) marks.push(where);
      found.attrs.unresolved_migration = marks;
    }
  }

  // Marks on the evidence lines of the remaining edges, grouped by file so only one file's lines
  // are held in memory at a time.
  const edgesByPath = new Map<string, GraphEdgeInput[]>();
  for (const e of edges.values()) {
    if (e.mark !== undefined || e.evidence.path === undefined || e.evidence.line === undefined)
      continue;
    const list = edgesByPath.get(e.evidence.path) ?? [];
    list.push(e);
    edgesByPath.set(e.evidence.path, list);
  }
  for (const [file, group] of edgesByPath) {
    const text = await input.read(file);
    if (text === undefined) continue;
    const lines = text.split('\n');
    for (const e of group) {
      if (e.evidence.line === undefined) continue;
      const found = markInLines(lines, e.evidence.line);
      if (found.mark !== undefined) e.mark = cutText(found.mark, 1_000);
    }
  }

  const counts: GraphCounts = {
    nodes: {},
    edges: {},
    not_read: notRead,
    unresolved: unresolved.slice(0, UNRESOLVED_LIST_MAX).map((block) => ({
      path: cutText(block.path, 1_000),
      line: block.line,
      reason: cutText(block.reason, 200),
      kinds: block.kinds.map((k) => cutText(k, 100)),
      touches: block.touches.slice(0, 20).map((t) => cutText(t, 500)),
    })),
  };
  for (const n of nodes.values()) counts.nodes[n.kind] = (counts.nodes[n.kind] ?? 0) + 1;
  for (const e of edges.values()) counts.edges[e.kind] = (counts.edges[e.kind] ?? 0) + 1;
  return { nodes: [...nodes.values()], edges: [...edges.values()], counts };

  function markInLines(lines: readonly string[], line: number): { mark?: string } {
    const mark = markFor(lines, line);
    // A path step is not a rule: a mark that gives a reason, whatever ids it names, says the line
    // was reviewed. It lowers the path; it never hides it.
    const judged = judgeMark(mark, mark?.ids ?? []);
    return judged.outcome === 'suppressed' ? { mark: cutText(judged.reason, 1_000) } : {};
  }
}

/** The policies kept on one table node for the drift check. */
const POLICIES_PER_TABLE_MAX = 40;

const WRITE_PRIVILEGES = ['insert', 'update', 'delete'];

/**
 * What each client role may do on a table or view as the migrations leave it (itself or through
 * PUBLIC): select, and write (insert, update or delete), the two flags the live catalog holds.
 */
function clientGrants(
  access: Map<string, Access> | undefined
): Record<string, { select: boolean; write: boolean }> {
  const grants: Record<string, { select: boolean; write: boolean }> = {};
  for (const role of CLIENT_ROLES) {
    const held = merged(access?.get(role), access?.get('public'));
    grants[role] = {
      select: held?.privileges.has('select') === true,
      write: WRITE_PRIVILEGES.some((privilege) => held?.privileges.has(privilege) === true),
    };
  }
  return grants;
}

/** Whether each client role, and PUBLIC, holds EXECUTE on a function as the migrations leave it. */
function clientExecute(access: Map<string, Access> | undefined): Record<string, boolean> {
  const execute: Record<string, boolean> = {
    public: access?.get('public')?.privileges.has('execute') === true,
  };
  for (const role of CLIENT_ROLES) {
    execute[role] =
      merged(access?.get(role), access?.get('public'))?.privileges.has('execute') === true;
  }
  return execute;
}

/** The privileges one role holds on an object, itself or through PUBLIC, merged. */
function merged(own: Access | undefined, everyone: Access | undefined): Access | undefined {
  if (own === undefined) return everyone;
  if (everyone === undefined) return own;
  const explicit = !own.inferred ? own : !everyone.inferred ? everyone : own;
  return {
    privileges: new Set([...own.privileges, ...everyone.privileges]),
    inferred: own.inferred && everyone.inferred,
    evidence: explicit.evidence,
  };
}

function escape(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** What a folder's source files show it handles: sign-in, payment, or neither. */
async function appHandles(
  folder: string,
  input: ExtractInput,
  fileCache: Map<string, readonly ('payment' | 'sign_in')[]>
): Promise<string[]> {
  const prefix = folder === '.' ? '' : `${folder}/`;
  const found = new Set<string>();
  let read = 0;
  for (const file of input.paths) {
    if (!file.startsWith(prefix) || !SOURCE.test(file) || file.includes('/node_modules/')) continue;
    if (isTestOrFixturePath(file) || isStaticAnalysisRulePath(file)) continue;
    if (read >= APP_FILES_MAX || found.size === APP_HANDLES.length) break;
    read += 1;
    let cached = fileCache.get(file);
    if (cached === undefined) {
      const text = await input.read(file);
      if (text === undefined) {
        cached = [];
      } else {
        cached = APP_HANDLES.filter((rule) => rule.pattern.test(text)).map((rule) => rule.name);
      }
      fileCache.set(file, cached);
    }
    for (const name of cached) found.add(name);
  }
  return [...found].sort();
}
