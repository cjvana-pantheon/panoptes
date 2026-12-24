// The platform's own checks for what generic engines miss in modern web repositories: Supabase
// migrations, the function settings in supabase/config.toml, and `VITE_` variables (which Vite
// writes into the browser bundle). Each check has a stable id (filed as `panoptes:<id>`), a short
// description and a remediation, and reads the fetched tree only; nothing in it runs.
//
// Supabase projects: every directory named `supabase` that holds `migrations/` or `config.toml`
// (the root one, or one per app in a monorepo). A tree with none reports nothing for the Supabase
// checks. Migrations are read in file-name order (the timestamps Supabase names them with), and
// each check judges the final state: a table dropped later, row-level security enabled in a later
// file, a policy dropped or a grant revoked, a function replaced. What is a heuristic:
// - statements are read from the text with comments, strings and function bodies blanked out
//   (checks/sql.ts), so dynamic SQL is not seen, with one exception: a DO block whose text enables
//   row-level security counts every table it names in a string literal as enabled (a loop over a
//   list of tables); RLS enabled inside a function, or with names built another way, is reported;
// - only tables in schema public (or unqualified) are judged for row-level security, since only
//   the schemas the API exposes matter and public is the one Supabase exposes by default;
// - a REVOKE from a role clears every grant of that object to that role, whatever privileges it
//   names; ALTER DEFAULT PRIVILEGES is not followed;
// - a grant on `all tables` (or `all functions`) in a schema covers the tables (functions) the
//   migrations have created in that schema by then, as Postgres applies it; a grant to anon or
//   authenticated is judged against the table's final row-level security, so a relation no
//   migration creates as a table (a view, a table made elsewhere) is not judged (CheckInput
//   notJudged lists them);
// - functions are told apart by name and argument text, as written;
// - verify_jwt = false: see checkVerifyJwt.

import { parse as parseToml } from 'smol-toml';
import { z } from 'zod';
import {
  isStaticAnalysisRuleContent,
  isStaticAnalysisRulePath,
  isTestOrFixturePath,
} from '../classification.js';
import {
  type MigrationModel,
  type PolicyState,
  narrowingFor,
  readMigrations,
  rowCommands,
} from './migrations.js';
import { AI_CHECK_IDS, type AiInventory, aiPosture } from './ai.js';
import { type Module, callerCheck, joinPath } from './caller.js';
import { FILE_CHECK_IDS, checkFiles } from './files.js';
import { MCP_CHECK_IDS, type McpToolInventory, checkMcpAndCli } from './mcp.js';
import { WORKFLOW_CHECK_IDS, checkWorkflows } from './workflows.js';
import type { LicenceJudge } from '../../supply/licence.js';

/** The checks' allow lists. */
export interface CheckSettings {
  /** Tables (`schema.table`) on which a permissive `using (true)` policy for anon or public is meant. */
  permissivePolicyTables: readonly string[];
  /** Objects (`table:schema.name`, `function:schema.name`) whose grants to anon or authenticated are meant. */
  clientGrantObjects: readonly string[];
  /** Edge functions with verify_jwt = false that are meant to be public. */
  publicFunctions: readonly string[];
}

/** The settings the worker runs with: nothing allowed until the owner names it. */
export const DEFAULT_CHECK_SETTINGS: CheckSettings = Object.freeze({
  permissivePolicyTables: [],
  clientGrantObjects: [],
  publicFunctions: [],
});

export const CHECK_IDS = [
  'supabase-rls-missing',
  'supabase-permissive-policy',
  'supabase-grant-anon',
  'supabase-grant-authenticated',
  'supabase-function-grant-anon',
  'supabase-definer-search-path',
  'supabase-verify-jwt-off',
  'supabase-secret-compare',
  'vite-secret-name',
  ...AI_CHECK_IDS,
  ...MCP_CHECK_IDS,
  ...WORKFLOW_CHECK_IDS,
  ...FILE_CHECK_IDS,
] as const;
export type CheckId = (typeof CHECK_IDS)[number];

export interface CheckDefinition {
  /** info: worth knowing, not a weakness of what ships (supabase-auth-weak, owner decision D4). */
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  description: string;
  remediation: string;
  /** Other rule ids a mark in the code may name to suppress this check's hit (marks.ts). */
  markIds?: readonly string[];
}

export const CHECKS: Readonly<Record<CheckId, CheckDefinition>> = Object.freeze({
  'supabase-rls-missing': {
    severity: 'high',
    description:
      'A table in schema public is created by a migration, and no migration enables row-level ' +
      'security on it. The API exposes the table to every role with a grant on it, and Supabase ' +
      'grants anon and authenticated access to new tables in public by default.',
    remediation:
      'Add a migration with `alter table <name> enable row level security;` and policies for the ' +
      'access that is needed.',
  },
  'supabase-permissive-policy': {
    severity: 'high',
    description:
      'A permissive row-level security policy for anon or public has `using (true)`: anyone with ' +
      'the anon key reads (or changes) every row it covers.',
    remediation:
      'Restrict the policy to the rows each caller may see, or limit it to authenticated with a ' +
      'condition on auth.uid(). If the table is meant to be public, add it to the allow list.',
  },
  'supabase-grant-anon': {
    severity: 'high',
    description:
      'A table is granted to anon, the role every unsigned request uses, and no migration leaves ' +
      'row-level security enabled on it, so anyone with the anon key can use every row the grant ' +
      'covers. It is not on the allow list.',
    remediation:
      'Enable row-level security on the table and add policies for the access that is needed, or ' +
      'revoke the grant from anon. If the table is meant to be public, add it to the allow list.',
  },
  'supabase-grant-authenticated': {
    severity: 'medium',
    description:
      'A table is granted to authenticated, the role of every signed-in user, and no migration ' +
      'leaves row-level security enabled on it, so any signed-in user can use every row the ' +
      'grant covers. It is not on the allow list.',
    remediation:
      'Enable row-level security on the table and add policies that limit each user to their ' +
      'rows, or revoke the grant. If every signed-in user may use every row, add it to the allow ' +
      'list.',
  },
  'supabase-function-grant-anon': {
    severity: 'low',
    description:
      'A function is granted EXECUTE to anon, so anyone with the anon key can call it. Listed so ' +
      'that someone confirms it is meant to be public; it is not on the allow list.',
    remediation:
      'If the function is meant to be public, check that it does only what an unsigned caller may ' +
      'do and add it to the allow list; otherwise revoke EXECUTE from anon (and from public).',
  },
  'supabase-definer-search-path': {
    severity: 'medium',
    description:
      'A security definer function has no `set search_path` in its definition, so it resolves ' +
      'names through the caller search path while running with its owner rights.',
    remediation:
      "Add `set search_path = ''` (or a fixed schema list) to the function, and qualify the names " +
      'it uses.',
  },
  'supabase-verify-jwt-off': {
    severity: 'high',
    description:
      'An edge function has verify_jwt = false in supabase/config.toml, and neither its entry ' +
      'file nor a module it imports directly shows an authentication call, so anyone can call it.',
    remediation:
      'Turn verify_jwt on, or check the caller in the handler (a user token, a signature or a ' +
      'shared secret compared in constant time). If the function is meant to be public, add it ' +
      'to the allow list.',
  },
  'supabase-secret-compare': {
    severity: 'low',
    description:
      'An edge function compares a credential from the request (a header, a query parameter or ' +
      'a body field) with a configured secret using ==, !=, === or !==, which returns as soon as ' +
      'one character differs, so the time it takes can leak the secret. The function still ' +
      'checks its caller.',
    remediation:
      'Hash both values and compare the digests with an XOR that runs over every byte, or ' +
      'timingSafeEqual, instead of ===.',
  },
  // AI posture (phase 6E, ai.ts): medium at most until a person raises it.
  'ai-model-no-caller-check': {
    severity: 'medium',
    description:
      'An edge function sends requests to a model provider and does not check who called it, so ' +
      'anyone who can reach the function spends the provider account and gets the answers.',
    remediation:
      'Check the caller before the call (auth.getUser on the request token, or a signature), and ' +
      'refuse with 401 when it fails.',
  },
  'ai-model-no-user-limit': {
    severity: 'medium',
    description:
      'An edge function calls a model provider with no per-user limit (a spend reservation, a ' +
      'quota or a rate limit) in its code, so one account can run up the provider bill.',
    remediation:
      'Reserve per-user spend or consume a rate-limit attempt before the call, and refuse when ' +
      'the user is over it.',
  },
  'ai-write-tool-unscoped': {
    severity: 'medium',
    description:
      'A tool that changes data is reachable by a model or an agent key without an approval step ' +
      'or a scope that names it: a model tool that writes directly, a workflow with no domain, or ' +
      'a key check that lets a key with no scopes run write operations.',
    remediation:
      'Queue model writes for a person to approve, give every write workflow a domain, and refuse ' +
      'keys with an empty scope list.',
  },
  'ai-outside-text-with-tools': {
    severity: 'medium',
    description:
      'A model is given outside text (tool results, documents, web pages) while it holds tools ' +
      'that change data, and the code states no boundary telling it that text is data, not ' +
      'instructions. Text planted in a record can steer the model toward those tools.',
    remediation:
      'State in the system prompt that tool results and documents are untrusted data, and keep ' +
      'write tools behind a person approving each change.',
  },
  'ai-key-unused': {
    severity: 'low',
    description:
      'An edge function reads a model provider key and never sends a request to that provider, ' +
      'so the secret is loaded where it is not needed.',
    remediation: 'Stop reading the key in this function, or read only whether it is configured.',
  },
  'ai-no-kill-switch': {
    severity: 'low',
    description:
      'Edge functions that call a model read no switch that turns the AI surface off, so stopping ' +
      'them in an incident takes a deploy.',
    remediation:
      "Read a switch (get_app_config_bool on an AI surface's key) before each model call, and " +
      'refuse when it is off.',
  },
  'mcp-tool-schema-unbounded': {
    severity: 'medium',
    description:
      'An MCP tool inputSchema omits additionalProperties: false or declares unbounded string ' +
      'properties, allowing oversized or unexpected arguments across the agent boundary.',
    remediation:
      'Set additionalProperties: false at the root of inputSchema and bound every string property ' +
      'with maxLength, enum, const, pattern, or format.',
  },
  'mcp-tool-poisoning-pattern': {
    severity: 'high',
    description:
      'An MCP tool name, description, or schema string contains a hidden prompt-injection, covert ' +
      'instruction, base64 payload, or file/shell exfiltration directive.',
    remediation:
      'Audit the tool metadata, remove any hidden directives or encoded instructions, and keep ' +
      'tool descriptions strictly factual.',
  },
  'mcp-write-tool-unconfirmed': {
    severity: 'medium',
    description:
      'A mutating MCP tool exposes write actions without a dry_run preview, revision check, or ' +
      'explicit confirmation guard in its schema.',
    remediation:
      'Require a dry_run option, expected_revision / plan_id guard, or explicit confirmation ' +
      'challenge before applying changes.',
  },
  'cli-plaintext-credential-store': {
    severity: 'medium',
    description:
      'CLI or desktop code writes API keys or tokens to a plaintext file on disk without OS ' +
      'keychain, Electron safeStorage, or authenticated encryption.',
    remediation:
      'Store credentials in the OS keychain, Electron safeStorage, or an encrypted vault rather ' +
      'than plaintext JSON on disk.',
  },
  'vite-secret-name': {
    severity: 'high',
    description:
      'A VITE_ variable has a name that says secret, service role, private or password. Vite ' +
      'writes every VITE_ variable it is given into the browser bundle, where anyone can read it.',
    remediation:
      'Keep the value server-side under a name without the VITE_ prefix, and rotate it if it has ' +
      'ever been set.',
  },
  'workflow-action-unpinned': {
    severity: 'medium',
    description:
      'A third-party action is used at a tag or branch, not a full commit id. Whoever controls ' +
      'that tag (the owner, or anyone who takes over the account) chooses the code the step runs, ' +
      'with the job token and secrets.',
    remediation:
      'Pin each third-party action to a full commit id, with the version in a comment ' +
      '(uses: owner/action@<40 hex> # v1.2.3), and let Dependabot update it.',
    markIds: ['third-party-action-not-pinned-to-commit-sha'],
  },
  'workflow-checkout-credentials': {
    severity: 'high',
    description:
      'actions/checkout leaves the job token in .git/config (persist-credentials is not false), ' +
      'and a later step runs repository code while the token may write. Any script that step runs ' +
      'can read the token and push, publish or change the repository.',
    remediation:
      'Set persist-credentials: false on the checkout, and give the token only the scopes the job ' +
      'needs; pass a token explicitly to the one step that pushes.',
  },
  'workflow-permissions': {
    severity: 'medium',
    description:
      'The workflow sets no top-level permissions (so each job gets the repository default, which ' +
      'may write) or grants write-all, so any step or action can push, publish or change settings.',
    remediation:
      'Add a top-level permissions block (contents: read, or {}) and raise scopes per job only ' +
      'where a job needs them.',
  },
  'workflow-download-unverified': {
    severity: 'high',
    description:
      'A run step pipes a download into a shell, or downloads a file and runs, installs or unpacks ' +
      'it with no checksum or signature check in the same step. Whoever controls the download ' +
      '(the host, a hijacked release, the network path) runs code in the job.',
    remediation:
      'Download to a file and check it against a pinned SHA-256 (sha256sum -c) or a signature ' +
      'before running or unpacking it, or use a pinned action instead.',
    markIds: ['AIK_yaml_github-workflow-binary-integrity-check-missing'],
  },
  'workflow-prt-untrusted-checkout': {
    severity: 'high',
    description:
      'A workflow triggered by pull_request_target checks out the untrusted pull request head ref. ' +
      'pull_request_target runs in the base repository context with write token and secret access, ' +
      'so checking out PR code allows arbitrary code execution with privileged credentials.',
    remediation:
      'Use pull_request for untrusted PR code, or keep pull_request_target on the base ref and ' +
      'never check out github.event.pull_request.head.* or github.head_ref.',
  },
  'workflow-secrets-inherit': {
    severity: 'medium',
    description:
      'A reusable workflow call passes secrets: inherit, forwarding every repository and ' +
      'environment secret into the called workflow rather than only what it needs.',
    remediation:
      'Replace secrets: inherit with an explicit secrets map passing only the specific secrets ' +
      'required by the called workflow.',
  },
  'workflow-oidc-overscoped': {
    severity: 'medium',
    description:
      'Top-level workflow permissions grant id-token: write to every job in the workflow, widening ' +
      'the blast radius for cloud OIDC token minting.',
    remediation:
      'Keep top-level permissions minimal (contents: read or {}) and grant id-token: write only ' +
      'on the specific job that exchanges OIDC tokens.',
  },
  'workflow-release-action-unpinned': {
    severity: 'high',
    description:
      'A release, deploy, publish, or desktop workflow references an action by a mutable tag or ' +
      'branch instead of a 40-character commit SHA. Compromising a tag in a signing or release ' +
      'workflow exposes release credentials and published artifacts.',
    remediation:
      'Pin every action in release and deploy workflows (including actions/* and github/*) to a ' +
      'full 40-hex commit SHA with the version tag in a trailing comment.',
  },
  'docker-root-user': {
    severity: 'medium',
    description:
      'The final stage of the image sets no USER, or sets root, so the container runs as root. A ' +
      'flaw in the app then has root inside the container, a step closer to the host.',
    remediation:
      'Add a USER with a non-root user (USER node, or a numeric uid) to the final stage.',
  },
  'docker-base-unpinned': {
    severity: 'low',
    description:
      'A FROM line names an image with no tag, or the latest tag, and no digest, so each build ' +
      'can take a different image, chosen by whoever pushes that tag.',
    remediation:
      'Name a version tag and pin the digest (FROM image:1.2.3@sha256:...), and let Dependabot ' +
      'update it.',
  },
  'docker-build-secret': {
    severity: 'high',
    description:
      'An ARG or ENV whose name says secret, token, password or key: build arguments stay in the ' +
      'image history and ENV values stay in the image, where anyone who pulls it can read them.',
    remediation:
      'Pass secrets with a build secret mount (RUN --mount=type=secret) and give the running ' +
      'container its secrets at run time; rotate any value that was built in.',
  },
  'docker-download-piped': {
    severity: 'high',
    description:
      'A RUN instruction pipes a download into a shell, so whoever controls the download (the ' +
      'host, a hijacked release, the network path) runs code in the build.',
    remediation:
      'Download to a file and check it against a pinned SHA-256 or a signature before running it, ' +
      'or install a pinned package instead.',
  },
  'compose-privileged': {
    severity: 'high',
    description:
      'A service runs privileged: it has every capability and the host devices, so escaping the ' +
      'container is easy.',
    remediation:
      'Remove privileged: true and add only the capabilities the service needs (cap_add).',
  },
  'compose-host-network': {
    severity: 'medium',
    description:
      "A service uses the host's network: it can reach every port the host listens on, local ones " +
      'included, and its own ports open on the host.',
    remediation: 'Use a compose network and publish only the ports the service must expose.',
  },
  'compose-docker-socket': {
    severity: 'high',
    description:
      'A service mounts the Docker socket. Whatever can reach the socket can start a privileged ' +
      'container, which is root on the host; read-only does not change that.',
    remediation:
      'Remove the mount, or put a socket proxy that allows only the calls the service needs in ' +
      'front of it.',
  },
  'netlify-security-headers': {
    severity: 'low',
    description:
      "The site's headers for every page do not set a content security policy, HSTS, " +
      'X-Content-Type-Options and frame protection, which limit script injection, downgrade and ' +
      'clickjacking.',
    remediation:
      'Add the missing headers to a [[headers]] block for "/*" in netlify.toml (or the site\'s ' +
      '_headers file).',
  },
  'netlify-redirect-variable-host': {
    severity: 'medium',
    description:
      "A redirect's target host is a placeholder, a splat or a variable, so whoever writes the " +
      'link chooses where visitors are sent: an open redirect on the site.',
    remediation: 'Redirect only to fixed hosts, and keep the request path to the path part.',
  },
  // Information only (owner decision D4): the file drives the local stack, not the hosted project.
  'supabase-auth-weak': {
    severity: 'info',
    description:
      'supabase/config.toml sets sign-in weaker than Supabase advises: passwords shorter than 8, ' +
      'email sign-up without confirmation, a password change without a recent sign-in, or an ' +
      'email change confirmed on the new address only. The file drives the local stack only: the ' +
      "hosted project's sign-in settings are set in its dashboard and may differ.",
    remediation:
      'Check the hosted project in its dashboard (Authentication settings). To match it locally, ' +
      'raise minimum_password_length to 8 or more and turn on enable_confirmations, ' +
      'secure_password_change and double_confirm_changes.',
  },
  'licence-copyleft': {
    severity: 'medium',
    description:
      'A package the app ships is under a copyleft or use-restricted licence (GPL, AGPL, LGPL, ' +
      'MPL, SSPL, BUSL and the like, with no permissive alternative) that the license policy ' +
      'does not allow. Its terms can reach the code that uses or distributes it. Read from ' +
      'package-lock.json, with no registry call.',
    remediation:
      'Check the licence against how the app is used and distributed, replace the package, or ' +
      'record the decision with a reason.',
  },
  'licence-unknown': {
    severity: 'low',
    description:
      'A package the app ships records no licence the platform can read (none, UNLICENSED, ' +
      '"SEE LICENSE IN" or a name it does not recognise), so whether it may be used is not ' +
      'known. Read from package-lock.json.',
    remediation: "Read the package's licence, and replace it or record the decision with a reason.",
  },
});

/** One problem a check reports. Every string in it except the check id came from the repository. */
export interface CheckFinding {
  check: CheckId;
  title: string;
  path: string;
  line: number;
  /** The line-independent anchor: the object, or the file and the variable name. */
  anchor: string;
  evidence: Record<string, string | number | boolean>;
  /** Where the severity depends on the hit; the check's own otherwise. */
  severity?: CheckDefinition['severity'];
  /**
   * Every line the finding applies to, when it is one finding for several (a workflow check);
   * `line` is the first. A mark suppresses such a finding only when every line is marked.
   */
  lines?: number[];
}

/** What the checks read: the tree's file paths and a reader that returns undefined for a missing file. */
export interface CheckInput {
  paths: readonly string[];
  read: (path: string) => Promise<string | undefined>;
  settings?: CheckSettings;
  /** The repository's license policy; the built-in one when none is given. */
  licences?: LicenceJudge;
  /**
   * When given, the grant checks add to it each object (`table:schema.name`) granted to anon or
   * authenticated that they could not judge: no migration creates it as a table.
   */
  notJudged?: string[];
  /** When given, each Supabase project's migration model is added to it (the graph reads them). */
  models?: MigrationModel[];
  /** When given, each Supabase project's AI inventory is added to it (the scan keeps them). */
  ai?: AiInventory[];
  /** When given, discovered MCP tools are added to it for persistence in repos.ai_state. */
  mcpTools?: McpToolInventory[];
}

/** The Supabase project roots in the tree: `supabase`, or `<dir>/supabase`. */
export function supabaseRoots(paths: readonly string[]): string[] {
  const roots = new Set<string>();
  for (const file of paths) {
    if (isTestOrFixturePath(file) || isStaticAnalysisRulePath(file)) continue;
    const match = /^((?:.*\/)?supabase)\/(?:migrations\/[^/]+\.sql|config\.toml)$/.exec(file);
    if (match?.[1] !== undefined) roots.add(match[1]);
  }
  return [...roots].sort();
}

/** The roles judged by the grant checks. */
const CLIENT_ROLES = ['anon', 'authenticated'] as const;

/**
 * Reads one Supabase project's migrations (migrations.ts) and judges the final state of every
 * object. The model is also handed to `input.models` when it is given, for the graph.
 */
async function checkMigrations(
  root: string,
  input: CheckInput,
  settings: CheckSettings
): Promise<CheckFinding[]> {
  const model = await readMigrations(root, input);
  input.models?.push(model);
  const { tables, policies, tableGrants, functionGrants, functions } = model;

  const findings: CheckFinding[] = [];
  for (const [table, state] of tables) {
    if (state.rls || !table.startsWith('public.')) continue;
    findings.push({
      check: 'supabase-rls-missing',
      title: `Row-level security is never enabled on ${table}`,
      path: state.path,
      line: state.line,
      anchor: `${root}:table:${table}`,
      evidence: { object: table },
    });
  }
  const policiesByTable = new Map<string, PolicyState[]>();
  for (const policy of policies.values())
    policiesByTable.set(policy.table, [...(policiesByTable.get(policy.table) ?? []), policy]);
  for (const policy of policies.values()) {
    const open = policy.roles.some((role) => role === 'anon' || role === 'public');
    if (!policy.permissive || !policy.usingTrue || !open) continue;
    if (settings.permissivePolicyTables.includes(policy.table)) continue;
    // Passed when a restrictive policy that is not always true narrows it for every client role it
    // opens (PUBLIC opens both).
    const opened = policy.roles.includes('public')
      ? CLIENT_ROLES
      : CLIENT_ROLES.filter((role) => policy.roles.includes(role));
    const tablePolicies = policiesByTable.get(policy.table) ?? [];
    const commands = rowCommands(policy.command, false);
    if (opened.every((role) => narrowingFor(tablePolicies, role, commands) !== undefined)) continue;
    findings.push({
      check: 'supabase-permissive-policy',
      title: `Policy ${policy.name} on ${policy.table} lets ${policy.roles.join(', ')} see every row`,
      path: policy.path,
      line: policy.line,
      anchor: `${root}:policy:${policy.table}#${policy.name}`,
      evidence: { object: policy.table, policy: policy.name, roles: policy.roles.join(',') },
    });
  }
  // A table granted to anon or authenticated is exposed only while it has no row-level security:
  // one finding per table, under the widest role it is granted to.
  for (const [table, grant] of tableGrants) {
    const granted = CLIENT_ROLES.filter((role) => grant.roles.has(role));
    const object = `table:${table}`;
    if (granted.length === 0 || settings.clientGrantObjects.includes(object)) continue;
    const state = tables.get(table);
    if (state === undefined) {
      input.notJudged?.push(object);
      continue;
    }
    if (state.rls) continue;
    findings.push({
      check: granted.includes('anon') ? 'supabase-grant-anon' : 'supabase-grant-authenticated',
      title: `${table} is granted to ${granted.join(' and ')} and has no row-level security`,
      path: grant.path,
      line: grant.line,
      anchor: `${root}:grant:${object}`,
      evidence: { object, roles: granted.join(',') },
    });
  }
  // A function anyone may call: listed once, for someone to confirm it is meant to be public.
  for (const [name, grant] of functionGrants) {
    const object = `function:${name}`;
    if (!grant.roles.has('anon') || settings.clientGrantObjects.includes(object)) continue;
    findings.push({
      check: 'supabase-function-grant-anon',
      title: `Function ${name} can be called by anon`,
      path: grant.path,
      line: grant.line,
      anchor: `${root}:grant:${object}`,
      evidence: { object, role: 'anon' },
    });
  }
  for (const fn of functions.values()) {
    if (!fn.definer || fn.pinned) continue;
    findings.push({
      check: 'supabase-definer-search-path',
      title: `Security definer function ${fn.name} has no set search_path`,
      path: fn.path,
      line: fn.line,
      anchor: `${root}:function:${fn.name}(${fn.args})`,
      evidence: { object: fn.name, arguments: fn.args },
    });
  }
  return findings;
}

// Whether an edge function checks its caller is decided in one place (caller.ts), for this check
// and for the graph alike.
export { AUTH_MARKERS } from './caller.js';

export const functionsConfigSchema = z.object({
  functions: z
    .record(
      z.string(),
      z.object({ verify_jwt: z.boolean().optional(), entrypoint: z.string().optional() }).loose()
    )
    .optional(),
});

/** The relative imports of a module: `from './x.ts'` and `import('./x.ts')`. */
export function relativeImports(text: string): string[] {
  const found = new Set<string>();
  for (const match of text.matchAll(
    /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)['"](\.{1,2}\/[^'"]+)['"]/g
  )) {
    if (match[1] !== undefined) found.add(match[1]);
  }
  return [...found];
}

// Defined beside callerCheck, which resolves the _shared imports with it.
export { joinPath };

/** An edge function's entry file and the modules it imports by a relative path (one level). */
export async function edgeModules(
  entry: string,
  read: (path: string) => Promise<string | undefined>,
  known: ReadonlySet<string>
): Promise<Module[] | undefined> {
  const source = await read(entry);
  if (source === undefined) return undefined;
  const modules: Module[] = [{ file: entry, text: source }];
  for (const relative of relativeImports(source)) {
    const imported = joinPath(entry, relative);
    if (imported === undefined || !known.has(imported)) continue;
    const module = await read(imported);
    if (module !== undefined) modules.push({ file: imported, text: module });
  }
  return modules;
}

/**
 * Edge functions with verify_jwt = false in `<root>/config.toml` whose entry file (the `entrypoint`
 * the section names, else `functions/<name>/index.ts`) and the modules it imports by a relative
 * path do not check their caller (callerCheck); and every edge function, whatever its setting,
 * that compares a request credential with ===, !==, == or != on the way to its 401 or 403
 * (supabase-secret-compare). A function whose entry file is not in the tree is not judged.
 */
async function checkVerifyJwt(
  root: string,
  input: CheckInput,
  settings: CheckSettings
): Promise<CheckFinding[]> {
  const configPath = `${root}/config.toml`;
  const text = await input.read(configPath);
  let sections: z.infer<typeof functionsConfigSchema>['functions'] = {};
  if (text !== undefined) {
    try {
      const parsed = functionsConfigSchema.safeParse(parseToml(text));
      if (parsed.success) sections = parsed.data.functions ?? {};
    } catch {
      sections = {};
    }
  }
  const known = new Set(input.paths);
  const findings: CheckFinding[] = [];
  const lines = text?.split('\n') ?? [];
  const names = new Set(Object.keys(sections ?? {}));
  const folder = new RegExp(
    `^${root.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/functions/([^/_.][^/]*)/index\\.ts$`
  );
  for (const file of input.paths) {
    const match = folder.exec(file);
    if (match?.[1] !== undefined) names.add(match[1]);
  }
  for (const name of [...names].sort()) {
    const section = sections?.[name] ?? {};
    const entry =
      section.entrypoint === undefined
        ? `${root}/functions/${name}/index.ts`
        : joinPath(`${root}/config.toml`, section.entrypoint);
    if (entry === undefined || !known.has(entry)) continue;
    const modules = await edgeModules(entry, input.read, known);
    if (modules === undefined) continue;
    const caller = callerCheck(modules);
    if (caller.weakCompare !== null) {
      findings.push({
        check: 'supabase-secret-compare',
        title: `Edge function ${name} compares a request credential with ==, !=, === or !==`,
        path: caller.weakCompare.file,
        line: caller.weakCompare.line,
        anchor: `${root}:function:${name}:compare`,
        evidence: { function: name, entry },
      });
    }
    if (section.verify_jwt !== false || settings.publicFunctions.includes(name)) continue;
    if (caller.checks) continue;
    const header = lines.findIndex((line) => {
      const trimmed = line.trim();
      return trimmed === `[functions.${name}]` || trimmed === `[functions."${name}"]`;
    });
    findings.push({
      check: 'supabase-verify-jwt-off',
      title: `Edge function ${name} has verify_jwt = false and no authentication call`,
      path: configPath,
      line: header < 0 ? 1 : header + 1,
      anchor: `${root}:function:${name}`,
      evidence: { function: name, entry },
    });
  }
  return findings;
}

// Named so that the name itself does not match: the first live scan of this repository reported
// the constant when it was called VITE_ plus SECRET.
const SECRET_LIKE_VITE_NAME =
  /\bVITE_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD)[A-Z0-9_]*\b/g;
const SOURCE_FILE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|html)$/;
const ENV_EXAMPLE = /(?:^|\/)(?:[^/]*\.)?env(?:\.[^/]+)?\.(?:example|sample|template|dist)$/;
const WORKFLOW = /^\.github\/workflows\/[^/]+\.ya?ml$/;

/**
 * `VITE_` variables whose name says secret, service role, private or password, in env example
 * files, workflow files and source files: one finding per file and name, at its first line.
 */
async function checkViteSecrets(input: CheckInput): Promise<CheckFinding[]> {
  const findings: CheckFinding[] = [];
  for (const file of input.paths) {
    if (isTestOrFixturePath(file) || isStaticAnalysisRulePath(file)) continue;
    if (!SOURCE_FILE.test(file) && !ENV_EXAMPLE.test(file) && !WORKFLOW.test(file)) continue;
    const text = await input.read(file);
    if (text === undefined || !text.includes('VITE_')) continue;
    if (isStaticAnalysisRuleContent(file, text)) continue;
    const seen = new Set<string>();
    text.split('\n').forEach((lineText, index) => {
      for (const match of lineText.matchAll(SECRET_LIKE_VITE_NAME)) {
        const name = match[0];
        if (seen.has(name)) continue;
        seen.add(name);
        findings.push({
          check: 'vite-secret-name',
          title: `${name} is a VITE_ variable named like a secret`,
          path: file,
          line: index + 1,
          anchor: `${file}#${name}`,
          evidence: { variable: name },
        });
      }
    });
  }
  return findings;
}

/** Runs every check over the tree. */
export async function runChecks(input: CheckInput): Promise<CheckFinding[]> {
  const settings = input.settings ?? DEFAULT_CHECK_SETTINGS;
  const findings: CheckFinding[] = [];
  for (const root of supabaseRoots(input.paths)) {
    findings.push(...(await checkMigrations(root, input, settings)));
    findings.push(...(await checkVerifyJwt(root, input, settings)));
    const ai = await aiPosture(root, input);
    findings.push(...ai.findings);
    input.ai?.push(ai.inventory);
  }
  const mcp = await checkMcpAndCli(input);
  findings.push(...mcp.findings);
  input.mcpTools?.push(...mcp.tools);
  findings.push(...(await checkViteSecrets(input)));
  findings.push(...(await checkWorkflows(input)));
  findings.push(...(await checkFiles(input)));
  return findings;
}
