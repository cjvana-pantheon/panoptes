// AI posture (phase 6E, Part 3), from the code of a Supabase project's edge functions:
//
// - An inventory: each edge function that calls a model provider (from the provider's host in the
//   request it builds, in the function's own files or a _shared module they import), each provider
//   key by the name of the secret that holds it (never a value), each tool a model or an agent can
//   reach (whether it reads or writes, and what it needs), and each switch that turns an AI surface
//   off. A switch's live value is not exposed by the security monitor views (app_config_changes
//   names a setting, never its value), so each says so.
// - Rules, each finding medium at most, naming a file, a line and a reason:
//   ai-model-no-caller-check  a model call in a function that does not check its caller
//   ai-model-no-user-limit    a model call with no per-user limit (spend reservation, quota, rate
//                             limit) anywhere in the function's modules
//   ai-write-tool-unscoped    a write tool reachable with no approval step or no scope: a model
//                             tool that writes and never queues an approval, a catalog workflow
//                             that writes with no domain to scope it, or a key check that lets a
//                             key with an empty scope list run write operations
//   ai-outside-text-with-tools a model given tool results (outside text) while it holds a write
//                             tool, with no boundary stated in the function's code
//   ai-key-unused             a provider key read by a function that never calls that provider
//   ai-no-kill-switch         model calls in functions that read no switch of an AI surface
//                             (get_app_config_bool on an agent, ai, copilot or model key): one finding
//                             per project, naming every such function
//
// Everything named here was written in the repository; the scan stores it as outside text.

import { parse as parseToml } from 'smol-toml';
import { z } from 'zod';
import { cutText } from '../../close.js';
import { isStaticAnalysisRulePath, isTestOrFixturePath } from '../classification.js';
import { type Module, callerCheck, joinPath } from './caller.js';
import type { CheckFinding, CheckInput } from './platform.js';
import type { McpToolInventory } from './mcp.js';

export const AI_CHECK_IDS = [
  'ai-model-no-caller-check',
  'ai-model-no-user-limit',
  'ai-write-tool-unscoped',
  'ai-outside-text-with-tools',
  'ai-key-unused',
  'ai-no-kill-switch',
] as const;

/** Matches scheme-qualified URL tokens inside scanned edge-function source code. */
const URL_IN_SOURCE = /\b(?:https?|wss?):\/\/[^\s'"`\\<>)\]},;$]+/gi;

interface ProviderSpec {
  readonly id: string;
  readonly hosts: readonly string[];
  readonly pathPrefix?: string;
  readonly keys: RegExp;
}

/**
 * The model providers, by the address their requests go to (the host after a scheme, as in a URL:
 * a bare host name in an allow list is not an address a request is sent to) and the prefix of
 * their keys' names.
 */
const PROVIDERS: readonly ProviderSpec[] = [
  { id: 'anthropic', hosts: ['api.anthropic.com'], keys: /^ANTHROPIC_/ },
  {
    id: 'gemini',
    hosts: ['generativelanguage.googleapis.com'],
    keys: /^(?:GEMINI|GOOGLE_AI|GOOGLE_GENAI)_/,
  },
  { id: 'openai', hosts: ['api.openai.com'], keys: /^OPENAI_/ },
  { id: 'typesafe', hosts: ['api.typesafe.ai'], keys: /^(?:TYPESAFE|JEV)_/ },
  {
    id: 'assemblyai',
    hosts: ['streaming.assemblyai.com', 'api.assemblyai.com'],
    keys: /^ASSEMBLYAI_/,
  },
  { id: 'deepgram', hosts: ['api.deepgram.com'], keys: /^DEEPGRAM_/ },
  { id: 'openrouter', hosts: ['openrouter.ai'], pathPrefix: '/api', keys: /^OPENROUTER_/ },
];
/**
 * Code that sends a request: a call of fetch or of a function named for it (fetchFn,
 * providerFetch, fetcher, when injected as dependencies; `(input.fetchFn ?? fetch)(` too), or a
 * WebSocket, Request or EventSource made. A declaration (`function createBudgetedGeminiFetch(`)
 * is not a call.
 */
const SENDS =
  /(?<!function\s{1,4})\b[\w$]*[Ff]etch[\w$]*\s*\)?\s*\(|\bnew\s+(?:WebSocket|Request|EventSource)\s*\(/;

/** A line that reads the environment. */
const ENV_READ = /\b(?:env\.get|getEnv|env|get)\(/;
/** A key's name as a whole string literal on such a line. */
const KEY_LITERAL = /['"]([A-Z][A-Z0-9_]*_(?:API_KEY|KEY|TOKEN))['"]/g;
/**
 * A per-user limit used, not only imported or declared: a database function asked for by name (a
 * spend reservation, a quota, a stream grant, a rate limit), or a limiting helper called.
 */
const USER_LIMIT =
  /['"](?:reserve|consume)_[a-z_]+['"]|(?<!function\s{1,4})\b(?:reserveAiSpend|createBudgetedGeminiFetch|[a-z]*RateLimit[A-Za-z]*|rate_?limit[A-Za-z_]*)\s*\(/;
/** A switch read: get_app_config_bool with its key named within the call. */
const SWITCH_READ = /get_app_config_bool['"][\s\S]{0,120}?p_key:\s*['"]([a-z0-9_]+)['"]/g;
/** A switch name that belongs to an AI surface (agent, AI, copilot, model): only these turn one off. */
const AI_SWITCH = /(?:^|_)(?:agent|ai|copilot|llm|model|assistant)(?:_|$)/;
/** A tool given to a model: its name, followed within its object by an input schema. */
const TOOL_DEFINITION =
  /\bname:\s*'([a-z][a-z0-9_]{1,63})',[\s\S]{0,700}?\b(?:input_schema|inputSchema|parameters)\b/g;
/** A tool whose name says it changes something: a verb of change as any word of the name. */
const WRITE_TOOL =
  /(?:^|_)(?:propose|create|update|delete|remove|set|add|send|write|cancel|move|rename|apply|approve|archive|publish|build|ensure|import|upsert|save)(?:_|$)/;
/** An approval step: the change is queued for a person instead of applied. */
const APPROVAL =
  /pending_user_approval|queuedForUserApproval|requires_?approval|awaiting_?approval/i;
/** Outside text handed to a model: a tool result, a web search or a fetched page. */
const OUTSIDE_TEXT = /\btool_result\b|\bweb_search\b|\bweb_fetch\b|\bfunctionResponse\b/;
/** A boundary the code states for that text. */
const BOUNDARY =
  /\buntrusted\b|not (?:as )?instructions|never follow (?:any )?instructions|treat [^.]{0,60}\bas data\b/i;
const LIVE_NOT_EXPOSED = 'not exposed by the security monitor views';

export interface AiFunction {
  name: string;
  providers: string[];
  /** Where the first request to a provider is built. */
  path: string;
  line: number;
}

export interface AiKey {
  name: string;
  provider: string;
  function: string;
  path: string;
  line: number;
}

export interface AiTool {
  name: string;
  /** The function whose model holds it, or `agent gateway`. */
  surface: string;
  access: 'read' | 'write';
  /** What a caller needs to reach it, in words. */
  needs: string;
  path: string;
  line: number;
}

export interface AiSwitch {
  name: string;
  functions: string[];
  path: string;
  line: number;
  live: string;
}

export interface AiInventory {
  root: string;
  functions: AiFunction[];
  keys: AiKey[];
  tools: AiTool[];
  switches: AiSwitch[];
  /** What could not be read, in words (a catalog shape not understood). */
  gaps: string[];
}

const configSchema = z.object({
  functions: z
    .record(
      z.string(),
      z.object({ verify_jwt: z.boolean().optional(), entrypoint: z.string().optional() }).loose()
    )
    .optional(),
});

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let at = 0; at < index; at += 1) if (text.charCodeAt(at) === 10) line += 1;
  return line;
}

function isIgnoredAiSourcePath(filePath: string): boolean {
  return isTestOrFixturePath(filePath) || isStaticAnalysisRulePath(filePath);
}
const SOURCE = /\.(?:ts|tsx|js|mjs)$/;
/** An import or re-export statement from a relative path; `type` marks one that brings no code. */
const RELATIVE_IMPORT =
  /\b(import|export)\s+(type\s+)?[^;'"]{0,500}?\bfrom\s+['"](\.{1,2}\/[^'"]{1,500})['"]/g;

/** The files a module imports or re-exports at run time (an `import type` brings no code). */
function runtimeImports(module: Module): string[] {
  const found: string[] = [];
  for (const match of module.text.matchAll(RELATIVE_IMPORT)) {
    if (match[2] !== undefined) continue;
    const imported = joinPath(module.file, match[3] ?? '');
    if (imported !== undefined) found.push(imported);
  }
  return found;
}

/** Every function's own source modules (entry first), then the _shared modules they import. */
async function functionModules(
  root: string,
  name: string,
  entry: string,
  input: CheckInput,
  known: ReadonlySet<string>
): Promise<Module[]> {
  const folder = `${root}/functions/${name}/`;
  const own = input.paths
    .filter((file) => file.startsWith(folder) && SOURCE.test(file) && !isIgnoredAiSourcePath(file))
    .sort((a, b) => (a === entry ? -1 : b === entry ? 1 : a < b ? -1 : a > b ? 1 : 0));
  const modules: Module[] = [];
  for (const file of own) {
    const text = await input.read(file);
    if (text !== undefined) modules.push({ file, text });
  }
  // The _shared modules they import, and those these import, up to SHARED_DEPTH levels: a model
  // call often sits two modules down (digest-dispatch reaches Gemini through
  // _shared/digest-ai.ts and what it imports).
  const shared = `${root}/functions/_shared/`;
  const seen = new Set(modules.map((module) => module.file));
  let frontier = [...modules];
  for (let depth = 0; depth < SHARED_DEPTH && frontier.length > 0; depth += 1) {
    const next: Module[] = [];
    for (const module of frontier) {
      for (const imported of runtimeImports(module)) {
        if (!imported.startsWith(shared) || seen.has(imported)) continue;
        if (!known.has(imported) || isIgnoredAiSourcePath(imported)) continue;
        seen.add(imported);
        const text = await input.read(imported);
        if (text !== undefined) next.push({ file: imported, text });
      }
    }
    modules.push(...next);
    frontier = next;
  }
  return modules;
}

/** How many levels of _shared imports a function's modules include. */
const SHARED_DEPTH = 3;

/** The functions of `root` with their config sections, by name. */
async function functionsOf(
  root: string,
  input: CheckInput
): Promise<{ name: string; entry: string; verifyJwt: boolean }[]> {
  let sections: z.infer<typeof configSchema>['functions'] = {};
  const text = await input.read(`${root}/config.toml`);
  if (text !== undefined) {
    try {
      const parsed = configSchema.safeParse(parseToml(text));
      if (parsed.success) sections = parsed.data.functions ?? {};
    } catch {
      sections = {};
    }
  }
  const names = new Set(Object.keys(sections ?? {}));
  const prefix = `${root}/functions/`;
  for (const file of input.paths) {
    if (!file.startsWith(prefix) || !file.endsWith('/index.ts')) continue;
    const name = file.slice(prefix.length, -'/index.ts'.length);
    if (!name.includes('/') && !name.startsWith('_') && !name.startsWith('.')) names.add(name);
  }
  const known = new Set(input.paths);
  const found: { name: string; entry: string; verifyJwt: boolean }[] = [];
  for (const name of [...names].sort()) {
    const section = sections?.[name] ?? {};
    const entry =
      section.entrypoint === undefined
        ? `${prefix}${name}/index.ts`
        : joinPath(`${root}/config.toml`, section.entrypoint);
    if (entry === undefined || !known.has(entry)) continue;
    found.push({ name, entry, verifyJwt: section.verify_jwt !== false });
  }
  return found;
}

function firstMatch(
  modules: readonly Module[],
  pattern: RegExp
): { path: string; line: number } | undefined {
  for (const module of modules) {
    const match = pattern.exec(module.text);
    if (match !== null) return { path: module.file, line: lineOf(module.text, match.index) };
  }
  return undefined;
}

function firstProviderMatch(
  modules: readonly Module[],
  provider: ProviderSpec
): { path: string; line: number } | undefined {
  for (const module of modules) {
    for (const match of module.text.matchAll(URL_IN_SOURCE)) {
      let parsed: URL;
      try {
        parsed = new URL(match[0]);
      } catch {
        continue;
      }
      const host = parsed.hostname.toLowerCase();
      if (!provider.hosts.includes(host)) continue;
      if (
        provider.pathPrefix !== undefined &&
        parsed.pathname !== provider.pathPrefix &&
        !parsed.pathname.startsWith(`${provider.pathPrefix}/`)
      ) {
        continue;
      }
      return { path: module.file, line: lineOf(module.text, match.index ?? 0) };
    }
  }
  return undefined;
}

/** The agent gateway's workflow catalog: each entry's fields, or a gap when its shape is unknown. */
function readWorkflows(
  file: string,
  text: string
): { entries: Record<string, string>[]; lines: number[]; gap: string | null } {
  const declared = [...text.matchAll(/\bworkflow:\s*'/g)].length;
  const entries: Record<string, string>[] = [];
  const lines: number[] = [];
  const opener = /\n {2}\{\n([\s\S]*?)\n {2}\},?/g;
  for (const match of text.matchAll(opener)) {
    const fields: Record<string, string> = {};
    for (const field of (match[1] ?? '').matchAll(/^ {4}([a-zA-Z]+):\s*([^\n]+?),?$/gm)) {
      fields[field[1] ?? ''] = (field[2] ?? '').replace(/^'|'$/g, '');
    }
    if (fields.workflow === undefined) continue;
    entries.push(fields);
    lines.push(lineOf(text, (match.index ?? 0) + 1) + 1);
  }
  const gap =
    entries.length === declared
      ? null
      : `${file}: ${String(declared)} workflow entries, ${String(entries.length)} read`;
  return { entries, lines, gap };
}

/**
 * The AI posture of the Supabase project at `root`: its inventory and the findings of the rules
 * above.
 */
export async function aiPosture(
  root: string,
  input: CheckInput
): Promise<{ inventory: AiInventory; findings: CheckFinding[] }> {
  const known = new Set(input.paths);
  const inventory: AiInventory = {
    root,
    functions: [],
    keys: [],
    tools: [],
    switches: [],
    gaps: [],
  };
  const findings: CheckFinding[] = [];
  const switches = new Map<string, AiSwitch>();
  /** The model-calling functions that read no switch of an AI surface, at their first call. */
  const switchless: { name: string; path: string; line: number }[] = [];

  for (const fn of await functionsOf(root, input)) {
    const modules = await functionModules(root, fn.name, fn.entry, input, known);
    if (modules.length === 0) continue;
    // Providers called, at the first address of each that a request is sent to: in a module that
    // sends a request itself, or in one a sending module of the function imports at run time (a
    // catalog of base addresses an engine fetches). A module that only names a provider, with no
    // sender in the function importing it, is not a call.
    const senders = modules.filter((module) => SENDS.test(module.text));
    const sentTo = new Set(senders.map((module) => module.file));
    for (const sender of senders) for (const file of runtimeImports(sender)) sentTo.add(file);
    const reached = modules.filter((module) => sentTo.has(module.file));
    const calls: { provider: string; path: string; line: number }[] = [];
    for (const provider of PROVIDERS) {
      const at = firstProviderMatch(reached, provider);
      if (at !== undefined) calls.push({ provider: provider.id, ...at });
    }
    const called = new Set(calls.map((call) => call.provider));
    // Provider keys read, one per name.
    const keys = new Map<string, AiKey>();
    for (const module of modules) {
      module.text.split('\n').forEach((text, index) => {
        if (!ENV_READ.test(text)) return;
        for (const match of text.matchAll(KEY_LITERAL)) {
          const name = match[1] ?? '';
          const provider = PROVIDERS.find((one) => one.keys.test(name));
          if (provider === undefined || keys.has(name)) continue;
          keys.set(name, {
            name,
            provider: provider.id,
            function: fn.name,
            path: module.file,
            line: index + 1,
          });
        }
      });
    }
    inventory.keys.push(...keys.values());
    for (const key of keys.values()) {
      if (called.has(key.provider)) continue;
      findings.push({
        check: 'ai-key-unused',
        title: `Edge function ${fn.name} reads ${key.name} and never calls ${key.provider}`,
        path: key.path,
        line: key.line,
        anchor: `${root}:ai:${fn.name}:key:${key.name}`,
        evidence: { function: fn.name, key: key.name, provider: key.provider },
      });
    }
    // Switches of an AI surface read, by name (a plan or billing switch turns no model off).
    const readSwitches: string[] = [];
    for (const module of modules) {
      for (const match of module.text.matchAll(SWITCH_READ)) {
        const name = match[1] ?? '';
        if (!AI_SWITCH.test(name)) continue;
        readSwitches.push(name);
        const known = switches.get(name);
        if (known === undefined) {
          switches.set(name, {
            name,
            functions: [fn.name],
            path: module.file,
            line: lineOf(module.text, match.index),
            live: LIVE_NOT_EXPOSED,
          });
        } else if (!known.functions.includes(fn.name)) known.functions.push(fn.name);
      }
    }
    // Tools the function's model holds: only a function that calls a model holds any (an MCP
    // surface for outside agents defines tools too, and its catalog is read below).
    const approval = modules.some((module) => APPROVAL.test(module.text));
    const tools: AiTool[] = [];
    for (const module of calls.length === 0 ? [] : modules) {
      if (module.file.includes('/_shared/')) continue;
      for (const match of module.text.matchAll(TOOL_DEFINITION)) {
        const name = match[1] ?? '';
        if (tools.some((tool) => tool.name === name)) continue;
        const write = WRITE_TOOL.test(name);
        tools.push({
          name,
          surface: fn.name,
          access: write ? 'write' : 'read',
          needs: !write
            ? `a caller ${fn.name} accepts`
            : approval
              ? 'the user approving each change'
              : 'nothing beyond the call: no approval step',
          path: module.file,
          line: lineOf(module.text, match.index),
        });
        if (write && !approval) {
          findings.push({
            check: 'ai-write-tool-unscoped',
            title: `The model of ${fn.name} holds the write tool ${name} with no approval step`,
            path: module.file,
            line: lineOf(module.text, match.index),
            anchor: `${root}:ai:${fn.name}:tool:${name}`,
            evidence: { function: fn.name, tool: name },
          });
        }
      }
    }
    inventory.tools.push(...tools);
    if (calls.length === 0) continue;

    const first = calls.reduce((a, b) => (a.path === b.path ? (a.line <= b.line ? a : b) : a));
    const providers = [...called].sort().join(', ');
    inventory.functions.push({
      name: fn.name,
      providers: [...called].sort(),
      path: first.path,
      line: first.line,
    });
    const at = { path: first.path, line: first.line };
    const evidence = { function: fn.name, providers };
    const caller = callerCheck(modules, { gatewayVerifiesJwt: fn.verifyJwt });
    if (!caller.checks) {
      findings.push({
        check: 'ai-model-no-caller-check',
        title: `Edge function ${fn.name} calls ${providers} and does not check its caller`,
        ...at,
        anchor: `${root}:ai:${fn.name}:caller`,
        evidence,
      });
    }
    if (!modules.some((module) => USER_LIMIT.test(module.text))) {
      findings.push({
        check: 'ai-model-no-user-limit',
        title: `Edge function ${fn.name} calls ${providers} with no per-user limit`,
        ...at,
        anchor: `${root}:ai:${fn.name}:limit`,
        evidence,
      });
    }
    if (readSwitches.length === 0) switchless.push({ name: fn.name, ...at });
    const outside = firstMatch(modules, OUTSIDE_TEXT);
    const holdsWrite = tools.some((tool) => tool.access === 'write');
    if (
      outside !== undefined &&
      holdsWrite &&
      !modules.some((module) => BOUNDARY.test(module.text))
    ) {
      findings.push({
        check: 'ai-outside-text-with-tools',
        title: `The model of ${fn.name} reads tool results while it holds write tools, with no stated boundary`,
        ...outside,
        anchor: `${root}:ai:${fn.name}:boundary`,
        evidence: {
          ...evidence,
          write_tools: tools.filter((tool) => tool.access === 'write').length,
        },
      });
    }
  }

  // The agent gateway: its workflow catalog and its legacy operations.
  const agent = `${root}/functions/_shared/agent/`;
  const catalogFile = `${agent}catalog-workflows.ts`;
  const catalog = known.has(catalogFile) ? await input.read(catalogFile) : undefined;
  if (catalog !== undefined) {
    const { entries, lines, gap } = readWorkflows(catalogFile, catalog);
    if (gap !== null) inventory.gaps.push(gap);
    entries.forEach((entry, index) => {
      const name = entry.workflow ?? '';
      const write = entry.readOnly !== 'true';
      const scope =
        entry.platform !== undefined && entry.platform !== 'null' ? entry.platform : entry.domain;
      const access = write ? 'write' : 'read';
      const needs =
        entry.interactiveOnly === 'true'
          ? 'a signed-in session only: refused to every agent key'
          : scope === undefined
            ? 'an agent key with any scope'
            : `an agent key with ${access}, ${scope}:${access} or ${scope}:*`;
      inventory.tools.push({
        name,
        surface: 'agent gateway',
        access,
        needs,
        path: catalogFile,
        line: lines[index] ?? 1,
      });
      if (write && scope === undefined && entry.interactiveOnly !== 'true') {
        findings.push({
          check: 'ai-write-tool-unscoped',
          title: `Agent workflow ${name} writes and names no domain to scope it`,
          path: catalogFile,
          line: lines[index] ?? 1,
          anchor: `${root}:ai:agent:workflow:${name}`,
          evidence: { workflow: name },
        });
      }
    });
  }
  const policy = await input.read(`${agent}scope-policy.ts`);
  const legacy =
    policy === undefined ? null : /LEGACY_OP_DOMAIN[^=]*=\s*\{([\s\S]*?)\n\};/.exec(policy);
  const legacyOps = [...(legacy?.[1] ?? '').matchAll(/^\s*([a-z_]+):\s*'/gm)].map(
    (m) => m[1] ?? ''
  );
  if (legacyOps.length > 0) {
    const executorFile = `${agent}executor.ts`;
    const executor = await input.read(executorFile);
    const empty = executor === undefined ? null : /scopes\.length\s*===\s*0\s*\|\|/.exec(executor);
    for (const op of legacyOps) {
      const existing = inventory.tools.find(
        (tool) => tool.surface === 'agent gateway' && tool.name === op
      );
      const needs = `an agent key with the ${op} scope${empty === null ? '' : ', or a legacy key with none'}`;
      if (existing !== undefined) {
        existing.access = 'write';
        existing.needs = needs;
      } else {
        inventory.tools.push({
          name: op,
          surface: 'agent gateway',
          access: 'write',
          needs,
          path: `${agent}scope-policy.ts`,
          line: lineOf(policy ?? '', (policy ?? '').indexOf(`${op}:`)),
        });
      }
    }
    if (executor !== undefined && empty !== null) {
      findings.push({
        check: 'ai-write-tool-unscoped',
        title: 'An agent key with an empty scope list may run every legacy write operation',
        path: executorFile,
        line: lineOf(executor, empty.index),
        anchor: `${root}:ai:agent:legacy-empty-scopes`,
        evidence: { operations: legacyOps.join(', ') },
      });
    }
  }

  inventory.switches = [...switches.values()];
  // One finding for the project, at the first such function's call, naming every one: the rule is
  // about the surface having a way off, and one per function would bury the other rules.
  const firstSwitchless = switchless[0];
  if (firstSwitchless !== undefined) {
    const total = inventory.functions.length;
    findings.push({
      check: 'ai-no-kill-switch',
      title:
        switchless.length === 1
          ? `Edge function ${firstSwitchless.name} calls a model and reads no switch that turns it off`
          : `${String(switchless.length)} of ${String(total)} edge functions that call a model read no switch that turns them off`,
      path: firstSwitchless.path,
      line: firstSwitchless.line,
      anchor: `${root}:ai:switch`,
      evidence: {
        functions: switchless.map((one) => one.name).join(', '),
        without_switch: switchless.length,
        calling_a_model: total,
      },
    });
  }
  inventory.functions.sort((a, b) => (a.name < b.name ? -1 : 1));
  findings.splice(0, findings.length, ...oneFindingPerCause(root, findings));
  inventory.keys.sort((a, b) =>
    a.name === b.name ? (a.function < b.function ? -1 : 1) : a.name < b.name ? -1 : 1
  );
  inventory.tools.sort((a, b) =>
    a.surface === b.surface ? (a.name < b.name ? -1 : 1) : a.surface < b.surface ? -1 : 1
  );
  inventory.switches.sort((a, b) => (a.name < b.name ? -1 : 1));
  return { inventory, findings };
}

/** The rules filed per function, which one shared line can be the reason for. */
const PER_FUNCTION = new Set<string>([
  'ai-model-no-caller-check',
  'ai-model-no-user-limit',
  'ai-outside-text-with-tools',
  'ai-key-unused',
]);

/**
 * One cause, one finding: per-function findings of one rule at one shared line (a catalog every
 * function imports, a shared helper) become one finding on that line naming every function. A
 * finding no other function shares keeps its per-function anchor.
 */
function oneFindingPerCause(root: string, findings: readonly CheckFinding[]): CheckFinding[] {
  const groups = new Map<string, CheckFinding[]>();
  const out: (CheckFinding | string)[] = [];
  for (const finding of findings) {
    if (!PER_FUNCTION.has(finding.check)) {
      out.push(finding);
      continue;
    }
    const key = `${finding.check} ${finding.path}:${String(finding.line)} ${String(finding.evidence.key ?? '')}`;
    const group = groups.get(key);
    if (group === undefined) {
      groups.set(key, [finding]);
      out.push(key);
    } else group.push(finding);
  }
  return out.map((item) => {
    if (typeof item !== 'string') return item;
    const group = groups.get(item) ?? [];
    const first = group[0];
    if (first === undefined) throw new Error('an empty finding group');
    if (group.length === 1) return first;
    const names = group.map((one) => String(one.evidence.function)).sort();
    const providers = [
      ...new Set(
        group.flatMap((one) =>
          String(one.evidence.providers ?? one.evidence.provider ?? '').split(', ')
        )
      ),
    ]
      .filter((one) => one.length > 0)
      .sort()
      .join(', ');
    const n = String(group.length);
    const key = typeof first.evidence.key === 'string' ? first.evidence.key : '';
    const title =
      first.check === 'ai-model-no-user-limit'
        ? `${n} edge functions call ${providers} with no per-user limit, through one shared line`
        : first.check === 'ai-model-no-caller-check'
          ? `${n} edge functions call ${providers} and do not check their caller, through one shared line`
          : first.check === 'ai-key-unused'
            ? `${n} edge functions read ${key} and never call ${providers}, at one shared line`
            : `The models of ${n} edge functions read tool results while they hold write tools, with no stated boundary, at one shared line`;
    const evidence: Record<string, string | number | boolean> = {
      functions: names.join(', '),
      ...(first.check === 'ai-key-unused' ? { key, provider: providers } : { providers }),
    };
    return {
      check: first.check,
      title,
      path: first.path,
      line: first.line,
      anchor: `${root}:ai:${first.check}:${first.path}:${String(first.line)}${key === '' ? '' : `:${key}`}`,
      evidence,
    };
  });
}

/** Text the repository wrote, as stored: outside text, cut to `max`. */
function outside(text: string, max = 1_000): { untrusted: true; text: string } {
  return { untrusted: true, text: cutText(text, max) };
}

/**
 * A branch's AI state as repos.ai_state keeps it (posture.ai reads it): the commit, when, whether
 * the whole tree was read, and each project's inventory with every repository-written string
 * stored as outside text. Provider ids, access and the live-value note are the platform's own.
 */
export function aiStateOf(
  inventories: readonly AiInventory[],
  commit: string,
  at: Date,
  complete: boolean,
  mcpTools: readonly McpToolInventory[] = []
): Record<string, unknown> {
  return {
    commit: cutText(commit, 100),
    scanned_at: at.toISOString(),
    complete,
    projects: inventories.map((one) => ({
      root: outside(one.root),
      functions: one.functions.map((fn) => ({
        name: outside(fn.name),
        providers: fn.providers,
        path: outside(fn.path),
        line: fn.line,
      })),
      keys: one.keys.map((key) => ({
        name: outside(key.name),
        provider: key.provider,
        function: outside(key.function),
        path: outside(key.path),
        line: key.line,
      })),
      tools: one.tools.map((tool) => ({
        name: outside(tool.name),
        surface: outside(tool.surface),
        access: tool.access,
        needs: outside(tool.needs),
        path: outside(tool.path),
        line: tool.line,
      })),
      switches: one.switches.map((one) => ({
        name: outside(one.name),
        functions: one.functions.map((name) => outside(name)),
        path: outside(one.path),
        line: one.line,
        live: one.live,
      })),
      gaps: one.gaps.map((gap) => outside(gap)),
    })),
    mcp_tools: mcpTools.map((tool) => ({
      name: outside(tool.name, 200),
      ...(tool.server === undefined ? {} : { server: outside(tool.server, 200) }),
      access: tool.access,
      path: outside(tool.path, 1_000),
      line: tool.line,
      has_additional_properties_false: tool.hasAdditionalPropertiesFalse,
      has_confirmation_guard: tool.hasConfirmationGuard,
    })),
  };
}
