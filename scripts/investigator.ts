// Run from a trusted checkout on the operator's workstation. Only this process holds the
// service credential. Supports OpenRouter, Anthropic, OpenAI, Google Gemini, local Ollama,
// local llama.cpp (llama-server), LiteLLM AI gateways, and optional ChatGPT Codex CLI. Codex uses
// its own sign-in and an empty working directory; API, local, and gateway model providers run
// through @panoptes/models with the same redacted evidence snapshot, bounded schema validation,
// zero tool execution, and 24-hour draft limits.
import { canStart, launchPairedCodex, localQuota } from './codex-client.js';
import { KeyHelperError, readKeyFromHelper } from './key-helper.js';
import { devicePath, limitsSchema, pairComputer, type PairingOrigins } from './pair-computer.js';
import { constants } from 'node:fs';
import { mkdtemp, open, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path, { isAbsolute } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { isCommand } from './entrypoint.mjs';
import {
  DEFAULT_MODEL_PROFILES,
  INVESTIGATION_MAX_OUTPUT_TOKENS,
  MODEL_PROVIDERS,
  assignmentSchema,
  briefSchema,
  caseModelMessages,
  casePrompt as promptFor,
  casePrivacyFlags,
  caseToolRestrictions,
  CaseTranscript,
  DraftReplyError,
  modelIdSchema,
  normalizeGatewayModelId,
  parseCaseBrief,
  type Brief,
  type CaseEvidence,
  type ModelProfileSettings,
  type ModelProviderName,
  type ModelRefusal,
  type ModelRequest,
} from '@panoptes/core';
import {
  MODEL_PROVIDER_METADATA,
  PROVIDER_KEY_FILE_ENV,
  createModelProvider,
  isValidGatewayBearer,
  isValidProviderKey,
  liteLlmEndpointPolicyFromEnv,
  readProviderKeyFile,
  validateLiteLlmEndpointUrl,
  validateLlamaCppEndpointUrl,
  validateOllamaEndpointUrl,
} from '@panoptes/models';
import { z } from 'zod';

export { promptFor };

export const INVESTIGATOR_PROVIDERS = [...MODEL_PROVIDERS, 'codex'] as const;
export type InvestigatorProvider = (typeof INVESTIGATOR_PROVIDERS)[number];
export const INVESTIGATOR_MODES = ['--once', '--watch', '--check', '--smoke', '--connect'] as const;
export type InvestigatorMode = (typeof INVESTIGATOR_MODES)[number];

export interface InvestigatorConfig {
  readonly mode: InvestigatorMode;
  readonly provider: InvestigatorProvider;
  readonly model?: string;
  readonly ollamaUrl?: string;
  readonly llamacppUrl?: string;
  readonly litellmUrl?: string;
  readonly apiKeyHelper?: string;
}

export class CliArgumentError extends Error {}

const LOCAL_API_KEY_ENV: Readonly<Record<ModelProviderName, string>> = Object.freeze({
  openrouter: 'OPENROUTER_API_KEY',
  anthropic: 'ANTHROPIC_API_KEY',
  openai: 'OPENAI_API_KEY',
  gemini: 'GEMINI_API_KEY',
  ollama: 'OLLAMA_API_KEY',
  llamacpp: 'LLAMACPP_API_KEY',
  litellm: 'LITELLM_API_KEY',
});

const PROVIDER_MODEL_PREFIXES: Readonly<Record<ModelProviderName, readonly string[]>> =
  Object.freeze({
    openrouter: [],
    anthropic: ['anthropic'],
    openai: ['openai'],
    gemini: ['google', 'gemini'],
    ollama: ['ollama'],
    llamacpp: ['llamacpp'],
    litellm: [],
  });

const PROVIDER_CANONICAL_PREFIX: Readonly<Record<ModelProviderName, string>> = Object.freeze({
  openrouter: '',
  anthropic: 'anthropic',
  openai: 'openai',
  gemini: 'google',
  ollama: 'ollama',
  llamacpp: 'llamacpp',
  litellm: 'litellm',
});

const sample: CaseEvidence = {
  severity: 'medium',
  alerts: 1,
  events: 4,
  truncated: false,
  signals: [
    { minute: 0, action: 'sign_in_failed', actor: 'user', outcome: 'failure', count: 3 },
    { minute: 1, action: 'sign_in', actor: 'user', outcome: 'success', count: 1 },
  ],
};

function isModelProvider(provider: InvestigatorProvider): provider is ModelProviderName {
  return provider !== 'codex';
}

export function resolveInvestigatorModel(provider: ModelProviderName, rawModel?: string): string {
  const trimmed = rawModel?.trim();
  if (!trimmed) {
    if (provider === 'litellm') {
      throw new CliArgumentError(
        'Name a model of your gateway with --model or PANOPTES_LITELLM_MODEL, such as --model review-standard.'
      );
    }
    return MODEL_PROVIDER_METADATA[provider].defaultModel;
  }
  const lower = trimmed.toLowerCase();
  if (provider === 'openrouter') {
    const parsed = modelIdSchema.safeParse(lower);
    if (!parsed.success) {
      throw new CliArgumentError(
        'Invalid model id. Use an exact vendor/model identifier such as anthropic/claude-sonnet-5.5.'
      );
    }
    return parsed.data;
  }
  if (provider === 'litellm') {
    const id = normalizeGatewayModelId(trimmed);
    if (id === null) {
      throw new CliArgumentError(
        'Invalid LiteLLM model id. Use a gateway alias or vendor/model id such as litellm/review-standard or vertex_ai/gemini-4-neon.'
      );
    }
    return id;
  }
  const candidate = lower.includes('/') ? lower : `${PROVIDER_CANONICAL_PREFIX[provider]}/${lower}`;
  const parsed = modelIdSchema.safeParse(candidate);
  const allowedPrefixes = PROVIDER_MODEL_PREFIXES[provider];
  if (!parsed.success || !allowedPrefixes.some((prefix) => parsed.data.startsWith(prefix + '/'))) {
    throw new CliArgumentError(
      `Invalid model id for ${provider}. Use a model id under ${allowedPrefixes.join(' or ')}.`
    );
  }
  return parsed.data;
}

function gatewayUrlAdvice(raw: string): string {
  const host = URL.parse(raw.trim())?.hostname;
  return [
    'This LiteLLM gateway URL is not allowed.',
    ...(host ? [`Set PANOPTES_LITELLM_ALLOWED_HOSTS=${host} and use https://.`] : []),
    'A gateway on a private network also needs PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK=true.',
  ].join(' ');
}

export function parseInvestigatorArgs(
  argv: readonly string[],
  env: Readonly<NodeJS.ProcessEnv> = {}
): InvestigatorConfig {
  const args = argv.filter((arg) => arg !== '--');
  let mode: InvestigatorMode | undefined;
  let providerFlag: string | undefined;
  let modelFlag: string | undefined;
  let ollamaUrlFlag: string | undefined;
  let llamacppUrlFlag: string | undefined;
  let litellmUrlFlag: string | undefined;
  let apiKeyHelperFlag: string | undefined;

  const takeValue = (flag: string, index: number, inline: string | undefined): [string, number] => {
    if (inline !== undefined) {
      if (inline.trim() === '') throw new CliArgumentError(`Missing value for ${flag}.`);
      return [inline, index];
    }
    const next = args[index + 1];
    if (next === undefined || next.trim() === '' || next.startsWith('--')) {
      throw new CliArgumentError(`Missing value for ${flag}.`);
    }
    return [next, index + 1];
  };

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) continue;
    if ((INVESTIGATOR_MODES as readonly string[]).includes(arg)) {
      if (mode !== undefined) {
        throw new CliArgumentError('Specify only one mode flag.');
      }
      mode = arg as InvestigatorMode;
      continue;
    }
    const eq = arg.indexOf('=');
    const flag = eq === -1 ? arg : arg.slice(0, eq);
    const inline = eq === -1 ? undefined : arg.slice(eq + 1);
    if (flag === '--provider') {
      if (providerFlag !== undefined) throw new CliArgumentError('Duplicate --provider flag.');
      [providerFlag, i] = takeValue(flag, i, inline);
      continue;
    }
    if (flag === '--model') {
      if (modelFlag !== undefined) throw new CliArgumentError('Duplicate --model flag.');
      [modelFlag, i] = takeValue(flag, i, inline);
      continue;
    }
    if (flag === '--ollama-url') {
      if (ollamaUrlFlag !== undefined) throw new CliArgumentError('Duplicate --ollama-url flag.');
      [ollamaUrlFlag, i] = takeValue(flag, i, inline);
      continue;
    }
    if (flag === '--llamacpp-url') {
      if (llamacppUrlFlag !== undefined)
        throw new CliArgumentError('Duplicate --llamacpp-url flag.');
      [llamacppUrlFlag, i] = takeValue(flag, i, inline);
      continue;
    }
    if (flag === '--litellm-url') {
      if (litellmUrlFlag !== undefined) throw new CliArgumentError('Duplicate --litellm-url flag.');
      [litellmUrlFlag, i] = takeValue(flag, i, inline);
      continue;
    }
    if (flag === '--api-key-helper') {
      if (apiKeyHelperFlag !== undefined)
        throw new CliArgumentError('Duplicate --api-key-helper flag.');
      [apiKeyHelperFlag, i] = takeValue(flag, i, inline);
      continue;
    }
    throw new CliArgumentError(
      'Choose --connect, --check, --smoke (synthetic), --once, or --watch (optional: --provider, --model, --ollama-url, --llamacpp-url, --litellm-url, --api-key-helper).'
    );
  }

  if (mode === undefined) {
    throw new CliArgumentError(
      'Choose --connect, --check, --smoke (synthetic), --once, or --watch (optional: --provider, --model, --ollama-url, --llamacpp-url, --litellm-url, --api-key-helper).'
    );
  }

  const rawProvider =
    providerFlag ??
    (env.PANOPTES_INVESTIGATOR_PROVIDER !== undefined &&
    env.PANOPTES_INVESTIGATOR_PROVIDER.trim() !== ''
      ? env.PANOPTES_INVESTIGATOR_PROVIDER
      : 'codex');
  const normalizedProvider = rawProvider.trim().toLowerCase();
  if (!(INVESTIGATOR_PROVIDERS as readonly string[]).includes(normalizedProvider)) {
    throw new CliArgumentError(
      'Unsupported provider. Choose openrouter, anthropic, openai, gemini, ollama, llamacpp, litellm, or codex.'
    );
  }
  const provider = normalizedProvider as InvestigatorProvider;

  if (ollamaUrlFlag !== undefined && provider !== 'ollama') {
    throw new CliArgumentError('--ollama-url is only supported with --provider ollama.');
  }
  if (llamacppUrlFlag !== undefined && provider !== 'llamacpp') {
    throw new CliArgumentError('--llamacpp-url is only supported with --provider llamacpp.');
  }
  if (litellmUrlFlag !== undefined && provider !== 'litellm') {
    throw new CliArgumentError('--litellm-url is only supported with --provider litellm.');
  }
  if (apiKeyHelperFlag !== undefined && provider !== 'litellm') {
    throw new CliArgumentError('--api-key-helper is only supported with --provider litellm.');
  }
  if (modelFlag !== undefined && provider === 'codex') {
    throw new CliArgumentError('--model is not supported with --provider codex.');
  }

  let model: string | undefined;
  if (isModelProvider(provider)) {
    const rawModel =
      modelFlag ??
      (env.PANOPTES_INVESTIGATOR_MODEL !== undefined &&
      env.PANOPTES_INVESTIGATOR_MODEL.trim() !== ''
        ? env.PANOPTES_INVESTIGATOR_MODEL
        : provider === 'litellm'
          ? env.PANOPTES_LITELLM_MODEL
          : undefined);
    model = resolveInvestigatorModel(provider, rawModel);
  }

  let ollamaUrl: string | undefined;
  if (provider === 'ollama') {
    const rawUrl =
      ollamaUrlFlag ??
      (env.PANOPTES_OLLAMA_BASE_URL !== undefined && env.PANOPTES_OLLAMA_BASE_URL.trim() !== ''
        ? env.PANOPTES_OLLAMA_BASE_URL
        : undefined);
    if (rawUrl !== undefined) {
      const validated = validateOllamaEndpointUrl(rawUrl, {
        allowPrivateHost: env.PANOPTES_OLLAMA_ALLOW_LAN === 'true',
        allowRemoteHttps: env.PANOPTES_OLLAMA_ALLOW_REMOTE_HTTPS === 'true',
      });
      if (validated === null) {
        throw new CliArgumentError(
          'Invalid Ollama endpoint URL. Use loopback http://127.0.0.1:11434 or an explicitly allowlisted Ollama endpoint.'
        );
      }
      ollamaUrl = validated;
    }
  }

  let llamacppUrl: string | undefined;
  if (provider === 'llamacpp') {
    const rawUrl =
      llamacppUrlFlag ??
      (env.PANOPTES_LLAMACPP_BASE_URL !== undefined && env.PANOPTES_LLAMACPP_BASE_URL.trim() !== ''
        ? env.PANOPTES_LLAMACPP_BASE_URL
        : undefined);
    if (rawUrl !== undefined) {
      const validated = validateLlamaCppEndpointUrl(rawUrl, {
        allowPrivateHost:
          env.PANOPTES_LLAMACPP_ALLOW_PRIVATE_NETWORK === 'true' ||
          env.PANOPTES_LLAMACPP_ALLOW_LAN === 'true',
        allowRemoteHttps: env.PANOPTES_LLAMACPP_ALLOW_REMOTE_HTTPS === 'true',
      });
      if (validated === null) {
        throw new CliArgumentError(
          'Invalid llama.cpp endpoint URL. Use loopback http://127.0.0.1:8080 or an explicitly allowlisted llama-server endpoint.'
        );
      }
      llamacppUrl = validated;
    }
  }

  let litellmUrl: string | undefined;
  let apiKeyHelper: string | undefined;
  if (provider === 'litellm') {
    const rawUrl =
      litellmUrlFlag ??
      (env.PANOPTES_LITELLM_BASE_URL !== undefined && env.PANOPTES_LITELLM_BASE_URL.trim() !== ''
        ? env.PANOPTES_LITELLM_BASE_URL
        : undefined);
    if (rawUrl !== undefined) {
      const validated = validateLiteLlmEndpointUrl(rawUrl, liteLlmEndpointPolicyFromEnv(env));
      if (validated === null) throw new CliArgumentError(gatewayUrlAdvice(rawUrl));
      litellmUrl = validated;
    }
    const rawHelper =
      apiKeyHelperFlag ??
      (env.PANOPTES_LITELLM_KEY_HELPER !== undefined &&
      env.PANOPTES_LITELLM_KEY_HELPER.trim() !== ''
        ? env.PANOPTES_LITELLM_KEY_HELPER
        : undefined);
    if (rawHelper !== undefined) {
      const trimmedHelper = rawHelper.trim();
      if (!isAbsolute(trimmedHelper) || trimmedHelper.includes('\0')) {
        throw new CliArgumentError('--api-key-helper must be an absolute executable file path.');
      }
      apiKeyHelper = trimmedHelper;
    }
  }

  return {
    mode,
    provider,
    ...(model !== undefined ? { model } : {}),
    ...(ollamaUrl !== undefined ? { ollamaUrl } : {}),
    ...(llamacppUrl !== undefined ? { llamacppUrl } : {}),
    ...(litellmUrl !== undefined ? { litellmUrl } : {}),
    ...(apiKeyHelper !== undefined ? { apiKeyHelper } : {}),
  };
}

/**
 * Resolves a provider credential for the local workstation runner without persisting or logging it.
 * Mounted/configured `PANOPTES_*_KEY_FILE` paths always take precedence; when unset, an optional
 * LiteLLM `--api-key-helper` program comes next, then standard local workstation environment
 * variables. A LiteLLM broker is asked by the adapter itself. Throws KeyHelperError when a helper
 * was named and gave no key.
 */
export async function resolveLocalProviderKey(
  provider: ModelProviderName,
  env: Readonly<NodeJS.ProcessEnv>,
  apiKeyHelper?: string,
  signal?: AbortSignal
): Promise<string | null> {
  const filePath = env[PROVIDER_KEY_FILE_ENV[provider]];
  if (filePath !== undefined && filePath.trim() !== '') {
    return readProviderKeyFile(provider, env);
  }
  if (provider === 'litellm') {
    const helper = apiKeyHelper ?? env.PANOPTES_LITELLM_KEY_HELPER?.trim();
    if (helper) return readKeyFromHelper(helper, env, { signal });
    const raw = env.LITELLM_API_KEY?.trim();
    return raw && isValidGatewayBearer(raw) ? raw : null;
  }
  const raw =
    env[LOCAL_API_KEY_ENV[provider]]?.trim() ??
    (provider === 'llamacpp' ? env.PANOPTES_LLAMACPP_API_KEY?.trim() : undefined);
  return raw && isValidProviderKey(provider, raw) ? raw : null;
}

export function serviceOrigin(value: string): string {
  const url = new URL(value);
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== '/' ||
    !(
      url.protocol === 'https:' ||
      (url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname))
    )
  )
    throw new Error('invalid service origin');
  return url.origin;
}

type Failure = 'unavailable' | 'invalid' | 'timeout' | 'interrupted';
class RunnerError extends Error {
  constructor(readonly category: Failure) {
    super(category);
  }
}

interface DraftResult {
  readonly brief: Brief;
  readonly input_tokens?: number;
  readonly output_tokens?: number;
}

function failureFromRefusal(refusal: ModelRefusal): Failure {
  switch (refusal.kind) {
    case 'invalid_output':
    case 'per_call_cap':
      return 'invalid';
    case 'provider_error':
      if (refusal.class === 'timeout') return 'timeout';
      if (refusal.class === 'aborted') return 'interrupted';
      if (refusal.class === 'malformed' || refusal.class === 'too_large') return 'invalid';
      return 'unavailable';
    case 'disabled':
    case 'budget_exceeded':
    case 'key_missing':
      return 'unavailable';
  }
}

function briefOutputSchemaFor(signalCount: number) {
  const evidence =
    signalCount > 0
      ? z.array(z.int().min(1).max(signalCount)).max(Math.min(10, signalCount))
      : z.array(z.int().min(1).max(1)).max(0);
  return z.strictObject({
    ...briefSchema.shape,
    evidence,
  });
}

function buildLocalModelAdapter(
  provider: ModelProviderName,
  model: string,
  endpointUrl: string | undefined,
  env: Readonly<NodeJS.ProcessEnv>,
  fetcher: typeof fetch | undefined,
  apiKeyHelper: string | undefined,
  signal: AbortSignal
) {
  return createModelProvider(provider, {
    // The operator chose this address, so a key file or broker may be used with it.
    env:
      provider === 'litellm' && endpointUrl !== undefined
        ? { ...env, PANOPTES_LITELLM_BASE_URL: endpointUrl }
        : env,
    ...(fetcher ? { fetch: fetcher } : {}),
    resolveKey: () => resolveLocalProviderKey(provider, env, apiKeyHelper, signal),
    defaultModel: model,
    ...((provider === 'ollama' || provider === 'llamacpp' || provider === 'litellm') &&
    endpointUrl !== undefined
      ? { endpointUrl }
      : {}),
  });
}

export async function checkLocalModelProvider(
  provider: ModelProviderName,
  model: string,
  ollamaUrl: string | undefined,
  signal: AbortSignal,
  env: Readonly<NodeJS.ProcessEnv> = process.env,
  fetcher?: typeof fetch,
  apiKeyHelper?: string
): Promise<{ ok: true } | { ok: false; error: string }> {
  const adapter = buildLocalModelAdapter(
    provider,
    model,
    ollamaUrl,
    env,
    fetcher,
    apiKeyHelper,
    signal
  );
  const status = await adapter.keyStatus(signal);
  if (!status.ok) return { ok: false, error: status.error };
  return { ok: true };
}

export async function generateWithModelProvider(
  provider: ModelProviderName,
  model: string,
  ollamaUrl: string | undefined,
  input: CaseEvidence,
  purpose: string,
  signal: AbortSignal,
  env: Readonly<NodeJS.ProcessEnv> = process.env,
  fetcher?: typeof fetch,
  apiKeyHelper?: string
): Promise<DraftResult> {
  if (signal.aborted) throw new RunnerError('interrupted');
  const adapter = buildLocalModelAdapter(
    provider,
    model,
    ollamaUrl,
    env,
    fetcher,
    apiKeyHelper,
    signal
  );
  const profile: ModelProfileSettings = {
    ...DEFAULT_MODEL_PROFILES.investigation,
    router: 'pinned',
    models: [model],
  };
  const request: ModelRequest<Brief> = {
    profile: 'investigation',
    purpose,
    messages: caseModelMessages(input),
    output: { name: 'case_brief', schema: briefOutputSchemaFor(input.signals.length) },
    maxOutputTokens: INVESTIGATION_MAX_OUTPUT_TOKENS,
    timeoutMs: 150_000,
  };
  const prepared = adapter.prepare(request, profile);
  if (!prepared.ok) throw new RunnerError(failureFromRefusal(prepared.refusal));
  const outcome = await prepared.call.send(signal);
  if (!outcome.ok) throw new RunnerError(failureFromRefusal(outcome.refusal));
  if (outcome.result.output.kind !== 'object' || outcome.result.finishReason === 'tool_calls') {
    throw new RunnerError('invalid');
  }
  let brief: Brief;
  try {
    brief = parseCaseBrief(outcome.result.output.value.data, input.signals.length);
  } catch {
    throw new RunnerError('invalid');
  }
  const inputTokens =
    outcome.result.tokensIn !== null &&
    outcome.result.tokensIn >= 0 &&
    outcome.result.tokensIn <= 100_000_000
      ? outcome.result.tokensIn
      : undefined;
  const outputTokens =
    outcome.result.tokensOut !== null &&
    outcome.result.tokensOut >= 0 &&
    outcome.result.tokensOut <= 100_000_000
      ? outcome.result.tokensOut
      : undefined;
  return {
    brief,
    ...(inputTokens !== undefined ? { input_tokens: inputTokens } : {}),
    ...(outputTokens !== undefined ? { output_tokens: outputTokens } : {}),
  };
}

function runCli(cwd: string, args: string[], stdin: string, signal: AbortSignal, ms: number) {
  return new Promise<{ out: string; err: string }>((resolve, reject) => {
    if (signal.aborted) return reject(new RunnerError('interrupted'));
    const { child: p, terminate } = launchPairedCodex(cwd, args);
    let out = '',
      err = '',
      failure: Failure | null = null;
    const stop = (reason: Failure) => {
      failure ??= reason;
      terminate();
    };
    const cancel = () => stop('interrupted');
    const timer = setTimeout(() => stop('timeout'), ms);
    signal.addEventListener('abort', cancel, { once: true });
    if (signal.aborted) cancel();
    p.stdout.on('error', () => stop('unavailable'));
    p.stderr.on('error', () => stop('unavailable'));
    p.stdout.setEncoding('utf8');
    p.stderr.setEncoding('utf8');
    p.stdout.on('data', (s: string) => {
      if (out.length + s.length > 512000) stop('invalid');
      else out += s;
    });
    p.stderr.on('data', (s: string) => {
      if (err.length < 4096) err += s.slice(0, 4096);
    });
    p.stdin.on('error', () => {});
    p.on('error', () => {
      failure ??= 'unavailable';
    });
    p.once('close', (code) => {
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel);
      if (failure || code !== 0) reject(new RunnerError(failure ?? 'unavailable'));
      else resolve({ out, err });
    });
    p.stdin.end(stdin);
  });
}

export function readTranscript(raw: string, signalCount = 50) {
  if (raw.length > 512000) throw new RunnerError('invalid');
  const reader = new CaseTranscript(signalCount);
  try {
    for (const line of raw.split('\n').filter(Boolean)) reader.push(JSON.parse(line));
    return reader.finish();
  } catch (error) {
    throw new RunnerError(
      error instanceof DraftReplyError && error.reason === 'remote' ? 'unavailable' : 'invalid'
    );
  }
}

async function checkAuth(dir: string, signal: AbortSignal) {
  const { out, err } = await runCli(dir, ['login', 'status'], '', signal, 15000);
  if (![...out.split('\n'), ...err.split('\n')].some((s) => s.trim() === 'Logged in using ChatGPT'))
    throw new RunnerError('unavailable');
}
async function generate(dir: string, input: CaseEvidence, signal: AbortSignal) {
  const schema = path.join(dir, 'brief.json');
  const shape = z.toJSONSchema(briefSchema, { target: 'draft-7' });
  await writeFile(schema, JSON.stringify(shape), { mode: 0o600 });
  const { out } = await runCli(
    dir,
    [
      'exec',
      '--ignore-user-config',
      '--ephemeral',
      '--skip-git-repo-check',
      '--sandbox',
      'read-only',
      '--color',
      'never',
      '--json',
      '-c',
      'forced_login_method="chatgpt"',
      '-c',
      'approval_policy="never"',
      '-c',
      'web_search="disabled"',
      '-c',
      'project_doc_max_bytes=0',
      ...casePrivacyFlags,
      ...caseToolRestrictions,
      '--output-schema',
      schema,
      '-',
    ],
    promptFor(input),
    signal,
    150000
  );
  return readTranscript(out, input.signals.length);
}

async function readToken(file: string) {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const meta = await handle.stat();
    if (
      !meta.isFile() ||
      meta.nlink !== 1 ||
      meta.size > 128 ||
      (meta.mode & 0o077) !== 0 ||
      (process.getuid && meta.uid !== process.getuid())
    )
      throw new Error('unsafe token file');
    const token = (await handle.readFile('utf8')).trim();
    if (!/^panoptes_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}$/.test(token))
      throw new Error('invalid token file');
    return token;
  } finally {
    await handle.close();
  }
}

export function investigatorOrigins(env: Readonly<NodeJS.ProcessEnv>): PairingOrigins {
  const api = env.PANOPTES_INVESTIGATOR_ORIGIN;
  const browser = env.PANOPTES_INVESTIGATOR_BROWSER_ORIGIN;
  if (browser === undefined) {
    const origin = serviceOrigin(api ?? 'http://127.0.0.1:58080');
    return { api: origin, browser: origin };
  }

  // A split connection needs an explicit forward. Never infer the API from
  // the browser destination or silently fall back to a different local desk.
  const url = URL.parse(browser);
  if (
    !api ||
    !/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(api) ||
    URL.parse(api)?.origin !== api ||
    !url ||
    url.protocol !== 'https:' ||
    url.origin !== browser ||
    url.port === '0'
  )
    throw new Error('Invalid pairing origins');
  return { api, browser };
}
async function login(dir: string, signal: AbortSignal) {
  try {
    await checkAuth(dir, signal);
    return;
  } catch {
    if (signal.aborted) throw new RunnerError('interrupted');
  }
  console.log('Complete Sign in with ChatGPT in your browser.');
  await runCli(dir, ['login', '-c', 'forced_login_method="chatgpt"'], '', signal, 300000);
  await checkAuth(dir, signal);
}

async function ensureModelProviderReady(
  provider: ModelProviderName,
  model: string,
  endpointUrl: string | undefined,
  signal: AbortSignal,
  apiKeyHelper?: string
) {
  if (provider === 'litellm') {
    try {
      await resolveLocalProviderKey(provider, process.env, apiKeyHelper, signal);
    } catch (error) {
      if (!(error instanceof KeyHelperError)) throw error;
      console.error(error.message);
      throw new RunnerError(signal.aborted ? 'interrupted' : 'unavailable');
    }
  }
  const check = await checkLocalModelProvider(
    provider,
    model,
    endpointUrl,
    signal,
    process.env,
    undefined,
    apiKeyHelper
  );
  if (!check.ok) {
    if (check.error === 'key_missing') {
      console.error(
        `Missing credentials for ${provider}. Set ${PROVIDER_KEY_FILE_ENV[provider]} or ${LOCAL_API_KEY_ENV[provider]}${provider === 'litellm' ? ', or pass --api-key-helper' : ''}.`
      );
    }
    throw new RunnerError(check.error === 'timeout' ? 'timeout' : 'unavailable');
  }
}

async function one(
  dir: string,
  config: InvestigatorConfig,
  signal: AbortSignal,
  target?: PairingOrigins
) {
  const { mode, provider } = config;
  const endpointUrl =
    provider === 'litellm'
      ? config.litellmUrl
      : provider === 'llamacpp'
        ? config.llamacppUrl
        : config.ollamaUrl;
  const model = isModelProvider(provider)
    ? resolveInvestigatorModel(provider, config.model)
    : undefined;

  if (mode === '--check' || mode === '--smoke') {
    if (isModelProvider(provider) && model !== undefined) {
      await ensureModelProviderReady(provider, model, endpointUrl, signal, config.apiKeyHelper);
      if (mode === '--check') {
        console.log(`Provider ${provider} verified (${model}). No draft requested.`);
        return;
      }
      const r = await generateWithModelProvider(
        provider,
        model,
        endpointUrl,
        sample,
        'smoke:local',
        signal,
        process.env,
        undefined,
        config.apiKeyHelper
      );
      console.log(`Provider ${provider} synthetic brief validated.`, {
        model,
        input: r.input_tokens ?? 0,
        output: r.output_tokens ?? 0,
        citations: r.brief.evidence.length,
      });
      return;
    }
    await checkAuth(dir, signal);
    if (mode === '--check') {
      const remaining = await localQuota(dir, signal);
      console.log(
        'Codex ChatGPT login verified. No draft requested.',
        remaining === null ? 'Plan limits unavailable.' : 'Plan limit check succeeded.'
      );
      return;
    }
    const r = await generate(dir, sample, signal);
    console.log('Codex ChatGPT synthetic brief validated.', {
      input: r.input_tokens,
      output: r.output_tokens,
      citations: r.brief.evidence.length,
    });
    return;
  }
  if (!target) throw new Error('Missing investigator origin');
  const origin = target.api;
  const token = await readToken(devicePath(target)).catch((error: unknown) => {
    if (
      target.api !== target.browser &&
      error instanceof Error &&
      'code' in error &&
      error.code === 'ENOENT'
    )
      throw new MissingPairing();
    throw error;
  });
  async function post(name: 'take' | 'finish' | 'sync', body: object) {
    const response = await fetch(origin + '/api/v1/capabilities/investigator.' + name, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(15000),
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (response.status === 401 || response.status === 403) throw new Disconnected();
    if (!response.ok) throw new Error('call refused');
    return z.object({ result: z.unknown() }).parse(await response.json()).result;
  }
  try {
    if (isModelProvider(provider) && model !== undefined) {
      await ensureModelProviderReady(provider, model, endpointUrl, signal, config.apiKeyHelper);
    } else {
      await checkAuth(dir, signal);
    }
  } catch (e) {
    await post('sync', { state: 'unavailable' });
    throw e;
  }
  const limits = limitsSchema.parse(await post('sync', { state: 'online' }));
  if (!limits.available) {
    if (mode === '--once') console.log('Drafts paused or personal limit reached.');
    return;
  }
  if (!isModelProvider(provider)) {
    let remaining;
    try {
      remaining = await localQuota(dir, signal);
    } catch (e) {
      await post('sync', { state: 'unavailable' });
      throw e;
    }
    if (!canStart(limits.reserve_percent, remaining)) {
      await post('sync', { state: remaining === null ? 'unavailable' : 'limited' });
      if (mode === '--once')
        console.log('No draft started. Check your usage reserve and ChatGPT plan limits.');
      return;
    }
  }
  if (signal.aborted) return;
  const assignment = assignmentSchema
    .nullable()
    .parse(await post('take', { revision: limits.revision }));
  if (!assignment) {
    if (mode === '--once') console.log('No eligible case or usage settings changed.');
    return;
  }
  let result: DraftResult;
  try {
    // Check that this grant and the settings used for the claim are still current.
    // The claim itself may have used the last attempt. Availability now governs
    // the next reservation. Pausing or changing limits always advances revision.
    const current = limitsSchema.parse(await post('sync', { state: 'online' }));
    if (
      signal.aborted ||
      current.revision !== limits.revision ||
      current.reserve_percent !== limits.reserve_percent
    )
      throw new RunnerError('interrupted');
    result =
      isModelProvider(provider) && model !== undefined
        ? await generateWithModelProvider(
            provider,
            model,
            endpointUrl,
            assignment.evidence,
            'case:' + assignment.id,
            signal,
            process.env,
            undefined,
            config.apiKeyHelper
          )
        : await generate(dir, assignment.evidence, signal);
  } catch (e) {
    if (e instanceof Disconnected) throw e;
    await post('finish', {
      id: assignment.id,
      failure: e instanceof RunnerError ? e.category : 'unavailable',
    });
    throw e;
  }
  const saved = z
    .object({ outcome: z.enum(['draft', 'stale', 'failed']) })
    .parse(await post('finish', { id: assignment.id, ...result }));
  console.log('Investigation', saved.outcome, {
    ...(isModelProvider(provider) ? { provider, model } : {}),
    input: result.input_tokens ?? 0,
    output: result.output_tokens ?? 0,
  });
}

class MissingPairing extends Error {}
class Disconnected extends Error {}
async function main() {
  const stop = new AbortController();
  process.once('SIGINT', () => stop.abort());
  process.once('SIGTERM', () => stop.abort());
  let config: InvestigatorConfig;
  try {
    config = parseInvestigatorArgs(process.argv.slice(2), process.env);
  } catch (error) {
    console.error(
      error instanceof CliArgumentError
        ? error.message
        : 'Choose --connect, --check, --smoke (synthetic), --once, or --watch.'
    );
    process.exitCode = 2;
    return;
  }
  const { mode, provider } = config;
  const watch = mode === '--watch' || mode === '--connect';
  let target: PairingOrigins | undefined;
  if (watch || mode === '--once') {
    try {
      target = investigatorOrigins(process.env);
    } catch {
      console.error('Check PANOPTES_INVESTIGATOR_ORIGIN and PANOPTES_INVESTIGATOR_BROWSER_ORIGIN.');
      process.exitCode = 1;
      return;
    }
  }
  if (provider === 'litellm' && target) {
    console.log(
      'Drafts on this computer send redacted case evidence to your gateway. The zero data retention setting in Models & budget covers server calls only, so check that this gateway keeps no prompts.'
    );
  }
  if (mode === '--connect' && target) {
    const dir = await mkdtemp(path.join(tmpdir(), 'signin-'));
    try {
      try {
        await pairComputer(target, stop.signal);
      } catch (error) {
        if (target.api === target.browser) throw error;
        console.error(
          'Pairing did not finish. Check the private connection and both addresses, then run pnpm investigator --connect again.'
        );
        process.exitCode = 1;
        return;
      }
      if (isModelProvider(provider)) {
        const model = resolveInvestigatorModel(provider, config.model);
        const endpointUrl =
          provider === 'litellm'
            ? config.litellmUrl
            : provider === 'llamacpp'
              ? config.llamacppUrl
              : config.ollamaUrl;
        await ensureModelProviderReady(
          provider,
          model,
          endpointUrl,
          stop.signal,
          config.apiKeyHelper
        );
        console.log(
          `Provider ${provider} (${model}) connected. Leave this terminal open to process drafts. Use Ctrl+C to stop.`
        );
      } else {
        await login(dir, stop.signal);
        console.log(
          'ChatGPT connected. Leave this terminal open to process drafts. Use Ctrl+C to stop.'
        );
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }
  do {
    const dir = await mkdtemp(path.join(tmpdir(), 'brief-'));
    let failed = false;
    try {
      await one(dir, config, stop.signal, target);
    } catch (e) {
      if (e instanceof MissingPairing) {
        console.error('No pairing for these addresses. Check both origins or pair with --connect.');
        process.exitCode = 1;
        return;
      }
      if (e instanceof Disconnected) {
        console.log('Computer disconnected. Pair again with --connect.');
        process.exitCode = 1;
        return;
      }
      failed = true;
      if (!stop.signal.aborted)
        console.error(
          'Investigator could not finish.',
          e instanceof RunnerError
            ? e.category
            : provider === 'codex'
              ? 'Check your connection and Codex login.'
              : `Check your connection and ${provider} credentials.`
        );
      if (!watch && !stop.signal.aborted) process.exitCode = 1;
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
    if (!watch || stop.signal.aborted) break;
    await delay(failed ? 120000 : 60000, undefined, { signal: stop.signal }).catch(() => {});
  } while (!stop.signal.aborted);
}
if (isCommand(import.meta))
  await main().catch(() => {
    console.error(
      'Unable to connect. Check your local provider configuration, credentials and server address, then retry.'
    );
    process.exitCode = 1;
  });
