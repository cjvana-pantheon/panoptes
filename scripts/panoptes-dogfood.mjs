#!/usr/bin/env node
// Standalone zero-dependency Node.js 24 CLI for the Panoptes Surface-First
// Defensive Security Dogfooding & Coverage-Ledger Framework.
//
// Strictly defensive: maps repository/OpenAPI/JSONL surfaces statically,
// derives deterministic risk-ordered review plans, enforces dual-principal
// authorization verification, blocks secret/credential leaks, and generates
// honest Markdown, JSON, SARIF 2.1.0, and PTaaS intake reports.

import { randomBytes } from 'node:crypto';
import {
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { registerHooks } from 'node:module';
import { dirname, join, parse, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { isCommand } from './entrypoint.mjs';

const SCRIPTS_DIR = import.meta.dirname;
const REPO_ROOT = resolve(SCRIPTS_DIR, '..');
const SCANNER_SRC_DIR = resolve(REPO_ROOT, 'apps', 'scanner', 'src');
const DOGFOOD_SRC_DIR = resolve(SCANNER_SRC_DIR, 'dogfood');
const DOGFOOD_SRC_ENTRY = join(DOGFOOD_SRC_DIR, 'index.ts');
const DOGFOOD_DIST_ENTRY = resolve(REPO_ROOT, 'apps', 'scanner', 'dist', 'bin', 'dogfood.js');

const POSIX = process.platform !== 'win32';
const SCANNER_SRC_URL_PREFIX = `${pathToFileURL(SCANNER_SRC_DIR).href}/`;
const STDIN_RETRY_SLEEP = new Int32Array(new SharedArrayBuffer(4));

let enginePromise = null;
let hooksRegistered = false;

export const CLI_VERSION = '1.0.0';

export class DogfoodCliUsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'DogfoodCliUsageError';
    this.exitCode = 2;
  }
}

function ensureDogfoodTsHook() {
  if (hooksRegistered || typeof registerHooks !== 'function') return;
  hooksRegistered = true;
  registerHooks({
    resolve(specifier, context, nextResolve) {
      if (
        typeof context.parentURL === 'string' &&
        context.parentURL.startsWith(SCANNER_SRC_URL_PREFIX) &&
        (specifier.startsWith('./') || specifier.startsWith('../')) &&
        specifier.endsWith('.js')
      ) {
        const parentPath = fileURLToPath(context.parentURL);
        const candidateTs = resolve(dirname(parentPath), `${specifier.slice(0, -3)}.ts`);
        if (candidateTs.startsWith(`${SCANNER_SRC_DIR}${sep}`) && existsSync(candidateTs)) {
          return nextResolve(pathToFileURL(candidateTs).href, context);
        }
      }
      return nextResolve(specifier, context);
    },
  });
}

export async function loadDogfoodEngine() {
  if (enginePromise !== null) return enginePromise;
  enginePromise = (async () => {
    if (existsSync(DOGFOOD_SRC_ENTRY)) {
      ensureDogfoodTsHook();
      return import(pathToFileURL(DOGFOOD_SRC_ENTRY).href);
    }
    if (existsSync(DOGFOOD_DIST_ENTRY)) {
      return import(pathToFileURL(DOGFOOD_DIST_ENTRY).href);
    }
    throw new Error(
      `Unable to locate Panoptes dogfood engine at ${DOGFOOD_SRC_ENTRY} or ${DOGFOOD_DIST_ENTRY}.`
    );
  })();
  return enginePromise;
}

export function usageText() {
  return [
    'Panoptes Defensive Security Dogfooding & Coverage-Ledger CLI (panoptes-dogfood)',
    '',
    'Strictly defensive: zero active exploitation, zero outbound network probes,',
    'zero credential storage. Enforces dual-principal authorization checks and',
    'honest "Not Checked & Blocked Coverage" reporting.',
    '',
    'Usage:',
    '  panoptes-dogfood <command> [subcommand] [options]',
    '  panoptes-dogfood --version',
    '  panoptes-dogfood --help',
    '',
    'Global options:',
    '  --dir <path>    Base directory holding .panoptes-dogfood/ (default: cwd)',
    '  --json          Emit machine-readable JSON output',
    '',
    'Commands:',
    '  init --name <name> [--mode internal-dogfood|authorized-design-review]',
    '       [--env local|staging|production] [--repo <owner/repo>] [--workspace <path>]',
    '       [--branch <name>] [--commit <sha>] [--acknowledge-write-guard] [--force]',
    '      Initialize .panoptes-dogfood/engagement.json (0600) and .gitignore.',
    '',
    '  status',
    '      Show engagement summary, coverage progress, and next recommended step.',
    '',
    '  scope add <pattern> [--kind host|host-port|path-prefix|cidr|glob] [--note <text>]',
    '  scope list',
    '  scope check <target>',
    '      Manage deterministic scope boundaries and audit out-of-scope refusals.',
    '',
    '  principal add --name <name> --role <role> --tenant <tenant> --description <text>',
    '  principal list',
    '      Register test principal metadata ONLY (rejects password/token/cookie fields).',
    '',
    '  surface scan [targetDir]',
    '  surface import-openapi <file>',
    '  surface import-jsonl <file|->',
    '  surface add --kind <kind> --id <identifier> [--reach <level>] [--method <m>]',
    '              [--path <p>] [--host <h>] [--port <n>] [--file <path>] [--line <n>]',
    '              [--auth|--no-auth] [--tenant-params] [--tag <tag>]... [--input <loc:name>]...',
    '              [--description <text>]',
    '  surface list [--kind <kind>] [--reach <level>]',
    '      Discover, import, or register multi-surface entry points.',
    '',
    '  plan',
    '      Derive or refresh deterministic risk-ordered review plan (idempotent).',
    '',
    '  check next [--priority critical|high|medium|low] [--class <class>] [--kind <kind>]',
    '  check set <checkId> --status <open|pass|finding|blocked|na> [--note <text>]',
    '            [--unblock-reason <text>] [--principals <a,b>] [--principal <name>]...',
    '            [--evidence <id1,id2>] [--finding <id>] [--write-action]',
    '  check bulk <jsonlFile|->',
    '  check list [--status <status>] [--priority <p>] [--class <c>] [--surface <id>]',
    '      Work through risk-ordered checks with anti-handwaving enforcement.',
    '',
    '  coverage',
    '      Display the honest coverage scorecard by surface kind and check class.',
    '',
    '  evidence add --kind <source-line|unit-test|rls-test|scanner-output|config-review|design-note>',
    '               --title <text> --summary <text> [--file <path>] [--line <n>] [--command <cmd>]',
    '  evidence list',
    '      Record immutable, secret-checked verification evidence.',
    '',
    '  finding add --surface <surfaceId> --class <checkClass> --severity <critical|high|medium|low|info>',
    '              --title <text> --summary <text> --remediation <text> --evidence <id1,id2>',
    '              [--confidence confirmed|likely] [--rechecked] [--file <path>] [--line <n>]',
    '  finding list [--severity <sev>] [--class <class>]',
    '  finding recheck <findingId> --note <text> [--confidence confirmed|likely]',
    '      Record and recheck verified findings linked to surfaces and evidence.',
    '',
    '  classes',
    '      List all 15 defensive review check classes with CWE/OWASP and pass criteria.',
    '',
    '  report [--format markdown|json|sarif|ptaas] [--out <file>]',
    '      Export Markdown (with Not Checked & Blocked Coverage), JSON, SARIF 2.1.0, or PTaaS JSON.',
  ].join('\n');
}

const FORBIDDEN_CREDENTIAL_FLAGS = new Set([
  '--password',
  '--passwd',
  '--passphrase',
  '--secret',
  '--secrets',
  '--token',
  '--tokens',
  '--access-token',
  '--refresh-token',
  '--id-token',
  '--cookie',
  '--cookies',
  '--api-key',
  '--apikey',
  '--jwt',
  '--bearer',
  '--authorization',
  '--auth-header',
  '--private-key',
  '--session',
  '--session-id',
  '--session-cookie',
  '--credential',
  '--credentials',
]);

const FORBIDDEN_CREDENTIAL_FLAG_RE =
  /(?:pass|secret|token|cookie|credential|bearer|jwt|apikey|api[-_]?key|private[-_]?key|session|auth[-_]?header|authorization)/i;

function isForbiddenCredentialFlag(flagName) {
  if (!flagName.startsWith('-')) return false;
  const lower = flagName.toLowerCase();
  if (FORBIDDEN_CREDENTIAL_FLAGS.has(lower)) return true;
  const stripped = lower.replace(/^-+/, '');
  return stripped.length > 0 && FORBIDDEN_CREDENTIAL_FLAG_RE.test(stripped);
}

function parseFlags(args, spec) {
  const values = {};
  const multi = {};
  const positionals = [];
  for (const key of spec.multi ?? []) multi[key] = [];

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) continue;

    if (arg === '--') {
      positionals.push(...args.slice(i + 1));
      break;
    }

    const eqIdx = arg.indexOf('=');
    const flagName = eqIdx > 0 && arg.startsWith('-') ? arg.slice(0, eqIdx) : arg;
    const inlineValue = eqIdx > 0 && arg.startsWith('--') ? arg.slice(eqIdx + 1) : undefined;

    if (isForbiddenCredentialFlag(flagName)) {
      throw new DogfoodCliUsageError(
        `Credential flag '${flagName}' is strictly prohibited. Panoptes dogfood stores metadata only and never accepts passwords, tokens, or cookies.`
      );
    }

    if (flagName === '--help' || flagName === '-h') {
      values.help = true;
      continue;
    }
    if (flagName === '--json') {
      values.json = true;
      continue;
    }
    if (flagName === '--dir') {
      const val = inlineValue ?? args[++i];
      if (!val) throw new DogfoodCliUsageError('--dir requires a directory path.');
      values.dir = val;
      continue;
    }

    if ((spec.booleans ?? []).includes(flagName)) {
      values[flagName] = true;
      continue;
    }
    if ((spec.strings ?? []).includes(flagName)) {
      const val = inlineValue ?? args[++i];
      if (val === undefined) throw new DogfoodCliUsageError(`${flagName} requires a value.`);
      values[flagName] = val;
      continue;
    }
    if ((spec.multi ?? []).includes(flagName)) {
      const val = inlineValue ?? args[++i];
      if (val === undefined) throw new DogfoodCliUsageError(`${flagName} requires a value.`);
      multi[flagName].push(val);
      continue;
    }
    if (arg.startsWith('-') && arg !== '-') {
      // Never echo raw arg (which may contain '=value' with a sensitive literal) to stderr.
      throw new DogfoodCliUsageError(`Unknown option '${flagName}'. Run with --help for usage.`);
    }
    positionals.push(arg);
  }

  return { values, multi, positionals };
}

function parsePositiveInt(raw, label) {
  if (!/^[1-9][0-9]{0,9}$/.test(String(raw ?? '').trim())) {
    throw new DogfoodCliUsageError(`${label} must be a positive integer.`);
  }
  const parsed = Number.parseInt(String(raw).trim(), 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new DogfoodCliUsageError(`${label} must be a positive integer.`);
  }
  return parsed;
}

function splitCommaList(items) {
  const out = [];
  for (const item of items) {
    for (const part of String(item).split(',')) {
      const trimmed = part.trim();
      if (trimmed.length > 0) out.push(trimmed);
    }
  }
  return out;
}

const DARWIN_ROOT_SYSTEM_LINKS = new Set(['/var', '/tmp', '/etc']);

function assertNoSymlinkInOutputHierarchy(absTarget, displayPath) {
  const { root } = parse(absTarget);
  const rel = absTarget.slice(root.length);
  const parts = rel.split(sep).filter((p) => p.length > 0);
  let cur = root;
  for (let i = 0; i < parts.length; i += 1) {
    cur = join(cur, parts[i]);
    const isLeaf = i === parts.length - 1;
    // macOS maps /var -> /private/var, /tmp -> /private/tmp, /etc -> /private/etc at depth 0.
    if (process.platform === 'darwin' && i === 0 && DARWIN_ROOT_SYSTEM_LINKS.has(cur)) {
      continue;
    }
    try {
      const stat = lstatSync(cur);
      if (stat.isSymbolicLink()) {
        throw new DogfoodCliUsageError(`Refused writing report through symlink: ${displayPath}`);
      }
      if (!isLeaf && !stat.isDirectory()) {
        throw new DogfoodCliUsageError(
          `Refused writing report into non-directory parent: ${displayPath}`
        );
      }
    } catch (err) {
      if (err instanceof DogfoodCliUsageError) throw err;
      if (err instanceof Error && 'code' in err && err.code === 'ENOENT') {
        break;
      }
      throw err;
    }
  }
}

function writeOutputFileAtomically(outPath, content) {
  const absOut = resolve(outPath);
  const parent = dirname(absOut);
  assertNoSymlinkInOutputHierarchy(absOut, outPath);
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  assertNoSymlinkInOutputHierarchy(absOut, outPath);

  const tmpPath = join(
    parent,
    `.panoptes-report-${process.pid}-${randomBytes(8).toString('hex')}.tmp`
  );
  const flags =
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);
  let fd;
  try {
    fd = openSync(tmpPath, flags, 0o600);
    if (POSIX) fchmodSync(fd, 0o600);
    writeFileSync(fd, content, 'utf8');
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    assertNoSymlinkInOutputHierarchy(absOut, outPath);
    renameSync(tmpPath, absOut);
    if (POSIX) {
      let dirFd;
      try {
        dirFd = openSync(parent, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
        fsyncSync(dirFd);
      } catch {
        // Best-effort parent directory fsync.
      } finally {
        if (dirFd !== undefined) {
          try {
            closeSync(dirFd);
          } catch {
            // Ignore close error.
          }
        }
      }
    }
  } catch (err) {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore cleanup close error.
      }
    }
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup unlink error.
    }
    throw err;
  }
  return absOut;
}

function readBoundedStdin(engine, maxBytes) {
  const chunkSize = Math.min(65536, maxBytes + 1);
  const scratch = Buffer.allocUnsafe(chunkSize);
  const chunks = [];
  let total = 0;
  while (total <= maxBytes) {
    const toRead = Math.min(chunkSize, maxBytes + 1 - total);
    let n;
    try {
      n = readSync(0, scratch, 0, toRead, null);
    } catch (err) {
      const code = err instanceof Error && 'code' in err ? String(err.code) : '';
      if (code === 'EAGAIN') {
        Atomics.wait(STDIN_RETRY_SLEEP, 0, 0, 10);
        continue;
      }
      throw err;
    }
    if (n === 0) break;
    total += n;
    if (total > maxBytes) {
      throw new engine.DogfoodValidationError(
        'FILE_TOO_LARGE',
        `Standard input exceeds maximum allowed size (${maxBytes} bytes).`
      );
    }
    chunks.push(Buffer.from(scratch.subarray(0, n)));
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

function readInputFileOrStdin(engine, fileArg, cwd, stdinText) {
  const maxBytes = engine.MAX_IMPORT_BYTES;
  if (fileArg === '-') {
    if (typeof stdinText === 'string') {
      if (Buffer.byteLength(stdinText, 'utf8') > maxBytes) {
        throw new engine.DogfoodValidationError(
          'FILE_TOO_LARGE',
          `Standard input exceeds maximum allowed size (${maxBytes} bytes).`
        );
      }
      return stdinText;
    }
    return readBoundedStdin(engine, maxBytes);
  }
  const absPath = resolve(cwd, fileArg);
  return engine.readRegularFileSafe(absPath, maxBytes).content;
}

function emitResult(stdout, jsonMode, payload, textLines) {
  if (jsonMode) {
    stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
  } else {
    stdout.write(`${textLines.join('\n')}\n`);
  }
}

export async function runDogfoodCli(argv = process.argv.slice(2), deps = {}) {
  const cwd = deps.cwd ?? process.cwd();
  const stdout = deps.stdout ?? process.stdout;
  const stderr = deps.stderr ?? process.stderr;
  const now =
    typeof deps.now === 'function'
      ? () => deps.now().toISOString()
      : () => new Date().toISOString();
  const stdinText = deps.stdinText;

  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    stdout.write(`${usageText()}\n`);
    return 0;
  }
  if (argv[0] === '--version' || argv[0] === '-v') {
    stdout.write(`panoptes-dogfood ${CLI_VERSION}\n`);
    return 0;
  }

  const engine = await loadDogfoodEngine();
  const [command, ...rest] = argv;

  try {
    switch (command) {
      case 'classes': {
        const { values } = parseFlags(rest, {});
        if (values.help) {
          stdout.write(`${usageText()}\n`);
          return 0;
        }
        const classes = engine.CHECK_CLASS_LIST;
        emitResult(stdout, values.json === true, { classes }, [
          `Panoptes Dogfood Check Classes (${classes.length}):`,
          ...classes.map(
            (c) =>
              `  - ${c.id} [${c.cwe} | ${c.owasp}]${c.requiresTwoPrincipals ? ' (DUAL-PRINCIPAL REQUIRED)' : ''}: ${c.title}`
          ),
        ]);
        return 0;
      }

      case 'init': {
        const { values } = parseFlags(rest, {
          strings: [
            '--name',
            '--mode',
            '--env',
            '--repo',
            '--workspace',
            '--branch',
            '--commit',
            '--id',
          ],
          booleans: ['--acknowledge-write-guard', '--force'],
        });
        if (values.help) {
          stdout.write(`${usageText()}\n`);
          return 0;
        }
        if (!values['--name']) {
          throw new DogfoodCliUsageError('init requires --name <engagement-name>.');
        }
        const baseDir = resolve(cwd, values.dir ?? '.');
        const input = {
          name: values['--name'],
          writeGuardAcknowledged: values['--acknowledge-write-guard'] === true,
          now: now(),
        };
        if (values['--id']) input.id = values['--id'];
        if (values['--mode']) input.mode = values['--mode'];
        if (values['--env']) input.environment = values['--env'];
        if (values['--repo']) input.repository = values['--repo'];
        if (values['--workspace']) input.workspace = values['--workspace'];
        if (values['--branch']) input.branch = values['--branch'];
        if (values['--commit']) input.commitSha = values['--commit'];

        const { engagement, statePath } = engine.initEngagementStore(baseDir, input, {
          force: values['--force'] === true,
        });
        emitResult(stdout, values.json === true, { engagement, statePath }, [
          `Initialized Panoptes dogfood engagement '${engagement.name}' (${engagement.id})`,
          `Mode: ${engagement.mode} | Environment: ${engagement.environment} | Write guard ack: ${engagement.writeGuardAcknowledged}`,
          `State stored privately at: ${statePath} (0600, .gitignore created)`,
        ]);
        return 0;
      }

      case 'status': {
        const { values } = parseFlags(rest, {});
        if (values.help) {
          stdout.write(`${usageText()}\n`);
          return 0;
        }
        const baseDir = resolve(cwd, values.dir ?? '.');
        const engagement = engine.loadEngagement(baseDir);
        const summary = engine.computeCoverageSummary(engagement);
        const next = engine.nextCheck(engagement);
        emitResult(
          stdout,
          values.json === true,
          {
            engagement: {
              id: engagement.id,
              name: engagement.name,
              mode: engagement.mode,
              environment: engagement.environment,
              writeGuardAcknowledged: engagement.writeGuardAcknowledged,
              createdAt: engagement.createdAt,
              updatedAt: engagement.updatedAt,
            },
            summary,
            nextCheckId: next?.check.id ?? null,
          },
          [
            engine.formatCoverageScorecardText(engagement),
            next
              ? `Next highest-risk open check: ${next.check.id} [${next.check.priority.toUpperCase()} score=${next.check.riskScore}] (${next.surface.identifier})`
              : summary.totalChecks === 0
                ? 'Next step: map surfaces (`surface scan`) and run `plan`.'
                : 'Next step: zero open checks remain; export reports with `report`.',
          ]
        );
        return 0;
      }

      case 'scope': {
        const [sub, ...subArgs] = rest;
        if (!sub || sub === '--help' || sub === '-h') {
          stdout.write(`${usageText()}\n`);
          return 0;
        }
        if (sub === 'add') {
          const { values, positionals } = parseFlags(subArgs, {
            strings: ['--kind', '--note'],
          });
          const pattern = positionals[0];
          if (!pattern) throw new DogfoodCliUsageError('scope add requires a <pattern> argument.');
          const baseDir = resolve(cwd, values.dir ?? '.');
          engine.assertNoSecretLeak(pattern, 'scope.pattern');
          if (values['--note']) engine.assertNoSecretLeak(values['--note'], 'scope.note');
          const { entry, exists, totalScopeRules } = engine.withEngagementLock(baseDir, () => {
            const engagement = engine.loadEngagement(baseDir);
            const created = engine.createScopeEntry(pattern, {
              kind: values['--kind'],
              note: values['--note'],
              now: now(),
            });
            const alreadyExists = engagement.scope.some((s) => s.id === created.id);
            if (!alreadyExists) {
              engagement.scope.push(created);
              engagement.updatedAt = created.addedAt;
              engine.saveEngagement(baseDir, engagement);
            }
            return {
              entry: created,
              exists: alreadyExists,
              totalScopeRules: engagement.scope.length,
            };
          });
          emitResult(stdout, values.json === true, { entry, added: !exists, totalScopeRules }, [
            exists
              ? `Scope rule already exists: [${entry.kind}] ${entry.pattern} (${entry.id})`
              : `Added scope rule: [${entry.kind}] ${entry.pattern} (${entry.id})`,
          ]);
          return 0;
        }
        if (sub === 'list') {
          const { values } = parseFlags(subArgs, {});
          const baseDir = resolve(cwd, values.dir ?? '.');
          const engagement = engine.loadEngagement(baseDir);
          emitResult(
            stdout,
            values.json === true,
            { scope: engagement.scope, scopeRefusals: engagement.scopeRefusals },
            [
              `Scope rules (${engagement.scope.length}):`,
              ...(engagement.scope.length === 0
                ? ['  (none configured)']
                : engagement.scope.map(
                    (s) => `  - ${s.id} [${s.kind}] ${s.pattern}${s.note ? ` -- ${s.note}` : ''}`
                  )),
              `Scope refusals logged: ${engagement.scopeRefusals.reduce((a, r) => a + r.count, 0)}`,
            ]
          );
          return 0;
        }
        if (sub === 'check') {
          const { values, positionals } = parseFlags(subArgs, {});
          const target = positionals[0];
          if (!target) throw new DogfoodCliUsageError('scope check requires a <target> argument.');
          const baseDir = resolve(cwd, values.dir ?? '.');
          const { result, safeTarget } = engine.withEngagementLock(baseDir, () => {
            const engagement = engine.loadEngagement(baseDir);
            const checked = engine.checkTargetInScope(target, engagement.scope);
            let displayTarget = target;
            if (!checked.allowed) {
              const refusal = engine.recordScopeRefusal(engagement, {
                source: 'scope-check',
                target,
                reason: checked.reason,
                timestamp: now(),
              });
              displayTarget = refusal.target;
              engine.saveEngagement(baseDir, engagement);
            }
            return { result: checked, safeTarget: displayTarget };
          });
          emitResult(stdout, values.json === true, { target: safeTarget, ...result }, [
            `${result.allowed ? 'ALLOW' : 'REFUSE'} ${safeTarget} -- ${result.reason}`,
          ]);
          return result.allowed ? 0 : 1;
        }
        throw new DogfoodCliUsageError(
          `Unknown scope subcommand '${sub}'. Use add, list, or check.`
        );
      }

      case 'principal': {
        const [sub, ...subArgs] = rest;
        if (!sub || sub === '--help' || sub === '-h') {
          stdout.write(`${usageText()}\n`);
          return 0;
        }
        if (sub === 'add') {
          const { values } = parseFlags(subArgs, {
            strings: ['--name', '--role', '--tenant', '--description'],
          });
          if (
            !values['--name'] ||
            !values['--role'] ||
            !values['--tenant'] ||
            !values['--description']
          ) {
            throw new DogfoodCliUsageError(
              'principal add requires --name, --role, --tenant, and --description (metadata only; never pass credentials).'
            );
          }
          const baseDir = resolve(cwd, values.dir ?? '.');
          const { principal, totalPrincipals } = engine.withEngagementLock(baseDir, () => {
            const engagement = engine.loadEngagement(baseDir);
            const added = engine.addPrincipal(engagement, {
              name: values['--name'],
              role: values['--role'],
              tenant: values['--tenant'],
              description: values['--description'],
              now: now(),
            });
            engine.saveEngagement(baseDir, engagement);
            return { principal: added, totalPrincipals: engagement.principals.length };
          });
          emitResult(stdout, values.json === true, { principal, totalPrincipals }, [
            `Registered principal '${principal.name}' (role=${principal.role}, tenant=${principal.tenant})`,
          ]);
          return 0;
        }
        if (sub === 'list') {
          const { values } = parseFlags(subArgs, {});
          const baseDir = resolve(cwd, values.dir ?? '.');
          const engagement = engine.loadEngagement(baseDir);
          emitResult(stdout, values.json === true, { principals: engagement.principals }, [
            `Registered test principals (${engagement.principals.length}, metadata only):`,
            ...(engagement.principals.length === 0
              ? ['  (none registered)']
              : engagement.principals.map(
                  (p) => `  - ${p.name} [role=${p.role}, tenant=${p.tenant}]: ${p.description}`
                )),
          ]);
          return 0;
        }
        throw new DogfoodCliUsageError(`Unknown principal subcommand '${sub}'. Use add or list.`);
      }

      case 'surface': {
        const [sub, ...subArgs] = rest;
        if (!sub || sub === '--help' || sub === '-h') {
          stdout.write(`${usageText()}\n`);
          return 0;
        }
        if (sub === 'scan') {
          const { values, positionals } = parseFlags(subArgs, {});
          const baseDir = resolve(cwd, values.dir ?? '.');
          const targetDir = resolve(cwd, positionals[0] ?? baseDir);
          const { result, merged } = engine.withEngagementLock(baseDir, () => {
            const engagement = engine.loadEngagement(baseDir);
            const ts = now();
            const scanned = engine.discoverRepoSurface(targetDir, engagement.scope, { now: ts });
            const mergedRes = engine.mergeSurfaces(engagement, scanned.surfaces, ts);
            engine.appendScopeRefusals(engagement, scanned.refusals);
            engine.saveEngagement(baseDir, engagement);
            return { result: scanned, merged: mergedRes };
          });
          emitResult(
            stdout,
            values.json === true,
            { stats: result.stats, merged, refusals: result.refusals.length },
            [
              `Scanned ${result.stats.scanned} file(s) in ${targetDir}`,
              `Surfaces: ${result.surfaces.length} discovered (${merged.added} added, ${merged.updated} updated, ${merged.total} total)`,
              `Scope refusals: ${result.refusals.length} | Skipped symlinks: ${result.stats.skippedSymlinks} | Skipped oversize: ${result.stats.skippedOversize}`,
            ]
          );
          return 0;
        }
        if (sub === 'import-openapi') {
          const { values, positionals } = parseFlags(subArgs, {});
          const fileArg = positionals[0];
          if (!fileArg) {
            throw new DogfoodCliUsageError('surface import-openapi requires a <file> path.');
          }
          const baseDir = resolve(cwd, values.dir ?? '.');
          const rawText = readInputFileOrStdin(engine, fileArg, cwd, stdinText);
          const { result, merged } = engine.withEngagementLock(baseDir, () => {
            const engagement = engine.loadEngagement(baseDir);
            const ts = now();
            const imported = engine.importOpenApiSurface(rawText, engagement.scope, { now: ts });
            const mergedRes = engine.mergeSurfaces(engagement, imported.surfaces, ts);
            engine.appendScopeRefusals(engagement, imported.refusals);
            engine.saveEngagement(baseDir, engagement);
            return { result: imported, merged: mergedRes };
          });
          emitResult(
            stdout,
            values.json === true,
            { stats: result.stats, merged, refusals: result.refusals.length },
            [
              `Imported OpenAPI operations: ${result.surfaces.length} in-scope (${merged.added} added, ${merged.updated} updated, ${result.stats.refused} refused)`,
            ]
          );
          return 0;
        }
        if (sub === 'import-jsonl') {
          const { values, positionals } = parseFlags(subArgs, {});
          const fileArg = positionals[0];
          if (!fileArg) {
            throw new DogfoodCliUsageError(
              'surface import-jsonl requires a <file> path (or - for stdin).'
            );
          }
          const baseDir = resolve(cwd, values.dir ?? '.');
          const rawText = readInputFileOrStdin(engine, fileArg, cwd, stdinText);
          const { result, merged } = engine.withEngagementLock(baseDir, () => {
            const engagement = engine.loadEngagement(baseDir);
            const ts = now();
            const imported = engine.importJsonlSurface(rawText, engagement.scope, { now: ts });
            const mergedRes = engine.mergeSurfaces(engagement, imported.surfaces, ts);
            engine.appendScopeRefusals(engagement, imported.refusals);
            engine.saveEngagement(baseDir, engagement);
            return { result: imported, merged: mergedRes };
          });
          emitResult(
            stdout,
            values.json === true,
            { stats: result.stats, merged, refusals: result.refusals.length },
            [
              `Imported JSONL surfaces: ${result.surfaces.length} in-scope (${merged.added} added, ${merged.updated} updated, ${result.stats.refused} refused)`,
            ]
          );
          return 0;
        }
        if (sub === 'add') {
          const { values, multi } = parseFlags(subArgs, {
            strings: [
              '--kind',
              '--id',
              '--reach',
              '--method',
              '--path',
              '--host',
              '--port',
              '--file',
              '--line',
              '--description',
            ],
            booleans: ['--auth', '--no-auth', '--tenant-params'],
            multi: ['--tag', '--input'],
          });
          if (!values['--kind'] || !values['--id']) {
            throw new DogfoodCliUsageError(
              'surface add requires --kind <kind> and --id <identifier>.'
            );
          }
          const inputs = multi['--input'].map((spec) => {
            const colon = spec.indexOf(':');
            if (colon <= 0) {
              return { name: spec.trim(), location: 'query' };
            }
            const loc = spec.slice(0, colon).trim();
            if (!engine.isInputLocation(loc)) {
              throw new DogfoodCliUsageError(`Invalid --input location '${loc}'.`);
            }
            return {
              location: loc,
              name: spec.slice(colon + 1).trim(),
            };
          });
          const baseDir = resolve(cwd, values.dir ?? '.');
          const ts = now();
          const manualInput = {
            kind: values['--kind'],
            identifier: values['--id'],
            inputs,
            tags: splitCommaList(multi['--tag']),
            now: ts,
          };
          if (values['--reach']) manualInput.reach = values['--reach'];
          if (values['--method']) manualInput.method = values['--method'];
          if (values['--path']) manualInput.path = values['--path'];
          if (values['--host']) manualInput.host = values['--host'];
          if (values['--port']) manualInput.port = parsePositiveInt(values['--port'], '--port');
          if (values['--file']) manualInput.filePath = values['--file'];
          if (values['--line']) manualInput.line = parsePositiveInt(values['--line'], '--line');
          if (values['--auth']) manualInput.authDeclared = true;
          if (values['--no-auth']) manualInput.authDeclared = false;
          if (values['--tenant-params']) manualInput.hasTenantParams = true;
          if (values['--description']) manualInput.description = values['--description'];

          const surface = engine.createManualSurface(manualInput);
          const merged = engine.withEngagementLock(baseDir, () => {
            const engagement = engine.loadEngagement(baseDir);
            const enforceNetwork = engine.hasNetworkScopes(engagement.scope);
            const enforceBarePath = engine.hasBarePathPrefixScopes(engagement.scope);
            const enforceGlob = engine.hasFileGlobScopes(engagement.scope);

            if (surface.host !== undefined && enforceNetwork) {
              const check = engine.matchNetworkEndpoint(
                surface.host,
                surface.port,
                surface.path,
                engagement.scope
              );
              if (!check.allowed) {
                const targetDesc = `${surface.host}${surface.port !== undefined ? `:${surface.port}` : ''}${surface.path ?? ''}`;
                engine.recordScopeRefusal(engagement, {
                  source: 'surface-add',
                  target: targetDesc,
                  reason: check.reason,
                  timestamp: ts,
                });
                engine.saveEngagement(baseDir, engagement);
                throw new engine.DogfoodValidationError(
                  'INVALID_SCOPE',
                  `Refused out-of-scope surface: ${check.reason}`
                );
              }
            } else if (surface.path !== undefined && enforceBarePath) {
              const check = engine.checkTargetInScope(surface.path, engagement.scope);
              if (!check.allowed) {
                engine.recordScopeRefusal(engagement, {
                  source: 'surface-add',
                  target: surface.path,
                  reason: check.reason,
                  timestamp: ts,
                });
                engine.saveEngagement(baseDir, engagement);
                throw new engine.DogfoodValidationError(
                  'INVALID_SCOPE',
                  `Refused out-of-scope surface: ${check.reason}`
                );
              }
            }

            if (surface.filePath !== undefined && enforceGlob) {
              const fileCheck = engine.checkFileInScope(surface.filePath, engagement.scope);
              if (!fileCheck.allowed) {
                engine.recordScopeRefusal(engagement, {
                  source: 'surface-add',
                  target: surface.filePath,
                  reason: fileCheck.reason,
                  timestamp: ts,
                });
                engine.saveEngagement(baseDir, engagement);
                throw new engine.DogfoodValidationError(
                  'INVALID_SCOPE',
                  `Refused out-of-scope surface: ${fileCheck.reason}`
                );
              }
            }

            const mergedRes = engine.mergeSurfaces(engagement, [surface], ts);
            engine.saveEngagement(baseDir, engagement);
            return mergedRes;
          });
          emitResult(stdout, values.json === true, { surface, merged }, [
            `Registered surface ${surface.id} [${surface.kind}] ${surface.identifier}`,
          ]);
          return 0;
        }
        if (sub === 'list') {
          const { values } = parseFlags(subArgs, {
            strings: ['--kind', '--reach'],
          });
          const baseDir = resolve(cwd, values.dir ?? '.');
          const engagement = engine.loadEngagement(baseDir);
          const filtered = engagement.surfaces.filter((s) => {
            if (values['--kind'] && s.kind !== values['--kind']) return false;
            if (values['--reach'] && s.reach !== values['--reach']) return false;
            return true;
          });
          emitResult(stdout, values.json === true, { surfaces: filtered, total: filtered.length }, [
            `Mapped surfaces (${filtered.length}):`,
            ...(filtered.length === 0
              ? ['  (none)']
              : filtered.map(
                  (s) =>
                    `  - ${s.id} [${s.kind} | reach=${s.reach} | auth=${s.authDeclared}] ${s.identifier}${s.filePath ? ` (${s.filePath}${s.line ? `:${s.line}` : ''})` : ''}`
                )),
          ]);
          return 0;
        }
        throw new DogfoodCliUsageError(
          `Unknown surface subcommand '${sub}'. Use scan, import-openapi, import-jsonl, add, or list.`
        );
      }

      case 'plan': {
        const { values } = parseFlags(rest, {});
        if (values.help) {
          stdout.write(`${usageText()}\n`);
          return 0;
        }
        const baseDir = resolve(cwd, values.dir ?? '.');
        const result = engine.withEngagementLock(baseDir, () => {
          const engagement = engine.loadEngagement(baseDir);
          const planned = engine.deriveReviewPlan(engagement, now());
          engine.saveEngagement(baseDir, engagement);
          return planned;
        });
        const top = result.checks.filter((c) => c.status === 'open').slice(0, 5);
        emitResult(
          stdout,
          values.json === true,
          {
            totalChecks: result.checks.length,
            added: result.added,
            preserved: result.preserved,
            removed: result.removed,
            topOpen: top,
          },
          [
            `Derived deterministic review plan: ${result.checks.length} total check(s) (${result.added} added, ${result.preserved} preserved, ${result.removed} removed)`,
            ...(top.length === 0
              ? ['No open checks pending.']
              : [
                  'Top open checks by risk:',
                  ...top.map(
                    (c) =>
                      `  - ${c.id} [${c.priority.toUpperCase()} score=${c.riskScore}] ${c.rationale}`
                  ),
                ]),
          ]
        );
        return 0;
      }

      case 'check': {
        const [sub, ...subArgs] = rest;
        if (!sub || sub === '--help' || sub === '-h') {
          stdout.write(`${usageText()}\n`);
          return 0;
        }
        if (sub === 'next') {
          const { values } = parseFlags(subArgs, {
            strings: ['--priority', '--class', '--kind', '--surface'],
          });
          const baseDir = resolve(cwd, values.dir ?? '.');
          const engagement = engine.loadEngagement(baseDir);
          const filter = {};
          if (values['--priority']) filter.priority = values['--priority'];
          if (values['--class']) filter.checkClass = values['--class'];
          if (values['--kind']) filter.surfaceKind = values['--kind'];
          if (values['--surface']) filter.surfaceId = values['--surface'];

          const selection = engine.nextCheck(engagement, filter);
          if (selection === null) {
            emitResult(stdout, values.json === true, { next: null, remainingOpen: 0 }, [
              'No open checks match the current filter.',
            ]);
            return 0;
          }
          const { check, surface, definition, remainingOpen } = selection;
          emitResult(stdout, values.json === true, { check, surface, definition, remainingOpen }, [
            `Next Check (${remainingOpen} open remaining): ${check.id}`,
            `Priority: ${check.priority.toUpperCase()} | Risk Score: ${check.riskScore}/100`,
            `Surface:  ${surface.identifier} (${surface.kind}, reach=${surface.reach}, auth=${surface.authDeclared})${surface.filePath ? ` @ ${surface.filePath}${surface.line ? `:${surface.line}` : ''}` : ''}`,
            `Class:    ${definition.id} (${definition.cwe} / ${definition.owasp})`,
            `Dual Principal Required: ${definition.requiresTwoPrincipals ? `YES (${definition.dualPrincipalDimension})` : 'no'}`,
            `Pass Criteria: ${definition.passCriteria}`,
          ]);
          return 0;
        }
        if (sub === 'set') {
          const { values, multi, positionals } = parseFlags(subArgs, {
            strings: ['--status', '--note', '--unblock-reason', '--surface', '--class'],
            booleans: ['--write-action'],
            multi: ['--principals', '--principal', '--evidence', '--finding'],
          });
          const checkId = positionals[0];
          if (!values['--status']) {
            throw new DogfoodCliUsageError(
              'check set requires --status <open|pass|finding|blocked|na>.'
            );
          }
          if (!checkId && (!values['--surface'] || !values['--class'])) {
            throw new DogfoodCliUsageError(
              'check set requires <checkId> (or --surface <id> --class <checkClass>).'
            );
          }
          const baseDir = resolve(cwd, values.dir ?? '.');
          const input = {
            status: values['--status'],
            verifiedPrincipals: splitCommaList([...multi['--principals'], ...multi['--principal']]),
            evidenceIds: splitCommaList(multi['--evidence']),
            findingIds: splitCommaList(multi['--finding']),
            writeAction: values['--write-action'] === true,
            now: now(),
          };
          if (checkId) input.checkId = checkId;
          if (values['--surface']) input.surfaceId = values['--surface'];
          if (values['--class']) input.checkClass = values['--class'];
          if (values['--note']) input.note = values['--note'];
          if (values['--unblock-reason']) input.unblockReason = values['--unblock-reason'];

          const updated = engine.withEngagementLock(baseDir, () => {
            const engagement = engine.loadEngagement(baseDir);
            const rec = engine.recordCheckOutcome(engagement, input);
            engine.saveEngagement(baseDir, engagement);
            return rec;
          });
          emitResult(stdout, values.json === true, { check: updated }, [
            `Recorded ${updated.id} -> ${updated.status.toUpperCase()}${updated.verifiedPrincipals.length > 0 ? ` (principals: ${updated.verifiedPrincipals.join(', ')})` : ''}`,
          ]);
          return 0;
        }
        if (sub === 'bulk') {
          const { values, positionals } = parseFlags(subArgs, {});
          const fileArg = positionals[0];
          if (!fileArg) {
            throw new DogfoodCliUsageError(
              'check bulk requires a <jsonlFile> path (or - for stdin).'
            );
          }
          const baseDir = resolve(cwd, values.dir ?? '.');
          const rawText = readInputFileOrStdin(engine, fileArg, cwd, stdinText);
          const res = engine.withEngagementLock(baseDir, () => {
            const engagement = engine.loadEngagement(baseDir);
            const bulkRes = engine.recordBulkChecksJsonl(engagement, rawText, now());
            engine.saveEngagement(baseDir, engagement);
            return bulkRes;
          });
          emitResult(
            stdout,
            values.json === true,
            { updatedCount: res.updated.length, updated: res.updated },
            [`Bulk updated ${res.updated.length} check(s) atomically.`]
          );
          return 0;
        }
        if (sub === 'list') {
          const { values } = parseFlags(subArgs, {
            strings: ['--status', '--priority', '--class', '--surface'],
          });
          const baseDir = resolve(cwd, values.dir ?? '.');
          const engagement = engine.loadEngagement(baseDir);
          const filtered = engagement.checks.filter((c) => {
            if (values['--status'] && c.status !== values['--status']) return false;
            if (values['--priority'] && c.priority !== values['--priority']) return false;
            if (values['--class'] && c.checkClass !== values['--class']) return false;
            if (values['--surface'] && c.surfaceId !== values['--surface']) return false;
            return true;
          });
          emitResult(stdout, values.json === true, { checks: filtered, total: filtered.length }, [
            `Review checks (${filtered.length}):`,
            ...(filtered.length === 0
              ? ['  (none)']
              : filtered.map(
                  (c) =>
                    `  - [${c.status.toUpperCase()}] ${c.id} (${c.priority} score=${c.riskScore})${c.unblockReason ? ` -- blocked: ${c.unblockReason}` : ''}`
                )),
          ]);
          return 0;
        }
        throw new DogfoodCliUsageError(
          `Unknown check subcommand '${sub}'. Use next, set, bulk, or list.`
        );
      }

      case 'coverage': {
        const { values } = parseFlags(rest, {});
        if (values.help) {
          stdout.write(`${usageText()}\n`);
          return 0;
        }
        const baseDir = resolve(cwd, values.dir ?? '.');
        const engagement = engine.loadEngagement(baseDir);
        const summary = engine.computeCoverageSummary(engagement);
        emitResult(stdout, values.json === true, { summary }, [
          engine.formatCoverageScorecardText(engagement),
        ]);
        return 0;
      }

      case 'evidence': {
        const [sub, ...subArgs] = rest;
        if (!sub || sub === '--help' || sub === '-h') {
          stdout.write(`${usageText()}\n`);
          return 0;
        }
        if (sub === 'add') {
          const { values } = parseFlags(subArgs, {
            strings: ['--kind', '--title', '--summary', '--file', '--line', '--command', '--id'],
          });
          if (!values['--kind'] || !values['--title'] || !values['--summary']) {
            throw new DogfoodCliUsageError('evidence add requires --kind, --title, and --summary.');
          }
          const baseDir = resolve(cwd, values.dir ?? '.');
          const input = {
            kind: values['--kind'],
            title: values['--title'],
            summary: values['--summary'],
            now: now(),
          };
          if (values['--id']) input.id = values['--id'];
          if (values['--file']) input.filePath = values['--file'];
          if (values['--line']) input.line = parsePositiveInt(values['--line'], '--line');
          if (values['--command']) input.command = values['--command'];

          const item = engine.withEngagementLock(baseDir, () => {
            const engagement = engine.loadEngagement(baseDir);
            const recorded = engine.addEvidence(engagement, input);
            engine.saveEngagement(baseDir, engagement);
            return recorded;
          });
          emitResult(stdout, values.json === true, { evidence: item }, [
            `Recorded evidence ${item.id} [${item.kind}] ${item.title}`,
          ]);
          return 0;
        }
        if (sub === 'list') {
          const { values } = parseFlags(subArgs, {});
          const baseDir = resolve(cwd, values.dir ?? '.');
          const engagement = engine.loadEngagement(baseDir);
          emitResult(stdout, values.json === true, { evidence: engagement.evidence }, [
            `Recorded evidence (${engagement.evidence.length}):`,
            ...(engagement.evidence.length === 0
              ? ['  (none)']
              : engagement.evidence.map(
                  (e) =>
                    `  - ${e.id} [${e.kind}] ${e.title}${e.filePath ? ` (${e.filePath}${e.line ? `:${e.line}` : ''})` : ''}`
                )),
          ]);
          return 0;
        }
        throw new DogfoodCliUsageError(`Unknown evidence subcommand '${sub}'. Use add or list.`);
      }

      case 'finding': {
        const [sub, ...subArgs] = rest;
        if (!sub || sub === '--help' || sub === '-h') {
          stdout.write(`${usageText()}\n`);
          return 0;
        }
        if (sub === 'add') {
          const { values, multi } = parseFlags(subArgs, {
            strings: [
              '--surface',
              '--class',
              '--severity',
              '--title',
              '--summary',
              '--remediation',
              '--confidence',
              '--file',
              '--line',
              '--recheck-note',
              '--id',
            ],
            booleans: ['--rechecked'],
            multi: ['--evidence'],
          });
          const evidenceIds = splitCommaList(multi['--evidence']);
          if (
            !values['--surface'] ||
            !values['--class'] ||
            !values['--severity'] ||
            !values['--title'] ||
            !values['--summary'] ||
            !values['--remediation'] ||
            evidenceIds.length === 0
          ) {
            throw new DogfoodCliUsageError(
              'finding add requires --surface, --class, --severity, --title, --summary, --remediation, and --evidence <id1,id2>.'
            );
          }
          const baseDir = resolve(cwd, values.dir ?? '.');
          const input = {
            surfaceId: values['--surface'],
            checkClass: values['--class'],
            severity: values['--severity'],
            title: values['--title'],
            verificationSummary: values['--summary'],
            remediation: values['--remediation'],
            evidenceIds,
            rechecked: values['--rechecked'] === true,
            now: now(),
          };
          if (values['--id']) input.id = values['--id'];
          if (values['--confidence']) input.confidence = values['--confidence'];
          if (values['--recheck-note']) input.recheckNote = values['--recheck-note'];
          if (values['--file']) input.filePath = values['--file'];
          if (values['--line']) input.line = parsePositiveInt(values['--line'], '--line');

          const finding = engine.withEngagementLock(baseDir, () => {
            const engagement = engine.loadEngagement(baseDir);
            const recorded = engine.addFinding(engagement, input);
            engine.saveEngagement(baseDir, engagement);
            return recorded;
          });
          emitResult(stdout, values.json === true, { finding }, [
            `Recorded finding ${finding.id} [${finding.severity.toUpperCase()} / ${finding.confidence}] ${finding.title} (${finding.cwe})`,
          ]);
          return 0;
        }
        if (sub === 'list') {
          const { values } = parseFlags(subArgs, {
            strings: ['--severity', '--class'],
          });
          const baseDir = resolve(cwd, values.dir ?? '.');
          const engagement = engine.loadEngagement(baseDir);
          const filtered = engagement.findings.filter((f) => {
            if (values['--severity'] && f.severity !== values['--severity']) return false;
            if (values['--class'] && f.checkClass !== values['--class']) return false;
            return true;
          });
          emitResult(stdout, values.json === true, { findings: filtered, total: filtered.length }, [
            `Recorded findings (${filtered.length}):`,
            ...(filtered.length === 0
              ? ['  (none)']
              : filtered.map(
                  (f) =>
                    `  - ${f.id} [${f.severity.toUpperCase()} | ${f.confidence} | rechecked=${f.rechecked}] ${f.title} (${f.surfaceId} / ${f.checkClass})`
                )),
          ]);
          return 0;
        }
        if (sub === 'recheck') {
          const { values, positionals } = parseFlags(subArgs, {
            strings: ['--note', '--confidence'],
          });
          const findingId = positionals[0];
          if (!findingId || !values['--note']) {
            throw new DogfoodCliUsageError(
              'finding recheck requires <findingId> and --note <text>.'
            );
          }
          const baseDir = resolve(cwd, values.dir ?? '.');
          const opts = { note: values['--note'], now: now() };
          if (values['--confidence']) opts.confidence = values['--confidence'];
          const updated = engine.withEngagementLock(baseDir, () => {
            const engagement = engine.loadEngagement(baseDir);
            const rec = engine.recheckFinding(engagement, findingId, opts);
            engine.saveEngagement(baseDir, engagement);
            return rec;
          });
          emitResult(stdout, values.json === true, { finding: updated }, [
            `Rechecked finding ${updated.id} -> confidence=${updated.confidence} rechecked=true`,
          ]);
          return 0;
        }
        throw new DogfoodCliUsageError(
          `Unknown finding subcommand '${sub}'. Use add, list, or recheck.`
        );
      }

      case 'report': {
        const { values } = parseFlags(rest, {
          strings: ['--format', '--out'],
        });
        if (values.help) {
          stdout.write(`${usageText()}\n`);
          return 0;
        }
        const format = (values['--format'] ?? 'markdown').toLowerCase();
        if (!['markdown', 'json', 'sarif', 'ptaas'].includes(format)) {
          throw new DogfoodCliUsageError(
            `Unsupported report format '${format}'. Use markdown, json, sarif, or ptaas.`
          );
        }
        const baseDir = resolve(cwd, values.dir ?? '.');
        const engagement = engine.loadEngagement(baseDir);
        const ts = now();
        let outputText;
        if (format === 'markdown') {
          outputText = `${engine.generateDogfoodReportMarkdown(engagement, ts)}\n`;
        } else if (format === 'json') {
          outputText = `${JSON.stringify(
            {
              generatedAt: ts,
              engagement,
              coverage: engine.computeCoverageSummary(engagement),
            },
            null,
            2
          )}\n`;
        } else if (format === 'sarif') {
          outputText = `${JSON.stringify(engine.dogfoodToSarif(engagement), null, 2)}\n`;
        } else {
          outputText = `${JSON.stringify(engine.dogfoodToPtaasPayload(engagement, ts), null, 2)}\n`;
        }

        if (values['--out']) {
          const written = writeOutputFileAtomically(resolve(cwd, values['--out']), outputText);
          emitResult(
            stdout,
            values.json === true,
            { format, outPath: written, bytes: Buffer.byteLength(outputText, 'utf8') },
            [`Wrote ${format} report to ${written}`]
          );
        } else {
          stdout.write(outputText);
        }
        return 0;
      }

      default:
        throw new DogfoodCliUsageError(
          `Unknown command '${command}'. Run 'panoptes-dogfood --help' for available commands.`
        );
    }
  } catch (err) {
    if (err instanceof DogfoodCliUsageError) {
      stderr.write(`error: ${err.message}\n`);
      return err.exitCode;
    }
    if (err && typeof err === 'object' && 'code' in err && err.name === 'DogfoodValidationError') {
      stderr.write(`error [${err.code}]: ${err.message}\n`);
      return 1;
    }
    stderr.write(`error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

if (isCommand(import.meta)) {
  runDogfoodCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(`error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    });
}
