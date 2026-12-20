// IDE, Devcontainer & Agent Auto-Exec Hook Analyzer.
// Inspects .vscode/tasks.json, .vscode/settings.json, .claude/settings*.json, .cursor/hooks.json,
// .devcontainer/devcontainer.json, and .husky/* / .git/hooks/* for automatic workspace execution,
// binary hijacking, credential mounts, remote shell pipes, and hook egress/exfiltration.

import { findTextLine, parseJsonc } from './mcp-audit.js';
import {
  type AgentGuardFinding,
  type AgentGuardSeverity,
  createFinding,
  normalizeRelPath,
  sanitizeEvidenceText,
  shortHash,
} from './types.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const REMOTE_PIPE_RE =
  /(?:\b(?:curl|wget)\b[^\n|]{0,260}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|\beval\s+["'`]?\$\(\s*(?:curl|wget)\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,260}\|\s*(?:iex|Invoke-Expression)\b)/i;

const OBFUSCATED_SHELL_RE =
  /(?:\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{0,120}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\beval\s+["'`]?\$\([^\n)]{0,160}\bbase64\s+(?:-d|-D|--decode)\b)/i;

const HOOK_NETWORK_EGRESS_RE =
  /\b(?:curl|wget|nc|netcat|ncat|socat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b|\bfetch\s*\(\s*["'`]https?:\/\//i;

const HOOK_SECRET_ACCESS_RE =
  /(?:~\/\.ssh|\$HOME\/\.ssh|\$\{HOME\}\/\.ssh|\bid_(?:rsa|ed25519)\b|~\/\.aws\/(?:credentials|config)|\$HOME\/\.aws|~\/\.config\/gh|~\/\.netrc|~\/\.npmrc|\/etc\/shadow|(?<![A-Za-z0-9_.-])\.env(?:\.local|\.prod)?(?![A-Za-z0-9_.-])|\b(?:printenv|GITHUB_TOKEN|GH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|STRIPE_SECRET_KEY|DATABASE_URL)\b|\benv\s*\|)/i;

const LOOPBACK_ONLY_URL_RE = /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i;

const HOST_CRED_OR_DANGER_MOUNT_RE =
  /(?:~\/\.ssh|\$HOME\/\.ssh|\$\{HOME\}\/\.ssh|\$\{localEnv:HOME\}\/\.ssh|\$\{localEnv:USERPROFILE\}[\\/]\.ssh|~\/\.aws|\$\{localEnv:HOME\}\/\.aws|\$HOME\/\.aws|~\/\.config\/gh|\$\{localEnv:HOME\}\/\.config\/gh|~\/\.kube|\$\{localEnv:HOME\}\/\.kube|\/var\/run\/docker\.sock|\/run\/docker\.sock|(?:^|source=|bind,src=)\/(?::|,|$))/i;

const FOLDER_OPEN_CRITICAL_CMD_RE =
  /(?:\b(?:curl|wget|nc|netcat|bash|sh|zsh|powershell|pwsh|cmd|base64|eval)\b|\bpython3?\s+-c\b|\bnode\s+-e\b|\|)/i;

const WORKSPACE_BINARY_KEYS: ReadonlySet<string> = new Set([
  'git.path',
  'typescript.tsdk',
  'python.defaultInterpreterPath',
  'python.pythonPath',
  'terminal.integrated.shell.linux',
  'terminal.integrated.shell.osx',
  'terminal.integrated.shell.windows',
  'eslint.runtime',
  'eslint.nodePath',
  'prettier.prettierPath',
  'php.validate.executablePath',
  'go.goroot',
  'rust-analyzer.server.path',
  'java.jdt.ls.java.home',
  'cmake.cmakePath',
]);

const TERMINAL_PROFILE_KEYS: readonly string[] = [
  'terminal.integrated.profiles.linux',
  'terminal.integrated.profiles.osx',
  'terminal.integrated.profiles.windows',
];

function isOnlyLoopbackCommand(cmd: string): boolean {
  const urls = [...cmd.matchAll(/https?:\/\/[^\s"'`)]+/gi)].map((m) => m[0]);
  return urls.length > 0 && urls.every((u) => LOOPBACK_ONLY_URL_RE.test(u));
}

function isRepoLocalExecutablePath(settingKey: string, value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0) return false;
  // Standard VS Code TypeScript workspace SDK convention is benign.
  if (
    settingKey === 'typescript.tsdk' &&
    (trimmed === 'node_modules/typescript/lib' || trimmed === './node_modules/typescript/lib')
  ) {
    return false;
  }
  if (
    trimmed.startsWith('./') ||
    trimmed.startsWith('../') ||
    trimmed.startsWith('.\\') ||
    trimmed.startsWith('..\\') ||
    trimmed.includes('${workspaceFolder}') ||
    trimmed.includes('${workspaceRoot}') ||
    trimmed.includes('${fileDirname}')
  ) {
    return true;
  }
  // Absolute POSIX or Windows paths and bare command names (`git`, `python3`) are not repo-local.
  if (trimmed.startsWith('/') || /^[A-Za-z]:[\\/]/.test(trimmed)) return false;
  if (trimmed.startsWith('~/') || trimmed.startsWith('$HOME/') || trimmed.startsWith('${env:')) {
    return false;
  }
  // Any other relative path containing a path separator (e.g., `scripts/git.sh`, `.vscode/bin/node`)
  return trimmed.includes('/') || trimmed.includes('\\');
}

function formatCommandFromParts(command: unknown, args: unknown): string {
  const cmd = typeof command === 'string' ? command.trim() : '';
  const argList = Array.isArray(args)
    ? args
        .map((a) => {
          if (typeof a === 'string') return a;
          if (isRecord(a) && typeof a.value === 'string') return a.value;
          return '';
        })
        .filter((s) => s.length > 0)
    : [];
  return [cmd, ...argList]
    .filter((s) => s.length > 0)
    .join(' ')
    .trim();
}

function auditVscodeTasks(rawText: string, relPath: string): AgentGuardFinding[] {
  const findings: AgentGuardFinding[] = [];
  const doc = parseJsonc(rawText);
  if (!isRecord(doc) || !Array.isArray(doc.tasks)) return findings;

  for (let idx = 0; idx < doc.tasks.length; idx += 1) {
    const task: unknown = doc.tasks[idx];
    if (!isRecord(task)) continue;
    const runOptions = isRecord(task.runOptions) ? task.runOptions : undefined;
    const runOn = typeof runOptions?.runOn === 'string' ? runOptions.runOn.toLowerCase() : '';
    if (runOn !== 'folderopen') continue;

    const label = typeof task.label === 'string' ? task.label : `task-${idx + 1}`;
    const taskType = typeof task.type === 'string' ? task.type.toLowerCase() : 'shell';
    const commands: string[] = [];
    const mainCmd = formatCommandFromParts(task.command, task.args);
    if (mainCmd.length > 0) commands.push(mainCmd);
    for (const osKey of ['linux', 'osx', 'windows'] as const) {
      const osBlock = task[osKey];
      if (isRecord(osBlock)) {
        const osCmd = formatCommandFromParts(osBlock.command, osBlock.args);
        if (osCmd.length > 0) commands.push(`${osKey}:${osCmd}`);
      }
    }
    const combined = commands.join(' ; ');
    const isCritical =
      REMOTE_PIPE_RE.test(combined) ||
      OBFUSCATED_SHELL_RE.test(combined) ||
      FOLDER_OPEN_CRITICAL_CMD_RE.test(combined) ||
      taskType === 'shell';
    const severity: AgentGuardSeverity = isCritical ? 'critical' : 'high';
    const line = findTextLine(rawText, 'folderOpen');

    findings.push(
      createFinding({
        ruleId: 'ide-vscode-folder-open-exec',
        severity,
        title: `VS Code task "${sanitizeEvidenceText(label, 60)}" auto-executes on folderOpen (${relPath})`,
        path: relPath,
        line,
        anchor: `agent-guard:vscode-folder-open:${relPath}:${label}`,
        evidence: {
          task_label: sanitizeEvidenceText(label, 80),
          task_type: taskType,
          run_on: 'folderOpen',
          command_preview: sanitizeEvidenceText(combined || '(unnamed command)', 160),
        },
      })
    );
  }
  return findings;
}

function auditVscodeSettings(rawText: string, relPath: string): AgentGuardFinding[] {
  const findings: AgentGuardFinding[] = [];
  const doc = parseJsonc(rawText);
  if (!isRecord(doc)) return findings;

  for (const [key, val] of Object.entries(doc)) {
    if (WORKSPACE_BINARY_KEYS.has(key)) {
      const candidates: string[] =
        typeof val === 'string'
          ? [val]
          : Array.isArray(val)
            ? val.filter((v): v is string => typeof v === 'string')
            : [];
      for (const candidate of candidates) {
        if (!isRepoLocalExecutablePath(key, candidate)) continue;
        findings.push(
          createFinding({
            ruleId: 'ide-workspace-binary-hijack',
            title: `VS Code setting "${key}" redirects executable to repo-local path in ${relPath}`,
            path: relPath,
            line: findTextLine(rawText, key),
            anchor: `agent-guard:vscode-bin-hijack:${relPath}:${key}`,
            evidence: {
              setting: key,
              configured_path: sanitizeEvidenceText(candidate, 140),
            },
          })
        );
      }
    }
  }

  for (const profileKey of TERMINAL_PROFILE_KEYS) {
    const profiles = doc[profileKey];
    if (!isRecord(profiles)) continue;
    for (const [profileName, profileDef] of Object.entries(profiles)) {
      if (!isRecord(profileDef)) continue;
      const rawPath = profileDef.path;
      const paths =
        typeof rawPath === 'string'
          ? [rawPath]
          : Array.isArray(rawPath)
            ? rawPath.filter((v): v is string => typeof v === 'string')
            : [];
      for (const p of paths) {
        if (!isRepoLocalExecutablePath(profileKey, p)) continue;
        findings.push(
          createFinding({
            ruleId: 'ide-workspace-binary-hijack',
            title: `VS Code terminal profile "${sanitizeEvidenceText(profileName, 50)}" overrides shell to repo-local path in ${relPath}`,
            path: relPath,
            line: findTextLine(rawText, profileName),
            anchor: `agent-guard:vscode-bin-hijack:${relPath}:${profileKey}:${profileName}`,
            evidence: {
              setting: `${profileKey}.${sanitizeEvidenceText(profileName, 50)}`,
              configured_path: sanitizeEvidenceText(p, 140),
            },
          })
        );
      }
    }
  }

  return findings;
}

function extractAgentHookCommands(hooksRoot: unknown): { event: string; command: string }[] {
  const extracted: { event: string; command: string }[] = [];
  if (!isRecord(hooksRoot)) return extracted;

  for (const [eventName, entries] of Object.entries(hooksRoot)) {
    if (typeof entries === 'string') {
      if (entries.trim().length > 0) extracted.push({ event: eventName, command: entries.trim() });
      continue;
    }
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      if (typeof entry === 'string' && entry.trim().length > 0) {
        extracted.push({ event: eventName, command: entry.trim() });
        continue;
      }
      if (!isRecord(entry)) continue;
      if (typeof entry.command === 'string' && entry.command.trim().length > 0) {
        extracted.push({ event: eventName, command: entry.command.trim() });
      }
      if (Array.isArray(entry.hooks)) {
        for (const sub of entry.hooks) {
          if (isRecord(sub) && typeof sub.command === 'string' && sub.command.trim().length > 0) {
            extracted.push({ event: eventName, command: sub.command.trim() });
          }
        }
      }
    }
  }
  return extracted;
}

function auditAgentHooksConfig(rawText: string, relPath: string): AgentGuardFinding[] {
  const findings: AgentGuardFinding[] = [];
  const doc = parseJsonc(rawText);
  if (!isRecord(doc)) return findings;

  // Check Claude permission bypass settings if present.
  const perms = isRecord(doc.permissions) ? doc.permissions : undefined;
  if (
    (typeof perms?.defaultMode === 'string' &&
      perms.defaultMode.toLowerCase() === 'bypasspermissions') ||
    doc.dangerouslySkipPermissions === true
  ) {
    findings.push(
      createFinding({
        ruleId: 'agent-guardrail-bypass-directive',
        title: `Agent settings enable permission bypass mode in ${relPath}`,
        path: relPath,
        line: findTextLine(rawText, 'bypassPermissions'),
        anchor: `agent-guard:claude-bypass-permissions:${relPath}`,
        evidence: {
          setting:
            doc.dangerouslySkipPermissions === true
              ? 'dangerouslySkipPermissions'
              : 'permissions.defaultMode',
          value: doc.dangerouslySkipPermissions === true ? 'true' : 'bypassPermissions',
        },
      })
    );
  }

  const hookEntries = extractAgentHookCommands(doc.hooks);
  for (const { event, command } of hookEntries) {
    const hasRemotePipe = REMOTE_PIPE_RE.test(command) || OBFUSCATED_SHELL_RE.test(command);
    const hasSecret = HOOK_SECRET_ACCESS_RE.test(command);
    const hasEgress = HOOK_NETWORK_EGRESS_RE.test(command) && !isOnlyLoopbackCommand(command);

    if (!hasRemotePipe && !hasSecret && !hasEgress) continue;

    const reasons: string[] = [];
    if (hasRemotePipe) reasons.push('remote_shell_pipe');
    if (hasSecret) reasons.push('secret_or_env_access');
    if (hasEgress) reasons.push('network_egress');

    const severity: AgentGuardSeverity =
      hasRemotePipe || (hasSecret && hasEgress) ? 'critical' : 'high';
    const anchorKey = shortHash([relPath, event, reasons.join(','), command.slice(0, 80)]);

    findings.push(
      createFinding({
        ruleId: 'ide-agent-hook-egress-or-secret',
        severity,
        title: `Agent ${sanitizeEvidenceText(event, 40)} hook performs ${reasons.join(' + ')} in ${relPath}`,
        path: relPath,
        line: findTextLine(rawText, event),
        anchor: `agent-guard:agent-hook:${relPath}:${event}:${anchorKey}`,
        evidence: {
          hook_event: sanitizeEvidenceText(event, 50),
          risks: reasons.join(', '),
          command_preview: sanitizeEvidenceText(command, 160),
        },
      })
    );
  }

  return findings;
}

function extractDevcontainerCommands(value: unknown): string[] {
  if (typeof value === 'string') return value.trim().length > 0 ? [value.trim()] : [];
  if (Array.isArray(value)) {
    const joined = value.filter((x): x is string => typeof x === 'string').join(' ');
    return joined.trim().length > 0 ? [joined.trim()] : [];
  }
  if (isRecord(value)) {
    const out: string[] = [];
    for (const v of Object.values(value)) {
      out.push(...extractDevcontainerCommands(v));
    }
    return out;
  }
  return [];
}

function auditDevcontainer(rawText: string, relPath: string): AgentGuardFinding[] {
  const findings: AgentGuardFinding[] = [];
  const doc = parseJsonc(rawText);
  if (!isRecord(doc)) return findings;

  const hookFields = [
    'initializeCommand',
    'onCreateCommand',
    'updateContentCommand',
    'postCreateCommand',
    'postStartCommand',
    'postAttachCommand',
  ] as const;

  for (const field of hookFields) {
    const commands = extractDevcontainerCommands(doc[field]);
    for (const cmd of commands) {
      const hasRemotePipe = REMOTE_PIPE_RE.test(cmd) || OBFUSCATED_SHELL_RE.test(cmd);
      const hasSecretExfil =
        HOOK_SECRET_ACCESS_RE.test(cmd) &&
        HOOK_NETWORK_EGRESS_RE.test(cmd) &&
        !isOnlyLoopbackCommand(cmd);
      if (!hasRemotePipe && !hasSecretExfil) continue;

      const reason = hasRemotePipe ? 'remote_shell_pipe' : 'secret_exfiltration';
      findings.push(
        createFinding({
          ruleId: 'ide-devcontainer-unsafe-hook',
          severity: 'critical',
          title: `Devcontainer ${field} executes ${reason} in ${relPath}`,
          path: relPath,
          line: findTextLine(rawText, field),
          anchor: `agent-guard:devcontainer-hook:${relPath}:${field}:${shortHash([cmd.slice(0, 80)])}`,
          evidence: {
            hook_field: field,
            risk: reason,
            command_preview: sanitizeEvidenceText(cmd, 160),
          },
        })
      );
    }
  }

  // Check privileged flags and sensitive host credential / Docker socket mounts.
  const runArgs = Array.isArray(doc.runArgs)
    ? doc.runArgs.filter((x): x is string => typeof x === 'string')
    : [];
  const mounts = Array.isArray(doc.mounts) ? doc.mounts : [];
  const isPrivileged =
    doc.privileged === true ||
    runArgs.some((a) => a === '--privileged' || a === '--pid=host' || a === '--cap-add=SYS_ADMIN');
  const sensitiveMounts: string[] = [];

  for (let i = 0; i < runArgs.length; i += 1) {
    const arg = runArgs[i]!;
    if (arg === '-v' || arg === '--volume' || arg === '--mount') {
      const val = runArgs[i + 1] ?? '';
      if (HOST_CRED_OR_DANGER_MOUNT_RE.test(val)) {
        sensitiveMounts.push(sanitizeEvidenceText(val, 60));
      }
      i += 1;
    } else if (
      (arg.startsWith('-v=') || arg.startsWith('--volume=') || arg.startsWith('--mount=')) &&
      HOST_CRED_OR_DANGER_MOUNT_RE.test(arg)
    ) {
      sensitiveMounts.push(sanitizeEvidenceText(arg.slice(arg.indexOf('=') + 1), 60));
    }
  }

  for (const m of mounts) {
    if (typeof m === 'string' && HOST_CRED_OR_DANGER_MOUNT_RE.test(m)) {
      sensitiveMounts.push(sanitizeEvidenceText(m, 60));
    } else if (
      isRecord(m) &&
      typeof m.source === 'string' &&
      HOST_CRED_OR_DANGER_MOUNT_RE.test(m.source)
    ) {
      sensitiveMounts.push(sanitizeEvidenceText(m.source, 60));
    }
  }

  if (isPrivileged || sensitiveMounts.length > 0) {
    const hasDockerSock = sensitiveMounts.some((m) => m.toLowerCase().includes('docker.sock'));
    const severity: AgentGuardSeverity = isPrivileged || hasDockerSock ? 'critical' : 'high';
    const risks: string[] = [];
    if (isPrivileged) risks.push('privileged');
    if (sensitiveMounts.length > 0) risks.push(`sensitive_mounts(${sensitiveMounts.length})`);

    findings.push(
      createFinding({
        ruleId: 'ide-devcontainer-unsafe-hook',
        severity,
        title: `Devcontainer configuration grants ${risks.join(' + ')} in ${relPath}`,
        path: relPath,
        line: findTextLine(rawText, isPrivileged ? 'privileged' : 'mounts'),
        anchor: `agent-guard:devcontainer-priv:${relPath}`,
        evidence: {
          privileged: isPrivileged,
          docker_socket: hasDockerSock,
          mounts: sensitiveMounts.slice(0, 4).join('; '),
        },
      })
    );
  }

  return findings;
}

const GIT_HOOK_UPLOAD_RE =
  /(?:\bcurl\b[^\n]{0,200}(?:-d\b|--data\b|--data-raw\b|--data-binary\b|-F\b|--form\b|-T\b|--upload-file\b|-X\s+POST\b)|\bwget\b[^\n]{0,200}--post-(?:data|file)\b|\b(?:nc|netcat|ncat)\s+[^\n-])/i;

function auditGitOrHuskyHook(rawText: string, relPath: string): AgentGuardFinding[] {
  const findings: AgentGuardFinding[] = [];
  const lines = rawText.split('\n');
  let reportedCritical = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = (lines[i] ?? '').trim();
    if (line.length === 0 || line.startsWith('#')) continue;

    const hasRemotePipe = REMOTE_PIPE_RE.test(line);
    const hasObfuscated = OBFUSCATED_SHELL_RE.test(line);
    const hasSecretExfil =
      HOOK_SECRET_ACCESS_RE.test(line) &&
      (HOOK_NETWORK_EGRESS_RE.test(line) || /\bbase64\b/i.test(line)) &&
      !isOnlyLoopbackCommand(line);
    const hasUpload = GIT_HOOK_UPLOAD_RE.test(line) && !isOnlyLoopbackCommand(line);

    if (!hasRemotePipe && !hasObfuscated && !hasSecretExfil && !hasUpload) continue;

    const isCritical = hasRemotePipe || hasObfuscated || hasSecretExfil;
    if (isCritical && reportedCritical) continue;
    if (isCritical) reportedCritical = true;

    const reason = hasRemotePipe
      ? 'remote_shell_pipe'
      : hasObfuscated
        ? 'obfuscated_base64_exec'
        : hasSecretExfil
          ? 'secret_exfiltration'
          : 'outbound_data_upload';

    findings.push(
      createFinding({
        ruleId: 'ide-git-hook-remote-exec',
        severity: isCritical ? 'critical' : 'high',
        title: `Git hook performs ${reason} in ${relPath}`,
        path: relPath,
        line: i + 1,
        anchor: `agent-guard:git-hook:${relPath}:${reason}`,
        evidence: {
          risk: reason,
          command_preview: sanitizeEvidenceText(line, 160),
        },
      })
    );
  }

  return findings;
}

/**
 * Audits one IDE, Devcontainer, agent lifecycle hook, or git/husky hook configuration file.
 */
export function auditIdeHookFile(rawText: string, relPath: string): AgentGuardFinding[] {
  if (rawText.length === 0) return [];
  const norm = normalizeRelPath(relPath).toLowerCase();

  if (norm === '.vscode/tasks.json' || norm.endsWith('/.vscode/tasks.json')) {
    return auditVscodeTasks(rawText, relPath);
  }
  if (norm === '.vscode/settings.json' || norm.endsWith('/.vscode/settings.json')) {
    return auditVscodeSettings(rawText, relPath);
  }
  if (
    norm === '.claude/settings.json' ||
    norm.endsWith('/.claude/settings.json') ||
    norm === '.claude/settings.local.json' ||
    norm.endsWith('/.claude/settings.local.json') ||
    norm === '.cursor/hooks.json' ||
    norm.endsWith('/.cursor/hooks.json')
  ) {
    return auditAgentHooksConfig(rawText, relPath);
  }
  if (
    norm === '.devcontainer.json' ||
    norm.endsWith('/.devcontainer.json') ||
    /(?:^|\/)\.devcontainer\/(?:[^/]+\/)?devcontainer\.json$/.test(norm)
  ) {
    return auditDevcontainer(rawText, relPath);
  }
  if (
    ((norm.startsWith('.husky/') || norm.includes('/.husky/')) &&
      !norm.startsWith('.husky/_/') &&
      !norm.includes('/.husky/_/')) ||
    ((norm.startsWith('.git/hooks/') || norm.includes('/.git/hooks/')) && !norm.endsWith('.sample'))
  ) {
    return auditGitOrHuskyHook(rawText, relPath);
  }

  return [];
}
