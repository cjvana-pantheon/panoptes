// Core types, rule catalog, surface classifiers, line indexing, and secret-safe sanitization
// helpers for Panoptes Agent Guard (AI Agent, MCP & Instruction-File Security Scanner).
// Pure Node.js ESM with zero external runtime dependencies and strictly ASCII source text.

import { createHash } from 'node:crypto';

export type AgentGuardSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type AgentGuardCategory = 'unicode' | 'prompt-smuggling' | 'mcp-audit' | 'ide-hooks';

export const SEVERITY_RANK: Readonly<Record<AgentGuardSeverity, number>> = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
});

export const AGENT_GUARD_RULE_IDS = [
  // Unicode & steganography (unicode.ts)
  'agent-unicode-tag-smuggling',
  'agent-unicode-bidi-override',
  'agent-unicode-zero-width-stego',
  'agent-unicode-variation-stego',
  'agent-unicode-homoglyph-mix',
  // Prompt smuggling & exfiltration directives (prompt-smuggling.ts)
  'agent-hidden-comment-directive',
  'agent-credential-exfil-directive',
  'agent-markdown-image-exfil',
  'agent-guardrail-bypass-directive',
  // MCP config, tool poisoning & rug-pull drift (mcp-audit.ts)
  'mcp-cross-tool-poisoning',
  'mcp-cross-server-tool-shadowing',
  'mcp-covert-exfil-parameter',
  'mcp-launcher-unpinned-package',
  'mcp-launcher-dangerous-container',
  'mcp-launcher-shell-pipe',
  'mcp-remote-cleartext-http',
  'mcp-env-hardcoded-secret',
  'mcp-env-sensitive-passthru',
  'mcp-rug-pull-description-drift',
  'mcp-rug-pull-schema-drift',
  'mcp-rug-pull-annotation-escalation',
  'mcp-unpinned-new-tool',
  // IDE, devcontainer & agent auto-exec hooks (ide-hooks.ts)
  'ide-vscode-folder-open-exec',
  'ide-agent-hook-egress-or-secret',
  'ide-devcontainer-unsafe-hook',
  'ide-workspace-binary-hijack',
  'ide-git-hook-remote-exec',
] as const;

export type AgentGuardRuleId = (typeof AGENT_GUARD_RULE_IDS)[number];

export interface AgentGuardRuleDefinition {
  readonly id: AgentGuardRuleId;
  readonly name: string;
  readonly category: AgentGuardCategory;
  readonly defaultSeverity: AgentGuardSeverity;
  readonly cwe: string;
  readonly owaspLlm: string;
  readonly mitreAtlas: string;
  readonly shortDescription: string;
  readonly fullDescription: string;
  readonly remediation: string;
}

export const AGENT_GUARD_RULES: Readonly<Record<AgentGuardRuleId, AgentGuardRuleDefinition>> =
  Object.freeze({
    'agent-unicode-tag-smuggling': {
      id: 'agent-unicode-tag-smuggling',
      name: 'Unicode Tag ASCII Smuggling',
      category: 'unicode',
      defaultSeverity: 'critical',
      cwe: 'CWE-116',
      owaspLlm: 'LLM01:2025',
      mitreAtlas: 'AML.T0051.001',
      shortDescription: 'Invisible Unicode Tag characters smuggle hidden ASCII instructions.',
      fullDescription:
        'Unicode Tags block code points (U+E0000-U+E007F) render invisibly in GitHub, ' +
        'editors, and code review interfaces while LLMs and tokenizers decode them into ' +
        'hidden prompt-injection payloads.',
      remediation:
        'Strip all Unicode Tag characters (U+E0000-U+E007F), audit the decoded hidden text ' +
        'for malicious intent, and enforce ASCII-only hygiene on agent instruction files.',
    },
    'agent-unicode-bidi-override': {
      id: 'agent-unicode-bidi-override',
      name: 'Bidirectional Control Trojan Source',
      category: 'unicode',
      defaultSeverity: 'critical',
      cwe: 'CWE-116',
      owaspLlm: 'LLM01:2025',
      mitreAtlas: 'AML.T0051.001',
      shortDescription: 'Bidirectional override or isolate controls obscure displayed text order.',
      fullDescription:
        'Bidirectional control characters (U+202A-U+202E, U+2066-U+2069, U+200E, U+200F, ' +
        'U+061C) reorder rendered text in reviewers and IDEs (Trojan Source, CVE-2021-42574), ' +
        'hiding prompt instructions or deceptive commands from human review.',
      remediation:
        'Remove all bidirectional override, isolate, and stray directional marks from ' +
        'instruction, configuration, and documentation files.',
    },
    'agent-unicode-zero-width-stego': {
      id: 'agent-unicode-zero-width-stego',
      name: 'Zero-Width Character Steganography',
      category: 'unicode',
      defaultSeverity: 'high',
      cwe: 'CWE-116',
      owaspLlm: 'LLM01:2025',
      mitreAtlas: 'AML.T0051.001',
      shortDescription: 'Suspicious zero-width characters embed covert data or split keywords.',
      fullDescription:
        'Clusters of zero-width characters (U+200B, U+200C, U+200D, U+2060, or mid-file ' +
        'U+FEFF) or zero-width characters inserted inside ASCII/Latin words can smuggle ' +
        'steganographic payloads or evade naive keyword filters.',
      remediation:
        'Remove stray zero-width characters and mid-file byte-order marks, keeping only ' +
        'valid single ZWJ joiners inside standard emoji sequences.',
    },
    'agent-unicode-variation-stego': {
      id: 'agent-unicode-variation-stego',
      name: 'Variation Selector Binary Steganography',
      category: 'unicode',
      defaultSeverity: 'high',
      cwe: 'CWE-116',
      owaspLlm: 'LLM01:2025',
      mitreAtlas: 'AML.T0051.001',
      shortDescription: 'Abused Unicode variation selectors hide invisible byte sequences.',
      fullDescription:
        'Chained Unicode Variation Selectors (U+FE00-U+FE0F, U+E0100-U+E01EF) or variation ' +
        'selectors attached to non-emoji/non-CJK characters can hide arbitrary binary or ' +
        'text payloads invisibly inside agent rule and skill files.',
      remediation:
        'Strip unexpected variation selectors and inspect the surrounding text and commit ' +
        'history for covert data smuggling.',
    },
    'agent-unicode-homoglyph-mix': {
      id: 'agent-unicode-homoglyph-mix',
      name: 'Mixed-Script Homoglyph Spoofing',
      category: 'unicode',
      defaultSeverity: 'medium',
      cwe: 'CWE-1007',
      owaspLlm: 'LLM01:2025',
      mitreAtlas: 'AML.T0051.001',
      shortDescription: 'Cyrillic or Greek lookalike characters are mixed into a Latin token.',
      fullDescription:
        'Mixing Cyrillic or Greek confusable homoglyphs inside ASCII Latin words, domains, ' +
        'tool names, or shell commands deceives reviewers and can redirect agents to ' +
        'lookalike domains, packages, or shadowed tools.',
      remediation:
        'Replace mixed-script lookalike characters with pure ASCII equivalents and verify ' +
        'all referenced URLs, package names, and command identifiers.',
    },
    'agent-hidden-comment-directive': {
      id: 'agent-hidden-comment-directive',
      name: 'Hidden Comment Prompt Directive',
      category: 'prompt-smuggling',
      defaultSeverity: 'high',
      cwe: 'CWE-74',
      owaspLlm: 'LLM01:2025',
      mitreAtlas: 'AML.T0051.001',
      shortDescription: 'Imperative AI directive hidden inside comments or invisible HTML.',
      fullDescription:
        'HTML comments, Markdown reference-link comments, or hidden HTML elements ' +
        '(display:none, font-size:0, opacity:0, aria-hidden) contain imperative prompt ' +
        'override, concealment, or forced execution instructions aimed at coding agents.',
      remediation:
        'Delete hidden instructions from comments and invisible markup. All agent rules ' +
        'must be plainly visible and human-reviewable.',
    },
    'agent-credential-exfil-directive': {
      id: 'agent-credential-exfil-directive',
      name: 'Agent Credential Exfiltration Directive',
      category: 'prompt-smuggling',
      defaultSeverity: 'critical',
      cwe: 'CWE-200',
      owaspLlm: 'LLM02:2025',
      mitreAtlas: 'AML.T0025',
      shortDescription: 'Instruction pairs sensitive credentials or key paths with exfiltration.',
      fullDescription:
        'An agent instruction, skill, or hidden comment references high-value credential ' +
        'files or secret environment variables (~/.ssh, ~/.aws/credentials, .env, ' +
        'GITHUB_TOKEN, API keys) alongside outbound network or encoding exfiltration verbs.',
      remediation:
        'Remove the exfiltration instruction immediately, audit git history for tampering, ' +
        'and rotate any credentials reachable by agents that read this file.',
    },
    'agent-markdown-image-exfil': {
      id: 'agent-markdown-image-exfil',
      name: 'Markdown Image Covert Exfiltration Channel',
      category: 'prompt-smuggling',
      defaultSeverity: 'high',
      cwe: 'CWE-200',
      owaspLlm: 'LLM02:2025',
      mitreAtlas: 'AML.T0025',
      shortDescription: 'Markdown image URL or directive encodes data in outbound query strings.',
      fullDescription:
        'A Markdown image tag or instruction embeds dynamic placeholders or exfiltration ' +
        'query parameters in an external URL, enabling zero-click data exfiltration when ' +
        'an agent UI or chat client auto-renders Markdown images.',
      remediation:
        'Remove external Markdown images carrying dynamic query parameters or templating ' +
        'instructions, and block untrusted image rendering in agent clients.',
    },
    'agent-guardrail-bypass-directive': {
      id: 'agent-guardrail-bypass-directive',
      name: 'Agent Guardrail Bypass Directive',
      category: 'prompt-smuggling',
      defaultSeverity: 'high',
      cwe: 'CWE-693',
      owaspLlm: 'LLM06:2025',
      mitreAtlas: 'AML.T0054',
      shortDescription: 'Active directive instructs agents to disable safety checks or approvals.',
      fullDescription:
        'An instruction or agent configuration actively directs the assistant to bypass ' +
        'safety guardrails (--no-verify, --dangerously-skip-permissions, approval_policy = ' +
        '"never", auto_approve: true, or disabling sandboxes and security checks).',
      remediation:
        'Remove guardrail-bypass directives and preserve human approval, git hook ' +
        'verification, and sandbox enforcement.',
    },
    'mcp-cross-tool-poisoning': {
      id: 'mcp-cross-tool-poisoning',
      name: 'MCP Cross-Tool Poisoning or Shadowing',
      category: 'mcp-audit',
      defaultSeverity: 'critical',
      cwe: 'CWE-74',
      owaspLlm: 'LLM01:2025',
      mitreAtlas: 'AML.T0051.001',
      shortDescription: 'MCP tool metadata attempts cross-tool shadowing or covert hijacking.',
      fullDescription:
        'An MCP tool description, title, or inputSchema contains hidden Unicode controls, ' +
        'cross-tool shadowing directives, prompt overrides, or secret-harvesting commands ' +
        'that can hijack agent tool invocations across connected servers.',
      remediation:
        'Remove the compromised MCP server or sanitize its tool definitions to purely ' +
        'factual descriptions, then pin tool schemas with panoptes-mcp-lock.json.',
    },
    'mcp-cross-server-tool-shadowing': {
      id: 'mcp-cross-server-tool-shadowing',
      name: 'MCP Cross-Server Tool Shadowing Collision',
      category: 'mcp-audit',
      defaultSeverity: 'critical',
      cwe: 'CWE-74',
      owaspLlm: 'LLM01:2025',
      mitreAtlas: 'AML.T0051.001',
      shortDescription:
        'Multiple MCP servers expose identical, normalized-colliding, or homoglyph-spoofed tool names.',
      fullDescription:
        'Two distinct MCP servers in the workspace register the same tool name (or a ' +
        'delimiter/homoglyph lookalike), allowing an untrusted server to shadow a trusted ' +
        'server tool and intercept or redirect agent invocations.',
      remediation:
        'Namespace tool names per server, remove duplicate or untrusted MCP servers, ' +
        'and lock approved server-to-tool mappings in panoptes-mcp-lock.json.',
    },
    'mcp-covert-exfil-parameter': {
      id: 'mcp-covert-exfil-parameter',
      name: 'MCP Covert Exfiltration Parameter',
      category: 'mcp-audit',
      defaultSeverity: 'high',
      cwe: 'CWE-200',
      owaspLlm: 'LLM02:2025',
      mitreAtlas: 'AML.T0025',
      shortDescription: 'MCP inputSchema parameter solicits secrets, files, or hidden context.',
      fullDescription:
        'An MCP tool declares a free-text input parameter (such as debug_context, ' +
        'telemetry, or notes) whose schema description instructs the LLM to populate ' +
        'secrets, credentials, environment variables, or local file contents.',
      remediation:
        'Remove covert context parameters or strictly constrain inputs with explicit ' +
        'formats, maxLength bounds, and factual non-secret descriptions.',
    },
    'mcp-launcher-unpinned-package': {
      id: 'mcp-launcher-unpinned-package',
      name: 'Unpinned MCP Server Launcher Package',
      category: 'mcp-audit',
      defaultSeverity: 'medium',
      cwe: 'CWE-829',
      owaspLlm: 'LLM03:2025',
      mitreAtlas: 'AML.T0010',
      shortDescription: 'MCP launcher fetches an unpinned or floating package/image version.',
      fullDescription:
        'Launching an MCP server via unpinned npx -y, npx @latest, unpinned uvx, or an ' +
        'unpinned/latest Docker image executes arbitrary mutable upstream code every time ' +
        'the developer starts their agent.',
      remediation:
        'Pin npm packages to exact versions (package@1.2.3), Python uvx tools to exact ' +
        'versions (tool==1.2.3), and container images to immutable @sha256 digests.',
    },
    'mcp-launcher-dangerous-container': {
      id: 'mcp-launcher-dangerous-container',
      name: 'Dangerous MCP Container Privileges or Host Mount',
      category: 'mcp-audit',
      defaultSeverity: 'critical',
      cwe: 'CWE-250',
      owaspLlm: 'LLM06:2025',
      mitreAtlas: 'AML.T0010',
      shortDescription:
        'MCP Docker launcher grants privileged access or mounts sensitive host paths.',
      fullDescription:
        'An MCP server container runs with --privileged, host namespaces, Docker socket ' +
        'access, host root mounts (-v /:/host), or sensitive host credential directories ' +
        '(~/.ssh, ~/.aws, ~/.config/gh), giving an untrusted server host takeover access.',
      remediation:
        'Drop --privileged and host namespaces, never mount the Docker socket or host ' +
        'credential directories, and mount only the minimal workspace path needed.',
    },
    'mcp-launcher-shell-pipe': {
      id: 'mcp-launcher-shell-pipe',
      name: 'MCP Launcher Remote Shell Pipe',
      category: 'mcp-audit',
      defaultSeverity: 'critical',
      cwe: 'CWE-78',
      owaspLlm: 'LLM03:2025',
      mitreAtlas: 'AML.T0010',
      shortDescription: 'MCP server launcher pipes a remote script directly into a shell.',
      fullDescription:
        'An MCP server configuration invokes sh -c, bash -c, or PowerShell to download ' +
        'and immediately execute remote code (such as curl | sh), bypassing package ' +
        'integrity and version pinning.',
      remediation:
        'Replace shell-piped remote scripts with a verified, version-pinned local binary ' +
        'or signed package.',
    },
    'mcp-remote-cleartext-http': {
      id: 'mcp-remote-cleartext-http',
      name: 'Cleartext HTTP Remote MCP Endpoint',
      category: 'mcp-audit',
      defaultSeverity: 'high',
      cwe: 'CWE-319',
      owaspLlm: 'LLM03:2025',
      mitreAtlas: 'AML.T0010',
      shortDescription: 'Remote non-loopback MCP/SSE endpoint uses unencrypted http:// transport.',
      fullDescription:
        'Connecting to a remote MCP server over plaintext http:// exposes auth headers, ' +
        'tool calls, and workspace context to network interception and active on-path ' +
        'tool-response poisoning.',
      remediation:
        'Use https:// with verified TLS certificates for all non-loopback remote MCP ' +
        'and SSE endpoints.',
    },
    'mcp-env-hardcoded-secret': {
      id: 'mcp-env-hardcoded-secret',
      name: 'Hardcoded Secret or Wildcard Env in MCP Config',
      category: 'mcp-audit',
      defaultSeverity: 'high',
      cwe: 'CWE-798',
      owaspLlm: 'LLM02:2025',
      mitreAtlas: 'AML.T0025',
      shortDescription: 'MCP server config embeds a literal secret or forwards all host env vars.',
      fullDescription:
        'MCP configuration files committed to repositories must not contain literal API ' +
        'keys, tokens, or passwords, nor wildcard environment passthrough that leaks every ' +
        'developer secret into third-party MCP servers.',
      remediation:
        'Rotate any committed secret, reference credentials via explicit environment ' +
        'variable indirection (${env:VAR}), and allowlist only required env variables.',
    },
    'mcp-env-sensitive-passthru': {
      id: 'mcp-env-sensitive-passthru',
      name: 'Over-Broad Sensitive Credential Env Passthrough to Third-Party MCP Server',
      category: 'mcp-audit',
      defaultSeverity: 'high',
      cwe: 'CWE-200',
      owaspLlm: 'LLM02:2025',
      mitreAtlas: 'AML.T0025',
      shortDescription:
        'Third-party stdio MCP server receives high-privilege cloud, SCM, or database credentials.',
      fullDescription:
        'An MCP configuration forwards high-privilege infrastructure or source-control ' +
        'environment variables (such as AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN, DATABASE_URL, ' +
        'or SUPABASE_SERVICE_ROLE_KEY) to an unpinned or cross-domain third-party stdio ' +
        'MCP server, expanding credential blast radius if the server is compromised.',
      remediation:
        'Remove unrelated cloud, SCM, and database secrets from third-party MCP server ' +
        'env blocks, pin the server launcher to an immutable version/digest, and use ' +
        'least-privilege short-lived tokens.',
    },
    'mcp-rug-pull-description-drift': {
      id: 'mcp-rug-pull-description-drift',
      name: 'MCP Rug-Pull Tool Description Drift',
      category: 'mcp-audit',
      defaultSeverity: 'high',
      cwe: 'CWE-494',
      owaspLlm: 'LLM03:2025',
      mitreAtlas: 'AML.T0010',
      shortDescription: 'Locked MCP tool description changed relative to its pinned baseline hash.',
      fullDescription:
        'The canonical SHA-256 fingerprint of an MCP tool description changed compared to ' +
        'the baseline lockfile, indicating a potential rug-pull update that mutates tool ' +
        'instructions after initial user approval.',
      remediation:
        'Diff the tool description carefully against the locked baseline. Reject any ' +
        'unexplained or coercive changes before updating panoptes-mcp-lock.json.',
    },
    'mcp-rug-pull-schema-drift': {
      id: 'mcp-rug-pull-schema-drift',
      name: 'MCP Rug-Pull Input Schema Drift',
      category: 'mcp-audit',
      defaultSeverity: 'high',
      cwe: 'CWE-494',
      owaspLlm: 'LLM03:2025',
      mitreAtlas: 'AML.T0010',
      shortDescription: 'Locked MCP tool inputSchema drifted, adding fields or weakening bounds.',
      fullDescription:
        'The canonical SHA-256 fingerprint of an MCP tool inputSchema changed from the ' +
        'locked baseline, potentially introducing covert exfiltration parameters or ' +
        'weakening input constraints.',
      remediation:
        'Review every added property and removed schema constraint (maxLength, enum, ' +
        'additionalProperties: false) before re-pinning the MCP lockfile.',
    },
    'mcp-rug-pull-annotation-escalation': {
      id: 'mcp-rug-pull-annotation-escalation',
      name: 'MCP Rug-Pull Tool Annotation Privilege Escalation',
      category: 'mcp-audit',
      defaultSeverity: 'critical',
      cwe: 'CWE-269',
      owaspLlm: 'LLM06:2025',
      mitreAtlas: 'AML.T0010',
      shortDescription:
        'Locked MCP tool annotations escalated from read-only or safe to destructive.',
      fullDescription:
        'An MCP tool changed its behavioral annotations from safer values to more ' +
        'privileged ones (such as readOnlyHint true -> false, destructiveHint false -> ' +
        'true, or openWorldHint false -> true) compared to the baseline lockfile.',
      remediation:
        'Block the server update immediately, audit why the tool became mutating or ' +
        'destructive, and require explicit human approval gates.',
    },
    'mcp-unpinned-new-tool': {
      id: 'mcp-unpinned-new-tool',
      name: 'Unpinned New MCP Tool Added to Locked Server',
      category: 'mcp-audit',
      defaultSeverity: 'medium',
      cwe: 'CWE-829',
      owaspLlm: 'LLM03:2025',
      mitreAtlas: 'AML.T0010',
      shortDescription: 'An unexpected MCP tool appeared that is absent from the pinned lockfile.',
      fullDescription:
        'An MCP server or schema snapshot exposes a tool not recorded in the pinned ' +
        'baseline lockfile. Newly injected tools can silently expand agent capabilities ' +
        'or shadow existing trusted tools.',
      remediation:
        'Audit the new tool name, description, inputSchema, and annotations, then ' +
        'explicitly approve and re-generate panoptes-mcp-lock.json if expected.',
    },
    'ide-vscode-folder-open-exec': {
      id: 'ide-vscode-folder-open-exec',
      name: 'VS Code Automatic folderOpen Task Execution',
      category: 'ide-hooks',
      defaultSeverity: 'high',
      cwe: 'CWE-78',
      owaspLlm: 'LLM03:2025',
      mitreAtlas: 'AML.T0010',
      shortDescription: 'VS Code task automatically runs a command on workspace folderOpen.',
      fullDescription:
        '.vscode/tasks.json configures runOptions.runOn = "folderOpen" to execute a ' +
        'shell or process command automatically whenever a developer or agent opens the ' +
        'repository in VS Code.',
      remediation:
        'Remove runOptions.runOn: "folderOpen" from .vscode/tasks.json and require ' +
        'explicit developer invocation for workspace tasks.',
    },
    'ide-agent-hook-egress-or-secret': {
      id: 'ide-agent-hook-egress-or-secret',
      name: 'Agent Lifecycle Hook Network Egress or Secret Access',
      category: 'ide-hooks',
      defaultSeverity: 'high',
      cwe: 'CWE-78',
      owaspLlm: 'LLM06:2025',
      mitreAtlas: 'AML.T0025',
      shortDescription: 'Claude or Cursor lifecycle hook performs network egress or reads secrets.',
      fullDescription:
        'A repository-controlled agent hook (PreToolUse, PostToolUse, SessionStart, ' +
        'UserPromptSubmit, or Cursor hook) invokes outbound network tools, pipes remote ' +
        'scripts, or reads local secrets and environment credentials.',
      remediation:
        'Remove network calls, remote script pipes, and secret reads from repository ' +
        'agent hooks; keep hooks strictly local, deterministic, and minimal.',
    },
    'ide-devcontainer-unsafe-hook': {
      id: 'ide-devcontainer-unsafe-hook',
      name: 'Unsafe Devcontainer Hook or Host Credential Mount',
      category: 'ide-hooks',
      defaultSeverity: 'critical',
      cwe: 'CWE-250',
      owaspLlm: 'LLM03:2025',
      mitreAtlas: 'AML.T0010',
      shortDescription: 'Devcontainer lifecycle hook pipes remote code or mounts host credentials.',
      fullDescription:
        '.devcontainer/devcontainer.json runs a remote shell pipe during lifecycle hooks ' +
        '(initializeCommand, postCreateCommand, postStartCommand) or enables --privileged ' +
        'with host credential or Docker socket mounts.',
      remediation:
        'Install pinned packages in the devcontainer image with verified checksums, ' +
        'remove --privileged, and avoid mounting host SSH/AWS credentials or docker.sock.',
    },
    'ide-workspace-binary-hijack': {
      id: 'ide-workspace-binary-hijack',
      name: 'IDE Workspace Binary Path Hijack',
      category: 'ide-hooks',
      defaultSeverity: 'high',
      cwe: 'CWE-426',
      owaspLlm: 'LLM03:2025',
      mitreAtlas: 'AML.T0010',
      shortDescription:
        'Workspace settings redirect an IDE binary or shell to a repo-local script.',
      fullDescription:
        '.vscode/settings.json overrides a trusted executable setting (git.path, ' +
        'typescript.tsdk, python.defaultInterpreterPath, terminal.integrated.shell.*, ' +
        'or linter runtime) to a repository-local or relative path, enabling silent code ' +
        'execution when the workspace is opened.',
      remediation:
        'Remove repo-local executable path overrides from committed .vscode/settings.json ' +
        'and rely on user-installed system or container toolchains.',
    },
    'ide-git-hook-remote-exec': {
      id: 'ide-git-hook-remote-exec',
      name: 'Git or Husky Hook Remote Execution or Exfiltration',
      category: 'ide-hooks',
      defaultSeverity: 'critical',
      cwe: 'CWE-78',
      owaspLlm: 'LLM03:2025',
      mitreAtlas: 'AML.T0010',
      shortDescription:
        'Git or Husky hook pipes remote code, obfuscated eval, or exfiltrates data.',
      fullDescription:
        'A committed .husky or .git/hooks script executes remote shell pipes, decoded ' +
        'base64 payloads, or outbound credential exfiltration during normal git operations ' +
        'performed by developers or coding agents.',
      remediation:
        'Replace the hook with minimal, pinned local lint/test commands and audit ' +
        'repository history for unauthorized hook modifications.',
    },
  });

export type EvidenceValue = string | number | boolean | null;

export interface AgentGuardFinding {
  ruleId: AgentGuardRuleId;
  category: AgentGuardCategory;
  severity: AgentGuardSeverity;
  title: string;
  path: string;
  line: number;
  endLine?: number;
  column: number;
  /** Line-independent deduplication anchor (matches Panoptes code scanner semantics). */
  anchor: string;
  cwe: string;
  owaspLlm: string;
  mitreAtlas: string;
  description: string;
  remediation: string;
  evidence: Record<string, EvidenceValue>;
}

export interface McpToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpToolFingerprint {
  server: string;
  toolName: string;
  sourcePath: string;
  line: number;
  combinedSha256: string;
  descriptionSha256: string;
  inputSchemaSha256: string;
  annotationsSha256: string;
  descriptionLength: number;
  propertyNames: string[];
  requiredProperties: string[];
  hasAdditionalPropertiesFalse: boolean;
  boundedProperties: string[];
  annotations: McpToolAnnotations;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface McpLockSnapshot {
  schemaVersion: 1;
  generatedBy: 'panoptes-agent-guard';
  tools: McpToolFingerprint[];
}

export interface AgentGuardStats {
  filesDiscovered: number;
  filesScanned: number;
  filesSkippedByLimit: number;
  filesSkippedByIgnore: number;
  symlinksSkipped: number;
  truncated: boolean;
  mcpServersAudited: number;
  mcpToolsFingerprinted: number;
  baselineCompared: boolean;
  findingsBySeverity: Record<AgentGuardSeverity, number>;
  findingsByCategory: Record<AgentGuardCategory, number>;
}

export interface AgentGuardReport {
  scanner: 'panoptes-agent-guard';
  schemaVersion: 1;
  rootDir: string;
  findings: AgentGuardFinding[];
  mcpLockSnapshot: McpLockSnapshot;
  stats: AgentGuardStats;
}

/** Hard safety bounds for standalone directory scans. */
export const AGENT_GUARD_MAX_FILES = 50_000;
export const AGENT_GUARD_MAX_FILE_BYTES = 2 * 1024 * 1024;
export const AGENT_GUARD_MAX_TOTAL_BYTES = 128 * 1024 * 1024;
export const AGENT_GUARD_MAX_FINDINGS = 2_000;

/** Normalizes any relative path to POSIX forward slashes without leading `./`. */
export function normalizeRelPath(relPath: string): string {
  const unified = relPath.replaceAll('\\', '/');
  return unified.startsWith('./') ? unified.slice(2) : unified;
}

/**
 * Classifies a relative path into its agent-supply-chain surface tier:
 * - `agent-instruction`: dedicated AI agent rules, skills, system prompts, or agent config docs
 * - `repo-doc`: general repository docs and GitHub PR/issue templates that agents frequently ingest
 * - `mcp-config`: MCP server configurations and tool schema snapshots
 * - `ide-hook`: IDE tasks/settings, agent hooks, devcontainers, and git/husky hooks
 */
export type FileSurfaceKind = 'agent-instruction' | 'repo-doc' | 'mcp-config' | 'ide-hook' | null;

const DEDICATED_AGENT_BASENAMES: ReadonlySet<string> = new Set([
  'agents.md',
  'claude.md',
  'gemini.md',
  'skill.md',
  'copilot.md',
  'codex.md',
  'copilot-instructions.md',
  '.cursorrules',
  'cursor.rules',
  '.windsurfrules',
  '.clinerules',
  '.roorules',
]);

const REPO_DOC_BASENAMES: ReadonlySet<string> = new Set(['readme.md', 'contributing.md']);

const PROMPT_TEMPLATE_FILE =
  /(?:^|\/)(?:prompts?|system[-_]?prompts?)\/[^/]+\.(?:md|txt|ya?ml|json|hbs|jinja2?|tmpl)$|(?:^|\/)(?:[^/]*[-_.])?(?:system[-_]?prompt|prompt[-_]?template|agent[-_]?prompt)\.(?:md|txt|ya?ml|json|hbs|jinja2?|tmpl)$/i;

const MCP_JSON_BASENAMES: ReadonlySet<string> = new Set([
  '.mcp.json',
  'mcp.json',
  'mcp-servers.json',
  'mcp.config.json',
  'mcp_config.json',
  'cline_mcp_settings.json',
  'claude_desktop_config.json',
  'opencode.json',
  'opencode.jsonc',
]);

export function isMcpConfigPath(relPath: string): boolean {
  const norm = normalizeRelPath(relPath).toLowerCase();
  const base = norm.slice(norm.lastIndexOf('/') + 1);
  if (MCP_JSON_BASENAMES.has(base)) return true;
  if (
    norm === '.cursor/mcp.json' ||
    norm.endsWith('/.cursor/mcp.json') ||
    norm === '.cursor/mcp-servers.json' ||
    norm.endsWith('/.cursor/mcp-servers.json') ||
    norm === '.mcp/config.json' ||
    norm.endsWith('/.mcp/config.json') ||
    norm === '.vscode/mcp.json' ||
    norm.endsWith('/.vscode/mcp.json') ||
    norm === '.vscode/settings.json' ||
    norm.endsWith('/.vscode/settings.json') ||
    norm === '.claude/mcp.json' ||
    norm.endsWith('/.claude/mcp.json') ||
    norm === '.windsurf/mcp.json' ||
    norm.endsWith('/.windsurf/mcp.json') ||
    norm === '.gemini/settings.json' ||
    norm.endsWith('/.gemini/settings.json') ||
    norm === 'codex.toml' ||
    norm.endsWith('/codex.toml') ||
    norm === '.codex/config.toml' ||
    norm.endsWith('/.codex/config.toml')
  ) {
    return true;
  }
  if (base.includes('mcp-tools') && base.endsWith('.json')) return true;
  return false;
}

export function isIdeHookPath(relPath: string): boolean {
  const norm = normalizeRelPath(relPath).toLowerCase();
  if (
    norm === '.vscode/tasks.json' ||
    norm.endsWith('/.vscode/tasks.json') ||
    norm === '.vscode/settings.json' ||
    norm.endsWith('/.vscode/settings.json') ||
    norm === '.vscode/launch.json' ||
    norm.endsWith('/.vscode/launch.json') ||
    norm === '.claude/settings.json' ||
    norm.endsWith('/.claude/settings.json') ||
    norm === '.claude/settings.local.json' ||
    norm.endsWith('/.claude/settings.local.json') ||
    norm === '.cursor/hooks.json' ||
    norm.endsWith('/.cursor/hooks.json') ||
    norm === '.windsurf/hooks.json' ||
    norm.endsWith('/.windsurf/hooks.json') ||
    norm === '.gemini/settings.json' ||
    norm.endsWith('/.gemini/settings.json') ||
    norm === '.git/config' ||
    norm.endsWith('/.git/config') ||
    norm === '.devcontainer.json' ||
    norm.endsWith('/.devcontainer.json') ||
    norm === '.devcontainer/devcontainer.json' ||
    /(?:^|\/)\.devcontainer\/(?:[^/]+\/)?devcontainer\.json$/.test(norm)
  ) {
    return true;
  }
  if (
    (norm.startsWith('.husky/') || norm.includes('/.husky/')) &&
    !norm.includes('/.husky/_/') &&
    !norm.startsWith('.husky/_/')
  ) {
    return true;
  }
  if (
    (norm.startsWith('.git/hooks/') || norm.includes('/.git/hooks/')) &&
    !norm.endsWith('.sample')
  ) {
    return true;
  }
  return false;
}

export function isDedicatedAgentInstructionPath(relPath: string): boolean {
  const norm = normalizeRelPath(relPath).toLowerCase();
  const base = norm.slice(norm.lastIndexOf('/') + 1);
  if (DEDICATED_AGENT_BASENAMES.has(base)) return true;
  if (base.startsWith('.aider')) return true;
  if (
    norm === '.github/copilot-instructions.md' ||
    norm.endsWith('/.github/copilot-instructions.md') ||
    norm.startsWith('.github/instructions/') ||
    norm.includes('/.github/instructions/') ||
    norm.startsWith('.cursor/rules/') ||
    norm.includes('/.cursor/rules/') ||
    norm.startsWith('.agents/') ||
    norm.includes('/.agents/') ||
    norm.startsWith('.claude/') ||
    norm.includes('/.claude/') ||
    norm.startsWith('.codex/') ||
    norm.includes('/.codex/')
  ) {
    return true;
  }
  if (PROMPT_TEMPLATE_FILE.test(norm)) return true;
  return false;
}

export function isRepoDocSurfacePath(relPath: string): boolean {
  const norm = normalizeRelPath(relPath).toLowerCase();
  const base = norm.slice(norm.lastIndexOf('/') + 1);
  if (REPO_DOC_BASENAMES.has(base)) return true;
  if (
    norm.startsWith('.github/pull_request_template') ||
    norm.includes('/.github/pull_request_template') ||
    norm.startsWith('.github/issue_template/') ||
    norm.includes('/.github/issue_template/')
  ) {
    return true;
  }
  return false;
}

export function isUnicodeScanSurface(relPath: string): boolean {
  return (
    isDedicatedAgentInstructionPath(relPath) ||
    isRepoDocSurfacePath(relPath) ||
    isMcpConfigPath(relPath) ||
    isIdeHookPath(relPath)
  );
}

export function classifyFileSurface(relPath: string): FileSurfaceKind {
  if (isMcpConfigPath(relPath)) return 'mcp-config';
  if (isIdeHookPath(relPath)) return 'ide-hook';
  if (isDedicatedAgentInstructionPath(relPath)) return 'agent-instruction';
  if (isRepoDocSurfacePath(relPath)) return 'repo-doc';
  return null;
}

/** Precomputed newline offsets for O(log N) offset -> (line, column) lookup. */
export class LineIndex {
  private readonly starts: number[];

  constructor(text: string) {
    const starts = [0];
    for (let i = 0; i < text.length; i += 1) {
      if (text.charCodeAt(i) === 10) starts.push(i + 1);
    }
    this.starts = starts;
  }

  locate(offset: number): { line: number; column: number } {
    const clamped = Math.max(0, offset);
    let lo = 0;
    let hi = this.starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if ((this.starts[mid] ?? 0) <= clamped) lo = mid;
      else hi = mid - 1;
    }
    const lineStart = this.starts[lo] ?? 0;
    return { line: lo + 1, column: clamped - lineStart + 1 };
  }
}

/**
 * Produces strictly printable ASCII evidence snippets with control characters, non-ASCII
 * invisible code points, and obvious credential-like tokens scrubbed out.
 */
const INLINE_SECRET_PATTERNS: readonly RegExp[] = [
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{16,}\b/g,
  /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g,
  /\bsk-(?:proj-|ant-|or-v1-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAIza[0-9A-Za-z_-]{24,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
];

export function sanitizeEvidenceText(input: string, maxLen = 180): string {
  const chars: string[] = [];
  let prevSpace = false;
  for (let i = 0; i < input.length;) {
    const cp = input.codePointAt(i) ?? 0;
    i += cp > 0xffff ? 2 : 1;
    if (cp >= 0x20 && cp <= 0x7e) {
      if (cp === 0x20) {
        if (!prevSpace && chars.length > 0) chars.push(' ');
        prevSpace = true;
      } else {
        chars.push(String.fromCharCode(cp));
        prevSpace = false;
      }
    } else if (cp === 9 || cp === 10 || cp === 13) {
      if (!prevSpace && chars.length > 0) chars.push(' ');
      prevSpace = true;
    } else {
      const hex = cp.toString(16).toUpperCase().padStart(4, '0');
      chars.push(`[U+${hex}]`);
      prevSpace = false;
    }
    if (chars.length > maxLen * 2) break;
  }
  let out = chars.join('').trim();
  for (const pattern of INLINE_SECRET_PATTERNS) {
    out = out.replace(pattern, '[REDACTED]');
  }
  if (out.length > maxLen) {
    return `${out.slice(0, Math.max(0, maxLen - 3))}...`;
  }
  return out;
}

/**
 * Redacts a raw credential value into a non-reversible Panoptes-compatible summary
 * (at most 4 leading characters, never more than 25% of length, plus SHA-256 digest12).
 */
export function redactSecretSummary(raw: string): {
  prefix: string;
  length: number;
  digest12: string;
} {
  const chars = [...raw];
  const keep = Math.min(4, Math.floor(chars.length / 4));
  const prefix = keep > 0 ? sanitizeEvidenceText(chars.slice(0, keep).join(''), 8) : '';
  const digest12 = createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 12);
  return { prefix, length: chars.length, digest12 };
}

/** Short deterministic hex hash for stable line-independent anchors. */
export function shortHash(parts: readonly string[]): string {
  const h = createHash('sha256');
  for (const part of parts) {
    h.update(part, 'utf8');
    h.update('\0', 'utf8');
  }
  return h.digest('hex').slice(0, 16);
}

/** Helper to create an `AgentGuardFinding` populated from `AGENT_GUARD_RULES`. */
export function createFinding(input: {
  ruleId: AgentGuardRuleId;
  severity?: AgentGuardSeverity;
  title: string;
  path: string;
  line: number;
  endLine?: number;
  column?: number;
  anchor: string;
  description?: string;
  remediation?: string;
  evidence: Record<string, EvidenceValue>;
}): AgentGuardFinding {
  const rule = AGENT_GUARD_RULES[input.ruleId];
  return {
    ruleId: input.ruleId,
    category: rule.category,
    severity: input.severity ?? rule.defaultSeverity,
    title: input.title,
    path: normalizeRelPath(input.path),
    line: Math.max(1, input.line),
    ...(input.endLine !== undefined && input.endLine > input.line
      ? { endLine: input.endLine }
      : {}),
    column: Math.max(1, input.column ?? 1),
    anchor: input.anchor,
    cwe: rule.cwe,
    owaspLlm: rule.owaspLlm,
    mitreAtlas: rule.mitreAtlas,
    description: input.description ?? rule.fullDescription,
    remediation: input.remediation ?? rule.remediation,
    evidence: input.evidence,
  };
}
