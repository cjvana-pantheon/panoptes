// GitHub repository settings, checked inside the dependabot.check job with the same token and the
// same stand-in-able client. Each check passes, fails or does not run; a failed one is a posture
// finding `github:<check>` on `repo:<name>`. Nothing at organisation level is asked.
//
// Endpoints and the fine-grained token permission each needs (docs.github.com, "Permissions
// required for fine-grained personal access tokens" and each endpoint's page, read 2026-12-11):
// - GET /repos/{o}/{r}: Metadata read. private, visibility, owner.type, security_and_analysis
//   (GitHub includes it only for a caller who may see it; absent means "not run").
// - GET /repos/{o}/{r}/branches/{b}/protection: Administration read. 200 the classic protection,
//   404 "Resource not found" (documented with no body), which says "no classic protection" only
//   when the token is shown to read Administration (GET /keys answered 200).
// - GET /repos/{o}/{r}/rules/branches/{b}: Metadata read. 200, a list of rules, each with a type
//   (pull_request, non_fast_forward, deletion, ...), from repository and organisation rulesets.
// - GET /repos/{o}/{r}/actions/permissions/workflow: Administration read. 200
//   {default_workflow_permissions: read|write, can_approve_pull_request_reviews}.
// - GET /repos/{o}/{r}/actions/permissions: Administration read. 200 {enabled, allowed_actions:
//   all|local_only|selected, sha_pinning_required}.
// - GET /repos/{o}/{r}/keys: Administration read. 200, deploy keys, each with read_only.
// - GET /repos/{o}/{r}/collaborators?affiliation=outside: Metadata read; outside collaborators of
//   an organisation-owned repository only.
// A token without a permission gets "Resource not accessible by personal access token" (the status
// is not documented; 401 and 403 are read as "permission missing"). Any answer the check cannot
// read is "not run", never "off".

import { z } from 'zod';

export const GITHUB_SETTINGS_CHECKS = [
  'main_protected',
  'staging_protected',
  'actions_token',
  'actions_allowed',
  'deploy_keys_write',
  'visibility',
  'secret_scanning',
  'outside_collaborators',
] as const;
export type GithubSettingsCheck = (typeof GITHUB_SETTINGS_CHECKS)[number];

export interface SettingsDefinition {
  severity: 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  remediation: string;
}

export const GITHUB_SETTINGS: Readonly<Record<GithubSettingsCheck, SettingsDefinition>> = {
  main_protected: {
    severity: 'high',
    title: 'main is not fully protected',
    description:
      'Neither branch protection nor a ruleset makes main require a pull request, block force ' +
      'pushes and block deletion. Anyone who can push can change production without review.',
    remediation:
      'Add a ruleset (or branch protection) on main that requires a pull request, blocks force ' +
      'pushes and blocks deletion.',
  },
  staging_protected: {
    severity: 'medium',
    title: 'staging is not fully protected',
    description:
      'Neither branch protection nor a ruleset makes staging require a pull request, block force ' +
      'pushes and block deletion.',
    remediation:
      'Add a ruleset (or branch protection) on staging that requires a pull request, blocks ' +
      'force pushes and blocks deletion.',
  },
  actions_token: {
    severity: 'medium',
    title: 'Workflows get a token that may write by default',
    description:
      'The repository gives the GITHUB_TOKEN write access by default, or lets Actions approve ' +
      'pull requests. A workflow that sets no permissions of its own can then push or approve.',
    remediation:
      'Set the default workflow permissions to read and turn off "Allow GitHub Actions to create ' +
      'and approve pull requests" (Settings, Actions, General).',
  },
  actions_allowed: {
    severity: 'low',
    title: 'Any action may run, and no commit pin is required',
    description:
      'Actions is allowed to run any action from any owner, and actions are not required to be ' +
      'pinned to a full commit id.',
    remediation:
      'Allow only selected actions, or require actions to be pinned to a full commit id ' +
      '(Settings, Actions, General).',
  },
  deploy_keys_write: {
    severity: 'high',
    title: 'A deploy key may write to the repository',
    description:
      'A deploy key with write access can push to any branch a ruleset does not cover, and is not ' +
      'tied to a person.',
    remediation:
      'Replace each write deploy key with a read-only one, or remove it; a job that must push ' +
      'can use a short-lived token.',
  },
  visibility: {
    severity: 'medium',
    title: 'The repository is public',
    description: 'Anyone can read the code, its history and its workflows.',
    remediation: 'Make the repository private unless it is meant to be public.',
  },
  secret_scanning: {
    severity: 'info',
    title: 'Secret scanning or push protection is off',
    description:
      'GitHub does not scan pushes for secrets, or does not block a push that holds one. The ' +
      'platform scans for secrets itself; this is for information.',
    remediation:
      'Turn on secret scanning and push protection (Settings, Code security), where the plan ' +
      'offers them.',
  },
  outside_collaborators: {
    severity: 'medium',
    title: 'Outside collaborators have access',
    description:
      'People who are not members of the organisation have direct access to the repository.',
    remediation: 'Check each outside collaborator still needs access, and remove those who do not.',
  },
};

export type SettingsOutcome =
  | { result: 'passed' }
  | { result: 'failed'; evidence: Record<string, unknown> }
  | { result: 'not_run'; reason: string };

export interface SettingsAnswer {
  status: number;
  text: string;
}

export interface SettingsInput {
  ask: (url: string) => Promise<SettingsAnswer>;
  /** The repository's API URL, `<api>/repos/<owner>/<name>`. */
  base: string;
  /** The repository's own answer (GET /repos/{o}/{r}), as JSON. */
  repo: unknown;
  /** The watched branches: only main and staging among them are checked. */
  branches: readonly string[];
}

const SAMPLE_MAX = 50;

const repoSchema = z
  .object({
    private: z.boolean().optional(),
    visibility: z.string().optional(),
    owner: z.object({ type: z.string() }).loose().optional(),
    permissions: z.object({ admin: z.boolean() }).loose().optional(),
    security_and_analysis: z
      .object({
        secret_scanning: z.object({ status: z.string() }).loose().optional(),
        secret_scanning_push_protection: z.object({ status: z.string() }).loose().optional(),
      })
      .loose()
      .nullable()
      .optional(),
  })
  .loose();

const protectionSchema = z
  .object({
    required_pull_request_reviews: z.object({}).loose().optional(),
    allow_force_pushes: z.object({ enabled: z.boolean() }).loose().optional(),
    allow_deletions: z.object({ enabled: z.boolean() }).loose().optional(),
  })
  .loose();

const rulesSchema = z.array(z.object({ type: z.string() }).loose());

const workflowSchema = z.object({
  default_workflow_permissions: z.string(),
  can_approve_pull_request_reviews: z.boolean(),
});

const actionsSchema = z.object({
  enabled: z.boolean(),
  allowed_actions: z.string().optional(),
  sha_pinning_required: z.boolean().optional(),
});

const keysSchema = z.array(
  z.object({ id: z.number(), title: z.string(), read_only: z.boolean() }).loose()
);

const collaboratorsSchema = z.array(z.object({ login: z.string() }).loose());

function parsed<T>(schema: z.ZodType<T>, answer: SettingsAnswer): T | undefined {
  if (answer.status !== 200) return undefined;
  try {
    const result = schema.safeParse(JSON.parse(answer.text));
    return result.success ? result.data : undefined;
  } catch {
    return undefined;
  }
}

function why(answer: SettingsAnswer, permission: string): string {
  return answer.status === 401 || answer.status === 403
    ? `the token lacks ${permission} read`
    : `GitHub answered ${answer.status}`;
}

const REQUIREMENTS = ['pull_request', 'block_force_push', 'block_deletion'] as const;

export async function checkGithubSettings(
  input: SettingsInput
): Promise<Map<GithubSettingsCheck, SettingsOutcome>> {
  const { ask, base } = input;
  const outcomes = new Map<GithubSettingsCheck, SettingsOutcome>();
  const repoParse = repoSchema.safeParse(input.repo);
  const repo = repoParse.success ? repoParse.data : undefined;
  // A token that can read the repository but is not an admin of it is not asked Administration
  // endpoints: their 404 would not say "off".
  const notAdmin = repo?.permissions?.admin === false;
  const adminReason = 'the token is not an admin of the repository';

  // Deploy keys first: a 200 here shows the token reads Administration, so a protection 404 means
  // "no classic protection".
  const keysAnswer = notAdmin ? undefined : await ask(`${base}/keys?per_page=100`);
  const keys = keysAnswer === undefined ? undefined : parsed(keysSchema, keysAnswer);
  const administration = keys !== undefined;
  if (keysAnswer === undefined) {
    outcomes.set('deploy_keys_write', { result: 'not_run', reason: adminReason });
  } else if (keys === undefined) {
    outcomes.set('deploy_keys_write', {
      result: 'not_run',
      reason: why(keysAnswer, 'Administration'),
    });
  } else {
    const writable = keys.filter((key) => !key.read_only);
    outcomes.set(
      'deploy_keys_write',
      writable.length === 0
        ? { result: 'passed' }
        : {
            result: 'failed',
            evidence: {
              write_keys: writable.length,
              key_ids: writable.slice(0, SAMPLE_MAX).map((key) => key.id),
              titles: writable.slice(0, SAMPLE_MAX).map((key) => key.title.slice(0, 200)),
            },
          }
    );
  }

  for (const [check, branch] of [
    ['main_protected', 'main'],
    ['staging_protected', 'staging'],
  ] as const) {
    if (!input.branches.includes(branch)) {
      outcomes.set(check, { result: 'not_run', reason: `${branch} is not a watched branch` });
      continue;
    }
    const met = new Set<string>();
    let unknown: string | undefined;
    const rulesAnswer = await ask(`${base}/rules/branches/${encodeURIComponent(branch)}`);
    const rules = parsed(rulesSchema, rulesAnswer);
    if (rules === undefined) unknown = why(rulesAnswer, 'Metadata');
    else {
      const types = new Set(rules.map((rule) => rule.type));
      if (types.has('pull_request')) met.add('pull_request');
      if (types.has('non_fast_forward')) met.add('block_force_push');
      if (types.has('deletion')) met.add('block_deletion');
    }
    let classic = false;
    if (notAdmin) unknown ??= adminReason;
    else {
      const answer = await ask(`${base}/branches/${encodeURIComponent(branch)}/protection`);
      const protection = parsed(protectionSchema, answer);
      if (protection !== undefined) {
        classic = true;
        if (protection.required_pull_request_reviews !== undefined) met.add('pull_request');
        if (protection.allow_force_pushes?.enabled !== true) met.add('block_force_push');
        if (protection.allow_deletions?.enabled !== true) met.add('block_deletion');
      } else if (!(answer.status === 404 && administration)) {
        unknown ??=
          answer.status === 404
            ? 'a 404 for branch protection is not read as "none" until the token is shown to read Administration'
            : why(answer, 'Administration');
      }
    }
    const missing = REQUIREMENTS.filter((requirement) => !met.has(requirement));
    if (missing.length === 0) outcomes.set(check, { result: 'passed' });
    else if (unknown !== undefined) outcomes.set(check, { result: 'not_run', reason: unknown });
    else {
      outcomes.set(check, {
        result: 'failed',
        evidence: { branch, missing, classic_protection: classic, rules: rules?.length ?? 0 },
      });
    }
  }

  if (notAdmin) {
    outcomes.set('actions_token', { result: 'not_run', reason: adminReason });
    outcomes.set('actions_allowed', { result: 'not_run', reason: adminReason });
  } else {
    const workflowAnswer = await ask(`${base}/actions/permissions/workflow`);
    const workflow = parsed(workflowSchema, workflowAnswer);
    outcomes.set(
      'actions_token',
      workflow === undefined
        ? { result: 'not_run', reason: why(workflowAnswer, 'Administration') }
        : workflow.default_workflow_permissions === 'read' &&
            !workflow.can_approve_pull_request_reviews
          ? { result: 'passed' }
          : {
              result: 'failed',
              evidence: {
                default_workflow_permissions: workflow.default_workflow_permissions.slice(0, 20),
                can_approve_pull_request_reviews: workflow.can_approve_pull_request_reviews,
              },
            }
    );
    const actionsAnswer = await ask(`${base}/actions/permissions`);
    const actions = parsed(actionsSchema, actionsAnswer);
    outcomes.set(
      'actions_allowed',
      actions === undefined
        ? { result: 'not_run', reason: why(actionsAnswer, 'Administration') }
        : !actions.enabled ||
            actions.allowed_actions !== 'all' ||
            actions.sha_pinning_required === true
          ? { result: 'passed' }
          : { result: 'failed', evidence: { allowed_actions: 'all', sha_pinning_required: false } }
    );
  }

  if (repo?.private === undefined) {
    outcomes.set('visibility', { result: 'not_run', reason: 'GitHub did not say' });
  } else {
    outcomes.set(
      'visibility',
      repo.private
        ? { result: 'passed' }
        : { result: 'failed', evidence: { visibility: (repo.visibility ?? 'public').slice(0, 20) } }
    );
  }

  const scanning = repo?.security_and_analysis?.secret_scanning?.status;
  const push = repo?.security_and_analysis?.secret_scanning_push_protection?.status;
  if (scanning === undefined || push === undefined) {
    outcomes.set('secret_scanning', {
      result: 'not_run',
      reason: 'GitHub did not say (it shows these to an admin, where the plan has them)',
    });
  } else {
    outcomes.set(
      'secret_scanning',
      scanning === 'enabled' && push === 'enabled'
        ? { result: 'passed' }
        : {
            result: 'failed',
            evidence: {
              secret_scanning: scanning.slice(0, 20),
              push_protection: push.slice(0, 20),
            },
          }
    );
  }

  if (repo?.owner?.type !== 'Organization') {
    outcomes.set('outside_collaborators', {
      result: 'not_run',
      reason: 'the repository is not owned by an organisation',
    });
  } else {
    const answer = await ask(`${base}/collaborators?affiliation=outside&per_page=100`);
    const list = parsed(collaboratorsSchema, answer);
    outcomes.set(
      'outside_collaborators',
      list === undefined
        ? { result: 'not_run', reason: why(answer, 'Metadata') }
        : list.length === 0
          ? { result: 'passed' }
          : {
              result: 'failed',
              evidence: {
                outside: list.length,
                logins: list.slice(0, SAMPLE_MAX).map((person) => person.login.slice(0, 100)),
              },
            }
    );
  }
  return outcomes;
}
