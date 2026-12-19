/** Evaluate an imported commit. No checkout, file access or provider calls. */
import { parseArgs } from 'node:util';
import { z } from 'zod';
import { releaseEvaluation, releaseSummary } from '@panoptes/core/releases';

const usage = `Check a commit against an active local policy

  pnpm release:check --repo OWNER/REPO --workspace FOLDER --branch BRANCH
                     --commit SHA --version NUMBER [--port PORT] [--json]

Use . for the root workspace and a full 40 or 64 digit commit hash.
Pin the current policy version from Release checks. The baseline is part
of that version. Provide CI_REPORT_TOKEN through the protected environment.
Only the application at 127.0.0.1 is contacted. Default port is 58080.

Exit 0 passes. Exit 2 blocks. Exit 3 means incomplete reports, missing policy
or a policy change. Exit 1 means an input, authorization or service error.`;

const errors = {
  usage: 'Check the arguments with pnpm release:check --help.',
  configuration: 'Set CI_REPORT_TOKEN in a protected job environment.',
  policy_missing: 'No active policy was found. Confirm the repository, workspace and branch.',
  policy_changed: 'The policy has changed or was retired. Review the active revision.',
  invalid_input: 'Check the commit hash. It must differ from the pinned baseline.',
  forbidden: 'Release checks require an active local runner with run access.',
  unavailable: 'Check the local service and decision history before retrying.',
  response: 'The decision could not be verified against the requested commit and policy.',
} as const;

class CheckError extends Error {
  constructor(readonly code: keyof typeof errors) {
    super(errors[code]);
  }
}

function flags(args: string[]) {
  try {
    const parsed = parseArgs({
      args: args[0] === '--' ? args.slice(1) : args,
      strict: true,
      allowPositionals: false,
      tokens: true,
      options: {
        repo: { type: 'string' },
        workspace: { type: 'string' },
        branch: { type: 'string' },
        commit: { type: 'string' },
        version: { type: 'string' },
        port: { type: 'string' },
        json: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
    });
    const keys = new Set<string>();
    for (const arg of parsed.tokens) {
      if (arg.kind !== 'option') continue;
      if (keys.has(arg.name)) throw new CheckError('usage');
      keys.add(arg.name);
    }
    return parsed.values;
  } catch {
    throw new CheckError('usage');
  }
}

async function check(args: string[]) {
  const options = flags(args);
  if (options.help) {
    console.log(usage);
    return 0;
  }
  const port = options.port ?? '58080';
  if (
    !/^[1-9][0-9]{0,4}$/.test(port) ||
    Number(port) > 65535 ||
    !/^[1-9][0-9]{0,9}$/.test(options.version ?? '')
  )
    throw new CheckError('usage');
  const input = releaseEvaluation.safeParse({
    repository: options.repo,
    workspace: options.workspace,
    branch: options.branch,
    version: Number(options.version),
    commit_sha: options.commit,
  });
  if (!input.success) throw new CheckError('usage');
  const auth = process.env.CI_REPORT_TOKEN;
  if (!auth) throw new CheckError('configuration');
  const q = input.data;
  const reply = await fetch('http://127.0.0.1:' + port + '/api/v1/capabilities/releases.evaluate', {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(30000),
    headers: { Authorization: 'Bearer ' + auth, 'Content-Type': 'application/json' },
    body: JSON.stringify(q),
  });
  if (reply.status === 401 || reply.status === 403) throw new CheckError('forbidden');
  if (reply.status === 404) throw new CheckError('policy_missing');
  if (reply.status === 409) throw new CheckError('policy_changed');
  if (reply.status === 400) throw new CheckError('invalid_input');
  if (!reply.ok) throw new CheckError('unavailable');
  const parsed = z.object({ result: releaseSummary }).safeParse(await reply.json());
  if (!parsed.success) throw new CheckError('response');
  const result = parsed.data.result;
  const rule = result.policy;
  const incomplete = result.evidence.some((r) => r.state !== 'complete');
  const expected = incomplete ? 'incomplete' : result.blocked ? 'block' : 'pass';
  if (
    result.outcome !== expected ||
    result.stale ||
    !rule.active ||
    rule.id !== result.policy_id ||
    rule.version !== q.version ||
    rule.repository.text !== q.repository ||
    rule.workspace.text !== q.workspace ||
    rule.branch.text !== q.branch ||
    result.commit_sha.text !== q.commit_sha ||
    rule.baseline_sha.text === q.commit_sha ||
    result.blocked > result.introduced ||
    result.evidence.length !== rule.streams.length ||
    result.evidence.some(
      (r, i) =>
        r.state === 'complete' &&
        (!r.id || r.skipped || (rule.streams[i]?.format === 'cyclonedx' && r.count === 0))
    )
  )
    throw new CheckError('response');
  const { id, outcome, introduced, existing, omitted, blocked } = result;
  const reports = result.evidence.map((e, i) => ({
    position: i + 1,
    state: e.state,
    receipt: e.id,
  }));
  if (options.json) {
    console.log(
      JSON.stringify({
        id,
        outcome,
        version: q.version,
        commit_sha: q.commit_sha,
        baseline_sha: rule.baseline_sha.text,
        introduced,
        existing,
        omitted,
        blocked,
        reports,
      })
    );
  } else {
    console.log(
      outcome.toUpperCase() +
        ' / policy v' +
        q.version +
        ' / ' +
        introduced +
        ' new / ' +
        blocked +
        ' blocking / ' +
        existing +
        ' existing / ' +
        omitted +
        ' omitted'
    );
    for (const report of reports)
      if (report.state !== 'complete')
        console.log(
          'Required report ' + report.position + ' is ' + report.state.replaceAll('_', ' ') + '.'
        );
    console.log('Decision ' + id);
  }
  return outcome === 'pass' ? 0 : outcome === 'block' ? 2 : 3;
}

const args = process.argv.slice(2);
try {
  process.exitCode = await check(args);
} catch (error) {
  const code = error instanceof CheckError ? error.code : 'unavailable';
  const status = code === 'policy_missing' || code === 'policy_changed' ? 3 : 1;
  if (args.includes('--json'))
    console.log(JSON.stringify({ outcome: status === 3 ? 'incomplete' : 'error', code }));
  else console.error(errors[code]);
  process.exitCode = status;
}
