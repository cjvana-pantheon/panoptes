import {
  SCRIPTED_MODEL_PROFILES,
  SCRIPTED_MODEL_PROFILE_IDS,
  type ScriptedModelProfileId,
  formatTriageBenchmarkReport,
  runTriageBenchmarkSuite,
} from '../packages/capabilities/src/triage-benchmark.js';

function parseProfileArg(argv: readonly string[]): ScriptedModelProfileId[] {
  const flagIndex = argv.indexOf('--profile');
  if (flagIndex === -1) return [...SCRIPTED_MODEL_PROFILE_IDS];
  const value = argv[flagIndex + 1];
  if (!value || value === 'all') return [...SCRIPTED_MODEL_PROFILE_IDS];
  if ((SCRIPTED_MODEL_PROFILE_IDS as readonly string[]).includes(value)) {
    return [value as ScriptedModelProfileId];
  }
  process.stderr.write(
    `Unknown --profile "${value}". Valid profiles: ${SCRIPTED_MODEL_PROFILE_IDS.join(', ')}, all\n`
  );
  process.exit(2);
}

const asJson = process.argv.includes('--json');
const profileIds = parseProfileArg(process.argv.slice(2));
const providers = profileIds.map((id) => SCRIPTED_MODEL_PROFILES[id]);
const report = runTriageBenchmarkSuite(providers);

process.stdout.on('error', (error: NodeJS.ErrnoException) => {
  if (error.code === 'EPIPE') process.exit(0);
  throw error;
});

if (asJson) {
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
} else {
  process.stdout.write(formatTriageBenchmarkReport(report) + '\n');
}

if (!report.all_passed) {
  process.exitCode = 1;
}
