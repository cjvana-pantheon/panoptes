import {
  formatInvestigationEvalReport,
  runInvestigationEval,
} from '../packages/capabilities/src/investigator-eval.js';

const asJson = process.argv.includes('--json');
const report = runInvestigationEval();

if (asJson) {
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
} else {
  process.stdout.write(formatInvestigationEvalReport(report) + '\n');
}

if (!report.all_passed) {
  process.exitCode = 1;
}
