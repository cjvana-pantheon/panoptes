// Single-use, unregistered trials only. Never include page text, test names or error messages.
import { readdirSync } from 'node:fs';
import { basename } from 'node:path';
import { stdout } from 'node:process';

const projects = new Map([
  ['desktop', 'd'],
  ['tablet', 't'],
  ['phone', 'p'],
]);
const specOrder = readdirSync('e2e')
  .filter((file) => /^[a-z][a-z0-9-]{0,60}\.operations\.spec\.ts$/.test(file))
  .sort();
function failedStep(steps) {
  for (const step of steps ?? []) {
    const nested = failedStep(step.steps);
    if (nested) return nested;
    if (step.error) return step;
  }
}

export default class TrialReport {
  sent = 0;
  printsToStdio() {
    return true;
  }

  onTestEnd(test, result) {
    if (this.sent >= 16 || result.status === test.expectedStatus || result.status === 'skipped')
      return;
    const project = projects.get(test.parent.project()?.name);
    const slot = specOrder.indexOf(basename(test.location.file)) + 1;
    if (!project || !slot || slot > 999) return;
    const step = failedStep(result.steps);
    const category =
      result.status === 'timedOut'
        ? 'time'
        : step?.category === 'expect'
          ? 'expect'
          : step?.category === 'pw:api'
            ? 'action'
            : ['hook', 'fixture'].includes(step?.category)
              ? 'setup'
              : 'test';
    const point = step?.location?.file === test.location.file ? step.location.line : 0;
    const label = ['case', project, slot, test.location.line, point, category].join('-');
    if (
      !/^case-[dtp]-[1-9]\d{0,2}-[1-9]\d{0,4}-\d{1,5}-(time|expect|action|setup|test)$/.test(label)
    )
      return;
    stdout.write(label + '\n');
    this.sent++;
  }
}
