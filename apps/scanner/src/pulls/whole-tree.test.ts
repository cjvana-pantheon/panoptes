// A pull request's scan reads its changed files only, so the checks that judge a whole tree are
// left out of it: the AI posture rules (phase 6E) read a function's every module and the _shared
// modules below it, and a changed file alone would read as a key never used or a call unguarded.

import { describe, expect, it } from 'vitest';
import { AI_CHECK_IDS } from '../code/checks/ai.js';
import { WHOLE_TREE_CHECKS } from './scan.js';

describe('the checks a pull request scan leaves out', () => {
  it('include every AI posture rule', () => {
    expect(AI_CHECK_IDS.filter((id) => !WHOLE_TREE_CHECKS.has(id))).toEqual([]);
  });
});
