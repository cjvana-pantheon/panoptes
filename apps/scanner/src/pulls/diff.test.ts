import { describe, expect, it } from 'vitest';
import { addedLines } from './diff.js';

const NL = String.fromCharCode(10);

describe('addedLines', () => {
  it('numbers each added line as the new file numbers it, across hunks', () => {
    const patch = [
      '@@ -1,3 +1,4 @@',
      ' keep one',
      '-gone',
      '+added two',
      '+added three',
      ' keep four',
      '@@ -20,2 +21,3 @@ function x() {',
      ' keep twenty-one',
      '+added twenty-two',
      ' keep twenty-three',
      String.fromCharCode(92) + ' No newline at end of file',
    ].join(NL);
    expect([...addedLines(patch)].sort((a, b) => a - b)).toEqual([2, 3, 22]);
  });

  it('reads a new file as every line added, and nothing outside a hunk', () => {
    expect([...addedLines(['+++ b/x', '@@ -0,0 +1,2 @@', '+a', '+b'].join(NL))]).toEqual([1, 2]);
    expect([...addedLines('+not in a hunk')]).toEqual([]);
  });
});
