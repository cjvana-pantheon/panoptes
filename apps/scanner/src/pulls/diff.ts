// The lines a unified diff adds, by their line number in the new file: what "secrets in the diff"
// means for a pull request (a secret already on the base branch is not the pull request's).

const HUNK = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

/** The new file's line numbers of every `+` line of `patch` (a file's diff as GitHub gives it). */
export function addedLines(patch: string): Set<number> {
  const added = new Set<number>();
  let line = 0;
  let inHunk = false;
  for (const text of patch.split(/\r?\n/)) {
    const hunk = HUNK.exec(text);
    if (hunk !== null) {
      line = Number(hunk[1]);
      inHunk = true;
      continue;
    }
    if (!inHunk) continue;
    if (text.startsWith('+')) {
      added.add(line);
      line += 1;
    } else if (text.startsWith('-')) {
      continue;
    } else if (text.startsWith(String.fromCharCode(92))) {
      // "\ No newline at end of file"
      continue;
    } else {
      line += 1;
    }
  }
  return added;
}
