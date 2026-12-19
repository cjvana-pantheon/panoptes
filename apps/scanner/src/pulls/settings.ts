// The pull request scan's one setting: the login of the reviewer whose comments pulls.get
// shows beside the scanner's findings (PANOPTES_SCANNER_PR_REVIEWER_LOGIN). Unset, no comments are
// read and pulls.get reports no_login; no login is guessed.

/** A GitHub login, or an app's bot login (`name[bot]`). */
const LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$/;

export function readReviewerLogin(env: Record<string, string | undefined>): string | undefined {
  const value = env.PANOPTES_SCANNER_PR_REVIEWER_LOGIN;
  if (value === undefined || value === '') return undefined;
  if (!LOGIN.test(value)) {
    throw new Error(
      'PANOPTES_SCANNER_PR_REVIEWER_LOGIN must be a GitHub login, or an app login ending [bot]'
    );
  }
  return value;
}
