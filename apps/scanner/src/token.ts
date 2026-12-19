// The scanner's one source-reading credential: a read-only GitHub token kept in a file the
// operator places (a Compose secret). The file is read each time a job needs the token, so a
// rotated file takes effect on the next job with no restart, and the value is never held in the
// environment, a setting, a command line, a URL or a log line.

import { readFile } from 'node:fs/promises';

/** The token file is set but cannot be used. The message is fixed: no path, no content. */
export class TokenUnavailable extends Error {
  constructor() {
    super('the scanner token file could not be used');
    this.name = 'TokenUnavailable';
  }
}

export interface TokenSource {
  /** The token as the file holds it now, or undefined when no file is configured. */
  read: () => Promise<string | undefined>;
  /**
   * `text` with every token this process has read taken out, in each form it leaves the process
   * in: as it is, as the basic credential git sends, and percent-encoded.
   */
  redact: (text: string) => string;
}

// A token is one line of printable ASCII with no spaces: anything else is a mistake in the file,
// and a header built from it could be split.
const TOKEN = /^[\x21-\x7e]{1,1000}$/;

export function tokenSource(file: string | undefined): TokenSource {
  const forms = new Set<string>();
  const remember = (token: string): void => {
    forms.add(token);
    forms.add(Buffer.from(`x-access-token:${token}`, 'utf8').toString('base64'));
    forms.add(Buffer.from(token, 'utf8').toString('base64'));
    forms.add(encodeURIComponent(token));
  };
  return {
    async read() {
      if (file === undefined) return undefined;
      let content: string;
      try {
        content = await readFile(file, 'utf8');
      } catch {
        throw new TokenUnavailable();
      }
      // An empty file is the operator saying there is no token: public repositories only.
      if (content.trim() === '') return undefined;
      const token = content.replace(/\r?\n$/, '');
      if (!TOKEN.test(token)) throw new TokenUnavailable();
      remember(token);
      return token;
    },
    redact(text) {
      let kept = text;
      // Longest first, so a form that contains another is taken out whole.
      for (const form of [...forms].sort((a, b) => b.length - a.length))
        kept = kept.replaceAll(form, '[redacted]');
      return kept;
    },
  };
}
