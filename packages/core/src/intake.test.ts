import { describe, expect, it } from 'vitest';
import { SCANNER_CHANNEL, SCANNER_CHANNEL_KEPT, reportInput, reportLabel } from './intake.js';

const source = {
  repository: 'demo/shop',
  workspace: '.',
  branch: 'main',
  commit_sha: 'a'.repeat(40),
  report: '{}',
};

describe('report input', () => {
  it('keeps the channel named scanner out of an upload and tells the caller what to do', () => {
    expect(SCANNER_CHANNEL).toBe('scanner');
    // The label rule trims first, so padding does not get a look-alike through.
    for (const channel of ['scanner', 'Scanner', ' SCANNER ']) {
      const refused = reportInput.safeParse({ ...source, channel });
      expect(refused.success).toBe(false);
      // The site and the report command show this text beside the channel field.
      expect(refused.error?.issues.map((issue) => [issue.path, issue.message])).toEqual([
        [['channel'], SCANNER_CHANNEL_KEPT],
      ]);
    }
    expect(SCANNER_CHANNEL_KEPT).toBe(
      'The channel name scanner is kept for the desk scanner. Use another channel name.'
    );
  });

  it('leaves other channel names, no channel, and a release stream that names the scanner alone', () => {
    expect(reportInput.parse({ ...source, channel: 'scanner-ci' }).channel).toBe('scanner-ci');
    expect(reportInput.parse(source).channel).toBeUndefined();
    // A release policy reads the scanner's receipts by naming its channel as a stream.
    expect(reportLabel.parse(SCANNER_CHANNEL)).toBe('scanner');
  });
});
