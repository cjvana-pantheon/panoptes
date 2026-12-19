import { useState } from 'react';
import { BracketsCurly, DownloadSimple } from '@phosphor-icons/react';
import { Button, Dialog, useApp } from '../ui.js';
import { useLoad } from '../load.js';
import { describe, formats, projection } from './intake-model.js';
import { ReportItems, ReportSource } from './intake-receipt.js';

// These documents are also available as plain files for local CLI use.
const examples = {
  issues: {
    format: 'issues-v1',
    tool: 'Checkout review',
    issues: [
      {
        rule: 'order-retention',
        path: 'src/orders.ts',
        line: 23,
        severity: 'high',
        fingerprint: 'order-retention',
      },
      {
        rule: 'receipt-owner',
        path: 'src/receipts.ts',
        line: 51,
        severity: 'medium',
        fingerprint: 'receipt-owner',
      },
    ],
  },
  sarif: {
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'Accessibility review' } },
        results: [
          {
            ruleId: 'field-labels',
            level: 'warning',
            message: { text: 'Review label placement.' },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: 'src/cart.tsx' },
                  region: { startLine: 27 },
                },
              },
            ],
          },
        ],
      },
    ],
  },
  opengrep: {
    version: '2.1.0',
    results: [
      {
        check_id: 'checkout.require-order-label',
        path: 'src/order.tsx',
        start: { line: 19, col: 9 },
        extra: { severity: 'WARNING', is_ignored: false },
      },
    ],
    errors: [],
    skipped_rules: [],
  },
  cyclonedx: {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    components: [
      { type: 'library', name: 'store-navigation', version: '2.5.1' },
      { type: 'library', name: 'checkout-form', version: '4.1.0' },
    ],
  },
} as const;
type Format = keyof typeof examples;

const exampleSource = {
  repository: 'orchard/storefront',
  workspace: 'apps/checkout',
  branch: 'main',
  commit_sha: 'a'.repeat(40),
};
function Example({ format, onBack }: { format: Format; onBack: () => void }) {
  const { api } = useApp();
  const body = JSON.stringify(examples[format], null, 2) + '\n';
  const { data, loading, error, reload } = useLoad(
    () =>
      api.call(
        'intake.preview',
        {
          ...exampleSource,
          report: body,
        },
        projection
      ),
    format
  );
  const name = 'checkout.' + (format === 'sarif' ? 'sarif' : format + '.json');
  function download() {
    const url = URL.createObjectURL(new Blob([body], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 5000);
  }
  return (
    <>
      <div className="intake-example-preview">
        {loading ? (
          <p role="status" className="intake-example-loading">
            Checking example...
          </p>
        ) : error || !data ? (
          <div className="intake-example-error">
            <p role="alert">
              The example could not be loaded. Check your connection and try again.
            </p>
            <Button onClick={reload}>Retry example</Button>
          </div>
        ) : (
          <>
            <p className="intake-result" role="status">
              {describe(data)}
            </p>
            <ReportSource source={exampleSource} channel={data.channel} />
            <ReportItems items={data.sample} />
          </>
        )}
        <details className="intake-document">
          <summary>View example JSON</summary>
          <pre tabIndex={0} role="region" aria-label="Example JSON">
            {body}
          </pre>
        </details>
      </div>
      <div className="intake-dialog-footer intake-example-actions">
        <Button onClick={onBack}>Back to import</Button>
        <Button variant="primary" onClick={download}>
          <DownloadSimple size={16} aria-hidden="true" />
          Download example
        </Button>
      </div>
    </>
  );
}

export function ExampleReports() {
  const [open, setOpen] = useState(false);
  const [format, setFormat] = useState<Format>('issues');
  return (
    <>
      <Button
        aria-haspopup="dialog"
        onClick={() => {
          setFormat('issues');
          setOpen(true);
        }}
      >
        <BracketsCurly aria-hidden="true" size={17} />
        Try an example
      </Button>
      <Dialog title="Example reports" open={open} onClose={() => setOpen(false)}>
        <p className="intake-example-note">
          These fictional reports leave your form and history unchanged. Download one to try
          importing it.
        </p>
        <div role="group" aria-label="Example format" className="intake-example-formats">
          {(['issues', 'sarif', 'opengrep', 'cyclonedx'] as const).map((key) => (
            <Button key={key} aria-pressed={format === key} onClick={() => setFormat(key)}>
              {formats[key]}
            </Button>
          ))}
        </div>
        <Example key={format} format={format} onBack={() => setOpen(false)} />
      </Dialog>
    </>
  );
}
