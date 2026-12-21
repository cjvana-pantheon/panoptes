// Inbound OpenVEX v0.2.0 and CycloneDX 1.4-1.6 VEX ingestion contracts and storage records.
// Imported vendor text (document_id, author, product_id, impact_statement, action_statement) and
// revocation reasons leave the storage boundary wrapped as untrusted text.

import { z } from 'zod';
import { PanoptesError } from './errors.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';
import {
  VEX_ADVISORY_NOTE,
  VEX_FORMATS,
  VEX_JUSTIFICATIONS,
  VEX_MAX_BYTES,
  VEX_MAX_STATEMENTS,
  VEX_STATUSES,
  VexParseError,
  extractAdvisoryIdsFromFinding,
  parseVexDocumentRaw,
  sanitizeVexText,
  type ParsedVexDocument,
  type ParsedVexStatement,
  type VexFormat,
  type VexJustification,
  type VexStatus,
} from './vex-parser.js';

export {
  VEX_ADVISORY_NOTE,
  VEX_FORMATS,
  VEX_JUSTIFICATIONS,
  VEX_MAX_BYTES,
  VEX_MAX_STATEMENTS,
  VEX_STATUSES,
  VexParseError,
  extractAdvisoryIdsFromFinding,
  sanitizeVexText,
  type ParsedVexDocument,
  type ParsedVexStatement,
  type VexFormat,
  type VexJustification,
  type VexStatus,
};

/**
 * Strictly offline parser for OpenVEX v0.2.0 and CycloneDX 1.4-1.6 VEX JSON documents.
 * Converts parse errors into PanoptesError('invalid_input', ...) for capability handlers.
 */
export function parseVexDocument(rawJson: string): ParsedVexDocument {
  try {
    return parseVexDocumentRaw(rawJson);
  } catch (error) {
    if (error instanceof VexParseError) {
      throw new PanoptesError('invalid_input', error.message);
    }
    throw new PanoptesError('invalid_input', 'Invalid VEX document.');
  }
}

export const vexFormatSchema = z.enum(VEX_FORMATS);
export const vexStatusSchema = z.enum(VEX_STATUSES);
export const vexJustificationSchema = z.enum(VEX_JUSTIFICATIONS);

const uuid = z.guid();
const time = z.date();
const text = z.string();
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

function mark(value: string | null) {
  return value === null ? null : untrusted(value);
}

const vexStatementRow = z.object({
  id: uuid,
  format: vexFormatSchema,
  document_id: text,
  author: text,
  issued_at: time,
  vuln_id: text,
  product_id: text,
  status: vexStatusSchema,
  justification: vexJustificationSchema.nullable(),
  impact_statement: text.nullable(),
  action_statement: text.nullable(),
  imported_by_account_id: uuid.nullable(),
  imported_at: time,
  revoked_at: time.nullable(),
  revoked_by_account_id: uuid.nullable(),
  revocation_reason: text.nullable(),
});

export const vexStatementSchema = vexStatementRow.extend({
  document_id: outside,
  author: outside,
  product_id: outside,
  impact_statement: optionalOutside,
  action_statement: optionalOutside,
  revocation_reason: optionalOutside,
});
export type VexStatement = z.output<typeof vexStatementSchema>;

export function vexStatementFromRow(this: void, input: unknown): VexStatement {
  const row = vexStatementRow.parse(input);
  return {
    ...row,
    document_id: untrusted(row.document_id),
    author: untrusted(row.author),
    product_id: untrusted(row.product_id),
    impact_statement: mark(row.impact_statement),
    action_statement: mark(row.action_statement),
    revocation_reason: mark(row.revocation_reason),
  };
}

export const vexRecords = {
  vex_statements: {
    row: vexStatementRow,
    schema: vexStatementSchema,
    fromRow: vexStatementFromRow,
    untrusted: [
      'document_id',
      'author',
      'product_id',
      'impact_statement',
      'action_statement',
      'revocation_reason',
    ],
  },
} as const;
