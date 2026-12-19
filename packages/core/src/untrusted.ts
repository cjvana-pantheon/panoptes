import { z } from 'zod';

/** Origin marker for operator notes and imported text. It does not make HTML safe. */
export const untrustedTextSchema = z
  .object({
    untrusted: z.literal(true),
    text: z.string(),
  })
  .readonly();

export type UntrustedText = z.output<typeof untrustedTextSchema>;

export function untrusted(text: string): UntrustedText {
  return Object.freeze({ text, untrusted: true });
}

function serialize(value: unknown): string {
  const json: string | undefined = JSON.stringify(value);
  if (json === undefined) throw new TypeError('Expected a JSON value');
  return json;
}

export const untrustedJson = (value: unknown): UntrustedText => untrusted(serialize(value));

/** A framed JSON payload with a delimiter that cannot occur inside the encoded content. */
export function renderUntrustedBlock(value: unknown, nonce: string): string {
  if (!/^[a-zA-Z0-9]{8,64}$/.test(nonce)) throw new RangeError('Invalid block identifier');
  const tag = 'untrusted-data-' + nonce;
  const payload = serialize(value).replaceAll('<', '\\u003c');
  return '<' + tag + '>' + payload + '</' + tag + '>';
}
