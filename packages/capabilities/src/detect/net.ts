// Only addresses already carried by a local record are parsed. No network I/O.
import { isIP } from 'node:net';
export const IPV4_NETWORK_BITS = 24;
export const IPV6_NETWORK_BITS = 48;
export function isAddress(value: string): boolean {
  return value.length <= 45 && !value.includes('%') && isIP(value) !== 0;
}
export function isAddressOrBlock(value: string): boolean {
  const [host = '', prefix, ...extra] = value.split('/');
  return (
    !extra.length &&
    isAddress(host) &&
    (prefix === undefined ||
      (/^(0|[1-9][0-9]{0,2})$/.test(prefix) && Number(prefix) <= (isIP(host) === 4 ? 32 : 128)))
  );
}
export function addressBits(value: string) {
  if (!isAddress(value)) return undefined;
  if (isIP(value) === 4)
    return {
      family: 4 as const,
      value: value.split('.').reduce((n, s) => n * 256n + BigInt(s), 0n),
    };
  const expand = value.replace(
    /(\d+)\.(\d+)\.(\d+)\.(\d+)$/u,
    (_text: string, a: string, b: string, c: string, d: string) =>
      (Number(a) * 256 + Number(b)).toString(16) + ':' + (Number(c) * 256 + Number(d)).toString(16)
  );
  const [start = '', end = ''] = expand.split('::');
  const left = start ? start.split(':') : [];
  const right = end ? end.split(':') : [];
  const groups = [
    ...left,
    ...Array.from({ length: 8 - left.length - right.length }, () => '0'),
    ...right,
  ];
  return { family: 6 as const, value: groups.reduce((n, s) => n * 65536n + BigInt('0x' + s), 0n) };
}
export function addressInBlock(address: string, block: string) {
  if (!isAddressOrBlock(block)) return false;
  const [host = '', prefix] = block.split('/');
  const a = addressBits(address),
    b = addressBits(host);
  if (!a || !b || a.family !== b.family) return false;
  const width = a.family === 4 ? 32 : 128;
  const shift = BigInt(width - Number(prefix ?? width));
  return a.value >> shift === b.value >> shift;
}
export function networkOf(address: string | null) {
  const bits = address === null ? undefined : addressBits(address);
  if (!bits || address === null) return null;
  if (bits.family === 4) return address.split('.').slice(0, 3).join('.') + '.0/24';
  const groups = [112n, 96n, 80n].map((shift) => ((bits.value >> shift) & 65535n).toString(16));
  while (groups.at(-1) === '0') groups.pop();
  return groups.join(':') + '::/48';
}
