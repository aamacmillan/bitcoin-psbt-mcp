import { hex } from '@scure/base';

export function hexToBytes(value: string): Uint8Array {
  return hex.decode(value);
}

const HARDENED = 0x80000000;

export function bytesToHex(bytes: Uint8Array): string {
  return hex.encode(bytes);
}

export function satsToNumber(amount: bigint): number {
  if (amount > BigInt(Number.MAX_SAFE_INTEGER) || amount < 0n) {
    throw new Error(`Satoshis value ${amount.toString()} is outside the safe integer range.`);
  }
  return Number(amount);
}

export function fingerprintHex(fingerprint: number): string {
  return (fingerprint >>> 0).toString(16).padStart(8, '0');
}

export function formatDerivationPath(path: readonly number[]): string {
  const parts = path.map((child) => {
    const hardened = (child & HARDENED) !== 0;
    const index = child & (HARDENED - 1);
    return hardened ? `${index}'` : `${index}`;
  });
  return `m/${parts.join('/')}`;
}

export function u32beHex(value: number): string {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value >>> 0, false);
  return hex.encode(bytes);
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  for (let i = 0; i < left.length; i += 1) {
    if (left[i] !== right[i]) return false;
  }
  return true;
}

export function compactSizeLength(value: number): number {
  if (value < 0xfd) return 1;
  if (value <= 0xffff) return 3;
  if (value <= 0xffffffff) return 5;
  return 9;
}

export function formatRate(rate: number): string {
  const rounded = Math.round(rate * 100) / 100;
  return Number.isInteger(rounded) ? String(rounded) : rounded.toFixed(2);
}
