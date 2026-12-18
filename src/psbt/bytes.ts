import { base64, hex } from '@scure/base';
import { MAX_PSBT_CHARS } from '../constants.js';
import { PsbtParseError } from './error.js';

const PSBT_MAGIC = Uint8Array.from([0x70, 0x73, 0x62, 0x74, 0xff]);

export type PsbtEncoding = 'base64' | 'hex';

export type ParsedPsbtBytes = {
  bytes: Uint8Array;
  encoding: PsbtEncoding;
};

function hasMagic(bytes: Uint8Array): boolean {
  if (bytes.length < PSBT_MAGIC.length) return false;
  for (let i = 0; i < PSBT_MAGIC.length; i += 1) {
    if (bytes[i] !== PSBT_MAGIC[i]) return false;
  }
  return true;
}

function tryHex(value: string): Uint8Array | undefined {
  const body = value.startsWith('0x') || value.startsWith('0X') ? value.slice(2) : value;
  if (!/^[0-9a-fA-F]+$/.test(body) || body.length % 2 !== 0 || body.length < 10) return undefined;
  try {
    const bytes = hex.decode(body);
    return hasMagic(bytes) ? bytes : undefined;
  } catch {
    return undefined;
  }
}

function tryBase64(value: string): Uint8Array | undefined {
  try {
    const bytes = base64.decode(value);
    return hasMagic(bytes) ? bytes : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Accept a PSBT as base64 or hex. Hex is used only when the decoded bytes
 * start with the PSBT magic, so a base64 alphabet collision cannot win.
 */
export function parsePsbtBytes(input: string): ParsedPsbtBytes {
  const compact = input.trim().replace(/\s+/g, '');
  if (!compact) throw new PsbtParseError('PSBT is empty.');
  if (compact.length > MAX_PSBT_CHARS) {
    throw new PsbtParseError(
      `PSBT exceeds the ${MAX_PSBT_CHARS.toLocaleString('en-US')} character limit.`,
    );
  }
  const asHex = tryHex(compact);
  if (asHex) return { bytes: asHex, encoding: 'hex' };
  const asBase64 = tryBase64(compact);
  if (asBase64) return { bytes: asBase64, encoding: 'base64' };
  throw new PsbtParseError('Input is not a base64 or hex PSBT.');
}
