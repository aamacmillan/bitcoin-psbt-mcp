import { Transaction } from '@scure/btc-signer';
import { RawPSBTV0, RawPSBTV2 } from '@scure/btc-signer/psbt.js';
import { parsePsbtBytes, type PsbtEncoding } from './bytes.js';
import { messageFrom, PsbtParseError } from './error.js';

export type XpubStruct = {
  version: number;
  depth: number;
  parentFingerprint: number;
  childNumber: number;
  chainCode: Uint8Array;
  publicKey: Uint8Array;
};

export type RawGlobal = {
  version?: number;
  txVersion?: number;
  fallbackLocktime?: number;
  inputCount?: number;
  outputCount?: number;
  txModifiable?: number;
  unsignedTx?: {
    version: number;
    lockTime: number;
    inputs: unknown[];
    outputs: unknown[];
  };
  xpub?: [XpubStruct, { fingerprint: number; path: number[] }][];
  unknown?: unknown[];
};

export type LoadedPsbt = {
  encoding: PsbtEncoding;
  psbtVersion: 0 | 2;
  tx: Transaction;
  global: RawGlobal;
};

function decodeRaw(bytes: Uint8Array): { psbtVersion: 0 | 2; global: RawGlobal } {
  try {
    const parsed = RawPSBTV0.decode(bytes) as { global: RawGlobal };
    return { psbtVersion: 0, global: parsed.global };
  } catch (v0Error) {
    try {
      const parsed = RawPSBTV2.decode(bytes) as { global: RawGlobal };
      return { psbtVersion: 2, global: parsed.global };
    } catch {
      throw new PsbtParseError(`PSBT did not parse: ${messageFrom(v0Error)}`);
    }
  }
}

export function loadPsbt(input: string): LoadedPsbt {
  const { bytes, encoding } = parsePsbtBytes(input);
  const raw = decodeRaw(bytes);
  let tx: Transaction;
  try {
    tx = Transaction.fromPSBT(bytes, {
      unknown: 'ignore',
      proprietary: 'ignore',
      allowUnknownOutputs: true,
      allowUnknownInputs: true,
      // Some BIP174 vectors are structurally valid and still carry a redeem script
      // whose hash does not match the output. A reviewer should still be able to see them.
      disableScriptCheck: true,
    });
  } catch (error) {
    throw new PsbtParseError(`PSBT did not parse: ${messageFrom(error)}`);
  }
  return { encoding, psbtVersion: raw.psbtVersion, tx, global: raw.global };
}
