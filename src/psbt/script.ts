import { Address, OutScript, Script } from '@scure/btc-signer';
import { OPNames } from '@scure/btc-signer/script.js';
import type { BTC_NETWORK } from '@scure/btc-signer/utils.js';
import { DUST_RELAY_SAT_PER_KVBYTE } from '../constants.js';
import { bytesToHex, compactSizeLength } from './format.js';

export type ScriptKind = {
  /** Label shown to a reviewer. */
  scriptType: string;
  /** False when the script is not a standard output template this tool understands. */
  known: boolean;
  /** True for OP_RETURN, which is standard and unspendable. */
  unspendable: boolean;
  multisig?: { required: number; keys: number };
};

function opcodeName(op: string | number): string {
  if (typeof op === 'number') {
    const named = OPNames[op];
    if (!named) return `OP_UNKNOWN_${op}`;
    return named.startsWith('OP_') ? named : `OP_${named}`;
  }
  if (op.startsWith('OP_')) return op;
  return `OP_${op}`;
}

export function disassemble(script: Uint8Array): string {
  try {
    const ops = Script.decode(script);
    return ops
      .map((op) => {
        if (op instanceof Uint8Array) return `<${bytesToHex(op)}>`;
        return opcodeName(op);
      })
      .join(' ');
  } catch {
    return bytesToHex(script);
  }
}

export function isWitnessProgram(script: Uint8Array): boolean {
  if (script.length < 4 || script.length > 42) return false;
  const version = script[0];
  const push = script[1];
  if (version === undefined || push === undefined || push !== script.length - 2) return false;
  if (version === 0x00) return push === 20 || push === 32;
  return version >= 0x51 && version <= 0x60 && push >= 2 && push <= 40;
}

export function isOpReturn(script: Uint8Array): boolean {
  return script.length > 0 && script[0] === 0x6a;
}

type Decoded = {
  type: string;
  m?: number;
  pubkeys?: Uint8Array[];
  pubkey?: Uint8Array;
};

function decodeOut(script: Uint8Array): Decoded | undefined {
  try {
    return OutScript.decode(script) as Decoded;
  } catch {
    return undefined;
  }
}

function multisigFrom(
  decoded: Decoded | undefined,
): { required: number; keys: number } | undefined {
  if (!decoded) return undefined;
  if (
    (decoded.type === 'ms' || decoded.type === 'tr_ms') &&
    decoded.m !== undefined &&
    decoded.pubkeys
  ) {
    return { required: decoded.m, keys: decoded.pubkeys.length };
  }
  if (decoded.type === 'tr_ns' && decoded.pubkeys) {
    return { required: decoded.pubkeys.length, keys: decoded.pubkeys.length };
  }
  return undefined;
}

export type SpendHints = {
  redeemScript?: Uint8Array | undefined;
  witnessScript?: Uint8Array | undefined;
  tapLeaf?: boolean;
  tapMerkleRoot?: boolean;
  tapKeySig?: boolean;
};

/**
 * Classify a scriptPubKey. Nested P2SH and P2WSH use the redeem or witness script when present.
 * Taproot is "key path" when no script-path metadata is attached, and "script path" when it is.
 */
export function classifyScript(script: Uint8Array, hints: SpendHints = {}): ScriptKind {
  if (isOpReturn(script)) {
    return { scriptType: 'OP_RETURN', known: true, unspendable: true };
  }
  const decoded = decodeOut(script);
  if (!decoded || decoded.type === 'unknown') {
    return { scriptType: 'unknown', known: false, unspendable: false };
  }
  if (decoded.type === 'pkh') return { scriptType: 'P2PKH', known: true, unspendable: false };
  if (decoded.type === 'wpkh') return { scriptType: 'P2WPKH', known: true, unspendable: false };
  if (decoded.type === 'pk') return { scriptType: 'P2PK', known: true, unspendable: false };
  if (decoded.type === 'p2a') return { scriptType: 'P2A', known: true, unspendable: false };
  if (decoded.type === 'ms') {
    return {
      scriptType: 'P2MS',
      known: true,
      unspendable: false,
      multisig: multisigFrom(decoded),
    };
  }
  if (decoded.type === 'wsh') {
    const inner = hints.witnessScript ? decodeOut(hints.witnessScript) : undefined;
    return {
      scriptType: 'P2WSH',
      known: true,
      unspendable: false,
      multisig: multisigFrom(inner),
    };
  }
  if (decoded.type === 'sh') {
    const redeem = hints.redeemScript ? decodeOut(hints.redeemScript) : undefined;
    if (redeem?.type === 'wpkh') {
      return { scriptType: 'P2SH-P2WPKH', known: true, unspendable: false };
    }
    if (redeem?.type === 'wsh') {
      const inner = hints.witnessScript ? decodeOut(hints.witnessScript) : undefined;
      return {
        scriptType: 'P2SH-P2WSH',
        known: true,
        unspendable: false,
        multisig: multisigFrom(inner),
      };
    }
    return {
      scriptType: 'P2SH',
      known: true,
      unspendable: false,
      multisig: multisigFrom(redeem),
    };
  }
  if (decoded.type === 'tr') {
    const scriptPath = Boolean(hints.tapLeaf || hints.tapMerkleRoot);
    if (scriptPath && !hints.tapKeySig) {
      return { scriptType: 'P2TR script path', known: true, unspendable: false };
    }
    return { scriptType: 'P2TR key path', known: true, unspendable: false };
  }
  return { scriptType: decoded.type, known: false, unspendable: false };
}

export function addressForScript(script: Uint8Array, network: BTC_NETWORK): string | null {
  try {
    const decoded = OutScript.decode(script);
    if (!decoded || decoded.type === 'unknown' || decoded.type === 'pk' || decoded.type === 'ms') {
      return null;
    }
    const address = Address(network).encode(decoded);
    return address ?? null;
  } catch {
    return null;
  }
}

/**
 * Bitcoin Core dust threshold at the default 3 sat/vB relay rate.
 * OP_RETURN is unspendable, so Core's threshold for it is zero.
 */
export function dustThresholdSats(script: Uint8Array): number {
  if (isOpReturn(script)) return 0;
  const outputSize = 8 + compactSizeLength(script.length) + script.length;
  const spendExtra = isWitnessProgram(script)
    ? 32 + 4 + 1 + Math.floor(107 / 4) + 4
    : 32 + 4 + 1 + 107 + 4;
  const size = outputSize + spendExtra;
  return Math.ceil((size * DUST_RELAY_SAT_PER_KVBYTE) / 1000);
}
