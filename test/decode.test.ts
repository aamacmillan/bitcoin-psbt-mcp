import { base64, hex } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { decodePsbt } from '../src/psbt/analyze.js';
import { parsePsbtBytes } from '../src/psbt/bytes.js';
import { PsbtParseError } from '../src/psbt/error.js';
import { examplePsbt } from './helpers.js';

describe('decode_psbt', () => {
  const psbt = examplePsbt('p2wpkh-change');

  it('decodes a base64 P2WPKH PSBT on regtest', () => {
    const decoded = decodePsbt(psbt, 'regtest');
    expect(decoded.encoding).toBe('base64');
    expect(decoded.psbtVersion).toBe(0);
    expect(decoded.inputs).toHaveLength(1);
    expect(decoded.outputs).toHaveLength(2);
    expect(decoded.inputs[0]?.prevout.valueSats).toBe(100_000);
    expect(decoded.inputs[0]?.prevout.scriptType).toBe('P2WPKH');
    expect(decoded.inputs[0]?.prevout.source).toBe('witness_utxo');
    expect(decoded.inputs[0]?.sighash.name).toBe('SIGHASH_ALL');
    expect(decoded.inputs[0]?.derivations[0]?.path).toBe("m/84'/1'/0'/0/0");
    expect(decoded.outputs[1]?.amountSats).toBe(39_000);
    expect(decoded.outputs[1]?.address?.startsWith('bcrt1')).toBe(true);
    expect(decoded.outputs[0]?.scriptType).toBe('P2WPKH');
  });

  it('accepts the same PSBT as hex, including a 0x prefix and whitespace', () => {
    const bytes = base64.decode(psbt);
    const asHex = hex.encode(bytes);
    const fromHex = decodePsbt(asHex, 'regtest');
    const fromPrefixed = decodePsbt(`0x${asHex.slice(0, 8)} ${asHex.slice(8)}`, 'regtest');
    expect(fromHex.encoding).toBe('hex');
    expect(fromHex.inputs[0]?.txid).toBe(decodePsbt(psbt, 'regtest').inputs[0]?.txid);
    expect(fromPrefixed.inputs[0]?.txid).toBe(fromHex.inputs[0]?.txid);
  });

  it('defaults addresses to mainnet', () => {
    const decoded = decodePsbt(psbt);
    expect(decoded.network).toBe('mainnet');
    expect(decoded.outputs[0]?.address?.startsWith('bc1')).toBe(true);
  });

  it('rejects empty, non-PSBT, and oversized input', () => {
    expect(() => parsePsbtBytes('   ')).toThrow(PsbtParseError);
    expect(() => decodePsbt('not a psbt')).toThrow(/not a base64 or hex PSBT/);
    expect(() => parsePsbtBytes('A'.repeat(2_000_001))).toThrow(/character limit/);
  });

  it('decodes the partially signed multisig and the taproot fixtures', () => {
    const multi = decodePsbt(examplePsbt('p2wsh-2of3-partial'), 'regtest');
    expect(multi.inputs[0]?.prevout.scriptType).toBe('P2WSH');
    expect(multi.inputs[0]?.partialSignatures).toHaveLength(1);
    expect(multi.inputs[0]?.witnessScript?.multisig).toEqual({ required: 2, keys: 3 });

    const keyPath = decodePsbt(examplePsbt('p2tr-keypath'), 'regtest');
    expect(keyPath.inputs[0]?.prevout.scriptType).toBe('P2TR key path');
    expect(keyPath.inputs[0]?.taproot.internalKey).toMatch(/^[0-9a-f]{64}$/);

    const scriptPath = decodePsbt(examplePsbt('p2tr-scriptpath'), 'regtest');
    expect(scriptPath.inputs[0]?.prevout.scriptType).toBe('P2TR script path');
    expect(scriptPath.inputs[0]?.taproot.leaves.length).toBeGreaterThan(0);
    expect(scriptPath.inputs[0]?.taproot.merkleRoot).toMatch(/^[0-9a-f]{64}$/);
  });

  it('reports a missing UTXO without inventing a value', () => {
    const decoded = decodePsbt(examplePsbt('missing-utxo'), 'regtest');
    expect(decoded.inputs[0]?.prevout.valueSats).toBeNull();
    expect(decoded.inputs[0]?.prevout.source).toBeNull();
    expect(decoded.outputs[0]?.amountSats).toBe(21_000);
  });
});
