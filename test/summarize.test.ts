import { base64 } from '@scure/base';
import * as btc from '@scure/btc-signer';
import { describe, expect, it } from 'vitest';
import { summarizePsbt } from '../src/psbt/analyze.js';
import { examplePsbt } from './helpers.js';

describe('summarize_psbt', () => {
  it('totals a P2WPKH spend with change', () => {
    const summary = summarizePsbt(examplePsbt('p2wpkh-change'), 'regtest');
    expect(summary.totalInputSats).toBe(100_000);
    expect(summary.totalOutputSats).toBe(99_000);
    expect(summary.feeSats).toBe(1_000);
    expect(summary.vsizeSource).toBe('estimate');
    expect(summary.feeRateNote).toMatch(/estimate/i);
    expect(summary.estimatedVsize).toBeGreaterThan(0);
    expect(summary.feeRateSatPerVbyte).toBeCloseTo(1_000 / summary.estimatedVsize, 2);
    expect(summary.likelyChange.map((change) => change.index)).toEqual([1]);
    expect(summary.outputs[1]?.likelyChange).toBe(true);
    expect(summary.outputs[0]?.likelyChange).toBe(false);
    expect(summary.finalizable).toBe(false);
    expect(summary.summary).toContain('100000');
    expect(summary.summary).toContain('PSBT creator');
    expect(summary.summary).toContain('an estimated virtual size');
    expect(summary.derivationNote).toMatch(/PSBT creator/);
    expect(summary.summary).not.toContain('\u2014');
  });

  it('describes the multisig fee and change output', () => {
    const summary = summarizePsbt(examplePsbt('p2wsh-2of3-partial'), 'regtest');
    expect(summary.feeSats).toBe(10_000);
    expect(summary.totalInputSats).toBe(300_000);
    expect(summary.likelyChange).toHaveLength(1);
    expect(summary.outputs[1]?.scriptType).toBe('P2WSH');
    expect(summary.inputs[0]?.scriptType).toBe('P2WSH');
    expect(summary.summary).toContain('an estimated virtual size');
  });

  it('accepts a Taproot key-path change output whose internal key tweaks to the script', () => {
    const summary = summarizePsbt(examplePsbt('p2tr-keypath'), 'regtest');
    expect(summary.likelyChange.map((change) => change.index)).toEqual([1]);
    expect(summary.outputs[1]?.scriptType).toBe('P2TR key path');
  });

  it('leaves the fee unknown when UTXO data is missing', () => {
    const summary = summarizePsbt(examplePsbt('missing-utxo'), 'regtest');
    expect(summary.feeSats).toBeNull();
    expect(summary.feeRateSatPerVbyte).toBeNull();
    expect(summary.summary).toMatch(/cannot be computed/i);
  });

  it('reports a negative fee when outputs exceed inputs', () => {
    const summary = summarizePsbt(examplePsbt('outputs-exceed-inputs'), 'regtest');
    expect(summary.feeSats).toBe(-4_000);
    expect(summary.summary).toMatch(/exceed/i);
  });

  it('round-trips the P2WPKH fixture through PSBTv2', () => {
    const tx = btc.Transaction.fromPSBT(base64.decode(examplePsbt('p2wpkh-change')));
    const v2 = base64.encode(tx.toPSBT(2));
    const summary = summarizePsbt(v2, 'regtest');
    expect(summary.psbtVersion).toBe(2);
    expect(summary.psbtVersionName).toBe('BIP370');
    expect(summary.feeSats).toBe(1_000);
  });
});
