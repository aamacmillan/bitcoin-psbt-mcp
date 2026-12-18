import { describe, expect, it } from 'vitest';
import { explainScripts } from '../src/psbt/analyze.js';
import { disassemble, dustThresholdSats } from '../src/psbt/script.js';
import * as btc from '@scure/btc-signer';
import { pubECDSA, randomPrivateKeyBytes } from '@scure/btc-signer/utils.js';
import { examplePsbt } from './helpers.js';

describe('explain_scripts', () => {
  it('disassembles a P2WPKH script and a P2PKH template', () => {
    const explained = explainScripts(examplePsbt('p2wpkh-change'), 'regtest');
    expect(explained.inputs[0]?.scriptType).toBe('P2WPKH');
    expect(explained.inputs[0]?.script?.disassembly).toMatch(/^OP_0 </);
    expect(explained.outputs[0]?.address?.startsWith('bcrt1')).toBe(true);

    const pub = pubECDSA(randomPrivateKeyBytes());
    const text = disassemble(btc.p2pkh(pub).script);
    expect(text).toContain('OP_DUP');
    expect(text).toContain('OP_HASH160');
    expect(text).toContain('OP_EQUALVERIFY');
    expect(text).toContain('OP_CHECKSIG');
  });

  it('disassembles a 2-of-3 witness script', () => {
    const explained = explainScripts(examplePsbt('p2wsh-2of3-partial'), 'regtest');
    expect(explained.inputs[0]?.witnessScript?.disassembly).toContain('OP_CHECKMULTISIG');
    expect(explained.inputs[0]?.witnessScript?.multisig).toEqual({ required: 2, keys: 3 });
  });

  it('disassembles a tapscript leaf', () => {
    const explained = explainScripts(examplePsbt('p2tr-scriptpath'), 'regtest');
    const leaf = explained.inputs[0]?.taprootLeaves[0];
    expect(leaf?.disassembly).toMatch(/OP_CHECKSIG$/);
    expect(leaf?.leafVersion).toBe(0xc0);
    expect(leaf?.controlBlock.length).toBeGreaterThan(0);
  });

  it('uses the Core dust thresholds for P2PKH and P2WPKH', () => {
    const pub = pubECDSA(randomPrivateKeyBytes());
    expect(dustThresholdSats(btc.p2pkh(pub).script)).toBe(546);
    expect(dustThresholdSats(btc.p2wpkh(pub).script)).toBe(294);
    expect(dustThresholdSats(Uint8Array.from([0x6a, 0x01, 0x01]))).toBe(0);
  });
});
