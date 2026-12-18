import { base64 } from '@scure/base';
import * as btc from '@scure/btc-signer';
import { RawPSBTV0 } from '@scure/btc-signer/psbt.js';
import { pubECDSA, randomPrivateKeyBytes } from '@scure/btc-signer/utils.js';
import { describe, expect, it } from 'vitest';
import { signingStatus, summarizePsbt, validatePsbt } from '../src/psbt/analyze.js';
import { examplePsbt } from './helpers.js';

function codes(psbt: string, network: 'mainnet' | 'testnet' | 'signet' | 'regtest' = 'regtest') {
  return validatePsbt(psbt, { network }).findings.map((finding) => finding.code);
}

describe('validate_psbt', () => {
  it('does not warn on the ordinary P2WPKH fixture at regtest', () => {
    const result = validatePsbt(examplePsbt('p2wpkh-change'), { network: 'regtest' });
    expect(result.findings.map((finding) => finding.severity)).not.toContain('error');
    expect(result.findings.map((finding) => finding.code)).not.toContain('fee_rate_high');
    expect(result.thresholds).toEqual({
      maxFeeRateSatVb: 500,
      maxFeePercent: 5,
      dustRelaySatPerKvbyte: 3000,
    });
  });

  it('flags a mainnet review of a coin-type-1 PSBT', () => {
    const findings = validatePsbt(examplePsbt('p2wpkh-change'), { network: 'mainnet' }).findings;
    const mismatches = findings.filter((finding) => finding.code === 'network_mismatch');
    expect(mismatches.length).toBeGreaterThan(0);
    expect(mismatches.every((finding) => finding.severity === 'error')).toBe(true);
    expect(mismatches.some((finding) => finding.message.includes('different network'))).toBe(true);
  });

  it('flags a high fee rate and a high fee share', () => {
    const found = codes(examplePsbt('high-fee'));
    expect(found).toContain('fee_rate_high');
    expect(found).toContain('fee_share_high');
    const strict = validatePsbt(examplePsbt('p2wpkh-change'), {
      network: 'regtest',
      maxFeeRateSatVb: 0.1,
      maxFeePercent: 0.1,
    });
    expect(strict.findings.map((finding) => finding.code)).toEqual(
      expect.arrayContaining(['fee_rate_high', 'fee_share_high']),
    );
  });

  it('flags SIGHASH_NONE, missing UTXO data, dust, unknown scripts, and outputs above inputs', () => {
    expect(codes(examplePsbt('sighash-none'))).toContain('sighash_nondefault');
    expect(codes(examplePsbt('missing-utxo'))).toContain('missing_utxo');
    expect(codes(examplePsbt('dust-output'))).toContain('dust_output');
    const unknown = codes(examplePsbt('unknown-script'));
    expect(unknown).toContain('unknown_script');
    expect(codes(examplePsbt('p2tr-keypath'))).toContain('mixed_script_types');
    expect(codes(examplePsbt('outputs-exceed-inputs'))).toContain('outputs_exceed_inputs');
  });

  it('flags a global extended key whose version belongs to another network', () => {
    const raw = RawPSBTV0.decode(base64.decode(examplePsbt('high-fee')));
    raw.global.xpub = [
      [
        {
          version: 0x0488b21e,
          depth: 0,
          parentFingerprint: 0,
          childNumber: 0,
          chainCode: new Uint8Array(32),
          publicKey: pubECDSA(randomPrivateKeyBytes()),
        },
        { fingerprint: 0x01020304, path: [] },
      ],
    ];
    const encoded = base64.encode(RawPSBTV0.encode(raw));
    const findings = validatePsbt(encoded, { network: 'regtest' }).findings;
    expect(
      findings.some(
        (finding) => finding.code === 'network_mismatch' && finding.message.includes('0488b21e'),
      ),
    ).toBe(true);
  });

  it('refuses a PSBT whose witness and non-witness amounts disagree', () => {
    const pub = pubECDSA(randomPrivateKeyBytes());
    const network = { bech32: 'bcrt', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef };
    const spend = btc.p2wpkh(pub, network);
    const prev = new btc.Transaction();
    prev.addInput({
      txid: new Uint8Array(32),
      index: 0,
      finalScriptSig: new Uint8Array(),
    });
    prev.addOutput({ script: spend.script, amount: 50_000n });
    const spending = new btc.Transaction();
    spending.addInput({
      txid: prev.id,
      index: 0,
      witnessUtxo: { script: spend.script, amount: 50_000n },
      nonWitnessUtxo: prev.unsignedTx,
    });
    spending.addOutputAddress(spend.address!, 40_000n, network);
    const raw = RawPSBTV0.decode(spending.toPSBT());
    if (raw.inputs[0]?.witnessUtxo) raw.inputs[0].witnessUtxo.amount = 10_000n;
    const encoded = base64.encode(RawPSBTV0.encode(raw));
    expect(() => validatePsbt(encoded, { network: 'regtest' })).toThrow(/witnessUtxo different/);
  });

  it('does not treat a forged change fingerprint as change', () => {
    const network = { bech32: 'bcrt', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef };
    const owner = pubECDSA(randomPrivateKeyBytes());
    const stranger = pubECDSA(randomPrivateKeyBytes());
    const own = btc.p2wpkh(owner, network);
    const stolen = btc.p2wpkh(stranger, network);
    const origin = { fingerprint: 0x01020304, path: btc.bip32Path("m/84'/1'/0'/0/0") };
    const tx = new btc.Transaction();
    tx.addInput({
      txid: new Uint8Array(32).fill(7),
      index: 0,
      witnessUtxo: { script: own.script, amount: 100_000n },
      bip32Derivation: [[owner, origin]],
    });
    tx.addOutput({
      script: stolen.script,
      amount: 99_000n,
      bip32Derivation: [
        [owner, { fingerprint: 0x01020304, path: btc.bip32Path("m/84'/1'/0'/1/0") }],
      ],
    });
    const psbt = base64.encode(tx.toPSBT());
    const summary = summarizePsbt(psbt, 'regtest');
    expect(summary.likelyChange).toEqual([]);
    expect(summary.summary).toContain('PSBT creator');
    expect(codes(psbt)).toContain('change_claim_unverified');
  });

  it('counts only a partial signature whose pubkey matches the P2WPKH script', () => {
    const network = { bech32: 'bcrt', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef };
    const owner = pubECDSA(randomPrivateKeyBytes());
    const stranger = pubECDSA(randomPrivateKeyBytes());
    const own = btc.p2wpkh(owner, network);
    const tx = new btc.Transaction();
    tx.addInput({
      txid: new Uint8Array(32).fill(4),
      index: 0,
      witnessUtxo: { script: own.script, amount: 50_000n },
    });
    tx.addOutputAddress(own.address!, 49_000n, network);
    tx.updateInput(0, { partialSig: [[stranger, new Uint8Array(72)]] });
    const status = signingStatus(base64.encode(tx.toPSBT()));
    expect(status.inputs[0]?.signaturesPresent).toBe(0);
    expect(status.inputs[0]?.signaturesRequired).toBe(1);
  });

  it('checks change keys for P2PKH, nested segwit, and witness-script outputs', () => {
    const network = { bech32: 'bcrt', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef };
    const secret = randomPrivateKeyBytes();
    const pub = pubECDSA(secret);
    const origin = { fingerprint: 0x0a0b0c0d, path: btc.bip32Path("m/84'/1'/0'/0/0") };
    const spend = btc.p2wpkh(pub, network);

    const pkh = btc.p2pkh(pub, network);
    const pkhTx = new btc.Transaction();
    pkhTx.addInput({
      txid: new Uint8Array(32).fill(1),
      index: 0,
      witnessUtxo: { script: spend.script, amount: 20_000n },
      bip32Derivation: [[pub, origin]],
    });
    pkhTx.addOutput({
      script: pkh.script,
      amount: 19_000n,
      bip32Derivation: [[pub, { ...origin, path: btc.bip32Path("m/44'/1'/0'/1/0") }]],
    });
    expect(summarizePsbt(base64.encode(pkhTx.toPSBT()), 'regtest').likelyChange).toHaveLength(1);

    const nested = btc.p2sh(btc.p2wpkh(pub, network), network);
    const nestedTx = new btc.Transaction();
    nestedTx.addInput({
      txid: new Uint8Array(32).fill(2),
      index: 0,
      witnessUtxo: { script: spend.script, amount: 20_000n },
      bip32Derivation: [[pub, origin]],
    });
    nestedTx.addOutput({
      script: nested.script,
      amount: 19_000n,
      redeemScript: nested.redeemScript,
      bip32Derivation: [[pub, origin]],
    });
    expect(summarizePsbt(base64.encode(nestedTx.toPSBT()), 'regtest').outputs[0]?.scriptType).toBe(
      'P2SH-P2WPKH',
    );
    expect(summarizePsbt(base64.encode(nestedTx.toPSBT()), 'regtest').likelyChange).toHaveLength(1);

    const wrapped = btc.p2wsh(btc.p2pk(pub), network);
    const wshTx = new btc.Transaction();
    wshTx.addInput({
      txid: new Uint8Array(32).fill(3),
      index: 0,
      witnessUtxo: { script: spend.script, amount: 20_000n },
      bip32Derivation: [[pub, origin]],
    });
    wshTx.addOutput({
      script: wrapped.script,
      amount: 19_000n,
      witnessScript: wrapped.witnessScript,
      bip32Derivation: [[pub, origin]],
    });
    expect(summarizePsbt(base64.encode(wshTx.toPSBT()), 'regtest').likelyChange).toHaveLength(1);
  });

  it('says when UTXO data is absent', () => {
    const finding = validatePsbt(examplePsbt('missing-utxo'), { network: 'regtest' }).findings.find(
      (item) => item.code === 'missing_utxo',
    );
    expect(finding?.message).toMatch(/neither a witness UTXO nor a non-witness UTXO/);
  });

  it('flags segwit v0 witness-only inputs and amounts above the supply', () => {
    expect(codes(examplePsbt('p2wpkh-change'))).toContain('segwit_witness_utxo_only');
    const network = { bech32: 'bcrt', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef };
    const pub = pubECDSA(randomPrivateKeyBytes());
    const pay = btc.p2wpkh(pub, network);
    const tx = new btc.Transaction();
    tx.addInput({
      txid: new Uint8Array(32).fill(9),
      index: 0,
      witnessUtxo: { script: pay.script, amount: 2_100_000_000_000_001n },
    });
    tx.addOutputAddress(pay.address!, 1_000n, network);
    expect(codes(base64.encode(tx.toPSBT()))).toContain('amount_above_supply');
  });
});
