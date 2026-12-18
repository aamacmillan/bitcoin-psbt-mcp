import { base64 } from '@scure/base';
import * as btc from '@scure/btc-signer';
import { RawPSBTV0 } from '@scure/btc-signer/psbt.js';
import { pubECDSA, pubSchnorr, randomPrivateKeyBytes } from '@scure/btc-signer/utils.js';
import { describe, expect, it } from 'vitest';
import { signingStatus, summarizePsbt, validatePsbt } from '../src/psbt/analyze.js';
import { parsePsbtBytes } from '../src/psbt/bytes.js';
import { messageFrom } from '../src/psbt/error.js';
import { estimateVsize } from '../src/psbt/fee.js';
import { compactSizeLength, equalBytes, formatRate, satsToNumber } from '../src/psbt/format.js';
import { coinTypeFamily, isPrivateExtendedVersion } from '../src/psbt/network.js';
import { classifyScript, disassemble } from '../src/psbt/script.js';
import { examplePsbt, loadVectors } from './helpers.js';

const regtest = { bech32: 'bcrt', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef };

function randomId(): Uint8Array {
  const id = new Uint8Array(32);
  crypto.getRandomValues(id);
  return id;
}

describe('branch coverage', () => {
  it('covers small helpers', () => {
    expect(messageFrom(new Error('boom'))).toBe('boom');
    expect(messageFrom('plain')).toBe('plain');
    expect(() => satsToNumber(-1n)).toThrow(/safe integer/);
    expect(() => satsToNumber(BigInt(Number.MAX_SAFE_INTEGER) + 1n)).toThrow(/safe integer/);
    expect(compactSizeLength(0x100)).toBe(3);
    expect(compactSizeLength(0x10000)).toBe(5);
    expect(compactSizeLength(0x1_0000_0000)).toBe(9);
    expect(formatRate(1.234)).toBe('1.23');
    expect(equalBytes(Uint8Array.of(1), Uint8Array.of(1, 2))).toBe(false);
    expect(equalBytes(Uint8Array.of(1), Uint8Array.of(2))).toBe(false);
    expect(coinTypeFamily([0x80000000 + 84, 0x80000000 + 2])).toBeUndefined();
    expect(coinTypeFamily([0x80000000 + 84, 0])).toBeUndefined();
    expect(coinTypeFamily([])).toBeUndefined();
    expect(isPrivateExtendedVersion(0x0488ade4)).toBe(true);
  });

  it('rejects base64 that is not a PSBT and accepts a 0X hex prefix', () => {
    expect(() => parsePsbtBytes('!!!!')).toThrow(/not a base64 or hex PSBT/);
    const encoded = examplePsbt('high-fee');
    const asHex = Buffer.from(base64.decode(encoded)).toString('hex');
    expect(parsePsbtBytes(`0X${asHex}`).encoding).toBe('hex');
  });

  it('classifies bare, nested, and anchor scripts', () => {
    const pub = pubECDSA(randomPrivateKeyBytes());
    const schnorr = pubSchnorr(randomPrivateKeyBytes());
    expect(classifyScript(btc.p2pk(pub).script).scriptType).toBe('P2PK');
    expect(classifyScript(btc.p2ms(1, [pub]).script).scriptType).toBe('P2MS');
    expect(classifyScript(Uint8Array.from([0x6a, 0x00])).scriptType).toBe('OP_RETURN');
    expect(classifyScript(btc.p2sh(btc.p2pkh(pub), regtest).script).scriptType).toBe('P2SH');
    expect(classifyScript(Uint8Array.from([0x51, 0x02, 0x4e, 0x73])).scriptType).toBe('P2A');
    const leaf = btc.p2tr_pk(schnorr);
    const kind = classifyScript(leaf.script);
    expect(kind.scriptType === 'unknown' || kind.scriptType === 'tr_ns').toBe(true);
    expect(disassemble(Uint8Array.from([0x4c]))).toMatch(/^[0-9a-f]+$|OP_/);
    const wrapped = btc.p2sh(btc.p2wsh(btc.p2ms(1, [pub]), regtest), regtest);
    expect(
      classifyScript(wrapped.script, {
        redeemScript: wrapped.redeemScript,
        witnessScript: wrapped.witnessScript,
      }).scriptType,
    ).toBe('P2SH-P2WSH');
  });

  it('estimates legacy, wrapped, and taproot inputs', () => {
    const priv = randomPrivateKeyBytes();
    const pub = pubECDSA(priv);
    const pkh = btc.p2pkh(pub, regtest);
    const prev = new btc.Transaction();
    prev.addInput({ txid: randomId(), index: 0, finalScriptSig: new Uint8Array() });
    prev.addOutput({ script: pkh.script, amount: 20_000n });
    const legacy = new btc.Transaction();
    legacy.addInput({ txid: prev.id, index: 0, nonWitnessUtxo: prev.unsignedTx });
    legacy.addOutputAddress(pkh.address, 19_000n, regtest);
    expect(estimateVsize(legacy).source).toBe('estimate');
    const signet = summarizePsbt(base64.encode(legacy.toPSBT()), 'signet');
    expect(
      signet.outputs[0]?.address?.startsWith('m') || signet.outputs[0]?.address?.startsWith('n'),
    ).toBe(true);

    const wrappedPk = btc.p2wsh(btc.p2pk(pub), regtest);
    const pkSpend = new btc.Transaction();
    pkSpend.addInput({
      txid: randomId(),
      index: 0,
      witnessUtxo: { script: wrappedPk.script, amount: 20_000n },
      witnessScript: wrappedPk.witnessScript,
    });
    pkSpend.addOutputAddress(btc.p2wpkh(pub, regtest).address!, 19_000n, regtest);
    expect(estimateVsize(pkSpend).vsize).toBeGreaterThan(0);

    const internal = randomPrivateKeyBytes();
    const tr = btc.p2tr(pubSchnorr(internal), undefined, regtest);
    const tap = new btc.Transaction();
    tap.addInput({
      txid: randomId(),
      index: 0,
      witnessUtxo: { script: tr.script, amount: 30_000n },
      tapInternalKey: tr.tapInternalKey,
      sighashType: btc.SigHash.SINGLE,
    });
    tap.addOutputAddress(tr.address, 20_000n, regtest);
    expect(estimateVsize(tap).assumptions.join(' ')).toMatch(/65|Schnorr|Taproot/);
    tap.sign(internal, [btc.SigHash.SINGLE]);
    expect(estimateVsize(tap).source).toBe('estimate');
    const signed = signingStatus(base64.encode(tap.toPSBT()));
    expect(signed.inputs[0]?.paths.some((path) => path.kind === 'key' && path.complete)).toBe(true);
    expect(
      validatePsbt(base64.encode(tap.toPSBT()), { network: 'regtest' }).findings.map((f) => f.code),
    ).toContain('sighash_nondefault');
  });

  it('counts a fully signed 2-of-2 witness before finalizing', () => {
    const keys = [randomPrivateKeyBytes(), randomPrivateKeyBytes()];
    const pubs = keys.map((key) => pubECDSA(key)).sort((a, b) => btc.utils.compareBytes(a, b));
    const payment = btc.p2wsh(btc.p2ms(2, pubs), regtest);
    const tx = new btc.Transaction();
    tx.addInput({
      txid: randomId(),
      index: 0,
      witnessUtxo: { script: payment.script, amount: 40_000n },
      witnessScript: payment.witnessScript,
    });
    tx.addOutputAddress(btc.p2wpkh(pubs[0]!, regtest).address!, 30_000n, regtest);
    for (const key of keys) tx.sign(key);
    expect(estimateVsize(tx).vsize).toBeGreaterThan(0);
    const status = signingStatus(base64.encode(tx.toPSBT()));
    expect(status.inputs[0]?.signaturesPresent).toBe(2);
    expect(status.inputs[0]?.complete).toBe(true);
  });

  it('flags a private extended key and a second change output', () => {
    const raw = RawPSBTV0.decode(base64.decode(examplePsbt('high-fee')));
    raw.global.xpub = [
      [
        {
          version: 0x0488ade4,
          depth: 0,
          parentFingerprint: 0,
          childNumber: 0,
          chainCode: new Uint8Array(32),
          publicKey: pubECDSA(randomPrivateKeyBytes()),
        },
        { fingerprint: 1, path: [] },
      ],
    ];
    const findings = validatePsbt(base64.encode(RawPSBTV0.encode(raw)), {
      network: 'mainnet',
    }).findings;
    expect(findings.map((finding) => finding.code)).toContain('extended_private_key');

    const spend = randomPrivateKeyBytes();
    const pub = pubECDSA(spend);
    const pay = btc.p2wpkh(pub, regtest);
    const tx = new btc.Transaction();
    tx.addInput({
      txid: randomId(),
      index: 0,
      witnessUtxo: { script: pay.script, amount: 50_000n },
      bip32Derivation: [[pub, { fingerprint: 1, path: btc.bip32Path("m/84'/1'/0'/0/0") }]],
    });
    tx.addOutput({
      script: pay.script,
      amount: 10_000n,
      bip32Derivation: [[pub, { fingerprint: 1, path: btc.bip32Path("m/84'/1'/0'/1/0") }]],
    });
    const secondPub = pubECDSA(randomPrivateKeyBytes());
    const second = btc.p2wpkh(secondPub, regtest);
    tx.addOutput({
      script: second.script,
      amount: 39_000n,
      bip32Derivation: [[secondPub, { fingerprint: 1, path: btc.bip32Path("m/84'/1'/0'/1/1") }]],
    });
    const summary = summarizePsbt(base64.encode(tx.toPSBT()), 'regtest');
    expect(summary.likelyChange).toHaveLength(2);
    expect(summary.summary).toContain('look like change');
    expect(
      validatePsbt(base64.encode(tx.toPSBT()), { network: 'mainnet' }).findings.some(
        (f) => f.outputIndex === 1,
      ),
    ).toBe(true);
  });

  it('reads a finalized BIP174 input as already signed', () => {
    const vector = loadVectors('bip174').vectors.find((item) =>
      item.name.includes('First input is signed and finalized'),
    );
    expect(vector).toBeDefined();
    const status = signingStatus(vector!.base64);
    expect(status.inputs.some((input) => input.finalized)).toBe(true);
  });
});
