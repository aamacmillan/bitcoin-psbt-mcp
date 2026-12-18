import { base64 } from '@scure/base';
import * as btc from '@scure/btc-signer';
import { pubECDSA, randomPrivateKeyBytes } from '@scure/btc-signer/utils.js';
import { describe, expect, it } from 'vitest';
import { summarizePsbt } from '../src/psbt/analyze.js';
import { estimateVsize } from '../src/psbt/fee.js';

describe('fee estimate', () => {
  it('stays close to the finalized virtual size of a P2WPKH transaction', () => {
    const priv = randomPrivateKeyBytes();
    const pub = pubECDSA(priv);
    const network = { bech32: 'bcrt', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef };
    const spend = btc.p2wpkh(pub, network);
    const tx = new btc.Transaction();
    tx.addInput({
      txid: new Uint8Array(32).fill(1),
      index: 0,
      witnessUtxo: { script: spend.script, amount: 100_000n },
    });
    tx.addOutputAddress(spend.address!, 60_000n, network);
    tx.addOutputAddress(spend.address!, 39_000n, network);
    const estimated = estimateVsize(tx);
    expect(estimated.source).toBe('estimate');
    tx.sign(priv);
    tx.finalize();
    expect(Math.abs(estimated.vsize - tx.vsize)).toBeLessThanOrEqual(2);

    const summary = summarizePsbt(base64.encode(tx.toPSBT()), 'regtest');
    expect(summary.vsizeSource).toBe('final');
    expect(summary.estimatedVsize).toBe(tx.vsize);
    expect(summary.feeRateNote).toMatch(/finalized/);
  });
});
