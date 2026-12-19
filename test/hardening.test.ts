import { base64 } from '@scure/base';
import * as btc from '@scure/btc-signer';
import { pubECDSA, randomPrivateKeyBytes } from '@scure/btc-signer/utils.js';
import { describe, expect, it } from 'vitest';
import { decodePsbt, summarizePsbt, validatePsbt } from '../src/psbt/analyze.js';
import { examplePsbt } from './helpers.js';

const REGTEST = { bech32: 'bcrt', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef };
const OP_RETURN_DATA = new Uint8Array([0x01, 0x02, 0x03]);

function opReturnScript(): Uint8Array {
  return btc.Script.encode(['RETURN', OP_RETURN_DATA]);
}

function p2wpkhPayment() {
  return btc.p2wpkh(pubECDSA(randomPrivateKeyBytes()), REGTEST);
}

interface TestInput {
  txid: Uint8Array;
  vout: number;
  sequence?: number;
}

interface TestOutput {
  script: Uint8Array;
  amountSats: bigint;
}

function buildPsbt(inputs: TestInput[], outputs: TestOutput[], lockTime = 0): string {
  const tx = new btc.Transaction({ lockTime, allowUnknownOutputs: true });
  for (const input of inputs) {
    tx.addInput({
      txid: input.txid,
      index: input.vout,
      sequence: input.sequence,
      witnessUtxo: {
        script: p2wpkhPayment().script,
        amount: 100_000n,
      },
    });
  }
  for (const output of outputs) {
    tx.addOutput({ script: output.script, amount: output.amountSats });
  }
  return base64.encode(tx.toPSBT());
}

const TXID_A = new Uint8Array(32).fill(0xaa);

describe('op_return_nonzero_value', () => {
  it('flags an OP_RETURN output carrying nonzero value as an error', () => {
    const psbt = buildPsbt(
      [{ txid: TXID_A, vout: 0 }],
      [
        { script: p2wpkhPayment().script, amountSats: 98_000n },
        { script: opReturnScript(), amountSats: 500n },
      ],
    );
    const finding = validatePsbt(psbt, { network: 'regtest' }).findings.find(
      (item) => item.code === 'op_return_nonzero_value',
    );
    expect(finding).toBeDefined();
    expect(finding?.severity).toBe('error');
    expect(finding?.outputIndex).toBe(1);
    expect(finding?.message).toContain('500 sats');
  });

  it('does not flag an OP_RETURN output with zero value', () => {
    const psbt = buildPsbt(
      [{ txid: TXID_A, vout: 0 }],
      [
        { script: p2wpkhPayment().script, amountSats: 99_000n },
        { script: opReturnScript(), amountSats: 0n },
      ],
    );
    const codes = validatePsbt(psbt, { network: 'regtest' }).findings.map((item) => item.code);
    expect(codes).not.toContain('op_return_nonzero_value');
  });
});

describe('duplicate_input', () => {
  it('flags two inputs spending the same prevout as an error', () => {
    const psbt = buildPsbt(
      [
        { txid: TXID_A, vout: 1 },
        { txid: TXID_A, vout: 1 },
      ],
      [{ script: p2wpkhPayment().script, amountSats: 198_000n }],
    );
    const finding = validatePsbt(psbt, { network: 'regtest' }).findings.find(
      (item) => item.code === 'duplicate_input',
    );
    expect(finding).toBeDefined();
    expect(finding?.severity).toBe('error');
    expect(finding?.inputIndex).toBe(1);
  });

  it('does not flag inputs spending different vouts on the same txid', () => {
    const psbt = buildPsbt(
      [
        { txid: TXID_A, vout: 0 },
        { txid: TXID_A, vout: 1 },
      ],
      [{ script: p2wpkhPayment().script, amountSats: 198_000n }],
    );
    const codes = validatePsbt(psbt, { network: 'regtest' }).findings.map((item) => item.code);
    expect(codes).not.toContain('duplicate_input');
  });
});

describe('duplicate_output_address', () => {
  it('flags two outputs paying the same non-null address as a warning', () => {
    const target = p2wpkhPayment();
    const psbt = buildPsbt(
      [{ txid: TXID_A, vout: 0 }],
      [
        { script: target.script, amountSats: 40_000n },
        { script: target.script, amountSats: 58_000n },
      ],
    );
    const finding = validatePsbt(psbt, { network: 'regtest' }).findings.find(
      (item) => item.code === 'duplicate_output_address',
    );
    expect(finding).toBeDefined();
    expect(finding?.severity).toBe('warning');
    expect(finding?.outputIndex).toBe(1);
  });

  it('does not flag outputs paying distinct addresses or multiple OP_RETURN outputs', () => {
    const distinct = buildPsbt(
      [{ txid: TXID_A, vout: 0 }],
      [
        { script: p2wpkhPayment().script, amountSats: 40_000n },
        { script: p2wpkhPayment().script, amountSats: 58_000n },
      ],
    );
    expect(
      validatePsbt(distinct, { network: 'regtest' }).findings.map((item) => item.code),
    ).not.toContain('duplicate_output_address');

    const multiOpReturn = buildPsbt(
      [{ txid: TXID_A, vout: 0 }],
      [
        { script: p2wpkhPayment().script, amountSats: 99_000n },
        { script: opReturnScript(), amountSats: 0n },
        { script: opReturnScript(), amountSats: 0n },
      ],
    );
    expect(
      validatePsbt(multiOpReturn, { network: 'regtest' }).findings.map((item) => item.code),
    ).not.toContain('duplicate_output_address');
  });
});

describe('RBF signaling and locktime visibility', () => {
  it('reports rbfSignaling false and locktime 0 on ordinary regtest fixtures', () => {
    const psbt = examplePsbt('p2wpkh-change');
    const summary = summarizePsbt(psbt, 'regtest');
    const decoded = decodePsbt(psbt, 'regtest');
    expect(summary.rbfSignaling).toBe(false);
    expect(summary.locktime).toBe(0);
    expect(decoded.global.rbfSignaling).toBe(false);
    expect(decoded.global.lockTime).toBe(0);
    expect(summary.summary).not.toMatch(/replace-by-fee/i);
    expect(summary.summary).not.toMatch(/locktime/i);
  });

  it('detects RBF signaling when any input has sequence below 0xfffffffe', () => {
    const psbt = buildPsbt(
      [{ txid: TXID_A, vout: 0, sequence: 0xfffffffd }],
      [{ script: p2wpkhPayment().script, amountSats: 99_000n }],
    );
    const summary = summarizePsbt(psbt, 'regtest');
    const decoded = decodePsbt(psbt, 'regtest');
    expect(summary.rbfSignaling).toBe(true);
    expect(summary.locktime).toBe(0);
    expect(decoded.global.rbfSignaling).toBe(true);
    expect(summary.summary).toMatch(/replace-by-fee/i);
    expect(summary.summary).not.toContain('\u2014');
  });

  it('reports non-zero block-height locktime without RBF signaling when sequence is 0xfffffffe', () => {
    const psbt = buildPsbt(
      [{ txid: TXID_A, vout: 0, sequence: 0xfffffffe }],
      [{ script: p2wpkhPayment().script, amountSats: 99_000n }],
      850_000,
    );
    const summary = summarizePsbt(psbt, 'regtest');
    expect(summary.rbfSignaling).toBe(false);
    expect(summary.locktime).toBe(850_000);
    expect(summary.summary).toContain('block height 850000');
    expect(summary.summary).not.toMatch(/replace-by-fee/i);
  });

  it('reports non-zero Unix timestamp locktime when lockTime >= 500000000', () => {
    const psbt = buildPsbt(
      [{ txid: TXID_A, vout: 0, sequence: 0xfffffffe }],
      [{ script: p2wpkhPayment().script, amountSats: 99_000n }],
      1_700_000_000,
    );
    const summary = summarizePsbt(psbt, 'regtest');
    expect(summary.rbfSignaling).toBe(false);
    expect(summary.locktime).toBe(1_700_000_000);
    expect(summary.summary).toContain('Unix timestamp 1700000000');
  });
});
