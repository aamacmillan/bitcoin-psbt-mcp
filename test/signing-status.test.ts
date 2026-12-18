import { describe, expect, it } from 'vitest';
import { signingStatus } from '../src/psbt/analyze.js';
import { examplePsbt } from './helpers.js';

describe('signing_status', () => {
  it('reports an unsigned P2WPKH input as 0 of 1', () => {
    const status = signingStatus(examplePsbt('p2wpkh-change'));
    expect(status.finalizable).toBe(false);
    expect(status.inputs[0]).toMatchObject({
      scriptType: 'P2WPKH',
      signaturesPresent: 0,
      signaturesRequired: 1,
      complete: false,
      finalized: false,
    });
    expect(status.note).toMatch(/does not verify/i);
  });

  it('reports a 2-of-3 multisig with one signature', () => {
    const status = signingStatus(examplePsbt('p2wsh-2of3-partial'));
    expect(status.inputs[0]).toMatchObject({
      scriptType: 'P2WSH',
      signaturesPresent: 1,
      signaturesRequired: 2,
      complete: false,
    });
    expect(status.finalizable).toBe(false);
  });

  it('reports an unsigned Taproot key path and script path', () => {
    const keyPath = signingStatus(examplePsbt('p2tr-keypath'));
    expect(keyPath.inputs[0]?.paths).toEqual([
      expect.objectContaining({ kind: 'key', present: 0, required: 1, complete: false }),
    ]);
    const scriptPath = signingStatus(examplePsbt('p2tr-scriptpath'));
    expect(scriptPath.inputs[0]?.paths.map((path) => path.kind).sort()).toEqual(['key', 'script']);
    expect(scriptPath.inputs[0]?.paths.find((path) => path.kind === 'script')).toMatchObject({
      present: 0,
      required: 1,
      complete: false,
    });
  });

  it('treats a SIGHASH_NONE signature as present but still names the sighash', () => {
    const status = signingStatus(examplePsbt('sighash-none'));
    expect(status.inputs[0]?.sighash).toBe('SIGHASH_NONE');
    expect(status.inputs[0]?.signaturesPresent).toBe(1);
    expect(status.inputs[0]?.complete).toBe(true);
  });

  it('is not finalizable when the previous output is missing', () => {
    const status = signingStatus(examplePsbt('missing-utxo'));
    expect(status.finalizable).toBe(false);
    expect(status.finalizableReason).toMatch(/previous output value/i);
  });
});
