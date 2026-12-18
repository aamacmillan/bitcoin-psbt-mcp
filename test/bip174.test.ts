import { describe, expect, it } from 'vitest';
import { decodePsbt } from '../src/psbt/analyze.js';
import { loadVectors } from './helpers.js';

const vectors = loadVectors('bip174');

describe('BIP174 vectors', () => {
  it('records the BIP source', () => {
    expect(vectors.source).toContain('bip-0174');
    expect(vectors.vectors.some((vector) => vector.valid)).toBe(true);
    expect(vectors.vectors.some((vector) => !vector.valid)).toBe(true);
  });

  it('rejects every invalid vector', () => {
    const accepted: string[] = [];
    for (const vector of vectors.vectors.filter((item) => !item.valid)) {
      try {
        decodePsbt(vector.base64);
        accepted.push(vector.name);
      } catch {
        // expected
      }
    }
    expect(accepted).toEqual([]);
  });

  it('decodes every valid vector', () => {
    const rejected: string[] = [];
    for (const vector of vectors.vectors.filter((item) => item.valid)) {
      try {
        const decoded = decodePsbt(vector.base64);
        expect(decoded.psbtVersion).toBe(0);
        expect(decoded.psbtVersionName).toBe('BIP174');
      } catch (error) {
        rejected.push(`${vector.name}: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    expect(rejected).toEqual([]);
  });

  it('reads a P2PKH vector and a P2SH-P2WPKH vector', () => {
    const p2pkh = vectors.vectors.find((item) =>
      item.name.startsWith('PSBT with one P2PKH input.'),
    );
    const nested = vectors.vectors.find((item) =>
      item.name.includes('one P2PKH input and one P2SH-P2WPKH input. First input is signed'),
    );
    expect(p2pkh).toBeDefined();
    expect(nested).toBeDefined();
    expect(decodePsbt(p2pkh!.base64).inputs[0]?.prevout.scriptType).toBe('P2PKH');
    const decoded = decodePsbt(nested!.base64);
    expect(decoded.inputs.map((input) => input.prevout.scriptType)).toContain('P2SH-P2WPKH');
    expect(decoded.inputs.some((input) => input.finalized)).toBe(true);
  });
});
