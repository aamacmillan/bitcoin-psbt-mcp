import { describe, expect, it } from 'vitest';
import { decodePsbt } from '../src/psbt/analyze.js';
import { loadVectors } from './helpers.js';

const vectors = loadVectors('bip370');

describe('BIP370 vectors', () => {
  it('records the BIP source', () => {
    expect(vectors.source).toContain('bip-0370');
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

  it('decodes every valid version 2 vector', () => {
    const valid = vectors.vectors.filter((item) => item.valid);
    const rejected: string[] = [];
    const decoded = valid.flatMap((vector) => {
      try {
        return [decodePsbt(vector.base64)];
      } catch (error) {
        rejected.push(`${vector.name}: ${error instanceof Error ? error.message : String(error)}`);
        return [];
      }
    });
    expect(rejected).toEqual([]);
    expect(decoded).toHaveLength(valid.length);
    expect(decoded.every((item) => item.psbtVersion === 2)).toBe(true);
    expect(decoded.every((item) => item.psbtVersionName === 'BIP370')).toBe(true);
  });

  it('rejects the PSBT whose timelock cannot be computed', () => {
    // BIP 370 says "The timelock for the following PSBTs cannot be computed":
    // https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki
    const vector = vectors.vectors.find(
      (item) =>
        item.name ===
        'Input 1 has PSBT_IN_REQUIRED_HEIGHT_LOCKTIME of 10000, Input 2 has PSBT_IN_REQUIRED_TIME_LOCKTIME of 1657048460',
    );
    expect(vector).toBeDefined();
    expect(vector?.valid).toBe(false);
    expect(vector?.section).toBe('timelock-cannot-be-computed');
    expect(() => decodePsbt(vector!.base64)).toThrow(
      /PSBTv2: incompatible height-based and time-based locktime requirements/,
    );
  });
});
