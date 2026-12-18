import { OutScript, Script } from '@scure/btc-signer';
import { hash160, sha256, taprootTweakPubkey } from '@scure/btc-signer/utils.js';
import { equalBytes, hexToBytes } from './format.js';

export type ChangeDerivation = {
  source: 'bip32' | 'taproot';
  fingerprint: string;
  pubkey: string;
};

export type ChangeInput = {
  scriptType: string;
  multisig: boolean;
  derivations: ChangeDerivation[];
};

export type ChangeOutput = {
  scriptType: string;
  script: Uint8Array | null;
  redeemScript: Uint8Array | null;
  witnessScript: Uint8Array | null;
  tapInternalKey: Uint8Array | null;
  derivations: ChangeDerivation[];
};

export type ChangeAssessment = {
  likelyChange: boolean;
  /** A derivation reuses an input fingerprint, but the key does not prove the output. */
  claimUnverified: boolean;
};

function scriptContainsKey(script: Uint8Array, pub: Uint8Array): boolean {
  const candidates = [pub];
  if (pub.length === 33) candidates.push(pub.subarray(1));
  try {
    for (const op of Script.decode(script)) {
      if (!(op instanceof Uint8Array)) continue;
      if (candidates.some((candidate) => equalBytes(op, candidate))) return true;
    }
  } catch {
    return false;
  }
  return false;
}

function hash160Matches(pub: Uint8Array, hash: Uint8Array): boolean {
  if (hash.length !== 20 || (pub.length !== 33 && pub.length !== 65)) return false;
  return equalBytes(hash160(pub), hash);
}

function witnessScriptMatches(
  witnessScript: Uint8Array,
  program: Uint8Array,
  pub: Uint8Array,
): boolean {
  if (program.length !== 32) return false;
  if (!equalBytes(sha256(witnessScript), program)) return false;
  return scriptContainsKey(witnessScript, pub);
}

/**
 * True when this derivation pubkey is the key committed by the output script.
 * Derivation metadata is not trusted on its own.
 */
export function derivationProducesScript(row: ChangeDerivation, output: ChangeOutput): boolean {
  if (!output.script) return false;
  let pub: Uint8Array;
  try {
    pub = hexToBytes(row.pubkey);
  } catch {
    return false;
  }
  let decoded: { type: string; hash?: Uint8Array; pubkey?: Uint8Array };
  try {
    decoded = OutScript.decode(output.script) as {
      type: string;
      hash?: Uint8Array;
      pubkey?: Uint8Array;
    };
  } catch {
    return false;
  }
  if ((decoded.type === 'wpkh' || decoded.type === 'pkh') && decoded.hash) {
    return hash160Matches(pub, decoded.hash);
  }
  if (decoded.type === 'pk' && decoded.pubkey) return equalBytes(pub, decoded.pubkey);
  if (output.scriptType === 'P2SH-P2WPKH' && output.redeemScript) {
    try {
      const redeem = OutScript.decode(output.redeemScript);
      return redeem.type === 'wpkh' && hash160Matches(pub, redeem.hash);
    } catch {
      return false;
    }
  }
  if ((decoded.type === 'wsh' || output.scriptType === 'P2SH-P2WSH') && output.witnessScript) {
    const program =
      decoded.type === 'wsh'
        ? decoded.hash
        : output.redeemScript
          ? programFromRedeem(output.redeemScript)
          : undefined;
    if (!program) return false;
    return witnessScriptMatches(output.witnessScript, program, pub);
  }
  if (decoded.type === 'tr' && decoded.pubkey) {
    return taprootProduces(pub, decoded.pubkey, output.tapInternalKey);
  }
  return false;
}

function programFromRedeem(redeem: Uint8Array): Uint8Array | undefined {
  try {
    const decoded = OutScript.decode(redeem);
    if (decoded.type === 'wsh' || decoded.type === 'wpkh') return decoded.hash;
  } catch {
    return undefined;
  }
  return undefined;
}

function taprootProduces(
  pub: Uint8Array,
  outputKey: Uint8Array,
  tapInternalKey: Uint8Array | null,
): boolean {
  const internals: Uint8Array[] = [];
  if (tapInternalKey?.length === 32) internals.push(tapInternalKey);
  if (pub.length === 32) internals.push(pub);
  if (pub.length === 33) internals.push(pub.subarray(1));
  for (const internal of internals) {
    try {
      const [tweaked] = taprootTweakPubkey(internal, new Uint8Array());
      if (equalBytes(tweaked, outputKey)) return true;
    } catch {
      continue;
    }
  }
  return false;
}

function multisigChangeOk(input: ChangeInput, output: ChangeOutput): boolean {
  if (output.scriptType !== input.scriptType || !output.witnessScript || !output.script)
    return false;
  const cosigners = input.derivations.filter((row) => row.source === 'bip32');
  if (cosigners.length === 0) return false;
  let program: Uint8Array | undefined;
  try {
    const decoded = OutScript.decode(output.script);
    if (decoded.type === 'wsh') program = decoded.hash;
  } catch {
    program = undefined;
  }
  if (!program || !equalBytes(sha256(output.witnessScript), program)) return false;
  for (const cosigner of cosigners) {
    let pub: Uint8Array;
    try {
      pub = hexToBytes(cosigner.pubkey);
    } catch {
      return false;
    }
    const listed = output.derivations.some((row) => {
      try {
        return equalBytes(hexToBytes(row.pubkey), pub);
      } catch {
        return false;
      }
    });
    if (!listed || !scriptContainsKey(output.witnessScript, pub)) return false;
    if (!output.derivations.some((row) => row.fingerprint === cosigner.fingerprint)) return false;
  }
  return true;
}

export function assessChange(output: ChangeOutput, inputs: ChangeInput[]): ChangeAssessment {
  const inputFingerprints = new Set(
    inputs.flatMap((input) => input.derivations.map((row) => row.fingerprint)),
  );
  const claimed = output.derivations.filter((row) => inputFingerprints.has(row.fingerprint));
  if (claimed.length === 0) return { likelyChange: false, claimUnverified: false };

  const produced = claimed.filter((row) => derivationProducesScript(row, output));
  const multisigInputs = inputs.filter(
    (input) =>
      input.multisig &&
      input.derivations.some(
        (row) =>
          inputFingerprints.has(row.fingerprint) &&
          claimed.some((item) => item.fingerprint === row.fingerprint),
      ),
  );
  if (multisigInputs.length > 0) {
    const ok =
      produced.length > 0 && multisigInputs.every((input) => multisigChangeOk(input, output));
    return ok
      ? { likelyChange: true, claimUnverified: false }
      : { likelyChange: false, claimUnverified: true };
  }
  if (produced.length > 0) return { likelyChange: true, claimUnverified: false };
  return { likelyChange: false, claimUnverified: true };
}
