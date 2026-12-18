import { OutScript, Script, Transaction, getInputType } from '@scure/btc-signer';
import { TaprootControlBlock } from '@scure/btc-signer/psbt.js';
import { ASSUMED_ECDSA_SIG_BYTES, ASSUMED_SCHNORR_SIG_BYTES } from '../constants.js';
import { compactSizeLength } from './format.js';

export type VsizeEstimate = {
  vsize: number;
  weight: number;
  source: 'final' | 'estimate';
  uncertain: boolean;
  assumptions: string[];
};

type InputParts = {
  scriptSigLength: number;
  /** Null when the transaction is not expected to use a witness. */
  witness: Uint8Array[] | null;
};

function varLength(dataLength: number): number {
  return compactSizeLength(dataLength) + dataLength;
}

function weightOf(inputs: InputParts[], outputScripts: Uint8Array[]): number {
  const anyWitness = inputs.some((input) => input.witness !== null);
  let weight = 32;
  weight += 4 * compactSizeLength(outputScripts.length);
  for (const script of outputScripts) {
    weight += 32 + 4 * varLength(script.length);
  }
  if (anyWitness) weight += 2;
  weight += 4 * compactSizeLength(inputs.length);
  for (const input of inputs) {
    weight += 160 + 4 * varLength(input.scriptSigLength);
    if (anyWitness) {
      const witness = input.witness ?? [];
      weight += compactSizeLength(witness.length);
      for (const item of witness) weight += varLength(item.length);
    }
  }
  return weight;
}

function dummy(length: number): Uint8Array {
  return new Uint8Array(length);
}

function ecdsaSig(input: ReturnType<Transaction['getInput']>, assumptions: string[]): Uint8Array {
  const present = input.partialSig?.[0]?.[1];
  if (present) return present;
  assumptions.push(
    `ECDSA signatures that are not present yet are counted as ${ASSUMED_ECDSA_SIG_BYTES} bytes, including the sighash byte.`,
  );
  return dummy(ASSUMED_ECDSA_SIG_BYTES);
}

function ecdsaPub(input: ReturnType<Transaction['getInput']>): Uint8Array {
  return input.partialSig?.[0]?.[0] ?? dummy(33);
}

function schnorrLength(sighash: number | undefined): number {
  if (sighash === undefined || sighash === 0) return ASSUMED_SCHNORR_SIG_BYTES;
  return ASSUMED_SCHNORR_SIG_BYTES + 1;
}

function pushScript(script: Uint8Array): Uint8Array {
  return Script.encode([script]);
}

function multisigWitness(
  required: number,
  present: Uint8Array[],
  witnessScript: Uint8Array,
  assumptions: string[],
): Uint8Array[] {
  if (present.length < required) {
    assumptions.push(
      `ECDSA signatures that are not present yet are counted as ${ASSUMED_ECDSA_SIG_BYTES} bytes, including the sighash byte.`,
    );
  }
  const sigs: Uint8Array[] = [];
  for (let i = 0; i < required; i += 1) {
    sigs.push(present[i] ?? dummy(ASSUMED_ECDSA_SIG_BYTES));
  }
  const encoded = Script.encode([0, ...sigs]);
  const stack: Uint8Array[] = [];
  for (const item of Script.decode(encoded)) {
    if (item === 0) stack.push(new Uint8Array());
    else if (item instanceof Uint8Array) stack.push(item);
  }
  stack.push(witnessScript);
  return stack;
}

function estimateTaproot(
  input: ReturnType<Transaction['getInput']>,
  assumptions: string[],
): InputParts {
  const sighash = input.sighashType;
  if (input.tapKeySig) {
    return { scriptSigLength: 0, witness: [input.tapKeySig] };
  }
  const leaves = input.tapLeafScript;
  if (!leaves || leaves.length === 0) {
    assumptions.push(
      `Taproot key-path signatures that are not present yet are counted as ${schnorrLength(sighash)} bytes.`,
    );
    return { scriptSigLength: 0, witness: [dummy(schnorrLength(sighash))] };
  }
  let best: Uint8Array[] | undefined;
  for (const [control, scriptWithVersion] of leaves) {
    const script = scriptWithVersion.subarray(0, -1);
    let required = 1;
    try {
      const decoded = OutScript.decode(script);
      if (decoded.type === 'tr_ms') required = decoded.m;
      else if (decoded.type === 'tr_ns') required = decoded.pubkeys.length;
    } catch {
      required = 1;
    }
    const sigs: Uint8Array[] = [];
    for (let i = 0; i < required; i += 1) sigs.push(dummy(schnorrLength(sighash)));
    const controlBytes = TaprootControlBlock.encode(control);
    const witness = [...sigs.reverse(), script, controlBytes];
    const size = witness.reduce((sum, item) => sum + item.length, 0);
    const bestSize = best
      ? best.reduce((sum, item) => sum + item.length, 0)
      : Number.POSITIVE_INFINITY;
    if (!best || size < bestSize) best = witness;
  }
  assumptions.push(
    'Taproot script-path witness size uses the smallest attached leaf and assumed Schnorr signature lengths.',
  );
  return { scriptSigLength: 0, witness: best ?? [dummy(schnorrLength(sighash))] };
}

function estimateInput(tx: Transaction, index: number, assumptions: string[]): InputParts {
  const input = tx.getInput(index);
  const finalized = Boolean(input.finalScriptSig?.length || input.finalScriptWitness?.length);
  if (finalized) {
    return {
      scriptSigLength: input.finalScriptSig?.length ?? 0,
      witness: input.finalScriptWitness ?? null,
    };
  }
  let classified: ReturnType<typeof getInputType> | undefined;
  try {
    classified = getInputType(input, true);
  } catch {
    assumptions.push(
      `Input ${index} script type could not be classified, so its final size is a placeholder.`,
    );
    return { scriptSigLength: 0, witness: [dummy(ASSUMED_ECDSA_SIG_BYTES), dummy(33)] };
  }
  if (classified.txType === 'taproot' || classified.type === 'tr') {
    return estimateTaproot(input, assumptions);
  }
  const sig = ecdsaSig(input, assumptions);
  const pub = ecdsaPub(input);
  if (
    classified.last.type === 'wpkh' ||
    classified.type === 'wpkh' ||
    classified.type === 'sh-wpkh'
  ) {
    const scriptSig =
      classified.type === 'sh-wpkh' && input.redeemScript
        ? pushScript(input.redeemScript)
        : new Uint8Array();
    return { scriptSigLength: scriptSig.length, witness: [sig, pub] };
  }
  if (classified.last.type === 'ms' && input.witnessScript) {
    const present = (input.partialSig ?? []).map((entry) => entry[1]);
    const witness = multisigWitness(classified.last.m, present, input.witnessScript, assumptions);
    if (classified.type.startsWith('sh-') && input.redeemScript) {
      return { scriptSigLength: pushScript(input.redeemScript).length, witness };
    }
    return { scriptSigLength: 0, witness };
  }
  if (classified.last.type === 'ms' && input.redeemScript) {
    const present = (input.partialSig ?? []).map((entry) => entry[1]);
    if (present.length < classified.last.m) {
      assumptions.push(
        `ECDSA signatures that are not present yet are counted as ${ASSUMED_ECDSA_SIG_BYTES} bytes, including the sighash byte.`,
      );
    }
    const sigs: Uint8Array[] = [];
    for (let i = 0; i < classified.last.m; i += 1)
      sigs.push(present[i] ?? dummy(ASSUMED_ECDSA_SIG_BYTES));
    const scriptSig = Script.encode([0, ...sigs, input.redeemScript]);
    return { scriptSigLength: scriptSig.length, witness: null };
  }
  if (classified.type === 'pkh' || classified.last.type === 'pkh') {
    return { scriptSigLength: Script.encode([sig, pub]).length, witness: null };
  }
  if (classified.type === 'pk' || classified.last.type === 'pk') {
    return { scriptSigLength: Script.encode([sig]).length, witness: null };
  }
  if (classified.txType === 'segwit') {
    assumptions.push(
      `Input ${index} is segwit with an unusual script, so the witness size is a placeholder.`,
    );
    return {
      scriptSigLength: input.redeemScript ? pushScript(input.redeemScript).length : 0,
      witness: [sig, pub],
    };
  }
  assumptions.push(`Input ${index} uses a legacy script this estimator does not special-case.`);
  return { scriptSigLength: Script.encode([sig, pub]).length, witness: null };
}

/**
 * Virtual size of the transaction as it would be extracted once finalized.
 * Finalized transactions use the library weight. Everything else is an estimate.
 */
export function estimateVsize(tx: Transaction): VsizeEstimate {
  if (tx.isFinal) {
    return {
      vsize: tx.vsize,
      weight: tx.weight,
      source: 'final',
      uncertain: false,
      assumptions: [],
    };
  }
  const assumptions: string[] = [];
  const inputs: InputParts[] = [];
  for (let i = 0; i < tx.inputsLength; i += 1) {
    inputs.push(estimateInput(tx, i, assumptions));
  }
  const outputs: Uint8Array[] = [];
  for (let i = 0; i < tx.outputsLength; i += 1) {
    const script = tx.getOutput(i).script;
    outputs.push(script ?? new Uint8Array());
  }
  const weight = weightOf(inputs, outputs);
  const unique = [...new Set(assumptions)];
  return {
    vsize: Math.ceil(weight / 4),
    weight,
    source: 'estimate',
    uncertain: unique.some(
      (item) => item.includes('placeholder') || item.includes('could not be classified'),
    ),
    assumptions: unique,
  };
}
