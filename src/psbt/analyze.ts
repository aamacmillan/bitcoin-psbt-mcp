import { OutScript, Script, Transaction } from '@scure/btc-signer';
import { getPrevOut } from '@scure/btc-signer/transaction.js';
import { TaprootControlBlock } from '@scure/btc-signer/psbt.js';
import { tapLeafHash } from '@scure/btc-signer/payment.js';
import { hash160 } from '@scure/btc-signer/utils.js';
import {
  DEFAULT_MAX_FEE_PERCENT,
  DEFAULT_MAX_FEE_RATE_SAT_VB,
  DUST_RELAY_SAT_PER_KVBYTE,
  MAX_MONEY_SATS,
} from '../constants.js';
import { assessChange, type ChangeInput, type ChangeOutput } from './change.js';
import { estimateVsize, type VsizeEstimate } from './fee.js';
import {
  bytesToHex,
  equalBytes,
  hexToBytes,
  fingerprintHex,
  formatDerivationPath,
  formatRate,
  satsToNumber,
  u32beHex,
} from './format.js';
import { loadPsbt, type RawGlobal, type XpubStruct } from './load.js';
import {
  coinTypeFamily,
  coinTypeIndex,
  isPrivateExtendedVersion,
  networkFamily,
  NETWORKS,
  xpubVersionFamily,
  type NetworkName,
} from './network.js';
import {
  addressForScript,
  classifyScript,
  disassemble,
  dustThresholdSats,
  type SpendHints,
} from './script.js';

export type Severity = 'info' | 'warning' | 'error';

export type Finding = {
  severity: Severity;
  code: string;
  message: string;
  inputIndex?: number;
  outputIndex?: number;
};

export type DerivationView = {
  source: 'bip32' | 'taproot';
  pubkey: string;
  fingerprint: string;
  path: string;
  pathIndexes: number[];
  leafHashes?: string[];
};

export type ScriptView = {
  hex: string;
  disassembly: string;
  multisig?: { required: number; keys: number };
};

export type TapLeafView = {
  leafVersion: number;
  script: string;
  disassembly: string;
  controlBlock: string;
};

export type SignaturePath = {
  kind: 'key' | 'script' | 'input';
  present: number;
  required: number | null;
  complete: boolean;
};

type InputLike = ReturnType<Transaction['getInput']>;
type OutputLike = ReturnType<Transaction['getOutput']>;

export type InputView = {
  index: number;
  txid: string | null;
  vout: number | null;
  sequence: number | null;
  valueSats: number | null;
  valueSource: 'witness_utxo' | 'non_witness_utxo' | null;
  /** A UTXO field is present, but no previous output value could be read from it. */
  utxoUnusable: boolean;
  witnessValueSats: number | null;
  nonWitnessValueSats: number | null;
  scriptHex: string | null;
  scriptDisassembly: string | null;
  scriptType: string;
  scriptKnown: boolean;
  address: string | null;
  sighashType: number | null;
  sighash: string;
  sighashDefault: boolean;
  partialSignatures: { pubkey: string; signature: string }[];
  derivations: DerivationView[];
  tapInternalKey: string | null;
  tapMerkleRoot: string | null;
  tapKeySig: string | null;
  tapScriptSigs: { pubkey: string; leafHash: string; signature: string }[];
  tapLeaves: TapLeafView[];
  redeemScript: ScriptView | null;
  witnessScript: ScriptView | null;
  finalized: boolean;
  signaturesPresent: number | null;
  signaturesRequired: number | null;
  signatureComplete: boolean;
  signatureNote: string | null;
  paths: SignaturePath[];
};

export type OutputView = {
  index: number;
  amountSats: number | null;
  scriptHex: string | null;
  scriptDisassembly: string | null;
  scriptType: string;
  scriptKnown: boolean;
  unspendable: boolean;
  address: string | null;
  dustThresholdSats: number | null;
  derivations: DerivationView[];
  likelyChange: boolean;
  /** The output reuses an input fingerprint, but the key does not prove the script. */
  changeClaimUnverified: boolean;
  redeemScript: ScriptView | null;
  witnessScript: ScriptView | null;
  tapInternalKey: string | null;
  tapTree: { depth: number; leafVersion: number; script: string; disassembly: string }[];
};

export type XpubView = {
  version: string;
  versionFamily: 'mainnet' | 'testnet' | null;
  privateKey: boolean;
  depth: number;
  parentFingerprint: string;
  childNumber: number;
  chainCode: string;
  publicKey: string;
  originFingerprint: string;
  originPath: string;
  originPathIndexes: number[];
};

export type Inspection = {
  encoding: 'base64' | 'hex';
  network: NetworkName;
  psbtVersion: 0 | 2;
  psbtVersionName: 'BIP174' | 'BIP370';
  txVersion: number;
  lockTime: number;
  rbfSignaling: boolean;
  txModifiable: number | null;
  unknownGlobalFields: number;
  xpubs: XpubView[];
  inputs: InputView[];
  outputs: OutputView[];
  totalInputSats: number | null;
  totalOutputSats: number | null;
  feeSats: number | null;
  vsize: VsizeEstimate;
  feeRateSatPerVbyte: number | null;
  likelyChange: {
    index: number;
    amountSats: number | null;
    address: string | null;
    path: string | null;
  }[];
  finalizable: boolean;
  finalizableReason: string;
};

function asBytes(value: unknown): Uint8Array | undefined {
  return value instanceof Uint8Array ? value : undefined;
}

function scriptView(script: Uint8Array | undefined): ScriptView | null {
  if (!script || script.length === 0) return null;
  let multisig: ScriptView['multisig'];
  try {
    const decoded = OutScript.decode(script);
    if (decoded.type === 'ms' || decoded.type === 'tr_ms') {
      multisig = { required: decoded.m, keys: decoded.pubkeys.length };
    } else if (decoded.type === 'tr_ns') {
      multisig = { required: decoded.pubkeys.length, keys: decoded.pubkeys.length };
    }
  } catch {
    multisig = undefined;
  }
  return {
    hex: bytesToHex(script),
    disassembly: disassemble(script),
    ...(multisig ? { multisig } : {}),
  };
}

function pubkeyList(script: Uint8Array | undefined): Uint8Array[] {
  if (!script) return [];
  try {
    const decoded = OutScript.decode(script);
    if (decoded.type === 'ms' || decoded.type === 'tr_ms' || decoded.type === 'tr_ns')
      return decoded.pubkeys;
    if (decoded.type === 'pk') return [decoded.pubkey];
  } catch {
    return [];
  }
  return [];
}

function countMatching(partial: InputLike['partialSig'], pubs: Uint8Array[]): number {
  if (!partial || pubs.length === 0) return 0;
  let count = 0;
  for (const entry of partial) {
    const pub = entry[0];
    if (pubs.some((candidate) => equalBytes(candidate, pub))) count += 1;
  }
  return count;
}

function singleSigHashes(
  scriptType: string,
  prevout: Uint8Array | null,
  hints: SpendHints,
): Uint8Array[] {
  const hashes: Uint8Array[] = [];
  if (prevout && (scriptType === 'P2WPKH' || scriptType === 'P2PKH' || scriptType === 'P2PK')) {
    try {
      const decoded = OutScript.decode(prevout);
      if (decoded.type === 'wpkh' || decoded.type === 'pkh') hashes.push(decoded.hash);
      if (decoded.type === 'pk') hashes.push(decoded.pubkey);
    } catch {
      return hashes;
    }
  }
  if (scriptType === 'P2SH-P2WPKH' && hints.redeemScript) {
    try {
      const redeem = OutScript.decode(hints.redeemScript);
      if (redeem.type === 'wpkh') hashes.push(redeem.hash);
    } catch {
      return hashes;
    }
  }
  return hashes;
}

function countSingleSig(partial: InputLike['partialSig'], hashes: Uint8Array[]): number {
  if (!partial || hashes.length === 0) return 0;
  let count = 0;
  for (const entry of partial) {
    const pub = entry[0];
    const matches = hashes.some(
      (hash) =>
        (hash.length === 20 &&
          (pub.length === 33 || pub.length === 65) &&
          equalBytes(hash160(pub), hash)) ||
        equalBytes(pub, hash),
    );
    if (matches) count += 1;
  }
  return count;
}

type SighashView = { type: number | null; name: string; isDefault: boolean };

function describeSighash(value: number | undefined, taproot: boolean): SighashView {
  if (value === undefined) {
    return { type: null, name: taproot ? 'SIGHASH_DEFAULT' : 'SIGHASH_ALL', isDefault: true };
  }
  const anyone = (value & 0x80) !== 0;
  const base = value & 0x1f;
  const baseName =
    base === 0
      ? 'SIGHASH_DEFAULT'
      : base === 1
        ? 'SIGHASH_ALL'
        : base === 2
          ? 'SIGHASH_NONE'
          : base === 3
            ? 'SIGHASH_SINGLE'
            : `SIGHASH_UNKNOWN_${base}`;
  const isDefault = taproot ? value === 0 || value === 1 : value === 1;
  return {
    type: value,
    name: anyone ? `${baseName} | SIGHASH_ANYONECANPAY` : baseName,
    isDefault,
  };
}

function derivationsOf(input: InputLike | OutputLike): DerivationView[] {
  const rows: DerivationView[] = [];
  for (const entry of input.bip32Derivation ?? []) {
    const pub = entry[0];
    const origin = entry[1];
    if (!origin) continue;
    rows.push({
      source: 'bip32',
      pubkey: bytesToHex(pub),
      fingerprint: fingerprintHex(origin.fingerprint),
      path: formatDerivationPath(origin.path),
      pathIndexes: [...origin.path],
    });
  }
  for (const entry of input.tapBip32Derivation ?? []) {
    const pub = entry[0];
    const origin = entry[1];
    if (!origin?.der) continue;
    rows.push({
      source: 'taproot',
      pubkey: bytesToHex(pub),
      fingerprint: fingerprintHex(origin.der.fingerprint),
      path: formatDerivationPath(origin.der.path),
      pathIndexes: [...origin.der.path],
      leafHashes: (origin.hashes ?? []).map((hash) => bytesToHex(hash)),
    });
  }
  return rows;
}

function readPrevout(input: InputLike): {
  witnessValue: number | null;
  nonWitnessValue: number | null;
  script: Uint8Array | null;
  source: 'witness_utxo' | 'non_witness_utxo' | null;
  utxoUnusable: boolean;
} {
  let witnessValue: number | null = null;
  let witnessScript: Uint8Array | null = null;
  if (input.witnessUtxo && typeof input.witnessUtxo.amount === 'bigint') {
    witnessValue = satsToNumber(input.witnessUtxo.amount);
    witnessScript = asBytes(input.witnessUtxo.script) ?? null;
  }
  let nonWitnessValue: number | null = null;
  let nonWitnessScript: Uint8Array | null = null;
  if (input.nonWitnessUtxo && !witnessScript) {
    try {
      const prev = getPrevOut(input);
      nonWitnessValue = satsToNumber(prev.amount);
      nonWitnessScript = asBytes(prev.script) ?? null;
    } catch {
      nonWitnessValue = null;
    }
  } else if (input.nonWitnessUtxo && witnessValue !== null) {
    try {
      const prev = getPrevOut(input);
      nonWitnessValue = satsToNumber(prev.amount);
    } catch {
      nonWitnessValue = null;
    }
  }
  const fieldPresent = input.witnessUtxo !== undefined || Boolean(input.nonWitnessUtxo);
  const utxoUnusable = fieldPresent && witnessValue === null && nonWitnessValue === null;
  if (witnessScript) {
    return {
      witnessValue,
      nonWitnessValue,
      script: witnessScript,
      source: 'witness_utxo',
      utxoUnusable,
    };
  }
  if (nonWitnessScript) {
    return {
      witnessValue,
      nonWitnessValue,
      script: nonWitnessScript,
      source: 'non_witness_utxo',
      utxoUnusable,
    };
  }
  return { witnessValue, nonWitnessValue, script: null, source: null, utxoUnusable };
}

function leafRequired(script: Uint8Array): number {
  try {
    const decoded = OutScript.decode(script);
    if (decoded.type === 'tr_ms') return decoded.m;
    if (decoded.type === 'tr_ns') return decoded.pubkeys.length;
    if (decoded.type === 'pk') return 1;
  } catch {
    return 1;
  }
  let pushes = 0;
  try {
    for (const op of Script.decode(script)) {
      if (op instanceof Uint8Array && (op.length === 32 || op.length === 33)) pushes += 1;
    }
  } catch {
    return 1;
  }
  return Math.max(1, pushes);
}

function tapLeaves(input: InputLike): TapLeafView[] {
  const leaves: TapLeafView[] = [];
  for (const entry of input.tapLeafScript ?? []) {
    const control = entry[0];
    const scriptWithVersion = entry[1];
    const leafVersion = scriptWithVersion[scriptWithVersion.length - 1] ?? 0;
    const script = scriptWithVersion.subarray(0, -1);
    let controlBlock: string;
    try {
      controlBlock = bytesToHex(TaprootControlBlock.encode(control));
    } catch {
      controlBlock = '';
    }
    leaves.push({
      leafVersion,
      script: bytesToHex(script),
      disassembly: disassemble(script),
      controlBlock,
    });
  }
  return leaves;
}

function signatureState(
  input: InputLike,
  scriptType: string,
  hints: SpendHints,
  prevoutScript: Uint8Array | null,
): {
  finalized: boolean;
  present: number | null;
  required: number | null;
  complete: boolean;
  note: string | null;
  paths: SignaturePath[];
} {
  const finalized = Boolean(input.finalScriptSig?.length || input.finalScriptWitness?.length);
  if (scriptType.startsWith('P2TR')) {
    const keyPresent = input.tapKeySig ? 1 : 0;
    const keyAvailable = Boolean(input.tapInternalKey) || !input.tapLeafScript?.length;
    const paths: SignaturePath[] = [];
    if (keyAvailable) {
      paths.push({ kind: 'key', present: keyPresent, required: 1, complete: keyPresent >= 1 });
    }
    let scriptPresent = 0;
    let scriptRequired: number | null = null;
    let scriptComplete = false;
    for (const entry of input.tapLeafScript ?? []) {
      const scriptWithVersion = entry[1];
      const leafVersion = scriptWithVersion[scriptWithVersion.length - 1] ?? 0xc0;
      const script = scriptWithVersion.subarray(0, -1);
      let hash: Uint8Array;
      try {
        hash = tapLeafHash(script, leafVersion);
      } catch {
        continue;
      }
      const present = (input.tapScriptSig ?? []).filter((sig) =>
        equalBytes(sig[0].leafHash, hash),
      ).length;
      const required = leafRequired(script);
      const complete = present >= required;
      if (scriptRequired === null || complete || (!scriptComplete && present >= scriptPresent)) {
        scriptPresent = present;
        scriptRequired = required;
        scriptComplete = scriptComplete || complete;
      }
    }
    if ((input.tapLeafScript?.length ?? 0) > 0) {
      paths.push({
        kind: 'script',
        present: scriptPresent,
        required: scriptRequired,
        complete: scriptComplete,
      });
    }
    const complete = finalized || paths.some((path) => path.complete);
    const required = paths.find((path) => path.complete)?.required ?? paths[0]?.required ?? null;
    const present = paths.find((path) => path.complete)?.present ?? paths[0]?.present ?? 0;
    return {
      finalized,
      present: finalized ? (required ?? present) : present,
      required,
      complete,
      note: finalized
        ? 'A final script is already present. Partial signatures may have been cleared.'
        : 'Taproot can be satisfied by a key-path signature or by a fully signed script-path leaf.',
      paths,
    };
  }

  const witnessPubs = pubkeyList(hints.witnessScript);
  const redeemPubs = pubkeyList(hints.redeemScript);
  const multisigPubs = witnessPubs.length > 0 ? witnessPubs : redeemPubs;
  let required: number | null = null;
  if (
    scriptType === 'P2WSH' ||
    scriptType === 'P2SH-P2WSH' ||
    scriptType === 'P2SH' ||
    scriptType === 'P2MS'
  ) {
    const view = scriptView(hints.witnessScript) ?? scriptView(hints.redeemScript);
    required =
      view?.multisig?.required ??
      (scriptType === 'P2SH' || scriptType === 'P2WSH' || scriptType === 'P2SH-P2WSH' ? null : 1);
  } else if (
    scriptType === 'P2PKH' ||
    scriptType === 'P2WPKH' ||
    scriptType === 'P2SH-P2WPKH' ||
    scriptType === 'P2PK'
  ) {
    required = 1;
  }
  const singleSig =
    scriptType === 'P2PKH' ||
    scriptType === 'P2WPKH' ||
    scriptType === 'P2SH-P2WPKH' ||
    scriptType === 'P2PK';
  const present = singleSig
    ? countSingleSig(input.partialSig, singleSigHashes(scriptType, prevoutScript, hints))
    : countMatching(input.partialSig, multisigPubs);
  const complete = finalized || (required !== null && present >= required);
  const note = finalized
    ? 'A final script is already present. Partial signatures may have been cleared.'
    : required === null
      ? 'The number of required signatures could not be determined from the scripts in the PSBT.'
      : null;
  return {
    finalized,
    present: finalized && required !== null ? required : present,
    required,
    complete,
    note,
    paths: [
      {
        kind: 'input',
        present: finalized && required !== null ? required : present,
        required,
        complete,
      },
    ],
  };
}

function mapXpubs(global: RawGlobal): XpubView[] {
  const rows = global.xpub ?? [];
  return rows.map((entry) => {
    const key = entry[0] as XpubStruct;
    const origin = entry[1];
    const family = xpubVersionFamily(key.version);
    return {
      version: u32beHex(key.version),
      versionFamily: family ?? null,
      privateKey: isPrivateExtendedVersion(key.version),
      depth: key.depth,
      parentFingerprint: fingerprintHex(key.parentFingerprint),
      childNumber: key.childNumber,
      chainCode: bytesToHex(key.chainCode),
      publicKey: bytesToHex(key.publicKey),
      originFingerprint: fingerprintHex(origin.fingerprint),
      originPath: formatDerivationPath(origin.path),
      originPathIndexes: [...origin.path],
    };
  });
}

function hintsFor(input: InputLike): SpendHints {
  return {
    redeemScript: input.redeemScript,
    witnessScript: input.witnessScript,
    tapLeaf: (input.tapLeafScript?.length ?? 0) > 0,
    tapMerkleRoot: Boolean(input.tapMerkleRoot?.length),
    tapKeySig: Boolean(input.tapKeySig?.length),
  };
}

function inspectInput(tx: Transaction, index: number, network: NetworkName): InputView {
  const input = tx.getInput(index);
  const prev = readPrevout(input);
  const hints = hintsFor(input);
  const kind = prev.script
    ? classifyScript(prev.script, hints)
    : { scriptType: 'unknown', known: false, unspendable: false };
  const taproot = kind.scriptType.startsWith('P2TR');
  const sighash = describeSighash(input.sighashType, taproot);
  const signatures = signatureState(input, kind.scriptType, hints, prev.script);
  const valueSats = prev.witnessValue ?? prev.nonWitnessValue;
  return {
    index,
    txid: input.txid ? bytesToHex(input.txid) : null,
    vout: input.index ?? null,
    sequence: input.sequence ?? null,
    valueSats,
    valueSource: prev.source,
    witnessValueSats: prev.witnessValue,
    nonWitnessValueSats: prev.nonWitnessValue,
    utxoUnusable: prev.utxoUnusable,
    scriptHex: prev.script ? bytesToHex(prev.script) : null,
    scriptDisassembly: prev.script ? disassemble(prev.script) : null,
    scriptType: prev.script ? kind.scriptType : 'unknown',
    scriptKnown: Boolean(prev.script) && kind.known,
    address: prev.script ? addressForScript(prev.script, NETWORKS[network]) : null,
    sighashType: sighash.type,
    sighash: sighash.name,
    sighashDefault: sighash.isDefault,
    partialSignatures: (input.partialSig ?? []).map((entry) => ({
      pubkey: bytesToHex(entry[0]),
      signature: bytesToHex(entry[1]),
    })),
    derivations: derivationsOf(input),
    tapInternalKey: input.tapInternalKey ? bytesToHex(input.tapInternalKey) : null,
    tapMerkleRoot: input.tapMerkleRoot ? bytesToHex(input.tapMerkleRoot) : null,
    tapKeySig: input.tapKeySig ? bytesToHex(input.tapKeySig) : null,
    tapScriptSigs: (input.tapScriptSig ?? []).map((entry) => ({
      pubkey: bytesToHex(entry[0].pubKey),
      leafHash: bytesToHex(entry[0].leafHash),
      signature: bytesToHex(entry[1]),
    })),
    tapLeaves: tapLeaves(input),
    redeemScript: scriptView(input.redeemScript),
    witnessScript: scriptView(input.witnessScript),
    finalized: signatures.finalized,
    signaturesPresent: signatures.present,
    signaturesRequired: signatures.required,
    signatureComplete: signatures.complete,
    signatureNote: signatures.note,
    paths: signatures.paths,
  };
}

function inspectOutput(tx: Transaction, index: number, network: NetworkName): OutputView {
  const output = tx.getOutput(index);
  const script = asBytes(output.script) ?? null;
  const hints: SpendHints = {
    redeemScript: output.redeemScript,
    witnessScript: output.witnessScript,
    tapLeaf: (output.tapTree?.length ?? 0) > 0,
    tapMerkleRoot: false,
    tapKeySig: false,
  };
  const kind = script
    ? classifyScript(script, hints)
    : { scriptType: 'unknown', known: false, unspendable: false };
  const derivations = derivationsOf(output);
  let address: string | null;
  try {
    address = tx.getOutputAddress(index, NETWORKS[network]) ?? null;
  } catch {
    address = script ? addressForScript(script, NETWORKS[network]) : null;
  }
  const amountSats = typeof output.amount === 'bigint' ? satsToNumber(output.amount) : null;
  return {
    index,
    amountSats,
    scriptHex: script ? bytesToHex(script) : null,
    scriptDisassembly: script ? disassemble(script) : null,
    scriptType: script ? kind.scriptType : 'unknown',
    scriptKnown: Boolean(script) && kind.known,
    unspendable: kind.unspendable,
    address,
    dustThresholdSats: script ? dustThresholdSats(script) : null,
    derivations,
    likelyChange: false,
    changeClaimUnverified: false,
    redeemScript: scriptView(output.redeemScript),
    witnessScript: scriptView(output.witnessScript),
    tapInternalKey: output.tapInternalKey ? bytesToHex(output.tapInternalKey) : null,
    tapTree: (output.tapTree ?? []).map((leaf) => ({
      depth: leaf.depth,
      leafVersion: leaf.version,
      script: bytesToHex(leaf.script),
      disassembly: disassemble(leaf.script),
    })),
  };
}

function finalizableState(
  inputs: InputView[],
  feeSats: number | null,
): { finalizable: boolean; reason: string } {
  if (inputs.length === 0) {
    return { finalizable: false, reason: 'The PSBT has no inputs.' };
  }
  if (inputs.some((input) => input.valueSats === null) || feeSats === null) {
    return {
      finalizable: false,
      reason:
        'An input is missing its previous output value, so the transaction cannot be finalized safely.',
    };
  }
  if (feeSats < 0) {
    return { finalizable: false, reason: 'Outputs spend more than the inputs.' };
  }
  if (inputs.some((input) => !input.signatureComplete)) {
    return {
      finalizable: false,
      reason: 'At least one input does not yet have enough signatures.',
    };
  }
  return {
    finalizable: true,
    reason:
      'Every input has a final script or enough signatures present, and the fee is non-negative.',
  };
}

function changeOutputOf(output: OutputView): ChangeOutput {
  return {
    scriptType: output.scriptType,
    script: output.scriptHex ? hexToBytes(output.scriptHex) : null,
    redeemScript: output.redeemScript ? hexToBytes(output.redeemScript.hex) : null,
    witnessScript: output.witnessScript ? hexToBytes(output.witnessScript.hex) : null,
    tapInternalKey: output.tapInternalKey ? hexToBytes(output.tapInternalKey) : null,
    derivations: output.derivations,
  };
}

export function inspectPsbt(psbt: string, network: NetworkName = 'mainnet'): Inspection {
  const loaded = loadPsbt(psbt);
  const inputs = Array.from({ length: loaded.tx.inputsLength }, (_, index) =>
    inspectInput(loaded.tx, index, network),
  );
  const outputs = Array.from({ length: loaded.tx.outputsLength }, (_, index) =>
    inspectOutput(loaded.tx, index, network),
  );
  const changeInputs: ChangeInput[] = inputs.map((input) => ({
    scriptType: input.scriptType,
    multisig: Boolean(input.witnessScript?.multisig || input.redeemScript?.multisig),
    derivations: input.derivations,
  }));
  for (const output of outputs) {
    const assessed = assessChange(changeOutputOf(output), changeInputs);
    output.likelyChange = assessed.likelyChange;
    output.changeClaimUnverified = assessed.claimUnverified;
  }
  const valuesKnown =
    inputs.every((input) => input.valueSats !== null) &&
    outputs.every((output) => output.amountSats !== null);
  const totalInputSats = valuesKnown
    ? inputs.reduce((sum, input) => sum + (input.valueSats ?? 0), 0)
    : null;
  const totalOutputSats = outputs.every((output) => output.amountSats !== null)
    ? outputs.reduce((sum, output) => sum + (output.amountSats ?? 0), 0)
    : null;
  const feeSats =
    totalInputSats !== null && totalOutputSats !== null ? totalInputSats - totalOutputSats : null;
  const vsize = estimateVsize(loaded.tx);
  const feeRateSatPerVbyte =
    feeSats !== null && feeSats >= 0 && vsize.vsize > 0
      ? Math.round((feeSats / vsize.vsize) * 100) / 100
      : null;
  const likelyChange = outputs
    .filter((output) => output.likelyChange)
    .map((output) => ({
      index: output.index,
      amountSats: output.amountSats,
      address: output.address,
      path: output.derivations[0]?.path ?? null,
    }));
  const finalState = finalizableState(inputs, feeSats);
  const rbfSignaling = inputs.some(
    (input) => input.sequence !== null && input.sequence < 0xfffffffe,
  );
  return {
    encoding: loaded.encoding,
    network,
    psbtVersion: loaded.psbtVersion,
    psbtVersionName: loaded.psbtVersion === 2 ? 'BIP370' : 'BIP174',
    txVersion: loaded.tx.version,
    lockTime: loaded.tx.lockTime,
    rbfSignaling,
    txModifiable: loaded.global.txModifiable ?? null,
    unknownGlobalFields: loaded.global.unknown?.length ?? 0,
    xpubs: mapXpubs(loaded.global),
    inputs,
    outputs,
    totalInputSats,
    totalOutputSats,
    feeSats,
    vsize,
    feeRateSatPerVbyte,
    likelyChange,
    finalizable: finalState.finalizable,
    finalizableReason: finalState.reason,
  };
}

function feeRateNote(inspected: Inspection): string {
  if (inspected.feeSats === null) {
    return 'The fee rate cannot be computed because an input value is missing.';
  }
  if (inspected.vsize.source === 'final') {
    return 'Fee rate uses the virtual size of the finalized transaction.';
  }
  return 'Fee rate uses an estimated final virtual size. It is an estimate, not a measurement of a broadcast transaction.';
}

function summaryText(inspected: Inspection): string {
  const inputWord = inspected.inputs.length === 1 ? 'input' : 'inputs';
  const outputWord = inspected.outputs.length === 1 ? 'output' : 'outputs';
  const sentences = [
    `This ${inspected.psbtVersionName} PSBT has ${inspected.inputs.length} ${inputWord} and ${inspected.outputs.length} ${outputWord}.`,
  ];
  if (
    inspected.totalInputSats !== null &&
    inspected.totalOutputSats !== null &&
    inspected.feeSats !== null
  ) {
    if (inspected.feeSats < 0) {
      sentences.push(
        `Inputs total ${inspected.totalInputSats} sats and outputs total ${inspected.totalOutputSats} sats. Outputs exceed inputs by ${Math.abs(inspected.feeSats)} sats.`,
      );
    } else {
      sentences.push(
        `Inputs total ${inspected.totalInputSats} sats and outputs total ${inspected.totalOutputSats} sats. The fee is ${inspected.feeSats} sats.`,
      );
      if (inspected.feeRateSatPerVbyte !== null) {
        const sizePhrase =
          inspected.vsize.source === 'final' ? 'a final virtual size' : 'an estimated virtual size';
        sentences.push(
          `The fee rate is ${formatRate(inspected.feeRateSatPerVbyte)} sat/vB from ${sizePhrase} of ${inspected.vsize.vsize} vbytes.`,
        );
      }
    }
  } else {
    sentences.push(
      'The fee cannot be computed because at least one input is missing a previous output value.',
    );
  }
  if (inspected.likelyChange.length > 0) {
    const listed = inspected.likelyChange
      .map((change) => `output ${change.index}${change.address ? ` (${change.address})` : ''}`)
      .join(', ');
    const verb = inspected.likelyChange.length === 1 ? 'looks' : 'look';
    sentences.push(
      `${listed} ${verb} like change because the derivation key produces the output script and its fingerprint appears on an input. Derivation data comes from the PSBT creator and is only trusted after this check.`,
    );
  } else {
    sentences.push(
      'No output was accepted as change. Derivation data comes from the PSBT creator and is only trusted after the derivation key is checked against the output script.',
    );
  }
  if (inspected.rbfSignaling) {
    sentences.push(
      'RBF (BIP125 replace-by-fee) is signaled by at least one input sequence below 0xfffffffe.',
    );
  }
  if (inspected.lockTime > 0) {
    const locktimeKind =
      inspected.lockTime < 500_000_000
        ? `block height ${inspected.lockTime}`
        : `Unix timestamp ${inspected.lockTime}`;
    sentences.push(`Transaction locktime is set to ${locktimeKind}.`);
  }
  sentences.push(inspected.finalizableReason);
  sentences.push('Confirm the outputs, amounts, and fee on the signing device before signing.');
  return sentences.join(' ');
}

export function decodePsbt(psbt: string, network: NetworkName = 'mainnet') {
  const inspected = inspectPsbt(psbt, network);
  return {
    encoding: inspected.encoding,
    network: inspected.network,
    psbtVersion: inspected.psbtVersion,
    psbtVersionName: inspected.psbtVersionName,
    global: {
      txVersion: inspected.txVersion,
      lockTime: inspected.lockTime,
      rbfSignaling: inspected.rbfSignaling,
      inputCount: inspected.inputs.length,
      outputCount: inspected.outputs.length,
      txModifiable: inspected.txModifiable,
      unknownFieldCount: inspected.unknownGlobalFields,
      xpubs: inspected.xpubs,
    },
    inputs: inspected.inputs.map((input) => ({
      index: input.index,
      txid: input.txid,
      vout: input.vout,
      sequence: input.sequence,
      prevout: {
        valueSats: input.valueSats,
        source: input.valueSource,
        scriptHex: input.scriptHex,
        scriptType: input.scriptType,
        address: input.address,
      },
      sighash: { type: input.sighashType, name: input.sighash },
      partialSignatures: input.partialSignatures,
      derivations: input.derivations,
      taproot: {
        internalKey: input.tapInternalKey,
        merkleRoot: input.tapMerkleRoot,
        keySignature: input.tapKeySig,
        scriptSignatures: input.tapScriptSigs,
        leaves: input.tapLeaves,
      },
      redeemScript: input.redeemScript,
      witnessScript: input.witnessScript,
      finalized: input.finalized,
    })),
    outputs: inspected.outputs.map((output) => ({
      index: output.index,
      amountSats: output.amountSats,
      address: output.address,
      scriptHex: output.scriptHex,
      scriptType: output.scriptType,
      derivations: output.derivations,
      redeemScript: output.redeemScript,
      witnessScript: output.witnessScript,
      taproot: {
        internalKey: output.tapInternalKey,
        tree: output.tapTree,
      },
    })),
  };
}

export function summarizePsbt(psbt: string, network: NetworkName) {
  const inspected = inspectPsbt(psbt, network);
  return {
    network: inspected.network,
    psbtVersion: inspected.psbtVersion,
    psbtVersionName: inspected.psbtVersionName,
    rbfSignaling: inspected.rbfSignaling,
    locktime: inspected.lockTime,
    inputCount: inspected.inputs.length,
    outputCount: inspected.outputs.length,
    totalInputSats: inspected.totalInputSats,
    totalOutputSats: inspected.totalOutputSats,
    feeSats: inspected.feeSats,
    estimatedVsize: inspected.vsize.vsize,
    estimatedWeight: inspected.vsize.weight,
    vsizeSource: inspected.vsize.source,
    vsizeUncertain: inspected.vsize.uncertain,
    feeRateSatPerVbyte: inspected.feeRateSatPerVbyte,
    feeRateNote: feeRateNote(inspected),
    derivationNote:
      'BIP32 derivation data comes from the PSBT creator. It is only trusted after the derivation key is checked against the output script.',
    assumptions: inspected.vsize.assumptions,
    likelyChange: inspected.likelyChange,
    inputs: inspected.inputs.map((input) => ({
      index: input.index,
      valueSats: input.valueSats,
      scriptType: input.scriptType,
      address: input.address,
    })),
    outputs: inspected.outputs.map((output) => ({
      index: output.index,
      amountSats: output.amountSats,
      scriptType: output.scriptType,
      address: output.address,
      likelyChange: output.likelyChange,
    })),
    finalizable: inspected.finalizable,
    summary: summaryText(inspected),
  };
}

export function signingStatus(psbt: string) {
  const inspected = inspectPsbt(psbt, 'mainnet');
  return {
    finalizable: inspected.finalizable,
    finalizableReason: inspected.finalizableReason,
    note: 'Signature counts compare signatures present with signatures required by the script. This tool does not verify that a signature is cryptographically valid.',
    inputs: inspected.inputs.map((input) => ({
      index: input.index,
      scriptType: input.scriptType,
      finalized: input.finalized,
      sighash: input.sighash,
      signaturesPresent: input.signaturesPresent,
      signaturesRequired: input.signaturesRequired,
      complete: input.signatureComplete,
      paths: input.paths,
      note: input.signatureNote,
    })),
  };
}

export function explainScripts(psbt: string, network: NetworkName = 'mainnet') {
  const inspected = inspectPsbt(psbt, network);
  return {
    network: inspected.network,
    inputs: inspected.inputs.map((input) => ({
      index: input.index,
      scriptType: input.scriptType,
      address: input.address,
      script: input.scriptHex
        ? { hex: input.scriptHex, disassembly: input.scriptDisassembly }
        : null,
      redeemScript: input.redeemScript,
      witnessScript: input.witnessScript,
      taprootLeaves: input.tapLeaves,
    })),
    outputs: inspected.outputs.map((output) => ({
      index: output.index,
      scriptType: output.scriptType,
      address: output.address,
      script: output.scriptHex
        ? { hex: output.scriptHex, disassembly: output.scriptDisassembly }
        : null,
      redeemScript: output.redeemScript,
      witnessScript: output.witnessScript,
      taprootTree: output.tapTree,
    })),
  };
}

export type ValidateOptions = {
  network: NetworkName;
  maxFeeRateSatVb?: number;
  maxFeePercent?: number;
};

function derivationMismatch(
  path: readonly number[],
  network: NetworkName,
  where: string,
): string | null {
  const family = coinTypeFamily(path);
  if (!family || family === networkFamily(network)) return null;
  const coin = coinTypeIndex(path);
  return `${where} derivation ${formatDerivationPath(path)} uses coin type ${coin}, which is for ${family}, not ${network}. An address encoded for ${network} would be for a different network than these keys.`;
}

export function validatePsbt(psbt: string, options: ValidateOptions) {
  const maxFeeRateSatVb = options.maxFeeRateSatVb ?? DEFAULT_MAX_FEE_RATE_SAT_VB;
  const maxFeePercent = options.maxFeePercent ?? DEFAULT_MAX_FEE_PERCENT;
  const inspected = inspectPsbt(psbt, options.network);
  const findings: Finding[] = [];
  const seenPrevouts = new Map<string, number>();

  for (const input of inspected.inputs) {
    if (input.txid !== null && input.vout !== null) {
      const prevoutKey = `${input.txid}:${input.vout}`;
      const firstIndex = seenPrevouts.get(prevoutKey);
      if (firstIndex !== undefined) {
        findings.push({
          severity: 'error',
          code: 'duplicate_input',
          message: `Input ${input.index} spends the same previous outpoint (${prevoutKey}) as input ${firstIndex}.`,
          inputIndex: input.index,
        });
      } else {
        seenPrevouts.set(prevoutKey, input.index);
      }
    }
    if (input.valueSats === null) {
      findings.push({
        severity: 'error',
        code: 'missing_utxo',
        message: input.utxoUnusable
          ? `Input ${input.index} includes UTXO data, but it does not yield a usable previous output value.`
          : `Input ${input.index} has neither a witness UTXO nor a non-witness UTXO, so its value is unknown.`,
        inputIndex: input.index,
      });
    }
    if (
      input.valueSource === 'witness_utxo' &&
      input.nonWitnessValueSats === null &&
      (input.scriptType === 'P2WPKH' ||
        input.scriptType === 'P2WSH' ||
        input.scriptType === 'P2SH-P2WPKH' ||
        input.scriptType === 'P2SH-P2WSH')
    ) {
      findings.push({
        severity: 'info',
        code: 'segwit_witness_utxo_only',
        message: `Input ${input.index} is segwit v0 and provides only a witness UTXO. The amount cannot be verified offline (CVE-2020-14199).`,
        inputIndex: input.index,
      });
    }
    if (input.valueSats !== null && input.valueSats > MAX_MONEY_SATS) {
      findings.push({
        severity: 'warning',
        code: 'amount_above_supply',
        message: `Input ${input.index} claims ${input.valueSats} sats, which is above the 21,000,000 BTC supply.`,
        inputIndex: input.index,
      });
    }
    if (!input.sighashDefault) {
      findings.push({
        severity: 'warning',
        code: 'sighash_nondefault',
        message: `Input ${input.index} uses ${input.sighash}. A non-default sighash can leave outputs or other inputs unsigned.`,
        inputIndex: input.index,
      });
    }
    if (input.scriptHex && !input.scriptKnown) {
      findings.push({
        severity: 'warning',
        code: 'unknown_script',
        message: `Input ${input.index} spends a script type this tool does not recognise (${input.scriptType}).`,
        inputIndex: input.index,
      });
    }
    for (const row of input.derivations) {
      const message = derivationMismatch(row.pathIndexes, options.network, `Input ${input.index}`);
      if (message) {
        findings.push({
          severity: 'error',
          code: 'network_mismatch',
          message,
          inputIndex: input.index,
        });
      }
    }
  }

  if (inspected.feeSats !== null && inspected.feeSats < 0) {
    findings.push({
      severity: 'error',
      code: 'outputs_exceed_inputs',
      message: `Outputs exceed inputs by ${Math.abs(inspected.feeSats)} sats.`,
    });
  }

  if (
    inspected.feeSats !== null &&
    inspected.feeSats >= 0 &&
    inspected.totalInputSats !== null &&
    inspected.totalInputSats > 0
  ) {
    const share = (inspected.feeSats / inspected.totalInputSats) * 100;
    if (share > maxFeePercent) {
      findings.push({
        severity: 'warning',
        code: 'fee_share_high',
        message: `The fee is ${formatRate(share)} percent of the total input value, above the ${maxFeePercent} percent threshold.`,
      });
    }
  }

  if (
    inspected.feeSats !== null &&
    inspected.feeSats >= 0 &&
    inspected.feeRateSatPerVbyte !== null
  ) {
    if (inspected.feeRateSatPerVbyte > maxFeeRateSatVb) {
      const sizeWord =
        inspected.vsize.source === 'final' ? 'final virtual size' : 'estimated virtual size';
      findings.push({
        severity: 'warning',
        code: 'fee_rate_high',
        message: `The fee rate is ${formatRate(inspected.feeRateSatPerVbyte)} sat/vB, above the ${maxFeeRateSatVb} sat/vB threshold. It is based on the ${sizeWord}.`,
      });
    }
  }

  if (inspected.vsize.uncertain) {
    findings.push({
      severity: 'info',
      code: 'fee_rate_uncertain',
      message:
        'The virtual size used for the fee rate is uncertain because an input script could not be classified.',
    });
  }

  const typeNames = new Set<string>();
  for (const input of inspected.inputs) {
    if (input.scriptHex && input.scriptKnown) typeNames.add(input.scriptType);
  }
  const seenAddresses = new Map<string, number>();
  for (const output of inspected.outputs) {
    if (output.scriptType === 'OP_RETURN' && output.amountSats !== null && output.amountSats > 0) {
      findings.push({
        severity: 'error',
        code: 'op_return_nonzero_value',
        message: `Output ${output.index} is an OP_RETURN carrying ${output.amountSats} sats, which would permanently burn those funds.`,
        outputIndex: output.index,
      });
    }
    if (output.address !== null) {
      const firstIndex = seenAddresses.get(output.address);
      if (firstIndex !== undefined) {
        findings.push({
          severity: 'warning',
          code: 'duplicate_output_address',
          message: `Output ${output.index} pays the same address (${output.address}) as output ${firstIndex}.`,
          outputIndex: output.index,
        });
      } else {
        seenAddresses.set(output.address, output.index);
      }
    }
    if (output.scriptHex && output.scriptKnown && output.scriptType !== 'OP_RETURN')
      typeNames.add(output.scriptType);
    if (output.changeClaimUnverified) {
      findings.push({
        severity: 'warning',
        code: 'change_claim_unverified',
        message: `Output ${output.index} reuses an input fingerprint, but the derivation key does not produce this output script. Derivation data comes from the PSBT creator and is not treated as change.`,
        outputIndex: output.index,
      });
    }
    if (output.amountSats !== null && output.amountSats > MAX_MONEY_SATS) {
      findings.push({
        severity: 'warning',
        code: 'amount_above_supply',
        message: `Output ${output.index} pays ${output.amountSats} sats, which is above the 21,000,000 BTC supply.`,
        outputIndex: output.index,
      });
    }
    if (output.scriptHex && !output.scriptKnown) {
      findings.push({
        severity: 'warning',
        code: 'unknown_script',
        message: `Output ${output.index} pays a script type this tool does not recognise.`,
        outputIndex: output.index,
      });
    }
    if (
      output.amountSats !== null &&
      output.dustThresholdSats !== null &&
      !output.unspendable &&
      output.amountSats < output.dustThresholdSats
    ) {
      findings.push({
        severity: 'warning',
        code: 'dust_output',
        message: `Output ${output.index} is ${output.amountSats} sats, below the dust threshold of ${output.dustThresholdSats} sats at ${DUST_RELAY_SAT_PER_KVBYTE} sat/kvB.`,
        outputIndex: output.index,
      });
    }
    for (const row of output.derivations) {
      const message = derivationMismatch(
        row.pathIndexes,
        options.network,
        `Output ${output.index}`,
      );
      if (message) {
        findings.push({
          severity: 'error',
          code: 'network_mismatch',
          message,
          outputIndex: output.index,
        });
      }
    }
  }

  for (const xpub of inspected.xpubs) {
    if (xpub.privateKey) {
      findings.push({
        severity: 'error',
        code: 'extended_private_key',
        message: `A global extended key uses private version bytes ${xpub.version}. This tool does not use it. Remove it before sharing the PSBT.`,
      });
    } else if (xpub.versionFamily && xpub.versionFamily !== networkFamily(options.network)) {
      findings.push({
        severity: 'error',
        code: 'network_mismatch',
        message: `A global extended public key uses version ${xpub.version}, which is for ${xpub.versionFamily}, not ${options.network}. Output addresses encoded for ${options.network} would be for a different network than this key.`,
      });
    }
  }

  if (typeNames.size > 1) {
    findings.push({
      severity: 'info',
      code: 'mixed_script_types',
      message: `The PSBT mixes script types: ${[...typeNames].sort().join(', ')}.`,
    });
  }

  return {
    network: options.network,
    thresholds: {
      maxFeeRateSatVb,
      maxFeePercent,
      dustRelaySatPerKvbyte: DUST_RELAY_SAT_PER_KVBYTE,
    },
    feeSats: inspected.feeSats,
    feeRateSatPerVbyte: inspected.feeRateSatPerVbyte,
    vsizeSource: inspected.vsize.source,
    findings,
  };
}
