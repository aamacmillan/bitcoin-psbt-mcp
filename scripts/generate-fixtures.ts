/**
 * Build example PSBTs with throwaway keys.
 * Keys exist only in this process. The script refuses to write them.
 * Re-running replaces examples/psbts and changes addresses.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { base64, hex } from '@scure/base';
import * as btc from '@scure/btc-signer';
import { pubECDSA, pubSchnorr, randomPrivateKeyBytes } from '@scure/btc-signer/utils.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = join(root, 'examples', 'psbts');
const REGTEST = { bech32: 'bcrt', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef } as const;
const FINGERPRINT = 0x01020304;
const secrets: Uint8Array[] = [];

type Built = {
  file: string;
  base64: string;
  description: string;
};

function secretKey(): Uint8Array {
  const key = randomPrivateKeyBytes();
  secrets.push(key);
  return key;
}

function randomTxid(): Uint8Array {
  const id = new Uint8Array(32);
  crypto.getRandomValues(id);
  return id;
}

function origin(path: string): { fingerprint: number; path: number[] } {
  return { fingerprint: FINGERPRINT, path: btc.bip32Path(path) };
}

function paymentKey(): {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  payment: ReturnType<typeof btc.p2wpkh>;
} {
  const privateKey = secretKey();
  const publicKey = pubECDSA(privateKey);
  return { privateKey, publicKey, payment: btc.p2wpkh(publicKey, REGTEST) };
}

function containsSecret(text: string, secret: Uint8Array): boolean {
  if (text.includes(hex.encode(secret))) return true;
  if (text.includes(base64.encode(secret))) return true;
  return Buffer.from(text, 'utf8').includes(Buffer.from(secret));
}

function assertNoSecrets(texts: string[]): void {
  for (const secret of secrets) {
    for (const text of texts) {
      if (containsSecret(text, secret)) {
        throw new Error('Refusing to write a file that contains a generated private key.');
      }
    }
  }
}

function p2wpkhChange(): Built {
  const spend = paymentKey();
  const pay = paymentKey();
  const change = paymentKey();
  const tx = new btc.Transaction();
  tx.addInput({
    txid: randomTxid(),
    index: 0,
    witnessUtxo: { script: spend.payment.script, amount: 100_000n },
    bip32Derivation: [[spend.publicKey, origin("m/84'/1'/0'/0/0")]],
  });
  tx.addOutputAddress(pay.payment.address!, 60_000n, REGTEST);
  tx.addOutput({
    script: change.payment.script,
    amount: 39_000n,
    bip32Derivation: [[change.publicKey, origin("m/84'/1'/0'/1/0")]],
  });
  return {
    file: 'p2wpkh-change.psbt',
    base64: base64.encode(tx.toPSBT()),
    description: [
      'Unsigned single-sig P2WPKH spend on regtest.',
      'Input value 100,000 sats. Payment 60,000 sats. Change 39,000 sats. Fee 1,000 sats.',
      `Payment address: ${pay.payment.address}.`,
      `Change address: ${change.payment.address}.`,
      "The input and change output share master fingerprint 01020304. Paths are m/84'/1'/0'/0/0 and m/84'/1'/0'/1/0.",
      'Those origins are labels on throwaway keys. They were not derived from a seed.',
    ].join(' '),
  };
}

function p2wshPartial(): Built {
  const pairs = [0, 1, 2].map(() => {
    const privateKey = secretKey();
    return { privateKey, publicKey: pubECDSA(privateKey) };
  });
  pairs.sort((left, right) => btc.utils.compareBytes(left.publicKey, right.publicKey));
  const multisig = btc.p2ms(
    2,
    pairs.map((pair) => pair.publicKey),
  );
  const payment = btc.p2wsh(multisig, REGTEST);
  const pay = paymentKey();
  const tx = new btc.Transaction();
  tx.addInput({
    txid: randomTxid(),
    index: 1,
    witnessUtxo: { script: payment.script, amount: 300_000n },
    witnessScript: payment.witnessScript,
    bip32Derivation: pairs.map((pair, index) => [
      pair.publicKey,
      origin(`m/48'/1'/0'/2'/${index}`),
    ]),
  });
  tx.addOutputAddress(pay.payment.address!, 250_000n, REGTEST);
  tx.addOutput({
    script: payment.script,
    amount: 40_000n,
    witnessScript: payment.witnessScript,
    bip32Derivation: pairs.map((pair, index) => [
      pair.publicKey,
      origin(`m/48'/1'/0'/2'/1/${index}`),
    ]),
  });
  const signed = tx.sign(pairs[0]!.privateKey);
  if (signed !== 1) throw new Error(`Expected one partial signature, signed ${signed}.`);
  return {
    file: 'p2wsh-2of3-partial.psbt',
    base64: base64.encode(tx.toPSBT()),
    description: [
      '2-of-3 P2WSH multisig on regtest, signed by one key and not finalized.',
      'Input value 300,000 sats. Payment 250,000 sats. Change 40,000 sats. Fee 10,000 sats.',
      `Payment address: ${pay.payment.address}.`,
      `Change address: ${payment.address}.`,
      'The change output is the same 2-of-3 witness script and lists all three cosigner derivations.',
      'One signature is present and two are required.',
      'Input and change use master fingerprint 01020304.',
    ].join(' '),
  };
}

function p2trKeyPath(): Built {
  const privateKey = secretKey();
  const internal = pubSchnorr(privateKey);
  const spend = btc.p2tr(internal, undefined, REGTEST);
  const pay = paymentKey();
  const changeKey = secretKey();
  const changeInternal = pubSchnorr(changeKey);
  const change = btc.p2tr(changeInternal, undefined, REGTEST);
  const tx = new btc.Transaction();
  tx.addInput({
    txid: randomTxid(),
    index: 0,
    witnessUtxo: { script: spend.script, amount: 80_000n },
    tapInternalKey: spend.tapInternalKey,
    tapBip32Derivation: [[spend.tapInternalKey, { hashes: [], der: origin("m/86'/1'/0'/0/0") }]],
  });
  tx.addOutputAddress(pay.payment.address!, 50_000n, REGTEST);
  tx.addOutput({
    script: change.script,
    amount: 29_000n,
    tapInternalKey: change.tapInternalKey,
    tapBip32Derivation: [[change.tapInternalKey, { hashes: [], der: origin("m/86'/1'/0'/1/0") }]],
  });
  return {
    file: 'p2tr-keypath.psbt',
    base64: base64.encode(tx.toPSBT()),
    description: [
      'Unsigned Taproot key-path spend on regtest.',
      'Input value 80,000 sats. Payment 50,000 sats. Change 29,000 sats. Fee 1,000 sats.',
      `Input address: ${spend.address}.`,
      `Payment address: ${pay.payment.address}.`,
      `Change address: ${change.address}.`,
      "Input and change use fingerprint 01020304 and paths m/86'/1'/0'/0/0 and m/86'/1'/0'/1/0.",
    ].join(' '),
  };
}

function p2trScriptPath(): Built {
  const internal = pubSchnorr(secretKey());
  const leafPub = pubSchnorr(secretKey());
  const leaf = btc.p2tr_pk(leafPub);
  const spend = btc.p2tr(internal, { script: leaf.script, leafVersion: 0xc0 }, REGTEST);
  const pay = paymentKey();
  const tx = new btc.Transaction();
  tx.addInput({
    txid: randomTxid(),
    index: 0,
    witnessUtxo: { script: spend.script, amount: 80_000n },
    tapInternalKey: spend.tapInternalKey,
    tapMerkleRoot: spend.tapMerkleRoot,
    tapLeafScript: spend.tapLeafScript,
  });
  tx.addOutputAddress(pay.payment.address!, 70_000n, REGTEST);
  return {
    file: 'p2tr-scriptpath.psbt',
    base64: base64.encode(tx.toPSBT()),
    description: [
      'Unsigned Taproot script-path spend on regtest. The input carries one tapscript leaf.',
      'Input value 80,000 sats. Payment 70,000 sats. Fee 10,000 sats. There is no change output.',
      `Input address: ${spend.address}.`,
      `Payment address: ${pay.payment.address}.`,
    ].join(' '),
  };
}

function highFee(): Built {
  const spend = paymentKey();
  const pay = paymentKey();
  const tx = new btc.Transaction();
  tx.addInput({
    txid: randomTxid(),
    index: 0,
    witnessUtxo: { script: spend.payment.script, amount: 1_000_000n },
  });
  tx.addOutputAddress(pay.payment.address!, 10_000n, REGTEST);
  return {
    file: 'high-fee.psbt',
    base64: base64.encode(tx.toPSBT()),
    description: [
      'Unsigned P2WPKH spend with a large fee, for the fee checks.',
      'Input value 1,000,000 sats. Output 10,000 sats. Fee 990,000 sats, which is 99 percent of the input.',
      `Payment address: ${pay.payment.address}.`,
    ].join(' '),
  };
}

function sighashNone(): Built {
  const spend = paymentKey();
  const pay = paymentKey();
  const tx = new btc.Transaction();
  tx.addInput({
    txid: randomTxid(),
    index: 0,
    witnessUtxo: { script: spend.payment.script, amount: 40_000n },
    sighashType: btc.SigHash.NONE,
  });
  tx.addOutputAddress(pay.payment.address!, 30_000n, REGTEST);
  const signed = tx.sign(spend.privateKey, [btc.SigHash.NONE]);
  if (signed !== 1) throw new Error(`Expected SIGHASH_NONE signature, signed ${signed}.`);
  return {
    file: 'sighash-none.psbt',
    base64: base64.encode(tx.toPSBT()),
    description: [
      'P2WPKH input signed with SIGHASH_NONE and not finalized.',
      'Input value 40,000 sats. Output 30,000 sats. Fee 10,000 sats.',
      'SIGHASH_NONE does not commit to the outputs.',
      `Output address: ${pay.payment.address}.`,
    ].join(' '),
  };
}

function missingUtxo(): Built {
  const pay = paymentKey();
  const tx = new btc.Transaction();
  tx.addInput({ txid: randomTxid(), index: 0 });
  tx.addOutputAddress(pay.payment.address!, 21_000n, REGTEST);
  return {
    file: 'missing-utxo.psbt',
    base64: base64.encode(tx.toPSBT()),
    description: [
      'PSBT whose only input has a previous outpoint and no witness UTXO or non-witness UTXO.',
      'The output is 21,000 sats. The fee cannot be computed.',
      `Output address: ${pay.payment.address}.`,
    ].join(' '),
  };
}

function dustOutput(): Built {
  const spend = paymentKey();
  const dust = paymentKey();
  const change = paymentKey();
  const tx = new btc.Transaction();
  tx.addInput({
    txid: randomTxid(),
    index: 0,
    witnessUtxo: { script: spend.payment.script, amount: 50_000n },
    bip32Derivation: [[spend.publicKey, origin("m/84'/1'/0'/0/0")]],
  });
  tx.addOutputAddress(dust.payment.address!, 100n, REGTEST);
  tx.addOutput({
    script: change.payment.script,
    amount: 49_000n,
    bip32Derivation: [[change.publicKey, origin("m/84'/1'/0'/1/0")]],
  });
  return {
    file: 'dust-output.psbt',
    base64: base64.encode(tx.toPSBT()),
    description: [
      'Unsigned P2WPKH spend with a 100 sat output, which is below the dust threshold.',
      'Input value 50,000 sats. Dust output 100 sats. Change 49,000 sats. Fee 900 sats.',
      `Dust address: ${dust.payment.address}.`,
      `Change address: ${change.payment.address}.`,
    ].join(' '),
  };
}

function unknownScript(): Built {
  const spend = paymentKey();
  const change = paymentKey();
  const tx = new btc.Transaction({ allowUnknownOutputs: true });
  tx.addInput({
    txid: randomTxid(),
    index: 0,
    witnessUtxo: { script: spend.payment.script, amount: 50_000n },
  });
  tx.addOutput({ script: Uint8Array.from([0x52]), amount: 20_000n });
  tx.addOutputAddress(change.payment.address!, 29_000n, REGTEST);
  return {
    file: 'unknown-script.psbt',
    base64: base64.encode(tx.toPSBT()),
    description: [
      'Unsigned P2WPKH spend with one non-standard output script (a single OP_2) and one P2WPKH output.',
      'Input value 50,000 sats. Non-standard output 20,000 sats. P2WPKH output 29,000 sats. Fee 1,000 sats.',
      `P2WPKH address: ${change.payment.address}.`,
    ].join(' '),
  };
}

function outputsExceedInputs(): Built {
  const spend = paymentKey();
  const pay = paymentKey();
  const tx = new btc.Transaction();
  tx.addInput({
    txid: randomTxid(),
    index: 0,
    witnessUtxo: { script: spend.payment.script, amount: 1_000n },
  });
  tx.addOutputAddress(pay.payment.address!, 5_000n, REGTEST);
  return {
    file: 'outputs-exceed-inputs.psbt',
    base64: base64.encode(tx.toPSBT()),
    description: [
      'Unsigned P2WPKH spend whose output is larger than its input.',
      'Input value 1,000 sats. Output 5,000 sats.',
      `Output address: ${pay.payment.address}.`,
    ].join(' '),
  };
}

function readme(built: Built[]): string {
  const sections = built.map((item) => `## ${item.file}\n\n${item.description}\n`).join('\n');
  return [
    '# Example PSBTs',
    '',
    'These files are regtest PSBTs produced by `scripts/generate-fixtures.ts`.',
    'The script creates throwaway keys in memory, builds the PSBTs, and discards the keys.',
    'Only the PSBTs are committed. They contain public keys and, where noted, signatures. They do not contain private keys or seeds.',
    'BIP32 fingerprints and paths are labels used to demonstrate change detection. They were not derived from a seed.',
    'Addresses use the regtest bech32 prefix `bcrt`.',
    '',
    sections,
  ].join('\n');
}

const built = [
  p2wpkhChange(),
  p2wshPartial(),
  p2trKeyPath(),
  p2trScriptPath(),
  highFee(),
  sighashNone(),
  missingUtxo(),
  dustOutput(),
  unknownScript(),
  outputsExceedInputs(),
];

const readmeText = readme(built);
const pending = built.map((item) => `${item.base64}\n`);
assertNoSecrets([...pending, readmeText]);
mkdirSync(outDir, { recursive: true });
built.forEach((item, index) => {
  writeFileSync(join(outDir, item.file), pending[index] ?? '');
});
writeFileSync(join(outDir, 'README.md'), readmeText);
process.stdout.write(`Wrote ${built.length} PSBTs to ${outDir}\n`);
