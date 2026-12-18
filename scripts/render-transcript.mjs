import { readFileSync, writeFileSync } from 'node:fs';
import {
  decodePsbt,
  explainScripts,
  signingStatus,
  summarizePsbt,
  validatePsbt,
} from '../dist/psbt/analyze.js';

const psbt = readFileSync('examples/psbts/p2wsh-2of3-partial.psbt', 'utf8').trim();
const decoded = decodePsbt(psbt, 'regtest');
const summary = summarizePsbt(psbt, 'regtest');
const status = signingStatus(psbt);
const explained = explainScripts(psbt, 'regtest');
const validated = validatePsbt(psbt, { network: 'regtest' });

const input = summary.inputs[0];
const payment = summary.outputs.find((output) => !output.likelyChange);
const change = summary.outputs.find((output) => output.likelyChange);
const signing = status.inputs[0];
const findings =
  validated.findings.length === 0
    ? 'validate_psbt returned no findings.'
    : validated.findings.map((finding) => `${finding.severity}: ${finding.message}`).join('\n');

const review = [
  '# Sample review',
  '',
  'This is a review of `examples/psbts/p2wsh-2of3-partial.psbt` on regtest.',
  'The JSON blocks are the tool output for that file. `scripts/render-transcript.mjs` writes this page from the built server.',
  '',
  '## Assistant',
  '',
  summary.summary,
  `The input spends a ${input.scriptType} output worth ${input.valueSats} sats. The witness script is a 2-of-3 multisig.`,
  `Output ${payment.index} pays ${payment.amountSats} sats to ${payment.address}.`,
  `Output ${change.index} pays ${change.amountSats} sats to ${change.address}.`,
  `Signing status: ${signing.signaturesPresent} of ${signing.signaturesRequired} signatures are present.`,
  'The count is not a check that the signature is valid.',
  findings,
  '',
  'Verify every output address, amount, and the fee on the signing device before you sign. This review is advisory. The signing device remains the source of truth. This tool does not sign or broadcast.',
  '',
  '## decode_psbt',
  '',
  '```json',
  JSON.stringify(decoded, null, 2),
  '```',
  '',
  '## summarize_psbt',
  '',
  '```json',
  JSON.stringify(summary, null, 2),
  '```',
  '',
  '## signing_status',
  '',
  '```json',
  JSON.stringify(status, null, 2),
  '```',
  '',
  '## explain_scripts',
  '',
  '```json',
  JSON.stringify(explained, null, 2),
  '```',
  '',
  '## validate_psbt',
  '',
  '```json',
  JSON.stringify(validated, null, 2),
  '```',
  '',
].join('\n');

if (review.includes('\u2014')) {
  throw new Error('Transcript contains an em dash.');
}
writeFileSync('examples/transcript.md', review);
process.stdout.write('Wrote examples/transcript.md\n');
