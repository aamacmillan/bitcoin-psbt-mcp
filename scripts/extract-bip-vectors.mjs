// Extracts PSBT test vectors from a local BIP mediawiki file.
// Usage: node scripts/extract-bip-vectors.mjs <mediawiki> <out.json> <source-url>
import { readFileSync, writeFileSync } from 'node:fs';

const [file, out, source] = process.argv.slice(2);
if (!file || !out || !source) {
  process.stderr.write(
    'Usage: node scripts/extract-bip-vectors.mjs <mediawiki> <out.json> <source-url>\n',
  );
  process.exit(1);
}

const text = readFileSync(file, 'utf8');
const section = text.split(/^==Test Vectors==\s*$/m)[1];
if (!section) throw new Error(`No test vector section in ${file}`);

const invalidPart = section.split(/^The following are invalid PSBTs:?\s*$/m)[1];
if (!invalidPart) throw new Error('No invalid PSBT section');
const [invalidText, afterInvalid] = invalidPart.split(/^The following are valid PSBTs:?\s*$/m);
if (!afterInvalid) throw new Error('No valid PSBT section');

// BIP 370 places some structurally present PSBTs after the valid list, under
// "The timelock for the following PSBTs cannot be computed". Those are not valid vectors.
const cannotMarker = /^The timelock for the following PSBTs cannot be computed:?\s*$/m;
const [validText, cannotText = ''] = afterInvalid.split(cannotMarker);

function cases(body, valid, sectionName) {
  if (!body.trim()) return [];
  const blocks = body.split(/^\* Case: /m).slice(1);
  return blocks.map((block) => {
    const name = block.split('\n', 1)[0].trim();
    const base64 = block
      .match(/\*\* Base64 String: <pre>([\s\S]*?)<\/pre>/)?.[1]
      ?.replace(/\s+/g, '');
    if (!name || !base64) throw new Error(`Missing base64 for case: ${name}`);
    return sectionName ? { valid, section: sectionName, name, base64 } : { valid, name, base64 };
  });
}

const vectors = [
  ...cases(invalidText, false),
  ...cases(validText, true),
  ...cases(cannotText, false, 'timelock-cannot-be-computed'),
];
const payload = {
  source,
  extractedFrom: 'Test Vectors section of the BIP mediawiki. Base64 strings are copied unchanged.',
  vectors,
};
writeFileSync(out, `${JSON.stringify(payload, null, 2)}\n`);
process.stdout.write(`${out}: ${vectors.length} vectors\n`);
