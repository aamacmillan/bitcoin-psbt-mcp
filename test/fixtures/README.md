# PSBT test vectors

`bip174.json` is extracted from the Test Vectors section of [BIP174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki).

`bip370.json` is extracted from the Test Vectors section of [BIP370](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki).

The extractor is `scripts/extract-bip-vectors.mjs`. It copies the Base64 strings and does not modify them.

Hand-built PSBTs live in `examples/psbts/`. They are produced by `scripts/generate-fixtures.ts`, which generates keys in memory and does not write them.
