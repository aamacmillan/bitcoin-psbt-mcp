# Sample review

This is a review of `examples/psbts/p2wsh-2of3-partial.psbt` on regtest.
The JSON blocks are the tool output for that file. `scripts/render-transcript.mjs` writes this page from the built server.

## Assistant

This BIP174 PSBT has 1 input and 2 outputs. Inputs total 300000 sats and outputs total 290000 sats. The fee is 10000 sats. The fee rate is 52.91 sat/vB from an estimated virtual size of 189 vbytes. output 1 (bcrt1q3y6nc7el2tg9vwq4hd7pcxaey3s64cgxh4gm4kut2x48n22w2mhqhva5zw) looks like change because the derivation key produces the output script and its fingerprint appears on an input. Derivation data comes from the PSBT creator and is only trusted after this check. At least one input does not yet have enough signatures. Confirm the outputs, amounts, and fee on the signing device before signing.
The input spends a P2WSH output worth 300000 sats. The witness script is a 2-of-3 multisig.
Output 0 pays 250000 sats to bcrt1qv48afds7fucf7e20wnanju66xqklcmz8yxwuuc.
Output 1 pays 40000 sats to bcrt1q3y6nc7el2tg9vwq4hd7pcxaey3s64cgxh4gm4kut2x48n22w2mhqhva5zw.
Signing status: 1 of 2 signatures are present.
The count is not a check that the signature is valid.
info: Input 0 is segwit v0 and provides only a witness UTXO. The amount cannot be verified offline (CVE-2020-14199).
info: The PSBT mixes script types: P2WPKH, P2WSH.

Verify every output address, amount, and the fee on the signing device before you sign. This review is advisory. The signing device remains the source of truth. This tool does not sign or broadcast.

## decode_psbt

```json
{
  "encoding": "base64",
  "network": "regtest",
  "psbtVersion": 0,
  "psbtVersionName": "BIP174",
  "global": {
    "txVersion": 2,
    "lockTime": 0,
    "inputCount": 1,
    "outputCount": 2,
    "txModifiable": null,
    "unknownFieldCount": 0,
    "xpubs": []
  },
  "inputs": [
    {
      "index": 0,
      "txid": "3a64fce0d9c99450b0724acabff14e567b114419af6e4c2f5069274a64230308",
      "vout": 1,
      "sequence": 4294967295,
      "prevout": {
        "valueSats": 300000,
        "source": "witness_utxo",
        "scriptHex": "002089353c7b3f52d0563815bb7c1c1bb92461aae106bd51badb8b51aa79a94e56ee",
        "scriptType": "P2WSH",
        "address": "bcrt1q3y6nc7el2tg9vwq4hd7pcxaey3s64cgxh4gm4kut2x48n22w2mhqhva5zw"
      },
      "sighash": {
        "type": null,
        "name": "SIGHASH_ALL"
      },
      "partialSignatures": [
        {
          "pubkey": "0289eeda3154f7bb5ec1b418346aa1619e21bef80305744f62c71d219bff6f884a",
          "signature": "3044022031b7865914109455d63f55cf2adff379ac412bbbf59a6df1948beb328f53054702204a015b15fade59beea8cc33960ac23a14e90b39c72065dd73f0365990430d8a401"
        }
      ],
      "derivations": [
        {
          "source": "bip32",
          "pubkey": "0289eeda3154f7bb5ec1b418346aa1619e21bef80305744f62c71d219bff6f884a",
          "fingerprint": "01020304",
          "path": "m/48'/1'/0'/2'/0",
          "pathIndexes": [2147483696, 2147483649, 2147483648, 2147483650, 0]
        },
        {
          "source": "bip32",
          "pubkey": "0298b4e8c51c09497fb1cc814fe47c8823084e09552bd526343834f66c1dd5f85e",
          "fingerprint": "01020304",
          "path": "m/48'/1'/0'/2'/1",
          "pathIndexes": [2147483696, 2147483649, 2147483648, 2147483650, 1]
        },
        {
          "source": "bip32",
          "pubkey": "02b5d3e3c3699cbc07c393f90c0b4d67d675203fb62a9154d54915e9eaa2065391",
          "fingerprint": "01020304",
          "path": "m/48'/1'/0'/2'/2",
          "pathIndexes": [2147483696, 2147483649, 2147483648, 2147483650, 2]
        }
      ],
      "taproot": {
        "internalKey": null,
        "merkleRoot": null,
        "keySignature": null,
        "scriptSignatures": [],
        "leaves": []
      },
      "redeemScript": null,
      "witnessScript": {
        "hex": "52210289eeda3154f7bb5ec1b418346aa1619e21bef80305744f62c71d219bff6f884a210298b4e8c51c09497fb1cc814fe47c8823084e09552bd526343834f66c1dd5f85e2102b5d3e3c3699cbc07c393f90c0b4d67d675203fb62a9154d54915e9eaa206539153ae",
        "disassembly": "OP_UNKNOWN_2 <0289eeda3154f7bb5ec1b418346aa1619e21bef80305744f62c71d219bff6f884a> <0298b4e8c51c09497fb1cc814fe47c8823084e09552bd526343834f66c1dd5f85e> <02b5d3e3c3699cbc07c393f90c0b4d67d675203fb62a9154d54915e9eaa2065391> OP_UNKNOWN_3 OP_CHECKMULTISIG",
        "multisig": {
          "required": 2,
          "keys": 3
        }
      },
      "finalized": false
    }
  ],
  "outputs": [
    {
      "index": 0,
      "amountSats": 250000,
      "address": "bcrt1qv48afds7fucf7e20wnanju66xqklcmz8yxwuuc",
      "scriptHex": "0014654fd4b61e4f309f654f74fb39735a302dfc6c47",
      "scriptType": "P2WPKH",
      "derivations": [],
      "redeemScript": null,
      "witnessScript": null,
      "taproot": {
        "internalKey": null,
        "tree": []
      }
    },
    {
      "index": 1,
      "amountSats": 40000,
      "address": "bcrt1q3y6nc7el2tg9vwq4hd7pcxaey3s64cgxh4gm4kut2x48n22w2mhqhva5zw",
      "scriptHex": "002089353c7b3f52d0563815bb7c1c1bb92461aae106bd51badb8b51aa79a94e56ee",
      "scriptType": "P2WSH",
      "derivations": [
        {
          "source": "bip32",
          "pubkey": "0289eeda3154f7bb5ec1b418346aa1619e21bef80305744f62c71d219bff6f884a",
          "fingerprint": "01020304",
          "path": "m/48'/1'/0'/2'/1/0",
          "pathIndexes": [2147483696, 2147483649, 2147483648, 2147483650, 1, 0]
        },
        {
          "source": "bip32",
          "pubkey": "0298b4e8c51c09497fb1cc814fe47c8823084e09552bd526343834f66c1dd5f85e",
          "fingerprint": "01020304",
          "path": "m/48'/1'/0'/2'/1/1",
          "pathIndexes": [2147483696, 2147483649, 2147483648, 2147483650, 1, 1]
        },
        {
          "source": "bip32",
          "pubkey": "02b5d3e3c3699cbc07c393f90c0b4d67d675203fb62a9154d54915e9eaa2065391",
          "fingerprint": "01020304",
          "path": "m/48'/1'/0'/2'/1/2",
          "pathIndexes": [2147483696, 2147483649, 2147483648, 2147483650, 1, 2]
        }
      ],
      "redeemScript": null,
      "witnessScript": {
        "hex": "52210289eeda3154f7bb5ec1b418346aa1619e21bef80305744f62c71d219bff6f884a210298b4e8c51c09497fb1cc814fe47c8823084e09552bd526343834f66c1dd5f85e2102b5d3e3c3699cbc07c393f90c0b4d67d675203fb62a9154d54915e9eaa206539153ae",
        "disassembly": "OP_UNKNOWN_2 <0289eeda3154f7bb5ec1b418346aa1619e21bef80305744f62c71d219bff6f884a> <0298b4e8c51c09497fb1cc814fe47c8823084e09552bd526343834f66c1dd5f85e> <02b5d3e3c3699cbc07c393f90c0b4d67d675203fb62a9154d54915e9eaa2065391> OP_UNKNOWN_3 OP_CHECKMULTISIG",
        "multisig": {
          "required": 2,
          "keys": 3
        }
      },
      "taproot": {
        "internalKey": null,
        "tree": []
      }
    }
  ]
}
```

## summarize_psbt

```json
{
  "network": "regtest",
  "psbtVersion": 0,
  "psbtVersionName": "BIP174",
  "inputCount": 1,
  "outputCount": 2,
  "totalInputSats": 300000,
  "totalOutputSats": 290000,
  "feeSats": 10000,
  "estimatedVsize": 189,
  "estimatedWeight": 756,
  "vsizeSource": "estimate",
  "vsizeUncertain": false,
  "feeRateSatPerVbyte": 52.91,
  "feeRateNote": "Fee rate uses an estimated final virtual size. It is an estimate, not a measurement of a broadcast transaction.",
  "derivationNote": "BIP32 derivation data comes from the PSBT creator. It is only trusted after the derivation key is checked against the output script.",
  "assumptions": [
    "ECDSA signatures that are not present yet are counted as 73 bytes, including the sighash byte."
  ],
  "likelyChange": [
    {
      "index": 1,
      "amountSats": 40000,
      "address": "bcrt1q3y6nc7el2tg9vwq4hd7pcxaey3s64cgxh4gm4kut2x48n22w2mhqhva5zw",
      "path": "m/48'/1'/0'/2'/1/0"
    }
  ],
  "inputs": [
    {
      "index": 0,
      "valueSats": 300000,
      "scriptType": "P2WSH",
      "address": "bcrt1q3y6nc7el2tg9vwq4hd7pcxaey3s64cgxh4gm4kut2x48n22w2mhqhva5zw"
    }
  ],
  "outputs": [
    {
      "index": 0,
      "amountSats": 250000,
      "scriptType": "P2WPKH",
      "address": "bcrt1qv48afds7fucf7e20wnanju66xqklcmz8yxwuuc",
      "likelyChange": false
    },
    {
      "index": 1,
      "amountSats": 40000,
      "scriptType": "P2WSH",
      "address": "bcrt1q3y6nc7el2tg9vwq4hd7pcxaey3s64cgxh4gm4kut2x48n22w2mhqhva5zw",
      "likelyChange": true
    }
  ],
  "finalizable": false,
  "summary": "This BIP174 PSBT has 1 input and 2 outputs. Inputs total 300000 sats and outputs total 290000 sats. The fee is 10000 sats. The fee rate is 52.91 sat/vB from an estimated virtual size of 189 vbytes. output 1 (bcrt1q3y6nc7el2tg9vwq4hd7pcxaey3s64cgxh4gm4kut2x48n22w2mhqhva5zw) looks like change because the derivation key produces the output script and its fingerprint appears on an input. Derivation data comes from the PSBT creator and is only trusted after this check. At least one input does not yet have enough signatures. Confirm the outputs, amounts, and fee on the signing device before signing."
}
```

## signing_status

```json
{
  "finalizable": false,
  "finalizableReason": "At least one input does not yet have enough signatures.",
  "note": "Signature counts compare signatures present with signatures required by the script. This tool does not verify that a signature is cryptographically valid.",
  "inputs": [
    {
      "index": 0,
      "scriptType": "P2WSH",
      "finalized": false,
      "sighash": "SIGHASH_ALL",
      "signaturesPresent": 1,
      "signaturesRequired": 2,
      "complete": false,
      "paths": [
        {
          "kind": "input",
          "present": 1,
          "required": 2,
          "complete": false
        }
      ],
      "note": null
    }
  ]
}
```

## explain_scripts

```json
{
  "network": "regtest",
  "inputs": [
    {
      "index": 0,
      "scriptType": "P2WSH",
      "address": "bcrt1q3y6nc7el2tg9vwq4hd7pcxaey3s64cgxh4gm4kut2x48n22w2mhqhva5zw",
      "script": {
        "hex": "002089353c7b3f52d0563815bb7c1c1bb92461aae106bd51badb8b51aa79a94e56ee",
        "disassembly": "OP_0 <89353c7b3f52d0563815bb7c1c1bb92461aae106bd51badb8b51aa79a94e56ee>"
      },
      "redeemScript": null,
      "witnessScript": {
        "hex": "52210289eeda3154f7bb5ec1b418346aa1619e21bef80305744f62c71d219bff6f884a210298b4e8c51c09497fb1cc814fe47c8823084e09552bd526343834f66c1dd5f85e2102b5d3e3c3699cbc07c393f90c0b4d67d675203fb62a9154d54915e9eaa206539153ae",
        "disassembly": "OP_UNKNOWN_2 <0289eeda3154f7bb5ec1b418346aa1619e21bef80305744f62c71d219bff6f884a> <0298b4e8c51c09497fb1cc814fe47c8823084e09552bd526343834f66c1dd5f85e> <02b5d3e3c3699cbc07c393f90c0b4d67d675203fb62a9154d54915e9eaa2065391> OP_UNKNOWN_3 OP_CHECKMULTISIG",
        "multisig": {
          "required": 2,
          "keys": 3
        }
      },
      "taprootLeaves": []
    }
  ],
  "outputs": [
    {
      "index": 0,
      "scriptType": "P2WPKH",
      "address": "bcrt1qv48afds7fucf7e20wnanju66xqklcmz8yxwuuc",
      "script": {
        "hex": "0014654fd4b61e4f309f654f74fb39735a302dfc6c47",
        "disassembly": "OP_0 <654fd4b61e4f309f654f74fb39735a302dfc6c47>"
      },
      "redeemScript": null,
      "witnessScript": null,
      "taprootTree": []
    },
    {
      "index": 1,
      "scriptType": "P2WSH",
      "address": "bcrt1q3y6nc7el2tg9vwq4hd7pcxaey3s64cgxh4gm4kut2x48n22w2mhqhva5zw",
      "script": {
        "hex": "002089353c7b3f52d0563815bb7c1c1bb92461aae106bd51badb8b51aa79a94e56ee",
        "disassembly": "OP_0 <89353c7b3f52d0563815bb7c1c1bb92461aae106bd51badb8b51aa79a94e56ee>"
      },
      "redeemScript": null,
      "witnessScript": {
        "hex": "52210289eeda3154f7bb5ec1b418346aa1619e21bef80305744f62c71d219bff6f884a210298b4e8c51c09497fb1cc814fe47c8823084e09552bd526343834f66c1dd5f85e2102b5d3e3c3699cbc07c393f90c0b4d67d675203fb62a9154d54915e9eaa206539153ae",
        "disassembly": "OP_UNKNOWN_2 <0289eeda3154f7bb5ec1b418346aa1619e21bef80305744f62c71d219bff6f884a> <0298b4e8c51c09497fb1cc814fe47c8823084e09552bd526343834f66c1dd5f85e> <02b5d3e3c3699cbc07c393f90c0b4d67d675203fb62a9154d54915e9eaa2065391> OP_UNKNOWN_3 OP_CHECKMULTISIG",
        "multisig": {
          "required": 2,
          "keys": 3
        }
      },
      "taprootTree": []
    }
  ]
}
```

## validate_psbt

```json
{
  "network": "regtest",
  "thresholds": {
    "maxFeeRateSatVb": 500,
    "maxFeePercent": 5,
    "dustRelaySatPerKvbyte": 3000
  },
  "feeSats": 10000,
  "feeRateSatPerVbyte": 52.91,
  "vsizeSource": "estimate",
  "findings": [
    {
      "severity": "info",
      "code": "segwit_witness_utxo_only",
      "message": "Input 0 is segwit v0 and provides only a witness UTXO. The amount cannot be verified offline (CVE-2020-14199).",
      "inputIndex": 0
    },
    {
      "severity": "info",
      "code": "mixed_script_types",
      "message": "The PSBT mixes script types: P2WPKH, P2WSH."
    }
  ]
}
```
