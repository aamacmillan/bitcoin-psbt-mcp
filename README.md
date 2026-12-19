# bitcoin-psbt-mcp

**Your AI agent can now read a Bitcoin transaction before you sign it. It cannot sign it.**

bitcoin-psbt-mcp is an offline, read-only MCP server that inspects unsigned or partially signed Bitcoin PSBTs locally before signing, sending your PSBT nowhere (unlike hosted verifiers or broad wallet servers). This server never signs, broadcasts, or touches keys; your signing device remains the source of truth.

![Offline regtest PSBT review showing summary, likely change, signing status, warnings, and the signing-device reminder](examples/demo-regtest.png)

## Sample review (regtest)

Reviewing `examples/psbts/p2wsh-2of3-partial.psbt` on `regtest`:

```text
Prompt:  Review this PSBT before I sign it: <base64>

Summary: BIP174 PSBT, 1 input (300,000 sats, P2WSH 2-of-3 multisig) -> 2 outputs (290,000 sats)
         Fee: 10,000 sats (52.91 sat/vB from an estimated 189 vB)
Outputs: 0: 250,000 sats -> bcrt1qv48afds7fucf7e20wnanju66xqklcmz8yxwuuc (P2WPKH)
         1:  40,000 sats -> bcrt1q3y6nc7el2tg9vwq4hd7pcxaey3s64cgxh4gm4kut2x48n22w2mhqhva5zw (likely change, m/48'/1'/0'/2'/1/0)
         Derivation data comes from the PSBT creator and is only trusted after checking that the key produces the output script.
Signing: 1 of 2 signatures present (not finalizable; count is not cryptographic verification)
Checks:  info [segwit_witness_utxo_only] Input 0 is segwit v0 with only a witness UTXO; amount cannot be verified offline (CVE-2020-14199).
         info [mixed_script_types] The PSBT mixes script types: P2WPKH, P2WSH.

Verify every output address, amount, and the fee on the signing device before you sign.
This review is advisory. The signing device remains the source of truth. This tool does not sign or broadcast.
```

See `examples/transcript.md` for the full tool JSON output for this fixture.

## Install

Run with `npx` over stdio (Node.js 20 or newer):

```sh
npx -y bitcoin-psbt-mcp
```

### Claude Desktop

Add to `claude_desktop_config.json` (on macOS, `~/Library/Application Support/Claude/claude_desktop_config.json`), or copy `examples/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "bitcoin-psbt": {
      "command": "npx",
      "args": ["-y", "bitcoin-psbt-mcp"]
    }
  }
}
```

### Cursor

Add to `.cursor/mcp.json` in your project, or copy `examples/cursor-mcp.json`:

```json
{
  "mcpServers": {
    "bitcoin-psbt": {
      "command": "npx",
      "args": ["-y", "bitcoin-psbt-mcp"]
    }
  }
}
```

Sample prompt:

```text
Review this PSBT before I sign it: <base64>
```

The `review-psbt` prompt asks the client to call the tools in order and to finish by telling you to verify the transaction on the signing device.

### Build from source (for auditors)

```sh
git clone https://github.com/aamacmillan/bitcoin-psbt-mcp.git
cd bitcoin-psbt-mcp
npm ci && npm run build
```

To run a local build instead of `npx`, set `"command": "node"` and `"args": ["/absolute/path/to/bitcoin-psbt-mcp/dist/index.js"]` in your MCP client config.

## Safety model

The server never asks for private keys or seeds. It never signs. It never broadcasts. It makes no network calls and sends no telemetry.

Output is advisory. Amounts, addresses, and the fee still have to be checked on the signing device. The signing device remains the source of truth.

Signature counts are not a cryptographic check. A PSBT can list a signature that does not actually satisfy the input.

## What this does not do

- This server does not ask for private keys or seeds, does not sign, and does not broadcast. It makes no network calls and does not talk to a Bitcoin node. It does not build or modify a transaction.
- Output is advisory. Amounts, addresses, and the fee still have to be checked on the signing device, which remains the source of truth.
- Signature counts are not a cryptographic check. A PSBT can list a signature that does not actually satisfy the input.
- The fee rate is an estimate unless every input is already finalized.
- Change detection checks that a derivation key produces the output script. Derivation data still comes from the PSBT creator. The check is not descriptor-aware.
- Miniscript is not explained.
- BIP 370 describes a PSBT whose inputs mix a required height locktime with a required time locktime as a case where the locktime cannot be computed; this parser rejects that PSBT.

## Tools

| Tool              | Inputs                                                                                                       | Output                                                                                                                                                                                                                                                                                                                                  |
| ----------------- | ------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `decode_psbt`     | `psbt` (base64 or hex). `network` optional: `mainnet`, `testnet`, `signet`, or `regtest`. Default `mainnet`. | PSBT version (v0 is BIP174, v2 is BIP370 when the library accepts it), global fields, each input (prevout, value when witness or non-witness UTXO data is present, script type, sighash, partial signatures, BIP32 derivations, Taproot fields), each output (address for the selected network, value, script type, BIP32 derivations). |
| `summarize_psbt`  | `psbt`, `network`                                                                                            | Total in, total out, fee in sats, fee rate in sat/vB from an estimated final virtual size, likely change outputs, and a short plain-language summary.                                                                                                                                                                                   |
| `signing_status`  | `psbt`                                                                                                       | For each input, signatures present and required when that can be determined for single-sig, multisig from the witness script, or a Taproot key path or script leaf. Also whether the PSBT is finalizable.                                                                                                                               |
| `explain_scripts` | `psbt`. `network` optional, default `mainnet`.                                                               | Script type per input and output (`P2PKH`, `P2SH-P2WPKH`, `P2WPKH`, `P2WSH`, `P2TR key path`, `P2TR script path`, and a few other standard forms) plus a disassembly of redeem scripts, witness scripts, and tapscript leaves.                                                                                                          |
| `validate_psbt`   | `psbt`, `network`. Optional `maxFeeRateSatVb` (default 500) and `maxFeePercent` (default 5).                 | Findings with severity `info`, `warning`, or `error`.                                                                                                                                                                                                                                                                                   |

Likely change is an output whose derivation key produces that output script and whose fingerprint also appears on an input. BIP32 data comes from the PSBT creator. It is only trusted after that check. A fingerprint on its own is not enough. For a multisig input, the output must be the same script type and must list every cosigner key.

## Checks performed by validate_psbt

| Check                                                                                                              | Severity | Threshold                                                                                           |
| ------------------------------------------------------------------------------------------------------------------ | -------- | --------------------------------------------------------------------------------------------------- |
| Input has neither witness UTXO nor non-witness UTXO                                                                | error    |                                                                                                     |
| Fee rate above the configured threshold                                                                            | warning  | 500 sat/vB by default                                                                               |
| Fee above the configured share of total input value                                                                | warning  | 5 percent by default                                                                                |
| Outputs exceed inputs                                                                                              | error    |                                                                                                     |
| Derivation path coin type, or a global extended key version, belongs to a different network than the one requested | error    | BIP44 coin type 0 is mainnet. Coin type 1 is testnet, signet, and regtest.                          |
| Non-default sighash, including `SIGHASH_NONE` and `SIGHASH_ANYONECANPAY`                                           | warning  | Default is `SIGHASH_ALL` for legacy and segwit, and `SIGHASH_DEFAULT` or `SIGHASH_ALL` for Taproot. |
| Output value below the dust threshold                                                                              | warning  | Bitcoin Core's default dust relay rate of 3000 sat/kvB. OP_RETURN is not treated as dust.           |
| Unknown script type                                                                                                | warning  |                                                                                                     |
| More than one known script type in the PSBT                                                                        | info     |                                                                                                     |
| Output reuses an input fingerprint, but the derivation key does not produce the script                             | warning  | Code `change_claim_unverified`.                                                                     |
| Segwit v0 input has only a witness UTXO                                                                            | info     | The amount cannot be verified offline (CVE-2020-14199).                                             |
| An input or output value is above 21,000,000 BTC                                                                   | warning  | 2,100,000,000,000,000 sats.                                                                         |

Output scripts do not contain a network. A mainnet address and a testnet address for the same script differ only in the human-readable prefix or version byte. The network check uses BIP32 coin types and extended key version bytes when the PSBT has them. If those fields are absent, the tool cannot tell which network the keys belong to.

The fee rate uses an estimated final virtual size when the PSBT is not finalized. ECDSA signatures that are not present yet are counted as 73 bytes. Schnorr signatures that are not present yet are counted as 64 bytes when the sighash is the Taproot default, and as 65 bytes (the 64-byte signature plus one sighash byte) when a non-default sighash is set.

## Limitations

The fee rate is an estimate unless every input is already finalized. Change detection checks that a derivation key produces the output script. It is still not descriptor-aware, and the derivation data comes from the PSBT creator. PSBTv2 (BIP370) support depends on `@scure/btc-signer`. A PSBT the parser rejects is reported as a parse error. BIP 370 describes a PSBT whose inputs mix a required height locktime with a required time locktime as a case where the locktime cannot be computed. This parser rejects that PSBT.

Signature bytes are not verified. Miniscript is not explained. The server does not build a transaction and does not talk to a node. A PSBT whose witness UTXO and non-witness UTXO disagree is rejected by the parser rather than shown with a warning.

## Roadmap

Descriptor-aware change detection, and Miniscript explanation of witness and tapscript trees.

## Related

- [agent-audit-anchor](https://github.com/aamacmillan/agent-audit-anchor) keeps an AI agent audit log tamper-evident and timestamps batches with OpenTimestamps.

## Examples

`examples/psbts/` holds regtest PSBTs used by the tests. `examples/psbts/README.md` describes each file. `examples/transcript.md` is a sample review of the 2-of-3 multisig PSBT, using the tool output.

## Development

```sh
npm ci
npm run lint
npm run typecheck
npm run test:coverage
npm run build
```

Node.js 20 or newer is required. Tests are offline. `npm run fixtures` regenerates `examples/psbts/` with `tsx`, so the generator runs on Node 20 as well as newer Node versions.

## Licence

MIT. See [LICENSE](LICENSE).
