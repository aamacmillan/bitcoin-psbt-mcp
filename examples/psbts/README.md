# Example PSBTs

These files are regtest PSBTs produced by `scripts/generate-fixtures.ts`.
The script creates throwaway keys in memory, builds the PSBTs, and discards the keys.
Only the PSBTs are committed. They contain public keys and, where noted, signatures. They do not contain private keys or seeds.
BIP32 fingerprints and paths are labels used to demonstrate change detection. They were not derived from a seed.
Addresses use the regtest bech32 prefix `bcrt`.

## p2wpkh-change.psbt

Unsigned single-sig P2WPKH spend on regtest. Input value 100,000 sats. Payment 60,000 sats. Change 39,000 sats. Fee 1,000 sats. Payment address: bcrt1q3h9p73lcjlfk6gl7jlclwzl5gpr343rkqrvral. Change address: bcrt1qhhd8jvexd053lyxt9hfetzanr6jjx94zzgvspe. The input and change output share master fingerprint 01020304. Paths are m/84'/1'/0'/0/0 and m/84'/1'/0'/1/0. Those origins are labels on throwaway keys. They were not derived from a seed.

## p2wsh-2of3-partial.psbt

2-of-3 P2WSH multisig on regtest, signed by one key and not finalized. Input value 300,000 sats. Payment 250,000 sats. Change 40,000 sats. Fee 10,000 sats. Payment address: bcrt1qv48afds7fucf7e20wnanju66xqklcmz8yxwuuc. Change address: bcrt1q3y6nc7el2tg9vwq4hd7pcxaey3s64cgxh4gm4kut2x48n22w2mhqhva5zw. The change output is the same 2-of-3 witness script and lists all three cosigner derivations. One signature is present and two are required. Input and change use master fingerprint 01020304.

## p2tr-keypath.psbt

Unsigned Taproot key-path spend on regtest. Input value 80,000 sats. Payment 50,000 sats. Change 29,000 sats. Fee 1,000 sats. Input address: bcrt1pqz8w5a4jz94cknxemezl3gnwxx7qsalhddl5k50dj85r93k4nk6q7gx6k7. Payment address: bcrt1qds2xxl5n35dg8mrvu98la4zs5wqux4hf6tvaun. Change address: bcrt1pvx6c0uk33765jsgst3slm9aranz6z3xqa42e4rfhrcr7ern9et4qdh0nx4. Input and change use fingerprint 01020304 and paths m/86'/1'/0'/0/0 and m/86'/1'/0'/1/0.

## p2tr-scriptpath.psbt

Unsigned Taproot script-path spend on regtest. The input carries one tapscript leaf. Input value 80,000 sats. Payment 70,000 sats. Fee 10,000 sats. There is no change output. Input address: bcrt1pq0c08vax4zhh4npemrcw00c98qqfxehejptt834x6vyjvhfxf8xsrc9rw7. Payment address: bcrt1qr44g6252w4lf35lfvzkxxvqs7s6z6vscy3qhp8.

## high-fee.psbt

Unsigned P2WPKH spend with a large fee, for the fee checks. Input value 1,000,000 sats. Output 10,000 sats. Fee 990,000 sats, which is 99 percent of the input. Payment address: bcrt1qjm0j6en78mczqyysp7u90y3v00sga606xezfrp.

## sighash-none.psbt

P2WPKH input signed with SIGHASH_NONE and not finalized. Input value 40,000 sats. Output 30,000 sats. Fee 10,000 sats. SIGHASH_NONE does not commit to the outputs. Output address: bcrt1qcgttmsv7j53s5qkmd7kcsaryyvkz63tuwa6lz7.

## missing-utxo.psbt

PSBT whose only input has a previous outpoint and no witness UTXO or non-witness UTXO. The output is 21,000 sats. The fee cannot be computed. Output address: bcrt1q99s9pn6pn8arm35r40a5xckufmdmfak3uwcgxe.

## dust-output.psbt

Unsigned P2WPKH spend with a 100 sat output, which is below the dust threshold. Input value 50,000 sats. Dust output 100 sats. Change 49,000 sats. Fee 900 sats. Dust address: bcrt1qncn82rvs44try2xjelu4zdxjyx2u7ypkysjref. Change address: bcrt1qeag0tpktyf5vc92p9nmrmfq6eh3fpvu63nta68.

## unknown-script.psbt

Unsigned P2WPKH spend with one non-standard output script (a single OP_2) and one P2WPKH output. Input value 50,000 sats. Non-standard output 20,000 sats. P2WPKH output 29,000 sats. Fee 1,000 sats. P2WPKH address: bcrt1qyx3tr2ffcl77u9lkk09fp4s9wayp0ppwey59zp.

## outputs-exceed-inputs.psbt

Unsigned P2WPKH spend whose output is larger than its input. Input value 1,000 sats. Output 5,000 sats. Output address: bcrt1qgpcjyrghxnmnhwv7k5cygzlnqlvcy252pshhth.
