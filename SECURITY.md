# Security

bitcoin-psbt-mcp is a read-only decoder. It does not ask for private keys or seeds, it does not sign, and it does not broadcast. It does not open network connections.

Do not paste private keys, seeds, or extended private keys into a PSBT or into an issue. A PSBT should contain only public data and signatures.

Findings from `validate_psbt` are advisory. The signing device remains the source of truth. This version counts signatures. It does not prove that a signature is valid for the input it claims to sign.

## Reporting

Report a vulnerability privately through [GitHub Security Advisories](https://github.com/aamacmillan/bitcoin-psbt-mcp/security/advisories/new) for this repository. Please include the PSBT only if it contains no secrets, and describe what the tool did that you did not expect.

Give the maintainer time to respond before any public disclosure.
