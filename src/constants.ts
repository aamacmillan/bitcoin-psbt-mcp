export const VERSION = '0.1.0';

/** Default `validate_psbt` fee-rate warning threshold, in sat/vB. */
export const DEFAULT_MAX_FEE_RATE_SAT_VB = 500;

/** Default `validate_psbt` fee-share warning threshold, in percent of total input value. */
export const DEFAULT_MAX_FEE_PERCENT = 5;

/**
 * Bitcoin Core's default dust relay rate, in satoshis per 1000 virtual bytes.
 * Used only to flag outputs that standard nodes would treat as dust.
 */
export const DUST_RELAY_SAT_PER_KVBYTE = 3000;

/** Assumed ECDSA signature size, including the sighash byte, when no signature is present yet. */
export const ASSUMED_ECDSA_SIG_BYTES = 73;

/** Assumed Schnorr signature size when no signature is present and sighash is the taproot default. */
export const ASSUMED_SCHNORR_SIG_BYTES = 64;

/** Character cap on a PSBT string accepted by the parser. */
export const MAX_PSBT_CHARS = 2_000_000;

/** Maximum bitcoin supply, in sats. Amounts above this are not valid money. */
export const MAX_MONEY_SATS = 2_100_000_000_000_000;
