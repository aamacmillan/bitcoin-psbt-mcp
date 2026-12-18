import { NETWORK, TEST_NETWORK, type BTC_NETWORK } from '@scure/btc-signer/utils.js';

export const NETWORK_NAMES = ['mainnet', 'testnet', 'signet', 'regtest'] as const;

export type NetworkName = (typeof NETWORK_NAMES)[number];

export type NetworkFamily = 'mainnet' | 'testnet';

/**
 * Signet uses the same address prefixes as testnet. Regtest uses the `bcrt` bech32 prefix.
 * Output scripts themselves do not carry a network. Address text is an encoding choice.
 */
export const NETWORKS: Record<NetworkName, BTC_NETWORK> = {
  mainnet: NETWORK,
  testnet: TEST_NETWORK,
  signet: { bech32: 'tb', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef },
  regtest: { bech32: 'bcrt', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef },
};

export function networkFamily(network: NetworkName): NetworkFamily {
  return network === 'mainnet' ? 'mainnet' : 'testnet';
}

export function isNetworkName(value: string): value is NetworkName {
  return (NETWORK_NAMES as readonly string[]).includes(value);
}

/**
 * BIP32 public version bytes, plus the common SLIP-0132 public versions used in PSBT global xpubs.
 * Private versions are recognised so a leaked extended private key is reported rather than ignored.
 */
const VERSION_FAMILIES: Record<number, NetworkFamily> = {
  0x0488b21e: 'mainnet',
  0x04b24746: 'mainnet',
  0x049d7cb2: 'mainnet',
  0x043587cf: 'testnet',
  0x045f1cf6: 'testnet',
  0x044a5262: 'testnet',
  0x0488ade4: 'mainnet',
  0x04358394: 'testnet',
};

const PRIVATE_VERSIONS = new Set<number>([0x0488ade4, 0x04358394]);

export function xpubVersionFamily(version: number): NetworkFamily | undefined {
  return VERSION_FAMILIES[version];
}

export function isPrivateExtendedVersion(version: number): boolean {
  return PRIVATE_VERSIONS.has(version);
}

/**
 * BIP44 coin type is the second hardened path element.
 * 0 is Bitcoin mainnet. 1 is testnet, signet, and regtest.
 */
export function coinTypeFamily(path: readonly number[]): NetworkFamily | undefined {
  if (path.length < 2) return undefined;
  const purpose = path[0];
  const coin = path[1];
  if (purpose === undefined || coin === undefined) return undefined;
  if ((purpose & 0x80000000) === 0 || (coin & 0x80000000) === 0) return undefined;
  const coinType = coin & 0x7fffffff;
  if (coinType === 0) return 'mainnet';
  if (coinType === 1) return 'testnet';
  return undefined;
}

export function coinTypeIndex(path: readonly number[]): number | undefined {
  const coin = path[1];
  if (coin === undefined || (coin & 0x80000000) === 0) return undefined;
  return coin & 0x7fffffff;
}
