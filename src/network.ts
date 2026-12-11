/**
 * Multi-network support (Wave 9, cluster 10): the single source of truth
 * for which Sui networks SuiForge can fork and what each network's
 * upstream endpoints are.
 *
 * Ground truth (verified 2026-12-12 against the pinned sui-fork
 * 1.85.3 binary, sha256 f80b43e8…a3f):
 *  - `sui-fork start --help`: "--network <NETWORK> Network to fork from,
 *    which can be mainnet, testnet, devnet, or a custom GraphQL URL
 *    [default: mainnet]". Upstream also accepts a custom GraphQL URL;
 *    SuiForge deliberately fences to the three named networks so every
 *    report/stamp/endpoint claim names a known network — a custom URL's
 *    chain identity cannot be verified from the string alone.
 *  - All three public GraphQL hosts answer live (chainIdentifier +
 *    epoch + checkpoint queries): graphql.{mainnet,testnet,devnet}.sui.io.
 *  - Bootability is bounded by the pinned binary's maximum protocol
 *    version (145 for 1.85.3), NOT by this enum: on 2026-12-12 mainnet
 *    was at protocol 145 (boots), testnet had moved to 146 in epoch
 *    1310 (latest panics; a pin inside epoch 1309 / protocol 144
 *    boots), and devnet's current incarnation (reset 2026-12-07) was
 *    protocol 146 from epoch 0 (no checkpoint in it boots until the
 *    engine pin moves). Engine start translates that panic into a
 *    named error; see explainProtocolVersionPanic in src/engine.
 *
 * Only `mainnet` carries the mainnet-equivalence stamp. A testnet or
 * devnet fork proves things about that network's state at the pin and
 * nothing about mainnet; the stamp is capped at YELLOW off-mainnet.
 */

export const NETWORKS = ['mainnet', 'testnet', 'devnet'] as const;
export type Network = (typeof NETWORKS)[number];
/** Back-compat alias (config-schema historically exported this name). */
export type ForkNetwork = Network;

export function isNetwork(value: unknown): value is Network {
  return (
    typeof value === 'string' &&
    (NETWORKS as readonly string[]).includes(value)
  );
}

/**
 * Validate a caller-supplied network. `undefined` means the historical
 * default, mainnet. Anything else must be exactly one of the enum
 * (surrounding whitespace is trimmed, case is not folded — "Mainnet"
 * is a typo to surface, not a network to guess). Custom GraphQL URLs,
 * which upstream sui-fork accepts, are rejected with the fence named.
 */
export function assertNetwork(
  value: unknown,
  context = 'network',
): Network {
  if (value === undefined) return 'mainnet';
  const trimmed = typeof value === 'string' ? value.trim() : value;
  if (isNetwork(trimmed)) return trimmed;
  const shown =
    typeof value === 'string' ? JSON.stringify(value) : `<${typeof value}>`;
  const customUrl =
    typeof trimmed === 'string' && /^https?:\/\//i.test(trimmed)
      ? ' Upstream sui-fork accepts a custom GraphQL URL here, but ' +
        'SuiForge fences to named networks so reports/stamps can name ' +
        'the chain identity they prove things about.'
      : '';
  throw new Error(
    `SuiForge: invalid ${context} ${shown} ` +
      `(expected one of ${NETWORKS.join(' | ')}, lowercase).${customUrl}`,
  );
}

/**
 * Public GraphQL RPC endpoint per network. Verified live 2026-12-12
 * (all three answered chainIdentifier/epoch/checkpoint queries) and
 * matching upstream sui-fork's own constants
 * (MAINNET/TESTNET/DEVNET_GQL_URL in sui-fork node.rs) and
 * docs.sui.io "Querying Data with GraphQL RPC". Public endpoints are
 * rate-limited; they are read-only verification sources here, never
 * transaction endpoints.
 */
export const GRAPHQL_URLS: Record<Network, string> = {
  mainnet: 'https://graphql.mainnet.sui.io/graphql',
  testnet: 'https://graphql.testnet.sui.io/graphql',
  devnet: 'https://graphql.devnet.sui.io/graphql',
};

export function graphqlUrlForNetwork(network: Network): string {
  return GRAPHQL_URLS[assertNetwork(network)];
}

/**
 * Suiscan explorer base per network (verified live 2026-12-12:
 * /mainnet, /testnet, /devnet, /testnet/checkpoint/<n> and
 * /mainnet/object/0x6 all returned 200). Explorer links in reports
 * point at the PINNED upstream state (checkpoint/object), never at
 * fork-local digests, which do not exist upstream (N9).
 */
export const EXPLORER_BASE_URLS: Record<Network, string> = {
  mainnet: 'https://suiscan.xyz/mainnet',
  testnet: 'https://suiscan.xyz/testnet',
  devnet: 'https://suiscan.xyz/devnet',
};

export function explorerUrlForNetwork(network: Network): string {
  return EXPLORER_BASE_URLS[assertNetwork(network)];
}

export function explorerCheckpointUrl(
  network: Network,
  checkpoint: number,
): string {
  if (!Number.isSafeInteger(checkpoint) || checkpoint <= 0) {
    throw new Error(
      `SuiForge: explorer checkpoint must be a positive integer, got ${JSON.stringify(checkpoint)}`,
    );
  }
  return `${explorerUrlForNetwork(network)}/checkpoint/${checkpoint}`;
}

export function explorerObjectUrl(network: Network, objectId: string): string {
  const id = typeof objectId === 'string' ? objectId.trim() : '';
  if (!/^0x[0-9a-fA-F]{1,64}$/.test(id)) {
    throw new Error(
      `SuiForge: invalid object id ${JSON.stringify(objectId)} for explorer link`,
    );
  }
  return `${explorerUrlForNetwork(network)}/object/${id}`;
}

/**
 * Faucet base per network, or null on mainnet (no faucet — a mainnet
 * whale must be a real funded address). Testnet/devnet SUI has no
 * value; a "whale" there is just a faucet-funded seeded address, and
 * on devnet it evaporates at the next reset.
 */
export const FAUCET_URLS: Record<Network, string | null> = {
  mainnet: null,
  testnet: 'https://faucet.testnet.sui.io',
  devnet: 'https://faucet.devnet.sui.io',
};

/** One-line honesty caveat per network, for doctor/report/docs reuse. */
export function networkCaveat(network: Network): string {
  switch (assertNetwork(network)) {
    case 'mainnet':
      return 'mainnet fork: carries the mainnet-equivalence stamp at the pin';
    case 'testnet':
      return (
        'testnet fork: proves nothing about mainnet, stamp capped at ' +
        'YELLOW; testnet protocol upgrades can outrun the pinned ' +
        'engine — pin a checkpoint whose protocol version the engine supports'
      );
    case 'devnet':
      return (
        'devnet fork: proves nothing about mainnet, stamp capped at ' +
        'YELLOW; devnet resets wipe all state (pins, seeds and whales ' +
        'from a previous incarnation are gone), and its protocol ' +
        'version can outrun the pinned engine'
      );
  }
}

/**
 * Default gas price per network = that network's reference gas price
 * as observed 2026-12-12 (mainnet epoch 1338: 100; testnet epoch
 * 1310: 1000; devnet epoch 95: 1000 — GraphQL epoch.referenceGasPrice,
 * and the testnet fork itself rejects price 100 with "Gas price 100
 * under reference gas price (RGP) 1000"). RGP is epoch-set and can
 * change; this is only the SDK's auto-gas default when the caller
 * does not preset a price — ExecuteOptions.gasPrice overrides.
 */
export const DEFAULT_GAS_PRICES: Record<Network, number> = {
  mainnet: 100,
  testnet: 1000,
  devnet: 1000,
};

export function defaultGasPriceForNetwork(network: Network): number {
  return DEFAULT_GAS_PRICES[assertNetwork(network)];
}
