/**
 * Seed-manifest verification on attach (post-0.1.1 verified issue).
 *
 * Seeds are a boot-time property of the running fork. Attaching with a
 * changed suiforge.toml must never silently run against the old
 * manifest while the run record claims the new one: compare the
 * recorded manifest in .suiforge/state.json with the requested
 * config, refuse a mismatch, and record unknown as unknown.
 *
 * Wave 8: the same boot-identity check covers checkpoint and network
 * (also fixed at fork start), on every attach path — test/run/publish
 * acquire, `start` when already running, and the mutating warp/advance.
 * State identity is conjunctive: when the caller knows both the rpcUrl
 * and the dataDir, a state.json matching only one of them is some
 * other fork's record (a cloned/stale state file, or a foreign fork
 * that reused the port) and proves nothing.
 */

export interface SeedManifest {
  seedAddresses: string[];
  seedObjects: string[];
}

/** Identity of the fork being attached to / config being attached with. */
export interface AttachIdentity {
  rpcUrl?: string;
  dataDir?: string;
  /** Config network; compared with the recorded boot network. */
  network?: string;
  /** Config checkpoint pin; undefined = unpinned, any pin attaches. */
  checkpoint?: number;
  /** forkedAtCheckpoint from a live status probe, when available. */
  liveForkedAtCheckpoint?: number;
  /** Recorded fork pin the state must match, when known (Track 4). */
  forkedAtCheckpoint?: number;
}

const ADDRESS_RE = /^0x[0-9a-fA-F]{1,64}$/;

/** Canonical form for comparison: lowercase, left-padded to 32 bytes.
 *  `0x6`, `0x06` and `0x000…006` are the same object id. */
const normalize = (x: string): string =>
  ADDRESS_RE.test(x)
    ? '0x' + x.slice(2).toLowerCase().padStart(64, '0')
    : x.toLowerCase();

const normSet = (xs: readonly string[]): Set<string> =>
  new Set(xs.map(normalize));

export function seedManifestsEqual(
  a: SeedManifest,
  b: SeedManifest,
): boolean {
  const eq = (x: readonly string[], y: readonly string[]): boolean => {
    const sx = normSet(x);
    const sy = normSet(y);
    return sx.size === sy.size && [...sx].every((v) => sy.has(v));
  };
  return (
    eq(a.seedAddresses, b.seedAddresses) && eq(a.seedObjects, b.seedObjects)
  );
}

const addressArray = (v: unknown): string[] | null =>
  Array.isArray(v) &&
  v.every((x) => typeof x === 'string' && ADDRESS_RE.test(x))    ? (v as string[])
    : null;

/**
 * Does this state.json record demonstrably belong to the fork at
 * `identity`? Every supplied identity field must match exactly — an
 * rpcUrl-only match is trivially spoofed by a stale/cloned state file
 * (the default port is public knowledge), and a dataDir-only match
 * says nothing about which process answers on the configured port.
 */
export function stateBelongsToFork(
  state: Record<string, unknown> | null | undefined,
  identity: AttachIdentity,
): boolean {
  if (!state || typeof state !== 'object' || Array.isArray(state)) {
    return false;
  }
  if (identity.rpcUrl === undefined && identity.dataDir === undefined) {
    return false;
  }
  if (identity.rpcUrl !== undefined && state.rpcUrl !== identity.rpcUrl) {
    return false;
  }
  if (identity.dataDir !== undefined && state.dataDir !== identity.dataDir) {
    return false;
  }
  if (
    identity.forkedAtCheckpoint !== undefined &&
    state.forkedAtCheckpoint !== identity.forkedAtCheckpoint
  ) {
    return false;
  }
  return true;
}

/**
 * Extract the actual manifest from a state.json record, only when the
 * record demonstrably belongs to this fork and every entry is a valid
 * address/object id. Anything else is unknown — never guess from
 * config, and never report garbage entries as a verified manifest. */
export function actualSeedManifest(
  state: Record<string, unknown> | null | undefined,
  identity: AttachIdentity,): SeedManifest | null {
  if (!stateBelongsToFork(state, identity)) return null;
  const seedAddresses = addressArray(state?.seedAddresses);
  const seedObjects = addressArray(state?.seedObjects);  if (seedAddresses === null || seedObjects === null) return null;
  return { seedAddresses, seedObjects };
}

export function seedManifestMismatchMessage(
  requested: SeedManifest,
  actual: SeedManifest,
): string {
  const fmt = (m: SeedManifest): string =>
    `seed_addresses=[${m.seedAddresses.join(', ')}] ` +
    `seed_objects=[${m.seedObjects.join(', ')}]`;
  return (
    'seed manifest mismatch: suiforge.toml requests ' +
    `${fmt(requested)} but the running fork was started with ` +
    `${fmt(actual)}. Seeds are fixed at fork start and cannot change ` +
    'on attach — restart the fork (`suiforge stop && suiforge start`) ' +
    'to apply the new manifest, or restore the config that matches ' +
    'the running fork.'
  );
}

export interface AttachMismatch {
  /** 'seed' classifies to exit 4; checkpoint/network to exit 3. */
  kind: 'seed' | 'checkpoint' | 'network';
  message: string;
}

/**
 * Boot-identity mismatch between the config being attached with and
 * the fork actually running, or null when they agree (or the actual
 * values are unknown — unknown stays a warning at the call site,
 * never a silent claim). Checkpoint is checked against the live
 * status probe when available, so a foreign fork on the configured
 * port is refused even with no usable state.json; network and seeds
 * are checked against a state.json that belongs to this fork.
 */
export function attachIdentityMismatch(
  state: Record<string, unknown> | null | undefined,
  identity: AttachIdentity,
  requested: SeedManifest,
): AttachMismatch | null {
  const problems: { kind: AttachMismatch['kind']; message: string }[] = [];
  const restart =
    'restart the fork (`suiforge stop && suiforge start`) to apply ' +
    'the new config, or restore the config that matches the running fork';

  const liveCp = identity.liveForkedAtCheckpoint;
  if (
    identity.checkpoint !== undefined &&
    typeof liveCp === 'number' &&
    Number.isSafeInteger(liveCp) &&
    liveCp > 0 &&
    liveCp !== identity.checkpoint
  ) {
    problems.push({
      kind: 'checkpoint',
      message:
        `checkpoint mismatch: suiforge.toml pins checkpoint ` +
        `${identity.checkpoint} but the running fork was forked at ` +
        `checkpoint ${liveCp}. The pin is fixed at fork start and ` +
        `cannot change on attach — ${restart}.`,
    });
  }

  if (stateBelongsToFork(state, identity) && state) {
    if (
      identity.network !== undefined &&
      typeof state.network === 'string' &&
      state.network !== '' &&
      state.network !== identity.network
    ) {
      problems.push({
        kind: 'network',
        message:
          `network mismatch: suiforge.toml requests network ` +
          `"${identity.network}" but the running fork was started on ` +
          `"${state.network}". The network is fixed at fork start and ` +
          `cannot change on attach — ${restart}.`,
      });
    }
    const stateCp = state.forkedAtCheckpoint;
    if (
      identity.checkpoint !== undefined &&
      typeof stateCp === 'number' &&
      Number.isSafeInteger(stateCp) &&
      stateCp > 0 &&
      stateCp !== identity.checkpoint &&
      stateCp !== liveCp
    ) {
      problems.push({
        kind: 'checkpoint',
        message:
          `checkpoint mismatch: suiforge.toml pins checkpoint ` +
          `${identity.checkpoint} but the running fork was forked at ` +
          `checkpoint ${stateCp}. The pin is fixed at fork start and ` +
          `cannot change on attach — ${restart}.`,
      });
    }
    const actual = actualSeedManifest(state, identity);
    if (actual && !seedManifestsEqual(requested, actual)) {
      problems.push({
        kind: 'seed',
        message: seedManifestMismatchMessage(requested, actual),
      });
    }
  }

  if (problems.length === 0) return null;
  return {
    kind: problems.some((p) => p.kind === 'seed')
      ? 'seed'
      : problems[0].kind,
    message: problems.map((p) => p.message).join('\n'),
  };
}
