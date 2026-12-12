// Compile-time engine pin table (leaf module, no imports).
//
// Kept dependency-free so the report layer can cross-check a run
// record's claimed engine sha256/pinned flag against the real pins
// without importing the whole engine process manager. src/engine/
// index.ts re-exports these names, so the public `suiforge/engine`
// surface is unchanged.

export interface EnginePin {
  tag: string;
  manifestDigest: string;
  layerDigest: string;
  /** sha256 of the extracted sui-fork binary itself (exec-time trust root). */
  binarySha256: string;
}

/**
 * Pinned upstream engine (mysten/sui-tools) per platform. This table is
 * the compile-time trust root for ambient binaries (GAP 5): a digest in
 * committed config or in the sidecar next to the binary would be
 * self-attesting, because whoever plants the binary can plant those too.
 * binarySha256 values were taken from binaries extracted from the
 * pin-verified layers below (amd64 re-verified 2026-12-11; arm64 fetched
 * from the registry the same day, layer digest verified, binary hashed
 * without executing it, ELF e_machine=183).
 */
export const ENGINE_PINS: Record<'linux-x64' | 'linux-arm64', EnginePin> = {
  'linux-x64': {
    tag: 'mainnet-v1.85.3',
    manifestDigest:
      'sha256:14b9567daae9a0551a5a3e80023fb530dc6c67fd78a43fc55d02ac5491c3fa14',
    layerDigest:
      'sha256:7733b197e9174a4d0d83624e4addd543bd38423f1a6ccf8da37dc0878a5b4e16',
    binarySha256:
      'sha256:f80b43e8938405899d3faaf4f4d442c2e2581dc16c80381cdc6fc28aa2bf7a3f',
  },
  'linux-arm64': {
    tag: 'mainnet-v1.85.3-arm64',
    manifestDigest:
      'sha256:eeab9b267fe325c6b333562f10e8420682130aee4d56fd5c923c6935f2f1028c',
    layerDigest:
      'sha256:ac16fb4b7894a82d53544b3e8c77cb8d98bbe38a0c2559baaa71ee23c43a22a6',
    binarySha256:
      'sha256:30bf62d24937c2ebc4e5e04c225c1d5c7ee801c247d5161ac2601d8e1f52ea5e',
  },
};

/** amd64 pin (back-compat alias; prefer ENGINE_PINS for platform logic). */
export const ENGINE_PIN: EnginePin = ENGINE_PINS['linux-x64'];

/**
 * Explicit trust label for a resolved/recorded engine binary.
 * 'pinned' means the sha256 is a compile-time pin; anything else a
 * user supplied (explicit path / $SUIFORGE_ENGINE / unknown) is
 * 'untrusted-by-pin' — trusted because the user named it, never
 * because the pin vouches for it. Reports must use this exact label
 * so a user-named binary can never be read as pin-verified.
 */
export type EngineBinaryTrust = 'pinned' | 'untrusted-by-pin';

export function engineBinaryTrust(pinned: boolean): EngineBinaryTrust {
  return pinned ? 'pinned' : 'untrusted-by-pin';
}

/**
 * True when `sha256` (bare hex or sha256:-prefixed, any case) is one
 * of the compile-time pinned binary digests (either arch). A record
 * claiming engineBinaryPinned=true over any other digest is
 * inconsistent and must be graded untrusted-by-pin, never GREEN.
 */
export function isPinnedEngineSha256(sha256: unknown): boolean {
  if (typeof sha256 !== 'string') return false;
  const v = sha256.trim().toLowerCase();
  const hex = v.startsWith('sha256:') ? v.slice('sha256:'.length) : v;
  if (!/^[0-9a-f]{64}$/.test(hex)) return false;
  return Object.values(ENGINE_PINS).some(
    (pin) => pin.binarySha256 === `sha256:${hex}`,
  );
}
