// Oracle-refresh helper (Gate0 Run2 finding): on a pinned fork, oracle
// prices go stale (Navi borrow aborted 1502 invalid_price; asset price
// ~6,137s old vs 15s validity). Keeper PTBs are part of seed closure.
// This module detects staleness and plans refresh; it never fakes a price.
export interface PriceReading { asset: string; price: string; updatedAtMs: number }
export interface StalenessVerdict { asset: string; ageMs: number; stale: boolean; validityMs: number }
export function checkStaleness(readings: PriceReading[], forkTimestampMs: number, validityMs = 15_000): StalenessVerdict[] {
  return readings.map(r => {
    const ageMs = forkTimestampMs - r.updatedAtMs;
    return { asset: r.asset, ageMs, stale: ageMs > validityMs || ageMs < 0, validityMs };
  });
}
export function isStaleOracleAbort(err: unknown): boolean {
  const s = String((err as Error)?.message ?? err ?? '');
  return /1502|invalid_price|stale.*price|price.*stale/i.test(s);
}
export interface OracleRefreshPlan {
  staleAssets: string[];
  strategy: 'repin-fresh' | 'keeper-ptb-replication' | 'feeder-impersonation' | 'none-needed';
  steps: string[];
  stampImpact: string;
}
/** Plan refresh honestly: feeder impersonation in setup = YELLOW stamp;
 *  keeper PTB replication with real signed inputs = setup; never exploit. */
export function planOracleRefresh(verdicts: StalenessVerdict[], opts: { feederCapAvailable?: boolean; keeperPtbKnown?: boolean } = {}): OracleRefreshPlan {
  const staleAssets = verdicts.filter(v => v.stale).map(v => v.asset);
  if (staleAssets.length === 0) return { staleAssets, strategy: 'none-needed', steps: ['All prices within validity window at pin.'], stampImpact: 'none' };
  if (opts.keeperPtbKnown) return { staleAssets, strategy: 'keeper-ptb-replication',
    steps: ['Replicate keeper update PTB (Pyth/Supra inputs) in setup phase at pin.', 'Re-read prices; assert age <= validity.', 'Proceed to exploit phase permissionlessly.'],
    stampImpact: 'YELLOW if keeper impersonated in setup; GREEN only if refresh is permissionless' };
  if (opts.feederCapAvailable) return { staleAssets, strategy: 'feeder-impersonation',
    steps: ['Impersonate feeder cap holder in SETUP phase only.', 'Update stale prices to pin-time mainnet values (record source).', 'Tag exploit phase after refresh.'],
    stampImpact: 'YELLOW (setup cheatcode)' };
  return { staleAssets, strategy: 'repin-fresh',
    steps: ['Re-pin fork to a checkpoint where prices are within validity.', 'Or fetch keeper PTB / feeder cap into seed closure and rerun.'],
    stampImpact: 'none if re-pinned; do not warp (warp makes staleness worse)' };
}
export const ORACLE_SEED_CLOSURE_CHECKLIST = [
  'oracle package (live version, not pinned-old)', 'PriceOracle + OracleConfig shared objects',
  'feeder cap + holder address (fetch at pin)', 'keeper update PTB shape (Pyth/Supra inputs)',
  'price validity window per asset', 'asset id -> coin type mapping',
] as const;
