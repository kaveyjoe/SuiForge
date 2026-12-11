// Generic guarded acceptance scaffold example.
// Copy this shape for a real protocol acceptance test: guard on
// SUIFORGE_E2E, seed explicitly, assert from object state, and let the
// stamp say what the run proves.
export default async (fork, t) => {
  if (process.env.SUIFORGE_E2E !== '1') {
    throw new Error(
      'SKIP example: SUIFORGE_E2E != 1 — acceptance not run. This is a skip, NOT a pass',
    );
  }
  const clock = await fork.getObject('0x6');
  t.assert(clock, 'Clock 0x6 readable on fork');
};
