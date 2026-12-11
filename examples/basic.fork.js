// basic.fork.js — the smallest useful SuiForge test.
//
// Run it against a running fork:
//   suiforge engine pull
//   suiforge init --checkpoint <N>
//   suiforge start
//   suiforge test examples/basic.fork.js
//
// Runner contract: the default export is `async (fork, t) => {}`.
// `fork` is the SDK Fork (see `suiforge` package exports); `t` carries
// assertions such as `t.assert(cond, message)` and `t.expectAbort(...)`.
//
// This example is read-only apart from sealing one local checkpoint, so it
// passes against any freshly started fork with no seeding configured.

export default async (fork, t) => {
  // The fork reports where it forked from and where it is now. The pinned
  // checkpoint is part of the PoC: state is byte-identical to mainnet at
  // forkedAtCheckpoint, never "latest".
  const before = await fork.status();
  t.assert(before.forkedAtCheckpoint > 0, 'fork is pinned to a mainnet checkpoint');
  t.assert(
    before.checkpoint >= before.forkedAtCheckpoint,
    'local checkpoint is at or past the fork point',
  );
  t.assert(before.epoch > 0, 'fork reports a mainnet epoch');
  t.assert(
    /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:|\/|$)/.test(before.rpcUrl),
    `fork RPC is loopback-only (got ${before.rpcUrl})`,
  );

  // Sealing a local checkpoint is a fork-local artifact: post-fork
  // checkpoint numbers are not mainnet facts.
  await fork.advanceCheckpoint();
  const after = await fork.status();
  t.assert(
    after.checkpoint > before.checkpoint,
    `advanceCheckpoint sealed a new checkpoint (${before.checkpoint} -> ${after.checkpoint})`,
  );
  t.assert(
    after.forkedAtCheckpoint === before.forkedAtCheckpoint,
    'fork point does not move when local checkpoints advance',
  );
};
