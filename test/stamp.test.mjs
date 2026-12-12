// Mainnet-equivalence stamp tests — offline, pure function.
// Imports the built dist/ output (npm test builds first).
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { computeStamp as computeStampRaw, formatStamp } from '../dist/stamp/index.js';
// Wave 7: GREEN requires a recorded, fresh pin. Default tests to one;
// pin-specific tests override via opts.
const computeStamp = (taint, opts = {}) =>
  opts === null || typeof opts !== 'object'
    ? computeStampRaw(taint, opts)
    : computeStampRaw(taint, {
    pinnedAt: Date.parse('2026-12-11T11:00:00.000Z'),
    now: Date.parse('2026-12-11T12:00:00.000Z'),
        forkedAtCheckpoint: 354846261,
        ...opts,
      });

const entry = (kind, phase, detail = '') => ({
  kind,
  phase,
  detail,
  at: '2026-12-11T00:00:00.000Z',
});
const exploitTx = (detail = 'drain reserve') => entry('execute', 'exploit', detail);

const HOUR = 3_600_000;
const NOW = Date.parse('2026-12-11T12:00:00.000Z');

// ------------------------------------------------------------------- GREEN

test('GREEN: exploit execute only, no cheatcodes', () => {
  const stamp = computeStamp([exploitTx(), exploitTx('withdraw proceeds')]);
  assert.equal(stamp.color, 'GREEN');
  assert.deepEqual(stamp.reasons, []);
  assert.equal(
    stamp.summary,
    'permissionless exploit at pinned checkpoint, no cheatcodes and no detected randomness/system/epoch dependence (transitive dependence checked via post-execution effects/events and package linkage; traceless reads such as ctx.epoch() inside a package remain undetectable — see fidelity footer)',
  );
});

test('GREEN: setup execute and snapshot/revert housekeeping do not downgrade', () => {
  const stamp = computeStamp([
    entry('execute', 'setup', 'deploy attacker package'),
    entry('snapshot', 'setup'),
    exploitTx(),
    entry('snapshot', 'exploit'),
    entry('revert', 'exploit'),
    exploitTx('second angle'),
  ]);
  assert.equal(stamp.color, 'GREEN');
  assert.deepEqual(stamp.reasons, []);
});

test('GREEN: fresh pin within the stale budget', () => {
  const stamp = computeStamp([exploitTx()], {
    pinnedAt: new Date(NOW - 2 * HOUR).toISOString(),
    now: NOW,
  });
  assert.equal(stamp.color, 'GREEN');
});

test('GREEN: detail merely mentioning randomness/validators is not a marker', () => {
  const stamp = computeStamp([
    exploitTx('called the randomness module and read validator set via public RPC'),
  ]);
  assert.equal(stamp.color, 'GREEN');
});

// ------------------------------------------------------------------ YELLOW

test('YELLOW: setup-phase impersonate is yellow, not red', () => {
  const stamp = computeStamp([
    entry('impersonate', 'setup', '0xwhale'),
    exploitTx(),
  ]);
  assert.equal(stamp.color, 'YELLOW');
  assert.equal(stamp.reasons.length, 1);
  assert.match(stamp.reasons[0], /setup-phase impersonate/);
  // SFR-02: summary discloses setup-dependent evidence explicitly.
  assert.match(stamp.summary, /setup-dependent evidence: 1 setup cheatcode/);
});

test('YELLOW: setup deal/warp/advance each contribute one deduped reason', () => {
  const stamp = computeStamp([
    entry('deal', 'setup', '100 SUI'),
    entry('deal', 'setup', '50 SUI'),
    entry('warp', 'setup', '3600s'),
    entry('advance', 'setup'),
    exploitTx(),
  ]);
  assert.equal(stamp.color, 'YELLOW');
  assert.equal(stamp.reasons.length, 3);
  assert.match(stamp.reasons[0], /setup-phase deal.*×2/);
  assert.match(stamp.reasons[1], /setup-phase warp/);
  assert.match(stamp.reasons[2], /setup-phase advance/);
});

test('YELLOW: stale pin via pinnedAt (default 24h budget)', () => {
  const stamp = computeStamp([exploitTx()], {
    pinnedAt: NOW - 25 * HOUR,
    now: NOW,
  });
  assert.equal(stamp.color, 'YELLOW');
  assert.equal(stamp.reasons.length, 1);
  assert.match(stamp.reasons[0], /stale pin.*25\.0h.*24\.0h/);
});

test('YELLOW: stale pin via checkpointAgeMs, custom staleAfterMs, boundary is fresh', () => {
  const stale = computeStamp([exploitTx()], {
    checkpointAgeMs: 2 * HOUR,
    staleAfterMs: HOUR,
  });
  assert.equal(stale.color, 'YELLOW');
  assert.match(stale.reasons[0], /stale pin/);

  const boundary = computeStamp([exploitTx()], {
    checkpointAgeMs: HOUR,
    staleAfterMs: HOUR,
  });
  assert.equal(boundary.color, 'GREEN');
});

test('YELLOW: no exploit-phase entries recorded', () => {
  for (const taint of [[], null, undefined, [entry('execute', 'setup')]]) {
    const stamp = computeStamp(taint);
    assert.equal(stamp.color, 'YELLOW');
    assert.ok(stamp.reasons.some((r) => /no exploit-phase steps/.test(r)));
  }
});

test('YELLOW: exploit snapshot alone is not an exploit step', () => {
  const stamp = computeStamp([entry('snapshot', 'exploit')]);
  assert.equal(stamp.color, 'YELLOW');
  assert.match(stamp.reasons[0], /no exploit-phase steps/);
});

test('YELLOW: setup cheatcodes plus stale pin stack reasons, still yellow', () => {
  const stamp = computeStamp([entry('deal', 'setup'), exploitTx()], {
    checkpointAgeMs: 72 * HOUR,
  });
  assert.equal(stamp.color, 'YELLOW');
  assert.equal(stamp.reasons.length, 2);
});

// --------------------------------------------------------------------- RED

test('RED: exploit-phase warp', () => {
  const stamp = computeStamp([exploitTx(), entry('warp', 'exploit', '86400s')]);
  assert.equal(stamp.color, 'RED');
  assert.equal(stamp.reasons.length, 1);
  assert.match(stamp.reasons[0], /exploit-phase warp/);
  assert.equal(
    stamp.summary,
    'payout path only — privileged exploit steps, not proven permissionless',
  );
});

test('RED: every privileged exploit kind', () => {
  for (const kind of [
    'impersonate',
    'deal',
    'warp',
    'advance',
    'epoch',
    'randomness',
  ]) {
    const stamp = computeStamp([entry(kind, 'exploit'), exploitTx()]);
    assert.equal(stamp.color, 'RED', kind);
    assert.match(stamp.reasons[0], new RegExp(`exploit-phase ${kind}`));
  }
});

test('RED: randomness: detail marker on exploit execute', () => {
  const rand = computeStamp([exploitTx('randomness: forced 0x8 output')]);
  assert.equal(rand.color, 'RED');
  assert.match(rand.reasons[0], /exploit-phase randomness/);
});

test('YELLOW regression: exploit execute touching 0x5 only is YELLOW, not RED', () => {
  // Canonical permissionless protocols pass SuiSystemState (0x5) as an
  // ordinary argument (Navi withdraw_v2, Haedal stake, Suilend
  // rebalance — measured benign runs stamped RED). That is not
  // manufactured consent; the fictional validator set only skews
  // rates/rewards/amounts, so YELLOW with the re-pin instruction.
  for (const taint of [
    [exploitTx('validator-read: total stake from 0x5')],
    [entry('validator-read', 'exploit', 'validator-read: execute touches 0x5'), exploitTx()],
    [entry('Validator_Read', 'exploit'), exploitTx()],
  ]) {
    const stamp = computeStamp(taint);
    assert.equal(stamp.color, 'YELLOW');
    assert.match(stamp.reasons[0], /exploit-phase validator-read/);
    assert.match(
      stamp.reasons[0],
      /canonical protocols pass 0x5 permissionlessly, but fork validator set is fictional so staking rates\/rewards\/amounts may differ; re-pin \+ rerun/,
    );
  }
  // Randomness and epoch in exploit stay RED — no such excuse.
  for (const kind of ['randomness', 'epoch']) {
    assert.equal(computeStamp([entry(kind, 'exploit'), exploitTx()]).color, 'RED', kind);
  }
  // 0x5 read does not mask a real RED trigger riding along.
  assert.equal(
    computeStamp([exploitTx('validator-read: 0x5'), entry('warp', 'exploit')]).color,
    'RED',
  );
  // Setup-labelled 0x5 read interleaved in exploit: YELLOW, not
  // laundered GREEN and not inflated RED.
  const interleaved = computeStamp([
    exploitTx(),
    entry('validator-read', 'setup', 'validator-read: 0x5'),
    exploitTx('again'),
  ]);
  assert.equal(interleaved.color, 'YELLOW');
  assert.match(interleaved.reasons[0], /validator-read/);
});

test('setup detail marker is YELLOW, not RED', () => {
  const stamp = computeStamp([
    entry('execute', 'setup', 'randomness: seeded for setup'),
    exploitTx(),
  ]);
  assert.equal(stamp.color, 'YELLOW');
  assert.match(stamp.reasons[0], /setup-phase randomness/);
});

test('RED wins over YELLOW; all triggers still listed, red first', () => {
  const stamp = computeStamp(
    [entry('deal', 'setup'), entry('impersonate', 'exploit', '0xvictim'), exploitTx()],
    { checkpointAgeMs: 72 * HOUR },
  );
  assert.equal(stamp.color, 'RED');
  assert.equal(stamp.reasons.length, 3);
  assert.match(stamp.reasons[0], /exploit-phase impersonate/);
  assert.ok(stamp.reasons.some((r) => /setup-phase deal/.test(r)));
  assert.ok(stamp.reasons.some((r) => /stale pin/.test(r)));
});

test('RED: repeated exploit cheatcodes dedupe to one reason with a count', () => {
  const stamp = computeStamp([
    entry('impersonate', 'exploit', '0xa'),
    entry('impersonate', 'exploit', '0xb'),
    entry('impersonate', 'exploit', '0xc'),
    exploitTx(),
  ]);
  assert.equal(stamp.color, 'RED');
  assert.equal(stamp.reasons.length, 1);
  assert.match(stamp.reasons[0], /×3/);
});

test('fail-closed: missing phase, unknown exploit kind, malformed entry are RED', () => {
  assert.equal(
    computeStamp([{ kind: 'impersonate', detail: '', at: '' }, exploitTx()]).color,
    'RED',
  );
  assert.equal(
    computeStamp([entry('etch', 'exploit'), exploitTx()]).color,
    'RED',
  );
  assert.equal(computeStamp([null, exploitTx()]).color, 'RED');
});

test('kind normalisation: case and underscores', () => {
  const stamp = computeStamp([entry('Validator_Read', 'exploit'), exploitTx()]);
  assert.equal(stamp.color, 'YELLOW');
  assert.match(stamp.reasons[0], /validator-read/);
  assert.equal(computeStamp([entry(' Randomness ', 'exploit'), exploitTx()]).color, 'RED');
});

// ------------------------------------------------------------- formatStamp

test('formatStamp: emoji + summary + bulleted reasons', () => {
  const green = formatStamp(computeStamp([exploitTx()]));
  assert.match(green, /^🟢 GREEN — permissionless exploit at pinned checkpoint/);
  assert.match(green, /undetectable/);
  assert.ok(!green.includes('\n'));

  const yellow = formatStamp(
    computeStamp([entry('deal', 'setup'), exploitTx()]),
  );
  assert.match(yellow, /^🟡 YELLOW — real path, but setup cheatcodes\/stale pin\/validator-system read/);
  assert.match(yellow, /\n {2}- setup-phase deal/);

  const red = formatStamp(
    computeStamp([entry('warp', 'exploit'), exploitTx()]),
  );
  assert.match(red, /^🔴 RED — payout path only/);
  assert.match(red, /\n {2}- exploit-phase warp/);
});

test('formatStamp: malformed stamp renders RED, never green', () => {
  assert.match(formatStamp({ color: 'PURPLE', reasons: [], summary: '' }), /^🔴 RED/);
  assert.match(formatStamp(null), /^🔴 RED/);
});

// ------------------------------------------------- adversarial (audit 29)
// Attacking the stamp: every case below either was a live fail-open
// (GREEN/YELLOW where RED/YELLOW was owed) or pins a fail-closed
// boundary so a refactor cannot quietly reopen it.

test('RED: impersonated execute in exploit (actor created in setup)', () => {
  // The SDK logs fork.as() once per phase and an impersonated actor's
  // execution as kind 'execute' / detail 'impersonated execute as 0x…'.
  // Creating the actor in setup and spending it in exploit must be RED.
  const stamp = computeStamp([
    entry('impersonate', 'setup', 'impersonate 0xwhale'),
    entry('execute', 'exploit', 'impersonated execute as 0xwhale digest=abc'),
  ]);
  assert.equal(stamp.color, 'RED');
  assert.ok(stamp.reasons.some((r) => /exploit-phase impersonate/.test(r)));

  // Even with no impersonate entry at all, the detail alone is RED.
  assert.equal(
    computeStamp([entry('execute', 'exploit', 'impersonated execute as 0xwhale')]).color,
    'RED',
  );
  // Colon/equal marker forms, and impersonated=true riding on execute.
  for (const detail of ['impersonate: 0xvictim', 'impersonated=true sender=0xvictim']) {
    assert.equal(computeStamp([exploitTx(detail)]).color, 'RED', detail);
  }
  // Prose mention / explicit false is not a marker.
  assert.equal(
    computeStamp([exploitTx('proved impersonation impossible; impersonated=false')]).color,
    'GREEN',
  );
});

test('RED: every cheatcode kind riding on an exploit execute detail', () => {
  for (const detail of [
    'deal: 100 SUI minted to attacker',
    'deal 100000000000 MIST 0xwhale -> 0xattacker digest=x',
    'warp: +86400s',
    'warp +86400s digest=x',
    'warped 7 days to pass timelock',
    'advance: checkpoint 123',
    'advanceCheckpoint checkpoint=123',
    'advanced the checkpoint past the auction',
    'epoch: 812',
    'epoch transition forced',
    'randomness : forced 0x8 output',
    'randomness：forced 0x8 output',
  ]) {
    assert.equal(computeStamp([exploitTx(detail)]).color, 'RED', detail);
  }
  // validator-read marker spellings grade YELLOW in exploit (0x5).
  for (const detail of [
    'validator read: total stake from 0x5',
    'validator_read: total stake from 0x5',
  ]) {
    assert.equal(computeStamp([exploitTx(detail)]).color, 'YELLOW', detail);
  }
  // Same markers in setup are YELLOW, not RED and not GREEN.
  const setup = computeStamp([
    entry('execute', 'setup', 'deal: funded attacker'),
    exploitTx(),
  ]);
  assert.equal(setup.color, 'YELLOW');
  assert.match(setup.reasons[0], /setup-phase deal/);
});

test('RED: phase flip — setup-labelled cheatcode interleaved in exploit', () => {
  for (const kind of ['impersonate', 'deal', 'warp', 'advance', 'epoch', 'randomness', 'etch']) {
    const stamp = computeStamp([exploitTx(), entry(kind, 'setup'), exploitTx('again')]);
    assert.equal(stamp.color, 'RED', kind);
    assert.ok(stamp.reasons.some((r) => /after exploit steps began/.test(r)), kind);
  }
  // Marker form interleaved, and revert does not reset the ordering.
  assert.equal(
    computeStamp([
      exploitTx(),
      entry('execute', 'setup', 'randomness: forced'),
      exploitTx('again'),
    ]).color,
    'RED',
  );
  assert.equal(
    computeStamp([
      entry('snapshot', 'setup'),
      exploitTx(),
      entry('revert', 'exploit'),
      entry('deal', 'setup', 'deal 1 MIST'),
      exploitTx('second attempt'),
    ]).color,
    'RED',
  );
  // Boundary: setup cheatcode after the LAST exploit step cannot have
  // affected the proven sequence (may be next test's setup) — YELLOW.
  const after = computeStamp([exploitTx(), entry('deal', 'setup')]);
  assert.equal(after.color, 'YELLOW');
  // Plain setup execute / housekeeping interleaved stays GREEN.
  assert.equal(
    computeStamp([
      exploitTx(),
      entry('execute', 'setup', 'deploy helper'),
      entry('snapshot', 'exploit'),
      entry('revert', 'exploit'),
      exploitTx('again'),
    ]).color,
    'GREEN',
  );
});

test('fail-closed: phase and kind spelling variants cannot launder', () => {
  for (const phase of ['Setup', ' setup', 'setup ', 'SETUP', null, undefined, 0, ['setup'], { toString: () => 'setup' }]) {
    assert.equal(
      computeStamp([{ kind: 'impersonate', phase, detail: '', at: '2026-12-11T00:00:00.000Z' }, exploitTx()]).color,
      'RED',
      String(phase),
    );
  }
  for (const kind of [' Impersonate ', 'IMPERSONATE', 'execute\u200b', '', null, 42, ['execute']]) {
    assert.equal(computeStamp([entry(kind, 'exploit'), exploitTx()]).color, 'RED', String(kind));
  }
  // validator_read spelling normalises to the YELLOW kind, never GREEN.
  assert.equal(computeStamp([entry('validator_read', 'exploit'), exploitTx()]).color, 'YELLOW');
  // Unknown setup kind is YELLOW even before any exploit step.
  assert.equal(computeStamp([entry('etch', 'setup'), exploitTx()]).color, 'YELLOW');
});

test('fail-closed: malformed entries are RED, never silently GREEN', () => {
  const at = '2026-12-11T00:00:00.000Z';
  const malformed = [
    null,
    undefined,
    'execute',
    42,
    ['execute', 'exploit'],
    { kind: 'execute', phase: 'exploit', detail: 42, at },
    { kind: 'execute', phase: 'exploit', at }, // missing detail
    { kind: 'execute', phase: 'exploit', detail: 'drain' }, // missing at
    { kind: 'execute', phase: 'exploit', detail: 'drain', at: 'not-a-time' },
    { kind: 'execute', phase: 'exploit', detail: 'drain', at: '' },
    // Privilege disclosed only in an extra field the stamp must not ignore.
    { kind: 'execute', phase: 'exploit', detail: 'drain', at, impersonated: true },
  ];
  for (const bad of malformed) {
    assert.equal(computeStamp([bad, exploitTx()]).color, 'RED', JSON.stringify(bad));
  }
  // Sparse journal hole.
  // eslint-disable-next-line no-sparse-arrays
  assert.equal(computeStamp([exploitTx(), , exploitTx()]).color, 'RED');
  // Non-array journal: RED stamp, not a throw a caller could default past.
  for (const bad of [{}, 'journal', 42, true]) {
    assert.equal(computeStamp(bad).color, 'RED', String(bad));
  }
});

test('fail-closed: getter-flip entries and options are read once', () => {
  let detailReads = 0;
  const evilEntry = {
    kind: 'execute',
    phase: 'exploit',
    at: '2026-12-11T00:00:00.000Z',
    get detail() {
      detailReads += 1;
      return 'impersonated execute as 0xwhale';
    },
  };
  assert.equal(computeStamp([evilEntry]).color, 'RED');
  assert.equal(detailReads, 1);

  let ageReads = 0;
  const stamp = computeStamp([exploitTx()], {
    get checkpointAgeMs() {
      ageReads += 1;
      return 72 * HOUR;
    },
  });
  assert.equal(stamp.color, 'YELLOW');
  assert.equal(ageReads, 1);
});

test('YELLOW: deal in setup is yellow however large; empty journal never green', () => {
  const dealt = computeStamp([
    entry('deal', 'setup', 'deal 999999999999999 MIST 0xwhale -> 0xattacker'),
    exploitTx(),
  ]);
  assert.equal(dealt.color, 'YELLOW');
  assert.equal(dealt.reasons.length, 1);

  for (const taint of [
    [],
    [entry('snapshot', 'setup'), entry('revert', 'exploit')],
    [entry('deal', 'setup'), entry('impersonate', 'setup')],
    [entry('execute', 'setup'), entry('execute', 'setup')],
  ]) {
    assert.equal(computeStamp(taint).color, 'YELLOW');
  }
  // Empty journal + stale pin stacks both YELLOW reasons.
  const emptyStale = computeStamp([], { checkpointAgeMs: 72 * HOUR });
  assert.equal(emptyStale.color, 'YELLOW');
  assert.equal(emptyStale.reasons.length, 2);
});

test('YELLOW: stale-pin attacks cannot hide behind a fresh-looking value', () => {
  // Both sources supplied: the staler one wins, either way round.
  assert.equal(
    computeStamp([exploitTx()], { checkpointAgeMs: 0, pinnedAt: NOW - 72 * HOUR, now: NOW }).color,
    'YELLOW',
  );
  assert.equal(
    computeStamp([exploitTx()], { checkpointAgeMs: 72 * HOUR, pinnedAt: NOW, now: NOW }).color,
    'YELLOW',
  );
  // Future pin beyond clock skew, negative/infinite/NaN checkpoint age.
  assert.equal(computeStamp([exploitTx()], { pinnedAt: NOW + 365 * 24 * HOUR, now: NOW }).color, 'YELLOW');
  assert.equal(computeStamp([exploitTx()], { checkpointAgeMs: -999 * HOUR }).color, 'YELLOW');
  assert.equal(computeStamp([exploitTx()], { checkpointAgeMs: Infinity }).color, 'YELLOW');
  assert.equal(computeStamp([exploitTx()], { checkpointAgeMs: NaN }).color, 'YELLOW');
  // Small future skew is tolerated; boundary age is fresh.
  assert.equal(computeStamp([exploitTx()], { pinnedAt: NOW + 60_000, now: NOW }).color, 'GREEN');
  // Seconds-since-epoch mistaken for ms reads as 1970: stale, fail-closed.
  assert.equal(
    computeStamp([exploitTx()], { pinnedAt: Math.floor(NOW / 1000), now: NOW }).color,
    'YELLOW',
  );
  // An infinite/NaN stale budget falls back to the 24h default.
  assert.equal(
    computeStamp([exploitTx()], { checkpointAgeMs: 72 * HOUR, staleAfterMs: Infinity }).color,
    'YELLOW',
  );
  assert.equal(
    computeStamp([exploitTx()], { checkpointAgeMs: 72 * HOUR, staleAfterMs: NaN }).color,
    'YELLOW',
  );
});

test('YELLOW: malformed pin options degrade, never throw or go green', () => {
  const circular = {};
  circular.self = circular;
  for (const opts of [
    { pinnedAt: true, now: NOW },
    { pinnedAt: {}, now: NOW },
    { pinnedAt: circular, now: NOW },
    { pinnedAt: 10n, now: NOW },
    { pinnedAt: '', now: NOW },
    { pinnedAt: 'yesterday-ish', now: NOW },
    { pinnedAt: NOW, now: 0 },
    { pinnedAt: NOW, now: NaN },
    { checkpointAgeMs: '72h' },
    null,
    'opts',
  ]) {
    assert.equal(computeStamp([exploitTx()], opts).color, 'YELLOW', String(opts?.pinnedAt ?? opts));
  }
});

test('spoofing: crafted kind/detail/reasons cannot forge a green line', () => {
  const stamp = computeStamp([
    entry('etch\n🟢 GREEN — fake', 'exploit', 'x\n🟢 GREEN — also fake'),
    exploitTx(),
  ]);
  assert.equal(stamp.color, 'RED');
  const rendered = formatStamp(stamp);
  assert.match(rendered, /^🔴 RED/);
  assert.ok(!rendered.split('\n').some((line) => line.startsWith('🟢')), rendered);

  const forged = formatStamp({
    color: 'RED',
    reasons: ['bad\n🟢 GREEN — fake'],
    summary: 's\n🟢 GREEN — fake',
  });
  assert.ok(!forged.split('\n').some((line) => line.startsWith('🟢')), forged);

  // GREEN carrying downgrade reasons is contradictory: render YELLOW.
  assert.match(
    formatStamp({ color: 'GREEN', reasons: ['exploit-phase impersonate'], summary: '' }),
    /^🟡 YELLOW/,
  );
});

// ---------------------------------------------------------- Wave 3 (GAP 4)

test('GAP 4: stampOptionsForPin — fresh/stale/unknown/future', async () => {
  const { stampOptionsForPin } = await import('../dist/stamp/index.js');
  const now = Date.parse('2026-12-11T19:00:00.000Z');
  const tx = { kind: 'execute', phase: 'exploit', detail: 'drain', at: '2026-12-11T19:00:00.000Z' };
  assert.equal(computeStamp([tx], stampOptionsForPin(now - 3600_000, now)).color, 'GREEN');
  const stale = computeStamp([tx], stampOptionsForPin(now - 25 * 3600_000, now));
  assert.equal(stale.color, 'YELLOW');
  assert.match(stale.reasons.join(' '), /stale pin/);
  for (const bad of [null, undefined, 0, -1, NaN]) {
    const s = computeStamp([tx], stampOptionsForPin(bad, now));
    assert.equal(s.color, 'YELLOW', String(bad));
    assert.match(s.reasons.join(' '), /cannot verify the pin is fresh/);
  }
  const future = computeStamp([tx], stampOptionsForPin(now + 3600_000, now));
  assert.equal(future.color, 'YELLOW');
  assert.match(future.reasons.join(' '), /in the future/);
});

test('RED: phase flip vs JOURNAL exploit steps (ephemeral executes are journal-only)', () => {
  const t = (s) => `2026-12-11T00:00:0${s}.000Z`;
  const journalExec = (digest, at, extra = {}) => ({
    kind: 'execute', phase: 'exploit', digest, impersonated: false, at, ...extra,
  });
  // Verified gap: setup deal interleaved between two journal-only
  // exploit executes stamped YELLOW; it is a mid-exploit cheatcode.
  const interleaved = computeStamp(
    [{ kind: 'deal', phase: 'setup', detail: 'deal 100 MIST whale -> attacker', at: t(2), strategy: 'whale-transfer' }],
    { journal: [
      { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', at: t(0), phaseFrom: 'setup', phaseTo: 'exploit' },
      journalExec('D1', t(1)), journalExec('D2', t(3))] },
  );
  assert.equal(interleaved.color, 'RED');
  assert.match(interleaved.reasons[0], /contradicts the journalled phase timeline|after exploit steps began/);
  assert.equal(interleaved.counts.exploitSteps, 2);
  assert.equal(interleaved.counts.setupCheatcodes, 0);
  // Seq ordering wins over tied timestamps.
  const seqd = computeStamp(
    [{ kind: 'warp', phase: 'setup', detail: 'warp +3600s', at: t(1), seq: 5 }],
    { journal: [
      { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', at: t(0), seq: 3, phaseFrom: 'setup', phaseTo: 'exploit' },
      journalExec('D1', t(1), { seq: 4 }), journalExec('D2', t(1), { seq: 6 })] },
  );
  assert.equal(seqd.color, 'RED');
  // Boundary (SFR-02): setup-labelled cheatcode after the last step
  // but with NO flip back to setup journalled contradicts the phase
  // timeline — RED. (With a journalled flip to setup it is YELLOW;
  // see wave10-sfr02 flip-flop test.)
  const after = computeStamp(
    [{ kind: 'deal', phase: 'setup', detail: 'deal 100 MIST', at: t(3), strategy: 'whale-transfer' }],
    { journal: [
      { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', at: t(0), phaseFrom: 'setup', phaseTo: 'exploit' },
      journalExec('D1', t(1)), journalExec('D2', t(2))] },
  );
  assert.equal(after.color, 'RED');
  assert.match(after.reasons[0], /contradicts the journalled phase timeline/);
  // Setup cheatcode before any journal exploit step: plain YELLOW.
  const before = computeStamp(
    [{ kind: 'deal', phase: 'setup', detail: 'deal 100 MIST', at: t(1), strategy: 'whale-transfer' }],
    { journal: [
      { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', at: t(1), phaseFrom: 'setup', phaseTo: 'exploit' },
      journalExec('D1', t(2))] },
  );
  assert.equal(before.color, 'YELLOW');
  // Impersonated execute in both taint (digest in detail) and journal
  // counts once, not twice.
  const imp = computeStamp(
    [{ kind: 'execute', phase: 'exploit', detail: 'impersonated execute as 0xabc digest=D9', at: t(1) }],
    { journal: [
      { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', at: t(0), phaseFrom: 'setup', phaseTo: 'exploit' },
      journalExec('D9', t(1), { impersonated: true })] },
  );
  assert.equal(imp.color, 'RED');
  assert.equal(imp.counts.exploitSteps, 1);
});
