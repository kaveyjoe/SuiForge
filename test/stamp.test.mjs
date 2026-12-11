// Mainnet-equivalence stamp tests — offline, pure function.
// Imports the built dist/ output (npm test builds first).
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { computeStamp, formatStamp } from '../dist/stamp/index.js';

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
    'fork pass = mainnet pass at pinned checkpoint (permissionless exploit, no cheatcodes)',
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
  assert.equal(
    stamp.summary,
    'real path, but setup cheatcodes/stale pin — amounts/timing may differ; re-pin + rerun',
  );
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
    'validator-read',
  ]) {
    const stamp = computeStamp([entry(kind, 'exploit'), exploitTx()]);
    assert.equal(stamp.color, 'RED', kind);
    assert.match(stamp.reasons[0], new RegExp(`exploit-phase ${kind}`));
  }
});

test('RED: randomness:/validator-read: detail markers on exploit execute', () => {
  const rand = computeStamp([exploitTx('randomness: forced 0x8 output')]);
  assert.equal(rand.color, 'RED');
  assert.match(rand.reasons[0], /exploit-phase randomness/);

  const val = computeStamp([exploitTx('validator-read: total stake from 0x5')]);
  assert.equal(val.color, 'RED');
  assert.match(val.reasons[0], /exploit-phase validator-read/);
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
  assert.equal(stamp.color, 'RED');
  assert.match(stamp.reasons[0], /validator-read/);
});

// ------------------------------------------------------------- formatStamp

test('formatStamp: emoji + summary + bulleted reasons', () => {
  const green = formatStamp(computeStamp([exploitTx()]));
  assert.match(green, /^🟢 GREEN — fork pass = mainnet pass/);
  assert.ok(!green.includes('\n'));

  const yellow = formatStamp(
    computeStamp([entry('deal', 'setup'), exploitTx()]),
  );
  assert.match(yellow, /^🟡 YELLOW — real path, but setup cheatcodes\/stale pin/);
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
