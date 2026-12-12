// Taint journal tests — offline, pure. Imports built dist/ (npm test builds first).
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { TaintJournal, TAINT_KINDS, CHEATCODE_KINDS } from '../dist/sdk/taint.js';
import { computeStamp as computeStampRaw } from '../dist/stamp/index.js';
const computeStamp = (taint, opts = {}) =>
  computeStampRaw(taint, {
    pinnedAt: Date.now() - 3_600_000,
    forkedAtCheckpoint: 354846261,
    ...opts,
  });

const T0 = Date.parse('2026-12-11T00:00:00.000Z');
// Deterministic clock: each record() is one second after the previous.
const ticking = () => {
  let t = T0;
  return () => (t += 1000);
};

test('defaults to setup phase; record tags phase, detail, ISO at, exact shape', () => {
  const j = new TaintJournal({ now: ticking() });
  assert.equal(j.phase, 'setup');
  const e = j.record('deal', 'deal 5000000 MIST whale -> attacker');
  assert.deepEqual(e, {
    kind: 'deal',
    phase: 'setup',
    detail: 'deal 5000000 MIST whale -> attacker',
    at: '2026-12-11T00:00:01.000Z',
  });
  assert.deepEqual(Object.keys(e).sort(), ['at', 'detail', 'kind', 'phase']);
  assert.deepEqual(j.entries(), [e]);
});

test('setPhase switches tagging; constructor phase honoured; invalid phase throws', () => {
  const j = new TaintJournal({ now: ticking() });
  j.record('impersonate', 'impersonate 0xabc');
  j.setPhase('exploit');
  assert.equal(j.phase, 'exploit');
  j.record('execute', 'drain reserve');
  assert.deepEqual(
    j.entries().map((e) => [e.kind, e.phase]),
    [
      ['impersonate', 'setup'],
      ['execute', 'exploit'],
    ],
  );
  assert.equal(new TaintJournal({ phase: 'exploit' }).phase, 'exploit');
  for (const bad of ['mainnet', '', 'SETUP', null, undefined, 1]) {
    assert.throws(() => j.setPhase(bad), /phase must be 'setup' or 'exploit'/);
  }
  for (const bad of ['mainnet', '', 'SETUP', null, 1]) {
    assert.throws(() => new TaintJournal({ phase: bad }), /phase must be/);
  }
  assert.equal(new TaintJournal({ phase: undefined }).phase, 'setup');
  assert.equal(j.phase, 'exploit', 'failed setPhase leaves phase unchanged');
});

test('record: detail defaults to empty; kind canonicalised; unknown kind/detail throw, nothing recorded', () => {
  const j = new TaintJournal({ now: ticking() });
  assert.equal(j.record('snapshot').detail, '');
  assert.equal(j.record(' Validator_Read ', 'read set').kind, 'validator-read');
  assert.equal(j.record('WARP', 'warp 3600s').kind, 'warp');
  for (const bad of ['mint', '', 'execute!', null, 42]) {
    assert.throws(() => j.record(bad, 'x'), /unknown taint kind/);
  }
  assert.throws(() => j.record('deal', 123), /detail must be a string/);
  assert.equal(j.entries().length, 3, 'rejected records are not appended');
  assert.ok(TAINT_KINDS.includes('execute') && !CHEATCODE_KINDS.includes('execute'));
});

test('clock: Date, epoch-ms and ISO string accepted; invalid clock throws, nothing recorded', () => {
  assert.equal(
    new TaintJournal({ now: () => new Date(T0) }).record('execute').at,
    '2026-12-11T00:00:00.000Z',
  );
  assert.equal(
    new TaintJournal({ now: () => T0 }).record('execute').at,
    '2026-12-11T00:00:00.000Z',
  );
  assert.equal(
    new TaintJournal({ now: () => '2026-12-11T01:02:03.000Z' }).record('execute').at,
    '2026-12-11T01:02:03.000Z',
  );
  const bad = new TaintJournal({ now: () => 'not a time' });
  assert.throws(() => bad.record('execute'), /invalid time/);
  assert.deepEqual(bad.entries(), []);
  // Real clock produces parseable ISO time.
  assert.ok(!Number.isNaN(Date.parse(new TaintJournal().record('execute').at)));
});

test('entries/record/setupCheatcodes return copies — history cannot be rewritten', () => {
  const j = new TaintJournal({ now: ticking() });
  const e = j.record('deal', 'fund attacker');
  j.setPhase('exploit');
  j.record('warp', 'warp 3600s');
  e.phase = 'exploit';
  const entries = j.entries();
  entries[1].phase = 'setup';
  entries[1].kind = 'execute';
  entries.length = 0;
  j.setupCheatcodes()[0].kind = 'execute';
  assert.deepEqual(
    j.entries().map((x) => [x.kind, x.phase]),
    [
      ['deal', 'setup'],
      ['warp', 'exploit'],
    ],
  );
  assert.equal(j.privilegedExploit(), true);
});

test('privilegedExploit: exploit cheatcodes only; execute/snapshot/revert are clean', () => {
  const clean = new TaintJournal({ now: ticking() });
  assert.equal(clean.privilegedExploit(), false);
  clean.record('deal', 'fund');
  clean.record('impersonate', 'position holder');
  clean.setPhase('exploit');
  clean.record('snapshot', 'before');
  clean.record('execute', 'drain');
  clean.record('revert', 'retry angle');
  clean.record('execute', 'drain again');
  assert.equal(clean.privilegedExploit(), false);

  for (const kind of CHEATCODE_KINDS) {
    const j = new TaintJournal({ now: ticking() });
    j.setPhase('exploit');
    j.record('execute', 'first step');
    j.record(kind, `${kind} mid-exploit`);
    // validator-read (0x5) / denylist-read (0x403) / dependency-unknown
    // (linkage capability, path unproven) are YELLOW in exploit, not
    // privileged; bridge-read (0x9) is RED.
    const yellow = ['validator-read', 'denylist-read', 'dependency-unknown'].includes(kind);
    assert.equal(
      j.privilegedExploit(),
      !yellow,
      `${kind} in exploit privileged=${!yellow}`,
    );
  }
});

test('detail markers: randomness:/validator-read: on execute taint their phase', () => {
  const j = new TaintJournal({ now: ticking() });
  j.record('execute', 'validator-read: check committee');
  assert.deepEqual(j.setupCheatcodes().map((e) => e.kind), ['execute']);
  j.setPhase('exploit');
  j.record('execute', 'plain drain mentioning randomness in prose');
  assert.equal(j.privilegedExploit(), false, 'no colon, no marker');
  j.record('execute', 'validator-read: read 0x5');
  assert.equal(j.privilegedExploit(), false, '0x5 read is YELLOW, not privileged');
  j.record('execute', 'randomness: read 0x8');
  assert.equal(j.privilegedExploit(), true);
});

test('setupCheatcodes: setup cheatcodes in order, excludes clean kinds and exploit entries', () => {
  const j = new TaintJournal({ now: ticking() });
  j.record('execute', 'deploy attacker package');
  j.record('deal', 'fund');
  j.record('snapshot', 'snap');
  j.record('warp', 'warp 60s');
  j.setPhase('exploit');
  j.record('deal', 'top up mid-exploit');
  j.record('execute', 'drain');
  assert.deepEqual(
    j.setupCheatcodes().map((e) => e.kind),
    ['deal', 'warp'],
  );
  assert.deepEqual(new TaintJournal().setupCheatcodes(), []);
});

test('serialize/deserialize round-trip: string, object, toJSON, phase preserved', () => {
  const j = new TaintJournal({ now: ticking() });
  j.record('deal', 'fund attacker');
  j.setPhase('exploit');
  j.record('execute', 'drain reserve');

  const json = j.serialize();
  assert.equal(typeof json, 'string');
  assert.deepEqual(JSON.parse(json), {
    version: 1,
    phase: 'exploit',
    entries: j.entries(),
  });
  assert.deepEqual(j.toJSON(), JSON.parse(json));
  assert.equal(JSON.stringify(j), json);

  for (const input of [json, JSON.parse(json)]) {
    const restored = TaintJournal.deserialize(input);
    assert.equal(restored.phase, 'exploit');
    assert.deepEqual(restored.entries(), j.entries());
    assert.equal(restored.serialize(), json);
  }

  const empty = TaintJournal.deserialize(new TaintJournal().serialize());
  assert.equal(empty.phase, 'setup');
  assert.deepEqual(empty.entries(), []);
});

test('deserialize accepts bare TaintEntry[] (run record) and infers phase from last entry', () => {
  const j = new TaintJournal({ now: ticking() });
  j.record('deal', 'fund');
  j.setPhase('exploit');
  j.record('execute', 'drain');
  const restored = TaintJournal.deserialize(j.entries());
  assert.deepEqual(restored.entries(), j.entries());
  assert.equal(restored.phase, 'exploit', 'continuing cannot launder into setup');
  restored.record('warp', 'warp after restore');
  assert.equal(restored.privilegedExploit(), true);

  assert.equal(TaintJournal.deserialize([]).phase, 'setup');
  assert.equal(
    TaintJournal.deserialize({ entries: j.entries().slice(0, 1) }).phase,
    'setup',
  );
});

test('deserialize is fail-closed: malformed input throws, never an empty clean journal', () => {
  const good = { kind: 'deal', phase: 'setup', detail: 'fund', at: '2026-12-11T00:00:00.000Z' };
  const badInputs = [
    'not json',
    '42',
    'null',
    42,
    null,
    undefined,
    { version: 2, phase: 'setup', entries: [] },
    { version: 1, phase: 'mainnet', entries: [] },
    { version: 1, phase: 'setup', entries: 'nope' },
    { version: 1, phase: 'setup' },
    [null],
    ['deal'],
    [{ ...good, kind: 'mint' }],
    [{ ...good, phase: 'mainnet' }],
    [{ ...good, detail: 5 }],
    [{ ...good, at: 'yesterday-ish' }],
    [{ ...good, extra: 'field' }],
    [{ kind: 'deal', phase: 'setup', detail: 'fund' }], // missing at
  ];
  for (const input of badInputs) {
    assert.throws(
      () => TaintJournal.deserialize(input),
      /SuiForge:/,
      `rejects ${JSON.stringify(input)}`,
    );
  }
  // Kind canonicalisation applies on the way in too.
  assert.equal(
    TaintJournal.deserialize([{ ...good, kind: 'DEAL' }]).entries()[0].kind,
    'deal',
  );
});

test('stamp agreement: journal entries drive GREEN / YELLOW / RED as classified', () => {
  const green = new TaintJournal({ now: ticking() });
  green.setPhase('exploit');
  green.record('execute', 'drain reserve');
  assert.equal(green.privilegedExploit(), false);
  assert.deepEqual(green.setupCheatcodes(), []);
  assert.equal(computeStamp(green.entries()).color, 'GREEN');

  const yellow = new TaintJournal({ now: ticking() });
  yellow.record('deal', 'fund attacker');
  yellow.record('warp', 'warp 3600s');
  yellow.setPhase('exploit');
  yellow.record('execute', 'drain reserve');
  assert.equal(yellow.privilegedExploit(), false);
  assert.equal(yellow.setupCheatcodes().length, 2);
  assert.equal(computeStamp(yellow.entries()).color, 'YELLOW');

  const red = new TaintJournal({ now: ticking() });
  red.record('deal', 'fund attacker');
  red.setPhase('exploit');
  red.record('impersonate', 'impersonate victim');
  red.record('execute', 'drain reserve');
  assert.equal(red.privilegedExploit(), true);
  assert.equal(computeStamp(red.entries()).color, 'RED');

  // Restored journal stamps identically to the original.
  const restored = TaintJournal.deserialize(red.serialize());
  assert.equal(computeStamp(restored.entries()).color, 'RED');
});
