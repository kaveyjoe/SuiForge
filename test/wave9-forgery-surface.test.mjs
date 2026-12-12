// Wave 9 cluster 7: author-owned forgery surface.
// fork.taint / fork.journal / fork.currentPhase are no longer freely
// mutable: private storage, frozen snapshot views, getter-only phase.
// Append only via logTaint/logJournal; phase only via fork.phase().
// ESM is strict mode, so mutating a frozen view / assigning to a
// getter-only property throws TypeError.
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { computeStamp } from '../dist/stamp/index.js';
import { Fork, planDeal, recordStrategy, TaintJournal } from '../dist/sdk/index.js';
import { runForkTests } from '../dist/runner/index.js';

const WHALE = '0x' + '11'.repeat(32);
const ATT = '0x' + '22'.repeat(32);
const FRESH = { checkpointAgeMs: 0, forkedAtCheckpoint: 100 };

function mockFork() {
  return new Fork({ rpcUrl: 'http://127.0.0.1:9000', client: {}, whale: WHALE });
}

/** Fork with an exploit-phase warp: stamp must be RED. */
function redFork() {
  const fork = mockFork();
  fork.logTaint('deal', `deal 1000 MIST ${WHALE} -> ${ATT}`);
  fork.phase('exploit');
  fork.logTaint('warp', 'warp +3600s');
  fork.logJournal('execute', 'drain', 'DigestXYZ', '100', {
    impersonated: false, sender: ATT,
  });
  return fork;
}
const stampOf = (fork) =>
  computeStamp(fork.taint, { ...FRESH, journal: fork.journal });

test('wave9: taint/journal views are frozen copies; mutation attempts throw and stamp is unchanged', () => {
  const fork = redFork();
  assert.equal(stampOf(fork).color, 'RED');
  const taintView = fork.taint;
  const journalView = fork.journal;
  assert.ok(Array.isArray(taintView) && Array.isArray(journalView));
  assert.ok(Object.isFrozen(taintView) && Object.isFrozen(journalView));
  assert.notEqual(fork.taint, taintView, 'fresh copy per read');
  assert.equal(fork.taint[0], taintView[0], 'entries shared (frozen) between views');

  for (const view of [taintView, journalView]) {
    assert.throws(() => view.push({ kind: 'execute', phase: 'exploit' }), TypeError);
    assert.throws(() => view.splice(0, view.length), TypeError);
    assert.throws(() => view.pop(), TypeError);
    assert.throws(() => view.shift(), TypeError);
    assert.throws(() => view.sort(), TypeError);
    assert.throws(() => view.reverse(), TypeError);
    assert.throws(() => { view.length = 0; }, TypeError);
    assert.throws(() => { view[0] = { kind: 'execute', phase: 'exploit' }; }, TypeError);
    assert.throws(() => { delete view[0]; }, TypeError);
  }
  // The exploit warp is still there and still stamps RED.
  assert.equal(fork.taint.length, 2);
  assert.ok(fork.taint.some((t) => t.kind === 'warp' && t.phase === 'exploit'));
  assert.equal(stampOf(fork).color, 'RED');
});

test('wave9: retained view is a snapshot; fresh reads see appends', () => {
  const fork = mockFork();
  const before = fork.taint;
  fork.logTaint('deal', 'deal 1');
  assert.equal(before.length, 0, 'retained view does not grow');
  assert.equal(fork.taint.length, 1);
  // mockFork injects a custom client: journal already carries the
  // Wave 9 'custom-client' disclosure entry.
  const journalBefore = fork.journal.length;
  fork.logJournal('execute', 'x', 'D1');
  assert.equal(fork.journal.length, journalBefore + 1);
});

test('wave9: currentPhase is getter-only; phase() is the only way to move it', () => {
  const fork = mockFork();
  assert.equal(fork.currentPhase, 'setup');
  assert.throws(() => { fork.currentPhase = 'exploit'; }, TypeError);
  assert.equal(fork.currentPhase, 'setup');
  fork.phase('exploit');
  assert.equal(fork.currentPhase, 'exploit');
  assert.throws(() => { fork.currentPhase = 'setup'; }, TypeError);
  assert.throws(() => Object.assign(fork, { currentPhase: 'setup' }), TypeError);
  assert.equal(fork.currentPhase, 'exploit', 'assignment cannot flip phase back');
  // Entries logged after the failed flip keep the real phase.
  fork.logTaint('warp', 'warp +1s');
  assert.equal(fork.taint.at(-1).phase, 'exploit');
  assert.ok(fork.journal.some((j) => j.kind === 'phase' && j.detail === 'phase setup->exploit'));
});

test('wave9: taint/journal/currentPhase cannot be replaced, deleted, or shadowed', () => {
  const fork = redFork();
  for (const key of ['taint', 'journal', 'currentPhase']) {
    assert.throws(() => { fork[key] = []; }, TypeError, `assign ${key}`);
    assert.throws(() => { delete fork[key]; }, TypeError, `delete ${key}`);
    assert.throws(
      () => Object.defineProperty(fork, key, { value: [] }),
      TypeError, `defineProperty ${key}`,
    );
    const desc = Object.getOwnPropertyDescriptor(fork, key);
    assert.equal(desc.configurable, false, `${key} non-configurable`);
    assert.equal(desc.enumerable, true, `${key} enumerable (JSON/keys parity)`);
    assert.equal(typeof desc.get, 'function');
    assert.equal(desc.set, undefined);
  }
  assert.equal(stampOf(fork).color, 'RED');
  assert.ok(Object.keys(fork).includes('taint'));
});

test('wave9: entries frozen, nested journal provenance deep-frozen (caller objects untouched)', () => {
  const fork = mockFork();
  fork.phase('exploit');
  const targets = ['0x8::random::Random'];
  const objectInputs = [{ id: '0x8', versionBefore: '1' }];
  const balanceChanges = [{ address: ATT, coinType: '0x2::sui::SUI', amount: '5' }];
  fork.logJournal('execute', 'drain', 'DigestXYZ', '100', {
    impersonated: false, sender: ATT, targets, objectInputs, balanceChanges,
  });
  fork.logTaint('randomness', 'randomness: touched 0x8');
  const entry = fork.journal.find((j) => j.kind === 'execute');
  assert.ok(Object.isFrozen(entry));
  assert.ok(Object.isFrozen(fork.taint[0]));
  assert.throws(() => { entry.impersonated = true; }, TypeError);
  assert.throws(() => { fork.taint[0].phase = 'setup'; }, TypeError);
  for (const nested of [entry.targets, entry.objectInputs, entry.balanceChanges]) {
    assert.ok(Object.isFrozen(nested));
    assert.throws(() => nested.splice(0, nested.length), TypeError);
    assert.throws(() => nested.push('x'), TypeError);
  }
  assert.ok(Object.isFrozen(entry.objectInputs[0]));
  assert.throws(() => { entry.objectInputs[0].id = '0x2'; }, TypeError);
  assert.ok(Object.isFrozen(entry.balanceChanges[0]));
  // Cloned, not frozen in place: caller arrays stay mutable and detached.
  assert.ok(!Object.isFrozen(targets) && !Object.isFrozen(objectInputs[0]));
  targets.push('0x5::sui_system::SuiSystemState');
  objectInputs[0].id = '0x5';
  assert.deepEqual(entry.targets, ['0x8::random::Random']);
  assert.equal(entry.objectInputs[0].id, '0x8');
});

test('wave9: public read API keeps working (length/iteration/find/filter/map/JSON/stamp)', () => {
  const fork = redFork();
  assert.equal(fork.taint.length, 2);
  assert.deepEqual([...fork.taint].map((t) => t.kind), ['deal', 'warp']);
  assert.equal(fork.taint.find((t) => t.kind === 'warp').phase, 'exploit');
  assert.equal(fork.taint.filter((t) => t.phase === 'setup').length, 1);
  assert.ok(fork.journal.some((j) => j.kind === 'execute' && j.digest === 'DigestXYZ'));
  assert.deepEqual(fork.taint.slice(-1).map((t) => t.kind), ['warp']);
  const roundTrip = JSON.parse(JSON.stringify({ taint: fork.taint, journal: fork.journal }));
  assert.equal(roundTrip.taint.length, 2);
  assert.equal(roundTrip.journal.at(-1).kind, 'execute');
  // seq stays shared/monotonic across both logs.
  const seqs = [...fork.taint, ...fork.journal].map((e) => e.seq).sort((a, b) => a - b);
  assert.deepEqual(seqs, seqs.map((_, i) => i));
});

test('wave9: recordStrategy refuses the frozen fork.taint view with guidance', () => {
  const fork = mockFork();
  const plan = planDeal({ coinType: '0x2::sui::SUI', amount: 5_000_000n, whale: WHALE });
  assert.throws(
    () => recordStrategy(fork.taint, plan[0], { recipient: ATT }),
    /frozen snapshot.*logTaint/,
  );
  assert.equal(fork.taint.length, 0);
});

test('wave9: TaintJournal storage is #private; copies out cannot rewrite history', () => {
  const tj = new TaintJournal();
  tj.setPhase('exploit');
  tj.record('warp', 'warp +3600s');
  assert.equal(tj.log, undefined);
  assert.equal(tj.currentPhase, undefined);
  assert.equal(tj.nextSeq, undefined);
  const entries = tj.entries();
  entries.splice(0, entries.length);
  entries.push({ kind: 'execute', phase: 'exploit', detail: 'clean', at: new Date().toISOString() });
  assert.equal(tj.entries().length, 1);
  assert.equal(tj.privilegedExploit(), true);
  const copy = tj.record('execute', 'step');
  copy.phase = 'setup';
  assert.equal(tj.entries().at(-1).phase, 'exploit');
});

test('wave9: runner gas delta works over frozen snapshot views (no recount)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-wave9-'));
  writeFileSync(join(dir, 'gas.fork.js'), `export const tests = [
    ['spender', async (fork) => {
       fork.logJournal('execute', 'a', 'D1', '100');
       fork.logJournal('execute', 'b', 'D2', '250');
     }],
    ['idle', async () => {}],
    ['spender2', async (fork) => { fork.logJournal('execute', 'c', 'D3', '7'); }],
  ];\n`);
  const fork = mockFork();
  fork.logJournal('execute', 'prior', 'D0', '999999');
  const results = await runForkTests({ dir, fork, isolation: false });
  assert.deepEqual(results.map((r) => r.ok), [true, true, true]);
  assert.equal(results[0].gasUsed, 350);
  assert.equal(results[1].gasUsed, undefined);
  assert.equal(results[2].gasUsed, 7);
});
