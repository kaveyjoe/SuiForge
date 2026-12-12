// Builder D tests: report rendering, run-record roundtrip, runner discovery.
// Imports from ../dist/... per the CLI reference; run `npm run build` first.
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  FIDELITY_FOOTER,
  generateReport,
  hasPrivilegedExploitSteps,
  privilegedExploitSteps,
  readRunRecord,
  writeRunRecord,
} from '../dist/report/index.js';
import {
  createTestHelpers,
  discoverForkTests,
  runForkTests,
} from '../dist/runner/index.js';

function baseRecord(overrides = {}) {
  return {
    id: 'run-2026-12-11-001',
    title: 'Example drain',
    startedAt: '2026-12-11T19:00:00.000Z',
    network: 'mainnet',
    checkpoint: 123_456_789,
    forkedAtCheckpoint: 123_456_789,
    engineVersion: 'sui-fork 1.85.3',
    seedAddresses: ['0xabc'],
    seedObjects: ['0xdef'],
    journal: [
      {
        kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit',
        phaseFrom: 'setup', phaseTo: 'exploit',
        at: '2026-12-11T19:00:00.750Z', seq: 1,
      },
      {
        kind: 'execute',
        phase: 'exploit',
        impersonated: false,
        digest: 'ForkDigest111',
        detail: 'attacker drains pool | pipes escaped',
        at: '2026-12-11T19:00:01.000Z',
      },
    ],
    taint: [
      {
        kind: 'impersonate',
        phase: 'setup',
        detail: 'impersonated whale 0xabc to fund attacker',
        at: '2026-12-11T19:00:00.500Z',
      },
      {
        kind: 'execute',
        phase: 'exploit',
        detail: 'permissionless drain call',
        at: '2026-12-11T19:00:01.000Z',
      },
    ],
    tests: [{ name: 'drain', ok: true }],
    balances: [
      {
        address: '0xattacker',
        coinType: '0x2::sui::SUI',
        before: '1000',
        after: '2500',
      },
      {
        address: '0xpool',
        coinType: '0x2::sui::SUI',
        before: '5000',
        after: '3500',
      },
    ],
    command: 'suiforge test examples --checkpoint 123456789',
    ...overrides,
  };
}

test('FIDELITY_FOOTER carries exact DECISION §3 wording + non-guarantees', () => {
  assert.ok(
    FIDELITY_FOOTER.includes(
      'SuiForge is an execution-and-state fork, not a network fork. ' +
        '"Exact" only ever with its object: exact state, exact execution — ' +
        'not exact network, time, randomness, or economics.',
    ),
  );
  for (const n of ['N1', 'N2', 'N3', 'N4', 'N5', 'N6', 'N7', 'N8', 'N9', 'N10', 'N11', 'N12']) {
    assert.ok(FIDELITY_FOOTER.includes(`**${n}`), `missing ${n}`);
  }
  assert.ok(FIDELITY_FOOTER.includes('The lie we never tell'));
});

test('generateReport: Bibek format sections, clean exploit has no watermark', () => {
  const md = generateReport(baseRecord());
  assert.ok(md.startsWith('# SuiForge PoC Report — Example drain'));
  assert.ok(md.includes('## Summary'));
  assert.ok(md.includes('| Pinned checkpoint | 123456789 |'));
  assert.ok(md.includes('```bash\nsuiforge test examples --checkpoint 123456789\n```'));
  assert.ok(md.includes('## Transaction journal'));
  assert.ok(md.includes('`ForkDigest111`'));
  assert.ok(md.includes('pipes escaped'));
  assert.ok(md.includes('## Cheatcode taint — setup vs exploit'));
  assert.ok(md.includes('### Setup phase'));
  assert.ok(md.includes('### Exploit phase'));
  assert.ok(md.includes('No privileged cheatcodes in the exploit phase'));
  assert.ok(!md.includes('WATERMARK'));
  // Balance table with signed deltas.
  assert.ok(md.includes('| `0xattacker` | `0x2::sui::SUI` | 1000 | 2500 | +1500 |'));
  assert.ok(md.includes('| `0xpool` | `0x2::sui::SUI` | 5000 | 3500 | -1500 |'));
  assert.ok(md.includes('## What this proves'));
  assert.ok(md.includes('## What this does not prove'));
  assert.ok(md.includes('## Angles tried'));
  assert.ok(md.includes('single-angle failure is "not yet", not "invalid"'));
  // Fidelity footer verbatim, at the end.
  assert.ok(md.trimEnd().endsWith(FIDELITY_FOOTER.trimEnd()));
});

test('watermark logic: privileged exploit steps watermark; setup does not', () => {
  const clean = baseRecord();
  assert.equal(hasPrivilegedExploitSteps(clean), false);

  const dirty = baseRecord({
    taint: [
      ...clean.taint,
      {
        kind: 'impersonate',
        phase: 'exploit',
        detail: 'impersonated admin during exploit',
        at: '2026-12-11T19:00:02.000Z',
      },
      {
        kind: 'warp',
        phase: 'exploit',
        detail: 'warped 7 days during exploit',
        at: '2026-12-11T19:00:03.000Z',
      },
    ],
  });
  assert.equal(hasPrivilegedExploitSteps(dirty), true);
  assert.equal(privilegedExploitSteps(dirty).length, 2);

  const md = generateReport(dirty);
  assert.ok(md.includes('WATERMARK — PRIVILEGED EXPLOIT STEPS'));
  assert.ok(md.includes('NOT PERMISSIONLESS'));
  // Watermark appears before the summary (reviewer sees caveat first)
  // and again in the taint section.
  assert.ok(md.indexOf('WATERMARK') < md.indexOf('## Summary'));
  assert.ok(md.split('WATERMARK').length - 1 >= 2);
  assert.ok(md.includes('Permissionless mainnet exploitability'));

  // snapshot/revert/execute in exploit phase are harness/ordinary, no watermark.
  const harness = baseRecord({
    taint: [
      { kind: 'snapshot', phase: 'exploit', detail: 'snap', at: '2026-12-11T19:00:01.000Z' },
      { kind: 'revert', phase: 'exploit', detail: 'rev', at: '2026-12-11T19:00:02.000Z' },
      { kind: 'execute', phase: 'exploit', detail: 'tx', at: '2026-12-11T19:00:03.000Z' },
    ],
  });
  assert.equal(hasPrivilegedExploitSteps(harness), false);
  assert.ok(!generateReport(harness).includes('WATERMARK'));
});

test('generateReport: empty record still renders honestly', () => {
  const md = generateReport(
    baseRecord({ journal: [], taint: [], tests: [], balances: undefined }),
  );
  assert.ok(md.includes('_No tests recorded in this run._'));
  assert.ok(md.includes('proves no impact'));
  assert.ok(md.includes(FIDELITY_FOOTER));
});

test('writeRunRecord/readRunRecord roundtrip + unsafe id rejected', () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-runs-'));
  const rec = baseRecord();
  const path = writeRunRecord(join(dir, 'runs'), rec);
  assert.equal(path, join(dir, 'runs', 'run-2026-12-11-001.json'));
  // Wave 9: writeRunRecord stamps schemaVersion 2 + integrity chain.
  const persisted = JSON.parse(readFileSync(path, 'utf8'));
  assert.equal(persisted.schemaVersion, 2);
  assert.equal(persisted.integrity.algorithm, 'sha256');
  assert.equal(persisted.integrity.journalChain.length, rec.journal.length);
  assert.equal(persisted.integrity.taintChain.length, rec.taint.length);
  const { integrity, stateCompleteness, ...rest } = persisted;
  // Wave 10: STATE_COMPLETENESS materialised into every record.
  assert.equal(stateCompleteness.indicator, 'STATE_COMPLETENESS');
  assert.deepEqual(rest, { ...rec, schemaVersion: 2 });
  assert.deepEqual(readRunRecord(path), persisted);
  assert.throws(
    () => writeRunRecord(dir, baseRecord({ id: '../escape' })),
    /unsafe run id/,
  );
});

test('runner discovers and runs temp .fork.js/.mjs/.ts, pass + fail', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-tests-'));
  mkdirSync(join(dir, 'nested'));
  mkdirSync(join(dir, 'node_modules'));
  writeFileSync(
    join(dir, 'pass.fork.js'),
    `export default async (fork, t) => {
       t.assert(fork.marker === 42, 'fork passed through');
       t.assertEqual(10n + 5n, 15n);
       await t.expectAbort(Promise.reject(new Error('MoveAbort code 7')), 7);
     };\n`,
  );
  writeFileSync(
    join(dir, 'nested', 'named.fork.mjs'),
    `export const tests = [
       ['first', async (fork, t) => t.assert(true)],
       { name: 'second', run: async () => {} },
     ];\n`,
  );
  writeFileSync(
    join(dir, 'typed.fork.ts'),
    `type Ctx = { n: number };
     export default async (fork: any, t: any): Promise<void> => {
       const c: Ctx = { n: 1 };
       t.assertEqual(c.n, 1);
     };\n`,
  );
  writeFileSync(
    join(dir, 'fail.fork.js'),
    `export default async (fork, t) => { t.assertEqual(1, 2, 'one is not two'); };\n`,
  );
  writeFileSync(join(dir, 'ignored.js'), 'export default async () => {};\n');
  writeFileSync(
    join(dir, 'node_modules', 'skip.fork.js'),
    'export default async () => { throw new Error("must not run"); };\n',
  );

  const discovered = await discoverForkTests(dir);
  assert.equal(discovered.length, 4);

  const results = await runForkTests({ dir, fork: { marker: 42 } });
  const byName = new Map(results.map((r) => [r.name, r]));
  assert.equal(byName.get('pass').ok, true, JSON.stringify(results));
  // .fork.ts needs Node 24 type-stripping; on Node 20/22 it must fail
  // loudly with that guidance, never silently pass or vanish.
  if (Number(process.versions.node.split('.')[0]) >= 24) {
    assert.equal(byName.get('typed').ok, true, JSON.stringify(results));
  } else {
    assert.equal(byName.get('typed').ok, false, JSON.stringify(results));
    assert.match(byName.get('typed').detail, /Node 24 type stripping/);
  }
  assert.equal(byName.get('named › first').ok, true);
  assert.equal(byName.get('named › second').ok, true);
  assert.equal(byName.get('fail').ok, false);
  assert.ok(byName.get('fail').detail.includes('one is not two'));
  assert.ok(byName.get('fail').detail.includes('expected 2, got 1'));
});

test('runner: single file, empty dir throws, bad exports fail loudly', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-tests2-'));
  const file = join(dir, 'only.fork.js');
  writeFileSync(file, 'export default async (fork, t) => t.assert(true);\n');
  assert.deepEqual(await runForkTests({ dir: file, fork: {} }), [
    { name: 'only', ok: true },
  ]);

  const empty = mkdtempSync(join(tmpdir(), 'suiforge-empty-'));
  await assert.rejects(runForkTests({ dir: empty, fork: {} }), /no \*\.fork/);

  writeFileSync(join(dir, 'bad.fork.js'), 'export const nope = 1;\n');
  const results = await runForkTests({ dir: join(dir, 'bad.fork.js'), fork: {} });
  assert.equal(results[0].ok, false);
  assert.ok(results[0].detail.includes('no tests exported'));
});

test('runner: non-erasable .fork.ts gets a clear fallback error', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-ts-'));
  writeFileSync(
    join(dir, 'enum.fork.ts'),
    'enum E { A }\nexport default async () => { void E.A; };\n',
  );
  const results = await runForkTests({ dir, fork: {} });
  assert.equal(results.length, 1);
  assert.equal(results[0].ok, false);
  assert.ok(results[0].detail.includes('type stripping'), results[0].detail);
  assert.ok(results[0].detail.includes('compile'));
});

test('t helpers: expectAbort rejects success and wrong code', async () => {
  const t = createTestHelpers();
  await assert.rejects(t.expectAbort(Promise.resolve('ok')), /expected an abort/);
  await assert.rejects(
    t.expectAbort(Promise.reject(new Error('MoveAbort 3')), 9),
    /does not mention code/,
  );
  const err = await t.expectAbort(async () => {
    throw new Error('abort 42');
  }, '42');
  assert.ok(err instanceof Error);
  assert.throws(() => t.assert(false, 'boom'), /boom/);
});

// ---------------------------------------------------------- Wave 3 (GAP 4)

test('GAP 4: report stamp judges pin age at startedAt — fresh GREEN, stale YELLOW, unknown YELLOW', () => {
  const startedAt = '2026-12-11T19:00:00.000Z';
  const startedMs = Date.parse(startedAt);
  const cleanTaint = [
    { kind: 'execute', phase: 'exploit', detail: 'permissionless drain', at: '2026-12-11T19:00:01.000Z', seq: 2 },
  ];
  const fresh = generateReport(baseRecord({
    startedAt, taint: cleanTaint, pinTimestampMs: startedMs - 60 * 60 * 1000,
  }));
  assert.match(fresh, /🟢 GREEN/);
  assert.match(fresh, /\| Pin timestamp \| 2026-12-11T18:00:00\.000Z \|/);

  const stale = generateReport(baseRecord({
    startedAt, taint: cleanTaint, pinTimestampMs: startedMs - 25 * 60 * 60 * 1000,
  }));
  assert.match(stale, /🟡 YELLOW/);
  assert.match(stale, /stale pin/);

  // Old records without pinTimestampMs regenerate fail-closed, and a
  // stored GREEN stamp in the record must not flip it back.
  const unknown = generateReport(baseRecord({
    startedAt, taint: cleanTaint,
    stamp: { color: 'GREEN', reasons: [], summary: 'stored lie' },
  }));
  assert.match(unknown, /🟡 YELLOW/);
  assert.match(unknown, /cannot verify the pin is fresh/);
  assert.match(unknown, /\| Pin timestamp \| unknown \(not recorded\) \|/);

  const explicitNull = generateReport(baseRecord({
    startedAt, taint: cleanTaint, pinTimestampMs: null,
  }));
  assert.match(explicitNull, /🟡 YELLOW/);
});

test('GAP 4: report regeneration is deterministic regardless of wall clock', () => {
  const startedAt = '2020-01-01T00:00:00.000Z'; // long ago, fresh at run time
  const rec = baseRecord({
    startedAt,
    taint: [{ kind: 'execute', phase: 'exploit', detail: 'drain', at: '2026-12-11T19:00:01.000Z', seq: 2 }],
    pinTimestampMs: Date.parse(startedAt) - 1000,
  });
  const a = generateReport(rec);
  const b = generateReport(rec);
  assert.equal(a, b);
  assert.match(a, /🟢 GREEN/, 'judged at startedAt, not regeneration time');
});
