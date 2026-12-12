// Wave 9 cluster 12 — adversarial findings 3+4.
//
// (a) Taint/journal mutation laundering (finding 3): the exact repro.
//     `fork.taint.length = 0` + wiping `fork.journal` + pushing a
//     fabricated clean execute turned a RED (exploit-phase
//     impersonation) run GREEN against the pre-fix base API (verified
//     in c12: RED -> GREEN, counts.exploitDigests ['FAKE']).
//     Cluster 7 (integrating separately) makes fork.taint /
//     fork.journal frozen snapshot views and currentPhase getter-only.
//     These tests assert the DEFEATED form — mutation throws, stamp
//     stays RED — so they PASS after c7 integration and FAIL in c12
//     alone. That pre-fix failure is the honest repro; do not weaken
//     them to match the unfixed base, and do not reimplement c7 here.
//
// (b) Custom RPC client injection (finding 4): opts.client /
//     fork.client assignment is journal-logged ('custom-client'),
//     latched, carried in the run record, disclosed in the report,
//     and caps the stamp at YELLOW (evidence client-asserted, not
//     engine-verified). These tests pass in c12.
//
// Offline/mock only; no engine, no network beyond loopback URL parsing.
import assert from 'node:assert/strict';
import test from 'node:test';

import { Fork, createFork } from '../dist/sdk/index.js';
import { computeStamp } from '../dist/stamp/index.js';
import { generateReport, validateRunRecord } from '../dist/report/index.js';

const FRESH = { checkpointAgeMs: 0, forkedAtCheckpoint: 100 };
const WHALE = '0x' + '11'.repeat(32);
const AT = '2026-12-11T00:00:00.000Z';

/** Stock-client fork with a RED exploit: impersonation in exploit. */
function redFork() {
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000' });
  fork.phase('exploit');
  fork.as(WHALE); // impersonate taint, exploit phase
  fork.logJournal('execute', `sender=${WHALE} impersonated=true`, 'REALDIGEST', undefined, {
    phase: 'exploit',
    sender: WHALE,
    impersonated: true,
    status: 'success',
  });
  return fork;
}

const stampOf = (fork) => computeStamp(fork.taint, { ...FRESH, journal: fork.journal });

// --- (a) exact repro: mutation must throw, stamp must stay RED ------
// NOTE: expected to FAIL on the c12 base (mutable live arrays);
// passes once cluster 7's frozen snapshot views land.

test('wave9-c12 (a): taint.length=0 + fabricated journal push cannot launder RED to GREEN', () => {
  const fork = redFork();
  assert.equal(stampOf(fork).color, 'RED', 'precondition: exploit impersonation is RED');

  // The exact attack, each step attempted; every mutation must throw
  // (frozen snapshot views, strict-mode ESM) rather than rewrite history.
  assert.throws(() => { fork.taint.length = 0; }, TypeError, 'taint wipe must throw');
  assert.throws(() => { fork.journal.length = 0; }, TypeError, 'journal wipe must throw');
  assert.throws(
    () =>
      fork.journal.push({
        kind: 'execute', phase: 'exploit', digest: 'FAKE',
        detail: 'sender=0xattacker', at: AT, impersonated: false, seq: 999,
      }),
    TypeError,
    'fabricated journal push must throw',
  );
  assert.throws(() => { fork.taint.pop(); }, TypeError, 'taint pop must throw');
  assert.throws(() => { fork.journal.splice(0); }, TypeError, 'journal splice must throw');

  const stamp = stampOf(fork);
  assert.equal(stamp.color, 'RED', 'stamp stays RED after the laundering attempt');
  assert.deepEqual(stamp.counts.exploitDigests, ['REALDIGEST'], 'fabricated digest never counted');
  assert.ok(fork.taint.some((t) => t.kind === 'impersonate' && t.phase === 'exploit'));
});

test('wave9-c12 (a): currentPhase is getter-only; phase flips go through fork.phase()', () => {
  const fork = redFork();
  assert.equal(fork.currentPhase, 'exploit');
  assert.throws(() => { fork.currentPhase = 'setup'; }, TypeError);
  assert.equal(fork.currentPhase, 'exploit', 'direct assignment must not move the phase');
  assert.equal(stampOf(fork).color, 'RED');
});

// --- (b) custom RPC client disclosure --------------------------------

test('wave9-c12 (b): Fork opts.client is journal-logged, latched, caps stamp at YELLOW', () => {
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000', client: { core: {} } });
  assert.equal(fork.customClientUsed, true);
  assert.equal(fork.customClientActive, true);
  const entry = fork.journal.find((j) => j.kind === 'custom-client');
  assert.ok(entry, 'custom-client journal entry present');
  assert.match(entry.detail, /CUSTOM RPC CLIENT/);
  assert.match(entry.detail, /not engine-verified/);
  assert.equal(entry.customClient, true);

  fork.phase('exploit');
  fork.logJournal('execute', 'sender=0xattacker', 'D1', undefined, {
    phase: 'exploit', impersonated: false, status: 'success',
  });
  const stamp = stampOf(fork);
  assert.equal(stamp.color, 'YELLOW', 'clean exploit via custom client is YELLOW, never GREEN');
  assert.ok(stamp.reasons.some((r) => /custom RPC client/.test(r) && /not engine-verified/.test(r)));
});

test('wave9-c12 (b): createFork opts.client is forwarded and disclosed (not silently ignored)', async () => {
  const fork = await createFork({
    rpcUrl: 'http://127.0.0.1:19000',
    client: { core: {} },
  });
  assert.equal(fork.customClientUsed, true);
  assert.ok(fork.journal.some((j) => j.kind === 'custom-client'));
});

test('wave9-c12 (b): fork.client assignment is journal-logged and latched', () => {
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000' }); // stock
  assert.equal(fork.customClientUsed, false);
  assert.equal(fork.journal.length, 0, 'stock client logs nothing');

  const custom = { core: {} };
  fork.client = custom;
  assert.equal(fork.customClientUsed, true);
  assert.equal(fork.customClientActive, true);
  const entry = fork.journal.find((j) => j.kind === 'custom-client');
  assert.ok(entry);
  assert.match(entry.detail, /fork\.client assignment/);

  // SFR-01: client is write-only — reading it yields undefined, and
  // the old `fork.client = fork.client` idiom throws loudly instead
  // of silently installing a null client.
  assert.equal(fork.client, undefined);
  assert.throws(() => { fork.client = fork.client; }, /write-only/);

  // Re-assigning the same object is a no-op (no duplicate entry).
  const n = fork.journal.length;
  fork.client = custom;
  assert.equal(fork.journal.length, n);
});

test('wave9-c12 (b): stamp caps at YELLOW from journal evidence alone; flag cannot hide it', () => {
  const cleanExecute = {
    kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'sender=0xa',
    at: AT, impersonated: false, seq: 2,
  };
  const phaseEntry = {
    kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit',
    phaseFrom: 'setup', phaseTo: 'exploit', at: AT, seq: 1,
  };
  // Journal 'custom-client' entry, no option flag:
  const a = computeStamp([], {
    ...FRESH,
    journal: [
      { kind: 'custom-client', phase: 'setup', detail: 'CUSTOM RPC CLIENT', at: AT, seq: 0, customClient: true },
      phaseEntry,
      cleanExecute,
    ],
  });
  assert.equal(a.color, 'YELLOW');
  // Record/option flag alone (journal entry deleted from a forged record):
  const b = computeStamp([], { ...FRESH, journal: [cleanExecute], customClientUsed: true });
  assert.equal(b.color, 'YELLOW');
  // customClient:true on the execute itself:
  const c = computeStamp([], { ...FRESH, journal: [{ ...cleanExecute, customClient: true }] });
  assert.equal(c.color, 'YELLOW');
  // Explicit false does not override journal evidence:
  const d = computeStamp([], {
    ...FRESH,
    journal: [{ ...cleanExecute, customClient: true }],
    customClientUsed: false,
  });
  assert.equal(d.color, 'YELLOW');
  // Malformed flag fails closed to YELLOW, never GREEN:
  const e = computeStamp([], { ...FRESH, journal: [cleanExecute], customClientUsed: 'yes' });
  assert.equal(e.color, 'YELLOW');
  // Stock path unchanged: same journal without any custom marker is
  // GREEN (SFR-02: corroborated by the journalled phase transition).
  const f = computeStamp([], { ...FRESH, journal: [phaseEntry, cleanExecute] });
  assert.equal(f.color, 'GREEN');
});

test('wave9-c12 (b): impersonated execute via custom client stays RED (YELLOW cap is a cap, not a downgrade)', () => {
  const stamp = computeStamp(
    [{ kind: 'execute', phase: 'exploit', detail: `impersonated execute as ${WHALE} digest=D1`, at: AT, seq: 2 }],
    {
      ...FRESH,
      journal: [
        { kind: 'custom-client', phase: 'setup', detail: 'CUSTOM RPC CLIENT', at: AT, seq: 0, customClient: true },
        {
          kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'sender=x',
          at: AT, impersonated: true, customClient: true, seq: 1,
        },
      ],
    },
  );
  assert.equal(stamp.color, 'RED');
  assert.ok(stamp.reasons.some((r) => /custom RPC client/.test(r)), 'custom-client reason still disclosed');
});

test('wave9-c12 (b): report discloses custom client prominently and regenerates YELLOW', () => {
  const rec = {
    schemaVersion: 1,
    id: 'run-c12',
    startedAt: AT,
    network: 'mainnet',
    checkpoint: 100,
    forkedAtCheckpoint: 100,
    pinTimestampMs: Date.parse(AT),
    seedAddresses: [],
    seedObjects: [],
    seedManifestVerified: true,
    customClientUsed: true,
    journal: [
      { kind: 'custom-client', phase: 'setup', detail: 'CUSTOM RPC CLIENT injected via opts.client', at: AT, seq: 0, customClient: true },
      { kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'sender=0xa', at: AT, impersonated: false, customClient: true, seq: 1 },
    ],
    taint: [],
    tests: [{ name: 'poc', ok: true }],
    command: 'suiforge test',
  };
  const md = generateReport(rec);
  assert.match(md, /CUSTOM RPC CLIENT USED/);
  assert.match(md, /client-asserted, not engine-verified/);
  assert.match(md, /\| RPC client \| CUSTOM CLIENT/);
  assert.match(md, /🟡 YELLOW/);
  assert.doesNotMatch(md, /🟢 GREEN/);

  // Journal evidence wins over a forged customClientUsed:false.
  const forged = { ...rec, customClientUsed: false };
  const md2 = generateReport(forged);
  assert.match(md2, /CUSTOM RPC CLIENT USED/);
  assert.match(md2, /🟡 YELLOW/);

  // Record validation: the field must be boolean when present.
  assert.equal(validateRunRecord({ ...rec }, 'test').customClientUsed, true);
  assert.throws(
    () => validateRunRecord({ ...rec, customClientUsed: 'yes' }, 'test'),
    /customClientUsed/,
  );
});

test('wave9-c12 (b): execute via custom client flags its journal entry customClient:true', async () => {
  const { Transaction } = await import('@mysten/sui/transactions');
  const fork = new Fork({
    rpcUrl: 'http://127.0.0.1:19000',
    client: {
      transactionExecutionService: {
        executeTransaction: async () => ({
          response: {
            transaction: {
              digest: 'MockDigest111111111111111111111111111111',
              effects: { status: { success: true } },
              balanceChanges: [],
            },
          },
        }),
      },
    },
  });
  const tx = new Transaction();
  tx.setSender(WHALE);
  tx.setGasPrice(100);
  tx.setGasBudget(1_000_000);
  tx.setGasPayment([{
    objectId: '0x' + '33'.repeat(32), version: '1',
    digest: '11111111111111111111111111111111',
  }]);
  const [coin] = tx.splitCoins(tx.gas, [100]);
  tx.transferObjects([coin], '0x' + '22'.repeat(32));
  fork.phase('exploit');
  await fork.as(WHALE).execute(await tx.build());
  const exec = fork.journal.find((j) => j.kind === 'execute');
  assert.ok(exec);
  assert.equal(exec.customClient, true, 'execute evidence marked client-asserted');
  assert.equal(stampOf(fork).color, 'RED', 'impersonated exploit stays RED');
});
