// Wave 10 Engineer 4 — SFR-04 impersonation vs permissionless tiers.
// VERIFY-FIRST repros vs 0.1.2 (see verify-sfr04.mjs history in the
// wave report): direct impersonated exploit = RED (refuted),
// setup impersonation -> clean exploit = YELLOW (refuted), but
// cross-test un-reverted setup impersonation laundered into
// aggregate + per-test GREEN (CONFIRMED BUG, fixed in stamp).
// Forged clean journal = GREEN is a design limitation (hash-chain
// has no signing key; disclosed in reports), not fixed here.
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { Ed25519Keypair, Ed25519PublicKey } from '@mysten/sui/keypairs/ed25519';
import { Inputs, Transaction } from '@mysten/sui/transactions';
import { toBase64 } from '@mysten/sui/utils';

import { Fork, SUI_COIN_TYPE } from '../dist/sdk/index.js';
import {
  classifyExecutionTier,
  computeStamp,
  formatStamp,
} from '../dist/stamp/index.js';
import { runForkTests } from '../dist/runner/index.js';
import { generateReport } from '../dist/report/index.js';

const NOW = Date.parse('2026-12-12T00:00:00.000Z');
const fresh = {
  pinnedAt: NOW - 60_000, now: NOW, forkedAtCheckpoint: 100,
  seedManifestVerified: true, network: 'mainnet', attached: false,
};
let seq = 0;
const at = () => new Date(NOW + seq * 1000).toISOString();
const taint = (kind, phase, detail) => ({ kind, phase, detail, at: at(), seq: seq++ });
const jPhase = () => ({ kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at: at(), seq: seq++ });
const jExec = (phase, extra = {}) => ({
  kind: 'execute', phase, digest: `d${seq}`, detail: 'execute',
  at: at(), seq: seq++, ...extra,
});

// --- verify-first repros ---------------------------------------------------

test('SFR-04 repro A/B/E: impersonation alone never stamps GREEN', () => {
  seq = 0;
  const direct = computeStamp(
    [taint('impersonate', 'exploit', 'impersonate 0xwhale'),
     taint('execute', 'exploit', 'impersonated execute as 0xwhale digest=d1')],
    { ...fresh, journal: [jExec('exploit', { impersonated: true, executionTier: 'asserted-sender-impersonation' })] },
  );
  assert.equal(direct.color, 'RED');
  assert.equal(direct.executionTiers.assertedExploitSteps, 1);
  assert.equal(direct.executionTiers.greenEligibleExploitSteps, 0);

  seq = 0;
  const setup = computeStamp(
    [taint('impersonate', 'setup', 'impersonate 0xwhale'),
     taint('deal', 'setup', 'deal 10000000 MIST to 0xattacker')],
    { ...fresh, journal: [
      jExec('setup', { impersonated: true, executionTier: 'asserted-sender-impersonation' }),
      jExec('exploit', { impersonated: false, executionTier: 'permissionless-entry' }),
    ] },
  );
  assert.equal(setup.color, 'YELLOW');
});

function seqFork() {
  const fork = {
    journal: [], taint: [], seq: 0, state: 'pristine',
    logT(kind, phase, detail) {
      fork.taint.push({ kind, phase, detail, at: new Date(NOW + fork.seq * 1000).toISOString(), seq: fork.seq++ });
    },
    logJ(kind, phase, detail, digest, impersonated, executionTier) {
      if (phase === 'exploit' && !fork.journal.some((e) => e.kind === 'phase')) {
        fork.journal.push({ kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at: new Date(NOW + fork.seq * 1000).toISOString(), seq: fork.seq++ });
      }
      fork.journal.push({
        kind, phase, detail, at: new Date(NOW + fork.seq * 1000).toISOString(),
        seq: fork.seq++, ...(digest ? { digest, impersonated, executionTier } : {}),
      });
    },
    async snapshot() { return `snap:${fork.state}`; },
    async revert(id) { fork.state = String(id).split(':')[1]; },
  };
  return fork;
}

test('SFR-04 CONFIRMED: un-reverted setup impersonation in test 1 cannot launder test 2 to GREEN', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sfr04-'));
  writeFileSync(join(dir, 'poc.fork.js'), `export const tests = [
    ['setup: impersonate whale, hand cap to attacker', async (fork) => {
       fork.logT('impersonate', 'setup', 'impersonate 0xwhale');
       fork.logT('execute', 'setup', 'impersonated execute as 0xwhale digest=d0');
       fork.logJ('execute', 'setup', 'sender=0xwhale impersonated=true', 'd0', true, 'asserted-sender-impersonation');
       fork.state = 'attacker-has-cap';
     }],
    ['exploit: attacker drains with cap', async (fork) => {
       if (fork.state !== 'attacker-has-cap') throw new Error('cap missing');
       fork.logJ('execute', 'exploit', 'sender=0xattacker impersonated=false', 'd1', false, 'fresh-attacker-controlled');
     }],
  ];\n`);

  // No isolation: state leaks. Pre-fix this was aggregate GREEN with
  // per-test [YELLOW, GREEN] and zero reasons.
  const fork = seqFork();
  const results = await runForkTests({ dir, fork, isolation: false });
  const stamp = computeStamp(fork.taint, {
    ...fresh, journal: fork.journal, provenance: results.map((r) => r.provenance),
  });
  assert.deepEqual(stamp.perTest.map((p) => p.stamp.color), ['YELLOW', 'YELLOW']);
  assert.equal(stamp.color, 'YELLOW');
  assert.match(stamp.reasons.join('\n'), /inherits un-reverted cheatcodes/);
  assert.match(stamp.reasons.join('\n'), /never becomes permissionless by splitting tests/);

  // Isolation achieved: revert wipes the cap, so test 2 cannot pass
  // on the leaked state; a clean test 2 after revert is GREEN.
  const fork2 = seqFork();
  const results2 = await runForkTests({ dir, fork: fork2, isolation: true });
  assert.equal(results2[1].ok, false, 'reverted state must not retain the cap');
});

test('SFR-04: pre-test (outside-slice) impersonation caps per-test GREEN', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sfr04-out-'));
  writeFileSync(join(dir, 'poc.fork.js'), `export const tests = [
    ['exploit only', async (fork) => {
       fork.logJ('execute', 'exploit', 'clean', 'd1', false, 'permissionless-entry');
     }],
  ];\n`);
  const fork = seqFork();
  fork.logT('impersonate', 'setup', 'impersonate 0xwhale');
  fork.logJ('execute', 'setup', 'sender=0xwhale impersonated=true', 'd0', true, 'asserted-sender-impersonation');
  const results = await runForkTests({ dir, fork, isolation: false });
  const stamp = computeStamp(fork.taint, {
    ...fresh, journal: fork.journal, provenance: results.map((r) => r.provenance),
  });
  assert.equal(stamp.perTest[0].stamp.color, 'YELLOW');
  assert.equal(stamp.color, 'YELLOW');
  assert.match(stamp.perTest[0].stamp.reasons.join('\n'), /outside any test slice/);
});

// --- tier classification / stamp enforcement --------------------------------

test('SFR-04 classifyExecutionTier: four tiers + fail-closed contradictions', () => {
  assert.deepEqual(
    classifyExecutionTier({ impersonated: true, executionTier: 'asserted-sender-impersonation' }),
    { tier: 'asserted-sender-impersonation', greenEligible: false },
  );
  assert.equal(classifyExecutionTier({ impersonated: false, executionTier: 'fresh-attacker-controlled' }).greenEligible, true);
  assert.equal(classifyExecutionTier({ impersonated: false, executionTier: 'permissionless-entry' }).greenEligible, true);
  assert.equal(classifyExecutionTier({
    impersonated: false, executionTier: 'real-signed-tx', signed: true,
    signatureScheme: 'ed25519', signer: '0xabc', sender: '0xabc',
  }).greenEligible, true);
  // Impersonation can never be relabelled permissionless/signed.
  const relabelled = classifyExecutionTier({ impersonated: true, executionTier: 'permissionless-entry' });
  assert.equal(relabelled.tier, 'asserted-sender-impersonation');
  assert.equal(relabelled.problemSeverity, 'RED');
  // Asserted tier hiding behind impersonated=false.
  assert.equal(classifyExecutionTier({ impersonated: false, executionTier: 'asserted-sender-impersonation' }).problemSeverity, 'RED');
  // Signed claim without evidence, unknown tier, legacy.
  assert.equal(classifyExecutionTier({ impersonated: false, executionTier: 'real-signed-tx' }).problemSeverity, 'YELLOW');
  assert.equal(classifyExecutionTier({ impersonated: false, executionTier: 'totally-permissionless' }).problemSeverity, 'RED');
  assert.equal(classifyExecutionTier({ impersonated: false }).tier, 'unrecorded-legacy');
});

test('SFR-04 stamp: GREEN only fresh/permissionless/signed; asserted and contradictions never GREEN', () => {
  for (const [tier, extra, expected] of [
    ['fresh-attacker-controlled', {}, 'GREEN'],
    ['permissionless-entry', {}, 'GREEN'],
    ['real-signed-tx', { signed: true, signatureScheme: 'ed25519', signer: '0xabc', sender: '0xabc' }, 'GREEN'],
    ['real-signed-tx', {}, 'YELLOW'], // unverified signed claim caps
    ['asserted-sender-impersonation', {}, 'RED'], // even with impersonated=false
    ['permissionless-entry', { impersonated: true }, 'RED'],
  ]) {
    seq = 0;
    const stamp = computeStamp([], {
      ...fresh,
      journal: [jPhase(), jExec('exploit', { impersonated: false, executionTier: tier, ...extra })],
    });
    assert.equal(stamp.color, expected, `${tier} ${JSON.stringify(extra)}`);
    assert.equal(stamp.executionTiers.exploit[extra.impersonated ? 'asserted-sender-impersonation' : tier], 1);
  }
  seq = 0;
  const signed = computeStamp([], {
    ...fresh,
    journal: [jPhase(), jExec('exploit', {
      impersonated: false, executionTier: 'real-signed-tx', signed: true,
      signatureScheme: 'ed25519', signer: '0xabc', sender: '0xabc',
    })],
  });
  assert.equal(signed.executionTiers.highestExploitTier, 'real-signed-tx');
  assert.match(formatStamp(signed), /execution tiers \(exploit\): real-signed-tx ×1/);
  // Forged GREEN carrying asserted steps renders RED, never green.
  assert.match(
    formatStamp({
      color: 'GREEN', reasons: [], summary: 'x',
      executionTiers: { assertedExploitSteps: 1, exploit: { 'asserted-sender-impersonation': 1 } },
    }),
    /^🔴 RED/,
  );
});

// --- mock-RPC signed path ----------------------------------------------------

const WHALE = '0x' + '11'.repeat(32);
const SUI_COIN_OBJECT = '0x2::coin::Coin<' + SUI_COIN_TYPE + '>';
function coinObject(id, balance) {
  const content = Buffer.alloc(40);
  content.writeBigUInt64LE(BigInt(balance), 32);
  return {
    id, version: '7',
    digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K',
    type: SUI_COIN_OBJECT,
    content: Promise.resolve(new Uint8Array(content)),
  };
}
function mockFork(forkOpts = {}) {
  const calls = { execute: [] };
  let n = 0;
  const client = {
    core: {
      async getOwnedObjects({ address }) {
        return {
          objects: [{ ...coinObject('0x' + '22'.repeat(32), 1_000_000_000), owner: { AddressOwner: address } }],
          hasNextPage: false, cursor: null,
        };
      },
      async getAllBalances() { return { balances: [], hasNextPage: false, cursor: null }; },
    },
    transactionExecutionService: {
      async executeTransaction(request) {
        calls.execute.push(request);
        return { response: { transaction: {
          digest: `Digest${++n}1111111111111111111111111111111111`,
          effects: { status: { success: true } }, balanceChanges: [], checkpoint: 100n,
        } } };
      },
    },
  };
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000', client, whale: WHALE, ...forkOpts });
  return { fork, calls };
}
const drainTx = () => {
  const tx = new Transaction();
  tx.moveCall({ target: '0x2::coin::zero', typeArguments: ['0x2::sui::SUI'], arguments: [] });
  return tx;
};

test('SFR-04 signedEphemeral: real Ed25519 signature submitted, journalled real-signed-tx', async () => {
  const { fork, calls } = mockFork();
  const actor = await fork.signedEphemeral(10_000_000n);
  assert.equal(actor.signed, true);
  assert.equal(actor.impersonated, false);
  assert.equal(actor.origin, 'signed');
  fork.phase('exploit');
  await actor.execute(drainTx());

  const req = calls.execute.at(-1);
  assert.equal(req.signatures.length, 1, 'exactly one real signature, not empty-sig impersonation');
  const sigBytes = req.signatures[0].bcs.value;
  assert.equal(sigBytes[0], 0, 'Ed25519 scheme flag');
  assert.equal(sigBytes.length, 97, 'flag || 64-byte signature || 32-byte public key');
  const pubkey = new Ed25519PublicKey(sigBytes.slice(65));
  assert.equal(pubkey.toSuiAddress(), actor.address);
  assert.equal(
    await pubkey.verifyTransaction(req.transaction.bcs.value, toBase64(sigBytes)),
    true,
    'signature verifies over the exact submitted tx bytes',
  );
  const entry = fork.journal.find((j) => j.kind === 'execute' && j.phase === 'exploit');
  assert.equal(entry.executionTier, 'real-signed-tx');
  assert.equal(entry.signed, true);
  assert.equal(entry.signatureScheme, 'ed25519');
  assert.equal(entry.signer, actor.address);
  assert.equal(entry.impersonated, false);
  assert.ok(!JSON.stringify(fork.journal).includes('suiprivkey'), 'secret never journalled');
  // Funding was a setup deal, so the run is YELLOW overall, with the
  // signed tier counted as highest exploit evidence.
  const stamp = computeStamp(fork.taint, { ...fresh, journal: fork.journal, customClientUsed: undefined });
  assert.equal(stamp.executionTiers.exploit['real-signed-tx'], 1);
  assert.equal(stamp.executionTiers.highestExploitTier, 'real-signed-tx');
  assert.equal(stamp.executionTiers.setup['asserted-sender-impersonation'], 1, 'deal funding is asserted-sender setup');
});

test('SFR-04 signedActor: author keypair, no funding taint; impersonating same address stays asserted/RED', async () => {
  const { fork, calls } = mockFork();
  const keypair = Ed25519Keypair.generate();
  const actor = fork.signedActor(keypair);
  assert.equal(actor.address, keypair.toSuiAddress());
  fork.phase('exploit');
  await actor.execute(drainTx());
  assert.equal(calls.execute.at(-1).signatures.length, 1);
  assert.equal(fork.taint.length, 0, 'signed execute is not taint');
  const stamp = computeStamp(fork.taint, { ...fresh, journal: fork.journal });
  assert.equal(stamp.executionTiers.exploit['real-signed-tx'], 1);
  // Custom-client cap is the only downgrade in this mock run.
  assert.equal(stamp.color, 'YELLOW');
  assert.match(stamp.reasons.join('\n'), /custom RPC client/);

  const impersonated = fork.as(actor.address);
  await impersonated.execute(drainTx());
  assert.deepEqual(calls.execute.at(-1).signatures, [], 'impersonation is empty-sig');
  const entry = fork.journal.filter((j) => j.kind === 'execute').at(-1);
  assert.equal(entry.executionTier, 'asserted-sender-impersonation');
  assert.equal(entry.signed, false);
  assert.equal(
    computeStamp(fork.taint, { ...fresh, journal: fork.journal }).color,
    'RED',
  );
});

test('SFR-04 signed actor refuses other-sender bytes instead of downgrading to impersonation', async () => {
  const { fork, calls } = mockFork();
  const actor = fork.signedActor(Ed25519Keypair.generate());
  const tx = drainTx();
  tx.setSender(WHALE);
  tx.setGasPrice(100);
  tx.setGasBudget(1_000_000);
  tx.setGasPayment([{ objectId: '0x' + '22'.repeat(32), version: '7', digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K' }]);
  const bytes = await tx.build();
  fork.phase('exploit');
  const before = calls.execute.length;
  await assert.rejects(() => actor.execute(bytes), /refusing to downgrade a signed execute/);
  assert.equal(calls.execute.length, before, 'nothing submitted');
  const entry = fork.journal.at(-1);
  assert.equal(entry.kind, 'execute-error');
  assert.equal(entry.executionTier, 'asserted-sender-impersonation');
  assert.equal(computeStamp(fork.taint, { ...fresh, journal: fork.journal }).color, 'RED');
});

test('SFR-04 ephemeral tiers: shared-only inputs = permissionless-entry, owned input = fresh-attacker', async () => {
  const { fork, calls } = mockFork();
  const actor = await fork.ephemeral(10_000_000n);
  fork.phase('exploit');

  const sharedTx = new Transaction();
  sharedTx.moveCall({
    target: '0x2::coin::zero', typeArguments: ['0x2::sui::SUI'],
    arguments: [sharedTx.object(Inputs.SharedObjectRef({
      objectId: '0x' + 'bb'.repeat(32), initialSharedVersion: 1, mutable: true,
    }))],
  });
  await actor.execute(sharedTx);
  assert.deepEqual(calls.execute.at(-1).signatures, [], 'ephemeral is empty-sig fresh, not signed');
  assert.equal(fork.journal.filter((j) => j.kind === 'execute').at(-1).executionTier, 'permissionless-entry');

  const ownedTx = new Transaction();
  ownedTx.moveCall({
    target: '0x2::coin::zero', typeArguments: ['0x2::sui::SUI'],
    arguments: [ownedTx.object(Inputs.ObjectRef({
      objectId: '0x' + 'cc'.repeat(32), version: 1,
      digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K',
    }))],
  });
  await actor.execute(ownedTx);
  assert.equal(fork.journal.filter((j) => j.kind === 'execute').at(-1).executionTier, 'fresh-attacker-controlled');
});

// --- report ------------------------------------------------------------------

test('SFR-04 report: tiers table, journal tier column, impersonation never permissionless', () => {
  seq = 0;
  const rec = {
    schemaVersion: 0, id: 'run1', title: 'tier test', network: 'mainnet',
    checkpoint: 100, forkedAtCheckpoint: 100,
    startedAt: new Date(NOW).toISOString(), pinTimestampMs: NOW - 60_000,
    seedAddresses: [], seedObjects: [], seedManifestVerified: true,
    command: 'suiforge test', tests: [{ name: 't', ok: true }], balances: [],
    taint: [taint('execute', 'exploit', 'impersonated execute as 0xwhale digest=d1')],
    journal: [jExec('exploit', {
      impersonated: true, executionTier: 'asserted-sender-impersonation',
      sender: '0xwhale', digest: 'd1',
    })],
  };
  const md = generateReport(rec);
  assert.match(md, /### Execution tiers/);
  assert.match(md, /\| asserted-sender-impersonation \| NO \| 1 \| 0 \|/);
  assert.match(md, /\| real-signed-tx \| yes \| 0 \| 0 \|/);
  assert.match(md, /\| Tier \|/);
  assert.match(md, /asserted-sender-impersonation \| `d1`/);
  assert.match(md, /Permissionless entry from impersonation/);
  assert.doesNotMatch(md, /🟢 GREEN/);
});
