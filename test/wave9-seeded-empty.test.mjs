// Wave 9 cluster 1 (absorbed): seeded address silently empty.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createFork } from '../dist/sdk/index.js';
import { generateReport } from '../dist/report/index.js';
const A='0x'+'a'.repeat(64), B='0x'+'b'.repeat(64);
test('empty seeded address warns via journal, non-empty passes, strict refuses', async () => {
  const fork = await createFork({ rpcUrl:'http://127.0.0.1:19141' });
  fork.client = { core: {
    getOwnedObjects: async ({address}) => ({ objects: address===B?[{id:'0x1'}]:[], hasNextPage:false }),
    getAllBalances: async ({address}) => ({ balances: address===B?[{coinType:'0x2::sui::SUI',balance:'5'}]:[], hasNextPage:false }),
  }};
  const checks = await fork.checkSeededAddresses([A,B]);
  assert.equal(checks[0].empty,true); assert.equal(checks[1].empty,false);
  assert.ok(fork.journal.some(e=>e.kind==='seed-check' && /EMPTY/.test(e.detail)));
  assert.equal(fork.seedVerification.length,2);
  await assert.rejects(fork.checkSeededAddresses([A],{strict:true}),/SEED INTEGRITY/);
  const md = generateReport({id:'r',startedAt:'2026-12-12T00:00:00.000Z',network:'mainnet',checkpoint:1,
    seedAddresses:[A],seedObjects:[],seedVerification:checks,journal:[],taint:[],tests:[],command:'suiforge test'});
  assert.match(md,/Seeded-address check.*EMPTY/);
});
test('unverifiable seeded address is not silently empty-pass', async () => {
  const fork = await createFork({ rpcUrl:'http://127.0.0.1:19141' });
  fork.client = { core: { getOwnedObjects: async()=>{throw new Error('archive unavailable')},
    getAllBalances: async()=>({balances:[],hasNextPage:false}) } };
  const [c] = await fork.checkSeededAddresses([A]);
  assert.equal(c.unverifiable,true); assert.equal(c.empty,false);
});
