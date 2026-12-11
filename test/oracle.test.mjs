import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkStaleness, isStaleOracleAbort, planOracleRefresh } from '../dist/oracle/index.js';
test('staleness: Navi Gate0 shape (6137s old, 15s validity) is stale', () => {
  const v = checkStaleness([{ asset: '33', price: '1', updatedAtMs: 0 }], 6_137_000, 15_000);
  assert.equal(v[0].stale, true); assert.equal(v[0].ageMs, 6_137_000);
});
test('fresh price not stale; abort detection', () => {
  assert.equal(checkStaleness([{ asset: 'a', price: '1', updatedAtMs: 1000 }], 5000)[0].stale, false);
  assert.equal(isStaleOracleAbort(new Error('MoveAbort code 1502 invalid_price')), true);
  assert.equal(isStaleOracleAbort(new Error('other')), false);
});
test('plan: repin default, feeder yellow, none-needed', () => {
  const stale = checkStaleness([{ asset: '33', price: '1', updatedAtMs: 0 }], 9_999_999);
  assert.equal(planOracleRefresh(stale).strategy, 'repin-fresh');
  assert.match(planOracleRefresh(stale, { feederCapAvailable: true }).stampImpact, /YELLOW/);
  assert.equal(planOracleRefresh([]).strategy, 'none-needed');
});
