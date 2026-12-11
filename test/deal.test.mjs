import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  DEAL_STRATEGY_ORDER,
  DealError,
  firstViableStrategy,
  isSuiDealCoinType,
  noViableStrategyError,
  planDeal,
  recordStrategy,
} from '../dist/sdk/deal-strategies.js';

const WHALE = '0xaaaa';
const WHALE_PADDED =
  '0x000000000000000000000000000000000000000000000000000000000000aaaa';
const RECIPIENT = '0xbbbb';
const RECIPIENT_PADDED =
  '0x000000000000000000000000000000000000000000000000000000000000bbbb';
const CAP = '0xcccc';
const CAP_PADDED =
  '0x000000000000000000000000000000000000000000000000000000000000cccc';
const USDC = '0x1234::usdc::USDC';
const USDC_PADDED =
  '0x0000000000000000000000000000000000000000000000000000000000001234::usdc::USDC';
const SUI_PADDED =
  '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI';

const kinds = (plan) => plan.map((s) => s.kind);
const byKind = (plan, kind) => plan.find((s) => s.kind === kind);

test('planDeal always returns the ordered chain with reasons', () => {
  const plan = planDeal({ coinType: USDC, amount: 1_000n, whale: WHALE, treasuryCapId: CAP });
  assert.deepEqual(kinds(plan), [...DEAL_STRATEGY_ORDER]);
  assert.deepEqual(kinds(plan), ['whale-transfer', 'treasurycap-mint', 'explicit-failure']);
  for (const s of plan) {
    assert.equal(typeof s.available, 'boolean');
    assert.ok(s.reason.length > 0, `${s.kind} has a reason`);
    assert.equal(s.coinType, USDC_PADDED);
    assert.equal(s.amount, 1_000n);
    assert.ok(Array.isArray(s.requires));
  }
  // Both funding routes viable; failure is only the terminal fallback.
  assert.equal(byKind(plan, 'whale-transfer').available, true);
  assert.equal(byKind(plan, 'treasurycap-mint').available, true);
  assert.equal(byKind(plan, 'explicit-failure').available, false);
  assert.match(byKind(plan, 'explicit-failure').reason, /terminal fallback/);
  assert.equal(firstViableStrategy(plan).kind, 'whale-transfer');
});

test('whale-transfer preferred: real coins, normalized whale, executor requires', () => {
  const plan = planDeal({ coinType: USDC, amount: 500, whale: WHALE, recipient: RECIPIENT });
  const whale = byKind(plan, 'whale-transfer');
  assert.equal(whale.available, true);
  assert.equal(whale.whale, WHALE_PADDED);
  assert.equal(whale.recipient, RECIPIENT_PADDED);
  assert.equal(whale.amount, 500n);
  assert.match(whale.reason, /no supply change/);
  assert.ok(whale.requires.some((r) => r.includes('coin objects')));
  assert.ok(whale.requires.some((r) => r.includes('SUI coin objects for gas')));
  // No cap configured -> mint unavailable with a seeding hint.
  const mint = byKind(plan, 'treasurycap-mint');
  assert.equal(mint.available, false);
  assert.match(mint.reason, /no treasuryCapId/);
});

test('treasurycap-mint viable without whale; flags new supply + owner', () => {
  const plan = planDeal({
    coinType: USDC,
    amount: 7n,
    treasuryCapId: CAP,
    treasuryCapOwner: WHALE,
  });
  assert.equal(byKind(plan, 'whale-transfer').available, false);
  assert.match(byKind(plan, 'whale-transfer').reason, /no whale configured/);
  const mint = byKind(plan, 'treasurycap-mint');
  assert.equal(mint.available, true);
  assert.equal(mint.treasuryCapId, CAP_PADDED);
  assert.equal(mint.treasuryCapOwner, WHALE_PADDED);
  assert.match(mint.reason, /new supply/);
  assert.match(mint.reason, /never.*exploit phase/);
  assert.ok(mint.requires.some((r) => r.includes(WHALE_PADDED)));
  assert.equal(firstViableStrategy(plan).kind, 'treasurycap-mint');
});

test('SUI can never be minted, even with a treasuryCapId', () => {
  for (const coinType of ['0x2::sui::SUI', SUI_PADDED, '0x2::SUI::sui']) {
    const plan = planDeal({ coinType, amount: 10n, whale: WHALE, treasuryCapId: CAP });
    const mint = byKind(plan, 'treasurycap-mint');
    assert.equal(mint.available, false, coinType);
    assert.match(mint.reason, /SUI has no TreasuryCap/);
    assert.equal(byKind(plan, 'whale-transfer').available, true);
  }
  assert.equal(isSuiDealCoinType('0x2::sui::SUI'), true);
  assert.equal(isSuiDealCoinType(USDC), false);
});

test('no whale and no cap: explicit-failure available, DealError names seeding', () => {
  const plan = planDeal({ coinType: USDC, amount: 42n });
  assert.equal(firstViableStrategy(plan), null);
  const failure = byKind(plan, 'explicit-failure');
  assert.equal(failure.available, true);
  assert.equal(failure.errorCode, 'no-viable-strategy');
  assert.match(failure.message, /cannot deal 42/);
  assert.match(failure.message, /whale-transfer: no whale configured/);
  assert.match(failure.message, /treasurycap-mint: no treasuryCapId/);
  assert.match(failure.message, /never fakes a balance/);
  assert.match(failure.remediation, /Seed a whale/);
  assert.match(failure.remediation, /treasuryCapId/);

  const err = noViableStrategyError(plan);
  assert.ok(err instanceof DealError);
  assert.ok(err instanceof Error);
  assert.equal(err.name, 'DealError');
  assert.equal(err.code, 'no-viable-strategy');
  assert.equal(err.message, failure.message);
  assert.equal(err.strategies, plan);
});

test('SUI with no whale: failure remediation says SUI cannot be minted', () => {
  const plan = planDeal({ coinType: '0x2::sui::SUI', amount: 1n });
  const failure = byKind(plan, 'explicit-failure');
  assert.equal(failure.available, true);
  assert.match(failure.remediation, /SUI cannot be minted/);
  assert.throws(() => noViableStrategyError(planDeal({
    coinType: '0x2::sui::SUI', amount: 1n, whale: WHALE,
  })), (e) => e instanceof DealError && e.code === 'invalid-strategy');
});

test('whaleBalance rules the whale out; mint becomes first viable', () => {
  const short = planDeal({
    coinType: USDC, amount: 100n, whale: WHALE, whaleBalance: 99n, treasuryCapId: CAP,
  });
  assert.equal(byKind(short, 'whale-transfer').available, false);
  assert.match(byKind(short, 'whale-transfer').reason, /holds 99 .* less than the 100/);
  assert.equal(firstViableStrategy(short).kind, 'treasurycap-mint');

  const exact = planDeal({ coinType: USDC, amount: 100n, whale: WHALE, whaleBalance: 100n });
  assert.equal(byKind(exact, 'whale-transfer').available, true);

  // SUI splits from the gas coin: exactly-amount leaves nothing for gas.
  const suiExact = planDeal({
    coinType: '0x2::sui::SUI', amount: 100n, whale: WHALE, whaleBalance: 100n,
  });
  assert.equal(byKind(suiExact, 'whale-transfer').available, false);
  assert.match(byKind(suiExact, 'whale-transfer').reason, /leave MIST for gas/);
  const suiPlus = planDeal({
    coinType: '0x2::sui::SUI', amount: 100n, whale: WHALE, whaleBalance: 101n,
  });
  assert.equal(byKind(suiPlus, 'whale-transfer').available, true);
});

test('self-deal whale is unavailable; null whale/cap count as unconfigured', () => {
  const plan = planDeal({
    coinType: USDC, amount: 1n, whale: WHALE, recipient: WHALE_PADDED, treasuryCapId: CAP,
  });
  assert.equal(byKind(plan, 'whale-transfer').available, false);
  assert.match(byKind(plan, 'whale-transfer').reason, /self-transfer/);
  assert.equal(firstViableStrategy(plan).kind, 'treasurycap-mint');

  const none = planDeal({ coinType: USDC, amount: 1n, whale: null, treasuryCapId: null });
  assert.equal(byKind(none, 'explicit-failure').available, true);
});

test('coin type normalization pads nested type-argument addresses', () => {
  const plan = planDeal({
    coinType: '0xabc::lp::LP<0x2::sui::SUI,0x1234::usdc::USDC>',
    amount: 1n,
    whale: WHALE,
  });
  assert.equal(
    plan[0].coinType,
    '0x0000000000000000000000000000000000000000000000000000000000000abc::lp::LP<' +
      `${SUI_PADDED},${USDC_PADDED}>`,
  );
});

test('invalid inputs throw DealError with codes', () => {
  const cases = [
    [{ coinType: 'sui', amount: 1n }, 'invalid-coin-type'],
    [{ coinType: '0x2::sui', amount: 1n }, 'invalid-coin-type'],
    [{ coinType: '0x2::sui::SUI::extra', amount: 1n }, 'invalid-coin-type'],
    [{ coinType: '0xzz::sui::SUI', amount: 1n }, 'invalid-coin-type'],
    [{ coinType: '0x2::sui::SUI<', amount: 1n }, 'invalid-coin-type'],
    [{ coinType: '', amount: 1n }, 'invalid-coin-type'],
    [{ coinType: USDC, amount: 0n }, 'invalid-amount'],
    [{ coinType: USDC, amount: -5n }, 'invalid-amount'],
    [{ coinType: USDC, amount: 1.5 }, 'invalid-amount'],
    [{ coinType: USDC, amount: '100' }, 'invalid-amount'],
    [{ coinType: USDC, amount: 2n ** 64n }, 'invalid-amount'],
    [{ coinType: USDC, amount: 1n, whaleBalance: -1n }, 'invalid-amount'],
    [{ coinType: USDC, amount: 1n, whale: 'not-an-address' }, 'invalid-address'],
    [{ coinType: USDC, amount: 1n, whale: '' }, 'invalid-address'],
    [{ coinType: USDC, amount: 1n, treasuryCapId: '0x' }, 'invalid-address'],
    [{ coinType: USDC, amount: 1n, recipient: '0x123g' }, 'invalid-address'],
  ];
  for (const [input, code] of cases) {
    assert.throws(
      () => planDeal(input),
      (e) => e instanceof DealError && e.code === code,
      JSON.stringify(input, (_, v) => (typeof v === 'bigint' ? `${v}n` : v)),
    );
  }
  // u64 max itself is a legal coin amount.
  assert.equal(planDeal({ coinType: USDC, amount: 2n ** 64n - 1n, whale: WHALE })[0].amount,
    2n ** 64n - 1n);
});

test('planDeal is pure: input untouched, fresh objects per call', () => {
  const input = { coinType: USDC, amount: 5n, whale: WHALE };
  const a = planDeal(input);
  const b = planDeal(input);
  assert.deepEqual(input, { coinType: USDC, amount: 5n, whale: WHALE });
  assert.notEqual(a, b);
  assert.notEqual(a[0], b[0]);
  a[0].available = false;
  assert.equal(planDeal(input)[0].available, true);
});

test('recordStrategy appends deal taint for an executed whale transfer', () => {
  const plan = planDeal({ coinType: '0x2::sui::SUI', amount: 5_000_000n, whale: WHALE });
  const taint = [];
  const entry = recordStrategy(taint, plan[0], {
    recipient: RECIPIENT,
    digest: 'DigestXYZ',
    at: '2026-12-11T00:00:00.000Z',
  });
  assert.equal(taint.length, 1);
  assert.equal(taint[0], entry);
  assert.deepEqual(entry, {
    kind: 'deal',
    phase: 'setup',
    detail:
      `deal 5000000 ${SUI_PADDED} via whale-transfer from ${WHALE_PADDED} ` +
      `-> ${RECIPIENT_PADDED} digest=DigestXYZ`,
    at: '2026-12-11T00:00:00.000Z',
    strategy: 'whale-transfer',
  });
});

test('recordStrategy records mint supply creation and exploit phase', () => {
  const plan = planDeal({
    coinType: USDC, amount: 9n, treasuryCapId: CAP, recipient: RECIPIENT,
  });
  const taint = [{ kind: 'warp', phase: 'setup', detail: 'warp +1s', at: 'x' }];
  const entry = recordStrategy(taint, byKind(plan, 'treasurycap-mint'), {
    phase: 'exploit',
  });
  assert.equal(taint.length, 2);
  assert.equal(entry.kind, 'deal');
  assert.equal(entry.phase, 'exploit');
  assert.match(entry.detail, /via treasurycap-mint/);
  assert.match(entry.detail, new RegExp(`cap=${CAP_PADDED}`));
  assert.match(entry.detail, /new supply minted/);
  assert.match(entry.detail, new RegExp(`-> ${RECIPIENT_PADDED}$`));
  assert.ok(!Number.isNaN(Date.parse(entry.at)));
});

test('recordStrategy refuses failure/unavailable strategies and bad logs', () => {
  const plan = planDeal({ coinType: USDC, amount: 1n });
  const taint = [];
  assert.throws(
    () => recordStrategy(taint, byKind(plan, 'explicit-failure')),
    (e) => e instanceof DealError && e.code === 'invalid-strategy',
  );
  assert.throws(
    () => recordStrategy(taint, byKind(plan, 'whale-transfer')),
    (e) => e instanceof DealError && /not available/.test(e.message),
  );
  assert.equal(taint.length, 0, 'nothing recorded for strategies that did not run');

  const viable = planDeal({ coinType: USDC, amount: 1n, whale: WHALE })[0];
  assert.throws(() => recordStrategy(null, viable),
    (e) => e instanceof DealError && e.code === 'invalid-taint');
  assert.throws(() => recordStrategy([], { kind: 'magic-mint', available: true }),
    (e) => e instanceof DealError && e.code === 'invalid-strategy');
  assert.throws(() => recordStrategy([], viable, { phase: 'later' }),
    (e) => e instanceof DealError && e.code === 'invalid-strategy');
  assert.throws(() => recordStrategy([], viable, { recipient: 'nope' }),
    (e) => e instanceof DealError && e.code === 'invalid-address');
});

test('wrong-type wrappers rejected with unwrap guidance, never planned', () => {
  for (const coinType of [
    `0x2::coin::Coin<${USDC}>`,
    `0x2::coin::TreasuryCap<${USDC}>`,
    `0x2::balance::Balance<${USDC}>`,
    '0x2::coin::Coin',
    '0x2::sui::SUI<0x2::sui::SUI>',
  ]) {
    assert.throws(
      () => planDeal({ coinType, amount: 1n, whale: WHALE, treasuryCapId: CAP }),
      (e) => e instanceof DealError && e.code === 'invalid-coin-type',
      coinType,
    );
  }
  assert.throws(
    () => planDeal({ coinType: `0x2::coin::Coin<${USDC}>`, amount: 1n }),
    /pass the inner type instead: .*::usdc::USDC/,
  );
});

test('type arguments are fully validated, primitives/vector allowed', () => {
  const bad = [
    '0xabc::lp::LP<>',
    '0xabc::lp::LP<,>',
    '0xabc::lp::LP<garbage>',
    '0xabc::lp::LP<0x2::sui>',
    '0xabc::lp::LP<0x2::sui::SUI,>',
    '0xabc::lp::LP<signer>',
    '0xabc::lp::LP<vector<u8,u16>>',
    `0xabc::lp::LP<0x${'f'.repeat(65)}::usdc::USDC>`,
    '0x0::usdc::USDC',
    '0xabc::lp::LP<0x0::usdc::USDC>',
  ];
  for (const coinType of bad) {
    assert.throws(
      () => planDeal({ coinType, amount: 1n, whale: WHALE }),
      (e) => e instanceof DealError && e.code === 'invalid-coin-type',
      coinType,
    );
  }
  const ok = planDeal({
    coinType: '0xabc::lp::LP<u64,vector<0x2::sui::SUI>,bool>',
    amount: 1n,
    whale: WHALE,
  });
  assert.match(ok[0].coinType, /LP<u64,vector<0x0+2::sui::SUI>,bool>$/);
});

test('zero/insufficient/overflow edges: amount, whaleBalance, cap id', () => {
  const cases = [
    [{ coinType: USDC, amount: 0 }, 'invalid-amount'],
    [{ coinType: USDC, amount: Number.NaN }, 'invalid-amount'],
    [{ coinType: USDC, amount: Number.POSITIVE_INFINITY }, 'invalid-amount'],
    [{ coinType: USDC, amount: 2 ** 53 }, 'invalid-amount'],
    [{ coinType: USDC, amount: 1n, whale: WHALE, whaleBalance: 2n ** 64n }, 'invalid-amount'],
    [{ coinType: USDC, amount: 1n, treasuryCapId: '0x0' }, 'invalid-address'],
  ];
  for (const [input, code] of cases) {
    assert.throws(() => planDeal(input),
      (e) => e instanceof DealError && e.code === code, String(input.amount));
  }
  // Zero whale balance is insufficient, not invalid; mint takes over.
  const zero = planDeal({
    coinType: USDC, amount: 1n, whale: WHALE, whaleBalance: 0n, treasuryCapId: CAP,
  });
  assert.equal(byKind(zero, 'whale-transfer').available, false);
  assert.equal(firstViableStrategy(zero).kind, 'treasurycap-mint');
});

test('orphan whaleBalance/treasuryCapOwner are named, not silently dropped', () => {
  const plan = planDeal({ coinType: USDC, amount: 1n, whaleBalance: 5n, treasuryCapOwner: WHALE });
  assert.match(byKind(plan, 'whale-transfer').reason, /whaleBalance 5 .* ignored/);
  assert.match(byKind(plan, 'treasurycap-mint').reason, /treasuryCapOwner .* ignored/);
  assert.equal(byKind(plan, 'explicit-failure').available, true);
});

test('executor requires name exact-type verification and supply overflow', () => {
  const plan = planDeal({ coinType: USDC, amount: 3n, whale: WHALE, treasuryCapId: CAP });
  assert.ok(byKind(plan, 'whale-transfer').requires
    .some((r) => r.includes(`exactly Coin<${USDC_PADDED}>`)));
  const mintReq = byKind(plan, 'treasurycap-mint').requires;
  assert.ok(mintReq.some((r) => r.includes(`exactly TreasuryCap<${USDC_PADDED}>`)));
  assert.ok(mintReq.some((r) => /supply \+ 3 .* overflow u64/.test(r)));
});

test('firstViableStrategy follows chain order, not array order', () => {
  const plan = planDeal({ coinType: USDC, amount: 1n, whale: WHALE, treasuryCapId: CAP });
  assert.equal(firstViableStrategy([...plan].reverse()).kind, 'whale-transfer');
  assert.equal(firstViableStrategy([null, { kind: 'treasurycap-mint', available: 'yes' }]), null);
  assert.throws(() => firstViableStrategy(null),
    (e) => e instanceof DealError && e.code === 'invalid-strategy');
  assert.throws(() => noViableStrategyError('nope'),
    (e) => e instanceof DealError && e.code === 'invalid-strategy');
});

test('recordStrategy refuses forged/corrupt strategies, log untouched', () => {
  const taint = [];
  const forged = [
    { kind: 'whale-transfer', available: true },
    { kind: 'whale-transfer', available: true, coinType: USDC, amount: 0n, whale: WHALE },
    { kind: 'whale-transfer', available: true, coinType: USDC, amount: 1n },
    { kind: 'treasurycap-mint', available: true, coinType: '0x2::sui::SUI', amount: 1n, treasuryCapId: CAP },
    { kind: 'treasurycap-mint', available: true, coinType: USDC, amount: 1n, treasuryCapId: '0x0' },
    { kind: 'treasurycap-mint', available: true, coinType: `0x2::coin::Coin<${USDC}>`, amount: 1n, treasuryCapId: CAP },
  ];
  for (const s of forged) {
    assert.throws(() => recordStrategy(taint, s), (e) => e instanceof DealError);
  }
  assert.equal(taint.length, 0);
});

test('recordStrategy validates digest, timestamp, recipient, frozen log', () => {
  const plan = planDeal({ coinType: USDC, amount: 1n, whale: WHALE, recipient: RECIPIENT });
  const whale = byKind(plan, 'whale-transfer');
  for (const opts of [
    { digest: '' },
    { digest: 'bad digest\nrandomness: x' },
    { digest: 42 },
    { at: 'not-a-date' },
    { recipient: '0xdddd' },
    { recipient: WHALE },
  ]) {
    const taint = [];
    assert.throws(() => recordStrategy(taint, whale, opts),
      (e) => e instanceof DealError, JSON.stringify(opts));
    assert.equal(taint.length, 0);
  }
  assert.throws(() => recordStrategy(Object.freeze([]), whale),
    (e) => e instanceof DealError && e.code === 'invalid-taint');
  assert.throws(() => recordStrategy([], whale, null),
    (e) => e instanceof DealError && e.code === 'invalid-strategy');
  // Hand-built but well-formed strategy records canonicalized taint.
  const taint = [];
  const entry = recordStrategy(taint, {
    kind: 'whale-transfer', available: true, coinType: USDC, amount: 2, whale: WHALE,
  }, { recipient: RECIPIENT });
  assert.match(entry.detail, new RegExp(`^deal 2 ${USDC_PADDED} via whale-transfer from ${WHALE_PADDED}`));
});
