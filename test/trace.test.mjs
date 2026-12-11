// PTB trace formatting tests — offline, fixture effects only.
// Imports the built dist/ output (npm test builds first).
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  buildTrace,
  commandTraces,
  decodeStatus,
  formatAbortLocation,
  formatTrace,
  formatTraceJson,
  gasBreakdown,
  groupDigits,
  mistToSui,
  summarizeBalances,
} from '../dist/cli/trace.js';

const SENDER = '0x' + 'aa'.repeat(32);
const VICTIM = '0x' + 'bb'.repeat(32);
const PKG = '0x' + 'cc'.repeat(32);
const OBJ = '0x' + 'dd'.repeat(32);
const GAS_OBJ = '0x' + 'ee'.repeat(32);

// gRPC ExecutedTransaction as returned by Actor.execute() on the fork:
// bigint gas/versions/epoch, numeric enums, string balance amounts.
const grpcSuccess = {
  digest: '7xKqExampleDigest1111111111111111111111111',
  checkpoint: 354795672n,
  effects: {
    status: { success: true },
    epoch: 812n,
    gasUsed: {
      computationCost: 1000000n,
      storageCost: 500000n,
      storageRebate: 200000n,
      nonRefundableStorageFee: 1000n,
    },
    eventsDigest: 'EvDigest111',
    changedObjects: [
      {
        objectId: OBJ,
        inputState: 1, // DOES_NOT_EXIST
        outputState: 2, // OBJECT_WRITE
        idOperation: 2, // CREATED
        outputVersion: 354795673n,
        outputOwner: { kind: 1, address: SENDER },
        objectType: `${PKG}::vault::Position`,
      },
      {
        objectId: GAS_OBJ,
        inputState: 2,
        inputVersion: 10n,
        outputState: 2,
        outputVersion: 11n,
        idOperation: 1, // NONE
        outputOwner: { kind: 1, address: SENDER },
        objectType: '0x2::coin::Coin<0x2::sui::SUI>',
      },
      {
        objectId: PKG,
        inputState: 1,
        outputState: 3, // PACKAGE_WRITE
        idOperation: 2,
        outputVersion: 1n,
        outputOwner: { kind: 4 }, // IMMUTABLE
      },
    ],
  },
  balanceChanges: [
    { address: SENDER, coinType: '0x2::sui::SUI', amount: '-1300000' },
    { address: VICTIM, coinType: `${PKG}::vault::VAULT`, amount: '123456789012345678901234567890' },
  ],
  events: {
    events: [
      {
        packageId: PKG,
        module: 'vault',
        sender: SENDER,
        eventType: `${PKG}::vault::Withdrawn`,
        json: {
          fields: {
            amount: { kind: { oneofKind: 'stringValue', stringValue: '1000' } },
            who: { kind: { oneofKind: 'stringValue', stringValue: SENDER } },
          },
        },
      },
    ],
  },
};

test('gRPC success: digest, status, gas breakdown, balances, events, objects', () => {
  const out = formatTrace(grpcSuccess);
  assert.match(out, /digest:\s+7xKqExampleDigest1111111111111111111111111/);
  assert.match(out, /status:\s+SUCCESS/);
  assert.match(out, /checkpoint 354795672/);
  assert.match(out, /epoch 812/);
  // gas: net = 1,000,000 + 500,000 - 200,000 = 1,300,000 MIST = 0.0013 SUI
  assert.match(out, /computation\s+1,000,000/);
  assert.match(out, /storage rebate\s+-200,000/);
  assert.match(out, /non-refundable fee\s+1,000\s+\(included in storage\)/);
  assert.match(out, /net paid\s+1,300,000\s+\(0\.0013 SUI\)/);
  // balances: signed, grouped, SUI conversion only for SUI
  assert.match(out, /Balance changes \(2\):/);
  assert.match(out, /-1,300,000\s+\(-0\.0013 SUI\)/);
  assert.match(out, /\+123,456,789,012,345,678,901,234,567,890/); // >2^53 exact
  // events: type shortened, proto Value payload unwrapped
  assert.match(out, /Events \(1\):/);
  assert.match(out, /::vault::Withdrawn/);
  assert.match(out, /\{"amount":"1000"/);
  // changed objects: created / mutated with version transition / package
  assert.match(out, /Changed objects \(3\):/);
  assert.match(out, /created\s+0xdddddd…dddddd\s+v354795673/);
  assert.match(out, /mutated\s+0xeeeeee…eeeeee\s+v10 -> v11/);
  assert.match(out, /package\s+0xcccccc…cccccc\s+v1\s+owner immutable/);
  assert.match(out, /::vault::Position/);
});

test('fullIds shows unshortened addresses and types', () => {
  const out = formatTrace(grpcSuccess, { fullIds: true });
  assert.ok(out.includes(SENDER));
  assert.ok(out.includes(`${PKG}::vault::Position`));
  assert.ok(!out.includes('…'));
});

test('gRPC MoveAbort: code, location, command, clever error decoded', () => {
  const aborted = {
    digest: 'AbortDigest222',
    effects: {
      status: {
        success: false,
        error: {
          description: 'MoveAbort in vault::withdraw',
          command: 2n,
          kind: 13, // MOVE_ABORT
          errorDetails: {
            oneofKind: 'abort',
            abort: {
              abortCode: 7n,
              location: {
                package: PKG,
                module: 'vault',
                function: 3,
                instruction: 10,
                functionName: 'withdraw',
              },
              cleverError: {
                errorCode: 7n,
                lineNumber: 42n,
                constantName: 'EInsufficientBalance',
                value: { oneofKind: 'rendered', rendered: 'balance too low' },
              },
            },
          },
        },
      },
      gasUsed: { computationCost: '750000', storageCost: '0', storageRebate: '0' },
      changedObjects: [],
    },
    balanceChanges: [{ address: SENDER, coinType: '0x2::sui::SUI', amount: '-750000' }],
    events: { events: [] },
  };
  const status = decodeStatus(aborted);
  assert.equal(status.success, false);
  assert.equal(status.abortCode, 7n);
  assert.equal(status.kind, 'MOVE_ABORT');
  assert.equal(status.command, 2n);

  const out = formatTrace(aborted);
  assert.match(out, /FAILURE — MoveAbort code 7 in 0xcccccc…cccccc::vault::withdraw \(command 2\)/);
  assert.match(out, /instruction 10/);
  assert.match(out, /clever error: error_code 7, constant EInsufficientBalance, line 42, balance too low/);
  assert.match(out, /error:\s+MoveAbort in vault::withdraw/);
  assert.match(out, /net paid\s+750,000/);
  assert.match(out, /Events: none/);
  assert.match(out, /Changed objects: none/);
});

test('non-abort failure kind decodes from numeric enum', () => {
  const out = formatTrace({
    effects: {
      status: {
        success: false,
        error: { kind: 8, description: 'coin balance too low', command: 0n, errorDetails: { oneofKind: undefined } },
      },
    },
  });
  assert.match(out, /FAILURE — INSUFFICIENT_COIN_BALANCE \(command 0\)/);
  assert.match(out, /error:\s+coin balance too low/);
});

test('JSON-RPC shape: string status, MoveAbort string, buckets, parsedJson', () => {
  const rpc = {
    digest: 'RpcDigest333',
    checkpoint: '12345',
    effects: {
      status: {
        status: 'failure',
        error:
          `MoveAbort(MoveLocation { module: ModuleId { address: ${PKG}, ` +
          'name: Identifier("vault") }, function: 3, instruction: 10, ' +
          'function_name: Some("withdraw") }, 7) in command 2',
      },
      gasUsed: {
        computationCost: '1000000',
        storageCost: '500000',
        storageRebate: '200000',
        nonRefundableStorageFee: '1000',
      },
      mutated: [
        { owner: { AddressOwner: SENDER }, reference: { objectId: GAS_OBJ, version: '11', digest: 'x' } },
      ],
      deleted: [
        { owner: { AddressOwner: SENDER }, reference: { objectId: OBJ, version: '9', digest: 'y' } },
      ],
    },
    balanceChanges: [
      { owner: { AddressOwner: SENDER }, coinType: '0x2::sui::SUI', amount: '-1300000' },
    ],
    events: [
      {
        type: `${PKG}::vault::Withdrawn`,
        packageId: PKG,
        transactionModule: 'vault',
        sender: SENDER,
        parsedJson: { amount: '1000' },
      },
    ],
  };
  const out = formatTrace(rpc);
  assert.match(out, /FAILURE — MoveAbort code 7 in 0xcccccc…cccccc::vault::withdraw \(command 2\)/);
  assert.ok(!out.includes('error:')); // headline already decoded it fully
  assert.match(out, /checkpoint 12345/);
  assert.match(out, /net paid\s+1,300,000/);
  assert.match(out, /mutated\s+0xeeeeee…eeeeee\s+v11\s+owner 0xaaaaaa…aaaaaa/);
  assert.match(out, /deleted\s+0xdddddd…dddddd\s+v9/);
  assert.match(out, /\{"amount":"1000"\}/);
});

test('wrapped results unwrap: {transaction}, {response}, abort-error {result}', () => {
  for (const wrapped of [
    { transaction: grpcSuccess },
    { response: { transaction: grpcSuccess } },
    { result: grpcSuccess, message: 'aborted' },
  ]) {
    assert.match(formatTrace(wrapped), /status:\s+SUCCESS/);
  }
});

test('objectChanges shape with string enums and shared owner', () => {
  const out = formatTrace({
    digest: 'ObjChanges444',
    effects: { status: { status: 'success' }, gasUsed: { computationCost: '1', storageCost: '2', storageRebate: '0' } },
    objectChanges: [
      {
        type: 'created',
        objectId: OBJ,
        objectType: `${PKG}::vault::Pool`,
        version: '5',
        owner: { Shared: { initial_shared_version: '3' } },
      },
    ],
  });
  assert.match(out, /created\s+0xdddddd…dddddd\s+v5\s+owner shared \(initial v3\)/);
  assert.match(out, /::vault::Pool/);
});

test('missing sections say "not reported"; eventsDigest noted, not faked', () => {
  const out = formatTrace({
    digest: 'Sparse555',
    effects: { status: { success: true }, eventsDigest: 'EvDigest999' },
  });
  assert.match(out, /Gas: not reported/);
  assert.match(out, /Balance changes: not reported/);
  assert.match(out, /Events: not reported \(effects carry eventsDigest EvDigest999/);
  assert.match(out, /Changed objects: not reported/);
});

test('garbage input never throws', () => {
  for (const junk of [null, undefined, 42, 'nope', [], {}, { effects: 'x' }, { effects: { status: 7 } }]) {
    const out = formatTrace(junk);
    assert.match(out, /SuiForge trace/);
    assert.match(out, /digest:\s+\(not reported\)/);
  }
  assert.equal(decodeStatus(null).success, null);
  assert.equal(gasBreakdown(null), null);
});

test('bigint payloads in events do not crash stringify', () => {
  const out = formatTrace({
    effects: { status: { success: true } },
    events: [{ type: '0x2::x::Y', sender: SENDER, parsedJson: { big: 9007199254740993n } }],
  });
  assert.match(out, /9007199254740993/);
});

test('maxRows truncates with a count line', () => {
  const many = {
    effects: { status: { success: true } },
    balanceChanges: Array.from({ length: 5 }, (_, i) => ({
      address: SENDER,
      coinType: '0x2::sui::SUI',
      amount: String(i + 1),
    })),
  };
  const out = formatTrace(many, { maxRows: 2 });
  assert.match(out, /Balance changes \(5\):/);
  assert.match(out, /… and 3 more/);
});

test('gasBreakdown + formatting helpers are exact', () => {
  assert.deepEqual(gasBreakdown(grpcSuccess), {
    computationCost: 1000000n,
    storageCost: 500000n,
    storageRebate: 200000n,
    nonRefundableStorageFee: 1000n,
    net: 1300000n,
  });
  assert.equal(groupDigits(-12345678901234567890n), '-12,345,678,901,234,567,890');
  assert.equal(groupDigits(0n), '0');
  assert.equal(mistToSui(1_500_000_000n), '1.5');
  assert.equal(mistToSui(-1n), '-0.000000001');
  assert.equal(mistToSui(0n), '0');
});

// --- Engineer 22: per-command effects, abort location, JSON mode -----------

// PTB: [0] split gas, [1] vault::deposit, [2] vault::withdraw (aborts), [3] transfer
const ptbCommands = [
  { $kind: 'SplitCoins', SplitCoins: { coin: { $kind: 'GasCoin' }, amounts: [{ $kind: 'Input', Input: 0 }] } },
  {
    $kind: 'MoveCall',
    MoveCall: {
      package: PKG, module: 'vault', function: 'deposit',
      typeArguments: ['0x2::sui::SUI'],
      arguments: [{ $kind: 'NestedResult', NestedResult: [0, 0] }, { $kind: 'Input', Input: 1 }],
    },
  },
  {
    MoveCall: {
      package: PKG, module: 'vault', function: 'withdraw', typeArguments: [],
      arguments: [{ Result: 1 }, { Input: 2 }],
    },
  },
  { TransferObjects: [[{ Result: 2 }], { Input: 3 }] },
];

const abortedWithCommands = {
  digest: 'AbortCmdDigest',
  effects: {
    status: {
      success: false,
      error: {
        description: 'MoveAbort in vault::withdraw', command: 2n, kind: 13,
        errorDetails: {
          oneofKind: 'abort',
          abort: {
            abortCode: 7n,
            location: { package: PKG, module: 'vault', function: 3, instruction: 10, functionName: 'withdraw' },
            cleverError: { errorCode: 7n, lineNumber: 42n, constantName: 'EInsufficientBalance' },
          },
        },
      },
    },
    gasUsed: { computationCost: '750000', storageCost: '0', storageRebate: '0' },
    changedObjects: [],
  },
  balanceChanges: [
    { address: SENDER, coinType: '0x2::sui::SUI', amount: '-750000' },
    { address: SENDER, coinType: '0x2::sui::SUI', amount: '200000' },
    { address: VICTIM, coinType: '0x2::sui::SUI', amount: '550000' },
  ],
  events: { events: [] },
};

test('per-command: abort marks rolled-back / aborted / not-reached', () => {
  const rows = commandTraces(abortedWithCommands, { commands: ptbCommands });
  assert.equal(rows.length, 4);
  assert.deepEqual(rows.map((r) => r.status),
    ['rolled-back', 'rolled-back', 'aborted', 'not-reached']);
  assert.deepEqual(rows.map((r) => r.kind),
    ['SplitCoins', 'MoveCall', 'MoveCall', 'TransferObjects']);
  assert.equal(rows[1].moveCall.function, 'deposit');
  assert.deepEqual(rows[1].moveCall.typeArguments, ['0x2::sui::SUI']);
  assert.deepEqual(rows[1].arguments, ['NestedResult(0, 0)', 'Input(1)']);
  assert.match(rows[0].label, /SplitCoins GasCoin \[Input\(0\)\]/);
  assert.match(rows[3].label, /TransferObjects \[Result\(2\)\] -> Input\(3\)/);

  const out = formatTrace(abortedWithCommands, { commands: ptbCommands });
  assert.match(out, /Commands \(4\):/);
  assert.match(out, /\[0\] SplitCoins GasCoin \[Input\(0\)\]\s+\(executed, rolled back\)/);
  assert.match(out, /\[2\] MoveCall 0xcccccc…cccccc::vault::withdraw \(Result\(1\), Input\(2\)\)\s+<- ABORTED HERE/);
  assert.match(out, /\[3\] TransferObjects .*\(not reached\)/);
  assert.match(out, /transaction-level; Sui effects carry no per-command attribution/);
  // structured abort line
  assert.match(out, /abort:\s+code 7 {2}at 0xcccccc…cccccc::vault::withdraw \(instruction 10, line 42, constant EInsufficientBalance\) {2}command 2/);
});

test('per-command: success marks all executed; embedded tx data + gRPC shapes', () => {
  const grpcCmds = {
    transaction: {
      kind: {
        programmableTransaction: {
          commands: [
            { command: { oneofKind: 'moveCall', moveCall: {
              package: PKG, module: 'vault', function: 'deposit',
              typeArguments: [], arguments: [{ kind: 1 }, { kind: 2, input: 0 }, { kind: 3, result: 0, subresult: 1 }],
            } } },
            { command: { oneofKind: 'publish', publish: { modules: [new Uint8Array(3)], dependencies: ['0x2'] } } },
          ],
        },
      },
    },
    effects: { status: { success: true } },
  };
  const rows = commandTraces(grpcCmds);
  assert.deepEqual(rows.map((r) => r.status), ['executed', 'executed']);
  assert.deepEqual(rows[0].arguments, ['GasCoin', 'Input(0)', 'NestedResult(0, 1)']);
  assert.match(rows[1].label, /Publish 1 module\(s\) deps \[0x2\]/);
  // JSON-RPC embedded shape
  const rpc = { transaction: { data: { sender: SENDER, transaction: { commands: ptbCommands } } },
    effects: { status: { status: 'success' } } };
  assert.equal(commandTraces(rpc).length, 4);
  assert.match(formatTrace(rpc), new RegExp(`sender ${SENDER.slice(0, 8)}`));
});

test('per-command: not reported is explicit, never invented; showCommands off', () => {
  assert.equal(commandTraces(grpcSuccess), null);
  assert.match(formatTrace(grpcSuccess), /Commands: not reported \(effects carry no PTB command list/);
  assert.match(formatTrace(abortedWithCommands), /Commands: not reported \(abort at command 2;/);
  assert.ok(!formatTrace(abortedWithCommands, { commands: ptbCommands, showCommands: false }).includes('Commands'));
  assert.equal(buildTrace(grpcSuccess).commands, null);
});

test('per-command: explicit commandEffects surfaced verbatim', () => {
  const withFx = { ...grpcSuccess, commandEffects: [{ command: 0, gasUsed: '100', note: 'split' }] };
  const rows = commandTraces(withFx, { commands: ptbCommands.slice(0, 1) });
  assert.deepEqual(rows[0].effects, { command: 0, gasUsed: '100', note: 'split' });
  assert.match(formatTrace(withFx, { commands: ptbCommands.slice(0, 1) }), /effects: \{"command":0/);
});

test('abort location: structured decode + formatter (gRPC and JSON-RPC string)', () => {
  const st = decodeStatus(abortedWithCommands);
  assert.deepEqual(st.location, {
    package: PKG, module: 'vault', functionName: 'withdraw',
    functionIndex: 3n, instruction: 10n, line: 42n, constantName: 'EInsufficientBalance',
  });
  assert.equal(st.locationText,
    '0xcccccc…cccccc::vault::withdraw (instruction 10, line 42, constant EInsufficientBalance)');
  assert.equal(formatAbortLocation(st.location, { fullIds: true }),
    `${PKG}::vault::withdraw (instruction 10, line 42, constant EInsufficientBalance)`);
  assert.equal(formatAbortLocation(null), '');
  assert.equal(formatAbortLocation({ module: 'm', functionIndex: 2n }), 'm::function #2');
  const rpc = decodeStatus({ effects: { status: { status: 'failure', error:
    `MoveAbort(MoveLocation { module: ModuleId { address: ${PKG}, name: Identifier("vault") }, ` +
    'function: 3, instruction: 10, function_name: Some("withdraw") }, 7) in command 2' } } });
  assert.equal(rpc.location.package, PKG);
  assert.equal(rpc.location.instruction, 10n);
  assert.equal(rpc.command, 2n);
});

test('balance summary: net by address/coin, exact, first-seen order', () => {
  const summary = summarizeBalances([
    { address: SENDER, coinType: '0x2::sui::SUI', amount: -750000n },
    { address: SENDER, coinType: '0x2::sui::SUI', amount: 200000n },
    { address: VICTIM, coinType: '0x2::sui::SUI', amount: 550000n },
    { address: SENDER, coinType: '0x2::sui::SUI', amount: null },
  ]);
  assert.deepEqual(summary, [
    { address: SENDER, coinType: '0x2::sui::SUI', net: -550000n, entries: 2 },
    { address: VICTIM, coinType: '0x2::sui::SUI', net: 550000n, entries: 1 },
  ]);
  const out = formatTrace(abortedWithCommands);
  assert.match(out, /net by address\/coin:/);
  assert.match(out, /-550,000\s+\(2 entries\)\s+\(-0\.00055 SUI\)/);
});

test('JSON mode: buildTrace model, bigint-safe, full ids, absent vs empty', () => {
  const report = buildTrace(abortedWithCommands, { commands: ptbCommands });
  assert.equal(report.schemaVersion, 1);
  assert.equal(report.attribution, 'transaction');
  assert.equal(report.status.success, false);
  assert.equal(report.status.abortCode, '7');
  assert.equal(report.status.command, '2');
  assert.equal(report.status.location.package, PKG); // full, not shortened
  assert.equal(report.status.location.line, '42');
  assert.equal(report.commands[2].status, 'aborted');
  assert.equal(report.gas.net, '750000');
  assert.equal(report.gas.netSui, '0.00075');
  assert.deepEqual(report.balanceSummary[0],
    { address: SENDER, coinType: '0x2::sui::SUI', net: '-550000', netSui: '-0.00055', entries: 2 });
  assert.deepEqual(report.events, []); // empty, not null
  assert.deepEqual(report.changedObjects, []);

  const parsed = JSON.parse(formatTrace(abortedWithCommands, { format: 'json', commands: ptbCommands }));
  assert.equal(parsed.digest, 'AbortCmdDigest');
  assert.equal(JSON.parse(formatTraceJson(grpcSuccess)).balanceChanges[1].amount,
    '123456789012345678901234567890'); // >2^53 exact string
  assert.equal(JSON.parse(formatTrace(grpcSuccess, { json: true })).status.success, true);

  const sparse = buildTrace({ digest: 'x', effects: { status: { success: true }, eventsDigest: 'Ev1' } });
  assert.equal(sparse.balanceChanges, null);
  assert.equal(sparse.events, null);
  assert.equal(sparse.eventsDigest, 'Ev1');
  assert.equal(sparse.gas, null);
  assert.equal(buildTrace(null).status.success, null);
  assert.doesNotThrow(() => JSON.parse(formatTraceJson({ effects: { status: 7 } })));
});
