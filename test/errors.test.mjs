// Error-classification tests (engineer #20) — offline, imports dist/.
// Every case uses the real message shapes thrown by engine/sdk/cli/runner.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  classifyError,
  decodeMoveAbort,
  formatClassifiedError,
  CATEGORY_EXIT_CODE,
} from '../dist/cli/errors.js';

const ADDR = '0x' + 'ab'.repeat(32);
const OBJ = '0x' + 'cd'.repeat(32);

function named(name, message, extra = {}) {
  const e = new Error(message);
  e.name = name;
  return Object.assign(e, extra);
}

test('exit codes: test 1, usage 2, infra 3, seed/abort 4', () => {
  assert.deepEqual(CATEGORY_EXIT_CODE, { test: 1, usage: 2, infra: 3, seed: 4, abort: 4 });
});

// ---------------------------------------------------------- missing binary

test('missing engine binary -> infra/3 with engine pull fix', () => {
  const c = classifyError(
    new Error(
      'SuiForge: sui-fork engine binary not found. Run `suiforge engine pull` ' +
        'or set SUIFORGE_ENGINE to the path of a sui-fork binary (pinned upstream: mysten/sui-tools:mainnet-v1.85.3).',
    ),
  );
  assert.equal(c.category, 'infra');
  assert.equal(c.exitCode, 3);
  assert.match(c.fix, /^suiforge engine pull$/m);
  assert.match(c.fix, /SUIFORGE_ENGINE=/);
});

test('ENOENT spawn of sui-fork -> infra/3 engine pull; bare ENOENT does not', () => {
  const spawnErr = named('Error', 'spawn sui-fork ENOENT', { code: 'ENOENT' });
  assert.equal(classifyError(spawnErr).category, 'infra');
  assert.match(classifyError(spawnErr).fix, /engine pull/);
  const other = named('Error', 'ENOENT: no such file, open /tmp/x.json', { code: 'ENOENT' });
  assert.doesNotMatch(classifyError(other).fix, /engine pull/);
});

test('non-executable binary (EACCES) -> infra/3 with chmod + re-pull', () => {
  const c = classifyError(
    named('Error', 'spawn /home/u/.suiforge/bin/sui-fork EACCES', { code: 'EACCES' }),
  );
  assert.equal(c.category, 'infra');
  assert.match(c.fix, /chmod \+x \/home\/u\/\.suiforge\/bin\/sui-fork/);
  assert.match(c.fix, /suiforge engine pull/);
});

// ------------------------------------------------------------- port busy

test('EADDRINUSE -> infra/3, fix names the port and offers port+1 snippet', () => {
  const c = classifyError(
    named('Error', 'listen EADDRINUSE: address already in use 127.0.0.1:9000', {
      code: 'EADDRINUSE',
    }),
  );
  assert.equal(c.category, 'infra');
  assert.equal(c.exitCode, 3);
  assert.match(c.fix, /lsof -nP -iTCP:9000/);
  assert.match(c.fix, /^port = 9001$/m);
  assert.match(c.fix, /suiforge stop/);
});

test('port-busy text without errno still classifies, port extracted', () => {
  const c = classifyError(new Error('9000 is in use by another process — change port in suiforge.toml'));
  assert.equal(c.category, 'infra');
  assert.match(c.fix, /^port = 9001$/m);
});

// -------------------------------------------------------- mainnet refusal

test('MainnetRefusalError -> infra/3, loopback fix, never seed/abort', () => {
  const c = classifyError(
    named(
      'MainnetRefusalError',
      'SuiForge refuses non-loopback RPC endpoint "https://fullnode.mainnet.sui.io:443": ' +
        'only 127.0.0.1, localhost or ::1 are allowed. A fork keeps mainnet chain identity…',
    ),
  );
  assert.equal(c.category, 'infra');
  assert.equal(c.exitCode, 3);
  assert.match(c.fix, /createFork\(\{ rpcUrl: 'http:\/\/127\.0\.0\.1:9000' \}\)/);
  assert.match(c.fix, /suiforge start/);
});

// ------------------------------------------------------------------- seed

test('unseeded actor with no gas coins -> seed/4 with seed_addresses snippet', () => {
  const c = classifyError(
    new Error(
      `SuiForge: actor ${ADDR} has no SUI coin objects to pay gas with. ` +
        'Enumeration/balances are seed-bounded on the fork (seed the address or its coins at fork start)…',
    ),
  );
  assert.equal(c.category, 'seed');
  assert.equal(c.exitCode, 4);
  assert.ok(c.fix.includes(`seed_addresses = ["${ADDR}"]`), c.fix);
  assert.match(c.fix, /mv \.suiforge\/data \.suiforge\/data\.bak && suiforge start/);
});

test('object not found on fork -> seed/4 with seed_objects snippet', () => {
  const c = classifyError(new Error(`expectObject: object ${OBJ} not found on fork`));
  assert.equal(c.category, 'seed');
  assert.ok(c.fix.includes(`seed_objects = ["${OBJ}"]`), c.fix);
});

test('ephemeral/deal without whale -> seed/4 with whale snippet', () => {
  const c = classifyError(
    new Error(
      'SuiForge: ephemeral() needs a whale to fund the fresh address. ' +
        'Pass { whale } to createFork (a seeded, funded address)…',
    ),
  );
  assert.equal(c.category, 'seed');
  assert.match(c.fix, /^whale = /m);
  assert.match(c.fix, /^seed_addresses = /m);
});

test('deal source too poor in coin objects -> seed/4', () => {
  const c = classifyError(
    new Error(
      `SuiForge: deal() source ${ADDR} holds 0 MIST in SUI coin objects, cannot deal 1000000000 MIST plus gas.`,
    ),
  );
  assert.equal(c.category, 'seed');
  assert.equal(c.exitCode, 4);
});

test('seed manifest mismatch -> seed/4, fresh-data-dir fix', () => {
  const c = classifyError(
    new Error(
      'sui-fork: seed_manifest.json already exists; to fork the same checkpoint with different seeds, use a different --data-dir',
    ),
  );
  assert.equal(c.category, 'seed');
  assert.match(c.fix, /mv \.suiforge\/data \.suiforge\/data\.bak/);
});

test('invalid seed address FORMAT is usage/2, not seed/4', () => {
  const c = classifyError(
    new Error('SuiForge: invalid seed address "not-hex" (expected 0x-prefixed hex, <= 32 bytes)'),
  );
  assert.equal(c.category, 'usage');
  assert.equal(c.exitCode, 2);
});

// ------------------------------------------------------------------ abort

test('TransactionAbortError fields decode: code, digest, expectAbort fix', () => {
  const err = named(
    'TransactionAbortError',
    `SuiForge: transaction aborted on fork (digest AbcDigest111) abort code 7: Move abort in ${OBJ}::pool::withdraw, abort code: 7`,
    { abortCode: 7n, digest: 'AbcDigest111' },
  );
  const c = classifyError(err);
  assert.equal(c.category, 'abort');
  assert.equal(c.exitCode, 4);
  assert.equal(c.abort.code, '7');
  assert.equal(c.abort.module, `${OBJ}::pool`);
  assert.equal(c.abort.function, 'withdraw');
  assert.equal(c.abort.digest, 'AbcDigest111');
  assert.match(c.message, /Move abort code 7/);
  assert.match(c.fix, /grep -rnE "const E\[A-Za-z0-9_\]\*: u64 = 7;"/);
  assert.match(c.fix, /await t\.expectAbort\(actor\.execute\(tx\), 7\);/);
  assert.match(c.fix, /module-local/);
});

test('raw MoveAbort(MoveLocation …) text decodes module/function/instruction/command', () => {
  const text =
    `MoveAbort(MoveLocation { module: ModuleId { address: ${OBJ}, ` +
    'name: Identifier("vault") }, function: 3, instruction: 12, ' +
    'function_name: Some("redeem") }, 42) in command 1';
  const a = decodeMoveAbort(new Error(text));
  assert.equal(a.code, '42');
  assert.equal(a.module, `${OBJ}::vault`);
  assert.equal(a.function, 'redeem');
  assert.equal(a.instruction, 12);
  assert.equal(a.command, 1);
  const c = classifyError(new Error(text));
  assert.equal(c.category, 'abort');
  assert.match(c.message, /PTB command 1, instruction 12/);
});

test('abort nested in result.effects errorDetails decodes; u64 code stays exact', () => {
  const err = named('Error', 'SuiForge: transaction aborted on fork', {
    result: {
      digest: 'BigDigest',
      effects: {
        status: {
          success: false,
          error: {
            description: 'Move abort',
            errorDetails: { abort: { abortCode: '18446744073709551615' } },
          },
        },
      },
    },
  });
  const c = classifyError(err);
  assert.equal(c.category, 'abort');
  assert.equal(c.abort.code, '18446744073709551615');
});

test('named error constant is surfaced in the decode', () => {
  const c = classifyError(
    new Error(`Move abort in ${OBJ}::pool::withdraw, abort code: 5 (EInsufficientBalance)`),
  );
  assert.equal(c.abort.errorName, 'EInsufficientBalance');
  assert.match(c.message, /\(EInsufficientBalance\)/);
});

test('expectAbort assertion failure is test/1, NOT abort/4', () => {
  const succeeded = classifyError(
    new Error('SuiForge expectAbort: expected abort 7 but transaction succeeded (digest X)'),
  );
  assert.equal(succeeded.category, 'test');
  assert.equal(succeeded.exitCode, 1);
  const wrongCode = classifyError(
    new Error('SuiForge expectAbort: expected abort 7, got abort code 9: Move abort'),
  );
  assert.equal(wrongCode.category, 'test');
  assert.equal(wrongCode.exitCode, 1);
});

// ------------------------------------------------------------- usage/test

test('ConfigError -> usage/2 with flat suiforge.toml snippet', () => {
  const c = classifyError(
    named('ConfigError', 'suiforge.toml:3: unknown key "seed_address" (known: network, checkpoint, port, seed_addresses, seed_objects, whale)'),
  );
  assert.equal(c.category, 'usage');
  assert.equal(c.exitCode, 2);
  assert.match(c.fix, /^seed_addresses = /m);
  assert.match(c.fix, /suiforge init --force/);
});

test('CLI parse errors and missing paths -> usage/2', () => {
  assert.equal(classifyError(new Error('suiforge warp: unknown option --fast')).category, 'usage');
  assert.equal(classifyError(new Error('suiforge init: --port needs a value')).exitCode, 2);
  const missing = classifyError(new Error('suiforge test: no such directory: tests'));
  assert.equal(missing.category, 'usage');
  assert.match(missing.fix, /suiforge test tests\//);
  assert.equal(
    classifyError(new Error('SuiForge: invalid port "99999" (expected integer 1-65535)')).category,
    'usage',
  );
});

test('assertion failures -> test/1 (incl. expectBalance unseeded hint)', () => {
  assert.equal(classifyError(named('AssertionError', 'expected 5 to equal 6')).exitCode, 1);
  const bal = classifyError(
    new Error(
      'SuiForge expectBalance: expected 100, got 0 (balance reads are seed-bounded on the fork: an unseeded address reads empty, not zero)',
    ),
  );
  assert.equal(bal.category, 'test');
  assert.equal(bal.exitCode, 1);
  assert.match(bal.fix, /unseeded/);
});

test('Move build failure -> test/1 with compiler-only repro', () => {
  const c = classifyError(new Error('sui move build failed: compilation error in sources/vault.move'));
  assert.equal(c.category, 'test');
  assert.match(c.fix, /sui move build --build-env mainnet/);
});

// ------------------------------------------------------------------ infra

test('fork not running / ECONNREFUSED -> infra/3 with start fix', () => {
  const c = classifyError(new Error('fork is not running — run `suiforge start` before `suiforge warp`'));
  assert.equal(c.category, 'infra');
  assert.match(c.fix, /^suiforge start$/m);
  const refused = classifyError(
    named('Error', 'connect ECONNREFUSED 127.0.0.1:9000', { code: 'ECONNREFUSED' }),
  );
  assert.equal(refused.category, 'infra');
  assert.match(refused.fix, /suiforge doctor/);
});

test('engine died during start -> infra/3, log path in fix, message capped', () => {
  const long = 'SuiForge: sui-fork exited during start (code 1, signal null). Engine log tail:\n' + 'x'.repeat(5000);
  const c = classifyError(new Error(long));
  assert.equal(c.category, 'infra');
  assert.match(c.fix, /tail -n 100 \.suiforge\/engine\.log/);
  assert.ok(c.message.length < 2100, `message capped, got ${c.message.length}`);
  assert.match(c.message, /\[truncated\]$/);
});

test('already running at a different pin -> infra/3 stop/start fix', () => {
  const c = classifyError(
    new Error(
      'SuiForge: a fork is already running at http://127.0.0.1:9000 pinned at checkpoint 100, not 200. Stop it first (`suiforge stop`) or choose another port.',
    ),
  );
  assert.equal(c.category, 'infra');
  assert.match(c.fix, /suiforge stop && suiforge start/);
});

// ------------------------------------------------------- chains & fallback

test('cause chain is searched: wrapped abort still decodes', () => {
  const inner = new Error(`Move abort in ${OBJ}::pool::withdraw, abort code: 3`);
  const outer = new Error('test "drain" failed', { cause: inner });
  const c = classifyError(outer);
  assert.equal(c.category, 'abort');
  assert.equal(c.abort.code, '3');
});

test('pre-classified CliError exitCode is trusted when nothing else matches', () => {
  const c = classifyError(named('CliError', 'something specific went wrong', { exitCode: 2 }));
  assert.equal(c.category, 'usage');
  assert.equal(c.exitCode, 2);
});

test('unknown error: infra/3 by default, test/1 duringTest, non-Error values ok', () => {
  assert.equal(classifyError(new Error('wat')).category, 'infra');
  const inTest = classifyError(new Error('wat'), { duringTest: true });
  assert.equal(inTest.category, 'test');
  assert.equal(inTest.exitCode, 1);
  assert.equal(classifyError('plain string failure').message, 'plain string failure');
  assert.equal(classifyError(undefined).category, 'infra');
  assert.equal(classifyError(null, { duringTest: true }).category, 'test');
});

test('every classified error carries a non-empty paste-ready fix', () => {
  const samples = [
    new Error('x'),
    named('MainnetRefusalError', 'SuiForge refuses non-loopback RPC endpoint "https://x"'),
    new Error('sui-fork engine binary not found'),
    new Error(`actor ${ADDR} has no SUI coin objects`),
    new Error('MoveAbort code 1'),
    named('ConfigError', 'suiforge.toml:1: bad'),
    named('AssertionError', 'nope'),
  ];
  for (const s of samples) {
    const c = classifyError(s);
    assert.ok(c.fix.trim().length > 0, c.category);
    assert.ok(c.message.length > 0);
  }
});

test('formatClassifiedError renders category, exit code, indented fix', () => {
  const out = formatClassifiedError(classifyError(new Error('sui-fork engine binary not found')));
  assert.match(out, /^error \[infra, exit 3\]: sui-fork engine binary not found/);
  assert.match(out, /\nfix:\n {2}# Download/);
  assert.match(out, /\n {2}suiforge engine pull/);
});

test('decodeMoveAbort returns null for non-abort errors', () => {
  assert.equal(decodeMoveAbort(new Error('connection refused')), null);
  assert.equal(decodeMoveAbort(new Error('suiforge.toml:2: duplicate key "port"')), null);
});

// ------------------------------------------------- audit fixes (engineer 7)

test('wrapped typed errors classify by inner name, not wrapper Error', () => {
  const wrap = (inner) => new Error('outer context', { cause: inner });
  assert.equal(classifyError(wrap(named('AssertionError', 'expected 5'))).category, 'test');
  assert.equal(classifyError(wrap(named('ConfigError', 'bad key'))).category, 'usage');
  assert.equal(classifyError(wrap(named('MainnetRefusalError', 'nope'))).exitCode, 3);
  assert.match(classifyError(wrap(named('MainnetRefusalError', 'nope'))).fix, /loopback/);
});

test('classifyError/decodeMoveAbort never throw on hostile getters', () => {
  const evilMsg = {};
  Object.defineProperty(evilMsg, 'message', { get() { throw new Error('boom'); } });
  assert.doesNotThrow(() => classifyError(evilMsg));
  const evilCause = new Error('x');
  Object.defineProperty(evilCause, 'cause', { get() { throw new Error('boom'); } });
  assert.doesNotThrow(() => classifyError(evilCause));
  const evilEffects = new Error('Move abort code 1');
  evilEffects.result = {};
  Object.defineProperty(evilEffects.result, 'effects', {
    get() { throw new Error('boom'); },
  });
  assert.doesNotThrow(() => classifyError(evilEffects));
  assert.doesNotThrow(() => decodeMoveAbort(evilEffects));
  // Self-causal chain terminates.
  const self = new Error('loop');
  self.cause = self;
  assert.doesNotThrow(() => classifyError(self));
});

test('non-Error and empty throws keep their detail', () => {
  assert.match(classifyError({ code: 42, detail: 'boom' }).message, /boom/);
  assert.equal(classifyError(new Error('')).message, 'Error');
});

test('EACCES away from the engine does not blame the binary', () => {
  const c = classifyError(
    named('Error', 'EACCES: permission denied, open suiforge.toml', { code: 'EACCES' }),
  );
  assert.equal(c.category, 'infra');
  assert.doesNotMatch(c.fix, /chmod \+x .*sui-fork/);
  assert.match(c.fix, /not the engine binary/);
  const enospc = classifyError(
    named('Error', 'ENOSPC: no space left on device, write .suiforge/data/x', { code: 'ENOSPC' }),
  );
  assert.equal(enospc.category, 'infra');
  assert.match(enospc.fix, /df -h/);
});

test('port 65535 busy does not suggest the same port', () => {
  const c = classifyError(
    named('Error', 'listen EADDRINUSE: address already in use 127.0.0.1:65535', {
      code: 'EADDRINUSE',
    }),
  );
  assert.doesNotMatch(c.fix, /^port = 65535$/m);
  assert.match(c.fix, /^port = 9000$/m);
});

test('impact assertions are test/1, incl. expectDrain/Frozen/Bricked', () => {
  assert.equal(
    classifyError(named('ImpactAssertionError', 'SuiForge expectDrain: only 10% drained')).exitCode,
    1,
  );
  assert.equal(classifyError(new Error('SuiForge expectFrozen: probe succeeded')).category, 'test');
  assert.equal(classifyError(new Error('SuiForge expectBricked: call succeeded')).category, 'test');
  assert.equal(classifyError(new Error('assertEqual failed: expected 1, got 2')).category, 'test');
});

test('typed validation/funding errors classify by name and code', () => {
  assert.equal(classifyError(named('InvalidMoveTargetError', 'bad target')).category, 'usage');
  assert.equal(classifyError(named('InvalidSeedError', 'malformed entry')).category, 'usage');
  assert.equal(
    classifyError(named('DealError', 'bad amount', { code: 'invalid-amount' })).category,
    'usage',
  );
  assert.equal(
    classifyError(named('DealError', 'no strategy', { code: 'no-viable-strategy' })).category,
    'seed',
  );
  const unseeded = classifyError(
    named('UnseededAddressError', `refusing read for ${ADDR}`, { code: 'UNSEEDED_ADDRESS' }),
  );
  assert.equal(unseeded.category, 'seed');
  assert.ok(unseeded.fix.includes(`seed_addresses = ["${ADDR}"]`), unseeded.fix);
});

test('pre-classified CliError exit code beats message patterns; exit 4 picks abort vs seed', () => {
  const usage = classifyError(
    named('CliError', 'port 9000 is in use by another process', { exitCode: 2 }),
  );
  assert.equal(usage.category, 'usage');
  assert.equal(usage.exitCode, 2);
  const abort = classifyError(named('CliError', 'publish aborted', { exitCode: 4 }));
  assert.equal(abort.category, 'abort');
  assert.doesNotMatch(abort.fix, /seed_addresses/);
});

test('bare MoveAbort mention is not an abort; errno is not a Move constant', () => {
  assert.equal(decodeMoveAbort(new Error('MoveAbort handling is unsupported')), null);
  const c = classifyError(new Error('Move abort code 5 ENOENT (EInsufficientBalance)'));
  assert.equal(c.abort.errorName, 'EInsufficientBalance');
});

test('network and module-not-found failures get actionable infra fixes', () => {
  const dns = classifyError(
    new Error('fetch failed', {
      cause: named('Error', 'getaddrinfo ENOTFOUND example', { code: 'ENOTFOUND' }),
    }),
  );
  assert.equal(dns.category, 'infra');
  assert.match(dns.fix, /Network failure/);
  const mod = classifyError(
    named('Error', "Cannot find module './dist/sdk/index.js'", { code: 'ERR_MODULE_NOT_FOUND' }),
  );
  assert.equal(mod.category, 'infra');
  assert.match(mod.fix, /npm run build/);
});

test('seed fix warns against duplicate keys', () => {
  const c = classifyError(new Error(`actor ${ADDR} has no SUI coin objects`));
  assert.match(c.fix, /MERGE into its array/);
});
