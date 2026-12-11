// publish command tests — offline, fake deps. Imports built dist/
// (npm test builds first; or run `npx tsc` before this file alone).
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import { parsePublishArgs, runPublishCommand } from '../dist/cli/publish-cmd.js';

const ADDR = '0xAbC123';

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-publish-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function capture() {
  const out = [];
  const err = [];
  return {
    out,
    err,
    stdout: (s) => out.push(s),
    stderr: (s) => err.push(s),
  };
}

/** Fake fork + publishPackage recording every call. */
function fakeDeps(calls, result = {}) {
  const actor = { address: '0xabc123', execute: async () => ({}) };
  const fork = {
    rpcUrl: 'http://127.0.0.1:9000',
    as(address) {
      calls.push(['as', address]);
      return actor;
    },
    async close() {
      calls.push(['close']);
    },
  };
  return {
    actor,
    fork,
    deps: {
      createFork: async (opts) => {
        calls.push(['createFork', opts]);
        return fork;
      },
      publishPackage: async (f, a, dir, opts) => {
        calls.push(['publishPackage', f, a, dir, opts]);
        return {
          packageId: '0xpkg',
          upgradeCapId: '0xcap',
          digest: 'DIGEST',
          recordPath: opts.recordPath,
          ...result,
        };
      },
    },
  };
}

// ---------------------------------------------------------------- parsing

test('parsePublishArgs: publish <dir> --as <addr> [--json], both argv shapes', () => {
  assert.deepEqual(parsePublishArgs(['publish', 'pkg', '--as', ADDR, '--json']), {
    dir: 'pkg',
    as: '0xabc123',
    json: true,
    help: false,
  });
  assert.deepEqual(parsePublishArgs(['pkg', `--as=${ADDR}`]), {
    dir: 'pkg',
    as: '0xabc123',
    json: false,
    help: false,
  });
  // Flags before the positional, -- separator.
  assert.equal(parsePublishArgs(['--as', ADDR, '--', 'pkg']).dir, 'pkg');
  assert.equal(parsePublishArgs(['--help']).help, true);
});

test('parsePublishArgs: usage errors carry exitCode 2', () => {
  const bad = [
    [], // no dir
    ['publish'], // no dir
    ['pkg'], // no --as
    ['pkg', '--as'], // --as without value
    ['pkg', '--as', '--json'], // --as value is a flag
    ['pkg', '--as', 'not-an-address'],
    ['pkg', '--as', '0xzz'],
    ['pkg', '--as', ADDR, '--as', ADDR], // duplicate
    ['pkg', 'extra', '--as', ADDR], // extra positional
    ['pkg', '--as', ADDR, '--bogus'], // unknown option
    ['pkg', '--as', ADDR, '-x'],
  ];
  for (const argv of bad) {
    assert.throws(
      () => parsePublishArgs(argv),
      (e) => e.exitCode === 2 && /suiforge publish/.test(e.message),
      JSON.stringify(argv),
    );
  }
});

// ---------------------------------------------------------------- wiring

test('runPublishCommand: attaches via config port, publishes as actor (human)', async (t) => {
  const cwd = tempDir(t);
  writeFileSync(
    join(cwd, 'suiforge.toml'),
    'port = 9123\nseed_addresses = ["0xabc123"]\nwhale = "0xabc123"\n',
  );
  // Running fork's recorded manifest matches config (attach verify).
  mkdirSync(join(cwd, '.suiforge'), { recursive: true });
  writeFileSync(join(cwd, '.suiforge', 'state.json'), JSON.stringify({
    rpcUrl: 'http://127.0.0.1:9123',
    dataDir: join(cwd, '.suiforge', 'data'),
    seedAddresses: ['0xabc123'], seedObjects: [],
  }));
  const calls = [];
  const { deps, fork, actor } = fakeDeps(calls);
  const cap = capture();

  const code = await runPublishCommand(['publish', 'mypkg', '--as', ADDR], {
    cwd,
    stdout: cap.stdout,
    stderr: cap.stderr,
    deps,
  });

  assert.equal(code, 0);
  assert.deepEqual(cap.err, []);
  // Attach only: loopback rpcUrl from config port, no start/checkpoint.
  assert.deepEqual(calls[0], [
    'createFork',
    {
      rpcUrl: 'http://127.0.0.1:9123',
      network: 'mainnet',
      whale: '0xabc123',
    },
  ]);
  assert.deepEqual(calls[1], ['as', '0xabc123']);
  assert.equal(calls[2][0], 'publishPackage');
  assert.equal(calls[2][1], fork);
  assert.equal(calls[2][2], actor);
  assert.equal(calls[2][3], join(cwd, 'mypkg')); // resolved against cwd
  assert.deepEqual(calls[2][4], {
    recordPath: join(cwd, '.suiforge', 'Pub.fork.toml'),
  });
  assert.deepEqual(calls[3], ['close']); // attach close, fork left running

  const text = cap.out.join('\n');
  assert.match(text, /fork-local only — not mainnet/);
  assert.match(text, /packageId:\s+0xpkg/);
  assert.match(text, /upgradeCapId: 0xcap/);
  assert.match(text, /digest:\s+DIGEST/);
  assert.match(text, /publisher:\s+0xabc123/);
});

test('runPublishCommand: --json in argv and via opts.json both emit JSON', async (t) => {
  const cwd = tempDir(t);
  for (const [argv, opts] of [
    [['pkg', '--as', ADDR, '--json'], {}],
    [['pkg', '--as', ADDR], { json: true }], // main strips --json, forwards opts
  ]) {
    const calls = [];
    const { deps } = fakeDeps(calls);
    const cap = capture();
    const code = await runPublishCommand(argv, {
      cwd,
      stdout: cap.stdout,
      stderr: cap.stderr,
      deps,
      ...opts,
    });
    assert.equal(code, 0);
    const parsed = JSON.parse(cap.out.join('\n'));
    assert.equal(parsed.ok, true);
    assert.equal(parsed.packageId, '0xpkg');
    assert.equal(parsed.upgradeCapId, '0xcap');
    assert.equal(parsed.digest, 'DIGEST');
    assert.equal(parsed.publisher, '0xabc123');
    assert.equal(parsed.dir, join(cwd, 'pkg'));
    assert.match(parsed.note, /not a mainnet deployment/);
  }
});

test('runPublishCommand: usage error -> exit 2, deps never called', async (t) => {
  const cwd = tempDir(t);
  const calls = [];
  const { deps } = fakeDeps(calls);
  const cap = capture();
  const code = await runPublishCommand(['pkg'], {
    cwd,
    stdout: cap.stdout,
    stderr: cap.stderr,
    deps,
  });
  assert.equal(code, 2);
  assert.deepEqual(calls, []);
  assert.match(cap.err.join('\n'), /missing --as/);

  const cap2 = capture();
  const code2 = await runPublishCommand(['pkg', '--json'], {
    cwd,
    stdout: cap2.stdout,
    stderr: cap2.stderr,
    deps,
  });
  assert.equal(code2, 2);
  const parsed = JSON.parse(cap2.out.join('\n'));
  assert.equal(parsed.ok, false);
  assert.equal(parsed.error.exitCode, 2);
});

test('runPublishCommand: missing move module -> clear exit-3 error, no attach', async (t) => {
  const cwd = tempDir(t);
  const calls = [];
  const cap = capture();
  const notFound = Object.assign(
    new Error("Cannot find module '/x/dist/move/index.js'"),
    { code: 'ERR_MODULE_NOT_FOUND' },
  );
  const code = await runPublishCommand(['pkg', '--as', ADDR], {
    cwd,
    stdout: cap.stdout,
    stderr: cap.stderr,
    deps: {
      loadMoveModule: async () => {
        throw notFound;
      },
      createFork: async () => {
        calls.push('createFork');
        throw new Error('must not attach');
      },
    },
  });
  assert.equal(code, 3);
  assert.deepEqual(calls, []);
  const text = cap.err.join('\n');
  assert.match(text, /Move publish module is missing/);
  assert.match(text, /dist\/move\/index\.js/);
  assert.match(text, /npm run build/);
  assert.match(text, /Nothing was published/);
});

test('runPublishCommand: move module without publishPackage -> exit 3', async (t) => {
  const cwd = tempDir(t);
  const cap = capture();
  const code = await runPublishCommand(['pkg', '--as', ADDR, '--json'], {
    cwd,
    stdout: cap.stdout,
    stderr: cap.stderr,
    deps: { loadMoveModule: async () => ({}) },
  });
  assert.equal(code, 3);
  const parsed = JSON.parse(cap.out.join('\n'));
  assert.equal(parsed.ok, false);
  assert.match(parsed.error.message, /does not export publishPackage/);
});

test('runPublishCommand: publish failure classifies abort=4, connrefused=3+hint', async (t) => {
  const cwd = tempDir(t);

  const abortErr = Object.assign(new Error('Move abort in 0x2::coin: 1'), {
    name: 'TransactionAbortError',
  });
  let cap = capture();
  let code = await runPublishCommand(['pkg', '--as', ADDR], {
    cwd,
    stdout: cap.stdout,
    stderr: cap.stderr,
    deps: {
      createFork: async () => ({ as: () => ({ address: '0xabc123' }) }),
      publishPackage: async () => {
        throw abortErr;
      },
    },
  });
  assert.equal(code, 4);
  assert.match(cap.err.join('\n'), /Move abort/);

  cap = capture();
  code = await runPublishCommand(['pkg', '--as', ADDR], {
    cwd,
    stdout: cap.stdout,
    stderr: cap.stderr,
    deps: {
      createFork: async () => {
        throw new Error('connect ECONNREFUSED 127.0.0.1:9000');
      },
      publishPackage: async () => ({ packageId: '0xpkg' }),
    },
  });
  assert.equal(code, 3);
  assert.match(cap.err.join('\n'), /suiforge start/);
});

test('runPublishCommand: --help prints usage, exit 0, no deps called', async (t) => {
  const cwd = tempDir(t);
  const cap = capture();
  const code = await runPublishCommand(['publish', '--help'], {
    cwd,
    stdout: cap.stdout,
    stderr: cap.stderr,
    deps: {
      createFork: async () => {
        throw new Error('must not attach');
      },
    },
  });
  assert.equal(code, 0);
  assert.match(cap.out.join('\n'), /usage: suiforge publish <dir> --as/);
});

// ---------------------------------------------------------- Wave 3 (GAP 8/10)

test('GAP 8: publish enforces config semantics before createFork (exit 2)', async (t) => {
  const cwd = tempDir(t);
  writeFileSync(join(cwd, 'suiforge.toml'), 'network = "bogus"\n');
  const calls = [];
  const { deps } = fakeDeps(calls);
  const cap = capture();
  const code = await runPublishCommand(['publish', 'mypkg', '--as', ADDR], {
    cwd,
    stdout: cap.stdout,
    stderr: cap.stderr,
    deps,
  });
  assert.equal(code, 2);
  assert.match(cap.err.join('\n'), /network must be one of/);
  assert.deepEqual(calls, [], 'createFork/publishPackage never called');
});

test('GAP 10: publish output carries compilerVersion', async (t) => {
  const cwd = tempDir(t);
  const calls = [];
  const { deps } = fakeDeps(calls, { built: { suiVersion: '1.85.3-abc123' } });
  const cap = capture();
  const code = await runPublishCommand(['publish', 'mypkg', '--as', ADDR, '--json'], {
    cwd,
    stdout: cap.stdout,
    stderr: cap.stderr,
    deps,
  });
  assert.equal(code, 0);
  assert.equal(JSON.parse(cap.out.join('\n')).compilerVersion, '1.85.3-abc123');
});
