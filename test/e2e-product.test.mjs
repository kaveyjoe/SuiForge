// Product end-to-end test — the whole user journey through bin/suiforge:
//
//   init (pinned checkpoint, free port) -> start -> status --json ->
//   warp 60 -> write smoke fork test -> test -> run record + report
//   (with mainnet-equivalence stamp) -> report -> stop
//
// Guarded: skipped unless SUIFORGE_E2E=1. When enabled, SUIFORGE_ENGINE must
// point at a sui-fork binary (contracts: e2e sets it; shipped code never
// hardcodes a dev engine path), e.g.:
//
//   SUIFORGE_E2E=1 SUIFORGE_ENGINE=~/workspace/suiforge/gate0/sui-fork \
//     node --test test/e2e-product.test.mjs
//
// Set SUIFORGE_E2E_KEEP=1 to keep the temp project dir after a pass
// (it is always kept after a failure, for debugging).
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const productRoot = join(dirname(fileURLToPath(import.meta.url)), '..');
const binPath = join(productRoot, 'bin', 'suiforge');
const CHECKPOINT = 354795672;
const e2eEnabled = process.env.SUIFORGE_E2E === '1';

// A stamp counts wherever the coordinator surfaces it: `suiforge test`
// stdout, the run-record JSON, or the generated report. Accept the
// formatStamp() rendering (emoji + colour), a structured record field
// ({ stamp: { color: 'YELLOW', ... } }), or a labelled header line.
const STAMP_RE =
  /(?:🟢|🟡|🔴)\s*(?:GREEN|YELLOW|RED)\b|"color"\s*:\s*"(?:GREEN|YELLOW|RED)"|\b(?:stamp|mainnet-equivalence)\b[^\n]{0,80}\b(?:GREEN|YELLOW|RED)\b/i;

async function freePort() {
  const server = createServer();
  await new Promise((resolvePromise) => server.listen(0, '127.0.0.1', resolvePromise));
  const { port } = server.address();
  await new Promise((resolvePromise) => server.close(resolvePromise));
  return port;
}

/**
 * Run bin/suiforge in the temp project. Never throws on a non-zero exit —
 * exit codes are part of the contract under test — but kills the child
 * (and fails the step) if it exceeds its timeout.
 */
function runCli(dir, args, { timeoutMs = 120_000 } = {}) {
  // Resolve a relative SUIFORGE_ENGINE against the test runner's cwd, not
  // the temp project, so `SUIFORGE_ENGINE=../gate0/sui-fork` still works.
  const env = { ...process.env };
  if (env.SUIFORGE_ENGINE && !isAbsolute(env.SUIFORGE_ENGINE)) {
    env.SUIFORGE_ENGINE = resolve(env.SUIFORGE_ENGINE);
  }
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, [binPath, ...args], {
      cwd: dir,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(
        new Error(
          `suiforge ${args.join(' ')} timed out after ${timeoutMs}ms\n` +
            `stdout:\n${stdout}\nstderr:\n${stderr}`,
        ),
      );
    }, timeoutMs);
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolvePromise({ code, signal, stdout, stderr });
    });
  });
}

function assertExit(step, result, expected = 0) {
  assert.equal(
    result.code,
    expected,
    `${step}: expected exit ${expected}, got ${result.code}` +
      `${result.signal ? ` (signal ${result.signal})` : ''}\n` +
      `stdout:\n${result.stdout}\nstderr:\n${result.stderr}`,
  );
}

function parseJson(step, result) {
  try {
    return JSON.parse(result.stdout);
  } catch {
    assert.fail(`${step}: stdout is not JSON:\n${result.stdout}\nstderr:\n${result.stderr}`);
  }
}

test(
  'e2e product: init -> start -> status -> warp -> test -> report -> stop',
  {
    skip: e2eEnabled ? false : 'set SUIFORGE_E2E=1 (and SUIFORGE_ENGINE) to run',
    timeout: 600_000,
  },
  async (t) => {
    assert.ok(
      process.env.SUIFORGE_ENGINE,
      'SUIFORGE_E2E=1 requires SUIFORGE_ENGINE pointing at a sui-fork binary',
    );

    const dir = mkdtempSync(join(tmpdir(), 'suiforge-e2e-product-'));
    const port = await freePort();
    t.diagnostic(`temp project: ${dir}`);
    t.diagnostic(`fork port: ${port}, pinned checkpoint: ${CHECKPOINT}`);
    let completed = false;

    try {
      // ---------------------------------------------------------- init
      const init = await runCli(
        dir,
        ['init', '--checkpoint', String(CHECKPOINT), '--port', String(port)],
        { timeoutMs: 60_000 },
      );
      assertExit('init', init);
      const toml = readFileSync(join(dir, 'suiforge.toml'), 'utf8');
      assert.match(toml, new RegExp(`checkpoint\\s*=\\s*${CHECKPOINT}\\b`), toml);
      assert.match(toml, new RegExp(`port\\s*=\\s*${port}\\b`), toml);
      for (const sub of ['data', 'runs', 'bin']) {
        assert.ok(existsSync(join(dir, '.suiforge', sub)), `.suiforge/${sub} created by init`);
      }

      // --------------------------------------------------------- start
      const start = await runCli(dir, ['start'], { timeoutMs: 240_000 });
      assertExit('start', start);
      assert.match(start.stdout, /Fork started\./, start.stdout);
      // Fidelity banner is mandatory on start (contracts §C).
      assert.match(
        start.stdout,
        /Exact state, exact execution — not exact network, time, randomness, or economics\./,
        start.stdout,
      );
      assert.ok(
        existsSync(join(dir, '.suiforge', 'state.json')),
        'state.json written under .suiforge/',
      );

      // -------------------------------------------------- status --json
      const status1 = await runCli(dir, ['status', '--json']);
      assertExit('status --json', status1);
      const parsed1 = parseJson('status --json', status1);
      assert.equal(parsed1.ok, true, status1.stdout);
      assert.equal(parsed1.running, true, status1.stdout);
      const s1 = parsed1.status;
      assert.ok(s1 && typeof s1 === 'object', status1.stdout);
      assert.equal(s1.forkedAtCheckpoint, CHECKPOINT, status1.stdout);
      assert.ok(s1.checkpoint >= CHECKPOINT, `checkpoint ${s1.checkpoint} >= pin`);
      assert.ok(s1.epoch > 0, `epoch ${s1.epoch}`);
      assert.ok(s1.timestampMs > 0, `timestampMs ${s1.timestampMs}`);
      assert.equal(s1.rpcUrl, `http://127.0.0.1:${port}`, status1.stdout);

      // ------------------------------------------------------- warp 60
      const warp = await runCli(dir, ['warp', '60'], { timeoutMs: 120_000 });
      assertExit('warp 60', warp);
      assert.match(warp.stdout, /Warped 60s/, warp.stdout);

      const status2 = await runCli(dir, ['status', '--json']);
      assertExit('status --json after warp', status2);
      const s2 = parseJson('status --json after warp', status2).status;
      assert.equal(s2.forkedAtCheckpoint, CHECKPOINT, status2.stdout);
      assert.ok(
        s2.timestampMs >= s1.timestampMs + 59_000,
        `warp moved clock ${s1.timestampMs} -> ${s2.timestampMs} (expected +~60s)`,
      );
      assert.ok(
        s2.checkpoint > s1.checkpoint,
        `warp sealed checkpoints ${s1.checkpoint} -> ${s2.checkpoint}`,
      );
      // Warp must not advance epoch (DECISION N3).
      assert.equal(s2.epoch, s1.epoch, 'warp does not advance epoch');

      // ------------------------------------------- write smoke fork test
      // Overwrite the placeholder init wrote so exactly one test runs and
      // the 1/1 assertion below is deterministic. Read-only: no cheatcodes
      // in the exploit path, so the stamp reflects the pin, not the test.
      const testsDir = join(dir, 'tests');
      mkdirSync(testsDir, { recursive: true });
      writeFileSync(
        join(testsDir, 'smoke.fork.js'),
        [
          '// SuiForge e2e smoke test — written by test/e2e-product.test.mjs.',
          'export default async (fork, t) => {',
          '  const s = await fork.status();',
          `  t.assert(s.forkedAtCheckpoint === ${CHECKPOINT},`,
          `    'fork pinned at checkpoint ${CHECKPOINT}, got ' + s.forkedAtCheckpoint);`,
          `  t.assert(s.checkpoint >= ${CHECKPOINT}, 'local checkpoint at/past the fork point');`,
          "  t.assert(s.epoch > 0, 'fork reports a mainnet epoch');",
          "  t.assert(s.timestampMs > 0, 'fork reports a clock');",
          '  t.assert(',
          '    /^https?:\\/\\/(127\\.0\\.0\\.1|localhost|\\[::1\\])(:|\\/|$)/.test(s.rpcUrl),',
          "    'fork RPC is loopback-only, got ' + s.rpcUrl,",
          '  );',
          '};',
          '',
        ].join('\n'),
      );

      // ---------------------------------------------------------- test
      const run = await runCli(dir, ['test'], { timeoutMs: 240_000 });
      assertExit('test', run);
      assert.match(run.stdout, /\[PASS\] smoke/, run.stdout);
      assert.match(run.stdout, /1 passed, 0 failed/, run.stdout);

      const recordMatch = run.stdout.match(/^run record:\s+(.+)$/m);
      const reportMatch = run.stdout.match(/^report:\s+(.+)$/m);
      assert.ok(recordMatch, `test output names the run record:\n${run.stdout}`);
      assert.ok(reportMatch, `test output names the report:\n${run.stdout}`);
      const recordPath = isAbsolute(recordMatch[1].trim())
        ? recordMatch[1].trim()
        : join(dir, recordMatch[1].trim());
      const reportPath = isAbsolute(reportMatch[1].trim())
        ? reportMatch[1].trim()
        : join(dir, reportMatch[1].trim());

      // Exactly one run record on disk, and it is the one test printed.
      const runsDir = join(dir, '.suiforge', 'runs');
      const recordFiles = readdirSync(runsDir).filter((f) => f.endsWith('.json'));
      assert.equal(recordFiles.length, 1, `run records in ${runsDir}: ${recordFiles}`);
      // Basename, not full path: the child's cwd may be symlink-resolved
      // (macOS /var -> /private/var) while `dir` here is not.
      assert.equal(basename(recordPath), recordFiles[0]);

      assert.ok(existsSync(recordPath), `run record exists: ${recordPath}`);
      assert.ok(existsSync(reportPath), `report exists: ${reportPath}`);
      assert.ok(statSync(reportPath).size > 0, 'report is non-empty');

      const recordRaw = readFileSync(recordPath, 'utf8');
      const record = JSON.parse(recordRaw);
      assert.equal(record.checkpoint, CHECKPOINT, recordRaw);
      assert.equal(record.network, 'mainnet', recordRaw);
      assert.ok(record.id, 'record has an id');
      assert.ok(record.startedAt, 'record has startedAt');
      assert.match(String(record.command), /suiforge test/, recordRaw);
      assert.equal(record.tests?.length, 1, recordRaw);
      assert.equal(record.tests[0].ok, true, recordRaw);
      assert.match(String(record.tests[0].name), /smoke/, recordRaw);
      if (record.stamp !== undefined) {
        assert.ok(
          ['GREEN', 'YELLOW', 'RED'].includes(record.stamp?.color),
          `record.stamp.color is a stamp colour: ${JSON.stringify(record.stamp)}`,
        );
      }

      const reportMd = readFileSync(reportPath, 'utf8');
      assert.match(reportMd, /SuiForge PoC Report/, reportMd.slice(0, 2000));
      assert.ok(
        reportMd.includes(String(CHECKPOINT)),
        'report names the pinned checkpoint',
      );
      assert.match(
        reportMd,
        /exact state, exact execution — not exact network/i,
        'report carries the fidelity footer',
      );

      // Mainnet-equivalence stamp (contracts §H): must be visible in the
      // test output, the run record, or the report a reviewer reads.
      const stampHaystack = [run.stdout, recordRaw, reportMd].join('\n');
      assert.match(
        stampHaystack,
        STAMP_RE,
        'mainnet-equivalence stamp (GREEN/YELLOW/RED) in test output, run record, or report',
      );

      // -------------------------------------------------------- report
      const report = await runCli(dir, ['report']);
      assertExit('report', report);
      assert.match(report.stdout, /Report written:/, report.stdout);
      assert.ok(existsSync(reportPath), `report still exists after regeneration: ${reportPath}`);
      assert.ok(statSync(reportPath).size > 0, 'regenerated report is non-empty');

      // ---------------------------------------------------------- stop
      const stop = await runCli(dir, ['stop']);
      assertExit('stop', stop);
      assert.match(stop.stdout, /Fork stopped\./, stop.stdout);

      // After stop, status is infra-down: exit 3, machine-readable.
      const status3 = await runCli(dir, ['status', '--json']);
      assertExit('status --json after stop', status3, 3);
      const parsed3 = parseJson('status --json after stop', status3);
      assert.equal(parsed3.running, false, status3.stdout);

      completed = true;
    } finally {
      // Never leak a detached engine, even when a step above failed.
      // `stop` is idempotent, so this is a no-op after a clean stop.
      try {
        await runCli(dir, ['stop'], { timeoutMs: 60_000 });
      } catch {
        /* best effort; pid fallback below */
      }
      const statePath = join(dir, '.suiforge', 'state.json');
      if (existsSync(statePath)) {
        try {
          const { pid } = JSON.parse(readFileSync(statePath, 'utf8'));
          if (Number.isInteger(pid) && pid > 0) process.kill(pid, 'SIGTERM');
        } catch {
          /* engine already gone or state unreadable */
        }
      }
      if (completed && process.env.SUIFORGE_E2E_KEEP !== '1') {
        rmSync(dir, { recursive: true, force: true });
      } else {
        t.diagnostic(`kept temp project for inspection: ${dir}`);
      }
    }
  },
);
