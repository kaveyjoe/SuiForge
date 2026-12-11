#!/usr/bin/env node
/**
 * SuiForge benchmark — engine boot / resume / cheatcode latency + RSS.
 *
 * Measures, against a throwaway temp data dir (never your project .suiforge/):
 *   1. cold boot   — first `Engine.start()` on an empty data dir, pinned checkpoint
 *   2. status      — N x `Engine.status()` latency samples
 *   3. warp        — N x `Engine.warp(seconds)` latency samples
 *   4. advance     — 1 x `Engine.advanceCheckpoint()` latency
 *   5. stop        — `Engine.stop()` latency
 *   6. warm resume — second `Engine.start()` on the SAME data dir (state persisted)
 *   7. RSS         — engine process resident set size, sampled throughout (peak kept)
 *
 * The engine is always stopped and the temp dir removed afterwards
 * (pass --keep to retain it for inspection; the path is printed).
 *
 * Usage:
 *   SUIFORGE_ENGINE=/path/to/sui-fork node scripts/bench.mjs [--json]
 *   node scripts/bench.mjs --checkpoint 354795672 --status-iterations 20 --json
 *
 * Binary resolution is the engine's own trust gate (dist/engine
 * `resolveBinary` — ambient binaries are digest-checked before execution):
 *   $SUIFORGE_ENGINE, ./.suiforge/bin/sui-fork, ~/.suiforge/bin/sui-fork, PATH.
 * Build first if dist/ is missing:  npm run build
 *
 * Exit codes (per the CLI reference): 0 ok, 2 usage, 3 infra (missing dist/binary,
 * engine failed to boot/stop, port already serving a fork).
 */

import { execFile } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { createServer } from 'node:net';
import { arch, cpus, platform, tmpdir, totalmem } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const PRODUCT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ENGINE_DIST = join(PRODUCT_ROOT, 'dist', 'engine', 'index.js');

/** Gate0-proven pin (also the README/example checkpoint). Override with --checkpoint. */
const DEFAULT_CHECKPOINT = 354795672;

const HELP = `SuiForge benchmark (cold boot / warm resume / warp / status / RSS)

Usage:
  SUIFORGE_ENGINE=/path/to/sui-fork node scripts/bench.mjs [options]

Options:
  --json                     Machine-readable JSON on stdout (human text -> stderr)
  --checkpoint <N>           Pinned mainnet checkpoint (default ${DEFAULT_CHECKPOINT},
                             or $SUIFORGE_BENCH_CHECKPOINT)
  --port <P>                 RPC port (default: a free loopback port is picked;
                             or $SUIFORGE_BENCH_PORT). Refuses to adopt a fork
                             already serving on the port.
  --network <name>           Network passed to the engine (default mainnet)
  --status-iterations <N>    status() samples (default 20, 1..1000)
  --warp-iterations <N>      warp() samples (default 5, 1..1000)
  --warp-seconds <S>         Seconds per warp (default 60)
  --seed-address <0x...>     Seed address at boot (repeatable)
  --seed-object <0x...>      Seed object at boot (repeatable)
  --keep                     Keep the temp data dir after the run (path printed)
  -h, --help                 This help

Environment:
  SUIFORGE_ENGINE             Path to the sui-fork binary (engine discovery order:
                             $SUIFORGE_ENGINE, ./.suiforge/bin/sui-fork,
                             ~/.suiforge/bin/sui-fork, sui-fork on PATH)

Exit codes: 0 ok, 2 usage, 3 infra (missing dist/binary, boot/stop failure).
`;

// ---------------------------------------------------------------------------
// Args
// ---------------------------------------------------------------------------

class UsageError extends Error {}
class InfraError extends Error {}

function parseArgs(argv) {
  const opts = {
    json: false,
    checkpoint: Number(process.env.SUIFORGE_BENCH_CHECKPOINT) || DEFAULT_CHECKPOINT,
    port: Number(process.env.SUIFORGE_BENCH_PORT) || undefined,
    network: 'mainnet',
    statusIterations: 20,
    warpIterations: 5,
    warpSeconds: 60,
    seedAddresses: [],
    seedObjects: [],
    keep: false,
  };
  const valueFlags = new Map([
    ['--checkpoint', 'checkpoint'],
    ['--port', 'port'],
    ['--network', 'network'],
    ['--status-iterations', 'statusIterations'],
    ['--warp-iterations', 'warpIterations'],
    ['--warp-seconds', 'warpSeconds'],
    ['--seed-address', 'seedAddresses'],
    ['--seed-object', 'seedObjects'],
  ]);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') opts.json = true;
    else if (arg === '--keep') opts.keep = true;
    else if (arg === '-h' || arg === '--help') opts.help = true;
    else if (valueFlags.has(arg)) {
      const value = argv[++i];
      if (value === undefined) throw new UsageError(`${arg} requires a value`);
      const key = valueFlags.get(arg);
      if (Array.isArray(opts[key])) opts[key].push(value);
      else opts[key] = value;
    } else {
      throw new UsageError(`unknown argument: ${arg} (see --help)`);
    }
  }
  // Coerce + validate numerics (env/flag values arrive as strings).
  const int = (name, value, min, max) => {
    const n = Number(value);
    if (!Number.isInteger(n) || n < min || n > max) {
      throw new UsageError(`${name} must be an integer in ${min}..${max}, got ${value}`);
    }
    return n;
  };
  opts.checkpoint = int('--checkpoint', opts.checkpoint, 1, Number.MAX_SAFE_INTEGER);
  if (opts.port !== undefined) opts.port = int('--port', opts.port, 1, 65535);
  opts.statusIterations = int('--status-iterations', opts.statusIterations, 1, 1000);
  opts.warpIterations = int('--warp-iterations', opts.warpIterations, 1, 1000);
  opts.warpSeconds = Number(opts.warpSeconds);
  if (!Number.isFinite(opts.warpSeconds) || opts.warpSeconds <= 0) {
    throw new UsageError(`--warp-seconds must be > 0, got ${opts.warpSeconds}`);
  }
  for (const [name, list] of [['--seed-address', opts.seedAddresses], ['--seed-object', opts.seedObjects]]) {
    for (const v of list) {
      if (!/^0x[0-9a-fA-F]+$/.test(v)) throw new UsageError(`${name} expects a 0x hex id, got ${v}`);
    }
  }
  return opts;
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

const round = (ms) => Math.round(ms * 100) / 100;

function stats(samplesMs) {
  const sorted = [...samplesMs].sort((a, b) => a - b);
  const sum = sorted.reduce((a, b) => a + b, 0);
  const at = (q) => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))];
  return {
    count: sorted.length,
    minMs: round(sorted[0]),
    medianMs: round(at(0.5)),
    meanMs: round(sum / sorted.length),
    p95Ms: round(at(0.95)),
    maxMs: round(sorted[sorted.length - 1]),
    samplesMs: samplesMs.map(round),
  };
}

async function timed(fn) {
  const t0 = performance.now();
  const value = await fn();
  return { value, ms: round(performance.now() - t0) };
}

/** Pick a free loopback port (small bind race, acceptable for a bench). */
function freePort() {
  return new Promise((resolvePromise, reject) => {
    const srv = createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolvePromise(port));
    });
  });
}

/**
 * Engine RSS in bytes, or null when unavailable.
 * Linux: /proc/<pid>/status VmRSS. Elsewhere (macOS): `ps -o rss=` (KiB).
 */
async function rssBytes(pid) {
  if (!pid || !Number.isInteger(pid)) return null;
  if (platform() === 'linux') {
    try {
      const m = readFileSync(`/proc/${pid}/status`, 'utf8').match(/^VmRSS:\s+(\d+)\s+kB/m);
      return m ? Number(m[1]) * 1024 : null;
    } catch {
      return null;
    }
  }
  try {
    const { stdout } = await execFileAsync('ps', ['-p', String(pid), '-o', 'rss='], { timeout: 5_000 });
    const kib = Number(stdout.trim());
    return Number.isFinite(kib) && kib > 0 ? kib * 1024 : null;
  } catch {
    return null;
  }
}

/** Total bytes under a directory (best effort; null if unreadable). */
function dirBytes(dir) {
  try {
    let total = 0;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, entry.name);
      total += entry.isDirectory() ? (dirBytes(p) ?? 0) : statSync(p).size;
    }
    return total;
  } catch {
    return null;
  }
}

const fmtMs = (ms) => (ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${ms.toFixed(1)} ms`);
const fmtBytes = (b) =>
  b == null ? 'n/a' : b >= 1024 ** 2 ? `${(b / 1024 ** 2).toFixed(1)} MiB` : `${(b / 1024).toFixed(1)} KiB`;

// ---------------------------------------------------------------------------
// Bench
// ---------------------------------------------------------------------------

async function loadEngine() {
  if (!existsSync(ENGINE_DIST)) {
    throw new InfraError(
      `dist/engine/index.js not found at ${ENGINE_DIST}\n` +
        `Build first:  cd ${PRODUCT_ROOT} && npm run build`,
    );
  }
  try {
    return await import(ENGINE_DIST);
  } catch (err) {
    throw new InfraError(`failed to load ${ENGINE_DIST}: ${err.message}\nTry: cd ${PRODUCT_ROOT} && npm run build`);
  }
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`suiforge bench: ${err.message}`);
    process.exitCode = 2;
    return;
  }
  if (opts.help) {
    process.stdout.write(HELP);
    return;
  }

  // In --json mode stdout carries ONLY the result object; progress -> stderr.
  const log = (...a) => console.error(...a);
  const startedAt = new Date().toISOString();
  const benchT0 = performance.now();

  let tmpRoot = null;
  let engine = null; // currently-live Engine instance, for cleanup
  let result = null;
  let failure = null;

  const cleanup = async () => {
    const problems = [];
    if (engine) {
      try {
        await engine.stop();
      } catch (err) {
        problems.push(`engine stop failed: ${err.message}`);
      }
      engine = null;
    }
    // Only delete the data dir once the engine is confirmed stopped;
    // removing files under a live engine would corrupt the evidence.
    if (tmpRoot && !opts.keep && problems.length === 0) {
      try {
        rmSync(tmpRoot, { recursive: true, force: true });
        tmpRoot = null;
      } catch (err) {
        problems.push(`temp dir removal failed: ${err.message}`);
      }
    }
    return problems;
  };

  // Best-effort cleanup on Ctrl-C / SIGTERM so no engine is left orphaned.
  let interrupting = false;
  const onSignal = (signal) => {
    if (interrupting) return;
    interrupting = true;
    log(`\nsuiforge bench: ${signal} — stopping engine and cleaning up…`);
    cleanup()
      .catch(() => {})
      .finally(() => process.exit(signal === 'SIGINT' ? 130 : 143));
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);

  try {
    const { Engine, ENGINE_PIN, resolveBinary, engineEnv } = await loadEngine();

    // Trust gate (GAP 5): throws EngineTrustError for an ambient binary
    // that does not match the pin — bench must never probe-execute it.
    const binary = resolveBinary();
    const binaryPath = binary?.path ?? null;
    if (!binaryPath) {
      throw new InfraError(
        process.env.SUIFORGE_ENGINE
          ? `SUIFORGE_ENGINE=${process.env.SUIFORGE_ENGINE} is not an executable file.\n` +
            `Point it at the sui-fork binary, e.g. SUIFORGE_ENGINE=/path/to/sui-fork node scripts/bench.mjs`
          : `sui-fork binary not found (looked in $SUIFORGE_ENGINE, ./.suiforge/bin/sui-fork, ` +
            `~/.suiforge/bin/sui-fork, PATH).\n` +
            `Run \`suiforge engine pull\`, or set SUIFORGE_ENGINE=/path/to/sui-fork.`,
      );
    }

    let binaryVersion = null;
    try {
      const { stdout, stderr } = await execFileAsync(binaryPath, ['--version'], { timeout: 5_000, env: engineEnv() });
      binaryVersion = (stdout || stderr).trim().split('\n')[0] || null;
    } catch {
      /* version probe is best-effort; the pin below is the contract */
    }

    const port = opts.port ?? (await freePort());
    tmpRoot = mkdtempSync(join(tmpdir(), 'suiforge-bench-'));
    // Mirror the product layout: <root>/.suiforge/{data,state.json}
    const dataDir = join(tmpRoot, '.suiforge', 'data');
    const config = {
      network: opts.network,
      checkpoint: opts.checkpoint,
      port,
      dataDir,
      seedAddresses: opts.seedAddresses,
      seedObjects: opts.seedObjects,
      binaryPath,
      binarySource: binary.source,
    };

    log(`suiforge bench: checkpoint ${opts.checkpoint}, port ${port}, binary ${binaryPath}`);
    log(`suiforge bench: temp data dir ${dataDir}`);

    // Refuse to adopt (and later stop) somebody else's fork on this port:
    // Engine.start() is idempotent for a same-checkpoint fork, which would
    // silently turn "cold boot" into a no-op and cleanup into a kill.
    const probe = new Engine(config);
    if (await probe.isRunning()) {
      throw new InfraError(
        `a fork is already serving at ${probe.rpcUrl}; refusing to bench against (or stop) it. ` +
          `Pick another --port or stop that fork first.`,
      );
    }

    const rssSamples = [];
    const sampleRss = async (label, pid) => {
      const bytes = await rssBytes(pid);
      rssSamples.push({ label, pid: pid ?? null, rssBytes: bytes });
      return bytes;
    };

    // 1. Cold boot ---------------------------------------------------------
    engine = new Engine(config);
    const cold = await timed(() => engine.start());
    const coldStatus = cold.value;
    const coldRss = await sampleRss('after-cold-boot', coldStatus.pid);
    const coldDisk = dirBytes(dataDir);
    log(`  cold boot:    ${fmtMs(cold.ms)} (epoch ${coldStatus.epoch}, checkpoint ${coldStatus.checkpoint}, RSS ${fmtBytes(coldRss)})`);

    // 2. Status latency ----------------------------------------------------
    const statusSamples = [];
    let lastStatus = coldStatus;
    for (let i = 0; i < opts.statusIterations; i++) {
      const s = await timed(() => engine.status());
      statusSamples.push(s.ms);
      lastStatus = s.value;
    }
    await sampleRss('after-status-samples', lastStatus.pid);
    const statusStats = stats(statusSamples);
    log(`  status x${statusStats.count}: median ${fmtMs(statusStats.medianMs)}, p95 ${fmtMs(statusStats.p95Ms)}, max ${fmtMs(statusStats.maxMs)}`);

    // 3. Warp latency --------------------------------------------------------
    const timestampBeforeWarpMs = lastStatus.timestampMs;
    const warpSamples = [];
    let warpStatus = lastStatus;
    for (let i = 0; i < opts.warpIterations; i++) {
      const w = await timed(() => engine.warp(opts.warpSeconds));
      warpSamples.push(w.ms);
      warpStatus = w.value.status;
      await sampleRss(`after-warp-${i + 1}`, warpStatus.pid);
    }
    const warpStats = stats(warpSamples);
    log(`  warp ${opts.warpSeconds}s x${warpStats.count}: median ${fmtMs(warpStats.medianMs)}, p95 ${fmtMs(warpStats.p95Ms)}, max ${fmtMs(warpStats.maxMs)}`);

    // 4. Advance checkpoint --------------------------------------------------
    const advance = await timed(() => engine.advanceCheckpoint());
    log(`  advance:      ${fmtMs(advance.ms)} (checkpoint ${advance.value.checkpoint})`);

    // 5. Stop ----------------------------------------------------------------
    const stop = await timed(() => engine.stop());
    engine = null; // stopped; cleanup must not stop it again
    log(`  stop:         ${fmtMs(stop.ms)}`);

    // 6. Warm resume: same data dir, fresh Engine instance -------------------
    engine = new Engine(config);
    const warm = await timed(() => engine.start());
    const warmStatus = warm.value;
    const warmRss = await sampleRss('after-warm-resume', warmStatus.pid);
    const warmDisk = dirBytes(dataDir);
    log(`  warm resume:  ${fmtMs(warm.ms)} (epoch ${warmStatus.epoch}, checkpoint ${warmStatus.checkpoint}, RSS ${fmtBytes(warmRss)})`);

    // Sanity: warm fork still answers and kept the fork point.
    const warmCheck = await timed(() => engine.status());

    // 7. Final stop (timed, part of the report — not just cleanup) -----------
    const finalStop = await timed(() => engine.stop());
    engine = null;
    log(`  final stop:   ${fmtMs(finalStop.ms)}`);

    const rssValues = rssSamples.map((s) => s.rssBytes).filter((b) => b != null);
    result = {
      ok: true,
      tool: 'suiforge-bench',
      version: 1,
      startedAt,
      durationMs: round(performance.now() - benchT0),
      config: {
        network: opts.network,
        checkpoint: opts.checkpoint,
        port,
        rpcUrl: coldStatus.rpcUrl,
        binaryPath,
        binarySource: binary.source,
        binarySha256: binary.sha256,
        binaryPinned: binary.pinned,
        binaryVersion,
        enginePin: ENGINE_PIN,
        seedAddresses: opts.seedAddresses,
        seedObjects: opts.seedObjects,
        statusIterations: opts.statusIterations,
        warpIterations: opts.warpIterations,
        warpSeconds: opts.warpSeconds,
        dataDir,
        keptDataDir: opts.keep,
      },
      host: {
        platform: platform(),
        arch: arch(),
        node: process.version,
        cpu: cpus()[0]?.model ?? null,
        cpuCount: cpus().length,
        totalMemBytes: totalmem(),
      },
      measurements: {
        coldBoot: { ms: cold.ms, status: coldStatus, rssBytes: coldRss, dataDirBytes: coldDisk },
        statusLatency: statusStats,
        warpLatency: {
          ...warpStats,
          secondsPerWarp: opts.warpSeconds,
          totalWarpSeconds: opts.warpSeconds * opts.warpIterations,
          timestampMsBefore: timestampBeforeWarpMs,
          timestampMsAfter: warpStatus.timestampMs,
        },
        advanceCheckpoint: { ms: advance.ms, status: advance.value },
        stop: { ms: stop.ms },
        warmResume: {
          ms: warm.ms,
          status: warmStatus,
          rssBytes: warmRss,
          dataDirBytes: warmDisk,
          statusAfterResumeMs: warmCheck.ms,
        },
        finalStop: { ms: finalStop.ms },
        rss: {
          peakBytes: rssValues.length ? Math.max(...rssValues) : null,
          samples: rssSamples,
        },
      },
      checks: {
        forkedAtPinnedCheckpoint: coldStatus.forkedAtCheckpoint === opts.checkpoint,
        warpAdvancedClock: warpStatus.timestampMs > timestampBeforeWarpMs,
        warmResumeKeptForkPoint: warmStatus.forkedAtCheckpoint === opts.checkpoint,
        warmResumeCheckpointNotRegressed: warmStatus.checkpoint >= advance.value.checkpoint,
      },
    };
  } catch (err) {
    failure = err;
  } finally {
    process.removeListener('SIGINT', onSignal);
    process.removeListener('SIGTERM', onSignal);
    const problems = await cleanup();
    if (problems.length) {
      const msg = problems.join('; ') + (tmpRoot ? ` (temp dir retained: ${tmpRoot})` : '');
      if (failure) failure = new InfraError(`${failure.message}\ncleanup: ${msg}`);
      else failure = new InfraError(`cleanup: ${msg}`);
      if (result) result.ok = false;
    } else if (opts.keep && tmpRoot) {
      log(`suiforge bench: kept temp dir ${tmpRoot}`);
    }
  }

  if (failure) {
    const exitCode = failure instanceof UsageError ? 2 : 3;
    if (opts.json) {
      process.stdout.write(
        JSON.stringify(
          { ...(result ?? {}), ok: false, tool: 'suiforge-bench', version: 1, startedAt, error: failure.message },
          null,
          2,
        ) + '\n',
      );
    }
    console.error(`suiforge bench: error: ${failure.message}`);
    process.exitCode = exitCode;
    return;
  }

  if (opts.json) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  } else {
    const m = result.measurements;
    console.log(
      [
        ``,
        `SuiForge bench — checkpoint ${result.config.checkpoint} (${result.config.network}), engine ${result.config.binaryVersion ?? result.config.enginePin.tag}`,
        `  cold boot        ${fmtMs(m.coldBoot.ms)}   RSS ${fmtBytes(m.coldBoot.rssBytes)}   data ${fmtBytes(m.coldBoot.dataDirBytes)}`,
        `  status latency   median ${fmtMs(m.statusLatency.medianMs)}  p95 ${fmtMs(m.statusLatency.p95Ms)}  max ${fmtMs(m.statusLatency.maxMs)}  (n=${m.statusLatency.count})`,
        `  warp latency     median ${fmtMs(m.warpLatency.medianMs)}  p95 ${fmtMs(m.warpLatency.p95Ms)}  max ${fmtMs(m.warpLatency.maxMs)}  (n=${m.warpLatency.count}, ${m.warpLatency.secondsPerWarp}s each)`,
        `  advance ckpt     ${fmtMs(m.advanceCheckpoint.ms)}`,
        `  stop             ${fmtMs(m.stop.ms)}`,
        `  warm resume      ${fmtMs(m.warmResume.ms)}   RSS ${fmtBytes(m.warmResume.rssBytes)}   data ${fmtBytes(m.warmResume.dataDirBytes)}`,
        `  peak RSS         ${fmtBytes(m.rss.peakBytes)}`,
        `  checks           ${Object.entries(result.checks).map(([k, v]) => `${k}=${v}`).join(' ')}`,
        ``,
      ].join('\n'),
    );
  }
}

main().catch((err) => {
  console.error(`suiforge bench: unexpected error: ${err?.stack ?? err}`);
  process.exitCode = 3;
});
