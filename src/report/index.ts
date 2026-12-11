// SuiForge report export.
//
// Turns a RunRecord (written by the CLI/runner into .suiforge/runs/<id>.json)
// into a submission-ready Markdown report in Bibek's format: title, summary,
// pinned checkpoint, exact rerun command, journal table, cheatcode-taint
// split (setup vs exploit, watermarked when the exploit phase itself used
// privileged cheatcodes), balance-change table, auto-drafted
// proves / does-not-prove, angles-tried scaffold, and the mandatory
// fidelity footer.
//
// Types are declared structurally here (identical shapes to src/sdk) so the
// report layer has no runtime dependency on the SDK and can render records
// produced by any SuiForge version.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ensureSafeDir, safeWriteFileSync } from '../fs/safe-write.js';
import {
  computeStamp,
  formatStamp,
  privilegedMarkerKinds,
  stampOptionsForPin,
  type Stamp,
} from '../stamp/index.js';
export type { Stamp };

/** Cheatcode / action kinds recorded in the taint log (mirrors src/sdk). */
export type TaintKind =
  | 'impersonate'
  | 'warp'
  | 'deal'
  | 'advance'
  | 'snapshot'
  | 'revert'
  | 'execute'
  | 'epoch'
  | 'randomness'
  | 'validator-read';

export interface TaintEntry {
  kind: TaintKind | string;
  phase: 'setup' | 'exploit';
  detail: string;
  at: string;
}

export interface JournalEntry {
  kind: string;
  digest?: string;
  detail: string;
  at: string;
}

export interface TestResult {
  name: string;
  ok: boolean;
  detail?: string;
}

export interface BalanceChange {
  address: string;
  coinType: string;
  /** Raw base units, decimal string. */
  before: string;
  /** Raw base units, decimal string. */
  after: string;
}

export interface RunRecord {
  id: string;
  startedAt: string;
  network: string;
  checkpoint: number;
  /** Pinned checkpoint's own timestamp (epoch ms); null/absent = unknown,
   *  stamp fails closed to YELLOW on regeneration (GAP 4). */
  pinTimestampMs?: number | null;
  engineVersion?: string;
  /** Verified engine binary provenance (GAP 5): never quote the pin for
   *  a binary that is not the pinned build. */
  engineBinaryPath?: string;
  engineBinarySource?: string;
  engineBinarySha256?: string;
  engineBinaryPinned?: boolean;
  seedAddresses: string[];
  seedObjects: string[];
  journal: JournalEntry[];
  taint: TaintEntry[];
  tests: TestResult[];
  balances?: BalanceChange[];
  /** Exact command that reruns this PoC, quoted verbatim in the report. */
  command: string;
  /** Optional human title; falls back to the run id. */
  stamp?: Stamp;
  title?: string;
  /** Optional human summary; an auto-draft is generated when absent. */
  summary?: string;
}

/**
 * Mandatory fidelity wording (DECISION.md §3). Printed verbatim in every
 * report; also intended for the README and CLI banner. Do not soften.
 */
export const FIDELITY_FOOTER: string = [
  '## Fork fidelity — what "exact" means here',
  '',
  'SuiForge is an execution-and-state fork, not a network fork. "Exact" only ' +
    'ever with its object: exact state, exact execution — not exact network, ' +
    'time, randomness, or economics.',
  '',
  'Guaranteed: real Mysten Move execution (Simulacrum) at the pinned ' +
    "checkpoint's protocol version; byte-identical starting objects " +
    '(ID, version, digest, owner, contents) fetched at that checkpoint, ' +
    'never "latest"; persistent multi-transaction local writes, each sealed ' +
    'in a local checkpoint; mainnet ownership/capability semantics given an ' +
    'asserted sender (impersonation skips signature verification only, input ' +
    'checks are preserved); deterministic replay given checkpoint + seed ' +
    'manifest + engine digest.',
  '',
  'Explicit non-guarantees:',
  '',
  '- **N1 Consensus/ordering:** no Mysticeti — serial, author-chosen ' +
    'ordering. Shared-object races, congestion cancellation and equivocation ' +
    'are unreproducible; absence of a race on the fork proves nothing.',
  '- **N2 Validator set is fictional** (one local test validator): validator ' +
    'reads, staking rewards/exchange rates and total stake are fork ' +
    'artifacts. This hits liquid-staking protocols immediately.',
  '- **N3 No epoch advance** in the stock engine: warping past epoch end ' +
    'does not move `ctx.epoch()`, rotate validators/JWKs, activate the ' +
    'deny-list, change the reference gas price, or distribute rewards.',
  '- **N4 Randomness (`0x8`) has no DKG:** frozen/predictable/operator-set. ' +
    'A fork "win" proves the payout path, not exploitability.',
  '- **N5 SUI-denominated costs are indicative only** (reference gas price / ' +
    'storage fund are committee economics).',
  '- **N6 Owned-object locking / fast-path timing** is not reproduced.',
  '- **N7 Impersonation manufactures consent** (multisig threshold, zkLogin ' +
    'proof, sponsor, timelock bypassed) — impersonated addresses are listed ' +
    'in the taint log above.',
  '- **N8 Enumeration/balances are seed-bounded:** unseeded addresses can ' +
    'enumerate silently empty; only seeded state is authoritative.',
  '- **N9 Post-fork versions, digests and checkpoints are fork-local ' +
    'artifacts**, not mainnet identifiers.',
  '- **N10 Reproducibility depends on upstream checkpoint retention** and ' +
    'binary/protocol-version match; aged pins may need an archive provider.',
  '- **N11 External systems are not forked:** bridges, Walrus epoch/' +
    'committee, oracle keepers, Seal key servers, anything off-chain.',
  '- **N12 The fork keeps mainnet chain identity** (replay footgun) — ' +
    'SuiForge therefore refuses non-loopback transaction endpoints.',
  '',
  'The lie we never tell: "If your PoC works here, it works on mainnet, for ' +
    'the same amounts, across epochs, with the same randomness and ordering."',
].join('\n');

/**
 * Cheatcode kinds that manufacture privilege a permissionless mainnet
 * attacker does not have. `snapshot`/`revert` are local harness operations
 * (they rewind only the fork) and `execute` is an ordinary transaction, so
 * neither watermarks a report on its own.
 */
export const PRIVILEGED_TAINT_KINDS: ReadonlySet<string> = new Set([
  'impersonate', 'deal', 'warp', 'advance', 'epoch', 'randomness', 'validator-read',
]);
const NEUTRAL_TAINT_KINDS: ReadonlySet<string> = new Set(['execute','snapshot','revert']);

/** Taint entries in the exploit phase that used privileged cheatcodes. */
export function privilegedExploitSteps(rec: RunRecord): TaintEntry[] {
  return (rec.taint ?? []).filter((t) => {
    if (t.phase !== 'exploit') return false;
    if (!NEUTRAL_TAINT_KINDS.has(t.kind)) return true; // fail-closed
    // Privilege riding on an execute detail (impersonated execute,
    // randomness:/validator-read:/epoch: markers, …) is privileged
    // even though kind=execute. Same marker set as the stamp, so a
    // RED stamp always watermarks (GAP 11).
    return t.kind === 'execute' && privilegedMarkerKinds(t.detail).length > 0;
  });
}

/** True when the exploit phase itself relied on privileged cheatcodes. */
export function hasPrivilegedExploitSteps(rec: RunRecord): boolean {
  return privilegedExploitSteps(rec).length > 0;
}

/**
 * Persist a run record as `<dir>/<id>.json` (dir is normally
 * `.suiforge/runs`). Returns the written path.
 */
export function writeRunRecord(dir: string, rec: RunRecord): string {
  // The id becomes a filename; refuse anything that could escape `dir`.
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(rec.id) || rec.id.includes('..')) {
    throw new Error(
      `writeRunRecord: unsafe run id ${JSON.stringify(rec.id)} ` +
        '(allowed: letters, digits, dot, dash, underscore; no "..")',
    );
  }
  // GAP 6: a planted symlink for the runs dir or the record leaf must
  // not redirect the write, and an existing record is never silently
  // overwritten (ids are unique by construction; create-only).
  ensureSafeDir(dir);
  const path = join(dir, `${rec.id}.json`);
  safeWriteFileSync(path, JSON.stringify(rec, null, 2) + '\n', {
    mode: 'create',
    anchor: dir,
  });
  return path;
}

/** Read a run record previously written by {@link writeRunRecord}. */
export function readRunRecord(path: string): RunRecord {
  const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
  if (typeof parsed !== 'object' || parsed === null) {
    throw new Error(`readRunRecord: ${path} does not contain a run record object`);
  }
  const rec = parsed as Partial<RunRecord>;
  for (const field of ['id', 'startedAt', 'network', 'command'] as const) {
    if (typeof rec[field] !== 'string') {
      throw new Error(`readRunRecord: ${path} is missing string field "${field}"`);
    }
  }
  if (typeof rec.checkpoint !== 'number') {
    throw new Error(`readRunRecord: ${path} is missing numeric field "checkpoint"`);
  }
  // Tolerate older/partial records: default the list fields.
  rec.seedAddresses ??= [];
  rec.seedObjects ??= [];
  rec.journal ??= [];
  rec.taint ??= [];
  rec.tests ??= [];
  return rec as RunRecord;
}

// ---------------------------------------------------------------------------
// Markdown rendering
// ---------------------------------------------------------------------------

function cell(value: unknown): string {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, '<br>');
}

function code(value: unknown): string {
  return '`' + String(value ?? '').replace(/`/g, "'") + '`';
}

function delta(before: string, after: string): string {
  try {
    const d = BigInt(after) - BigInt(before);
    return (d > 0n ? '+' : '') + d.toString();
  } catch {
    return 'n/a';
  }
}

function taintTable(entries: TaintEntry[]): string {
  if (entries.length === 0) return '_None recorded._';
  const rows = entries.map(
    (t, i) =>
      `| ${i + 1} | ${cell(t.at)} | ${cell(t.kind)} | ${cell(t.detail)} |`,
  );
  return ['| # | At | Kind | Detail |', '|---|---|---|---|', ...rows].join('\n');
}

function watermark(steps: TaintEntry[]): string {
  const kinds = [...new Set(steps.map((s) => s.kind))].join(', ');
  return [
    '> ⚠️ **WATERMARK — PRIVILEGED EXPLOIT STEPS: THIS PoC AS RECORDED IS ' +
      'NOT PERMISSIONLESS.**',
    '>',
    `> The exploit phase itself used privileged cheatcodes (${kinds}) — ` +
      'capabilities a mainnet attacker does not have. Until those steps are ' +
      'removed or replaced with permissionless equivalents and the run is ' +
      'repeated clean, this report demonstrates a mechanism, not a ' +
      'permissionless mainnet exploit. See "Cheatcode taint" below.',
  ].join('\n');
}

/**
 * Render a run record as a submission-ready Markdown report.
 * Pure function of the record; identical input => identical output.
 */
export function generateReport(rec: RunRecord): string {
  const journal = rec.journal ?? [];
  const taint = rec.taint ?? [];
  const tests = rec.tests ?? [];
  const balances = rec.balances ?? [];
  const setupTaint = taint.filter((t) => t.phase === 'setup');
  const exploitTaint = taint.filter((t) => t.phase === 'exploit');
  const privileged = privilegedExploitSteps(rec);
  const passed = tests.filter((t) => t.ok).length;
  const digests = journal.filter((j) => j.digest).length;
  const changedBalances = balances.filter((b) => delta(b.before, b.after) !== '0' && delta(b.before, b.after) !== 'n/a');

  const out: string[] = [];

  // Title + watermark first: a reviewer must see the caveat before the claim.
  out.push(`# SuiForge PoC Report — ${rec.title ?? rec.id}`);
  out.push('');
  // Never trust a stored stamp: recompute from journal + pin age (GAP 4).
  // Age is judged at the run's startedAt, not regeneration time, so this
  // stays a pure function of the record: regenerating next month neither
  // downgrades a fresh run nor upgrades a stale one. Records written
  // before pinTimestampMs existed regenerate YELLOW-unknown (fail-closed).
  const stamp = computeStamp(
    taint,
    stampOptionsForPin(rec.pinTimestampMs, Date.parse(rec.startedAt)),
  );
  out.push('## Mainnet-equivalence stamp');
  out.push('');
  out.push(formatStamp(stamp));
  out.push('');
  out.push('GREEN = permissionless exploit, no cheatcodes in exploit phase and no detected randomness/system/epoch dependence (transitive reads inside called packages are undetectable from the PTB — see the fidelity footer). YELLOW = cheatcodes in setup only or stale pin (real path; amounts/timing may differ — re-pin and rerun). RED = privileged steps inside the exploit (payout path only, not proven permissionless).');
  out.push('');
  if (privileged.length > 0) {
    out.push(watermark(privileged));
    out.push('');
  }

  // Summary
  out.push('## Summary');
  out.push('');
  out.push(
    rec.summary ??
      `Fork PoC executed against ${rec.network} state pinned at checkpoint ` +
        `${rec.checkpoint}. ${passed}/${tests.length} test(s) passed, ` +
        `${journal.length} journal entr${journal.length === 1 ? 'y' : 'ies'} ` +
        `(${digests} with transaction digests), ` +
        `${setupTaint.length} setup cheatcode(s), ` +
        `${exploitTaint.length} exploit-phase entr${exploitTaint.length === 1 ? 'y' : 'ies'}` +
        (privileged.length > 0
          ? ` of which ${privileged.length} privileged (see watermark).`
          : ', none privileged.') +
        (balances.length > 0
          ? ` ${changedBalances.length}/${balances.length} tracked balance(s) changed.`
          : ''),
  );
  out.push('');

  // Pinned environment
  out.push('## Pinned environment');
  out.push('');
  out.push('| Field | Value |');
  out.push('|---|---|');
  out.push(`| Network | ${cell(rec.network)} |`);
  out.push(`| Pinned checkpoint | ${rec.checkpoint} |`);
  out.push(
    `| Pin timestamp | ${
      typeof rec.pinTimestampMs === 'number' && rec.pinTimestampMs > 0
        ? cell(new Date(rec.pinTimestampMs).toISOString())
        : 'unknown (not recorded)'
    } |`,
  );
  out.push(`| Engine | ${cell(rec.engineVersion ?? 'unknown (not recorded)')} |`);
  if (rec.engineBinarySha256 || rec.engineBinarySource) {
    out.push(
      `| Engine binary | ${cell(
        `source=${rec.engineBinarySource ?? 'unknown'} ` +
          `sha256=${rec.engineBinarySha256 ?? 'unknown'} ` +
          (rec.engineBinaryPinned
            ? '(matches compile-time pin)'
            : '(user-named, NOT the pinned build)'),
      )} |`,
    );
  }
  out.push(`| Run id | ${code(rec.id)} |`);
  out.push(`| Started at | ${cell(rec.startedAt)} |`);
  out.push(
    `| Seed addresses | ${rec.seedAddresses?.length ? rec.seedAddresses.map(code).join(', ') : '_none_'} |`,
  );
  out.push(
    `| Seed objects | ${rec.seedObjects?.length ? rec.seedObjects.map(code).join(', ') : '_none_'} |`,
  );
  out.push('');

  // Exact rerun command
  out.push('## Reproduce');
  out.push('');
  out.push('Exact rerun command (from the project root, engine pulled):');
  out.push('');
  out.push('```bash');
  out.push((rec.command || 'suiforge test').replace(/```/g, "'''"));
  out.push('```');
  out.push('');
  out.push(
    'Deterministic replay requires the same pinned checkpoint, seed ' +
      'manifest and engine digest (see fidelity footer, N10).',
  );
  out.push('');

  // Test results
  out.push('## Test results');
  out.push('');
  if (tests.length === 0) {
    out.push('_No tests recorded in this run._');
  } else {
    out.push('| Test | Result | Detail |');
    out.push('|---|---|---|');
    for (const t of tests) {
      out.push(
        `| ${cell(t.name)} | ${t.ok ? '✅ pass' : '❌ fail'} | ${cell(t.detail ?? '')} |`,
      );
    }
  }
  out.push('');

  // Journal
  out.push('## Transaction journal');
  out.push('');
  out.push(
    'Every mutating operation in execution order. Digests are fork-local ' +
      'artifacts (N9), not mainnet identifiers.',
  );
  out.push('');
  if (journal.length === 0) {
    out.push('_No journal entries recorded._');
  } else {
    out.push('| # | At | Kind | Digest | Detail |');
    out.push('|---|---|---|---|---|');
    journal.forEach((j, i) => {
      out.push(
        `| ${i + 1} | ${cell(j.at)} | ${cell(j.kind)} | ` +
          `${j.digest ? code(j.digest) : '—'} | ${cell(j.detail)} |`,
      );
    });
  }
  out.push('');

  // Taint split
  out.push('## Cheatcode taint — setup vs exploit');
  out.push('');
  out.push(
    'Privileged setup (impersonation, dealing funds, warping time) is ' +
      'legitimate for arranging state; privileged steps inside the exploit ' +
      'phase are not available to a mainnet attacker and watermark the report.',
  );
  out.push('');
  out.push('### Setup phase');
  out.push('');
  out.push(taintTable(setupTaint));
  out.push('');
  out.push('### Exploit phase');
  out.push('');
  if (privileged.length > 0) {
    out.push(watermark(privileged));
    out.push('');
  } else if (exploitTaint.length > 0) {
    out.push(
      '✅ No privileged cheatcodes in the exploit phase — the steps below ' +
        'are ordinary transactions / harness operations.',
    );
    out.push('');
  } else {
    out.push(
      '✅ No cheatcodes recorded in the exploit phase. (If the exploit ran ' +
        'without phase tagging, tag it with `fork.phase("exploit")` and rerun ' +
        'so this claim is evidence, not absence of evidence.)',
    );
    out.push('');
  }
  out.push(taintTable(exploitTaint));
  out.push('');

  // Balances
  out.push('## Balance changes');
  out.push('');
  if (balances.length === 0) {
    out.push(
      '_No balances tracked in this run. Track attacker/victim balances ' +
        'before and after the exploit so impact is demonstrated, not asserted._',
    );
  } else {
    out.push('Raw base units (not decimal-adjusted).');
    out.push('');
    out.push('| Address | Coin type | Before | After | Delta |');
    out.push('|---|---|---|---|---|');
    for (const b of balances) {
      out.push(
        `| ${code(b.address)} | ${code(b.coinType)} | ${cell(b.before)} | ` +
          `${cell(b.after)} | ${delta(b.before, b.after)} |`,
      );
    }
  }
  out.push('');

  // Proves / does not prove (auto-drafted from the record)
  out.push('## What this proves');
  out.push('');
  out.push('_Auto-drafted from the run record — the author must verify each line before submitting._');
  out.push('');
  const proves: string[] = [];
  if (tests.length > 0 && passed === tests.length) {
    proves.push(
      `All ${tests.length} recorded test(s) passed against real ${rec.network} ` +
        `state at checkpoint ${rec.checkpoint}, executed by the real Mysten ` +
        'Move VM — not a mock, not devInspect/simulation.',
    );
  } else if (passed > 0) {
    proves.push(
      `${passed}/${tests.length} recorded test(s) passed against real ` +
        `${rec.network} state at checkpoint ${rec.checkpoint}; failing tests ` +
        'are listed above and bound what can be claimed.',
    );
  } else {
    proves.push(
      'No passing test is recorded, so this run by itself proves no impact. ' +
        'Do not submit on the basis of this record alone.',
    );
  }
  if (digests > 0) {
    proves.push(
      `The sequence executed as ${digests} real fork transaction(s) with ` +
        'persistent local writes (multi-transaction state carried across steps).',
    );
  }
  for (const b of changedBalances) {
    proves.push(
      `Balance of ${code(b.address)} in ${code(b.coinType)} moved ` +
        `${b.before} → ${b.after} (delta ${delta(b.before, b.after)} base units) on the fork.`,
    );
  }
  if (privileged.length === 0 && exploitTaint.length > 0) {
    proves.push(
      'The exploit phase used no privileged cheatcodes (no impersonation, ' +
        'deal, warp or advance) as recorded in the taint log.',
    );
  }
  for (const p of proves) out.push(`- ${p}`);
  out.push('');

  out.push('## What this does not prove');
  out.push('');
  const notProves: string[] = [];
  if (privileged.length > 0) {
    notProves.push(
      '**Permissionless mainnet exploitability** — the exploit phase used ' +
        `privileged cheatcodes (${[...new Set(privileged.map((s) => s.kind))].join(', ')}); ` +
        'see the watermark at the top.',
    );
  }
  notProves.push(
    'Anything about ordering races, congestion or equivocation (N1), epoch ' +
      'transitions or reward distribution (N2/N3), randomness outcomes (N4), ' +
      'or exact SUI-denominated costs (N5).',
    'State after the pinned checkpoint: mainnet may have moved, been ' +
      'patched, or drained since; re-pin and rerun before submitting.',
    'Behaviour of unseeded addresses/objects (N8) or of external systems ' +
      'that are not forked — bridges, oracle keepers, Walrus committee, ' +
      'off-chain services (N11).',
    'That the same amounts would move on mainnet: fork digests, versions ' +
      'and checkpoints are fork-local artifacts (N9).',
  );
  for (const p of notProves) out.push(`- ${p}`);
  out.push('');

  // Angles-tried scaffold
  out.push('## Angles tried');
  out.push('');
  out.push(
    '_Scaffold — fill in before submitting. A lead is not killed or ' +
      'validated from a single angle: name every angle tried and the fence ' +
      'on each; a single-angle failure is "not yet", not "invalid"._',
  );
  out.push('');
  out.push('| Angle | Tried? | Result / fence |');
  out.push('|---|---|---|');
  for (const angle of [
    'Primary entry point (as in this PoC)',
    'Alternate entry point / wrapper / PTB composition',
    'Different caller (fresh ephemeral vs existing holder vs privileged role)',
    'Hostile / different token or coin type',
    'Different state or timing (before/after epoch, oracle update, liquidity shift)',
    'Cross-contract chain (flash loan, callback, composed protocols)',
    'Boundary amounts (dust, max, exact-threshold)',
    'Repeat / second-order effect (re-arm after first exploit)',
  ]) {
    out.push(`| ${angle} | TODO | TODO |`);
  }
  out.push('');

  // Mandatory footer, verbatim, always last.
  out.push('---');
  out.push('');
  out.push(FIDELITY_FOOTER);
  out.push('');

  return out.join('\n');
}
