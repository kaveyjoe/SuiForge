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
  strategy?: 'whale-transfer' | 'treasurycap-mint';
}

export interface JournalEntry {
  kind: string;
  digest?: string;
  detail: string;
  at: string;
  gasUsed?: string;
  phase?: 'setup' | 'exploit';
  sender?: string;
  impersonated?: boolean;
  status?: string;
  targets?: string[];
  objectInputs?: { id: string; versionBefore?: string; digestBefore?: string }[];
  objectChanges?: {
    id: string;
    versionBefore?: string;
    versionAfter?: string;
    digestBefore?: string;
    digestAfter?: string;
    change?: string;
  }[];
  balanceChanges?: { address?: string; coinType?: string; amount?: string }[];
  checkpointBefore?: number;
  checkpointAfter?: number;
  strategy?: 'whale-transfer' | 'treasurycap-mint';
}

export interface TestResult {
  name: string;
  ok: boolean;
  detail?: string;
  gasUsed?: string;
  durationMs?: number;
}

export interface BalanceChange {
  address: string;
  coinType: string;
  /** Raw base units, decimal string. */
  before: string;
  /** Raw base units, decimal string. */
  after: string;
}

export const RUN_RECORD_SCHEMA_VERSION = 1;

export interface RunRecord {
  /** Record schema version; absent = v0 (pre-Wave-7), still readable. */
  schemaVersion?: number;
  suiforgeVersion?: string;
  id: string;
  startedAt: string;
  network: string;
  checkpoint: number;
  /** Actual forked-at checkpoint (may differ from requested when unpinned). */
  forkedAtCheckpoint?: number;
  requestedCheckpoint?: number | null;
  /** Config snapshot needed to rerun from the record alone. */
  configSnapshot?: { whale?: string; port?: number; network?: string };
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
 * attacker does not have (stamp RED in exploit). `snapshot`/`revert` are
 * local harness operations and `execute` is an ordinary transaction, so
 * neither watermarks a report on its own. `validator-read` (0x5) is
 * deliberately absent: canonical protocols pass SuiSystemState
 * permissionlessly, so it stamps YELLOW, not RED, and must not
 * watermark a benign run as not-permissionless.
 */
export const PRIVILEGED_TAINT_KINDS: ReadonlySet<string> = new Set([
  'impersonate', 'deal', 'warp', 'advance', 'epoch', 'randomness',
]);
const NEUTRAL_TAINT_KINDS: ReadonlySet<string> = new Set(['execute','snapshot','revert']);

/** Taint entries in the exploit phase that used privileged cheatcodes. */
export function privilegedExploitSteps(rec: RunRecord): TaintEntry[] {
  return (rec.taint ?? []).filter((t) => {
    if (t.phase !== 'exploit') return false;
    if (t.kind === 'validator-read') return false; // YELLOW, see above
    if (!NEUTRAL_TAINT_KINDS.has(t.kind)) return true; // fail-closed
    // Privilege riding on an execute detail (impersonated execute,
    // randomness:/epoch: markers, …) is privileged even though
    // kind=execute. Same marker set as the stamp, minus the
    // YELLOW-graded validator-read marker, so a RED stamp always
    // watermarks and a validator-only YELLOW never does (GAP 11).
    return (
      t.kind === 'execute' &&
      privilegedMarkerKinds(t.detail).some((k) => k !== 'validator-read')
    );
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
  rec = { schemaVersion: RUN_RECORD_SCHEMA_VERSION, ...rec };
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
  if (
    typeof rec.checkpoint !== 'number' ||
    !Number.isSafeInteger(rec.checkpoint) ||
    rec.checkpoint < 0
  ) {
    throw new Error(`readRunRecord: ${path} has invalid "checkpoint"`);
  }
  if (
    rec.schemaVersion !== undefined &&
    (typeof rec.schemaVersion !== 'number' ||
      rec.schemaVersion < 0 ||
      rec.schemaVersion > RUN_RECORD_SCHEMA_VERSION)
  ) {
    throw new Error(
      `readRunRecord: ${path} schemaVersion ${JSON.stringify(rec.schemaVersion)} ` +
        `is newer than supported (${RUN_RECORD_SCHEMA_VERSION}); upgrade suiforge`,
    );
  }
  for (const field of ['seedAddresses','seedObjects','journal','taint','tests','balances'] as const) {
    const v = (rec as Record<string, unknown>)[field];
    if (v !== undefined && !Array.isArray(v)) {
      throw new Error(`readRunRecord: ${path} field "${field}" must be an array`);
    }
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
  const digests = new Set(journal.map((j) => j.digest).filter(Boolean)).size;
  const exploitExecutions = journal.filter((j) => j.phase === 'exploit' && j.digest && (j.kind === 'execute' || j.kind === 'execute-error')).length;
  const changedBalances = balances.filter((b) => delta(b.before, b.after) !== '0' && delta(b.before, b.after) !== 'n/a');

  const out: string[] = [];

  // Title + watermark first: a reviewer must see the caveat before the claim.
  out.push(`# SuiForge PoC Report — ${String(rec.title ?? rec.id).replace(/\s+/g, ' ')}`);
  out.push('');
  // Never trust a stored stamp: recompute from journal + pin age (GAP 4).
  // Age is judged at the run's startedAt, not regeneration time, so this
  // stays a pure function of the record: regenerating next month neither
  // downgrades a fresh run nor upgrades a stale one. Records written
  // before pinTimestampMs existed regenerate YELLOW-unknown (fail-closed).
  const stamp = computeStamp(taint, {
    ...stampOptionsForPin(rec.pinTimestampMs, Date.parse(rec.startedAt)),
    journal,
    forkedAtCheckpoint: rec.forkedAtCheckpoint ?? (rec.checkpoint > 0 ? rec.checkpoint : null),
  });
  out.push('## Mainnet-equivalence stamp');
  out.push('');
  out.push(formatStamp(stamp));
  out.push('');
  out.push('GREEN = permissionless exploit, no cheatcodes in exploit phase and no detected randomness/system/epoch dependence (transitive reads inside called packages are undetectable from the PTB — see the fidelity footer). YELLOW = cheatcodes in setup only, stale pin, or a validator/system-state (0x5) read inside the exploit (canonical protocols pass 0x5 permissionlessly, but the fork validator set is fictional — rates/rewards/amounts may differ; re-pin and rerun). RED = privileged steps inside the exploit (impersonation/deal/warp/advance/epoch/randomness; payout path only, not proven permissionless).');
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
        `${exploitExecutions} exploit-phase execution(s), ` +
        `${exploitTaint.length} exploit-phase taint entr${exploitTaint.length === 1 ? 'y' : 'ies'}` +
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
  out.push(`| Record schema | v${rec.schemaVersion ?? 0} |`);
  if (rec.suiforgeVersion) out.push(`| SuiForge | ${cell(rec.suiforgeVersion)} |`);
  if (rec.forkedAtCheckpoint !== undefined)
    out.push(`| Forked at (actual) | ${rec.forkedAtCheckpoint} |`);
  if (rec.configSnapshot?.whale)
    out.push(`| Whale (config) | ${code(rec.configSnapshot.whale)} |`);
  if (rec.configSnapshot?.port)
    out.push(`| Port (config) | ${rec.configSnapshot.port} |`);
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
  out.push('Rerun command (from the project root, engine pulled, suiforge.toml matching the pinned environment above):');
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
    out.push('| # | Phase | Kind | Sender | Digest | Targets | Gas | Detail |');
    out.push('|---|---|---|---|---|---|---|---|');
    journal.forEach((j, i) => {
      out.push(
        `| ${i + 1} | ${cell(j.phase ?? '—')} | ${cell(j.kind)} | ` +
          `${j.sender ? code(j.sender) : '—'}${j.impersonated ? ' (impersonated)' : ''} | ` +
          `${j.digest ? code(j.digest) : '—'} | ${cell((j.targets ?? []).join(', ') || '—')} | ` +
          `${cell(j.gasUsed ?? '—')} | ${cell(j.detail)} |`,
      );
      const changes = [
        ...(j.objectInputs ?? []).map((o) => `input ${o.id}@${o.versionBefore ?? '?'}`),
        ...(j.objectChanges ?? []).map(
          (o) => `${o.change ?? 'change'} ${o.id} v${o.versionBefore ?? '?'}->v${o.versionAfter ?? '?'}`,
        ),
        ...(j.balanceChanges ?? []).map(
          (b) => `balance ${b.address ?? '?'} ${b.coinType ?? ''} ${b.amount ?? ''}`,
        ),
      ];
      if (changes.length > 0) {
        out.push(`| | | | | | ${cell(changes.join('; '))} | | |`);
      }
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
    for (const b of [...balances].sort((x, y) => `${x.address}${x.coinType}`.localeCompare(`${y.address}${y.coinType}`))) {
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
        'deal, warp, advance, epoch or randomness) as recorded in the taint log.',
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
