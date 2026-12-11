/**
 * ForkSUI error classification — one place that turns any thrown value
 * (CLI, engine, SDK, runner, Node errno, raw Move abort) into
 *
 *   { category, exitCode, message, fix }
 *
 * where `fix` is paste-ready: the exact command, config snippet, or code
 * snippet that resolves the failure, not a paraphrase of the problem.
 *
 * Exit codes are the CONTRACTS.md §C codes, shared with cli/main.ts:
 *   0 ok · 1 test fail · 2 usage · 3 infra · 4 seed/abort
 * Category -> exitCode is fixed: usage 2, infra 3, seed 4, abort 4,
 * test 1. (Seed and abort share 4 by contract; the category keeps them
 * distinguishable for output and --json.)
 *
 * This module is deliberately dependency-free and import-free: main.ts
 * (or any other area) can adopt classifyError without import cycles.
 * Classification is by error name / errno code / structured fields
 * first, message patterns second, cause chain included — SDK and gRPC
 * errors nest the real reason under `cause` or `result.effects`.
 */

export type ErrorCategory = 'usage' | 'infra' | 'seed' | 'abort' | 'test';

export interface ClassifiedError {
  category: ErrorCategory;
  /** CONTRACTS.md exit code for the category (usage 2, infra 3, seed/abort 4, test 1). */
  exitCode: number;
  /** Human headline. Preserves the original error text (capped) so nothing is hidden. */
  message: string;
  /** Paste-ready fix: command(s), forksui.toml snippet, or code snippet. Multi-line. */
  fix: string;
  /** Present when category === 'abort' and the abort could be decoded. */
  abort?: DecodedAbort;
}

export interface DecodedAbort {
  /** Move abort code as a decimal string (u64 — may exceed Number.MAX_SAFE_INTEGER). */
  code?: string;
  /** `0x<package>::<module>` when recoverable. */
  module?: string;
  /** Move function name when recoverable. */
  function?: string;
  /** Bytecode instruction offset within the function, when present. */
  instruction?: number;
  /** PTB command index that aborted, when present. */
  command?: number;
  /** Named error constant (e.g. `EInsufficientBalance`) when the text carries one. */
  errorName?: string;
  /** Transaction digest, when the error/result carries one. */
  digest?: string;
}

export const CATEGORY_EXIT_CODE: Record<ErrorCategory, number> = {
  test: 1,
  usage: 2,
  infra: 3,
  seed: 4,
  abort: 4,
};

export interface ClassifyOptions {
  /**
   * True when the error escaped from user test/script code (`forksui test`,
   * `forksui run`). An otherwise-unrecognised error is then a test failure
   * (exit 1) instead of infra (exit 3). Recognised categories (abort, seed,
   * mainnet refusal, missing binary, …) win either way.
   */
  duringTest?: boolean;
}

// ------------------------------------------------------------------ helpers

interface FlatError {
  name: string;
  message: string;
  /** Node errno-style code (ENOENT, EADDRINUSE, …) when present. */
  errno?: string;
  /** CliError-style pre-assigned exit code, when present. */
  exitCode?: number;
  /** Every message in the cause chain, outermost first. */
  chain: string[];
  /** The outermost error object (for structured fields), if it was one. */
  raw: any;
}

function flatten(err: unknown): FlatError {
  const chain: string[] = [];
  let name = '';
  let errno: string | undefined;
  let exitCode: number | undefined;
  let cur: any = err;
  const seen = new Set<any>();
  while (cur !== null && cur !== undefined && !seen.has(cur)) {
    seen.add(cur);
    if (typeof cur === 'object') {
      if (!name && typeof cur.name === 'string') name = cur.name;
      if (typeof cur.message === 'string' && cur.message) chain.push(cur.message);
      if (!errno && typeof cur.code === 'string' && /^[A-Z][A-Z0-9_]+$/.test(cur.code)) {
        errno = cur.code;
      }
      if (
        exitCode === undefined &&
        typeof cur.exitCode === 'number' &&
        Number.isInteger(cur.exitCode)
      ) {
        exitCode = cur.exitCode;
      }
      cur = cur.cause;
    } else {
      chain.push(String(cur));
      break;
    }
  }
  if (chain.length === 0) chain.push(String(err));
  return { name, message: chain[0] as string, errno, exitCode, chain, raw: err };
}

/** All text worth pattern-matching: names, messages, errno, abort description. */
function haystack(f: FlatError): string {
  const parts = [f.name, f.errno ?? '', ...f.chain];
  const raw = f.raw;
  if (raw && typeof raw === 'object') {
    if (typeof raw.description === 'string') parts.push(raw.description);
    const statusError = raw.result?.effects?.status?.error;
    if (typeof statusError === 'string') parts.push(statusError);
    else if (typeof statusError?.description === 'string') {
      parts.push(statusError.description);
    }
  }
  return parts.join('\n');
}

const MAX_MESSAGE = 2000;
function capMessage(message: string): string {
  const m = message.trim();
  return m.length <= MAX_MESSAGE ? m : `${m.slice(0, MAX_MESSAGE)}… [truncated]`;
}

function make(
  category: ErrorCategory,
  message: string,
  fix: string,
  abort?: DecodedAbort,
): ClassifiedError {
  const out: ClassifiedError = {
    category,
    exitCode: CATEGORY_EXIT_CODE[category],
    message: capMessage(message),
    fix,
  };
  if (abort) out.abort = abort;
  return out;
}

/** First 0x id in the text (address or object id), normalised lowercase. */
function firstId(text: string): string | undefined {
  const m = /0x[0-9a-fA-F]{1,64}\b/.exec(text);
  return m ? m[0].toLowerCase() : undefined;
}

function seedSnippet(ids: { addresses?: string[]; objects?: string[]; whale?: string }): string {
  const lines: string[] = ['# forksui.toml — seeds are fixed at fork start; add, then restart:'];
  if (ids.addresses?.length) {
    lines.push(`seed_addresses = [${ids.addresses.map((a) => `"${a}"`).join(', ')}]`);
  }
  if (ids.objects?.length) {
    lines.push(`seed_objects = [${ids.objects.map((a) => `"${a}"`).join(', ')}]`);
  }
  if (ids.whale) lines.push(`whale = "${ids.whale}"`);
  lines.push(
    '# Changing seeds needs a fresh data dir (the old seed manifest is immutable):',
    'forksui stop && mv .forksui/data .forksui/data.bak && forksui start',
  );
  return lines.join('\n');
}

// ------------------------------------------------------------- Move aborts

/**
 * Decode a Move abort from whatever shape it arrived in: a
 * TransactionAbortError (abortCode/description/result fields), an executed-tx
 * result, a gRPC errorDetails.abort object, or raw description text such as
 *   MoveAbort(MoveLocation { module: ModuleId { address: 0xabc…,
 *     name: Identifier("pool") }, function: 3, instruction: 12,
 *     function_name: Some("withdraw") }, 7) in command 0
 * Returns null when nothing abort-shaped is present.
 */
export function decodeMoveAbort(err: unknown): DecodedAbort | null {
  const f = flatten(err);
  const text = haystack(f);
  const raw: any = f.raw && typeof f.raw === 'object' ? f.raw : {};
  const out: DecodedAbort = {};

  // Structured fields first — they beat regexes.
  const statusError = raw.result?.effects?.status?.error;
  const abortDetails =
    statusError?.errorDetails?.abort ?? raw.errorDetails?.abort ?? undefined;
  const rawCode =
    raw.abortCode ?? abortDetails?.abortCode ?? statusError?.abortCode ?? undefined;
  if (rawCode !== undefined && rawCode !== null) {
    try {
      out.code = BigInt(rawCode).toString();
    } catch {
      /* leave for the text patterns */
    }
  }
  if (typeof raw.digest === 'string') out.digest = raw.digest;
  else if (typeof raw.result?.digest === 'string') out.digest = raw.result.digest;

  const location = abortDetails?.location;
  if (location && typeof location === 'object') {
    const mod = location.module ?? location.moduleId;
    if (typeof mod === 'string') out.module = mod;
    else if (mod && typeof mod === 'object') {
      const addr = mod.address ?? mod.package;
      const modName = mod.name?.name ?? mod.name;
      if (addr && modName) out.module = `${addr}::${modName}`;
    }
    const fn = location.functionName ?? location.function_name;
    if (typeof fn === 'string') out.function = fn;
    if (typeof location.instruction === 'number') out.instruction = location.instruction;
  }

  // Text patterns.
  if (!out.code) {
    const m =
      /abort(?:ed)?\s+(?:with\s+)?code[:\s]+(\d+)/i.exec(text) ??
      /\babort_code[:=]\s*(\d+)/i.exec(text) ??
      // MoveAbort(MoveLocation { … }, 7) — code is the trailing tuple element.
      /MoveAbort\(.*,\s*(\d+)\)/s.exec(text) ??
      /\bMoveAbort\b[^\d]*(\d+)\s*$/im.exec(text);
    if (m) out.code = m[1];
  }
  if (!out.module) {
    const qualified = /(0x[0-9a-fA-F]{1,64})::([A-Za-z_][A-Za-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)/.exec(text);
    const moduleOnly = /(0x[0-9a-fA-F]{1,64})::([A-Za-z_][A-Za-z0-9_]*)\b/.exec(text);
    const moveLocation =
      /address:\s*(0x[0-9a-fA-F]{1,64})[^}]*?name:\s*Identifier\("([^"]+)"\)/s.exec(text);
    if (qualified) {
      out.module = `${qualified[1]?.toLowerCase()}::${qualified[2]}`;
      out.function ??= qualified[3];
    } else if (moveLocation) {
      out.module = `${moveLocation[1]?.toLowerCase()}::${moveLocation[2]}`;
    } else if (moduleOnly) {
      out.module = `${moduleOnly[1]?.toLowerCase()}::${moduleOnly[2]}`;
    }
  }
  if (!out.function) {
    const m =
      /function_name:\s*Some\("([^"]+)"\)/.exec(text) ??
      /\bfunction:\s*"?([A-Za-z_][A-Za-z0-9_]*)"?/.exec(text);
    // `function: 3` is an index, not a name — the regex above needs a letter
    // start, so a bare index simply won't match.
    if (m) out.function = m[1];
  }
  if (out.instruction === undefined) {
    const m = /\binstruction[:\s]+(\d+)/i.exec(text);
    if (m) out.instruction = Number(m[1]);
  }
  if (out.command === undefined) {
    const m = /\bin command\s+(\d+)/i.exec(text);
    if (m) out.command = Number(m[1]);
  }
  const named = /\b(E[A-Z][A-Za-z0-9_]{2,})\b/.exec(text);
  if (named) out.errorName = named[1];

  const looksLikeAbort =
    f.name === 'TransactionAbortError' ||
    /\bMoveAbort\b/.test(text) ||
    /\btransaction aborted\b/i.test(text) ||
    /\babort(?:ed)?\s+(?:with\s+)?code\b/i.test(text) ||
    abortDetails !== undefined;
  if (!looksLikeAbort && out.code === undefined) return null;
  return out;
}

function abortHeadline(a: DecodedAbort): string {
  const where = a.module
    ? ` in ${a.module}${a.function ? `::${a.function}` : ''}`
    : a.function
      ? ` in ${a.function}`
      : '';
  const code = a.code !== undefined ? ` code ${a.code}` : '';
  const named = a.errorName ? ` (${a.errorName})` : '';
  const cmd = a.command !== undefined ? `, PTB command ${a.command}` : '';
  const instr = a.instruction !== undefined ? `, instruction ${a.instruction}` : '';
  return `Move abort${code}${named}${where}${cmd}${instr}`;
}

function abortFix(a: DecodedAbort): string {
  const lines: string[] = [];
  lines.push(`Decoded: ${abortHeadline(a)}${a.digest ? ` (digest ${a.digest})` : ''}.`);
  lines.push(
    'Abort codes are module-local: the same number means different things in ' +
      'different modules, so resolve it against the aborting module, not globally.',
  );
  if (a.code !== undefined) {
    lines.push(
      '# Find the named constant in the package source (adjust the path):',
      `grep -rnE "const E[A-Za-z0-9_]*: u64 = ${a.code};" <package>/sources`,
      '# If this abort is the expected outcome, assert it instead of letting it throw:',
      `await t.expectAbort(actor.execute(tx), ${a.code});`,
    );
  } else {
    lines.push(
      '# If this abort is the expected outcome, assert it instead of letting it throw:',
      'await t.expectAbort(actor.execute(tx));',
    );
  }
  lines.push(
    'If it is unexpected, check in order: (1) every object/address the call reads ' +
      'is seeded (unseeded state reads empty, which aborts downstream), ' +
      '(2) inputs/amounts against fork state at the pinned checkpoint, ' +
      '(3) clock/epoch assumptions — warp moves the Clock only, never the epoch.',
  );
  return lines.join('\n');
}

// ---------------------------------------------------------------- classify

/**
 * Classify any thrown value. Never throws. Recognised failures get a
 * paste-ready fix; unrecognised ones fall back to infra (exit 3), or to
 * test (exit 1) with { duringTest: true }.
 */
export function classifyError(err: unknown, opts: ClassifyOptions = {}): ClassifiedError {
  const f = flatten(err);
  const text = haystack(f);
  const msg = f.message;

  // 1. Mainnet refusal — safety boundary, checked before everything else so
  //    no other pattern (seed/abort words in its text) can reclassify it.
  if (
    f.name === 'MainnetRefusalError' ||
    /refuses non-loopback|non-loopback RPC/i.test(text)
  ) {
    return make(
      'infra',
      msg,
      [
        'ForkSUI only ever talks to a loopback fork — impersonation transactions',
        'carry mainnet chain identity and would be replayable on the real network.',
        'Point it at the local fork instead:',
        '',
        'forksui start',
        '',
        '// SDK: attach to the running fork (loopback only), never a fullnode:',
        "const fork = await createFork({ rpcUrl: 'http://127.0.0.1:9000' });",
        '// …or omit rpcUrl and let createFork start/own the fork itself.',
      ].join('\n'),
    );
  }

  // 2. Missing / unusable engine binary.
  if (
    /engine binary not found|sui-fork not found/i.test(text) ||
    (f.errno === 'ENOENT' && /sui-fork|engine/i.test(text)) ||
    /failed to spawn engine binary/i.test(text)
  ) {
    return make(
      'infra',
      msg,
      [
        '# Download the pinned sui-fork engine into .forksui/bin/:',
        'forksui engine pull',
        'forksui engine status',
        '',
        '# …or point at an existing binary:',
        'export FORKSUI_ENGINE=/path/to/sui-fork',
        'forksui doctor',
      ].join('\n'),
    );
  }
  if (f.errno === 'EACCES' || /permission denied/i.test(text)) {
    const path = /(?:^|\s)(\/[^\s:'"]*sui-fork[^\s:'"]*)/.exec(text)?.[1];
    return make(
      'infra',
      msg,
      [
        '# The engine binary exists but is not executable. Fix the bit, or re-pull:',
        path ? `chmod +x ${path}` : 'chmod +x .forksui/bin/sui-fork',
        'forksui engine pull',
        'forksui doctor',
      ].join('\n'),
    );
  }

  // 3. Port busy.
  if (
    f.errno === 'EADDRINUSE' ||
    /address already in use|port .* (?:is )?in use|\b\d{1,5} is in use by another process/i.test(text)
  ) {
    const port =
      /127\.0\.0\.1:(\d{1,5})/.exec(text)?.[1] ??
      /\bport[:\s]+(\d{1,5})\b/i.exec(text)?.[1] ??
      /\b(\d{1,5}) is in use by another process/i.exec(text)?.[1] ??
      '9000';
    const nextPort = Math.min(Number(port) + 1, 65535);
    return make(
      'infra',
      msg,
      [
        `# Port ${port} is taken — either a fork is already running there, or another process is.`,
        'forksui status        # if this is your fork, just use it',
        'forksui stop          # stop the fork holding the port, then retry',
        `lsof -nP -iTCP:${port} -sTCP:LISTEN   # who else holds it (ss -ltnp on Linux)`,
        '',
        '# …or move this fork to a free port in forksui.toml:',
        `port = ${nextPort}`,
      ].join('\n'),
    );
  }

  // 4. expectAbort/expect* assertion failures are TEST failures, even though
  //    their text is full of the word "abort". Must precede the abort branch.
  if (/expectAbort:/.test(text)) {
    const succeeded = /but transaction succeeded/i.test(text);
    return make(
      'test',
      msg,
      succeeded
        ? [
            'The transaction succeeded, so there was no abort to assert. Either the',
            'exploit path really is open (check the balance/object effect, not just',
            'success), or the abort precondition is not set up on the fork yet',
            '(seed the objects the guard reads, warp the clock, then re-run).',
            '',
            'const result = await actor.execute(tx);   // inspect result.effects / balanceChanges',
          ].join('\n')
        : [
            'The transaction aborted, but with a different code than asserted.',
            'Decode the actual code from the message above, resolve it in the',
            'aborting module, then assert that code:',
            '',
            'grep -rnE "const E[A-Za-z0-9_]*: u64 = <actual-code>;" <package>/sources',
            'await t.expectAbort(actor.execute(tx), <actual-code>);',
          ].join('\n'),
    );
  }
  if (
    f.name === 'AssertionError' ||
    // expectObject "not found on fork" is a seed-scope failure (branch 6),
    // not an assertion mismatch — let it fall through.
    (/\bexpect(?:Balance|Event|Object):/.test(text) &&
      !/object .* not found on fork/i.test(text)) ||
    /\bassertion failed\b/i.test(text)
  ) {
    return make(
      'test',
      msg,
      [
        'A test assertion failed against fork state. Before changing the expected',
        'value, rule out the fork-specific causes:',
        '  1. unseeded address/object — enumeration and balances are seed-bounded,',
        '     so unseeded state reads empty rather than erroring;',
        '  2. stale pin — state is exact at the pinned checkpoint, not at "now";',
        '  3. setup taint — deal/warp/impersonate in setup changed what you assert on.',
        '',
        'forksui status        # confirm the pinned checkpoint you are asserting against',
      ].join('\n'),
    );
  }

  // 5. Move abort (structured or textual).
  const abort = decodeMoveAbort(err);
  if (abort) {
    const message = `${abortHeadline(abort)} — ${msg}`;
    return make('abort', message, abortFix(abort), abort);
  }

  // 6. Seed / funding failures. Invalid seed *format* is usage (below), so
  //    only genuine seed-scope/funding problems land here.
  if (
    /seed_manifest|different seeds|seed manifest/i.test(text) ||
    /unseeded|not seeded|seed-bounded|seed the address|seed a whale|must be seeded/i.test(text) ||
    /has no SUI coin objects/i.test(text) ||
    /object .* not found on fork/i.test(text) ||
    /deal\(\) source .* holds .* MIST/i.test(text) ||
    /(?:ephemeral\(\)|deal\(\)) needs (?:a whale|a source)/i.test(text)
  ) {
    const id = firstId(text);
    const isObject = /object .* not found on fork/i.test(text);
    const needsWhale = /(?:ephemeral\(\)|deal\(\)) needs/i.test(text);
    const lines: string[] = [];
    if (/seed_manifest|different seeds|seed manifest/i.test(text)) {
      lines.push(
        'The data dir already has an immutable seed manifest from a previous start;',
        'sui-fork refuses to re-seed it, even with identical seeds.',
        '',
        'forksui stop && mv .forksui/data .forksui/data.bak && forksui start',
      );
    } else if (needsWhale) {
      lines.push(
        'deal()/ephemeral() fund from a seeded whale — there is no magic minting.',
        'Seed a funded address and name it as the whale:',
        '',
        seedSnippet({ addresses: [id ?? '0x<funded-address>'], whale: id ?? '0x<funded-address>' }),
      );
    } else if (isObject) {
      lines.push(
        'The object is outside the fork\'s seed scope (or did not exist at the pinned',
        'checkpoint — verify the id and checkpoint first, then seed it):',
        '',
        seedSnippet({ objects: [id ?? '0x<object-id>'] }),
      );
    } else {
      lines.push(
        'Enumeration/balances on the fork are seed-bounded: unseeded addresses read',
        'empty, not zero-rich. Seed the address (and its coins) at fork start:',
        '',
        seedSnippet({ addresses: [id ?? '0x<address>'] }),
        '',
        '// …or fund a fresh actor from a seeded whale instead of seeding it:',
        'await fork.deal(actor.address, 1_000_000_000n);   // 1 SUI, whale must be seeded',
      );
    }
    return make('seed', msg, lines.join('\n'));
  }

  // 7. Usage: config, CLI parsing, bad values, missing paths.
  if (
    f.name === 'ConfigError' ||
    /^forksui\.toml:/m.test(text) ||
    /unknown (?:option|command)|needs a value|takes no value|must be an integer/i.test(text) ||
    /no such (?:file|directory)/i.test(text) ||
    /invalid (?:seed|port|checkpoint|address|snapshot)|must be (?:a positive|>= 0|non-negative)|must not be empty|phase must be/i.test(
      text,
    )
  ) {
    const lines: string[] = [];
    if (/no such (?:file|directory)/i.test(text)) {
      lines.push(
        '# Path does not exist relative to the current directory. Check where you are:',
        'pwd && ls',
        'forksui test tests/        # directory of *.fork.js tests',
        'forksui run <file.fork.js>',
      );
    } else if (/forksui\.toml|ConfigError/.test(`${f.name} ${text}`)) {
      lines.push(
        '# forksui.toml is flat — only these keys, no [sections]:',
        'network = "mainnet"',
        '# checkpoint = 354795672',
        'port = 9000',
        'seed_addresses = ["0x<address>"]',
        'seed_objects = ["0x<object-id>"]',
        '# whale = "0x<funded-address>"',
        '',
        '# …or regenerate a known-good one:',
        'forksui init --force',
      );
    } else {
      lines.push('forksui --help');
    }
    return make('usage', msg, lines.join('\n'));
  }

  // 8. Fork not running / connection refused.
  if (
    f.errno === 'ECONNREFUSED' ||
    /fork is not running|not running — run|connection refused/i.test(text)
  ) {
    return make(
      'infra',
      msg,
      [
        '# No fork is answering. Start one (seeds/checkpoint come from forksui.toml):',
        'forksui start',
        'forksui status',
        '',
        '# Still failing? Diagnose binary, config and port in one pass:',
        'forksui doctor',
      ].join('\n'),
    );
  }

  // 9. Engine died / never came up / already running at another pin.
  if (/already running at .* pinned at checkpoint/i.test(text)) {
    return make(
      'infra',
      msg,
      [
        '# A fork is already running, pinned at a different checkpoint. Either use',
        '# that pin, or stop it and start at the pin in forksui.toml:',
        'forksui status',
        'forksui stop && forksui start',
      ].join('\n'),
    );
  }
  if (
    /sui-fork exited during start|did not answer status|failed to spawn|engine pid .* did not exit|could not parse sui-fork|unexpected sui-fork status/i.test(
      text,
    )
  ) {
    return make(
      'infra',
      msg,
      [
        '# The engine failed to start or answer. The log tail in the message above',
        '# is the ground truth; full log:',
        'tail -n 100 .forksui/engine.log',
        'forksui doctor',
        '',
        '# Common causes: port taken (change `port` in forksui.toml), a checkpoint',
        '# the engine cannot fetch, or a corrupt data dir — move it aside and retry:',
        'forksui stop; mv .forksui/data .forksui/data.bak; forksui start',
      ].join('\n'),
    );
  }

  // 10. Move package build failure — user code, so a test-side failure.
  if (/move build|compilation (?:error|failed)|Move\.toml/i.test(text)) {
    return make(
      'test',
      msg,
      [
        '# Reproduce the compile error directly (compiler only — never publish):',
        'sui move build --build-env mainnet --path <package-dir>',
        '',
        '# ForkSUI publishes the built bytecode on the fork via PTB; a package that',
        '# does not build for mainnet cannot be tested on the fork either.',
      ].join('\n'),
    );
  }

  // 11. Pre-classified CliError-style exit code: trust it, still give a fix.
  if (f.exitCode !== undefined && f.exitCode >= 1 && f.exitCode <= 4) {
    const category = (Object.keys(CATEGORY_EXIT_CODE) as ErrorCategory[]).find(
      (c) => CATEGORY_EXIT_CODE[c] === f.exitCode,
    ) as ErrorCategory;
    return make(category, msg, defaultFix(category));
  }

  // 12. Fallback.
  if (opts.duringTest) {
    return make(
      'test',
      msg,
      [
        'Unrecognised error from test code. If it came from actor.execute(), log the',
        'full result (effects.status carries the abort/failure detail):',
        '',
        'try { await actor.execute(tx); } catch (e) { console.error(e.result ?? e); throw e; }',
      ].join('\n'),
    );
  }
  return make('infra', msg, defaultFix('infra'));
}

function defaultFix(category: ErrorCategory): string {
  switch (category) {
    case 'usage':
      return 'forksui --help';
    case 'test':
      return 'forksui status   # confirm pin/seeds, then re-run the single failing test';
    case 'seed':
    case 'abort':
      return seedSnippet({ addresses: ['0x<address>'] });
    default:
      return [
        'forksui doctor',
        'forksui status',
        'tail -n 100 .forksui/engine.log',
      ].join('\n');
  }
}

/**
 * Render a classified error for the terminal:
 *
 *   error [seed, exit 4]: <message>
 *   fix:
 *     <paste-ready fix, indented>
 */
export function formatClassifiedError(c: ClassifiedError): string {
  const indented = c.fix
    .split('\n')
    .map((line) => (line ? `  ${line}` : ''))
    .join('\n');
  return `error [${c.category}, exit ${c.exitCode}]: ${c.message}\nfix:\n${indented}`;
}
