/**
 * SuiForge error classification — one place that turns any thrown value
 * (CLI, engine, SDK, runner, Node errno, raw Move abort) into
 *
 *   { category, exitCode, message, fix }
 *
 * where `fix` is paste-ready: the exact command, config snippet, or code
 * snippet that resolves the failure, not a paraphrase of the problem.
 *
 * Exit codes are the CLI exit codes, shared with cli/main.ts:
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
  /** CLI exit code for the category (usage 2, infra 3, seed/abort 4, test 1). */
  exitCode: number;
  /** Human headline. Preserves the original error text (capped) so nothing is hidden. */
  message: string;
  /** Paste-ready fix: command(s), suiforge.toml snippet, or code snippet. Multi-line. */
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
   * True when the error escaped from user test/script code (`suiforge test`,
   * `suiforge run`). An otherwise-unrecognised error is then a test failure
   * (exit 1) instead of infra (exit 3). Recognised categories (abort, seed,
   * mainnet refusal, missing binary, …) win either way.
   */
  duringTest?: boolean;
}

// ------------------------------------------------------------------ helpers

interface FlatError {
  /** Outermost error name ('' when none). Prefer `names` for matching. */
  name: string;
  /** Every error name in the cause chain, outermost first. A wrapper's
   *  generic `Error` must not hide a wrapped AssertionError/ConfigError/… */
  names: string[];
  message: string;
  /** Node errno-style code (ENOENT, EADDRINUSE, …) when present. */
  errno?: string;
  /** Every string `code` in the chain (errno, DealError code, …). */
  codes: string[];
  /** CliError-style pre-assigned exit code, when present. */
  exitCode?: number;
  /** Every message in the cause chain, outermost first. */
  chain: string[];
  /** The outermost error object (for structured fields), if it was one. */
  raw: any;
}

/** Property read that cannot throw (hostile getters/proxies included):
 *  classifyError/decodeMoveAbort promise never to throw. */
function safeGet(obj: any, key: string): any {
  try {
    return obj?.[key];
  } catch {
    return undefined;
  }
}

function describeUnknown(err: unknown): string {
  if (err === null) return 'null';
  if (err === undefined) return 'undefined';
  if (typeof err === 'object') {
    try {
      const json = JSON.stringify(err);
      if (json && json !== '{}') return json;
    } catch {
      /* circular / BigInt — fall through */
    }
    const name = safeGet(err, 'name');
    if (typeof name === 'string' && name) return name;
  }
  try {
    return String(err);
  } catch {
    return 'unknown error';
  }
}

const MAX_CHAIN = 32;

function flatten(err: unknown): FlatError {
  const chain: string[] = [];
  const names: string[] = [];
  const codes: string[] = [];
  let errno: string | undefined;
  let exitCode: number | undefined;
  let cur: any = err;
  const seen = new Set<any>();
  while (
    cur !== null &&
    cur !== undefined &&
    !seen.has(cur) &&
    seen.size < MAX_CHAIN
  ) {
    seen.add(cur);
    if (typeof cur === 'object' || typeof cur === 'function') {
      const name = safeGet(cur, 'name');
      if (typeof name === 'string' && name) names.push(name);
      const message = safeGet(cur, 'message');
      if (typeof message === 'string' && message) chain.push(message);
      const code = safeGet(cur, 'code');
      if (typeof code === 'string' && code) {
        codes.push(code);
        if (!errno && /^[A-Z][A-Z0-9_]+$/.test(code)) errno = code;
      }
      const ec = safeGet(cur, 'exitCode');
      if (exitCode === undefined && typeof ec === 'number' && Number.isInteger(ec)) {
        exitCode = ec;
      }
      cur = safeGet(cur, 'cause');
    } else {
      chain.push(describeUnknown(cur));
      break;
    }
  }
  if (chain.length === 0) chain.push(describeUnknown(err));
  return {
    name: names[0] ?? '',
    names,
    message: chain[0] as string,
    errno,
    codes,
    exitCode,
    chain,
    raw: err,
  };
}

/** All text worth pattern-matching: names, messages, codes, abort description. */
function haystack(f: FlatError): string {
  const parts = [...f.names, ...f.codes, ...f.chain];
  const raw = f.raw;
  if (raw && typeof raw === 'object') {
    const description = safeGet(raw, 'description');
    if (typeof description === 'string') parts.push(description);
    const statusError = safeGet(
      safeGet(safeGet(safeGet(raw, 'result'), 'effects'), 'status'),
      'error',
    );
    if (typeof statusError === 'string') parts.push(statusError);
    else {
      const d = safeGet(statusError, 'description');
      if (typeof d === 'string') parts.push(d);
    }
  }
  // Cap each part: a multi-MB engine-log tail must not make every regex
  // scan the whole log. Head+tail keeps both the headline and a trailing
  // abort/seed line matchable.
  return parts
    .map((p) => (p.length <= 20_000 ? p : `${p.slice(0, 10_000)}\n${p.slice(-10_000)}`))
    .join('\n');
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
  const lines: string[] = [
    '# suiforge.toml — seeds are fixed at fork start; add, then restart.',
    '# If the key already exists, MERGE into its array — a second key line',
    '# is a duplicate-key config error:',
  ];
  if (ids.addresses?.length) {
    lines.push(`seed_addresses = [${ids.addresses.map((a) => `"${a}"`).join(', ')}]`);
  }
  if (ids.objects?.length) {
    lines.push(`seed_objects = [${ids.objects.map((a) => `"${a}"`).join(', ')}]`);
  }
  if (ids.whale) lines.push(`whale = "${ids.whale}"`);
  lines.push(
    '# Changing seeds needs a fresh data dir (the old seed manifest is immutable):',
    'suiforge stop && mv .suiforge/data .suiforge/data.bak && suiforge start',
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

  // Structured fields first — they beat regexes. All reads via safeGet:
  // a hostile getter on result/effects must not make decoding throw.
  const result = safeGet(raw, 'result');
  const statusError = safeGet(
    safeGet(safeGet(result, 'effects'), 'status'),
    'error',
  );
  const abortDetails =
    safeGet(safeGet(statusError, 'errorDetails'), 'abort') ??
    safeGet(safeGet(raw, 'errorDetails'), 'abort') ??
    undefined;
  const rawCode =
    safeGet(raw, 'abortCode') ??
    safeGet(abortDetails, 'abortCode') ??
    safeGet(statusError, 'abortCode') ??
    undefined;
  if (rawCode !== undefined && rawCode !== null) {
    try {
      out.code = BigInt(rawCode).toString();
    } catch {
      /* leave for the text patterns */
    }
  }
  const digest = safeGet(raw, 'digest');
  const resultDigest = safeGet(result, 'digest');
  if (typeof digest === 'string') out.digest = digest;
  else if (typeof resultDigest === 'string') out.digest = resultDigest;

  const location = safeGet(abortDetails, 'location');
  if (location && typeof location === 'object') {
    const mod = safeGet(location, 'module') ?? safeGet(location, 'moduleId');
    if (typeof mod === 'string') out.module = mod;
    else if (mod && typeof mod === 'object') {
      const addr = safeGet(mod, 'address') ?? safeGet(mod, 'package');
      const modName = safeGet(safeGet(mod, 'name'), 'name') ?? safeGet(mod, 'name');
      if (addr && modName) out.module = `${addr}::${modName}`;
    }
    const fn = safeGet(location, 'functionName') ?? safeGet(location, 'function_name');
    if (typeof fn === 'string') out.function = fn;
    const instruction = safeGet(location, 'instruction');
    if (typeof instruction === 'number') out.instruction = instruction;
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
  // Named Move constant — but Node errnos (ENOENT, EADDRINUSE, …) match
  // the same shape and are never Move constants; skip them.
  const ERRNO_WORDS = new Set([
    'ENOENT', 'EACCES', 'EPERM', 'EADDRINUSE', 'ECONNREFUSED', 'ECONNRESET',
    'ENOTFOUND', 'ETIMEDOUT', 'ENOSPC', 'EPIPE', 'EEXIST', 'ENOTDIR',
    'EISDIR', 'EINVAL', 'EAGAIN', 'EAI_AGAIN',
  ]);
  for (const m of text.matchAll(/\b(E[A-Z][A-Za-z0-9_]{2,})\b/g)) {
    if (!ERRNO_WORDS.has(m[1] as string)) {
      out.errorName = m[1];
      break;
    }
  }

  const looksLikeAbort =
    f.names.includes('TransactionAbortError') ||
    // Bare "MoveAbort" mentions (docs/unsupported-mode errors) are not
    // aborts; require the tuple form or the SDK description shape.
    /\bMoveAbort\(/.test(text) ||
    /\bMove abort in 0x[0-9a-fA-F]+::/.test(text) ||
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
  const hasName = (...names: string[]) => names.some((n) => f.names.includes(n));

  // 1. Mainnet refusal — safety boundary, checked before everything else so
  //    no other pattern (seed/abort words in its text) can reclassify it.
  if (
    hasName('MainnetRefusalError') ||
    /refuses non-loopback|non-loopback RPC/i.test(text)
  ) {
    return make(
      'infra',
      msg,
      [
        'SuiForge only ever talks to a loopback fork — impersonation transactions',
        'carry the chain identity of the forked network and would be replayable there.',
        'Point it at the local fork instead:',
        '',
        'suiforge start',
        '',
        '// SDK: attach to the running fork (loopback only), never a fullnode:',
        "const fork = await createFork({ rpcUrl: 'http://127.0.0.1:9000' });",
        '// …or omit rpcUrl and let createFork start/own the fork itself.',
      ].join('\n'),
    );
  }

  // 1b. Pre-classified CLI errors: the thrower already assigned the exit
  //     code, so message patterns below must not reclassify it (a usage
  //     error mentioning a busy port is still usage). Restricted to the
  //     CLI error names — a stray `exitCode` field (child process, …)
  //     is not a classification. Exit 4 is seed-or-abort; the category
  //     follows the message so the fix is not a seed snippet for an abort.
  if (
    hasName('CliError', 'PublishError') &&
    f.exitCode !== undefined &&
    f.exitCode >= 1 &&
    f.exitCode <= 4
  ) {
    const category: ErrorCategory =
      f.exitCode === 4
        ? /abort/i.test(text)
          ? 'abort'
          : 'seed'
        : ((Object.keys(CATEGORY_EXIT_CODE) as ErrorCategory[]).find(
            (c) => CATEGORY_EXIT_CODE[c] === f.exitCode,
          ) as ErrorCategory);
    return make(category, msg, defaultFix(category));
  }

  // 1c. Typed validation errors: the class name is structured truth and
  //     beats message patterns (their text may mention seeds/aborts).
  if (
    hasName(
      'InvalidSeedError',
      'InvalidMoveTargetError',
      'InvalidPtbArgumentError',
      'SupersededPackageError',
    ) ||
    (hasName('DealError') && f.codes.some((c) => c.startsWith('invalid-')))
  ) {
    return make(
      'usage',
      msg,
      [
        'The value named in the message is malformed for the fork API — fix it',
        'at the call site (the message gives the expected shape), then re-run.',
        'suiforge --help',
      ].join('\n'),
    );
  }
  if (hasName('UnseededAddressError') || f.codes.includes('UNSEEDED_ADDRESS')) {
    const id = firstId(text);
    return make(
      'seed',
      msg,
      [
        'Balance reads are seed-bounded: an unseeded address would read empty,',
        'so the proxy refuses instead of reporting a false zero.',
        '',
        seedSnippet({ addresses: [id ?? '0x<address>'] }),
      ].join('\n'),
    );
  }
  if (hasName('DealError')) {
    // Remaining DealError code is no-viable-strategy: funding/seed scope.
    return make(
      'seed',
      msg,
      [
        'deal() could not fund from any strategy — seed a funded whale (or a',
        'TreasuryCap owner for minting) at fork start:',
        '',
        seedSnippet({ addresses: ['0x<funded-address>'], whale: '0x<funded-address>' }),
      ].join('\n'),
    );
  }
  if (hasName('BalanceProxyUnavailableError')) {
    return make('infra', msg, defaultFix('infra'));
  }

  // 2. Missing / unusable / untrusted engine binary.
  if (
    hasName('EngineTrustError') ||
    /refusing to execute (ambient )?engine binary/i.test(text)
  ) {
    return make(
      'infra',
      msg,
      [
        '# The ambient engine binary did not match the compile-time pin',
        '# and was NOT executed. Reinstall the pinned binary:',
        'suiforge engine pull',
        '',
        '# …or explicitly trust a binary you built yourself:',
        'export SUIFORGE_ENGINE=/path/to/sui-fork',
        'suiforge doctor',
      ].join('\n'),
    );
  }
  if (
    /engine binary not found|sui-fork not found/i.test(text) ||
    (f.errno === 'ENOENT' && /sui-fork|engine/i.test(text)) ||
    /failed to spawn engine binary/i.test(text)
  ) {
    return make(
      'infra',
      msg,
      [
        '# Download the pinned sui-fork engine into .suiforge/bin/:',
        'suiforge engine pull',
        'suiforge engine status',
        '',
        '# …or point at an existing binary:',
        'export SUIFORGE_ENGINE=/path/to/sui-fork',
        'suiforge doctor',
      ].join('\n'),
    );
  }
  if (f.errno === 'EACCES' || f.errno === 'EPERM' || /permission denied/i.test(text)) {
    // Only blame the engine binary when the error actually names it —
    // a permission failure writing suiforge.toml / .suiforge/data / a report
    // must not send the user to chmod the binary.
    if (/sui-fork|engine binary|spawn/i.test(text)) {
      const path = /(?:^|\s)(\/[^\s:'"]*sui-fork[^\s:'"]*)/.exec(text)?.[1];
      return make(
        'infra',
        msg,
        [
          '# The engine binary exists but is not executable. Fix the bit, or re-pull:',
          path ? `chmod +x ${path}` : 'chmod +x .suiforge/bin/sui-fork',
          'suiforge engine pull',
          'suiforge doctor',
        ].join('\n'),
      );
    }
    return make(
      'infra',
      msg,
      [
        '# Permission denied on the path named above (not the engine binary).',
        '# Check ownership/mode of that path and its parent directory:',
        'ls -ld . .suiforge suiforge.toml 2>/dev/null',
        '# Fix ownership (sudo chown -R "$(whoami)" .suiforge) or run from a',
        '# directory you own, then retry. Do not chmod the engine binary.',
        'suiforge doctor',
      ].join('\n'),
    );
  }
  if (f.errno === 'ENOSPC' || /no space left on device/i.test(text)) {
    return make(
      'infra',
      msg,
      [
        '# Disk full — the fork data dir grows with every checkpoint/write.',
        'df -h .',
        'du -sh .suiforge/data 2>/dev/null',
        '# Free space, or move the data dir aside and start fresh:',
        'suiforge stop && mv .suiforge/data .suiforge/data.bak && suiforge start',
      ].join('\n'),
    );
  }

  // 3. Port busy.
  if (
    f.errno === 'EADDRINUSE' ||
    /address already in use|port .* (?:is )?in use|\b\d{1,5} is in use by another process/i.test(text)
  ) {
    const rawPort =
      /127\.0\.0\.1:(\d{1,5})/.exec(text)?.[1] ??
      /\bport[:\s]+(\d{1,5})\b/i.exec(text)?.[1] ??
      /\b(\d{1,5}) is in use by another process/i.exec(text)?.[1] ??
      '9000';
    const portNum = Number(rawPort);
    const port = portNum >= 1 && portNum <= 65535 ? rawPort : '9000';
    // Never suggest the taken port itself (65535 + 1 must wrap, not clamp).
    const nextPort = Number(port) >= 65535 ? 9000 : Number(port) + 1;
    return make(
      'infra',
      msg,
      [
        `# Port ${port} is taken — either a fork is already running there, or another process is.`,
        'suiforge status        # if this is your fork, just use it',
        'suiforge stop          # stop the fork holding the port, then retry',
        `lsof -nP -iTCP:${port} -sTCP:LISTEN   # who else holds it (ss -ltnp on Linux, netstat -ano on Windows)`,
        '',
        '# …or move this fork to a free port in suiforge.toml',
        '# (replace the existing port line — a second one is a duplicate-key error):',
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
    hasName('AssertionError', 'ImpactAssertionError') ||
    // expectObject "not found on fork" is a seed-scope failure (branch 6),
    // not an assertion mismatch — let it fall through.
    (/\bexpect(?:Balance|Event|Object|Emit|Drain|Bricked|Frozen|Works)[A-Za-z]*:/.test(text) &&
      !/object .* not found on fork/i.test(text)) ||
    /\bassertEqual failed\b/.test(text) ||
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
        'suiforge status        # confirm the pinned checkpoint you are asserting against',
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
        'suiforge stop && mv .suiforge/data .suiforge/data.bak && suiforge start',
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
    hasName('ConfigError') ||
    /^suiforge\.toml:/m.test(text) ||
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
        'suiforge test tests/        # directory of *.fork.js tests',
        'suiforge run <file.fork.js>',
      );
    } else if (/suiforge\.toml|ConfigError/.test(text)) {
      lines.push(
        '# suiforge.toml is flat — only these keys, no [sections]:',
        'network = "mainnet"',
        '# checkpoint = 354795672',
        'port = 9000',
        'seed_addresses = ["0x<address>"]',
        'seed_objects = ["0x<object-id>"]',
        '# whale = "0x<funded-address>"',
        '',
        '# …or regenerate a known-good one:',
        'suiforge init --force',
      );
    } else {
      lines.push('suiforge --help');
    }
    return make('usage', msg, lines.join('\n'));
  }

  // 8. Fork not running / connection refused / network failure. The errno
  //    usually hides in the cause chain of a bare `fetch failed`.
  if (
    f.errno === 'ECONNREFUSED' ||
    /fork is not running|not running — run|connection refused/i.test(text)
  ) {
    return make(
      'infra',
      msg,
      [
        '# No fork is answering. Start one (seeds/checkpoint come from suiforge.toml):',
        'suiforge start',
        'suiforge status',
        '',
        '# Still failing? Diagnose binary, config and port in one pass:',
        'suiforge doctor',
      ].join('\n'),
    );
  }
  if (
    f.codes.some((c) =>
      ['ENOTFOUND', 'EAI_AGAIN', 'ETIMEDOUT', 'ECONNRESET', 'EPIPE', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_SOCKET'].includes(c),
    ) ||
    /fetch failed|socket hang up|network (?:error|unreachable)/i.test(text)
  ) {
    return make(
      'infra',
      msg,
      [
        '# Network failure reaching the fork or an upstream checkpoint source.',
        '# If the target was the local fork, it is probably down or on another port:',
        'suiforge status',
        'suiforge start',
        '# If it was an upstream fetch (engine pull / checkpoint), check DNS/proxy',
        '# connectivity and retry — do not point the SDK at a mainnet fullnode.',
        'suiforge doctor',
      ].join('\n'),
    );
  }
  if (
    f.codes.some((c) => c === 'ERR_MODULE_NOT_FOUND' || c === 'MODULE_NOT_FOUND') ||
    /cannot find module/i.test(text)
  ) {
    return make(
      'infra',
      msg,
      [
        '# A module failed to load. If the missing path is under dist/, the',
        '# package is unbuilt or partially built — rebuild it:',
        'npm run build',
        '# If it is an import in your own test/script, fix that import path or',
        '# install the dependency, then re-run.',
        'suiforge doctor',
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
        '# that pin, or stop it and start at the pin in suiforge.toml:',
        'suiforge status',
        'suiforge stop && suiforge start',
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
        'tail -n 100 .suiforge/engine.log',
        'suiforge doctor',
        '',
        '# Common causes: port taken (change `port` in suiforge.toml), a checkpoint',
        '# the engine cannot fetch, or a corrupt data dir — move it aside and retry:',
        'suiforge stop; mv .suiforge/data .suiforge/data.bak; suiforge start',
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
        '# SuiForge publishes the built bytecode on the fork via PTB; a package that',
        '# does not build for mainnet cannot be tested on the fork either.',
      ].join('\n'),
    );
  }

  // 11. Pre-classified exit code from an unnamed thrower: trust the code,
  //     still give a fix. Exit 4 is seed-or-abort — pick by message so an
  //     abort does not get a seed snippet (or vice versa).
  if (f.exitCode !== undefined && f.exitCode >= 1 && f.exitCode <= 4) {
    const category: ErrorCategory =
      f.exitCode === 4
        ? /abort/i.test(text)
          ? 'abort'
          : 'seed'
        : ((Object.keys(CATEGORY_EXIT_CODE) as ErrorCategory[]).find(
            (c) => CATEGORY_EXIT_CODE[c] === f.exitCode,
          ) as ErrorCategory);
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
      return 'suiforge --help';
    case 'test':
      return 'suiforge status   # confirm pin/seeds, then re-run the single failing test';
    case 'seed':
      return seedSnippet({ addresses: ['0x<address>'] });
    case 'abort':
      return [
        'The transaction aborted on the fork. Resolve the abort code against',
        'the aborting module (codes are module-local), check seeded state and',
        'inputs at the pinned checkpoint, or assert it with t.expectAbort(...).',
        'suiforge status',
      ].join('\n');
    default:
      return [
        'suiforge doctor',
        'suiforge status',
        'tail -n 100 .suiforge/engine.log',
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
