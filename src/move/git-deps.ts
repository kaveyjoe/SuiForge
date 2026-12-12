/**
 * Move.toml git-dependency detection (Wave 9, cluster 6).
 *
 * `sui move build` is NOT network-free in general: a package whose
 * Move.toml declares a git dependency makes the compiler clone/fetch
 * that repository into the Move package cache before compiling (and a
 * cold cache can also make the compiler resolve the implicit edition-
 * 2024 framework). `--no-tree-shaking` only stops the tree-shaking RPC
 * calls; it does nothing about dependency fetching. Earlier headers
 * claimed a compiler invocation "must never talk to a network
 * endpoint" — that was false for any package with git dependencies.
 *
 * This module scans Move.toml BEFORE any compilation:
 *  - `[dependencies]` / `[dev-dependencies]` entries (inline table,
 *    sub-table `[dependencies.Foo]`, and dotted `Foo.git = "…"` forms),
 *  - `[dep-replacements.<env>]` entries (environment-specific
 *    replacements can introduce a git source the base table lacks),
 *  - transitively, the Move.toml of every local (`local =` / legacy
 *    `path =`) dependency, cycle-safe and capped.
 * Git dependencies *of* a git dependency cannot be seen until it is
 * fetched; the warning says so.
 *
 * Behaviour (guardGitDependencies, called pre-build by buildPackage,
 * publishPackage and upgradePackage):
 *  - git dependencies found (or a manifest that could not be scanned,
 *    so "no git dependencies" cannot be proven): warn prominently on
 *    stderr (or opts.onWarn) and journal on the fork when the caller
 *    supplies a journal sink. The build then proceeds — fetching is
 *    the compiler's normal behaviour for such packages.
 *  - offline mode (`SUIFORGE_OFFLINE=1`, or opts.offline): REFUSE
 *    before the compiler is even probed. Nothing is fetched, compiled
 *    or executed. Vendor the dependency as a local path dependency
 *    (and scan clean) or unset the variable.
 *
 * The scan is a deliberately small TOML subset parser (no new
 * dependency): comments and strings are honoured so a commented-out
 * or quoted `git =` never false-positives, and a dependency *named*
 * `git` with a local source is not a git dependency. An unrecognized
 * dependency form is reported as unscanned (fail-closed offline)
 * rather than assumed network-free.
 */
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  openSync,
  readSync,
  realpathSync,
} from 'node:fs';
import { join, resolve } from 'node:path';

/** One declared git dependency found by the scan. */
export interface GitDependency {
  /** Dependency name as declared (the Move.toml key). */
  name: string;
  /** The `git =` value, or null when it was not a plain string. */
  git: string | null;
  /** `rev =` pin, when declared as a string. */
  rev?: string;
  /** `subdir =`, when declared as a string. */
  subdir?: string;
  /** Manifest section it was declared in, e.g. `dependencies`,
   *  `dev-dependencies`, `dep-replacements.mainnet`. */
  section: string;
  /** Absolute path of the Move.toml that declares it. */
  manifest: string;
  /** Package directories from the scanned root down to the declaring
   *  package (root first). Length 1 = declared by the root itself. */
  chain: string[];
}

/** One local path dependency the scan followed (or tried to). */
export interface LocalDependency {
  name: string;
  section: string;
  /** Absolute directory the local path resolves to. */
  path: string;
  /** Absolute path of the Move.toml that declares it. */
  manifest: string;
}

export interface DependencyScan {
  /** Absolute package directory that was scanned. */
  dir: string;
  /** Absolute Move.toml paths actually read, root first. */
  manifestsScanned: string[];
  gitDependencies: GitDependency[];
  localDependencies: LocalDependency[];
  /** Manifests / dependency forms that could not be scanned, so the
   *  absence of git dependencies could not be proven for them. */
  unscanned: { path: string; reason: string }[];
}

/** Thrown when offline mode refuses a build that may fetch git code. */
export class GitDependencyError extends Error {
  readonly code = 'SUIFORGE_GIT_DEPENDENCIES';
  readonly scan: DependencyScan;
  constructor(message: string, scan: DependencyScan) {
    super(message);
    this.name = 'GitDependencyError';
    this.scan = scan;
  }
}

/**
 * Offline mode from the environment. The codebase's boolean-env
 * convention is `SUIFORGE_<NAME>=1` (SUIFORGE_NO_AUTORUN, SUIFORGE_E2E);
 * `true`/`yes` are also accepted, anything else (including `0`) is off.
 */
export function isOfflineEnv(
  env: Record<string, string | undefined> = process.env,
): boolean {
  const raw = env.SUIFORGE_OFFLINE;
  if (raw === undefined) return false;
  return ['1', 'true', 'yes'].includes(raw.trim().toLowerCase());
}

// ---------------------------------------------------------------------------
// Minimal TOML subset parsing
// ---------------------------------------------------------------------------

/** Replace comment text with spaces (newlines/strings preserved), so
 *  offsets and line structure survive for the parsers below. */
function stripComments(text: string): string {
  const out = text.split('');
  let i = 0;
  while (i < text.length) {
    const three = text.slice(i, i + 3);
    if (three === '"""' || three === "'''") {
      const end = text.indexOf(three, i + 3);
      i = end < 0 ? text.length : end + 3;
      continue;
    }
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      i++;
      while (i < text.length && text[i] !== ch && text[i] !== '\n') {
        if (ch === '"' && text[i] === '\\') i++;
        i++;
      }
      i++;
      continue;
    }
    if (ch === '#') {
      while (i < text.length && text[i] !== '\n') {
        out[i] = ' ';
        i++;
      }
      continue;
    }
    i++;
  }
  return out.join('');
}

/** Split on a top-level separator (depth/string aware). */
function splitTopLevel(text: string, separator: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  let i = 0;
  while (i < text.length) {
    const three = text.slice(i, i + 3);
    if (three === '"""' || three === "'''") {
      const end = text.indexOf(three, i + 3);
      i = end < 0 ? text.length : end + 3;
      continue;
    }
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      i++;
      while (i < text.length && text[i] !== ch) {
        if (ch === '"' && text[i] === '\\') i++;
        i++;
      }
      i++;
      continue;
    }
    if (ch === '{' || ch === '[' || ch === '(') depth++;
    else if (ch === '}' || ch === ']' || ch === ')') depth--;
    else if (ch === separator && depth === 0) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
    i++;
  }
  parts.push(text.slice(start));
  return parts;
}

/** Parse a TOML key path (`a.b."c d".'e'`) into its segments. */
function parseKeyPath(text: string): string[] {
  return splitTopLevel(text.trim(), '.').map((part) => {
    const p = part.trim();
    if (
      (p.startsWith('"') && p.endsWith('"')) ||
      (p.startsWith("'") && p.endsWith("'"))
    ) {
      return parseTomlString(p) ?? p.slice(1, -1);
    }
    return p;
  });
}

/** String value of a TOML string literal, or null for non-strings. */
function parseTomlString(text: string): string | null {
  const t = text.trim();
  if (t.startsWith('"""') && t.endsWith('"""') && t.length >= 6) {
    return t.slice(3, -3);
  }
  if (t.startsWith("'''") && t.endsWith("'''") && t.length >= 6) {
    return t.slice(3, -3);
  }
  if (t.startsWith("'") && t.endsWith("'") && t.length >= 2) {
    return t.slice(1, -1);
  }
  if (t.startsWith('"') && t.endsWith('"') && t.length >= 2) {
    try {
      return JSON.parse(t) as string;
    } catch {
      return t.slice(1, -1);
    }
  }
  return null;
}

/**
 * Top-level `key = value` statements in a section body. A statement
 * ends at a newline at bracket depth 0, so multi-line inline tables
 * and arrays stay whole.
 */
function statementsOf(body: string): { key: string[]; value: string }[] {
  const out: { key: string[]; value: string }[] = [];
  for (const chunk of splitTopLevel(body, '\n')) {
    const trimmed = chunk.trim();
    if (!trimmed) continue;
    const eq = indexOfTopLevelEquals(chunk);
    if (eq < 0) continue;
    out.push({
      key: parseKeyPath(chunk.slice(0, eq)),
      value: chunk.slice(eq + 1).trim(),
    });
  }
  return out;
}

function indexOfTopLevelEquals(text: string): number {
  let depth = 0;
  let i = 0;
  while (i < text.length) {
    const three = text.slice(i, i + 3);
    if (three === '"""' || three === "'''") {
      const end = text.indexOf(three, i + 3);
      i = end < 0 ? text.length : end + 3;
      continue;
    }
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      i++;
      while (i < text.length && text[i] !== ch) {
        if (ch === '"' && text[i] === '\\') i++;
        i++;
      }
      i++;
      continue;
    }
    if (ch === '{' || ch === '[' || ch === '(') depth++;
    else if (ch === '}' || ch === ']' || ch === ')') depth--;
    else if (ch === '=' && depth === 0) return i;
    i++;
  }
  return -1;
}

/** Fields of an inline table value (`{ git = "…", rev = "…" }`). */
function inlineTableFields(value: string): Map<string, string> | null {
  const t = value.trim();
  if (!t.startsWith('{') || !t.endsWith('}')) return null;
  const fields = new Map<string, string>();
  for (const part of splitTopLevel(t.slice(1, -1), ',')) {
    if (!part.trim()) continue;
    const eq = indexOfTopLevelEquals(part);
    if (eq < 0) continue;
    const key = parseKeyPath(part.slice(0, eq))[0];
    if (key) fields.set(key, part.slice(eq + 1).trim());
  }
  return fields;
}

interface ManifestDeps {
  git: { name: string; section: string; fields: Map<string, string> }[];
  local: { name: string; section: string; path: string }[];
  unknown: { name: string; section: string; reason: string }[];
}

/** Dependency keys that never imply a fetch by themselves. */
const NON_FETCH_KEYS = new Set([
  'override',
  'published-at',
  'original-id',
  'rename-from',
  'rev',
  'subdir',
  'branch',
  'tag',
]);

function classifyDep(
  out: ManifestDeps,
  name: string,
  section: string,
  fields: Map<string, string>,
): void {
  if (fields.has('git')) {
    out.git.push({ name, section, fields });
    return;
  }
  const localRaw = fields.get('local') ?? fields.get('path');
  if (localRaw !== undefined) {
    const localPath = parseTomlString(localRaw);
    if (localPath === null) {
      out.unknown.push({
        name,
        section,
        reason: `dependency "${name}" has a non-string local/path value`,
      });
    } else {
      out.local.push({ name, section, path: localPath });
    }
    return;
  }
  const unknownKeys = [...fields.keys()].filter(
    (k) => !NON_FETCH_KEYS.has(k),
  );
  if (unknownKeys.length > 0) {
    out.unknown.push({
      name,
      section,
      reason:
        `dependency "${name}" uses unrecognized key(s) ` +
        `${unknownKeys.join(', ')} — cannot prove it needs no fetch`,
    });
  }
  // Only override/published-at style keys: a replacement or on-chain
  // pin, no source fetch of its own.
}

/** Extract dependency declarations from one Move.toml's text. */
function parseManifestDeps(text: string): ManifestDeps {
  const out: ManifestDeps = { git: [], local: [], unknown: [] };
  // A UTF-8 BOM before the first table header must not hide that
  // section from the scan (Wave 10: BOM + [dependencies] as the first
  // table scanned clean, so SUIFORGE_OFFLINE let the build fetch).
  // The scanner fails closed on what it cannot prove clean; it must
  // not fail open on an encoding marker.
  const clean = stripComments(text.replace(/^\uFEFF/, ''));
  // Split into sections. The preamble (before the first header) holds
  // no dependency tables in a Move.toml.
  const headerRe = /^[ \t]*(\[\[?)([^\]\n]+)\]\]?[ \t]*$/gm;
  const sections: { path: string[]; body: string }[] = [];
  let match: RegExpExecArray | null;
  let last: { path: string[]; bodyStart: number } | null = null;
  while ((match = headerRe.exec(clean)) !== null) {
    if (last) {
      sections.push({
        path: last.path,
        body: clean.slice(last.bodyStart, match.index),
      });
    }
    last = {
      path: parseKeyPath(match[2]),
      bodyStart: match.index + match[0].length,
    };
  }
  if (last) sections.push({ path: last.path, body: clean.slice(last.bodyStart) });

  for (const { path, body } of sections) {
    const isDepTable =
      path[0] === 'dependencies' || path[0] === 'dev-dependencies';
    const isReplacement = path[0] === 'dep-replacements';
    if (!isDepTable && !isReplacement) continue;

    if ((isDepTable && path.length === 1) || (isReplacement && path.length === 2)) {
      // Entries are dependencies; dotted keys (Foo.git = "…") group by name.
      const section = path.join('.');
      const dotted = new Map<string, Map<string, string>>();
      for (const stmt of statementsOf(body)) {
        if (stmt.key.length === 1) {
          const fields = inlineTableFields(stmt.value);
          if (fields) {
            classifyDep(out, stmt.key[0], section, fields);
          } else {
            out.unknown.push({
              name: stmt.key[0],
              section,
              reason:
                `dependency "${stmt.key[0]}" is not an inline table ` +
                `(${stmt.value.slice(0, 60)}) — cannot prove it needs no fetch`,
            });
          }
        } else if (stmt.key.length >= 2) {
          const [name, field] = stmt.key;
          if (!dotted.has(name)) dotted.set(name, new Map());
          dotted.get(name)!.set(field, stmt.value);
        }
      }
      for (const [name, fields] of dotted) classifyDep(out, name, section, fields);
    } else if (
      (isDepTable && path.length === 2) ||
      (isReplacement && path.length === 3)
    ) {
      // Sub-table: the body keys are this dependency's fields.
      const section = path.slice(0, -1).join('.');
      const fields = new Map<string, string>();
      for (const stmt of statementsOf(body)) {
        if (stmt.key.length >= 1) fields.set(stmt.key[0], stmt.value);
      }
      classifyDep(out, path[path.length - 1], section, fields);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Transitive scan
// ---------------------------------------------------------------------------

const MAX_MANIFESTS = 256;
const MAX_MANIFEST_BYTES = 1024 * 1024;
/** Cap on local dependencies followed/recorded across the whole scan:
 *  one 1 MiB manifest can declare tens of thousands of local deps,
 *  each costing a realpath + manifest probe (Wave 10: 5,000 declared
 *  deps produced 5,000 unscanned entries and >1s of probing). Past
 *  the cap the scan reports unscanned (fail-closed offline) instead
 *  of doing unbounded work for a crafted manifest. */
const MAX_LOCAL_DEPENDENCIES = 1024;

/**
 * Read a Move.toml without ever blocking on a non-regular file: a
 * planted FIFO/device at the manifest path (or symlinked to one)
 * previously hung the scan forever in readFile (Wave 10). Opens
 * O_NONBLOCK, requires a regular file via fstat, and reads at most
 * the scan cap + 1 byte so a file growing after the size check
 * cannot balloon memory. A symlink to a regular file is followed,
 * exactly as the compiler would follow it. Throws an Error with a
 * `code` for the caller's unscanned reporting.
 */
function readManifestSync(manifest: string): string {
  const nonBlock =
    (fsConstants as Record<string, number | undefined>).O_NONBLOCK ?? 0;
  const fd = openSync(manifest, fsConstants.O_RDONLY | nonBlock);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      const err = new Error(
        `Move.toml is not a regular file (${manifest})`,
      ) as Error & { code: string };
      err.code = 'SUIFORGE_NOT_REGULAR_FILE';
      throw err;
    }
    if (st.size > MAX_MANIFEST_BYTES) {
      const err = new Error(
        `Move.toml is ${st.size} bytes (scan cap ${MAX_MANIFEST_BYTES})`,
      ) as Error & { code: string };
      err.code = 'SUIFORGE_MANIFEST_TOO_LARGE';
      throw err;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    for (;;) {
      const buf = Buffer.alloc(Math.min(64 * 1024, MAX_MANIFEST_BYTES + 1 - total));
      const read = readSync(fd, buf, 0, buf.length, null);
      if (read === 0) break;
      chunks.push(buf.subarray(0, read));
      total += read;
      if (total > MAX_MANIFEST_BYTES) {
        const err = new Error(
          `Move.toml exceeds ${MAX_MANIFEST_BYTES} bytes (scan cap)`,
        ) as Error & { code: string };
        err.code = 'SUIFORGE_MANIFEST_TOO_LARGE';
        throw err;
      }
    }
    return Buffer.concat(chunks).toString('utf8');
  } finally {
    closeSync(fd);
  }
}

/**
 * Scan a Move package directory for declared git dependencies,
 * following local path dependencies transitively (cycle-safe).
 * Never throws for a missing/unreadable manifest — that lands in
 * `unscanned` so callers can fail closed instead of assuming clean.
 */
export async function scanMoveDependencies(
  dir: string,
): Promise<DependencyScan> {
  const root = resolve(dir);
  const scan: DependencyScan = {
    dir: root,
    manifestsScanned: [],
    gitDependencies: [],
    localDependencies: [],
    unscanned: [],
  };
  const visited = new Set<string>();
  let localCapReported = false;
  const queue: { packageDir: string; chain: string[] }[] = [
    { packageDir: root, chain: [root] },
  ];
  while (queue.length > 0) {
    const { packageDir, chain } = queue.shift()!;
    let identity = packageDir;
    try {
      identity = realpathSync(packageDir);
    } catch {
      /* missing dir: identity stays the resolved path */
    }
    if (visited.has(identity)) continue;
    visited.add(identity);
    const manifest = join(packageDir, 'Move.toml');
    if (scan.manifestsScanned.length >= MAX_MANIFESTS) {
      scan.unscanned.push({
        path: manifest,
        reason: `scan cap of ${MAX_MANIFESTS} manifests reached`,
      });
      continue;
    }
    let text: string;
    try {
      text = readManifestSync(manifest);
    } catch (err: any) {
      scan.unscanned.push({
        path: manifest,
        reason:
          err?.code === 'ENOENT' || err?.code === 'ENOTDIR'
            ? 'no Move.toml there'
            : err?.code === 'SUIFORGE_NOT_REGULAR_FILE' ||
                err?.code === 'SUIFORGE_MANIFEST_TOO_LARGE'
              ? err.message
              : `unreadable (${err?.message ?? err})`,
      });
      continue;
    }
    scan.manifestsScanned.push(manifest);
    const deps = parseManifestDeps(text);
    for (const dep of deps.git) {
      scan.gitDependencies.push({
        name: dep.name,
        git: parseTomlString(dep.fields.get('git') ?? ''),
        rev: parseTomlString(dep.fields.get('rev') ?? '') ?? undefined,
        subdir: parseTomlString(dep.fields.get('subdir') ?? '') ?? undefined,
        section: dep.section,
        manifest,
        chain,
      });
    }
    for (const dep of deps.unknown) {
      scan.unscanned.push({ path: manifest, reason: dep.reason });
    }
    for (const dep of deps.local) {
      if (scan.localDependencies.length >= MAX_LOCAL_DEPENDENCIES) {
        if (!localCapReported) {
          localCapReported = true;
          scan.unscanned.push({
            path: manifest,
            reason:
              `local-dependency scan cap of ${MAX_LOCAL_DEPENDENCIES} ` +
              'reached; remaining local dependencies were not followed',
          });
        }
        break;
      }
      const depDir = resolve(packageDir, dep.path);
      scan.localDependencies.push({
        name: dep.name,
        section: dep.section,
        path: depDir,
        manifest,
      });
      queue.push({ packageDir: depDir, chain: [...chain, depDir] });
    }
  }
  return scan;
}

// ---------------------------------------------------------------------------
// Guard: warn prominently, refuse offline
// ---------------------------------------------------------------------------

export interface GitDependencyGuardOptions {
  /** Refuse instead of warn. Default: SUIFORGE_OFFLINE=1 in `env`. */
  offline?: boolean;
  /** Environment for SUIFORGE_OFFLINE (default process.env). */
  env?: Record<string, string | undefined>;
  /** Warning sink. Default: console.warn (stderr). */
  onWarn?: (message: string) => void;
  /** Journal sink (fork available): receives the same warning /
   *  refusal text so the fetch risk is in the run record. */
  journal?: (detail: string) => void;
  /** Caller label for messages, e.g. `buildPackage`. */
  context?: string;
  /** Set false when the caller already warned/journaled for this dir
   *  (publish/upgrade guard first, then delegate to buildPackage):
   *  suppresses the duplicate warning/journal, never the offline
   *  refusal. Default true. */
  warn?: boolean;
}

function describeScan(scan: DependencyScan): string[] {
  const lines: string[] = [];
  const shown = scan.gitDependencies.slice(0, 20);
  for (const dep of shown) {
    const via =
      dep.chain.length > 1
        ? ` (transitive via local path dependency chain: ${dep.chain.join(' -> ')})`
        : '';
    lines.push(
      `  - ${dep.name} [${dep.section}] git = ${dep.git ?? '(non-string)'}` +
        `${dep.rev ? ` rev = ${dep.rev}` : ''}` +
        `${dep.subdir ? ` subdir = ${dep.subdir}` : ''}` +
        ` declared in ${dep.manifest}${via}`,
    );
  }
  if (scan.gitDependencies.length > shown.length) {
    lines.push(`  - …and ${scan.gitDependencies.length - shown.length} more`);
  }
  for (const entry of scan.unscanned.slice(0, 20)) {
    lines.push(`  - UNSCANNED ${entry.path}: ${entry.reason}`);
  }
  if (scan.unscanned.length > 20) {
    lines.push(`  - …and ${scan.unscanned.length - 20} more unscanned`);
  }
  return lines;
}

/**
 * Pre-build guard. Scans `dir`; when git dependencies are declared
 * (or a manifest could not be scanned), warns prominently and
 * journals, then either proceeds (returns the scan) or — in offline
 * mode — throws GitDependencyError before any compiler runs.
 * A clean scan is silent.
 */
export async function guardGitDependencies(
  dir: string,
  opts: GitDependencyGuardOptions = {},
): Promise<DependencyScan> {
  const scan = await scanMoveDependencies(dir);
  if (scan.gitDependencies.length === 0 && scan.unscanned.length === 0) {
    return scan;
  }
  const context = opts.context ?? 'buildPackage';
  const offline = opts.offline ?? isOfflineEnv(opts.env ?? process.env);
  const detail = describeScan(scan).join('\n');
  const gitPart =
    scan.gitDependencies.length > 0
      ? `declares ${scan.gitDependencies.length} git ` +
        `dependenc${scan.gitDependencies.length === 1 ? 'y' : 'ies'} in Move.toml`
      : 'has Move.toml content SuiForge could not scan for git dependencies';
  if (offline) {
    const message =
      `SuiForge ${context}: REFUSING to build ${scan.dir} — it ${gitPart} ` +
      `and SUIFORGE_OFFLINE is set, so no network fetch is allowed. ` +
      `\`sui move build\` would clone/fetch git code into the Move ` +
      `package cache before compiling; nothing was fetched, compiled ` +
      `or executed.\n${detail}\n` +
      `Vendor the dependency as a local path dependency (local = "…") ` +
      `so the scan is clean, or unset SUIFORGE_OFFLINE to allow the fetch.`;
    try {
      opts.journal?.(message);
    } catch {
      /* journaling must never mask the refusal */
    }
    throw new GitDependencyError(message, scan);
  }
  const message =
    `WARNING: SuiForge ${context}: Move package ${scan.dir} ${gitPart}. ` +
    `\`sui move build\` may FETCH CODE FROM THE NETWORK (git clone/fetch ` +
    `into the Move package cache) before compiling — this build is NOT ` +
    `network-free, and git dependencies of a fetched dependency cannot ` +
    `be seen until it is fetched. Set SUIFORGE_OFFLINE=1 to refuse ` +
    `such builds instead.\n${detail}`;
  if (opts.warn === false) return scan;
  (opts.onWarn ?? ((m: string) => console.warn(m)))(message);
  try {
    opts.journal?.(message);
  } catch {
    /* journaling must never fail a build that has not run yet */
  }
  return scan;
}

/** True when a Move.toml exists in `dir` (callers skip the guard and
 *  let the builder produce its own missing-manifest error otherwise). */
export function hasMoveToml(dir: string): boolean {
  return existsSync(join(resolve(dir), 'Move.toml'));
}
