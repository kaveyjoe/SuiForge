/**
 * Symlink-safe filesystem writes (GAP 6 / GAP 9).
 *
 * Threat model: the real exposure is planted state in a cloned/shared
 * repo. Git can commit symlinks, so a project containing
 * `.suiforge/Pub.fork.toml -> ../Published.toml`, `.suiforge -> /elsewhere`,
 * `.suiforge/runs -> ~/…` or `suiforge.toml -> …` must not make
 * `suiforge publish|test|init|engine pull` write through the link. An SDK
 * caller passing an explicit path (or a `.fork.js` test, arbitrary JS
 * in-process) is already trusted; defence there is a footgun rail, not a
 * privilege boundary.
 *
 * Policy split:
 *  - Managed paths (anything under `<cwd>/.suiforge`, default record / run
 *    / state / log / bin paths) pass an `anchor`: every component below
 *    the anchor is lstat-checked and a symlink (or non-directory) below
 *    the anchor is refused. The anchor itself is trusted — it may be a
 *    symlink (macOS `/tmp` -> `/private/tmp`, home-dir links, mounted
 *    workspaces all keep working). The anchor must be a lexical ancestor
 *    of the target path.
 *  - Explicit paths (SDK `recordPath`/`dataDir`/`destDir`, CLI `--out`)
 *    get leaf checks plus the Published.toml rail; ancestors are not
 *    policed.
 *
 * Leaf atomicity comes from open flags, not check-then-open:
 * `O_NOFOLLOW` (append / create / replace) makes a leaf symlink fail
 * with ELOOP even if it is swapped in after the lstat pre-check, and
 * `O_CREAT|O_EXCL` also fails on a dangling symlink. Atomic replace
 * writes an unpredictable sibling tmp file (`O_EXCL|O_NOFOLLOW`, 0o600)
 * and renames it over the destination; rename replaces a leaf symlink
 * itself rather than following it, and managed (anchored) destinations
 * refuse a planted leaf link up front so it is reported, not silently
 * replaced.
 *
 * Honest TOCTOU fence: Node exposes no openat/dirfd-relative open
 * without dependencies, so a parent directory swapped between the
 * component walk and the open is not fully closable. Leaf `O_NOFOLLOW`
 * plus the anchor walk is the fence; a same-user attacker who can swap
 * directories mid-run already owns the workspace.
 *
 * Windows degradation: `O_NOFOLLOW` does not exist there, so leaf
 * safety relies on the lstat pre-check (junctions report
 * `isSymbolicLink() === true` via lstat; a reparse point swapped in
 * between check and open remains a race). `fchmod` is skipped (POSIX
 * mode bits, incl. the engine binary's 0o755, have no Windows meaning)
 * and directory fsync is skipped. Case-insensitive basename comparison
 * covers APFS/NTFS for the Published.toml rail on every platform.
 */
import { randomBytes } from 'node:crypto';
import {
  closeSync,
  constants as fsConstants,
  fchmodSync,
  fsyncSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeSync,
  type Stats,
} from 'node:fs';
import { open as openAsync } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

export class SafeWriteError extends Error {
  readonly code = 'SUIFORGE_UNSAFE_PATH';
  constructor(message: string) {
    super(message);
    this.name = 'SafeWriteError';
  }
}

export interface SafePathOpts {
  /** Managed root: check (and, when creating, build) components below it. */
  anchor?: string;
  /** Package dir whose Published.toml inode the target must not alias. */
  forbidPublishedToml?: string;
  /** Create missing parent directories. Default true. */
  createParents?: boolean;
}

export interface SafeWriteOpts extends SafePathOpts {
  mode?: 'create' | 'replace' | 'atomic';
  /** POSIX mode applied via fchmod (atomic tmp / created file). */
  chmod?: number;
}

const NOFOLLOW =
  (fsConstants as Record<string, number | undefined>).O_NOFOLLOW ?? 0;

function errno(err: unknown): string | undefined {
  return (err as { code?: string } | null)?.code;
}

function lstatOrNull(path: string): Stats | null {
  try {
    return lstatSync(path);
  } catch (err) {
    if (errno(err) === 'ENOENT' || errno(err) === 'ENOTDIR') return null;
    throw err;
  }
}

function symlinkError(path: string, what: string): SafeWriteError {
  return new SafeWriteError(
    `SuiForge: refusing to write through symlink ${what} ${path}. ` +
      'A planted link in a cloned repo must not redirect SuiForge writes; ' +
      'remove the link (or replace it with a real file/directory) and retry.',
  );
}

function componentsBelow(anchor: string, target: string): string[] {
  const anchorAbs = resolve(anchor);
  const targetAbs = resolve(target);
  const rel = relative(anchorAbs, targetAbs);
  if (rel === '') return [];
  if (rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new SafeWriteError(
      `SuiForge: managed path ${targetAbs} is not under its anchor ${anchorAbs}; refusing.`,
    );
  }
  return rel.split(sep);
}

/**
 * Walk existing components of `target` below `anchor` (excluding the
 * final component when `includeLeaf` is false). Every existing
 * component must be a real directory; a missing component ends the
 * walk (nothing below it can exist yet) and is reported via the
 * return value. Returns true when the full walked prefix exists.
 */
function walkManaged(
  target: string,
  anchor: string,
  includeLeaf: boolean,
): boolean {
  const comps = componentsBelow(anchor, target);
  const walk = includeLeaf ? comps : comps.slice(0, -1);
  let cur = resolve(anchor);
  if (walk.length === 0 && includeLeaf) {
    // Target is the anchor itself: it must exist as a directory
    // (the anchor may be a link to one; it is trusted).
    const st = lstatOrNull(cur);
    if (st === null) return false;
    if (!st.isDirectory() && !st.isSymbolicLink()) {
      throw new SafeWriteError(
        `SuiForge: refusing managed path ${resolve(target)}: ${cur} is not a directory.`,
      );
    }
    return true;
  }
  for (const comp of walk) {
    cur = join(cur, comp);
    const st = lstatOrNull(cur);
    if (st === null) return false;
    if (st.isSymbolicLink()) throw symlinkError(cur, 'directory');
    if (!st.isDirectory()) {
      throw new SafeWriteError(
        `SuiForge: refusing managed path ${resolve(target)}: ${cur} is not a directory.`,
      );
    }
  }
  return true;
}

/**
 * Validate a managed file path without creating anything: parent
 * components below `anchor` must be real directories (missing is fine —
 * creation happens at write time), and an existing leaf must be a
 * regular file, never a symlink. Used as a preflight so refusal happens
 * before a compiler or transaction runs.
 */
export function assertSafeManagedPath(path: string, anchor: string): void {
  const target = resolve(path);
  if (!walkManaged(target, anchor, false)) return; // parent not created yet
  assertSafeLeaf(target);
}

/**
 * Leaf check: absent is fine; an existing leaf must be a regular file.
 * A symlink (live or dangling) or non-file is refused. With `anchor`,
 * parent components below the anchor are checked too. With
 * `forbidPublishedToml`, the Published.toml rail applies as well.
 */
export function assertSafeLeaf(path: string, opts: SafePathOpts = {}): void {
  const target = resolve(path);
  if (opts.forbidPublishedToml !== undefined) {
    assertNotPublishedToml(target, opts.forbidPublishedToml);
  }
  if (opts.anchor !== undefined) {
    if (!walkManaged(target, opts.anchor, false)) return;
  }
  const st = lstatOrNull(target);
  if (st === null) return;
  if (st.isSymbolicLink()) throw symlinkError(target, 'file');
  if (!st.isFile()) {
    throw new SafeWriteError(
      `SuiForge: refusing to write ${target}: it exists and is not a regular file.`,
    );
  }
}

/**
 * Directory check without creating: an existing directory must be real
 * (not a symlink). With `anchor`, every component below the anchor is
 * checked. Missing is an error unless `allowMissing`.
 */
export function assertSafeDir(
  dir: string,
  opts: SafePathOpts & { allowMissing?: boolean } = {},
): void {
  const target = resolve(dir);
  if (opts.anchor !== undefined) {
    const exists = walkManaged(target, opts.anchor, true);
    if (!exists && !opts.allowMissing) {
      throw new SafeWriteError(`SuiForge: directory ${target} does not exist.`);
    }
    return;
  }
  const st = lstatOrNull(target);
  if (st === null) {
    if (opts.allowMissing) return;
    throw new SafeWriteError(`SuiForge: directory ${target} does not exist.`);
  }
  if (st.isSymbolicLink()) throw symlinkError(target, 'directory');
  if (!st.isDirectory()) {
    throw new SafeWriteError(`SuiForge: ${target} exists and is not a directory.`);
  }
}

/**
 * Create `dir` if needed, refusing symlinks. With `anchor`, components
 * below the anchor are created one level at a time (never
 * `mkdir(recursive)` on a managed path) and each must be a real
 * directory. Without an anchor (explicit path), ancestors are not
 * policed but the final component itself must not be a symlink.
 */
export function ensureSafeDir(dir: string, opts: SafePathOpts = {}): void {
  const target = resolve(dir);
  if (opts.anchor !== undefined) {
    const anchorAbs = resolve(opts.anchor);
    // The anchor itself is trusted (it may legitimately be a link).
    const anchorStat = lstatOrNull(anchorAbs);
    if (anchorStat === null) {
      mkdirSync(anchorAbs, { recursive: true, mode: 0o755 });
    } else if (!anchorStat.isDirectory() && !anchorStat.isSymbolicLink()) {
      throw new SafeWriteError(
        `SuiForge: anchor ${anchorAbs} exists and is not a directory.`,
      );
    }
    let cur = anchorAbs;
    for (const comp of componentsBelow(anchorAbs, target)) {
      cur = join(cur, comp);
      const st = lstatOrNull(cur);
      if (st === null) {
        try {
          mkdirSync(cur, { mode: 0o755 });
        } catch (err) {
          if (errno(err) !== 'EEXIST') throw err;
          // Raced creation: fall through to the verification below.
          const raced = lstatOrNull(cur);
          if (raced?.isSymbolicLink()) throw symlinkError(cur, 'directory');
          if (!raced?.isDirectory()) throw err;
          continue;
        }
      } else if (st.isSymbolicLink()) {
        throw symlinkError(cur, 'directory');
      } else if (!st.isDirectory()) {
        throw new SafeWriteError(
          `SuiForge: refusing managed path ${target}: ${cur} is not a directory.`,
        );
      }
    }
    return;
  }
  const st = lstatOrNull(target);
  if (st !== null) {
    if (st.isSymbolicLink()) throw symlinkError(target, 'directory');
    if (!st.isDirectory()) {
      throw new SafeWriteError(`SuiForge: ${target} exists and is not a directory.`);
    }
    return;
  }
  mkdirSync(target, { recursive: true, mode: 0o755 });
  // A link swapped in during creation must not be accepted as the dir.
  const after = lstatOrNull(target);
  if (after?.isSymbolicLink()) throw symlinkError(target, 'directory');
  if (!after?.isDirectory()) {
    throw new SafeWriteError(`SuiForge: could not create directory ${target}.`);
  }
}

function ensureParent(path: string, opts: SafePathOpts): void {
  const parent = dirname(resolve(path));
  if (opts.createParents === false) {
    if (opts.anchor !== undefined) walkManaged(parent, opts.anchor, true);
    return;
  }
  if (opts.anchor !== undefined) {
    ensureSafeDir(parent, { anchor: opts.anchor });
  } else {
    // Explicit path: ancestors are the caller's business.
    mkdirSync(parent, { recursive: true, mode: 0o755 });
  }
}

function openLeafSync(path: string, flags: number, mode: number): number {
  let fd: number;
  try {
    fd = openSync(path, flags, mode);
  } catch (err) {
    if (errno(err) === 'ELOOP') throw symlinkError(path, 'file');
    if (errno(err) === 'EEXIST') {
      const st = lstatOrNull(path);
      if (st?.isSymbolicLink()) throw symlinkError(path, 'file');
      throw new SafeWriteError(
        `SuiForge: refusing to overwrite existing file ${path} (create-only write).`,
      );
    }
    throw err;
  }
  try {
    if (!fstatSync(fd).isFile()) {
      throw new SafeWriteError(
        `SuiForge: refusing to write ${path}: it is not a regular file.`,
      );
    }
  } catch (err) {
    closeSync(fd);
    throw err;
  }
  return fd;
}

function writeAllSync(fd: number, data: string | Buffer): void {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  let offset = 0;
  while (offset < buf.length) {
    offset += writeSync(fd, buf, offset, buf.length - offset);
  }
}

function applyChmodSync(fd: number, chmod: number | undefined): void {
  if (chmod === undefined || process.platform === 'win32') return;
  fchmodSync(fd, chmod);
}

/**
 * Open `path` for appending without following a leaf symlink
 * (`O_CREAT|O_APPEND|O_NOFOLLOW`). Caller owns and must close the fd.
 */
export function safeOpenAppendSync(path: string, opts: SafePathOpts = {}): number {
  const target = resolve(path);
  if (opts.forbidPublishedToml !== undefined) {
    assertNotPublishedToml(target, opts.forbidPublishedToml);
  }
  ensureParent(target, opts);
  assertSafeLeaf(target, { anchor: opts.anchor });
  return openLeafSync(
    target,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_APPEND | NOFOLLOW,
    0o666,
  );
}

/** Append to a file, refusing leaf symlinks (live or dangling). */
export function safeAppendFileSync(
  path: string,
  data: string | Buffer,
  opts: SafePathOpts = {},
): void {
  const fd = safeOpenAppendSync(path, opts);
  try {
    writeAllSync(fd, data);
  } finally {
    closeSync(fd);
  }
}

/** Async {@link safeAppendFileSync}. */
export async function safeAppendFile(
  path: string,
  data: string | Buffer,
  opts: SafePathOpts = {},
): Promise<void> {
  const target = resolve(path);
  if (opts.forbidPublishedToml !== undefined) {
    assertNotPublishedToml(target, opts.forbidPublishedToml);
  }
  ensureParent(target, opts);
  assertSafeLeaf(target, { anchor: opts.anchor });
  let handle;
  try {
    handle = await openAsync(
      target,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_APPEND | NOFOLLOW,
      0o666,
    );
  } catch (err) {
    if (errno(err) === 'ELOOP') throw symlinkError(target, 'file');
    throw err;
  }
  try {
    if (!(await handle.stat()).isFile()) {
      throw new SafeWriteError(
        `SuiForge: refusing to write ${target}: it is not a regular file.`,
      );
    }
    await handle.appendFile(data);
  } finally {
    await handle.close();
  }
}

/**
 * Write a whole file safely.
 *  - `create`: `O_CREAT|O_EXCL|O_NOFOLLOW` — existing file or dangling
 *    symlink is an error.
 *  - `replace`: truncate in place via `O_NOFOLLOW` — leaf symlink refused.
 *  - `atomic` (default): unpredictable sibling tmp (`O_EXCL|O_NOFOLLOW`,
 *    0o600) + rename. A planted leaf symlink is refused for managed
 *    (anchored) paths; for explicit paths rename replaces the link
 *    itself, never its target.
 */
export function safeWriteFileSync(
  path: string,
  data: string | Buffer,
  opts: SafeWriteOpts = {},
): void {
  const target = resolve(path);
  const mode = opts.mode ?? 'atomic';
  if (opts.forbidPublishedToml !== undefined) {
    assertNotPublishedToml(target, opts.forbidPublishedToml);
  }
  ensureParent(target, opts);

  if (mode === 'create' || mode === 'replace') {
    assertSafeLeaf(target, { anchor: opts.anchor });
    const flags =
      mode === 'create'
        ? fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | NOFOLLOW
        : fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC | NOFOLLOW;
    const fd = openLeafSync(target, flags, 0o666);
    try {
      applyChmodSync(fd, opts.chmod);
      writeAllSync(fd, data);
    } finally {
      closeSync(fd);
    }
    return;
  }

  // atomic
  if (opts.anchor !== undefined) {
    assertSafeLeaf(target, { anchor: opts.anchor });
  } else {
    const st = lstatOrNull(target);
    if (st !== null && !st.isSymbolicLink() && !st.isFile()) {
      throw new SafeWriteError(
        `SuiForge: refusing to write ${target}: it exists and is not a regular file.`,
      );
    }
  }
  const parent = dirname(target);
  const tmp = join(
    parent,
    `.${basename(target)}.tmp-${process.pid}-${randomBytes(6).toString('hex')}`,
  );
  const fd = openLeafSync(
    tmp,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | NOFOLLOW,
    0o600,
  );
  try {
    applyChmodSync(fd, opts.chmod);
    writeAllSync(fd, data);
    fsyncSync(fd);
  } catch (err) {
    closeSync(fd);
    rmSync(tmp, { force: true });
    throw err;
  }
  closeSync(fd);
  try {
    renameSync(tmp, target);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
  if (process.platform !== 'win32') {
    // Best-effort directory fsync so the rename itself is durable.
    try {
      const dirFd = openSync(parent, fsConstants.O_RDONLY);
      try {
        fsyncSync(dirFd);
      } finally {
        closeSync(dirFd);
      }
    } catch {
      /* durability nicety only; the write already landed */
    }
  }
}

/**
 * The Published.toml rail (GAP 9): refuse any record/report target that
 * is, resolves to, or aliases the real mainnet deployment record.
 * Refuses (a) basename `Published.toml` in any case, anywhere; (b) a
 * leaf/parent symlink resolving to a `Published.toml`; (c) a
 * not-yet-existing target whose parent realpath + basename lands on
 * one; (d) a hardlink (same dev+ino) to `<packageDir>/Published.toml`.
 * There is no opt-out: a caller who truly wants to append there can do
 * it outside SuiForge. Returns the resolved path when safe.
 */
export function assertNotPublishedToml(
  recordPath: string,
  packageDir?: string,
): string {
  const target = resolve(recordPath);
  const refuse = (why: string): never => {
    throw new SafeWriteError(
      `SuiForge: REFUSING record path ${target}: ${why}. ` +
        'Published.toml is your real mainnet deployment record and SuiForge ' +
        'never writes it. Use .suiforge/Pub.fork.toml (the default) or ' +
        'recordPath: null to skip recording.',
    );
  };
  if (basename(target).toLowerCase() === 'published.toml') {
    refuse('it names Published.toml directly');
  }
  const leaf = lstatOrNull(target);
  if (leaf?.isSymbolicLink()) {
    // Resolve the link target name even when dangling.
    try {
      const linkTarget = resolve(dirname(target), readlinkSync(target));
      if (basename(linkTarget).toLowerCase() === 'published.toml') {
        refuse(`it is a symlink to ${linkTarget}`);
      }
    } catch (err) {
      if (err instanceof SafeWriteError) throw err;
      /* unreadable link: the leaf-symlink refusal fires at write time */
    }
  }
  if (leaf !== null) {
    try {
      const real = realpathSync(target);
      if (basename(real).toLowerCase() === 'published.toml') {
        refuse(`it resolves to ${real}`);
      }
    } catch (err) {
      if (err instanceof SafeWriteError) throw err;
      /* dangling link: handled above / at write time */
    }
    if (packageDir !== undefined) {
      const published = join(resolve(packageDir), 'Published.toml');
      const pubStat = lstatOrNull(published);
      if (pubStat !== null) {
        try {
          const targetStat = statSync(target);
          const publishedStat = statSync(published);
          if (
            targetStat.dev === publishedStat.dev &&
            targetStat.ino === publishedStat.ino
          ) {
            refuse(`it is the same file (hardlink) as ${published}`);
          }
        } catch (err) {
          if (err instanceof SafeWriteError) throw err;
          /* dangling target: cannot alias an existing inode */
        }
      }
    }
  } else {
    // Not existing yet: a symlinked parent could still land the create
    // on Published.toml (basename already checked, kept for completeness).
    try {
      const realParent = realpathSync(dirname(target));
      if (basename(join(realParent, basename(target))).toLowerCase() === 'published.toml') {
        refuse(`its parent resolves to ${realParent}`);
      }
    } catch (err) {
      if (err instanceof SafeWriteError) throw err;
      /* parent does not exist yet either */
    }
  }
  return target;
}

/**
 * Refuse a tree containing any symlink (root included). Engine data
 * dirs and snapshots have no legitimate symlinks; a planted inner link
 * would be copied as a link by `cp` and re-planted on revert, after
 * which the engine would follow it. Entries that vanish mid-walk
 * (engine still running during a pre-stop check) are skipped.
 */
export function assertSafeTreeSync(root: string): void {
  const target = resolve(root);
  const rootStat = lstatOrNull(target);
  if (rootStat === null) {
    throw new SafeWriteError(`SuiForge: directory ${target} does not exist.`);
  }
  if (rootStat.isSymbolicLink()) throw symlinkError(target, 'directory');
  if (!rootStat.isDirectory()) {
    throw new SafeWriteError(`SuiForge: ${target} exists and is not a directory.`);
  }
  const stack: string[] = [target];
  while (stack.length > 0) {
    const dir = stack.pop() as string;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch (err) {
      if (errno(err) === 'ENOENT') continue;
      throw err;
    }
    for (const entry of entries) {
      const child = join(dir, entry);
      const st = lstatOrNull(child);
      if (st === null) continue; // vanished mid-walk
      if (st.isSymbolicLink()) {
        throw new SafeWriteError(
          `SuiForge: refusing tree ${target}: it contains symlink ${child}. ` +
            'Engine data/snapshots must not contain links (a copied link ' +
            'would be re-planted and then followed by the engine); ' +
            'remove the link and retry.',
        );
      }
      if (st.isDirectory()) stack.push(child);
    }
  }
}

/** Async {@link assertSafeTreeSync} (walk is synchronous; trees are local). */
export async function assertSafeTree(root: string): Promise<void> {
  assertSafeTreeSync(root);
}
