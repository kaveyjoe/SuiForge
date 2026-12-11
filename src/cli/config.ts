/**
 * suiforge.toml — hand parser, no dependencies.
 *
 * Supported subset (everything the contract requires, nothing more):
 *
 *   network        = "mainnet"
 *   checkpoint     = 354795672          # underscores allowed: 354_795_672
 *   port           = 9000
 *   seed_addresses = ["0xabc...", "0xdef..."]   # may span multiple lines
 *   seed_objects   = ["0x123..."]
 *   whale          = "0xabc..."
 *
 * Comments start with `#` (outside strings). Single- or double-quoted
 * strings. Unknown keys are an error (typos must not silently unseed a
 * fork). A `[section]` header is an error: the file is flat by design.
 */
import { lstatSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

export interface SuiForgeConfig {
  network: string;
  /** Pinned fork checkpoint; undefined = engine picks latest. */
  checkpoint?: number;
  port: number;
  seedAddresses: string[];
  seedObjects: string[];
  /** Address `deal`/ephemeral funding impersonates; must be seeded. */
  whale?: string;
}

export const DEFAULT_CONFIG: SuiForgeConfig = {
  network: 'mainnet',
  port: 9000,
  seedAddresses: [],
  seedObjects: [],
};

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

const KNOWN_KEYS = new Set([
  'network',
  'checkpoint',
  'port',
  'seed_addresses',
  'seed_objects',
  'whale',
]);

const ADDRESS_RE = /^0x[0-9a-fA-F]{1,64}$/;

/** Strip a trailing `# comment`, respecting quoted strings. */
function stripComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") {
      quote = c;
    } else if (c === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

/** Bracket depth of `[`/`]` outside strings; used to join multiline arrays. */
function bracketDepth(s: string): number {
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '[') depth++;
    else if (c === ']') depth--;
  }
  return depth;
}

function parseString(raw: string, key: string, lineNo: number): string {
  const v = raw.trim();
  const m = /^"((?:[^"\\]|\\.)*)"$/.exec(v) ?? /^'([^']*)'$/.exec(v);
  if (!m) {
    throw new ConfigError(
      `suiforge.toml:${lineNo}: ${key} must be a quoted string, got: ${v}`,
    );
  }
  if (v.startsWith("'")) return m[1]; // TOML literal string: no escapes
  // TOML basic-string escapes. An unknown escape is an error, never a
  // silently dropped backslash (network = "main\\xnet" used to parse
  // as "mainxnet"); \\uXXXX / \\UXXXXXXXX decode properly.
  return m[1].replace(
    /\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)/g,
    (_all, esc: string) => {
      switch (esc) {
        case 'b': return '\b';
        case 't': return '\t';
        case 'n': return '\n';
        case 'f': return '\f';
        case 'r': return '\r';
        case '"': return '"';
        case '\\': return '\\';
        default: {
          if (esc[0] === 'u' || esc[0] === 'U') {
            const cp = parseInt(esc.slice(1), 16);
            if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
              throw new ConfigError(
                `suiforge.toml:${lineNo}: ${key} has invalid unicode escape \\${esc}`,
              );
            }
            return String.fromCodePoint(cp);
          }
          throw new ConfigError(
            `suiforge.toml:${lineNo}: ${key} has invalid escape \\${esc} ` +
              '(valid: \\b \\t \\n \\f \\r \\" \\\\ \\uXXXX \\UXXXXXXXX)',
          );
        }
      }
    },
  );
}

function parseInteger(raw: string, key: string, lineNo: number): number {
  const trimmed = raw.trim();
  // TOML decimal integer: optional sign, underscores only between
  // digits (9__000, _9000, 9000_ are not integers).
  if (!/^[+-]?\d(?:_?\d)*$/.test(trimmed)) {
    throw new ConfigError(
      `suiforge.toml:${lineNo}: ${key} must be an integer, got: ${trimmed}`,
    );
  }
  const v = trimmed.replace(/_/g, '');
  if (!/^[+-]?\d+$/.test(v)) {
    throw new ConfigError(
      `suiforge.toml:${lineNo}: ${key} must be an integer, got: ${raw.trim()}`,
    );
  }
  const n = Number(v);
  if (!Number.isSafeInteger(n)) {
    throw new ConfigError(`suiforge.toml:${lineNo}: ${key} is too large: ${v}`);
  }
  return n;
}

function parseStringArray(raw: string, key: string, lineNo: number): string[] {
  const v = raw.trim();
  if (!v.startsWith('[') || !v.endsWith(']')) {
    throw new ConfigError(
      `suiforge.toml:${lineNo}: ${key} must be an array of strings, got: ${v}`,
    );
  }
  const inner = v.slice(1, -1).trim();
  if (inner === '') return [];
  const items: string[] = [];
  let rest = inner;
  while (rest.length > 0) {
    const m = /^\s*("(?:[^"\\]|\\.)*"|'[^']*')\s*(,|$)/.exec(rest);
    if (!m) {
      throw new ConfigError(
        `suiforge.toml:${lineNo}: ${key} entries must be quoted strings, near: ${rest.slice(0, 40)}`,
      );
    }
    items.push(parseString(m[1], key, lineNo));
    rest = rest.slice(m[0].length);
    // A trailing comma leaves rest empty; a bare trailing comma was
    // consumed as the separator above, which is what TOML allows.
    if (rest.trim() === '') break;
  }
  return items;
}

function checkAddress(value: string, key: string, lineNo: number): string {
  if (!ADDRESS_RE.test(value)) {
    throw new ConfigError(
      `suiforge.toml:${lineNo}: ${key} entry is not a Sui address/object id (0x + hex): ${value}`,
    );
  }
  return value.toLowerCase();
}

/**
 * Parse suiforge.toml text into a config with defaults applied.
 * Throws ConfigError with a line number on any problem.
 */
export function parseConfig(text: string): SuiForgeConfig {
  const cfg: SuiForgeConfig = {
    ...DEFAULT_CONFIG,
    seedAddresses: [],
    seedObjects: [],
  };
  const seen = new Set<string>();

  // Join physical lines into logical lines (arrays may span lines).
  const physical = text.split(/\r?\n/);
  const logical: { text: string; lineNo: number }[] = [];
  let buf = '';
  let bufLine = 0;
  for (let i = 0; i < physical.length; i++) {
    const stripped = stripComment(physical[i]);
    if (buf === '') {
      if (stripped.trim() === '') continue;
      buf = stripped;
      bufLine = i + 1;
    } else {
      buf += '\n' + stripped;
    }
    if (bracketDepth(buf) <= 0) {
      logical.push({ text: buf, lineNo: bufLine });
      buf = '';
    }
  }
  if (buf !== '') {
    throw new ConfigError(`suiforge.toml:${bufLine}: unterminated array`);
  }

  for (const { text: line, lineNo } of logical) {
    const trimmed = line.trim();
    if (trimmed.startsWith('[')) {
      throw new ConfigError(
        `suiforge.toml:${lineNo}: sections are not supported; suiforge.toml is flat (network, checkpoint, port, seed_addresses, seed_objects, whale)`,
      );
    }
    const eq = trimmed.indexOf('=');
    if (eq === -1) {
      throw new ConfigError(
        `suiforge.toml:${lineNo}: expected key = value, got: ${trimmed}`,
      );
    }
    const key = trimmed.slice(0, eq).trim();
    const rawValue = trimmed.slice(eq + 1);
    if (!KNOWN_KEYS.has(key)) {
      throw new ConfigError(
        `suiforge.toml:${lineNo}: unknown key "${key}" (known: ${[...KNOWN_KEYS].join(', ')})`,
      );
    }
    if (seen.has(key)) {
      throw new ConfigError(`suiforge.toml:${lineNo}: duplicate key "${key}"`);
    }
    seen.add(key);

    switch (key) {
      case 'network': {
        cfg.network = parseString(rawValue, key, lineNo);
        if (cfg.network === '') {
          throw new ConfigError(`suiforge.toml:${lineNo}: network must not be empty`);
        }
        break;
      }
      case 'checkpoint': {
        const n = parseInteger(rawValue, key, lineNo);
        if (n <= 0) {
          throw new ConfigError(
            `suiforge.toml:${lineNo}: checkpoint must be positive (> 0), got ${n}; ` +
              'omit checkpoint to fork the latest checkpoint',
          );
        }
        cfg.checkpoint = n;
        break;
      }
      case 'port': {
        const n = parseInteger(rawValue, key, lineNo);
        if (n < 1 || n > 65535) {
          throw new ConfigError(
            `suiforge.toml:${lineNo}: port must be 1-65535, got ${n}`,
          );
        }
        cfg.port = n;
        break;
      }
      case 'seed_addresses':
        cfg.seedAddresses = parseStringArray(rawValue, key, lineNo).map((a) =>
          checkAddress(a, key, lineNo),
        );
        break;
      case 'seed_objects':
        cfg.seedObjects = parseStringArray(rawValue, key, lineNo).map((a) =>
          checkAddress(a, key, lineNo),
        );
        break;
      case 'whale':
        cfg.whale = checkAddress(parseString(rawValue, key, lineNo), key, lineNo);
        break;
    }
  }
  return cfg;
}

/** Render a config back to suiforge.toml text (used by `suiforge init`). */
export function renderConfig(cfg: SuiForgeConfig): string {
  // JSON.stringify produces a TOML-compatible basic string for the
  // values a config can hold (quotes/backslashes/control chars are
  // escaped, never raw): an unescaped render let a crafted network
  // value inject extra config lines on round-trip.
  const str = (x: string) => JSON.stringify(x);
  const arr = (xs: string[]) =>
    xs.length === 0 ? '[]' : `[${xs.map(str).join(', ')}]`;
  const lines = [
    '# SuiForge — exact state, exact execution.',
    '# Not exact network, time, randomness, or economics.',
    `network = ${str(cfg.network)}`,
  ];
  if (cfg.checkpoint !== undefined) lines.push(`checkpoint = ${cfg.checkpoint}`);
  else lines.push('# checkpoint = 354795672   # pin for reproducible reports');
  lines.push(`port = ${cfg.port}`);
  lines.push(`seed_addresses = ${arr(cfg.seedAddresses)}`);
  lines.push(`seed_objects = ${arr(cfg.seedObjects)}`);
  if (cfg.whale) lines.push(`whale = ${str(cfg.whale)}`);
  else lines.push('# whale = "0x..."   # seeded address deal/ephemeral fund from');
  return lines.join('\n') + '\n';
}

export interface LoadedConfig {
  config: SuiForgeConfig;
  /** Absolute path of suiforge.toml, or null when defaults are in use. */
  configPath: string | null;
  /** <cwd>/.suiforge */
  stateDir: string;
  dataDir: string;
  runsDir: string;
  binDir: string;
}

/** Load <cwd>/suiforge.toml if present; otherwise defaults (configPath null). */
export function loadConfig(cwd: string): LoadedConfig {
  const configPath = join(cwd, 'suiforge.toml');
  const stateDir = join(cwd, '.suiforge');
  const base = {
    stateDir,
    dataDir: join(stateDir, 'data'),
    runsDir: join(stateDir, 'runs'),
    binDir: join(stateDir, 'bin'),
  };
  // lstat, not existsSync: a dangling suiforge.toml symlink is NOT an
  // absent config — silently falling back to defaults (unpinned,
  // unseeded mainnet) is exactly the wrong fork. A directory/FIFO in
  // its place is likewise a config error (exit 2), not an EISDIR
  // infra crash or a blocking read. A symlink to a regular file is
  // followed (a legitimate shared config).
  let lst;
  try {
    lst = lstatSync(configPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return {
        config: { ...DEFAULT_CONFIG, seedAddresses: [], seedObjects: [] },
        configPath: null,
        ...base,
      };
    }
    throw new ConfigError(
      `suiforge.toml is unreadable (${configPath}): ${(err as Error).message}`,
    );
  }
  let isFile = lst.isFile();
  if (lst.isSymbolicLink()) {
    try {
      isFile = statSync(configPath).isFile();
    } catch {
      throw new ConfigError(
        `suiforge.toml is a dangling symlink (${configPath}); ` +
          'fix the link or remove it — refusing to fall back to defaults',
      );
    }
  }
  if (!isFile) {
    throw new ConfigError(
      `suiforge.toml is not a regular file (${configPath})`,
    );
  }
  let text: string;
  try {
    text = readFileSync(configPath, 'utf8');
  } catch (err) {
    throw new ConfigError(
      `suiforge.toml is unreadable (${configPath}): ${(err as Error).message}`,
    );
  }
  return { config: parseConfig(text), configPath, ...base };
}
