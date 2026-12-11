# Security Policy

SuiForge is a security-research tool that deliberately does dangerous-looking
things on a **local** fork: impersonation without signatures, clock warping,
and publishing attacker packages. Its safety model rests on one boundary —
**the fork is loopback-only and never touches real keys or real funds.**
Reports that break that boundary are the highest priority.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ Yes — fixes land on `main` and in the next 0.1.x / 0.2.0 release |
| < 0.1.0 | ❌ No (pre-release builds) |

SuiForge is pre-1.0. The engine pin (`sui-fork 1.85.3`,
`mysten/sui-tools:mainnet-v1.85.3`) is part of the supported configuration;
running a different engine binary via `SUIFORGE_ENGINE` is at your own risk.

## Reporting a vulnerability

Please report privately first:

1. **Preferred:** GitHub private vulnerability reporting —
   <https://github.com/kaveyjoe/SuiForge/security/advisories/new>
   (Security tab → "Report a vulnerability").
2. If private reporting is unavailable to you, open a GitHub issue at
   <https://github.com/kaveyjoe/SuiForge/issues> with the minimum detail
   needed to make contact, and **no exploit details, keys, or live-target
   information** in the public issue. We will move it to a private advisory.

Please include: SuiForge version (`suiforge --version`), engine version
(`suiforge engine status`), OS/Node version, the pinned checkpoint, and a
minimal reproduction (a `*.fork.js` test is ideal). **Never include a real
private key, mnemonic, or keystore file in a report** — redact addresses
you do not want public.

What counts as a SuiForge vulnerability (examples):

- Any path that sends a transaction to a non-loopback endpoint, or bypasses
  the `MainnetRefusalError` loopback guard.
- Any path that loads, reads, or leaks real keystore keys or mnemonics.
- `suiforge publish` writing to a real `Published.toml` / `Move.lock`
  mainnet entry, or publishing anywhere but the local fork.
- Engine-pull accepting a binary whose sha256 does not match the pin.
- Report/stamp output that marks a privileged exploit GREEN (fail-open
  watermarking) — fidelity honesty is a security property of this tool.
- Path traversal or arbitrary file write via config, templates, or run
  records.

Out of scope: vulnerabilities in upstream `sui-fork`/Simulacrum or
`@mysten/sui` themselves (report those to Mysten Labs — see
[NOTICE.md](NOTICE.md)); bugs in third-party protocols you test with
SuiForge (report those to the protocol / its bounty programme, responsibly);
and the documented fork non-guarantees (no epoch advance, fictional
validator set, frozen randomness, seed-bounded enumeration) — those are
known limitations listed in the README, not vulnerabilities, unless
SuiForge claims otherwise somewhere. If it does, that wording bug *is*
reportable.

## Disclosure

We aim to acknowledge within 7 days and to ship or document a fix before
public disclosure. Please give us a reasonable window (90 days is the
default ask) before publishing details. Credit is given in the changelog
and advisory unless you prefer anonymity.

## Safety note for users — read this

- **Never use real keys with SuiForge.** Impersonation needs no keystore and
  SuiForge never loads one. The fork keeps mainnet chain identity, so a
  transaction built for the fork is replay-shaped for mainnet. Keep real
  keys, mnemonics, and funded wallets entirely away from fork tooling.
- **Never run `sui client publish` / `sui client upgrade` against a fork.**
  The Sui CLI believes the fork *is* mainnet and can overwrite your real
  `Published.toml` `[mainnet]` entry. Use `suiforge publish` (compiler-only
  build, fork-local record in `.suiforge/Pub.fork.toml`).
- **Loopback only.** If SuiForge ever offers to talk to a non-loopback RPC
  endpoint, stop and report it — that is a bug, not a feature.
- Fork results are evidence about a pinned checkpoint, not a guarantee
  about mainnet: exact state, exact execution — not exact network, time,
  randomness, or economics.
