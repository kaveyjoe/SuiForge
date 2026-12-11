# Security model — loopback, replay, keys, and consent

ForkSUI lets you execute transactions as any address against a copy of
mainnet state. That power is safe only because of where it runs and what
it refuses to touch. This document states the safety rails, why each one
exists, and — just as important — what they do **not** protect against.

The one-sentence version: **the fork keeps mainnet chain identity, so
ForkSUI only ever talks to a loopback endpoint, never loads a real key,
and never lets the Sui CLI publish against the fork.**

## The replay hazard (why all of this exists)

A fork is not a separate network with its own chain-id. Sui transaction
data carries no chain-id, and the fork deliberately keeps mainnet chain
identity so that real packages, objects, and linkage behave identically.
The consequence: **a transaction built for the fork is replay-shaped for
mainnet.** If fork transactions could reach a real fullnode — or if a
real key signed a fork transaction that then leaked — the same bytes
could be valid on the real network wherever the referenced object
versions still line up.

Impersonation makes this sharper, not softer. Fork execution uses empty
signatures (`signatures: []`): the fork skips signature verification for
the asserted sender. On mainnet those same bytes would fail signature
checks — but a *signed* fork transaction (e.g. built by a wallet or CLI
that believes it is talking to mainnet) is a different story. The rails
below exist so that situation cannot arise through ForkSUI.

## Rail 1: loopback only, mainnet refused

- The engine only ever binds a loopback address: `127.0.0.1` by default,
  or `localhost` / `::1` when explicitly requested. There is no host
  configuration key that can widen this; a non-loopback bind address is
  refused in the engine adapter's constructor, before anything is
  spawned.
- Every SDK/CLI entry point asserts the RPC endpoint is loopback
  **before** a client exists and before any transaction can be built or
  sent. `createFork({ rpcUrl })` in attach mode runs
  `assertLoopbackRpc` first; owned mode asserts the engine's own URL.
- The allowlist is exactly `127.0.0.1`, `localhost`, `::1` over
  http/https. Mainnet fullnodes, LAN addresses, `0.0.0.0`, other
  `127.0.0.0/8` addresses, non-http schemes, and unparseable input are
  all refused with `MainnetRefusalError`. There is no override flag.
- This is covered by a regression test: pointing the SDK at
  `https://fullnode.mainnet.sui.io:443` must refuse and send zero
  transactions. `forksui doctor` also checks the configured port's
  loopback binding.

What this does not do: it does not stop *other* tools on your machine
from talking to mainnet, and it does not make a fork endpoint safe to
expose. Do not port-forward, tunnel, or reverse-proxy a fork RPC to
anyone else — whoever can reach it can impersonate any address on your
fork copy. Loopback is the boundary; keep it that way.

## Rail 2: no real keys, ever

- Impersonation needs no keystore, and ForkSUI never loads one. There is
  no code path that reads `~/.sui/sui_config`, a mnemonic, or a private
  key, and no signing operation: execution is empty-signature against
  the fork.
- Keep it that way in your own PoC code. Do not import a real keypair
  "just to sign one transaction properly" — on a fork there is nothing
  to sign properly, and a signed fork transaction is exactly the replay
  artifact Rail 1 exists to prevent. Ephemeral attacker addresses are
  fresh random addresses funded from a seeded whale; they have no keys
  and need none.
- If a tool asks you to connect a wallet to the fork, stop. Wallets
  hardcode networks; ForkSUI makes no wallet-connectivity claim in
  0.1.0.

## Rail 3: `Published.toml` protection

Never run `sui client publish` or `sui client upgrade` against a fork.
The Sui CLI believes the fork *is* mainnet (same chain identity) and can
overwrite your real `Published.toml` `[mainnet]` entry — corrupting your
mainnet deployment record while you think you are touching only a local
fork. It can also try to spend real gas if pointed at a real endpoint.

ForkSUI's publish path is built to make this unnecessary and to catch
accidents:

- The Sui CLI is used as a **compiler only**:
  `sui move build --dump-bytecode-as-base64 --no-tree-shaking
  --build-env mainnet`. `--no-tree-shaking` matters: tree-shaking makes
  RPC calls, and a compiler invocation from ForkSUI must never talk to a
  network endpoint. (`--build-env mainnet` is retried without the flag
  only when an older CLI rejects it; real compile errors surface.)
- The Publish/Upgrade PTB is built and submitted by ForkSUI itself, over
  the fork's loopback gRPC endpoint, via empty-signature execution.
- Publish records go to `.forksui/Pub.fork.toml` **only**. Nothing in
  the publish path reads or writes `Published.toml` as a record.
- As a guard, `buildPackage()` hashes `<package>/Published.toml` before
  and after compilation and **throws if compilation created or modified
  it**, telling you to restore it from version control and report the
  incident. This turns a silent corruption into a loud failure.
- A package published on the fork exists only on the fork. Its ID,
  versions, and digests are fork-local artifacts (fidelity N9) — do not
  commit `.forksui/Pub.fork.toml` as a deployment record.

## Rail 4: engine binary integrity

`forksui engine pull` downloads Mysten's `sui-fork` binary from the
digest-pinned `mysten/sui-tools:mainnet-v1.85.3` image layer over the
Docker Hub registry API (no Docker required) and verifies sha256 before
installing: on amd64, both the manifest digest and the layer digest are
checked against the pin, and a moved tag is refused rather than
installed. Honest caveat: arm64 uses the `-arm64` tag suffix and its
digests are **not pinned yet** — layers are checked against their own
manifest digests only. `forksui doctor` reports binary format/arch and
version so a wrong-arch or non-runnable binary is flagged instead of
failing mysteriously (see
[troubleshooting.md](troubleshooting.md#engine-pull-succeeded-but-the-binary-will-not-run-macos--wrong-arch)).

Engine discovery order: explicit path, `$FORKSUI_ENGINE`,
`.forksui/bin/sui-fork`, `~/.forksui/bin/sui-fork`, `sui-fork` on
`PATH`. A named-but-broken binary (`$FORKSUI_ENGINE` set but not
executable) is reported broken rather than silently falling through to a
different binary — running a different engine than the one you named
would invalidate the pin your report quotes.

## Impersonation and consent

Impersonation manufactures consent (fidelity N7). `fork.as(addr)` can act
as a multisig, a zkLogin account, a timelock, or an UpgradeCap holder,
because no signature, proof, threshold, or waiting period is checked —
only Move-level ownership/capability semantics for the asserted sender.

Rules that follow:

- **Setup vs. exploit is a claim you make.** Tag phases honestly
  (`fork.phase('setup')` / `fork.phase('exploit')`). The taint journal
  records every impersonate/deal/warp/advance and every impersonated
  execute with its phase; the stamp and the report watermark are graded
  from that journal, fail-closed. See [fidelity.md](fidelity.md).
- **List impersonated addresses in anything you file.** The report does
  this from the taint log; if the log does not name them, the report is
  incomplete.
- **Impersonating a victim to arrange a position is setup; impersonating
  them as the attack is RED.** If the exploit only works when the victim
  signs something they would never sign, you have a payout path, not a
  permissionless exploit.
- **Never impersonate on mainnet tooling.** There is no legitimate
  reason to point empty-signature execution at anything but your local
  fork — and ForkSUI's loopback rail means you cannot do it through
  ForkSUI anyway. Do not try to route around it.

## What ForkSUI does not protect against

- **Your own code.** A PoC script is arbitrary Node.js running with your
  privileges. ForkSUI cannot stop it from reading files, calling
  mainnet RPCs directly, or signing with a key you hand it. Review PoCs
  you did not write before running them, exactly as you would any
  exploit code.
- **A compromised or malicious engine binary** supplied via
  `$FORKSUI_ENGINE`/`PATH`. The pin protects the `engine pull` path on
  amd64; a binary you supply yourself is your responsibility.
- **Network exposure you create.** Tunnels, port forwards, shared CI
  runners, and `0.0.0.0` proxies in front of the fork RPC all defeat the
  loopback boundary. The fork RPC is an unauthenticated impersonation
  endpoint for whoever can reach it.
- **Fork artifacts quoted as mainnet facts.** Post-fork digests,
  versions, checkpoints, validator reads, and randomness outcomes are
  not mainnet evidence (N2/N4/N9). The report footer says so; do not
  strip it when filing.
- **Stale-pin filings.** A PoC against an old checkpoint may already be
  fixed, drained, or reconfigured on mainnet (N10). Re-pin and rerun
  before filing; the stamp downgrades stale pins to YELLOW for this
  reason.

## Checklist before filing a fork PoC

1. Stamp is GREEN, or YELLOW with every setup cheatcode explained as
   permissionlessly obtainable. RED is labelled path-only.
2. Pin is fresh (re-pinned and rerun, not just re-stamped).
3. Impersonated addresses are listed; none of them is load-bearing in
   the exploit phase unless the report says so.
4. No balance/drain claim rests on an unseeded enumeration (N8).
5. Nothing in the report quotes fork-local digests/checkpoints,
   validator data, or randomness outcomes as mainnet facts.
6. `Published.toml` in any package you published from is untouched
   (`git status` clean); fork publish records stayed in
   `.forksui/Pub.fork.toml`.
7. The fidelity footer is intact in the filed report.

## See also

- [fidelity.md](fidelity.md) — guarantees, non-guarantees, stamp
  grading.
- [troubleshooting.md](troubleshooting.md) — `MainnetRefusalError`,
  `Published.toml` guard trips, port conflicts, engine arch problems.
- [faq.md](faq.md) — publish, deal/minting, macOS, npm status.
