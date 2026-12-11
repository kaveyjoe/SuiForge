# move-counter — acceptance checklist

Verification checklist for the ForkSUI worked example in this directory:
publish a brand-new Move package (`sources/counter.move`) onto a
checkpoint-pinned mainnet fork and drive it against real mainnet state
(Clock `0x6`, real forked SUI coins) via `counter.fork.js`.

A run is **accepted** only when every required item below is checked with
verbatim evidence attached (§8). A skipped test is not a pass. A blocked
run is not a pass and not a fail — record it with the template in §9.

What a full pass proves: compiler-only build, Publish PTB on forked
mainnet state, shared-object create/increment, Move abort assertion,
Clock read + warp delta, and deposit of real forked SUI into
new-package state — with `Published.toml` untouched throughout.

What it does **not** prove: anything permissionless. The actor is
impersonated and the clock is warped, all in `setup` phase. The
published package ID, counter ID, object versions and digests are
fork-local artifacts. Exact state, exact execution — not exact
network, time, randomness, or economics.

---

## 0. Preconditions (record each, verbatim)

- [ ] Working directory is the ForkSUI product root; `node --version`
      satisfies `engines` in `package.json` (`>=20`).
- [ ] A `sui` CLI is discoverable (PATH, or `FORKSUI_SUI=/path/to/sui`);
      record `sui --version`. It is used as **compiler only**
      (`sui move build`). `sui client publish` / `sui client upgrade`
      must never appear in any command, journal entry, or shell history
      for this run — the fork keeps mainnet chain identity, so the CLI
      would believe it is publishing to mainnet.
- [ ] Fork engine available (`forksui engine pull`, or
      `FORKSUI_ENGINE=/path/to/sui-fork` for the e2e test); record
      `forksui doctor` / engine version output.
- [ ] Pin: checkpoint **354795672** (the Gate0 pin the example's seeded
      actor was verified at). If you re-pin, record the new checkpoint
      and re-verify the actor is seeded and funded there — do not reuse
      the expectations below blindly.
- [ ] Seeded actor: `0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f`
      (default in `counter.fork.js`; override via `FORKSUI_ACTOR=0x…`)
      listed in `seed_addresses` in `forksui.toml` **before** fork start.
      Enumeration/balances on the fork are seed-bounded; an unseeded
      actor fails preflight, which is a setup error, not a product fail.

## 1. `Published.toml` hash — before

The example ships **without** a `Published.toml`. That absence is part
of the state under test: nothing in the run may create one, and if a
real one exists (e.g. in a copied package), nothing may modify it.
`buildPackage()` hash-guards it internally during compilation and
throws if the compiler created/modified it; this external check covers
the whole run (build + publish + test).

- [ ] Record the before-state, from the product root:

  ```sh
  if [ -f examples/move-counter/Published.toml ]; then
    shasum -a 256 examples/move-counter/Published.toml
  else
    echo "ABSENT examples/move-counter/Published.toml"
  fi
  ```

- [ ] Paste the output verbatim into the evidence block (§8) as
      `published_toml_before`. `ABSENT` is the expected value for the
      shipped example.

## 2. Build

- [ ] `npm run build` (TypeScript → `dist/`) exits 0. A Vite-style
      silent type error must not ship: any `tsc` error is a blocker.
- [ ] Move package compiles via `buildPackage()`
      (`sui move build --dump-bytecode-as-base64 --no-tree-shaking
      --build-env mainnet`, retrying without `--build-env` only if the
      installed CLI rejects the flag):
  - [ ] exactly **1 module** (`counter`);
  - [ ] dependencies include the Sui framework `0x…02` (and MoveStdlib
        `0x…01`) — linkage against mainnet framework addresses, no git
        dependency fetch (edition 2024 implicit framework; offline OK);
  - [ ] package digest is 32 bytes; record `digestHex` verbatim (do
        not assert a fixed value — it may legitimately vary with
        compiler version);
  - [ ] record whether `--build-env mainnet` was accepted
        (`usedBuildEnv`) and the `suiBin` path actually used.
- [ ] Unit/real-compiler tests pass:
      `node --test test/move.test.mjs` exits 0, including
      "real compiler builds examples/move-counter" (not skipped — a
      skip means no sui CLI was discoverable; that is BLOCKED, §9) and
      the hash-guard negative test (mock compiler corrupting
      `Published.toml` must make `buildPackage()` throw).
- [ ] `Published.toml` hash re-checked after build: identical to §1.

## 3. Fork start

```sh
forksui init --checkpoint 354795672
# forksui.toml: seed_addresses = ["0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f"]
forksui start
forksui status
```

- [ ] `forksui status` shows `forkedAtCheckpoint` = **354795672** and a
      loopback RPC URL (`127.0.0.1` / `localhost` / `::1` only — a
      non-loopback or mainnet RPC must be refused, never used).
- [ ] Record epoch and fork timestamp from status verbatim. (Warp later
      moves the Clock only; epoch/validators/rewards do not move, and
      no acceptance item may claim they did.)

## 4. Publish on fork

Run: `forksui test examples/move-counter`
(or the e2e harness: `FORKSUI_E2E=1 FORKSUI_ENGINE=<path> node --test test/move.test.mjs`).

- [ ] Preflight passes: actor holds > 0 SUI coin objects totalling
      > 1,000,000 MIST (gas + deposit). Record coin count/total from
      the failure message if it trips — that is BLOCKED (unseeded /
      unfunded actor), not FAIL.
- [ ] Publish succeeds via ForkSUI's own Publish PTB
      (`tx.publish({modules, dependencies})` + UpgradeCap transfer,
      executed with empty signatures as the impersonated actor):
  - [ ] `packageId` matches `/^0x[0-9a-f]{64}$/`;
  - [ ] `upgradeCapId` matches `/^0x[0-9a-f]{64}$/` and is owned by the
        actor (a `::package::UpgradeCap` in created objects);
  - [ ] publish digest present; log line
        `[move-counter] published packageId=… digest=…` captured verbatim;
  - [ ] package object discovered from effects as PACKAGE_WRITE /
        Immutable owner — never guessed from position.
- [ ] Publish recorded in `.forksui/Pub.fork.toml` as a `[[publish]]`
      entry with `package`, `package_dir`, `package_id`,
      `upgrade_cap_id`, `publisher`, `digest`, `build_digest`,
      `fork_rpc`, `forked_at_checkpoint`, `published_at`, and the
      fork-local note. Paste the entry verbatim into evidence.
- [ ] `Published.toml` hash re-checked after publish: identical to §1.

## 5. Create / increment / abort

State is asserted from the Counter object's BCS
(UID 32 B ‖ `value` u64 ‖ vault `Balance<SUI>` u64 ‖ `deposits` u64 ‖
`last_timestamp_ms` u64), not from return values alone.

- [ ] `create` emits `::counter::CounterCreated`; a created object of
      type `…::counter::Counter` is found in effects; fresh state:
      `value = 0`, `vaultBalance = 0`.
- [ ] `increment` (+1) emits `::counter::Incremented`.
- [ ] `increment_by(41)` emits `::counter::Incremented`; state
      `value = 42`.
- [ ] **Abort:** `increment_by(0)` aborts with `EZeroAmount`, code
      **0**, asserted via `expectAbort(…, 0)` (a success, or an abort
      with any other code, is a FAIL). State re-read afterwards:
      `value` still **42** — the aborted tx changed nothing.

Note: the shipped test asserts event *types* (`expectEvent` substring)
and object state; it does not decode event payload fields. Do not claim
payload-level verification in evidence unless you actually added it.

## 6. Clock + warp

- [ ] `record_timestamp(counter, 0x6)` emits
      `::counter::TimestampRecorded`; `last_timestamp_ms > 0` — the
      real mainnet Clock object was read.
- [ ] `fork.warp(3600)`, then `record_timestamp` again; delta
      `ts2 − ts1` is within **[3,599,000 , 3,605,000] ms**. Record both
      timestamps and the delta verbatim.
- [ ] Evidence wording claims Clock control only. Any claim that epoch,
      validator set, rewards, or randomness moved is a FAIL of the
      report, whatever the test did.

## 7. Deposit real SUI + zero-deposit abort

- [ ] `deposit` with a coin split from the actor's gas coin
      (`tx.splitCoins(tx.gas, [1_000_000])` — real forked-mainnet SUI
      from the actor's actual mainnet coin objects) emits
      `::counter::Deposited`; state: `vaultBalance = 1,000,000` MIST
      (0.001 SUI), `deposits = 1`, `value` still **42**.
- [ ] **Abort:** `deposit` of a zero-value coin aborts `EZeroAmount`,
      code **0**, via `expectAbort(…, 0)`.
- [ ] Final log line captured verbatim:
      `[move-counter] OK package=… counter=… value=42 vault=1000000 MIST clockDeltaMs=…`
- [ ] Test runner reports the example passing (`✓ …` / `[PASS] …`,
      `1/1 passed` for this directory alone) and the process exit code
      is **0**. Record the run-record and report paths printed by the
      CLI (`.forksui/runs/<id>.json` + `.md`).
- [ ] `Published.toml` hash re-checked after the full run: identical
      to §1. Any difference — created, modified, or deleted — is a
      **FAIL** regardless of test outcome; restore it from version
      control and report the incident, do not just re-run.
- [ ] Cleanup: `forksui stop`. `build/` under the example is generated
      and disposable; `.forksui/` artifacts (incl. `Pub.fork.toml`) are
      fork-local and must not be committed as deployment records.

## 8. Mainnet-equivalence stamp expectation

The whole example runs in `setup` phase (`fork.phase('setup')`, never
switched to `exploit`), with an impersonated actor and one warp.
Expected taint: `impersonate` (setup, once), `execute` (setup, many),
`warp +3600s` (setup, once). No `deal`, no `advance`. Runner
snapshot/revert entries, if present, are neutral housekeeping.

- [ ] Stamp is **🟡 YELLOW** — never GREEN (that would falsely claim a
      permissionless proof) and not RED (no cheatcode is inside an
      exploit phase; RED means phase tagging broke — investigate).
- [ ] Reasons include, in substance:
      setup-phase `impersonate`, setup-phase `warp`, and
      "no exploit-phase steps recorded".
- [ ] If the stamp is computed with pin age supplied
      (`checkpointAgeMs` / `pinnedAt`), a stale-pin reason (> 24 h) is
      also expected at checkpoint 354795672 and is **not** a failure —
      still YELLOW. Its absence when no age was supplied is likewise
      fine; record which inputs were used.
- [ ] Until stamp integration lands in CLI output / run record / report
      header, compute it from the run record's `taint` and paste the
      output verbatim; absence from CLI output alone is an integration
      gap to note, not an example failure:

  ```sh
  node -e "
  import('./dist/stamp/index.js').then(async (m) => {
    const fs = await import('node:fs');
    const rec = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
    console.log(m.formatStamp(m.computeStamp(rec.taint)));
  });" .forksui/runs/<run-id>.json
  ```

## 9. Verbatim evidence format

Attach one evidence block per acceptance run. Copy output exactly —
no paraphrase, no reconstructed digests, no expected values pasted as
actuals. Mark anything not run as `NOT RUN`, never leave it blank.

```markdown
### move-counter acceptance evidence — <YYYY-MM-DD HH:MM TZ>
- verdict: PASS | FAIL | BLOCKED
- checkpoint pin: 354795672 (forkedAtCheckpoint actual: <verbatim>)
- node: <node --version> · sui: <sui --version> (<suiBin path>) · engine: <version/path>
- actor: 0x… (seeded: yes/no)
- published_toml_before: ABSENT | sha256:<hash>
- published_toml_after_build: <same format>
- published_toml_after_run: <same format>
- build: modules=1 deps=<verbatim> digestHex=<verbatim> usedBuildEnv=<true|false>
- packageId: 0x… · upgradeCapId: 0x… · publish digest: <verbatim>
- counterId: 0x… · value=42 · vault=1000000 MIST · deposits=1
- clock: ts1=<ms> ts2=<ms> deltaMs=<ms>
- aborts: increment_by(0) code 0 · deposit(0) code 0
- stamp: <verbatim formatStamp output, all lines>
- run record: .forksui/runs/<id>.json · report: .forksui/runs/<id>.md

Commands (each with exit code) and full stdout/stderr, verbatim:
$ <command>            # exit <n>
<verbatim output>
```

## 10. Honest blocked-state template

If any precondition or stage cannot run (no sui CLI, engine missing,
actor unseeded/unfunded, port conflict, fork won't start, …), stop and
record BLOCKED. Do not downgrade assertions, substitute a localnet or
mock, or report partial stages as a pass.

```markdown
### move-counter — BLOCKED at <stage: build|fork-start|publish|create|increment|abort|clock|deposit|stamp>
- date/time + timezone:
- checkpoint pin attempted: 354795672
- exact command:
- exit code:
- verbatim error output:
  <paste exactly; truncate only with "[truncated]" marked>
- proven so far (stages with evidence): <list, or "none">
- NOT proven: <everything downstream of the block>
- published_toml state at block: ABSENT | sha256:<hash> (unchanged from before: yes/no)
- root cause (only if evidenced; else "unknown"):
- unblocker + owner: <exact thing needed, e.g. "install sui CLI / set FORKSUI_SUI", "seed actor in forksui.toml and restart fork", "forksui engine pull">
- retry command once unblocked:
```

Common blocks and their honest classification:

| Symptom | Classification | Unblocker |
|---|---|---|
| `no sui CLI found` / real-compiler test skipped | BLOCKED (build) | install Sui CLI or set `FORKSUI_SUI` |
| engine binary not found / fork won't start | BLOCKED (fork-start) | `forksui engine pull` or `FORKSUI_ENGINE=<path>` |
| preflight: actor has 0 coins / ≤ 1,000,000 MIST | BLOCKED (publish) | seed actor before start, or `FORKSUI_ACTOR` to a seeded funded address |
| e2e test skipped (`FORKSUI_E2E` unset) | NOT RUN — not a pass | re-run with `FORKSUI_E2E=1` |
| abort code ≠ 0, value ≠ 42, vault ≠ 1,000,000, clock delta out of range | FAIL | fix code/example; re-run whole checklist |
| `Published.toml` created/modified/deleted | FAIL (safety) | restore from VCS, report, then re-run |
| stamp GREEN, or RED with all-setup taint | FAIL (stamp/phase tagging) | fix taint/phase/stamp; re-run |

## Sign-off

| Section | PASS / FAIL / BLOCKED / NOT RUN | Evidence ref |
|---|---|---|
| 0 Preconditions | | |
| 1–2 Hash-before + build | | |
| 3 Fork start | | |
| 4 Publish on fork | | |
| 5 Create / increment / abort | | |
| 6 Clock + warp | | |
| 7 Deposit + zero-deposit abort | | |
| 8 Stamp = 🟡 YELLOW | | |
| `Published.toml` untouched end-to-end | | |

Overall acceptance requires every row PASS with §9 evidence attached.
Any FAIL or BLOCKED row means **not accepted** — say so plainly, with
the fence named.
