# ForkSUI fidelity audit — wording vs DECISION.md §3

> **Status note (added after integration, 2026-12-11):** this is a
> historical audit snapshot of the pre-integration surfaces listed
> below, kept verbatim as the record of what was found. It is **not**
> the current fidelity contract — that is [fidelity.md](fidelity.md)
> (guarantees G1–G9, non-guarantees N1–N12, stamp grading), with
> [security.md](security.md) for the safety rails. Since the audit, the
> headline overclaim (F-01) was fixed, the GREEN/YELLOW/RED stamp was
> wired into CLI test/run output, run-record JSON, the report header,
> and the README (F-04), and the report watermark was made fail-closed
> for `epoch`/`randomness`/`validator-read` and unknown exploit-phase
> kinds (F-05). Remaining findings — including F-02 (the mandatory
> sentence is still not verbatim in the README/CLI banner) and the
> medium/low precision items — stand as listed until a follow-up audit
> closes them; line references below describe the audited snapshot, not
> necessarily the current files.

Auditor: engineer #26. Date: 2026-12-11.
Scope audited (wording only; no audited file was edited):
`README.md`, `src/report/index.ts`, `src/cli/main.ts`,
`examples/basic.fork.js`, `examples/impersonate-warp.fork.js`,
`examples/move-counter/{README.md,counter.fork.js,Move.toml,sources/counter.move}`,
`templates/attacker-package/{README.md,Move.toml,sources/attacker.move}`.
Generated `examples/move-counter/build/**` excluded.
Reference: `~/workspace/forksui/DECISION.md` §3 (fidelity contract),
plus `CONTRACTS.md` §H for the stamp requirement (stamp must appear in
CLI test output, run-record JSON, and report header).

## Verdict

**Not yet compliant.** The report footer is the one surface that carries
the mandatory wording verbatim and all of N1–N12. The README headline
commits the exact overclaim §3 forbids ("an exact mainnet fork"), the
CLI banner is truncated to half the mandatory sentence, and the
green/yellow/red mainnet-equivalence stamp appears **nowhere** in the
audited surfaces. No instance of "perfect" and no affirmative
"mainnet pass" / "works on mainnet" claim was found in scope — the only
"works on mainnet" occurrences are inside the negated "lie we never
tell" (README.md:40, src/report/index.ts:127), which is correct usage.

Severity key: **High** = tells the §3 lie or breaks a mandatory-wording
rule; **Medium** = overclaim/inconsistency a hunter could rely on;
**Low** = imprecision, partial lists, or copy-paste risk.

## 1. Mandatory sentence

DECISION §3 mandates, in README, CLI banner, and report footer:

> ForkSUI is an execution-and-state fork, not a network fork. "Exact"
> only ever with its object: exact state, exact execution — not exact
> network, time, randomness, or economics.

| Surface | Present verbatim? | Evidence |
|---|---|---|
| README.md | **No** — split and paraphrased | README.md:12 has only the second clause as a blockquote; README.md:15–17 reorders it and inserts a word: `"Exact" only ever appears with its object.` |
| CLI banner | **No** — truncated | src/cli/main.ts:48–49 `FIDELITY_BANNER` is only `Exact state, exact execution — not exact network, time, randomness, or economics.` The first two sentences are missing everywhere in the CLI. |
| Report footer | **Yes** | src/report/index.ts:84–86, always emitted last (src/report/index.ts:517). This is the reference implementation. |
| examples/, templates/ | Short form only (not mandatory there) | examples/move-counter/README.md:47, examples/move-counter/counter.fork.js:20, templates/attacker-package/README.md:10, templates/attacker-package/sources/attacker.move:6 carry only the second clause; examples/basic.fork.js and examples/impersonate-warp.fork.js carry no fidelity line at all. Acceptable per §3, but see F-14. |

## 2. Non-guarantees N1–N12

| Surface | N1–N12 coverage |
|---|---|
| README.md:44–74 | All 12 present in substance, numbered 1–12 (not labelled N1–N12). Two deviations: F-07 (N8 loud-error duty omitted), and the list is not cross-referenced to report N-labels. |
| src/report/index.ts:99–125 | All 12 present and labelled N1–N12 in every report. Deviations: F-08 (N7), F-09 (N8). |
| src/cli/main.ts | None printed. §3 requires N1–N12 in every *report*, not the CLI — but README.md:280–281 falsely claims the start banner carries them (F-03). |
| examples/, templates/ | Partial, correctly scoped as reminders: templates/attacker-package/README.md:40–51 covers N3/N4/N7/N8 (+N12 at :18–23); examples/impersonate-warp.fork.js:15–18 (N8), :75–87 (N3); examples/move-counter/README.md:45–52 (N7/N9 + warp). Missing everywhere in examples/templates: N1, N2, N5, N6, N10, N11 (except Walrus inside the template warp bullet). Fine as reminders; risky only if read as exhaustive (F-14). |

Guarantees G1–G9: README.md:19–36 covers G1–G7 in substance and omits
G8/G9 (publish/upgrade, attacker package) — consistent with the 0.1.0
placeholder status at README.md:302–304, but inconsistent with the
move-counter example, which demonstrates publish working (F-10).
Report footer "Guaranteed:" paragraph (src/report/index.ts:88–95)
covers G1/G2/G3/G4/G7 and omits G5 (impersonate any address), G6 (gas
units + Clock warp), G8, G9 (F-11).

## 3. Findings

### F-01 — High — README headline is the forbidden bare-"exact" claim
`README.md:3–4`: "an exact mainnet fork for Sui, the way Anvil is an
exact mainnet fork for Ethereum." §3: "`Exact` only ever with its
object." This also makes README.md:16–17 (`"Exact" only ever appears
with its object`) false on its own page.
Exact fix text for README.md:3–4:
`**ForkSUI by SuiZero** — a mainnet fork for Sui with exact state and exact execution, the way Anvil forks Ethereum: real mainnet state at a pinned checkpoint, real Mysten Move execution, …`

### F-02 — High — Mandatory sentence not verbatim in README or CLI banner
README.md:12–17 (split/paraphrased) and src/cli/main.ts:48–49
(truncated). §3 says "This wording is mandatory in README, CLI banner,
and report footer."
Exact fix text (README, replacing lines 12–17, and CLI `FIDELITY_BANNER`):
`ForkSUI is an execution-and-state fork, not a network fork. "Exact" only ever with its object: exact state, exact execution — not exact network, time, randomness, or economics.`
If the CLI banner must stay one line, keep the full sentence on one
line; do not drop the first half. README.md:14–15 ("That sentence …
is printed in the CLI banner and in the footer of every exported
report") becomes true only after this fix.

### F-03 — High — README claims the CLI banner carries the non-guarantees; it does not
README.md:280–282: "The start banner and every report carry the
fidelity line and non-guarantees, so fork artifacts can't quietly pass
as mainnet facts." The banner (src/cli/main.ts:48–49, printed at
src/cli/main.ts:165/320) carries neither the full fidelity sentence
nor any of N1–N12.
Exact fix text (either implement banner non-guarantees, or replace
README.md:280–282 with):
`- **Fork labelling.** The start banner carries the fidelity line; every report carries the fidelity line and all twelve non-guarantees (N1–N12) in its footer, so fork artifacts can't quietly pass as mainnet facts.`

### F-04 — High — Equivalence stamp absent from CLI output, report header, and README
No occurrence of stamp/GREEN/YELLOW/RED in any audited file (the only
`stamp` in src/cli/main.ts:467 is a timestamp variable). CONTRACTS.md
§H requires: "Stamp in CLI test output, run record JSON, report
header." Currently `forksui test` prints only `N/M passed`
(src/cli/main.ts:530), the report header (src/report/index.ts:258–268)
has title + optional watermark but no stamp, and README never mentions
the stamp — so a hunter reading the README does not know it exists.
Exact fix text (report header, immediately under the title; CLI test
summary line; README known-gaps or report section):
`🟢 GREEN — permissionless exploit phase recorded; no privileged cheatcodes. Fork pass at the pinned checkpoint only — ordering, randomness, epoch and SUI costs are still not mainnet facts (N1/N3/N4/N5).`
`🟡 YELLOW — cheatcodes confined to setup and/or stale pin: real path, but starting state, amounts or timing may differ from mainnet today. Re-pin and rerun.`
`🔴 RED — privileged steps inside the exploit phase: payout path only, not proven permissionless.`
Note the GREEN wording must not say "fork pass = mainnet pass" without
the pin + N1/N3/N4/N5 qualifier: a permissionless exploit can still
depend on author-chosen ordering (N1), frozen randomness (N4), or
indicative gas economics (N5), none of which the taint journal alone
excludes. (Out-of-scope observation: `src/stamp/index.ts` summary
`fork pass = mainnet pass at pinned checkpoint (permissionless exploit, no cheatcodes)`
needs the same qualifier when wired in.)

### F-05 — High — Report watermark is fail-open for randomness/validator/epoch taint
src/report/index.ts:137–142 `PRIVILEGED_TAINT_KINDS` =
impersonate/deal/warp/advance only. An exploit phase recorded with
`randomness`, `validator-read`, `epoch`, or any unrecognised kind
produces no watermark and instead prints "✅ No privileged cheatcodes
in the exploit phase" (src/report/index.ts:382) and "none privileged"
(src/report/index.ts:284) — directly against N2/N3/N4. The stamp
module is fail-closed on unknown kinds; the report is not.
Exact fix text for src/report/index.ts:382:
`✅ No privileged cheatcodes recorded in the exploit phase (impersonate, deal, warp, advance, epoch, randomness, validator-read). This is a statement about the taint log, not about ordering (N1) or SUI costs (N5).`
And extend the privileged set (or fail closed on unknown exploit-phase
kinds) so the sentence can be true. Same fix for the proves bullet at
src/report/index.ts:458–463, whose parenthetical lists only the four
kinds.

### F-06 — Medium — "Submission-ready report" overclaims what the generator emits
README.md:8, README.md:124, src/report/index.ts:4, src/report/index.ts:246.
The generated report contains an auto-drafted proves section the
author "must verify … before submitting" (src/report/index.ts:422), an
angles-tried scaffold of TODOs (src/report/index.ts:510), and no full
PoC inline. It is a submission-shaped draft, not submission-ready.
Exact fix text: replace `submission-ready report` with
`submission-shaped report draft (proves/does-not-prove auto-drafted; angles-tried scaffold to fill in)` in README.md:8 and README.md:124, and `a submission-ready Markdown report` with `a submission-shaped Markdown report draft` in src/report/index.ts:4 and :246.

### F-07 — Medium — README N8 omits the loud-error duty; empty reads still silent in 0.1.0
README.md:64–65 states unseeded addresses "enumerate silently empty"
but never states §3 N8's requirement that ForkSUI's loud-error layer
must catch it, nor that 0.1.0 does not yet (the seeding warning at
README.md:155–175 and known gaps at README.md:295–297 imply it).
Exact fix text appended to README.md:65:
`ForkSUI does not yet convert this into a loud error in 0.1.0 — treat every empty enumeration/balance as "not seeded" until you have proven otherwise.`

### F-08 — Medium — Report N7 promises impersonated addresses are listed; generator does not guarantee it
src/report/index.ts:113–115: "impersonated addresses are listed in the
taint log above." They are listed only if the SDK wrote the address
into `detail` and the run was phase-tagged; the generator prints
whatever detail strings exist (src/report/index.ts:222–230) and the
summary can still say "none privileged" for an untagged run
(src/report/index.ts:284; the caveat exists only at
src/report/index.ts:388–392).
Exact fix text for src/report/index.ts:114–115:
`— impersonated addresses must be listed in the taint log above; if the log does not name them, this report is incomplete.`
And for the summary at src/report/index.ts:284, when
`exploitTaint.length === 0`, replace `, none privileged.` with
`, none recorded privileged (absence of taint is not proof of a permissionless exploit — see Cheatcode taint).`

### F-09 — Medium — Report N8 contradicts lazy fetch of unseeded objects
src/report/index.ts:116–117: "only seeded state is authoritative."
README.md:164–165 (correctly, per G2) says referencing an object by ID
works without seeding and is fetched byte-identically. A reviewer
reading N8 would distrust valid unseeded-object evidence; a hunter
reading README would trust unseeded enumeration.
Exact fix text for src/report/index.ts:116–117:
`- **N8 Enumeration/balances are seed-bounded:** unseeded addresses can enumerate silently empty and balance reads are seed-bounded; objects referenced by ID are lazy-fetched byte-identically at the pin, but enumeration is authoritative only for seeded addresses/objects.`

### F-10 — Medium — Publish status contradicts itself across README and example
README.md:275–278 and README.md:302–304: attacker-package
publish/upgrade is "a template placeholder, not yet a first-class
subsystem". examples/move-counter/README.md:5–9 and
examples/move-counter/counter.fork.js:3–6 demonstrate publish working
via ForkSUI ("Publish PTB submitted by ForkSUI"). Both can be true
(generic publish works; attacker template is a placeholder), but the
README wording reads as "publish doesn't work", and the example reads
as G8/G9 delivered.
Exact fix text for README.md:302–304:
`- **Attacker-package template is a placeholder** (flash-loan receiver / fake-coin / callback skeletons not yet shipped). Generic package publish on the fork works — see examples/move-counter — but upgrade flows and attacker-package scaffolding are not first-class yet.`

### F-11 — Low — Report "Guaranteed:" list silently drops G5/G6
src/report/index.ts:88–95 omits impersonate-any-address (G5) and
faithful gas units + Clock warp (G6) from §3's guarantee list, while
the heading implies completeness. G8/G9 omission is defensible in
0.1.0 (F-10) but should be explicit.
Exact fix text appended inside the Guaranteed paragraph:
`impersonation of any address including multisig/zkLogin/UpgradeCap holders (consent manufactured — N7); gas metering faithful in units and Clock 0x6 warp (SUI costs indicative — N5). Package publish/upgrade guarantees (DECISION G8/G9) are not claimed in 0.1.0.`

### F-12 — Medium — Example teaches a privileged exploit as the exploit phase
examples/impersonate-warp.fork.js:50–53 says the exploit phase "must
need nobody's permission", then impersonates the whale inside it
(:57–60), warps inside it (:79), and deals to a fresh ephemeral
inside it (:98–99). Run through the report generator this is a
watermarked/RED PoC — the opposite of the lesson the comments state.
Exact fix text for the comment at examples/impersonate-warp.fork.js:50–53:
`// --- Exploit phase (DELIBERATELY PRIVILEGED in this teaching example) ---`
`// Impersonating the whale and warping below are privileged steps: a real`
`// PoC doing this in the exploit phase is watermarked RED — payout path`
`// only, not permissionless. They are shown here to exercise the cheatcodes,`
`// not as a model exploit. Move them to setup, or replace with`
`// permissionless equivalents, before filing anything.`

### F-13 — Medium — "Real/actual mainnet" funds and Clock in examples overstate fork copies
examples/move-counter/README.md:15 ("actual mainnet Clock"), :18–19
("Real SUI … actual mainnet coin objects"); examples/move-counter/counter.fork.js:4
("REAL mainnet state"), :33 ("real forked-mainnet SUI"), :152, :176;
examples/move-counter/sources/counter.move:6–8, :86, :100. After
impersonation/warp these are fork-local copies; no mainnet funds move.
Exact fix text (pattern, apply at each site):
`the fork's copy of the mainnet Clock object 0x6 (byte-identical at the pin; warp moves only the fork copy)` and
`0.001 SUI split from the impersonated actor's forked coin objects (fork-local funds; nothing moves on mainnet)`.
Similarly examples/basic.fork.js:18–19 "state is byte-identical to
mainnet" is broader than G2 (starting objects) given seed-bounded
enumeration (N8); exact fix:
`// objects fetched by ID are byte-identical to mainnet at forkedAtCheckpoint, never "latest"; enumeration remains seed-bounded (N8).`
And examples/basic.fork.js:26 `'fork reports a mainnet epoch'` →
`'fork reports the pinned epoch (epoch does not advance on the fork — N3)'`.

### F-14 — Low — Partial fidelity lists in examples/templates can be read as complete
templates/attacker-package/README.md:40 ("Fidelity reminders") and the
short-form sentence at templates/attacker-package/README.md:10,
examples/move-counter/README.md:47, examples/move-counter/counter.fork.js:20,
templates/attacker-package/sources/attacker.move:6 omit the first half
of the mandatory sentence and most of N1–N12. Not a §3 violation
(mandatory surfaces are README/CLI/report), but these files are the
ones copied into PoCs.
Exact fix text appended after each short-form sentence:
`Full contract: ForkSUI is an execution-and-state fork, not a network fork — see the report footer for N1–N12 before filing.`
And add the missing one-liners to templates/attacker-package/README.md
after :51:
`- Ordering is author-chosen (no consensus/races, N1); the validator set is fictional (N2); SUI costs are indicative (N5); post-fork IDs/digests are fork-local (N9); bridges/oracle keepers/Walrus committee are not forked (N11).`

### F-15 — Medium — CLI surfaces that need the fidelity caveat don't carry it
- Attached-mode test/run prints no banner at all: banner only when the
  CLI starts the engine (src/cli/main.ts:438), not on attach
  (src/cli/main.ts:425–431). A hunter testing against an already-running
  fork sees pass counts with zero fidelity context.
- `warp` output (src/cli/main.ts:393) and help (src/cli/main.ts:91
  "advance fork clock") never say epoch does not advance (N3).
- `advance` output (src/cli/main.ts:404) and status lines
  (src/cli/main.ts:242–243) never label post-fork checkpoint/epoch as
  fork-local (N9/N3).
- JSON mode: `fidelity` field present only on start
  (src/cli/main.ts:326,338); init/test/run/report JSON carry no
  fidelity or stamp field, so machine consumers get none of §3.
- Doctor displays an unpinned checkpoint as `latest`
  (src/cli/main.ts:709), contradicting G2's never-"latest" and
  README.md:235.
Exact fix texts:
`Warped ${seconds}s (Clock 0x6 only — epoch, validators, JWKs, deny-list, RGP and rewards do NOT move; N3).`
`Advanced one checkpoint (fork-local checkpoint; not a mainnet fact — N9).`
status: `` `epoch:      ${s.epoch} (pinned; does not advance on fork)`, `checkpoint: ${s.checkpoint} (forked at ${s.forkedAtCheckpoint}; post-fork checkpoints are fork-local)` ``
doctor: replace `'latest'` with `'unpinned — run forksui init --checkpoint N (ForkSUI never forks "latest")'`.
And emit the banner (or at minimum the fidelity line + stamp) on
attached test/run and in every `--json` payload as
`fidelity: FIDELITY_BANNER` once F-02 lands.

### F-16 — Low — Remaining bare-"exact"/absolute wording
- README.md:165 "lazy-fetched exactly" → `lazy-fetched byte-identically (ID, version, digest, owner, contents)`.
- README.md:29 "behave like they would on chain" → `behave as sequential on-chain transactions would, under author-chosen ordering (no consensus races — non-guarantee 1)`.
- src/report/index.ts:312 "Exact rerun command" — the recorded command
  (src/cli/main.ts:530-area `forksui test <dir>` / `forksui run <file>`)
  does not itself encode checkpoint/seed/engine digest, so it is exact
  only together with forksui.toml + pinned environment table. Fix:
  `Rerun command (exact only with the forksui.toml, seed manifest and engine digest above):`
- README.md:270 "covered by a permanent test" → `covered by a regression test (pointing the SDK at mainnet RPC must refuse and send zero transactions)`.
- CLI-generated smoke test (src/cli/main.ts:289–295) carries no
  fidelity comment; add first line:
  `// Exact state, exact execution — not exact network, time, randomness, or economics.`

## 4. What is already correct (keep)

- Report footer: mandatory sentence verbatim, N1–N12 labelled, "lie we
  never tell" verbatim, always last (src/report/index.ts:81–128, 517).
- Report watermark placement (top + exploit section) and
  proves/does-not-prove split, incl. N1–N5/N8/N9/N11 in
  does-not-prove (src/report/index.ts:466–480).
- README non-guarantees 1–12 in substance, seeding warning
  (README.md:155–175), cheatcode table honest differences
  (README.md:224–237), known-gaps list (README.md:284–313).
- Template safety wording: never `sui client publish`, replay hazard,
  impersonation/warp/randomness/seed reminders
  (templates/attacker-package/README.md:12–51,
  templates/attacker-package/Move.toml:3–6).
- No "perfect", no affirmative "mainnet pass", no "same amounts"
  promise anywhere in scope.

## 5. Fix order

1. F-01 + F-02 + F-03 (headline, mandatory sentence, banner claim) —
   one README/CLI wording pass.
2. F-04 + F-05 (wire stamp into CLI/report/README with qualified GREEN
   wording; fail-close the report watermark).
3. F-12 + F-13 (example that teaches RED as exploit; "real mainnet
   funds" language).
4. F-06–F-11, F-14–F-16 (precision pass).
