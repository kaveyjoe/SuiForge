# ForkSUI gap audit — 30-engineer pass, 2026-12-11

Scope: professional surface + codebase audit + Sui test-matrix research +
implement top gaps + verify + ship. Reports: `audit/06`–`audit/30`.

## Implemented in this pass
- Professional README, docs set (index/walkthrough/cli/sdk/cheatcodes/
  configuration/fidelity/security/troubleshooting/faq/architecture/
  test-matrix), LICENSE/NOTICE/SECURITY/CONTRIBUTING/CODE_OF_CONDUCT/
  CHANGELOG, issue/PR templates, package metadata.
- Deal-strategy hardening, oracle staleness/refresh helpers, autoseed/seed
  guard, trace reports, impact assertions, balance-proxy hardening,
  upgrade-cap preflight — each with tests.
- Stamp fail-closed fixes (impersonated execute → RED, phase-flip, stale pin,
  malformed journal), redirect-off-loopback fix, error-classification fixes.
- Integration fixes: `expectAbort` rejects non-abort errors; tx-bytes
  sender/gas-owner parsed + tainted; report recomputes stamp + watermarks
  impersonated execute; new APIs re-exported; `forksui/report` subpath +
  types conditions; `prepack` build.
- E2E regression root-caused: address seeding at checkpoint 354795672 now
  silently returns zero entries upstream (retention), while explicit
  `seedObjects` coin seeds are exact. E2E tests now seed coin objects
  explicitly; documented in test-matrix/troubleshooting.

## P0/P1 remaining (honest fences)
1. `fork.dealCoin()` executor not wired (planner only).
2. Dynamic-field read/list/closure helpers missing.
3. Bare `tx.object(id)` auto-resolution in execute missing.
4. CLI stale-pin YELLOW not wired (pin age not passed).
5. Untrusted `./.forksui/bin/sui-fork` executed without digest verification.
6. Symlink-following writes (publish record, run record, snapshot revert).
7. Engine spawn error listener / logFd leak; runner errorText cycle guard.
8. `validateConfig` not enforced by CLI/doctor; checkpoint 0 accepted.
9. Published.toml guard detect-only; recordPath can target it.
10. Move compiler unpinned/unrecorded; doctor does not check `sui`.
11. Randomness/epoch/validator set: IMPOSSIBLE-UPSTREAM (fenced, RED).
12. DeepBook/AMM/bridge/Seal integrations untested — no presets claimed.
13. macOS native engine pending; npm unpublished.

## Verification (this pass)
- Unit: 412 tests, 408 pass, 0 fail, 4 skipped (opt-in e2e).
- E2E sdk+move: 31/31 pass on real fork @354795672 after seed fix.
- Clean install from npm pack: PASS (engineer 28).
- Docs: 0 broken links/tables/commands (engineer 30, 190 links).
